"""The node fix round of 2026-12-01 (spec/REVIEW-LOG.md, "Node fix round of 2026-12-01"): findings of the two reviews
in the mining part, each turned into a regression test."""
from goose3 import chain as gchain
from goosenode.mine.solo import SoloMining
from nodehelp import NOW, open_core
from helpers import fast
from poolhelp import find_nonce


class FakeMiner:
    """Takes jobs and hands back what the test says was found."""

    def __init__(self):
        self.job, self.found = None, []

    def set_job(self, jid, header, target, share_target=None):
        self.job = (jid, bytes(header[:186]), target)

    def clear_job(self):
        self.job = None

    def poll(self):
        out, self.found = self.found, []
        return out


# ---------------------------------------------------------------- finding 6: solo mining checks readiness first
def test_R6_a_block_found_while_the_node_is_not_ready_is_not_offered(tmp_path):
    """Review: SoloMining.tick offered a found block before its ready check. Now, as the pool does, a block found on
    work handed out before the node stopped being ready is not offered."""
    p = fast()
    core = open_core(tmp_path, p)
    state = {"ready": True}
    m = FakeMiner()
    solo = SoloMining(core, m, gchain.Wallet.from_int(10).addr, ready=lambda now: state["ready"])
    solo.tick(NOW)
    jid, h186, target = m.job
    nonce = find_nonce(p, h186, target)
    state["ready"] = False                            # the node stops being ready (catching up, a version alarm, no peers)
    m.found = [(jid, nonce, b"", True)]
    assert solo.tick(NOW) == [] and core.tip.height == 0 and solo.found == 0 and m.job is None
    # the same find while ready is offered and taken
    state["ready"] = True
    solo.tick(NOW)
    jid, h186, target = m.job
    m.found = [(jid, find_nonce(p, h186, target), b"", True)]
    out = solo.tick(NOW)
    assert [r.status for r in out] == ["accepted"] and core.tip.height == 1
    core.close()


# ---------------------------------------------------------------- finding 12: the member and its pool's work
def _race(tmp_path, member_knows_the_pools_block, fallback=True):
    """The pool's node has block a at height 1, the member's node b (found at the same time elsewhere)."""
    from test_member import Rigged
    r = Rigged(tmp_path, fallback=fallback)
    r.miner.set_threads(0)
    r.settle(NOW)
    c1, c2 = gchain.Chain(r.p), gchain.Chain(r.p)
    a = c1.extend(gchain.Wallet.from_int(70).addr)
    a2 = c1.extend(gchain.Wallet.from_int(70).addr)
    b = c2.extend(gchain.Wallet.from_int(71).addr)
    assert r.env.core.offer_block("x", a, NOW).status == "accepted"
    assert r.mcore.offer_block("y", b, NOW).status == "accepted"     # our tip is b
    if member_knows_the_pools_block:
        # a alone would be dropped (no more work than the tip, 07 §2); it is kept when it came with a branch ahead
        assert r.mcore.offer_headers("x", [a[:194], a2[:194]], NOW).status == "accepted"
        assert r.mcore.offer_block("x", a, NOW).status == "accepted"
    H = lambda x: r.mcore.params.H("block", x[:194])
    assert r.mcore.tip.id == H(b) and (r.mcore.header(H(a)) is not None) == member_knows_the_pools_block
    return r, a, a2


def test_R12_work_on_a_sibling_of_our_tip_is_a_race_and_is_taken(tmp_path):
    """Review: work on a sibling of the member's tip (two blocks found at once) raised `pool_work`, sent the node
    mining alone if the operator set that, and kept a stale job. It is now taken."""
    from test_member import work_of
    r, a, a2 = _race(tmp_path, True)
    try:
        w = work_of(r, NOW + 1)
        assert w["height"] == 2 and bytes(w["header"][10:42]) == r.p.H("block", a[:194])
        assert r.member.check_work(w) is None
        r.member.answer(("work", r.member.session), dict(w, ok=True), NOW + 1)
        assert r.member.alarms == [] and r.member.job == w["job"] and r.member.mode == "pool"
        assert r.member.ahead is None
    finally:
        r.close()


def test_R12_a_sibling_the_node_does_not_keep_is_mined_for_the_ahead_time_and_is_no_fault(tmp_path):
    """Our node keeps no block of the same work as its tip (07 §2), so in a race it usually does not know the pool's
    block: the work is mined for AHEAD_SECONDS (INTERFACE §4), then `pool_ahead` is listed until the race is over,
    and the node does not go mining alone for it."""
    from test_member import work_of
    from goosenode.mine.member import AHEAD_SECONDS
    r, a, a2 = _race(tmp_path, False)
    try:
        w = work_of(r, NOW + 1)
        r.member.answer(("work", r.member.session), dict(w, ok=True), NOW + 1)
        assert r.member.alarms == [] and r.member.job == w["job"] and r.member.ahead[2] is True
        r.step(NOW + 1 + AHEAD_SECONDS)
        assert [x["kind"] for x in r.member.alarms] == ["pool_ahead"] and r.member.mode == "pool"
        # the race ends: the pool's branch is ahead, our node follows it, the pool's next work is taken
        assert r.env.core.offer_block("x", a2, NOW + 30).status == "accepted"
        assert r.mcore.offer_headers("x", [a[:194], a2[:194]], NOW + 30).status == "accepted"   # one sequence (07 §2)
        for x in (a, a2):
            r.mcore.offer_block("x", x, NOW + 30)
        assert r.mcore.tip.id == r.env.core.tip.id
        r.step(NOW + 31)
        assert r.member.alarms == [] and r.member.job is not None
    finally:
        r.close()


def test_R12_a_member_behind_its_pool_waits_and_the_alarm_ends_when_mining_resumes(tmp_path):
    """Review: a member more than one block behind its pool (just after a restart) raised `pool_work`, which stayed
    listed until /local/pool was called again (and sent the node mining alone if the operator set that)."""
    from test_member import Rigged, work_of
    r = Rigged(tmp_path, fallback=True)
    try:
        r.miner.set_threads(0)
        r.settle(NOW)
        c = gchain.Chain(r.p)
        for i in range(3):
            assert r.env.core.offer_block("x", c.extend(gchain.Wallet.from_int(70 + i).addr), NOW).status == "accepted"
        w = work_of(r, NOW + 1)
        assert w["height"] == 4 and r.mcore.tip.height == 0
        r.member.answer(("work", r.member.session), dict(w, ok=True), NOW + 1)
        assert [x["kind"] for x in r.member.alarms] == ["pool_work"]
        assert r.member.job is None and r.member.mode == "pool"      # not a fault of the pool: no mining alone
        r.sync()                                                     # the node catches up
        assert r.mcore.tip.height == 3
        acts = r.step(NOW + 10)                                      # asks for work again, and takes it
        assert ("work", r.member.session) in acts
        assert r.member.alarms == [] and r.member.job is not None
    finally:
        r.close()


def test_R12_a_fault_listed_already_still_stops_the_work_it_came_with(tmp_path):
    from test_member import Rigged, work_of
    r = Rigged(tmp_path)
    try:
        r.miner.set_threads(0)
        r.settle(NOW)
        good = work_of(r, NOW)
        r.member.answer(("work", "s"), dict(good, header=good["header"][:100], ok=True), NOW)
        assert [x["kind"] for x in r.member.alarms] == ["pool_work"]
        r.member.answer(("work", "s"), dict(good, ok=True), NOW + 1)
        assert r.member.job == good["job"] and r.member.alarms == []    # good work: the alarm is over
        r.member.answer(("work", "s"), dict(good, header=good["header"][:100], ok=True), NOW + 2)
        r.member.answer(("work", "s"), dict(good, header=good["header"][:100], ok=True), NOW + 3)
        assert r.member.job is None                                      # no stale job kept
    finally:
        r.close()
