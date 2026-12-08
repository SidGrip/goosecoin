"""PoolMember: a node that mines for a pool."""
import struct
import time

import pytest

from goose3 import chain as gchain
from goosenode import Core
from goosenode.mine.member import PoolMember, REFRESH_SECONDS
from goosenode.mine.miner import Miner
from nodehelp import NOW
from goose3.params import MAX
from poolhelp import Env, easy, sign_in


class Rigged:
    """A pool (with its core), a member node (its own core and miner), and the wires between
    them."""

    def __init__(self, tmp_path, fallback=False, threads=1):
        self.env = Env(tmp_path, params=easy(START_TARGET=MAX >> 6))        # a block every 4 shares or so
        self.p = self.env.p
        self.mcore = Core(self.p, str(tmp_path / "member-core"))
        self.mcore.debug = True
        self.miner = Miner(self.p, threads)
        self.member = PoolMember(self.p, self.miner, self.mcore, fallback_alone=fallback)
        w = self.env.wallet(1)
        self.exp = NOW + 20 * 3600
        self.member.set_signin(w.addr, w.pk, self.exp, sign_in(self.p, w, self.exp))
        self.addr = w.addr
        self.sent = []

    def send(self, act, now):
        k = act[0]
        pool = self.env.pool
        self.sent.append(act)
        if k == "hello":
            a = act[1]
            return pool.hello(a["addr"], a["pk"], a["expiry"], a["sig"], "me", now)
        if k == "work":
            return pool.work(act[1], now)
        return pool.share(act[1], act[2], act[3], now)

    def step(self, now):
        acts = self.member.actions(now)
        for a in acts:
            self.member.answer(a, self.send(a, now), now)
        return acts

    def sync(self):
        """The member's node follows the pool's chain (the network part does this)."""
        pc = self.env.core
        for h in range(self.mcore.tip.height + 1, pc.tip.height + 1):
            self.mcore.offer_block("pool", pc.block(pc.id_at(h)), NOW + 10 ** 5)

    def settle(self, now):
        """Sign in and take the first work (two rounds of the wires)."""
        self.step(now)
        self.step(now)

    def close(self):
        self.miner.stop()
        self.mcore.close()
        self.env.close()


@pytest.fixture
def rig(tmp_path):
    r = Rigged(tmp_path)
    yield r
    r.close()


def run_until(rig, cond, secs=60, now=NOW):
    t0 = time.time()
    end = t0 + secs
    while time.time() < end:
        rig.step(now + int(time.time() - t0))               # the clock of the test: one second a second
        rig.sync()
        if cond():
            return True
        time.sleep(0.01)
    return False


def test_it_signs_in_asks_for_work_hands_in_what_the_miner_finds_and_the_pool_finds_blocks(rig):
    assert run_until(rig, lambda: rig.env.core.tip.height >= 2 and rig.member.shares_ok >= 10)
    st = rig.member.status(NOW)
    assert st["mode"] == "pool" and st["alarms"] == [] and st["accepted"] >= 10
    assert rig.env.pool.status(NOW)["blocks_found"] >= 2
    kinds = [a[0] for a in rig.sent]
    assert kinds[0] == "hello" and kinds[1] == "work"
    assert all(g[0] in ("hello", "work", "share") for g in rig.sent)


def test_it_asks_again_when_the_pool_says_old_job_and_at_once_when_its_own_tip_changes(rig):
    now = NOW
    rig.miner.set_threads(0)
    rig.settle(now)
    assert rig.member.job is not None and rig.step(now) == []           # nothing more to ask for
    # the pool says old_job to a share
    rig.member.answer(("share", "s", "j", 1), {"ok": False, "error": "old_job"}, now)
    assert [a[0] for a in rig.member.actions(now)] == ["work"]
    rig.member.answer(("work", rig.member.session), rig.env.pool.work(rig.member.session, now), now)
    assert rig.member.actions(now) == []
    # the node's own tip changes
    other = gchain.Chain(rig.p)
    rig.mcore.offer_block("x", other.extend(gchain.Wallet.from_int(70).addr), now)
    assert [a[0] for a in rig.member.actions(now)] == ["work"]


def test_it_asks_for_work_every_30_seconds(rig):
    rig.miner.set_threads(0)
    rig.settle(NOW)
    assert rig.step(NOW + REFRESH_SECONDS - 1) == []
    assert [a[0] for a in rig.step(NOW + REFRESH_SECONDS)] == ["work"]


def test_the_sign_in_within_2_hours_of_its_expiry_is_reported_and_the_node_never_signs(rig):
    m = rig.member
    assert not m.signin_expiring(NOW)
    assert not m.signin_expiring(rig.exp - 2 * 3600 - 1)
    assert m.signin_expiring(rig.exp - 2 * 3600) and m.signin_expiring(rig.exp)
    assert PoolMember(rig.p, rig.miner, rig.mcore).signin_expiring(NOW)       # none held
    assert not any("sk" in k or "secret" in k for k in vars(m))
    # past its expiry no sign-in is sent
    rig.member.session = None
    assert m.actions(rig.exp + 1) == []


def work_of(rig, now=NOW):
    s = rig.env.session(1)["session"]
    w = rig.env.pool.work(s, now)
    assert w["ok"]
    return dict(w)


def test_what_the_pool_sends_is_checked_before_work_is_spent_on_it(rig):
    m = rig.member
    good = work_of(rig)
    assert m.check_work(good) is None
    bad = []
    bad.append(dict(good, header=good["header"][:193]))
    bad.append(dict(good, header=good["header"] + b"\0"))
    bad.append(dict(good, height=good["height"] + 1))
    bad.append(dict(good, target=(1 << 200).to_bytes(32, "big")))                 # not the header's
    # (work on a parent at our tip's height that is not our tip is a race since the fix round of 2026-12-01:
    # tests/nodemine/test_fixes_1201.py)
    h = bytearray(good["header"])
    struct.pack_into("<Q", h, 2, 9)                                               # a height we do not follow
    bad.append(dict(good, header=bytes(h), height=9))
    h = bytearray(good["header"])
    h[50:82] = (int.from_bytes(good["target"], "big") // 2).to_bytes(32, "big")   # a target our chain does not demand
    bad.append(dict(good, header=bytes(h), target=bytes(h[50:82]),
                    share_target=good["share_target"]))
    t = int.from_bytes(good["target"], "big")
    bad.append(dict(good, share_target=(t * 8).to_bytes(32, "big")))              # harder than 64 x the target
    bad.append(dict(good, share_target=(t - 1).to_bytes(32, "big")))
    bad.append(dict(good, share_target=((1 << 256) - 1).to_bytes(32, "big")))     # beyond POW_LIMIT
    bad.append(dict(good, job=""))
    bad.append(dict(good, target=b"x"))
    for i, b in enumerate(bad):
        v = m.check_work(b)
        assert isinstance(v, str) and v != "stale", (i, v)
    # easier than the rule is allowed
    easier = dict(good, share_target=min(rig.p.POW_LIMIT, int.from_bytes(good["share_target"], "big") + 5).to_bytes(32, "big"))
    assert m.check_work(easier) is None


def test_work_one_block_ahead_of_our_tip_is_taken_and_work_behind_it_is_stale_and_not_an_alarm(rig):
    c = gchain.Chain(rig.p)
    b1 = c.extend(gchain.Wallet.from_int(70).addr)
    rig.env.core.offer_block("x", b1, NOW)                                        # the pool is one block ahead
    ahead = work_of(rig, NOW + 1)
    assert ahead["height"] == 2 and rig.mcore.tip.height == 0
    assert rig.member.check_work(ahead) is None
    rig.mcore.offer_block("x", b1, NOW)
    rig.mcore.offer_block("x", c.extend(gchain.Wallet.from_int(71).addr), NOW)    # now we are ahead of the pool's work
    assert rig.member.check_work(ahead) == "stale"
    rig.member.answer(("work", "s"), dict(ahead, ok=True), NOW)
    assert rig.member.alarms == [] and rig.member.job is None
    far = dict(ahead)
    h = bytearray(ahead["header"])
    struct.pack_into("<Q", h, 2, 99)
    assert rig.member.check_work(dict(far, header=bytes(h), height=99)) == "far"        # we are behind: no fault


def test_a_pool_that_sends_bad_work_is_reported_and_the_node_goes_on_alone_if_the_operator_set_that(tmp_path):
    for fallback in (False, True):
        (tmp_path / f"f{fallback}").mkdir()
        r = Rigged(tmp_path / f"f{fallback}", fallback=fallback)
        r.miner.set_threads(0)
        r.settle(NOW)
        good = work_of(r)
        r.member.answer(("work", r.member.session), dict(good, header=good["header"][:100], ok=True), NOW + 40)
        assert [a["kind"] for a in r.member.alarms] == ["pool_work"]
        assert r.member.job is None
        assert r.member.mode == ("alone" if fallback else "pool")
        if fallback:
            assert r.member.actions(NOW + 41) == []                     # the node's own mining takes over
            r.member.clear_alarms()
            assert r.member.mode == "pool"
        r.close()


def test_a_pool_that_calls_valid_shares_low_is_reported(rig):
    m = rig.member
    for i in range(3):
        m.answer(("share", "s", "j", i), {"ok": False, "error": "low_share"}, NOW)
    assert [a["kind"] for a in m.alarms] == ["pool_low_share"]


def test_a_session_the_pool_forgot_is_signed_in_again_without_a_new_signature(rig):
    rig.miner.set_threads(0)
    rig.settle(NOW)
    sid = rig.member.session
    rig.env.pool._end(rig.env.pool._sessions[sid], "t", NOW)
    rig.member.answer(("work", sid), rig.env.pool.work(sid, NOW + 31), NOW + 31)
    assert rig.member.session is None
    acts = rig.member.actions(NOW + 31)
    assert [a[0] for a in acts] == ["hello"] and acts[0][1]["sig"] == rig.member.signin["sig"]
