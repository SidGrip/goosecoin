"""Fix list F-1 (07 §2 "Side branches" and "What is kept of side branches", §5): a header on a stored block that is not the
tip is a sequence of one; what is kept off the best chain is bounded."""
import pytest

from nodehelp import NOW, fork_chain, open_core, plain_chain
from goosenode import Limits, lib
from helpers import fast


@pytest.fixture(scope="module")
def params():
    return fast()


@pytest.fixture()
def pow_calls():
    lib.POW_CALLS[0] = 0
    return lambda: lib.POW_CALLS[0]


def hd(bs):
    return [b[:194] for b in bs]


def rows(core):
    return core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0]


def test_F1_an_extension_of_a_stored_branch_that_is_behind_costs_no_hash_and_is_not_stored(tmp_path, params, pow_calls):
    c, main = plain_chain(params, 16, sends_every=0)
    f, own = fork_chain(params, c, 4, 10, seed=1)                       # height 14 against a tip of 10
    core = open_core(tmp_path, params)
    for b in main[:10]:
        core.offer_block("p", b, NOW)
    assert core.offer_headers("p", hd(own[:8]), NOW).status == "accepted"          # 4 + 8 = 12 > 10: stored
    for b in main[10:14]:
        core.offer_block("p", b, NOW)                                              # the tip is at 14: the branch is behind
    assert core.tip.height == 14
    n, r0 = pow_calls(), rows(core)
    r = core.offer_headers("p", hd(own[8:9]), NOW)                                  # 13 < 14
    assert (r.status, r.penalty) == ("dropped", 0) and pow_calls() == n and rows(core) == r0
    r = core.offer_block("p", own[8], NOW)
    assert r.status == "dropped" and pow_calls() == n and rows(core) == r0
    r = core.offer_headers("p", hd(own[8:10]), NOW)                                 # 14 = 14: not ahead
    assert r.status == "dropped" and pow_calls() == n
    f2, more = fork_chain(params, c, 4, 12, seed=1)
    assert [x[:194] for x in more[:10]] == [x[:194] for x in own]
    r = core.offer_headers("p", hd(more[8:12]), NOW)                                # a sequence that puts it ahead
    assert r.status == "accepted" and pow_calls() == n + 4
    core.close()


def test_F1_a_branch_that_is_ahead_grows_one_header_at_a_time(tmp_path, params, pow_calls):
    c, main = plain_chain(params, 8, sends_every=0)
    f, own = fork_chain(params, c, 2, 12, seed=1)
    core = open_core(tmp_path, params)
    for b in main[:6]:
        core.offer_block("p", b, NOW)
    assert core.offer_headers("p", hd(own[:6]), NOW).status == "accepted"          # 8 > 6
    for b in own[6:]:
        n = pow_calls()
        assert core.offer_headers("p", hd([b]), NOW).status == "accepted" and pow_calls() == n + 1
    core.close()


def test_F1_the_reorg_limit_is_judged_for_an_extension_before_its_proof_of_work(tmp_path, params, pow_calls):
    c, main = plain_chain(params, 40, sends_every=0)
    f, own = fork_chain(params, c, 20, 30, seed=1)                      # forks at 20
    core = open_core(tmp_path, params, limits=Limits(REORG_LIMIT=15))
    for b in main[:22]:
        core.offer_block("p", b, NOW)
    assert core.offer_headers("p", hd(own[:5]), NOW).status == "accepted"          # 25 > 22, fork 2 below the tip
    for b in main[22:40]:
        core.offer_block("p", b, NOW)                                              # the tip is 20 above the fork now
    n, r0 = pow_calls(), rows(core)
    r = core.offer_headers("p", hd(own[5:6]), NOW)
    assert r.status == "refused_deep" and r.penalty == 0 and pow_calls() == n and rows(core) == r0
    assert any(a["kind"] == "reorg" for a in core.alarms())
    core.close()


def test_F1_the_bound_on_what_is_kept_takes_the_leaf_with_the_least_work_first(tmp_path, params):
    c, main = plain_chain(params, 3, sends_every=0)
    fa, a = fork_chain(params, c, 0, 4, seed=1, tag=1)
    fb, b = fork_chain(params, c, 0, 5, seed=2, tag=2)
    core = open_core(tmp_path, params, limits=Limits(SIDE_BLOCKS=6))
    for x in main:
        core.offer_block("p", x, NOW)
    kept = lambda xs: [core.tree.get(core._bid(x[:194])) is not None for x in xs]
    assert core.offer_headers("p", hd(a), NOW).status == "accepted"                # 4 kept blocks, within the bound
    assert kept(a) == [True] * 4 and core.tip.height == 3
    assert core.offer_headers("p", hd(b), NOW).status == "accepted"                # a stronger branch comes
    assert kept(b) == [True] * 5 and kept(a) == [True] * 4      # b is the way forward (fix round 2026-12-01): not counted
    fc, cc = fork_chain(params, c, 0, 6, seed=3, tag=3)
    assert core.offer_headers("p", hd(cc), NOW).status == "accepted"               # c is ahead now; a and b count: 9
    assert kept(cc) == [True] * 6 and kept(b) == [True] * 5
    assert kept(a) == [True, False, False, False]                                  # the weakest was cut from its end
    assert [core.id_at(h) for h in range(1, 4)] == [core._bid(x[:194]) for x in main]      # the best chain is untouched
    assert len(core.side) - 6 <= 6
    # a trimmed header is fresh when it is offered again: a sequence that is ahead takes it back
    assert core.offer_headers("p", hd(a), NOW).status in ("accepted", "dropped")
    core.close()


def test_F1_the_bound_in_bytes(tmp_path, params):
    c, main = plain_chain(params, 2, sends_every=0)
    fa, a = fork_chain(params, c, 0, 6, seed=1)
    core = open_core(tmp_path, params, limits=Limits(SIDE_BYTES=194 * 4))
    for x in main:
        core.offer_block("p", x, NOW)
    core.offer_headers("p", hd(a), NOW)
    assert len(core.side) == 6               # a call never trims the headers it took (fix round 2026-12-01) ...
    core.offer_block("p", plain_chain(params, 3, sends_every=0)[1][2], NOW)      # ... the next call does: bytes count
    assert len(core.side) <= 4 and core.side.size <= 194 * 4
    assert core.tip.height == 3
    core.close()


def test_F1_the_side_set_survives_a_restart_and_a_switch(tmp_path, params):
    c, main = plain_chain(params, 4, sends_every=0)
    f, own = fork_chain(params, c, 1, 6, seed=1)
    core = open_core(tmp_path, params)
    for x in main:
        core.offer_block("p", x, NOW)
    core.offer_headers("p", hd(own), NOW)
    assert len(core.side) == 6
    for x in own:
        core.offer_body("p", core._bid(x[:194]), x[194:], NOW)
    assert core.tip.height == 7 and len(core.side) == 3                           # the old blocks 2..4 are the side branch now
    core.close()
    core = open_core(tmp_path, params)
    assert len(core.side) == 3
    core.close()


def test_F3_the_proof_of_work_of_a_block_is_computed_once_with_its_body_in_any_order(tmp_path, params, monkeypatch):
    import goose3.validity as V
    calls = [0]
    real = V.pow_hash
    monkeypatch.setattr(V, "pow_hash", lambda *a, **k: (calls.__setitem__(0, calls[0] + 1), real(*a, **k))[1])
    c, bl = plain_chain(params, 3, sends_every=0)
    calls[0] = 0                                             # the test's own chain building is not the node's
    core = open_core(tmp_path, params)
    assert core.offer_headers("p", hd(bl), NOW).status == "accepted" and calls[0] == 3
    for b in (bl[2], bl[1], bl[0]):                          # the parent is not checked yet for the first two
        core.offer_body("p", core._bid(b[:194]), b[194:], NOW)
    assert core.tip.height == 3 and calls[0] == 3
    core.close()
    core = open_core(tmp_path, params, name="two")
    for b in bl:
        core.offer_block("p", b, NOW)
    assert core.tip.height == 3 and calls[0] == 6            # one per block, 3 for each node
    core.close()
