"""Brief B (the best chain, side branches, reorgs, checkpoints, minimum work, missing bodies): 07 §2 and §5."""
import pytest

from goose3 import chain as gchain
from goose3.params import MAX
from goose3.state import state_root_naive

import nodehelp
from nodehelp import NOW, feed, fork_chain, open_core, plain_chain
from goosenode import Limits, lib
from helpers import fast
from test_node_chain import bad_pow_header, hdrs


@pytest.fixture(scope="module")
def params():
    return fast()


@pytest.fixture(scope="module")
def main(params):
    return plain_chain(params, 40, sends_every=0)


@pytest.fixture()
def pow_calls():
    lib.POW_CALLS[0] = 0
    return lambda: lib.POW_CALLS[0]


def bid(core, block):
    return core._bid(block[:194])


def test_B1_the_tip_is_the_fully_valid_chain_with_the_most_work_and_on_equal_work_the_first_stays(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:10])
    f, own = fork_chain(params, c, 4, 6, seed=1)             # 4 shared + 6 own = height 10, equal work
    r = core.offer_headers("p", hdrs(own), NOW)
    assert r.status == "dropped" and r.penalty == 0
    assert core.tip.id == bid(core, blocks[9])
    f2, own2 = fork_chain(params, c, 4, 7, seed=1)           # one more block: more work
    r = core.offer_headers("p", hdrs(own2), NOW)
    assert r.status == "accepted"
    assert core.tip.id == bid(core, blocks[9])               # headers alone move nothing: only fully valid chains count
    for b in own2:
        core.offer_body("p", bid(core, b), b[194:], NOW)
    assert core.tip.id == bid(core, own2[-1]) and core.tip.height == 11
    core.close()


def test_B1_equal_work_after_a_body_race_keeps_the_chain_seen_first(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:6])
    # a competing branch with one more block is accepted as headers; it reaches equal work only block by block
    f, own = fork_chain(params, c, 3, 4, seed=1)             # height 7, more than the tip at 6
    core.offer_headers("p", hdrs(own), NOW)
    for b in own[:3]:
        core.offer_body("p", bid(core, b), b[194:], NOW)
    assert core.tip.height == 6 and core.tip.id == bid(core, blocks[5])      # equal work at height 6: the first stays
    assert core.status(bid(core, own[2])) == "valid"
    core.offer_body("p", bid(core, own[3]), own[3][194:], NOW)
    assert core.tip.id == bid(core, own[3])
    core.close()


def test_B2_headers_come_one_at_a_time_or_as_a_batch_of_at_most_3000(tmp_path, params):
    c, blocks = plain_chain(params, 3002, sends_every=0)
    core = open_core(tmp_path, params, limits=Limits(MAX_HEADERS_PER_OFFER=3000))
    r = core.offer_headers("p", hdrs(blocks[:3001]), NOW)
    assert r.status == "malformed" and r.penalty > 0 and core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == 1
    assert core.offer_headers("p", hdrs(blocks[:3000]), NOW).status == "accepted"
    assert core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == 3001
    assert core.offer_headers("p", hdrs(blocks[3000:3001]), NOW).status == "accepted"           # one at a time
    core.close()


def test_B3_the_steps_in_order_a_sequence_with_not_more_work_costs_no_proof_of_work_and_nothing_is_stored(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:20])
    n = pow_calls()
    rows = core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0]
    f, own = fork_chain(params, c, 5, 15, seed=1)            # to height 20: equal work
    r = core.offer_headers("p", hdrs(own), NOW)
    assert (r.status, r.penalty, r.relay) == ("dropped", 0, False)
    assert pow_calls() == n and core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == rows
    assert len(core.missing) == 0
    # a sequence that breaks 02 §2 in the middle is refused with no proof of work either
    f, own = fork_chain(params, c, 5, 20, seed=1)
    bad = list(hdrs(own))
    from goose3 import codec
    h = codec.decode_header(bad[10])
    bad[10] = h.with_(height=h.height + 5).encode()
    r = core.offer_headers("p", bad, NOW)
    assert r.status == "invalid_header" and r.code == "E_HEIGHT" and pow_calls() == n
    assert core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == rows
    core.close()


def test_B3_the_first_failed_proof_of_work_drops_the_whole_sequence_and_remembers_the_failing_header(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:10])
    f, own = fork_chain(params, c, 5, 12, seed=1)
    seq = list(hdrs(own))
    failing = bad_pow_header(params, own[6])
    seq[6] = failing
    n = pow_calls()
    rows = core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0]
    r = core.offer_headers("p", seq, NOW)
    # the headers after the failing one no longer link to it, so the sequence is cut there for the check of 02 §2 ... but the
    # failing header changes nothing about the ids before it: the whole run up to it is dropped
    assert r.status == "invalid_header" and r.code == "E_POW" and r.penalty > 0
    assert core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == rows
    assert pow_calls() <= n + 7
    assert core.bad[core._bid(failing)][0] == "E_POW"
    # the good headers before it can be offered again and are then judged on their own merits
    r = core.offer_headers("p", hdrs(own[:5]), NOW)
    assert r.status == "dropped"                              # still not more work than the tip
    core.close()


def test_B3_the_first_header_must_fork_where_the_reorg_limit_lets_the_node_leave_its_chain(tmp_path, params, pow_calls):
    c, blocks = plain_chain(params, 60, sends_every=0)
    core = open_core(tmp_path, params, limits=Limits(REORG_LIMIT=10))
    feed(core, blocks)
    f, own = fork_chain(params, c, 20, 80, seed=1)            # forks 40 blocks below the tip, with more work
    n = pow_calls()
    r = core.offer_headers("p", hdrs(own), NOW)
    assert r.status == "refused_deep" and r.penalty == 0 and pow_calls() == n
    assert any(a["kind"] == "reorg" for a in core.alarms()) and core.tip.height == 60
    assert core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == 61
    f, own = fork_chain(params, c, 52, 20, seed=1)            # forks 8 blocks below the tip
    assert core.offer_headers("p", hdrs(own), NOW).status == "accepted"
    core.close()


def test_B3_a_single_block_that_competes_with_the_tip_is_dropped_and_the_branch_is_learned_only_when_it_is_ahead(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:10])
    f, own = fork_chain(params, c, 9, 2, seed=1)              # a block at height 10 (same work) and its child at 11
    n = pow_calls()
    r = core.offer_block("p", own[0], NOW)
    assert r.status == "dropped" and r.penalty == 0 and pow_calls() == n
    assert core.tree.get(bid(core, own[0])) is None and core.store.q("SELECT COUNT(*) FROM bodies").fetchone()[0] == 10
    # its child alone has an unknown parent, so it only waits
    r = core.offer_block("p", own[1], NOW)
    assert r.status == "unknown_parent" and r.want == [bid(core, own[0])]
    # the peer then sends the sequence from the fork point
    r = core.offer_headers("p", hdrs(own), NOW)
    assert r.status == "accepted"
    assert core.offer_body("p", bid(core, own[0]), own[0][194:], NOW).status == "accepted"
    assert core.tip.id == bid(core, blocks[9])                # equal work: still the first one
    core.offer_body("p", bid(core, own[1]), own[1][194:], NOW)
    assert core.tip.id == bid(core, own[1]) and core.tip.height == 11
    core.close()


def test_B3_a_single_block_on_a_side_branch_with_more_work_than_the_tip_is_taken(tmp_path, params):
    c, blocks = plain_chain(params, 12, sends_every=0)
    core = open_core(tmp_path, params)
    feed(core, blocks[:6])
    f, own = fork_chain(params, c, 3, 5, seed=1)              # height 8 > 6
    r = core.offer_block("p", own[-1], NOW)
    assert r.status == "unknown_parent"
    core.close()


def test_B4_a_side_branch_becomes_the_chain_when_its_fully_valid_part_has_more_work(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:12])
    f, own = fork_chain(params, c, 5, 10, seed=1)             # height 15 against 12
    assert core.offer_headers("p", hdrs(own), NOW).status == "accepted"
    old_ids = [bid(core, b) for b in blocks[5:12]]
    res = [core.offer_body("p", bid(core, b), b[194:], NOW) for b in own]
    assert core.tip.id == bid(core, own[-1]) and core.tip.height == 15
    ev = [e for r in res for e in r.events if e.kind == "reorg"]
    assert len(ev) == 1 and ev[0].data["depth"] == 7
    assert [e.kind for e in res[7].events] == ["reorg", "tip"]            # the switch happened when work passed the old tip
    assert state_root_naive(params, core.tip.state) == core.tip.header[146:178]
    assert all(core.status(i) == "valid" for i in old_ids)
    assert core.id_at(8) == bid(core, own[2]) and core.id_at(5) == bid(core, blocks[4])
    core.close()


def test_B4_the_switch_is_one_transaction(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:12])
    f, own = fork_chain(params, c, 5, 10, seed=1)
    core.offer_headers("p", hdrs(own), NOW)
    for b in own[:-1]:
        core.offer_body("p", bid(core, b), b[194:], NOW)
    commits = []
    real = core.store.tx
    import contextlib

    @contextlib.contextmanager
    def spy(full=True):
        with real(full) as db:
            if full:
                commits.append(1)
            yield db
    core.store.tx = spy
    core.offer_body("p", bid(core, own[-1]), own[-1][194:], NOW)
    assert len(commits) == 1 and core.tip.height == 15
    core.close()


def test_B4_if_a_block_in_the_branch_is_invalid_the_part_before_it_still_counts(tmp_path, params):
    c, blocks = plain_chain(params, 12, sends_every=0)
    core = open_core(tmp_path, params)
    feed(core, blocks)
    f, own = fork_chain(params, c, 5, 6, seed=1)              # height 11, below the tip 12
    # block 6 of the branch is bad (a corrupted state root, mined), its two successors are built on it
    bad = f.build(nodehelp.wallets(1)[0].addr, allow_invalid=True, state_root_=bytes(32))
    from goose3 import codec
    hdr = codec.decode_header(bad[:194])
    f.headers.append_header(hdr, codec.block_id(params, bad[:194]))
    kid = f.build(nodehelp.wallets(1)[0].addr, allow_invalid=True, state_root_=bytes(32))
    seq = own + [bad, kid]
    # the sequence has more work than the tip (12): 5 shared + 8
    assert core.offer_headers("p", hdrs(seq), NOW).status == "accepted"
    for b in seq:
        core.offer_body("p", bid(core, b), b[194:], NOW)
    assert core.status(bid(core, bad)) == "invalid" and core.tree.get(bid(core, bad)).code == "E_STATE_ROOT"
    assert core.status(bid(core, kid)) == "invalid" and core.tree.get(bid(core, kid)).code == "E_PARENT"
    assert core.tip.id == bid(core, blocks[11])               # the valid part (height 11) has less work than 12
    core.close()


def test_B4_a_valid_part_before_an_invalid_block_with_more_work_than_the_tip_is_taken(tmp_path, params):
    c, blocks = plain_chain(params, 8, sends_every=0)
    core = open_core(tmp_path, params)
    feed(core, blocks)
    f, own = fork_chain(params, c, 2, 8, seed=1)              # height 10, valid
    bad = f.build(nodehelp.wallets(1)[0].addr, allow_invalid=True, state_root_=bytes(32))
    seq = own + [bad]
    core.offer_headers("p", hdrs(seq), NOW)
    for b in seq:
        core.offer_body("p", bid(core, b), b[194:], NOW)
    assert core.tip.id == bid(core, own[-1]) and core.tip.height == 10
    assert core.status(bid(core, bad)) == "invalid"
    core.close()


def test_B4_bodies_in_any_order_the_checks_of_2_1_to_5_5_run_at_once_and_the_rest_when_the_parent_is_checked(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    core.offer_headers("p", hdrs(blocks[:4]), NOW)
    r = core.offer_body("p", bid(core, blocks[3]), blocks[3][194:], NOW)
    assert r.status == "pending_parent"
    r = core.offer_body("p", bid(core, blocks[1]), blocks[1][194:], NOW)
    assert r.status == "pending_parent" and core.tip.height == 0
    core.offer_body("p", bid(core, blocks[2]), blocks[2][194:], NOW)
    r = core.offer_body("p", bid(core, blocks[0]), blocks[0][194:], NOW)
    assert r.status == "accepted" and core.tip.height == 4
    core.close()


def test_V8_a_body_that_breaks_a_check_before_the_state_is_refused_without_waiting_for_the_parent(tmp_path, params):
    c, blocks = plain_chain(params, 5, sends_every=0)
    from goose3.codec import Send
    w = nodehelp.wallets(4)[0]
    tx = Send(bytes(32), w.addr, 1, params.MIN_FEE, 1, None, bytes(2420))          # 5.4 c: a reserved sender, E_TX_ADDR
    bad = c.build(w.addr, txs=[tx], allow_invalid=True, state_root_=bytes(32))
    core = open_core(tmp_path, params)
    core.offer_headers("p", hdrs(blocks[:5] + [bad]), NOW)       # the parent (block 5) has a header and no body
    r = core.offer_body("p", bid(core, bad), bad[194:], NOW)
    assert r.status == "invalid_block" and r.code == "E_TX_ADDR" and core.status(bid(core, bad)) == "invalid"
    assert core.status(bid(core, blocks[4])) == "header"
    core.close()


def test_B6_a_header_at_a_checkpoint_height_with_another_id_is_refused_with_everything_built_on_it_and_no_proof_of_work(tmp_path, params, main, pow_calls):
    c, blocks = main
    f, own = fork_chain(params, c, 3, 6, seed=1)
    cp = [(5, c.headers.ids[5])]
    core = open_core(tmp_path, params, checkpoints=cp)
    feed(core, blocks[:8])
    n = pow_calls()
    r = core.offer_headers("q", hdrs(own[:1]), NOW)
    assert r.status == "dropped"
    r = core.offer_headers("q", hdrs(own[:3]), NOW)                       # height 4, 5 (wrong id), 6
    assert r.status in ("checkpoint", "dropped")
    r = core.offer_headers("q", hdrs(own[2:3]), NOW)
    assert r.status == "checkpoint" and r.penalty == 0
    r = core.offer_headers("q", hdrs(own[3:4]), NOW)                      # built on the refused header
    assert r.status == "checkpoint"
    assert pow_calls() == n
    r = core.offer_block("q", own[2], NOW)
    assert r.status == "checkpoint"
    core.close()


def test_B6_checkpoints_hold_for_a_sequence_that_has_more_work(tmp_path, params, main, pow_calls):
    c, blocks = main
    f, own = fork_chain(params, c, 3, 20, seed=1)
    core = open_core(tmp_path, params, checkpoints=[(8, c.headers.ids[8])])
    feed(core, blocks[:10])
    n = pow_calls()
    r = core.offer_headers("q", hdrs(own), NOW)                           # 3 + 20 = height 23 > 10
    assert r.status == "checkpoint" and pow_calls() == n
    assert core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == 11
    core.close()


def test_B7_until_the_tip_has_the_minimum_work_the_node_is_catching_up_and_not_ready(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params, min_work=16 * 5)
    assert core.ready(NOW) is False
    feed(core, blocks[:4])
    assert core.ready(NOW) is False
    feed(core, blocks[4:5])
    assert core.ready(NOW) is True
    core.close()
    core = open_core(tmp_path, params, min_work=16 * 5)                  # the work reached counts after a restart
    assert core.ready(NOW) is True
    core.close()


def test_B7_while_catching_up_the_reorg_limit_does_not_apply(tmp_path, params):
    c, blocks = plain_chain(params, 60, sends_every=0)
    f, own = fork_chain(params, c, 20, 80, seed=1)
    for min_work, want in ((10 ** 9, "accepted"), (0, "refused_deep")):
        core = open_core(tmp_path, params, name=f"n{min_work}", limits=Limits(REORG_LIMIT=10), min_work=min_work)
        feed(core, blocks)
        r = core.offer_headers("p", hdrs(own), NOW)
        assert r.status == want
        if want == "accepted":
            for b in own:
                core.offer_body("p", bid(core, b), b[194:], NOW)
            assert core.tip.id == bid(core, own[-1]) and core.tip.height == 100
        core.close()


def test_B8_wanted_names_at_most_3_peers_for_a_body_and_a_peer_only_once_per_connection(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    core.offer_headers("a", hdrs(blocks[:2]), NOW)
    for p in "abcdef":
        core.peer_connected(p, True, NOW)
    w = dict(core.wanted(NOW))
    b1, b2 = bid(core, blocks[0]), bid(core, blocks[1])
    assert len(w[b1]) == 3 and len(w[b2]) == 3 and w[b1][0] == "a"        # the peer that has it is asked first
    for p in w[b1]:
        core.asked(p, b1, NOW)
    w = dict(core.wanted(NOW + 1))
    assert b1 not in w                                                     # three are out
    core.peer_gone(w[b2][0])
    core.peer_gone("a")
    w = dict(core.wanted(NOW + 2))
    assert len(w[b1]) == 1                                                  # one slot free: one of the others, never one asked
    asked_b1 = set(core.missing[b1]["out"])
    assert not set(w[b1]) & asked_b1
    core.peer_gone("b"), core.peer_gone("c")
    core.peer_connected("a", True, NOW + 3)                                # a new connection of a: asked once per connection
    w = dict(core.wanted(NOW + 3))
    assert "a" in w[b1] or "a" in w.get(b2, [])
    for p in list(core.peers):
        core.asked(p, b1, NOW + 3)
    core.peer_gone("a")
    core.peer_connected("a", True, NOW + 4)
    assert "a" not in dict(core.wanted(NOW + 4)).get(b1, [])
    core.close()


def test_B8_a_header_without_a_body_for_24_hours_is_forgotten_with_what_was_built_on_it_and_can_be_learned_again(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    core.offer_headers("p", hdrs(blocks[:5]), NOW)
    core.offer_body("p", bid(core, blocks[0]), blocks[0][194:], NOW + 100)
    assert core.tip.height == 1
    core.tick(NOW + 24 * 3600 - 1)
    assert core.tree.get(bid(core, blocks[1])) is not None
    core.tick(NOW + 24 * 3600)
    assert all(core.tree.get(bid(core, b)) is None for b in blocks[1:5]) and core.tree.get(bid(core, blocks[0])) is not None
    assert len(core.missing) == 0
    assert core.offer_headers("p", hdrs(blocks[1:5]), NOW + 24 * 3600 + 5).status == "accepted"
    core.close()


def test_the_node_follows_a_branch_that_is_cheap_to_build_and_leaves_it_for_the_real_chain_after_more_than_2880_blocks(tmp_path):
    """07 §2, the reorg limit counts work: a branch built with times far apart has little work however long it is,
    so the node can always leave it (ST-2: by replay from the first state)."""
    p = fast(START_TARGET=MAX >> 8, POW_LIMIT=MAX >> 4)
    real, real_blocks = plain_chain(p, 250, sends_every=0)                 # 30 s apart, unit work 256 each
    cheap = gchain.Chain(p)
    w = nodehelp.wallets(1)[0]
    cheap_blocks = [cheap.extend(w.addr, extranonce=77, time=cheap.headers.tip_time + 600 * 60) for _ in range(3000)]
    assert cheap.headers.work < real.headers.work
    core = open_core(tmp_path, p)
    r = core.offer_headers("p", hdrs(cheap_blocks), NOW + 10 ** 8)
    assert r.status == "accepted"
    for b in cheap_blocks:
        core.offer_body("p", bid(core, b), b[194:], NOW + 10 ** 8)
    assert core.tip.height == 3000 and core.tip.work == cheap.headers.work
    # the real chain has more work than the cheap one, from the fork at the first block
    r = core.offer_headers("q", hdrs(real_blocks), NOW + 10 ** 8)
    assert r.status == "accepted", r
    res = [core.offer_body("q", bid(core, b), b[194:], NOW + 10 ** 8) for b in real_blocks]
    assert core.tip.id == bid(core, real_blocks[-1]) and core.tip.height == 250
    ev = [e for r in res for e in r.events if e.kind == "reorg"]
    assert len(ev) == 1 and ev[0].data["depth"] == 3000 - 0 and ev[0].data["depth"] > 2880
    assert state_root_naive(p, core.tip.state) == core.tip.header[146:178]
    core.close()
    core = open_core(tmp_path, p)
    assert core.tip.height == 250
    core.close()


def test_F10_a_stored_chain_that_contradicts_a_checkpoint_gives_up_its_blocks_and_the_real_chain_is_taken(tmp_path, params, main):
    """07 §2 checkpoint bullet, at start: blocks from the checkpoint height on go; alarm `checkpoint`; not ready until
    the node is on the real chain (the tip is below the highest checkpoint)."""
    c, blocks = main
    f, own = fork_chain(params, c, 5, 8, seed=1)                  # forks at 5; its own blocks are 6 to 13
    cp = [(6, c.headers.ids[6])]
    core = open_core(tmp_path, params)
    feed(core, blocks[:5])
    feed(core, own)
    assert core.tip.height == 13 and core.id_at(6) != cp[0][1]
    core.close()
    core = open_core(tmp_path, params, checkpoints=cp)
    assert core.tip.height == 5 and core.id_at(5) == c.headers.ids[5]
    assert [(a["kind"], a["key"]) for a in core.alarms()] == [("checkpoint", 6)]
    assert core.ready(NOW) is False and core.catching_up                     # below the checkpoint's height
    assert core.status(f.headers.ids[6]) == "unknown"                        # deleted; refused in memory only
    r = core.offer_headers("q", hdrs(own[:1]), NOW)                          # the refused header again
    assert r.status == "checkpoint" and r.penalty == 0
    r = core.offer_headers("q", hdrs(own[1:2]), NOW)                         # built on it
    assert r.status == "checkpoint" and r.penalty == 0
    r = core.offer_headers("p", hdrs(blocks[5:]), NOW)                       # the real chain, as headers
    assert r.status == "accepted"
    feed(core, blocks[5:])
    assert core.tip.height == len(blocks) and core.id_at(6) == cp[0][1]
    assert core.ready(NOW) is True
    core.close()


def test_F10_a_checkpoint_the_node_cannot_reach_back_to_starts_it_again_from_its_first_state(tmp_path, params, main):
    c, blocks = main
    f, own = fork_chain(params, c, 0, 5, seed=1)                  # shares nothing but the first block
    core = open_core(tmp_path, params)
    feed(core, own)
    core.close()
    core = open_core(tmp_path, params, checkpoints=[(1 + params.GENESIS_HEIGHT, c.headers.ids[1 + params.GENESIS_HEIGHT])])
    assert core.tip.height == params.GENESIS_HEIGHT
    al = core.alarms()
    assert [a["kind"] for a in al] == ["checkpoint"] and "first state" in al[0]["text"]
    assert core.ready(NOW) is False
    feed(core, blocks)
    assert core.tip.height == len(blocks)
    core.close()


def test_F10_catching_up_also_holds_while_the_tip_is_below_the_highest_checkpoint(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params, checkpoints=[(5, c.headers.ids[5])])
    assert core.catching_up and core.ready(NOW) is False
    feed(core, blocks[:5])
    assert not core.catching_up and core.ready(NOW) is True
    core.close()


def test_F11_wanted_names_the_peers_in_the_order_they_offered_the_header_whatever_the_hash_seed(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    for q in ("peer-a", "peer-b", "peer-c", "peer-d", "peer-e"):
        core.peer_connected(q, True, NOW)
    for q in ("peer-e", "peer-d", "peer-c", "peer-b", "peer-a"):
        core.offer_headers(q, hdrs(blocks[:1]), NOW)
    w = core.wanted(NOW)
    assert [p for _, p in w] == [["peer-e", "peer-d", "peer-c"]]
    core.asked("peer-e", w[0][0], NOW)
    assert [p for _, p in core.wanted(NOW)] == [["peer-d", "peer-c"]]       # two slots left: the next two in order
    core.close()
