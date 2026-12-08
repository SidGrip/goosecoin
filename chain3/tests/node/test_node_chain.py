"""Brief V (verdicts) and B (the best chain): 07 §2 and §5."""
import pytest

from goose3 import chain as gchain

import nodehelp
from nodehelp import NOW, feed, fork_chain, open_core, plain_chain
from goosenode import Limits, lib
from helpers import fast


@pytest.fixture(scope="module")
def params():
    return fast()


@pytest.fixture(scope="module")
def main(params):
    return plain_chain(params, 60, sends_every=0)


@pytest.fixture()
def pow_calls():
    lib.POW_CALLS[0] = 0
    return lambda: lib.POW_CALLS[0]


def hdrs(blocks):
    return [b[:194] for b in blocks]


def bid(core, block):
    return core._bid(block[:194])


def bad_pow_header(params, block):
    """The header of `block` with a nonce that does not meet the target."""
    from goose3 import codec
    from goose3.pow import meets_target, pow_hash
    h = codec.decode_header(block[:194])
    n = h.nonce + 1
    while True:
        h2 = h.with_(nonce=n)
        if not meets_target(pow_hash(params, h2.encode(), h2.height), h2.target):
            return h2.encode()
        n += 1


# ------------------------------------------------------------------------------------------------ V-1, V-2

def test_V1_a_header_is_stored_with_its_verdict_and_a_body_for_it_costs_no_second_proof_of_work(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    r = core.offer_headers("p", hdrs(blocks[:3]), NOW)
    assert r.status == "accepted" and r.relay and pow_calls() == 3
    assert core.status(bid(core, blocks[0])) == "header"
    n = pow_calls()
    # offering the same headers again checks nothing
    assert core.offer_headers("p", hdrs(blocks[:3]), NOW).status == "known" and pow_calls() == n
    for b in blocks[:3]:
        r = core.offer_body("p", bid(core, b), b[194:], NOW)
        assert r.status == "accepted", r
    assert pow_calls() == n                                           # 02 §4 only (LIB-Q1: the library's own recheck is not counted)
    assert core.tip.height == 3
    core.close()


def test_V1_a_block_that_is_known_is_not_checked_again(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:3])
    n = pow_calls()
    r = core.offer_block("p", blocks[2], NOW)
    assert r.status == "known" and r.penalty == 0 and pow_calls() == n
    core.close()


def test_V2_a_wrong_body_is_dropped_costs_points_and_says_nothing_about_the_block(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    core.offer_headers("p", hdrs(blocks[:1]), NOW)
    b1 = bid(core, blocks[0])
    good = blocks[0][194:]
    for bad in (good[:-1], good + b"\x00", b"", bytes([good[0] ^ 1]) + good[1:], good[:-3] + bytes([good[-3] ^ 1]) + good[-2:]):
        r = core.offer_body("evil", b1, bad, NOW)
        assert r.status == "wrong_body" and r.penalty > 0 and r.code in ("E_BODY", "E_BODY_ROOT"), (r, bad)
        assert core.status(b1) == "header" and not core.store.has_body(b1)
    r = core.offer_body("evil", b1, b"\x00" * (core.params.MAX_BODY_BYTES + 1), NOW)
    assert r.status == "wrong_body" and r.code == "E_BODY_SIZE"
    r = core.offer_body("good", b1, good, NOW)
    assert r.status == "accepted" and core.tip.id == b1
    core.close()


def test_V2_a_wrong_body_in_a_whole_block_is_dropped_and_the_real_block_is_accepted_afterwards(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    bad = blocks[0][:194] + blocks[0][194:-1] + b"\x07"
    r = core.offer_block("evil", bad, NOW)
    assert r.status == "wrong_body" and r.penalty > 0 and r.id is not None
    assert core.status(r.id) == "header"
    assert core.offer_block("good", blocks[0], NOW).status == "accepted"
    core.close()


# ------------------------------------------------------------------------------------------------ V-3

def invalid_chain(params, upto, base=None):
    """A chain of `upto` good blocks, then a block with a rule broken by its content (a send from an address
    with nothing, E_TX_FUNDS), and a child of that block."""
    c, blocks = plain_chain(params, upto, sends_every=0)
    w = nodehelp.wallets(4)[0]
    poor = gchain.Wallet.from_int(777)
    from goose3.codec import Send
    tx = Send(poor.addr, w.addr, 1, params.MIN_FEE, 0, poor.pk, bytes(2420))
    bad = c.build(w.addr, txs=[tx], allow_invalid=True, state_root_=bytes(32))
    from goose3 import codec
    hdr = codec.decode_header(bad[:194])
    c2 = gchain.Chain(params, state=c.state, headers=c.headers.copy())
    c2.headers.append_header(hdr, codec.block_id(params, bad[:194]))
    child = c2.build(w.addr, allow_invalid=True, state_root_=bytes(32))
    return c, blocks, bad, child


def test_V3_an_invalid_block_is_remembered_for_good_and_what_is_built_on_it_is_e_parent(tmp_path, params):
    c, blocks, bad, child = invalid_chain(params, 5)
    core = open_core(tmp_path, params)
    feed(core, blocks)
    r = core.offer_block("p", bad, NOW)
    assert r.status == "invalid_block" and r.code == "E_TX_FUNDS" and r.penalty > 0
    bid_bad = r.id
    assert core.status(bid_bad) == "invalid" and core.tip.height == 5
    r = core.offer_block("p", child, NOW)
    assert r.status == "invalid_header" and r.code == "E_PARENT"
    # the same block again costs no check and is the same verdict
    r = core.offer_block("q", bad, NOW)
    assert r.status == "invalid_known" and r.code == "E_TX_FUNDS"
    core.close()
    core = open_core(tmp_path, params)                               # remembered in the store
    assert core.status(bid_bad) == "invalid"
    assert core.offer_block("p", bad, NOW).status == "invalid_known"
    core.close()


def test_V3_headers_stored_before_their_parent_turned_out_invalid_become_e_parent_for_good(tmp_path, params):
    c, blocks, bad, child = invalid_chain(params, 5)
    core = open_core(tmp_path, params)
    feed(core, blocks)
    assert core.offer_headers("p", [bad[:194], child[:194]], NOW).status == "accepted"
    cid = bid(core, child)
    r = core.offer_body("p", bid(core, bad), bad[194:], NOW)
    assert r.status == "invalid_block"
    assert core.status(cid) == "invalid" and core.tree.get(cid).code == "E_PARENT"
    assert core.offer_body("p", cid, child[194:], NOW).status == "invalid_known"
    assert cid not in core.missing
    core.close()


# ------------------------------------------------------------------------------------------------ V-4, V-5

def test_V4_a_header_that_fails_02_2_is_not_stored_and_costs_no_proof_of_work(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:2])
    n = pow_calls()
    from goose3 import codec
    h = codec.decode_header(blocks[2][:194])
    for name, kw, code in (("height", dict(height=h.height + 1), "E_HEIGHT"), ("time", dict(time=c.headers.times[2]), "E_TIME"),
                           ("target", dict(target=(h.target_int // 2).to_bytes(32, "big")), "E_TARGET"),
                           ("miner", dict(miner=bytes(32)), "E_MINER"), ("version", dict(version=7), "E_VERSION")):
        hb = h.with_(**kw).encode()
        r = core.offer_headers("p", [hb], NOW)
        assert r.status == "invalid_header" and r.code == code and r.penalty == (0 if code == "E_VERSION" else 100), (name, r)
        assert core.tree.get(core._bid(hb)) is None
        if name != "version":
            assert pow_calls() == n
    # (a header that fails only 2.5 and would add work is probed for the alarm of 07 §5: that is B-9, tested apart)
    assert core.offer_headers("p", [b"\x00" * 100], NOW).status == "not_a_block"
    core.close()


def test_V4_a_header_that_fails_the_proof_of_work_is_remembered_so_that_it_costs_no_second_check(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:2])
    hb = bad_pow_header(params, blocks[2])
    n = pow_calls()
    r = core.offer_headers("p", [hb], NOW)
    assert r.status == "invalid_header" and r.code == "E_POW" and r.penalty > 0 and pow_calls() == n + 1
    assert core.tree.get(core._bid(hb)) is None
    r = core.offer_headers("q", [hb], NOW)
    assert r.code == "E_POW" and pow_calls() == n + 1               # remembered
    assert core.offer_block("q", hb + blocks[2][194:], NOW).code == "E_POW" and pow_calls() == n + 1
    core.close()


def test_V4_the_list_of_remembered_bad_headers_is_bounded_and_forgets_the_oldest_first(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params, limits=Limits(BAD_HEADERS=10))
    feed(core, blocks[:2])
    from goose3 import codec
    h = codec.decode_header(bad_pow_header(params, blocks[2]))
    made = []
    for i in range(25):
        h2 = h.with_(extranonce=i)
        from goose3.pow import meets_target, pow_hash
        n = 0
        while meets_target(pow_hash(params, h2.with_(nonce=n).encode(), h2.height), h2.target):
            n += 1
        hb = h2.with_(nonce=n).encode()
        made.append(hb)
        core.offer_headers("p", [hb], NOW)
    assert len(core.bad) == 10
    n = pow_calls()
    core.offer_headers("p", [made[-1]], NOW)
    assert pow_calls() == n                                      # still remembered
    core.offer_headers("p", [made[0]], NOW)
    assert pow_calls() == n + 1                                  # forgotten, checked again
    core.close()


def test_V5_cheap_first_never_a_proof_of_work_for_a_header_whose_parent_is_unknown(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    r = core.offer_headers("p", hdrs(blocks[5:9]), NOW)
    assert r.status == "unknown_parent" and pow_calls() == 0
    assert r.want[0] == c.headers.ids[5]
    r = core.offer_block("p", blocks[7], NOW)
    assert r.status == "unknown_parent" and pow_calls() == 0
    assert core.offer_headers("p", [b"\xff" * 194], NOW).status == "invalid_header"      # 2.2 fails: still no work
    assert pow_calls() == 0
    core.close()


# ------------------------------------------------------------------------------------------------ V-6

def test_V6_headers_with_an_unknown_parent_are_kept_8_per_peer_64_in_all_the_longest_waiting_goes_first(tmp_path, params, main, pow_calls):
    c, blocks = main
    core = open_core(tmp_path, params)
    # 60 made-up headers whose parents are all unknown (one block's header with other extranonces)
    from goose3 import codec
    base = codec.decode_header(blocks[10][:194])
    made = [base.with_(extranonce=i).encode() for i in range(200)]
    for i in range(12):
        core.offer_headers("a", [made[i]], NOW)
    assert core.orphans.count["a"] == 8
    kept = [core._bid(made[i]) for i in range(4, 12)]
    assert list(core.orphans.entries) == kept                    # the peer's oldest went first
    for pnum in range(10):
        for j in range(8):
            core.offer_headers(f"p{pnum}", [made[20 + pnum * 8 + j]], NOW)
    assert len(core.orphans) == 64
    assert core._bid(made[4]) not in core.orphans                # the one that waited longest is gone
    assert pow_calls() == 0
    core.close()


def test_V6_when_the_parent_becomes_known_the_header_takes_the_normal_path(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    r = core.offer_headers("p", hdrs(blocks[1:4]), NOW)
    assert r.status == "unknown_parent" and len(core.orphans) == 3
    core.offer_headers("p", hdrs(blocks[:1]), NOW)
    assert len(core.orphans) == 0
    for b in blocks[:4]:
        assert core.status(bid(core, b)) == "header"
    assert not core.store.has_body(bid(core, blocks[1]))         # no body is kept for it
    core.close()


def test_V6_a_block_with_an_unknown_parent_keeps_its_header_and_no_body(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    r = core.offer_block("p", blocks[3], NOW)
    assert r.status == "unknown_parent" and bid(core, blocks[3]) in core.orphans
    assert core.store.q("SELECT COUNT(*) FROM bodies").fetchone()[0] == 0
    core.close()


# ------------------------------------------------------------------------------------------------ V-7

def test_V7_a_lone_header_that_builds_on_a_stored_branch_is_a_sequence_of_one_and_is_checked_whatever_its_epoch(tmp_path, pow_calls):
    """07 §5 (changed in f049cb0): a header on a stored block that is not the tip takes the path of a sequence of one, so the
    exception for side sequences applies to it: its proof of work is computed at once, in whatever epoch."""
    eb = 2881
    p = fast(EPOCH_BLOCKS=eb)
    c, blocks = plain_chain(p, 2 * eb, sends_every=0, chain=None)
    core = open_core(tmp_path, p)
    for lo, hi in ((0, 3000), (3000, 2 * eb - 1)):                         # heights 1 .. 2eb-1: epochs 0 and 1, at most 3,000 a batch
        r = core.offer_headers("p", hdrs(blocks[lo:hi]), NOW)
        assert r.status == "accepted"
    n = pow_calls()
    far = blocks[2 * eb - 1]                                           # height 2eb: epoch 2 = e + 2
    r = core.offer_headers("p", hdrs([far]), NOW)
    assert r.status == "accepted" and pow_calls() == n + 1 and core.tree.get(bid(core, far)) is not None
    core.close()


def test_V7_the_rule_does_not_apply_to_a_side_sequence_that_passed_steps_1_to_3(tmp_path):
    eb = 2881
    p = fast(EPOCH_BLOCKS=eb)
    c, blocks = plain_chain(p, 40, sends_every=0)
    core = open_core(tmp_path, p)
    feed(core, blocks[:5])
    # a long branch from genesis whose headers are of epochs 0..2 while the tip is in epoch 0
    f, own = fork_chain(p, c, 0, 2 * eb + 50, seed=3)
    lib.POW_CALLS[0] = 0
    for lo, hi in ((0, 3000), (3000, len(own))):                           # at most 3,000 a batch
        r = core.offer_headers("p", hdrs(own[lo:hi]), NOW)
        assert r.status == "accepted"
    assert lib.POW_CALLS[0] == len(own)
    core.close()


# ------------------------------------------------------------------------------------------------ B-9

def _newer_chain(n=8):
    p2 = fast(VERSION_SCHEDULE=((0, 1), (5, 2)))                    # no hash covers the schedule: the same CHAIN_ID
    return p2, plain_chain(p2, n, sends_every=0)


def test_B9_headers_that_fail_only_the_version_and_would_have_more_work_raise_the_alarm(tmp_path, params, pow_calls):
    p2, (c2, blocks) = _newer_chain()
    assert p2.CHAIN_ID == params.CHAIN_ID
    core = open_core(tmp_path, params)
    feed(core, blocks[:4])
    assert core.ready(NOW)
    r = core.offer_headers("p", hdrs(blocks[4:5]), NOW)
    assert r.status == "invalid_header" and r.code == "E_VERSION" and r.penalty == 0
    assert [a["kind"] for a in core.alarms()] == ["version"] and core.version_state() == "listed"
    assert core.ready(NOW) is True                     # fix round 2026-12-01: one block ahead does not stop building
    assert any(e.kind == "alarm" for e in r.events)
    core.clear_alarm("version")
    assert core.ready(NOW) is True and core.alarms() == []
    # remembered: the same header costs no second proof of work, and the alarm does not come back by itself
    n = pow_calls()
    core.offer_headers("p", hdrs(blocks[4:5]), NOW)
    assert pow_calls() == n and core.ready(NOW) is True and core.alarms() == []
    core.close()


def test_B9_a_side_sequence_of_a_newer_version_with_more_work_raises_the_alarm_and_one_with_less_does_not(tmp_path, params):
    p2, (c2, blocks) = _newer_chain(10)
    core = open_core(tmp_path, params)
    plain, pb = plain_chain(params, 8, sends_every=0)
    feed(core, pb)                                              # tip at 8, other miners
    f, own = fork_chain(p2, c2, 3, 3, seed=2)                   # 3 shared + 3 = height 6 of version 2 from height 5: less work
    r = core.offer_headers("p", hdrs(own), NOW)
    assert r.status == "invalid_header" and r.code == "E_VERSION" and core.alarms() == []
    f, own = fork_chain(p2, c2, 3, 8, seed=2)                   # height 11: more work than 8
    r = core.offer_headers("p", hdrs(own), NOW)
    assert r.code == "E_VERSION" and [a["kind"] for a in core.alarms()] == ["version"]
    core.close()
