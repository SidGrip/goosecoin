"""What the review of the library's additions for the node found unguarded (REVIEW-LOG, work package 1.2b): the
bytes check_pow hashes, the epoch it takes the RandomX key from, sig_checked, the one-time change S' of 01 §9 in an
offer, send_cost at the edge, and a template whose version is wrong or whose Body was changed after its root."""
import os
import sys

import pytest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "chain3"))

from goose3 import block, codec, offer, validity                                   # noqa: E402
from goose3 import pow as gpow                                                    # noqa: E402
from goose3.chain import Chain, admin_wallet, make_snapshot, oracle_keys               # noqa: E402
from goose3.codec import Header                                                   # noqa: E402
from goose3.errors import BlockError, CodecError                                  # noqa: E402
from goose3.params import get_params, params_for_test                                              # noqa: E402
from goose3.state import SciState, State, View, state_root                       # noqa: E402
from vecgen import nets as N                                                      # noqa: E402
from vecgen.scn import Scn                                                        # noqa: E402
from vecgen.writer import Writer                                                  # noqa: E402


def _code(fn):
    try:
        fn()
        return "accept"
    except BlockError as e:
        return e.code


@pytest.fixture(scope="module")
def deep():
    return Scn(Writer(), N.build_all()["deep"], "review-deep")


# ---------------------------------------------------------------- check_pow

def test_check_pow_hashes_the_header_it_is_given_and_no_other_bytes():
    p = params_for_test(START_TARGET=(1 << 256) - 1 >> 6, POW_LIMIT=(1 << 256) - 1 >> 6, MIN_ACCOUNTS=1)
    ch = Chain(p)
    miner = bytes([0xAA]) * 32
    blk = ch.build(miner)
    hdr, _ = block.decode_block(p, blk)
    hb = blk[:codec.HEADER_LEN]
    validity.check_pow(p, hdr, hb)
    validity.check_pow(p, hdr)
    with pytest.raises(ValueError):
        validity.check_pow(p, hdr, blk)                     # the whole block is not the header
    # a header without work: no nonce below 64 that meets the target is kept
    lazy = next(h for h in (hdr.with_(nonce=n) for n in range(64))
                if not gpow.meets_target(gpow.pow_hash(p, h.encode(), h.height), h.target))
    assert _code(lambda: validity.check_pow(p, lazy)) == "E_POW"
    assert _code(lambda: validity.check_pow(p, lazy, lazy.encode())) == "E_POW"
    with pytest.raises(ValueError):
        validity.check_pow(p, lazy, hb)                     # the work of another header does not count


def test_check_pow_takes_the_randomx_key_of_the_headers_own_height():
    """At the last height of an epoch and at the first of the next (04 §1), with headers that meet their target under
    one epoch's key and miss it under the neighbour's."""
    p = get_params("goosecoin-3-rehearsal")
    E = p.EPOCH_BLOCKS
    half = ((1 << 255) - 1).to_bytes(32, "big")
    for height, other in ((E - 1, E), (E, E - 1), (2 * E - 1, 2 * E)):
        base = Header(version=1, height=height, prev=bytes(32), time=1, target=half, miner=bytes(32),
                      body_root=bytes(32), state_root=bytes(32), extranonce=0)
        seen = set()
        for n in range(200):
            h = base.with_(nonce=n)
            hb = h.encode()
            right = gpow.meets_target(gpow.randomx_hash(gpow.epoch_key(p, height), hb), half)
            wrong = gpow.meets_target(gpow.randomx_hash(gpow.epoch_key(p, other), hb), half)
            if right == wrong or right in seen:
                continue
            seen.add(right)
            assert _code(lambda: validity.check_pow(p, h, hb)) == ("accept" if right else "E_POW"), (height, n)
            if len(seen) == 2:
                break
        assert seen == {True, False}, height


# ---------------------------------------------------------------- sig_checked

def test_sig_checked_leaves_out_the_signature_check_of_every_type_and_nothing_else(deep):
    S, p, T = deep, deep.p, admin_wallet()
    st, h = S.state, S.height

    def broken(tx):
        tx.sig = bytes(len(tx.sig))
        tx._raw = None
        return tx.encode()

    send = broken(S.W[5].send(p, bytes([0x77]) * 32, 1000, p.MIN_FEE, nonce=st.get(S.W[5].addr).nonce))
    oset = broken(T.oracle_set(p, st.admin_nonce, 2, [pk for pk, _ in oracle_keys(p)]))
    for raw, code in ((send, "E_TX_SIG"), (oset, "E_ADMIN_SIG")):
        assert _code(lambda: offer.check_tx(p, st, h, raw)) == code
        assert _code(lambda: offer.check_tx(p, st, h, raw, sig_checked=True)) == "accept"
    # everything but the signature is still checked: a wrong admin nonce, a send without funds
    late = broken(T.admin_entry(p, st.admin_nonce + 1))
    assert _code(lambda: offer.check_tx(p, st, h, late, sig_checked=True)) == "E_ADMIN_NONCE"
    poor = broken(S.W[5].send(p, bytes([0x77]) * 32, p.MAX_SUPPLY, p.MIN_FEE, nonce=st.get(S.W[5].addr).nonce))
    assert _code(lambda: offer.check_tx(p, st, h, poor, sig_checked=True)) == "E_TX_FUNDS"


# ---------------------------------------------------------------- S' of 01 §9

def _reset_last_export(state):
    sci = state.sci
    new = SciState(sci.oracles, sci.next_oracles, 0, [sci.users[u] for u in sci.sorted_ids], sci.pile)
    return State.from_accounts(dict(state.accounts), mined=state.mined, admin_nonce=state.admin_nonce, sci=new)


def _next_admin_nonce(state):
    s = State.from_accounts(dict(state.accounts), mined=state.mined, admin_nonce=state.admin_nonce + 1, sci=state.sci)
    return s


def test_an_offered_snapshot_reads_the_state_after_the_one_time_change():
    p = params_for_test(VERSION_SCHEDULE=((0, 1), (3, 2)), STATE_CHANGES=((2, _reset_last_export),), **N.SHORT)
    a9 = bytes([0x49]) + bytes([9]) * 31
    st = N.first_state(p, N.oracle_set("public3"), {a9: N.acc(5)}, (), 0, last_export=1 << 40)
    ch = Chain(p, st)
    ch.extend(bytes([0xAA]) * 32)
    tm = ch.headers.tip_time
    snap = make_snapshot(p, tm, ch.height, [(1, a9, 0)], keys=oracle_keys(p)).encode()
    # tip 1: the next block is height 2, still version 1, and last_export is far ahead
    assert _code(lambda: offer.check_snapshot(p, ch.state, ch.height, tm, snap)) == "E_SNAP_TIME"
    ch.extend(bytes([0xAA]) * 32)
    tm = ch.headers.tip_time
    snap = make_snapshot(p, tm, ch.height, [(1, a9, 0)], keys=oracle_keys(p)).encode()
    # tip 2: the next block is the first of version 2 and reads S', where last_export is 0
    assert ch.state.sci.last_export == 1 << 40
    assert _code(lambda: offer.check_snapshot(p, ch.state, ch.height, tm, snap)) == "accept"
    blk = ch.build(bytes([0xAA]) * 32, snapshots=[codec.frame_body(
        p, 2, b"\x00" * 4 + b"\x01" + (1).to_bytes(4, "little") + snap + b"\x00" * 4).snapshots[0]])
    ch.accept(blk)                                          # and a block with it is valid


def test_an_offered_transaction_reads_the_state_after_the_one_time_change():
    p = params_for_test(VERSION_SCHEDULE=((0, 1), (2, 2)), STATE_CHANGES=((2, _next_admin_nonce),), **N.SHORT)
    T = admin_wallet()
    st = N.first_state(p, N.oracle_set("public3"), {bytes([0x61]) * 32: N.acc(5)}, (), 0)
    ch = Chain(p, st)
    ch.extend(bytes([0xAA]) * 32)
    assert ch.height == 1 and ch.state.admin_nonce == 0
    raw = T.admin_entry(p, 1).encode()                                     # n = 1: right only in S'
    assert _code(lambda: offer.check_tx(p, ch.state, 1, raw)) == "accept"
    # a caller that gives a view answers for where it started
    assert _code(lambda: offer.check_tx(p, ch.state, 1, raw, view=View(ch.state))) == "E_ADMIN_NONCE"
    assert _code(lambda: offer.check_tx(p, ch.state, 1, raw, view=View(_next_admin_nonce(ch.state)))) == "accept"


# ---------------------------------------------------------------- send_cost

def test_send_cost_at_the_edge_is_what_a_block_decides(deep):
    S, p = deep, deep.p
    st, h = S.state, S.height
    w0 = S.W[0]
    acc = st.get(w0.addr)
    fee = p.MIN_FEE
    lo = acc.balance - fee                                  # the largest send: the whole balance (03 §3.1)
    assert lo > 0
    total, enough = offer.send_cost(p, st, w0.addr, lo, fee)
    assert enough and total == lo + fee == acc.balance
    total1, enough1 = offer.send_cost(p, st, w0.addr, lo + 1, fee)
    assert not enough1 and total1 == acc.balance + 1
    # the fee is part of what must be covered
    assert offer.send_cost(p, st, w0.addr, lo, fee + 1) == (acc.balance + 1, False)
    # and the two verdicts are the ones a send gets
    to = bytes([0x77]) * 32
    assert _code(lambda: offer.check_tx(p, st, h, w0.send(p, to, lo, fee, nonce=acc.nonce).encode())) == "accept"
    assert _code(lambda: offer.check_tx(p, st, h, w0.send(p, to, lo + 1, fee, nonce=acc.nonce).encode())) == "E_TX_FUNDS"
    # a view is read as it is: after the first send nothing is left for a second of the same size
    view = View(st)
    offer.check_tx(p, st, h, w0.send(p, to, lo, fee, nonce=acc.nonce).encode(), view=view)
    assert offer.send_cost(p, view, w0.addr, lo, fee)[1] is False


# ---------------------------------------------------------------- template_state

def _template(S, body, **patch):
    hd = S.chain.headers
    kw = dict(version=S.p.version_at(hd.tip_height + 1), height=hd.tip_height + 1, prev=hd.tip_id, time=hd.tip_time + 1,
              target=hd.next_target().to_bytes(32, "big"), miner=S.miner, body_root=codec.body_root(S.p, body),
              state_root=bytes(32), extranonce=0)
    kw.update(patch)
    return Header(**kw)


def test_a_template_with_the_wrong_version_is_refused(deep):
    S = deep
    body = codec.Body([], [], [])
    block.template_state(S.p, S.state, S.chain.headers, _template(S, body), body)
    wrong = _template(S, body, version=S.p.version_at(S.height + 1) + 1)
    assert _code(lambda: block.template_state(S.p, S.state, S.chain.headers, wrong, body)) == "E_VERSION"


def test_a_body_changed_after_its_root_was_taken_is_refused_not_applied_in_part(deep):
    S, p = deep, deep.p
    body = codec.Body([], [], [])
    hdr = _template(S, body)                                # the root of the empty body; the Body keeps its bytes
    w5 = S.W[5]
    body.txs.append(w5.send(p, bytes([0x77]) * 32, 1000, p.MIN_FEE, nonce=S.state.get(w5.addr).nonce))
    assert _code(lambda: block.template_state(p, S.state, S.chain.headers, hdr, body)) == "E_BODY_ROOT"
    fresh = codec.Body([], [], list(body.txs))
    ns = block.template_state(p, S.state, S.chain.headers, _template(S, fresh), fresh)
    assert ns.get(w5.addr).nonce == S.state.get(w5.addr).nonce + 1


# ---------------------------------------------------------------- decode_tx, decode_snapshot, next_state

def test_decode_gives_the_entry_and_checks_no_rule(deep):
    S, p = deep, deep.p
    st, h = S.state, S.height
    w5 = S.W[5]
    tx = w5.send(p, bytes([0x77]) * 32, p.MAX_SUPPLY, p.MIN_FEE, nonce=st.get(w5.addr).nonce + 7)
    tx.sig = bytes(len(tx.sig))
    tx._raw = None
    raw = tx.encode()
    got = offer.decode_tx(p, h, raw)                         # no funds, a wrong nonce, no signature: still this entry
    assert got.encode() == raw and got.amount == p.MAX_SUPPLY
    assert _code(lambda: offer.check_tx(p, st, h, raw)) != "accept"
    for bad in (b"", raw[:-1], raw + b"\x00", raw + raw):
        with pytest.raises(CodecError):
            offer.decode_tx(p, h, bad)
    with pytest.raises(CodecError):
        offer.decode_snapshot(p, h, raw)                    # a transaction is no snapshot
    tm = S.chain.headers.tip_time
    snap = make_snapshot(p, tm, h, [], keys=oracle_keys(p)).encode()
    assert offer.decode_snapshot(p, h, snap).encode() == snap
    with pytest.raises(CodecError):
        offer.decode_tx(p, h, snap)


def test_next_state_is_the_state_the_next_block_reads():
    p = params_for_test(VERSION_SCHEDULE=((0, 1), (2, 2)), STATE_CHANGES=((2, _next_admin_nonce),), **N.SHORT)
    st = N.first_state(p, N.oracle_set("public3"), {bytes([0x61]) * 32: N.acc(5)}, (), 0)
    assert offer.next_state(p, st, 0) is st                 # the block of height 1 changes nothing first
    assert offer.next_state(p, st, 2) is st
    s1 = offer.next_state(p, st, 1)                         # the block of height 2 is the first of version 2
    assert s1.admin_nonce == st.admin_nonce + 1 and st.admin_nonce == 0
    T = admin_wallet()
    raw = T.admin_entry(p, 1).encode()
    assert _code(lambda: offer.check_tx(p, st, 1, raw, view=View(offer.next_state(p, st, 1)))) == "accept"


# ---------------------------------------------------------------- pow_checked (07 §5: the work is computed once)

def test_pow_checked_leaves_out_the_proof_of_work_and_nothing_else(monkeypatch):
    p = params_for_test(START_TARGET=(1 << 256) - 1 >> 6, POW_LIMIT=(1 << 256) - 1 >> 6, MIN_ACCOUNTS=1)
    ch = Chain(p)
    miner = bytes([0xAA]) * 32
    blk = ch.build(miner)
    hdr, _ = block.decode_block(p, blk)
    calls = []
    real = validity.pow_hash
    monkeypatch.setattr(validity, "pow_hash", lambda *a: calls.append(1) or real(*a))
    want = block.apply_block_ex(p, ch.state, ch.headers, blk)
    assert len(calls) == 1
    got = block.apply_block_ex(p, ch.state, ch.headers, blk, pow_checked=True)
    assert len(calls) == 1                                   # no second hash
    assert state_root(p, got[0]) == state_root(p, want[0]) and got[1:] == want[1:]
    # the same block with a nonce that does not meet the target: E_POW, and only pow_checked lets it by
    lazy = next(h for h in (hdr.with_(nonce=n) for n in range(64))
                if not gpow.meets_target(gpow.pow_hash(p, h.encode(), h.height), h.target))
    bad = lazy.encode() + blk[codec.HEADER_LEN:]
    assert _code(lambda: block.apply_block_ex(p, ch.state, ch.headers, bad)) == "E_POW"
    block.apply_block_ex(p, ch.state, ch.headers, bad, pow_checked=True)
    # every other check still runs: a wrong time, a wrong body and a wrong state root
    old = hdr.with_(time=ch.headers.tip_time).encode() + blk[codec.HEADER_LEN:]
    assert _code(lambda: block.apply_block_ex(p, ch.state, ch.headers, old, pow_checked=True)) == "E_TIME"
    cut = blk[:-1] if len(blk) > codec.HEADER_LEN else blk + b"\x00"
    assert _code(lambda: block.apply_block_ex(p, ch.state, ch.headers, cut, pow_checked=True)) in (
        "E_BODY", "E_BODY_ROOT", "E_BODY_SIZE", "E_CANON")
    root = hdr.with_(state_root=bytes(32)).encode() + blk[codec.HEADER_LEN:]
    assert _code(lambda: block.apply_block_ex(p, ch.state, ch.headers, root, pow_checked=True)) == "E_STATE_ROOT"
