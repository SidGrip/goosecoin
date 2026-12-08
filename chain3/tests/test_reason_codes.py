"""02 §9: at least one block per reason code, with the exact code and outcome class; and pairs of
faults in one block that pin down the written order of the checks."""
import struct

import pytest

from goose3 import chain as gchain, codec, crypto, state as st
from goose3.block import apply_block, apply_block_ex
from goose3.chain import mine
from goose3.chain import make_snapshot, oracle_keys
from goose3.codec import Body, Header, OracleSet, Send, Snapshot
from goose3.errors import (BlockError, INVALID_BLOCK, INVALID_HEADER, NOT_A_BLOCK, OUTCOME, REASON_CODES, WRONG_BODY,
                           UnknownParent)
from goose3.params import BURN, POOL, VAULT

from helpers import acct, chain_at, fast, short, user, wallet

P = short()
M, A, B = wallet(1), wallet(2), wallet(3)
S1, S2 = wallet(4), wallet(5)            # senders
T = gchain.admin_wallet()


KEYS = oracle_keys(P)


def base_chain(p=P, users=None):
    """A chain whose tip is at height 20: S1 and S2 can send, user 1 pays A."""
    accounts = {
        S1.addr: acct(balance=50_000_000),
        S2.addr: acct(balance=50_000_000, nonce=3, pk=S2.pk),
    }
    S2.nonce = 3
    if users is None:
        users = [user(1, A.addr, since=3, elig=5000, booked=[(3, 5000)], milli=5000, team=79, at=3)]
    return chain_at(p, accounts, 20, users=users)


def snap(c, confirms=(), entries=(), export_time=1000, base_height=None, **kw):
    """A signed snapshot for the next block of c (height c.height + 1)."""
    return make_snapshot(c.params, export_time, c.height - 1 if base_height is None else base_height,
                         confirms=confirms, entries=entries, **kw)


def forge(c, miner=None, body=None, patch=None, raw_body=None, remine=True, **kw):
    """A block on the tip of c. `patch` changes header fields afterwards (and mines again)."""
    miner = miner or M.addr
    if raw_body is None:
        blk = c.build(miner, body=body or Body(), allow_invalid=True, **kw)
    else:
        hdr = Header(version=1, height=c.height + 1, prev=c.headers.tip_id, time=c.headers.tip_time + 60,
                     target=c.headers.next_target().to_bytes(32, "big"), miner=miner,
                     body_root=codec.body_root(c.params, body) if body else bytes(32), state_root=bytes(32))
        blk = mine(c.params, hdr).encode() + raw_body
    if patch:
        hdr = codec.decode_header(blk[:194]).with_(**patch)
        t = hdr.target_int
        if remine and (1 << 200) <= t:
            hdr = mine(c.params, hdr)
        blk = hdr.encode() + blk[194:]
    return blk


def offer(c, blk, **kw):
    """Offer a block to apply_block; return the BlockError, and check that the state is untouched."""
    before = st.state_root(c.params, c.state)
    keys = dict(c.state.accounts)
    with pytest.raises(BlockError) as e:
        apply_block(c.params, c.state, c.headers, blk, **kw)
    assert st.state_root(c.params, c.state) == before and c.state.accounts == keys
    return e.value


def expect(c, blk, code, outcome=None, **kw):
    e = offer(c, blk, **kw)
    assert e.code == code, f"{e.code} ({e.detail}) instead of {code}"
    assert e.outcome == (outcome or OUTCOME[code])
    return e


def not_mined(c, blk):
    """Spoil the nonce so that the proof of work fails."""
    hdr = codec.decode_header(blk[:194])
    for n in range(1, 10_000):
        t = hdr.with_(nonce=hdr.nonce + n)
        if not (int.from_bytes(c.params.H("pow-test", t.encode()), "big") <= t.target_int):
            return t.encode() + blk[194:]
    raise AssertionError


def send(w, to, amount=1_000_000, fee=None, nonce=None, **kw):
    # the nonce is always explicit: S2 has made three sends, everyone else none
    return w.send(P, to, amount, P.MIN_FEE if fee is None else fee, nonce=(3 if w is S2 else 0) if nonce is None else nonce, **kw)


# ---------------------------------------------------------------- one block per reason code

def test_every_code_of_02_9_is_covered_below():
    covered = set(CASES) | {"E_PARENT"}
    assert covered == set(REASON_CODES) and len(REASON_CODES) == 30


def case_size(c):
    return expect(c, b"\x00" * 193, "E_SIZE", NOT_A_BLOCK)


def case_target(c):
    hdr = Header(version=1, height=c.height + 1, prev=c.headers.tip_id, time=c.headers.tip_time + 60,
                 target=bytes(32), miner=M.addr, body_root=bytes(32), state_root=bytes(32))
    return expect(c, hdr.encode(), "E_TARGET", INVALID_HEADER)


def case_target_not_next(c):
    blk = forge(c, patch=dict(target=(c.headers.next_target() - 1).to_bytes(32, "big")))
    return expect(c, blk, "E_TARGET", INVALID_HEADER)


def case_miner(c):
    return expect(c, forge(c, miner=BURN), "E_MINER", INVALID_HEADER)


def case_parent(c):
    return expect(c, forge(c), "E_PARENT", INVALID_HEADER, parent_invalid=True)


def case_height(c):
    return expect(c, forge(c, patch=dict(height=c.height + 2)), "E_HEIGHT", INVALID_HEADER)


def case_version(c):
    return expect(c, forge(c, patch=dict(version=2)), "E_VERSION", INVALID_HEADER)


def case_time(c):
    return expect(c, forge(c, patch=dict(time=c.headers.tip_time)), "E_TIME", INVALID_HEADER)


def case_pow(c):
    return expect(c, not_mined(c, forge(c)), "E_POW", INVALID_HEADER)


def case_body_size(c):
    blk = forge(c, raw_body=bytes(c.params.MAX_BODY_BYTES + 1))
    return expect(c, blk, "E_BODY_SIZE", WRONG_BODY)


def case_body(c):
    return expect(c, forge(c, raw_body=b"\x01\x02\x03"), "E_BODY", WRONG_BODY)


def case_body_root(c):
    return expect(c, forge(c, patch=dict(body_root=bytes([9]) * 32)), "E_BODY_ROOT", WRONG_BODY)


def case_canon(c):
    """02 §5.0: a body that frames but is not canonical, whose root matches, is E_CANON."""
    a, b = sorted([A.addr, B.addr])
    body = Body(split=[(b, 1), (a, 1)])                       # not ascending
    return expect(c, forge(c, body=body, raw_body=body.encode()), "E_CANON", INVALID_BLOCK)


def case_split(c):
    return expect(c, forge(c, body=Body(split=[(POOL, 1)])), "E_SPLIT", INVALID_BLOCK)


def case_snap_addr_reserved(c):
    return expect(c, forge(c, body=Body(snapshots=[snap(c, confirms=[(9, POOL, 0)])])), "E_SNAP_ADDR", INVALID_BLOCK)


def case_tx_amount(c):
    return expect(c, forge(c, body=Body(txs=[send(S1, B.addr, amount=0)])), "E_TX_AMOUNT", INVALID_BLOCK)


def case_tx_amount_over_supply(c):
    return expect(c, forge(c, body=Body(txs=[send(S1, B.addr, amount=c.params.MAX_SUPPLY + 1)])), "E_TX_AMOUNT")


def case_tx_fee_over_supply(c):
    return expect(c, forge(c, body=Body(txs=[send(S1, B.addr, fee=c.params.MAX_SUPPLY + 1)])), "E_TX_AMOUNT")


def case_tx_fee(c):
    return expect(c, forge(c, body=Body(txs=[send(S1, B.addr, fee=c.params.MIN_FEE - 1)])), "E_TX_FEE", INVALID_BLOCK)


def case_tx_addr_from(c):
    tx = Send(VAULT, B.addr, 5, P.MIN_FEE, 5, None, bytes(2420))
    return expect(c, forge(c, body=Body(txs=[tx])), "E_TX_ADDR", INVALID_BLOCK)


def case_tx_addr_to(c):
    return expect(c, forge(c, body=Body(txs=[send(S1, VAULT)])), "E_TX_ADDR", INVALID_BLOCK)


def case_tx_addr_self(c):
    return expect(c, forge(c, body=Body(txs=[send(S1, S1.addr)])), "E_TX_ADDR", INVALID_BLOCK)


def case_tx_key(c):
    tx = Send(S1.addr, B.addr, 5, P.MIN_FEE, 0, S2.pk, bytes(2420))
    return expect(c, forge(c, body=Body(txs=[tx])), "E_TX_KEY", INVALID_BLOCK)


def case_new_members(c):
    many = [(wallet(100 + i).addr, 1) for i in range(c.params.MAX_NEW_MEMBERS + 1)]
    return expect(c, forge(c, body=gchain.make_body(split=many)), "E_NEW_MEMBERS", INVALID_BLOCK)


def case_tx_nonce(c):
    return expect(c, forge(c, body=Body(txs=[send(S1, B.addr, nonce=1)])), "E_TX_NONCE", INVALID_BLOCK)


def case_tx_funds(c):
    return expect(c, forge(c, body=Body(txs=[send(S1, B.addr, amount=60_000_000)])), "E_TX_FUNDS", INVALID_BLOCK)


def case_tx_sig(c):
    tx = send(S1, B.addr, nonce=0)
    tx.sig = tx.sig[:-1] + bytes([tx.sig[-1] ^ 1])
    tx._raw = None
    return expect(c, forge(c, body=Body(txs=[tx])), "E_TX_SIG", INVALID_BLOCK)


def case_admin_nonce(c):
    return expect(c, forge(c, body=Body(txs=[T.admin_entry(P, 1)])), "E_ADMIN_NONCE", INVALID_BLOCK)


def case_admin_sig(c):
    tx = A.admin_entry(P, 0)                               # signed by a key that is not ADMIN_PK
    return expect(c, forge(c, body=Body(txs=[tx])), "E_ADMIN_SIG", INVALID_BLOCK)


def case_snap_time(c):
    return expect(c, forge(c, body=Body(snapshots=[snap(c, export_time=0)])), "E_SNAP_TIME", INVALID_BLOCK)


def case_snap_signers(c):
    return expect(c, forge(c, body=Body(snapshots=[snap(c, signers=[0])])), "E_SNAP_SIGNERS", INVALID_BLOCK)


def case_snap_confirm(c):
    return expect(c, forge(c, body=Body(snapshots=[snap(c, confirms=[(9, B.addr, 1)])])), "E_SNAP_CONFIRM", INVALID_BLOCK)


def case_snap_user(c):
    return expect(c, forge(c, body=Body(snapshots=[snap(c, entries=[(9, 5, 79)])])), "E_SNAP_USER", INVALID_BLOCK)


def case_snap_sig(c):
    sn = snap(c)
    sn.sigs[1] = sn.sigs[1][:-1] + bytes([sn.sigs[1][-1] ^ 1])
    sn._raw = None
    return expect(c, forge(c, body=Body(snapshots=[sn])), "E_SNAP_SIG", INVALID_BLOCK)


def case_state_root(c):
    body = gchain.make_body(txs=[send(S1, B.addr)])
    return expect(c, forge(c, body=body, state_root_=bytes([7]) * 32), "E_STATE_ROOT", INVALID_BLOCK)


CASES = {
    "E_SIZE": [case_size],
    "E_TARGET": [case_target, case_target_not_next],
    "E_MINER": [case_miner],
    "E_HEIGHT": [case_height], "E_VERSION": [case_version], "E_TIME": [case_time], "E_POW": [case_pow],
    "E_BODY_SIZE": [case_body_size], "E_BODY": [case_body], "E_BODY_ROOT": [case_body_root], "E_CANON": [case_canon],
    "E_SPLIT": [case_split],
    "E_SNAP_ADDR": [case_snap_addr_reserved],
    "E_TX_AMOUNT": [case_tx_amount, case_tx_amount_over_supply, case_tx_fee_over_supply],
    "E_TX_FEE": [case_tx_fee],
    "E_TX_ADDR": [case_tx_addr_from, case_tx_addr_to, case_tx_addr_self],
    "E_TX_KEY": [case_tx_key], "E_NEW_MEMBERS": [case_new_members],
    "E_TX_NONCE": [case_tx_nonce], "E_TX_FUNDS": [case_tx_funds], "E_TX_SIG": [case_tx_sig],
    "E_ADMIN_NONCE": [case_admin_nonce], "E_ADMIN_SIG": [case_admin_sig],
    "E_SNAP_TIME": [case_snap_time], "E_SNAP_SIGNERS": [case_snap_signers],
    "E_SNAP_CONFIRM": [case_snap_confirm], "E_SNAP_USER": [case_snap_user], "E_SNAP_SIG": [case_snap_sig],
    "E_STATE_ROOT": [case_state_root],
}


@pytest.mark.parametrize("code,fn", [(k, f) for k, v in CASES.items() for f in v], ids=lambda x: getattr(x, "__name__", x))
def test_reason_code(code, fn):
    e = fn(base_chain())
    assert e.code == code


def test_e_parent_and_the_unknown_parent_status():
    c = base_chain()
    case_parent(c)
    blk = forge(c, patch=dict(prev=bytes([4]) * 32))
    with pytest.raises(UnknownParent):                    # a status, not a reason code (02 §2)
        apply_block(c.params, c.state, c.headers, blk)


def test_outcome_classes_follow_02_1():
    inv_header = {"E_TARGET", "E_MINER", "E_PARENT", "E_HEIGHT", "E_VERSION", "E_TIME", "E_POW"}
    wrong = {"E_BODY_SIZE", "E_BODY", "E_BODY_ROOT"}      # E_CANON is an invalid block (02 §1, 5.0)
    for code in REASON_CODES:
        want = NOT_A_BLOCK if code == "E_SIZE" else INVALID_HEADER if code in inv_header else WRONG_BODY if code in wrong else INVALID_BLOCK
        assert OUTCOME[code] == want


def test_a_wrong_body_does_not_condemn_the_header():
    """02 §1: the same header is still accepted with its real body."""
    c = base_chain()
    good = forge(c, body=gchain.make_body(txs=[send(S1, B.addr)]))
    hdr = good[:194]
    expect(c, hdr + bytes(100), "E_BODY", WRONG_BODY)
    c.accept(good)                                          # the real body goes through
    assert c.height == 21


# ---------------------------------------------------------------- two faults in one block: the written order

def test_header_before_body_and_pow_before_body():
    c = base_chain()
    junk = b"\x01\x02"
    # 2.6 (time) and a garbage body: the header fault is reported
    assert expect(c, forge(c, raw_body=junk, patch=dict(time=c.headers.tip_time)), "E_TIME").code == "E_TIME"
    # 3.1 (no work) before every body check, also an oversized body
    blk = not_mined(c, forge(c, raw_body=bytes(c.params.MAX_BODY_BYTES + 1)))
    expect(c, blk, "E_POW")
    # 2.2 before 2.3
    blk = forge(c, miner=BURN, patch=dict(target=bytes(32)))
    expect(c, blk, "E_TARGET")


def test_body_checks_in_order():
    c = base_chain()
    # 4.1 before 4.2: an oversized body that is also garbage
    expect(c, forge(c, raw_body=bytes([0xFF]) * (c.params.MAX_BODY_BYTES + 1)), "E_BODY_SIZE")
    # 4.2 before 4.3: garbage with a wrong body_root reports E_BODY
    expect(c, forge(c, raw_body=b"\x07", patch=dict(body_root=bytes([1]) * 32)), "E_BODY")
    # 4.3 before 5.0 and 5.1: a content fault with a wrong body_root is E_BODY_ROOT
    a, b = sorted([A.addr, B.addr])
    bad = Body(split=[(b, 1), (a, 1)])
    expect(c, forge(c, body=bad, raw_body=bad.encode(), patch=dict(body_root=bytes([1]) * 32)), "E_BODY_ROOT")
    # 4.3 before 5.1: a reserved split address and a wrong body_root
    expect(c, forge(c, body=Body(split=[(POOL, 1)]), patch=dict(body_root=bytes([1]) * 32)), "E_BODY_ROOT")


def test_stateless_checks_in_order():
    c = base_chain()
    bad_tx = send(S1, B.addr, amount=0)
    bad_snap = snap(c, confirms=[(9, POOL, 0)])
    # 5.0 before 5.1: a split that is not ascending and has a reserved member
    a, b = sorted([A.addr, B.addr])
    body = Body(split=[(b, 1), (a, 1), (POOL, 1)])
    expect(c, forge(c, body=body, raw_body=body.encode()), "E_CANON")
    # 5.1 before 5.3 before 5.7
    expect(c, forge(c, body=Body(split=[(POOL, 1)], snapshots=[bad_snap], txs=[bad_tx])), "E_SPLIT")
    expect(c, forge(c, body=Body(split=[(VAULT, 1)], txs=[bad_tx])), "E_SPLIT")
    expect(c, forge(c, body=Body(snapshots=[bad_snap], txs=[bad_tx])), "E_TX_AMOUNT")
    expect(c, forge(c, body=Body(snapshots=[bad_snap])), "E_SNAP_ADDR")
    # 5.3 goes in body order: tx 0 (amount) before tx 1 (fee)
    t0, t1 = send(S1, B.addr, amount=0), send(S2, B.addr, fee=1)
    expect(c, forge(c, body=Body(txs=[t0, t1])), "E_TX_AMOUNT")
    expect(c, forge(c, body=Body(txs=[t1, t0])), "E_TX_FEE")
    # inside one transaction: amount, fee, addresses, key
    expect(c, forge(c, body=Body(txs=[send(S1, VAULT, amount=0, fee=1)])), "E_TX_AMOUNT")
    expect(c, forge(c, body=Body(txs=[send(S1, VAULT, fee=1)])), "E_TX_FEE")
    tx = Send(S1.addr, VAULT, 5, P.MIN_FEE, 0, S2.pk, bytes(2420))     # bad address and bad key
    expect(c, forge(c, body=Body(txs=[tx])), "E_TX_ADDR")
    # a stateless fault in a later transaction beats a state fault in an earlier one (5 before 6)
    broke = send(S1, B.addr, amount=60_000_000)
    expect(c, forge(c, body=Body(txs=[broke, send(S2, B.addr, fee=1)])), "E_TX_FEE")
    # a snapshot fault of 5.7 beats every state fault of 6, the snapshot ones included
    stale = snap(c, confirms=[(9, POOL, 0)], export_time=0)
    expect(c, forge(c, body=Body(snapshots=[stale], txs=[send(S1, B.addr, nonce=9)])), "E_SNAP_ADDR")


def test_state_checks_in_order():
    c = base_chain()
    many = [(wallet(100 + i).addr, 1) for i in range(c.params.MAX_NEW_MEMBERS + 1)]
    # 5 before 6: a stateless fault and too many newcomers
    expect(c, forge(c, body=gchain.make_body(split=many, snapshots=[snap(c, confirms=[(9, POOL, 0)])])), "E_SNAP_ADDR")
    # 6.1 before 6.3 and 6.8
    body = gchain.make_body(split=many + [(A.addr, 1)], snapshots=[snap(c, export_time=0)],
                            txs=[send(S1, B.addr, nonce=9)])
    expect(c, forge(c, body=body), "E_NEW_MEMBERS")
    # 6.3 before 6.8: a fault of a transaction beats a fault of the snapshot
    body = gchain.make_body(snapshots=[snap(c, export_time=0)], txs=[send(S1, B.addr, nonce=9)])
    expect(c, forge(c, body=body), "E_TX_NONCE")
    # 6.4: nonce, then funds, then the signature
    bad_sig = send(S1, B.addr, amount=60_000_000, nonce=0)
    bad_sig.sig = bytes(2420)
    bad_sig._raw = None
    expect(c, forge(c, body=Body(txs=[bad_sig])), "E_TX_FUNDS")
    wrong_nonce = send(S1, B.addr, amount=60_000_000, nonce=4)
    expect(c, forge(c, body=Body(txs=[wrong_nonce])), "E_TX_NONCE")
    # transactions in body order: an earlier signature fault comes first
    t0 = send(S1, B.addr, nonce=0)
    t0.sig = bytes(2420)
    t0._raw = None
    t1 = send(S2, B.addr, nonce=99)
    expect(c, forge(c, body=Body(txs=[t0, t1])), "E_TX_SIG")
    expect(c, forge(c, body=Body(txs=[t1, t0])), "E_TX_NONCE")
    # 6.7: nonce before signature, one admin nonce shared by all admin entries
    os_ = A.oracle_set(P, 7, 2, [bytes([i]) * 1312 for i in (1, 2, 3)])
    expect(c, forge(c, body=Body(txs=[os_])), "E_ADMIN_NONCE")
    os_ok_nonce = A.oracle_set(P, 0, 2, [bytes([i]) * 1312 for i in (1, 2, 3)])
    expect(c, forge(c, body=Body(txs=[os_ok_nonce])), "E_ADMIN_SIG")
    two = [T.admin_entry(P, 0), T.oracle_set(P, 0, 2, [bytes([i]) * 1312 for i in (1, 2, 3)])]
    expect(c, forge(c, body=Body(txs=two)), "E_ADMIN_NONCE")                  # both use nonce 0: the second is stale
    # a state fault beats a wrong state root (6 before 7)
    body = Body(txs=[send(S1, B.addr, nonce=9)])
    expect(c, forge(c, body=body, state_root_=bytes([7]) * 32), "E_TX_NONCE")
    body = Body(snapshots=[snap(c, export_time=0)])
    expect(c, forge(c, body=body, state_root_=bytes([7]) * 32), "E_SNAP_TIME")


def test_snapshot_checks_in_order():
    """08 §4.2: c, then d, then e, then f, then h. Each pair is one snapshot with two faults."""
    c = base_chain()
    h = c.height + 1
    # c before d: a stale export time and too few signers
    expect(c, forge(c, body=Body(snapshots=[snap(c, export_time=0, signers=[0])])), "E_SNAP_TIME")
    # d before e: too few signers and a bad confirm
    expect(c, forge(c, body=Body(snapshots=[snap(c, confirms=[(9, B.addr, 1)], signers=[0])])), "E_SNAP_SIGNERS")
    # e before f: a bad confirm and an entry of an unknown user
    expect(c, forge(c, body=Body(snapshots=[snap(c, confirms=[(9, B.addr, 1)], entries=[(8, 1, 1)])])), "E_SNAP_CONFIRM")
    # f before h: an entry of an unknown user and a bad signature
    sn = snap(c, entries=[(8, 1, 1)])
    sn.sigs[0] = bytes(2420)
    sn._raw = None
    expect(c, forge(c, body=Body(snapshots=[sn])), "E_SNAP_USER")
    # the confirm list is checked in order, and a repeated address is a confirm fault too
    expect(c, forge(c, body=Body(snapshots=[snap(c, confirms=[(8, B.addr, 0), (9, B.addr, 0)])])), "E_SNAP_CONFIRM")


def test_the_running_view_two_sends_from_one_sender():
    c = base_chain()
    # the second send must carry the next nonce, and funds come from the running view
    t0 = send(S1, B.addr, amount=40_000_000, nonce=0)
    t1 = send(S1, B.addr, amount=20_000_000, nonce=1)
    expect(c, forge(c, body=Body(txs=[t0, t1])), "E_TX_FUNDS")
    t1b = send(S1, B.addr, amount=1_000, nonce=0)
    expect(c, forge(c, body=Body(txs=[t0, t1b])), "E_TX_NONCE")
    # the same block in the right form is valid, and coins received earlier can be sent on
    t2 = send(B, A.addr, amount=30_000_000, nonce=0)
    ok = forge(c, body=gchain.make_body(txs=[t0, t2]))
    apply_block(c.params, c.state, c.headers, ok)


def test_a_missing_key_is_a_fault_of_the_node_not_a_reason_code():
    from goose3.errors import NodeFault
    c = base_chain()
    blk = forge(c, body=Body(txs=[send(S2, B.addr, nonce=3)]))
    c.state.accounts[S2.addr].pk = None                      # a damaged snapshot
    with pytest.raises(NodeFault):
        apply_block(c.params, c.state, c.headers, blk)


# ---------------------------------------------------------------- 01 §8, 02 §4.2 and §5.0: two-stage decoding

def _framed_but_not_canonical(c):
    """Bodies that frame and break exactly one content rule of 01 §8 (rules 5 to 7)."""
    a, b = sorted([A.addr, B.addr])
    many = lambda n, f: [f(i) for i in range(n)]
    sn = lambda **kw: Snapshot(5, 4, **kw)
    out = {
        "split order": Body(split=[(b, 1), (a, 1)]),
        "split repeat": Body(split=[(a, 1), (a, 1)]),
        "weight 0": Body(split=[(a, 0)]),
        "weight over max": Body(split=[(a, c.params.MAX_WEIGHT + 1)]),
        "two snapshots": Body(snapshots=[sn(), sn()]),
        "snapshot ver": Body(snapshots=[Snapshot(5, 4, ver=2)]),
        "snapshot kind 0": Body(snapshots=[Snapshot(5, 4, kind=0)]),
        "snapshot kind 2": Body(snapshots=[Snapshot(5, 4, kind=2)]),
        "snapshot project": Body(snapshots=[Snapshot(5, 4, project=2)]),
        "confirm order": Body(snapshots=[sn(confirms=[(2, a, 0), (1, b, 0)])]),
        "confirm repeat": Body(snapshots=[sn(confirms=[(1, a, 0), (1, b, 0)])]),
        "confirm user_id 0": Body(snapshots=[sn(confirms=[(0, a, 0)])]),
        "confirm how 3": Body(snapshots=[sn(confirms=[(1, a, 3)])]),
        "entry order": Body(snapshots=[sn(entries=[(2, 1, 1), (1, 1, 1)])]),
        "milli over 2^63 - 1": Body(snapshots=[sn(entries=[(1, 1 << 63, 1)])]),
        "too many confirms": Body(snapshots=[sn(confirms=many(c.params.MAX_SNAP_CONFIRMS + 1, lambda i: (i + 1, a, 0)))]),
        "too many entries": Body(snapshots=[sn(entries=many(c.params.MAX_SNAP_ENTRIES + 1, lambda i: (i + 1, 1, 1)))]),
    }
    return out


def test_content_faults_with_the_right_root_are_e_canon_and_with_a_wrong_root_e_body_root():
    c = base_chain()
    for name, body in _framed_but_not_canonical(c).items():
        raw = body.encode()
        e = expect(c, forge(c, body=body, raw_body=raw), "E_CANON", INVALID_BLOCK)
        assert e.has_id, name
        expect(c, forge(c, body=body, raw_body=raw, patch=dict(body_root=bytes([1]) * 32)), "E_BODY_ROOT", WRONG_BODY)


def test_content_faults_in_transactions_are_e_canon_with_the_right_root():
    c = base_chain()
    k = [bytes([i]) * 1312 for i in (1, 2, 3)]
    os1 = OracleSet(0, 0, k, bytes(codec.SIG_LEN))                                      # k 0
    os2 = OracleSet(0, 4, k, bytes(codec.SIG_LEN))                                      # k above count
    os3 = OracleSet(0, 2, [], bytes(codec.SIG_LEN))                                     # count 0
    os4 = OracleSet(0, 2, k[::-1], bytes(codec.SIG_LEN))                                # not ascending
    os5 = OracleSet(0, 2, [bytes([i]) * 1312 for i in range(1, c.params.MAX_ORACLES + 2)], bytes(codec.SIG_LEN))
    # 01 §7.4: every oracle set is k = 2 of count = 3
    os6 = OracleSet(0, 1, k, bytes(codec.SIG_LEN))                                      # k 1
    os7 = OracleSet(0, 3, k, bytes(codec.SIG_LEN))                                      # k 3
    os8 = OracleSet(0, 1, k[:1], bytes(codec.SIG_LEN))                                  # 1 of 1
    os9 = OracleSet(0, 2, k[:2], bytes(codec.SIG_LEN))                                  # 2 of 2
    os10 = OracleSet(0, 2, k + [bytes([9]) * 1312], bytes(codec.SIG_LEN))               # 2 of 4
    for tx in (os1, os2, os3, os4, os5, os6, os7, os8, os9, os10):
        body = Body(txs=[tx])
        expect(c, forge(c, body=body, raw_body=body.encode()), "E_CANON", INVALID_BLOCK)


def test_framing_faults_stay_e_body_and_wrong_body():
    c = base_chain()
    good = Body(split=[(A.addr, 1)])
    raw = good.encode()
    cases = {
        "trailing byte": raw + b"\x00",
        "unknown sci_version": raw[:len(Body(split=[(A.addr, 1)]).sections()[0])] + b"\x02" + raw[len(good.sections()[0]) + 1:],
        "count does not fit": struct.pack("<I", 1 << 31) + raw[4:],
        "unknown tx type": raw[:-4] + struct.pack("<I", 1) + b"\x7f" + bytes(3000),
        "reserved tx type": raw[:-4] + struct.pack("<I", 1) + b"\x10" + bytes(3000),
        "snapshot runs past the end": good.sections()[0] + b"\x01" + struct.pack("<I", 1) + bytes(40),
        "a signature too few": good.sections()[0] + b"\x01" + struct.pack("<I", 1) + Snapshot(5, 4, signers=1, sigs=[bytes(2420)]).encode()[:-100] + struct.pack("<I", 0),
        "oracle set keys run past the end": raw[:-4] + struct.pack("<I", 1) + struct.pack("<BQBB", 4, 0, 1, 9) + bytes(1312 * 2 + 2420),
        "type 0x03 is not used": raw[:-4] + struct.pack("<I", 1) + b"\x03" + bytes(3000),
        "empty body": b"",
        "split count over max that does not fit": struct.pack("<I", c.params.MAX_SPLIT + 1) + bytes(36),
    }
    for name, rawb in cases.items():
        e = expect(c, forge(c, raw_body=rawb), "E_BODY", WRONG_BODY)
        assert e.has_id


def test_a_block_of_exactly_194_bytes_fails_4_2_and_shorter_is_not_a_block():
    c = base_chain()
    blk = forge(c, raw_body=b"")
    assert len(blk) == 194
    expect(c, blk, "E_BODY", WRONG_BODY)
    e = expect(c, blk[:193], "E_SIZE", NOT_A_BLOCK)
    assert not e.has_id                                      # 02 §2: not a block, no id to remember


def test_count_over_max_that_fits_is_content_and_one_that_does_not_fit_is_framing():
    c = base_chain()
    p = c.params
    # MAX_SPLIT + 1 entries that fit in the bytes: content (E_CANON once the root matches)
    split = [(bytes([3]) * 28 + struct.pack(">I", i + 1), 1) for i in range(p.MAX_SPLIT + 1)]
    body = Body(split=split)
    expect(c, forge(c, body=body, raw_body=body.encode()), "E_CANON", INVALID_BLOCK)
    # the same for the confirms and entries of a snapshot, and for the snapshot count
    body = Body(snapshots=[Snapshot(5, 4, confirms=[(i + 1, A.addr, 0) for i in range(p.MAX_SNAP_CONFIRMS + 1)])])
    expect(c, forge(c, body=body, raw_body=body.encode()), "E_CANON", INVALID_BLOCK)
    body = Body(snapshots=[Snapshot(5, 4, entries=[(i + 1, 1, 1) for i in range(p.MAX_SNAP_ENTRIES + 1)])])
    expect(c, forge(c, body=body, raw_body=body.encode()), "E_CANON", INVALID_BLOCK)
    # a snapshot count of 2 that fits: content. One that does not fit: framing.
    body = Body(snapshots=[Snapshot(5, 4), Snapshot(6, 4)])
    expect(c, forge(c, body=body, raw_body=body.encode()), "E_CANON", INVALID_BLOCK)
    expect(c, forge(c, raw_body=Body().encode()[:4] + b"\x01" + struct.pack("<I", 3) + bytes(60)), "E_BODY", WRONG_BODY)


def test_memory_reserved_from_a_count_is_bounded_by_the_body_size():
    """01 §8 framing rule 1: a huge count with few bytes is refused before any list is built."""
    import tracemalloc
    p = short()
    tracemalloc.start()
    for n in (0xFFFFFFFF, 1 << 31, 10 ** 7):
        for prefix in (struct.pack("<I", n), struct.pack("<I", 0) + b"\x01" + struct.pack("<I", n),
                       struct.pack("<I", 0) + b"\x01" + struct.pack("<I", 1) + bytes(51) + struct.pack("<I", n),
                       struct.pack("<I", 0) + b"\x01" + struct.pack("<I", 1) + bytes(55 - 4) + struct.pack("<II", 0, n),
                       struct.pack("<I", 0) + b"\x01" + struct.pack("<I", 0) + struct.pack("<I", n)):
            with pytest.raises(codec.CodecError):
                codec.frame_body(p, 1, prefix + bytes(100))
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 1_000_000


def test_pending_parent_status_and_not_a_block():
    from goose3.errors import PendingParent
    c = base_chain()
    blk = forge(c, body=gchain.make_body(txs=[send(S1, B.addr)]))
    with pytest.raises(PendingParent):                    # a status, not a reason code (02 §2)
        apply_block(c.params, None, c.headers, blk)
    # the checks that need no state still run first
    bad = forge(c, raw_body=b"\x01\x02\x03")
    with pytest.raises(BlockError) as e:
        apply_block(c.params, None, c.headers, bad)
    assert e.value.code == "E_BODY"
    a, b = sorted([A.addr, B.addr])
    body = Body(split=[(b, 1), (a, 1)])
    with pytest.raises(BlockError) as e:
        apply_block(c.params, None, c.headers, forge(c, body=body, raw_body=body.encode()))
    assert e.value.code == "E_CANON"
    with pytest.raises(BlockError) as e:                  # 5.1 also runs before the wait
        apply_block(c.params, None, c.headers, forge(c, body=Body(split=[(POOL, 1)])))
    assert e.value.code == "E_SPLIT"
    # a state-dependent fault is not seen yet: it waits (6.4 a: wrong nonce)
    with pytest.raises(PendingParent):
        apply_block(c.params, None, c.headers, forge(c, body=gchain.make_body(txs=[send(S1, B.addr, nonce=9)])))
