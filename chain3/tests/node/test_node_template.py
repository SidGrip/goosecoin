"""Brief P (building a block, 07 §3): P-1 to P-6."""
import dataclasses
import random

import pytest

from goose3 import chain as gchain, codec
from goose3.block import apply_block_ex
from goose3.errors import NodeFault
from goose3.params import BURN

import nodehelp
from nodehelp import NOW, open_core, rich_params
from goosenode import Limits, lib
from helpers import fast, short


@pytest.fixture(scope="module")
def base():
    return fast()


def finish(p, tmpl):
    """Give a template a nonce: the block bytes."""
    hdr = codec.decode_header(tmpl[0] + bytes(8))
    hdr = gchain.mine(p, hdr)
    return hdr.encode() + tmpl[1]


def body_of(p, tmpl):
    return codec.decode_body(p, codec.decode_header(tmpl[0] + bytes(8)).version, tmpl[1])


def make(core, p, ws=(), split=None, now=NOW, extranonce=0):
    miner = nodehelp.wallets(1, 500)[0].addr
    return core.template(miner, [(miner, 1)] if split is None else split, now, extranonce)


# ------------------------------------------------------------------------------------------------ P-1

def test_P1_time_is_the_later_of_the_clock_and_the_parent_time_plus_one_and_the_target_is_the_next_one(tmp_path, base):
    p, ws = rich_params(base, 2)
    core = open_core(tmp_path, p)
    c = gchain.Chain(p)
    for i in range(5):
        core.offer_block("p", c.extend(ws[0].addr), NOW)
    t = core.tip.time
    for now, want in ((t - 1000, t + 1), (t, t + 1), (t + 1, t + 1), (t + 7, t + 7), (t + 10 ** 6, t + 10 ** 6)):
        tm = make(core, p, now=now)
        assert tm.code is None, (tm.code, tm.error)
        hdr = codec.decode_header(tm[0] + bytes(8))
        assert hdr.time == want
        assert hdr.target_int == c.headers.next_target() and hdr.height == 6 and hdr.prev == core.tip.id
        assert len(tm[0]) == 186
    core.close()


def test_P1_a_parent_with_time_2_to_the_64_minus_1_gives_no_template(tmp_path, base):
    p, ws = rich_params(base, 2)
    core = open_core(tmp_path, p)
    core.tip = dataclasses.replace(core.tip, time=2 ** 64 - 1)
    tm = make(core, p)
    assert tm.code == "E_TIME" and tm[0] is None and tm[1] is None
    core.close()


# ------------------------------------------------------------------------------------------------ P-2

def snap_for(p, export_time, base_height=0, user=1):
    return gchain.make_snapshot(p, export_time, base_height, [(user, bytes([user]) * 32, 0)], [(user, 5000, p.SCI_TEAM)])


def test_P2_the_waiting_snapshot_goes_in_if_it_passes_and_its_export_time_is_not_later_than_the_block_time(tmp_path, base):
    p, ws = rich_params(base, 2)
    core = open_core(tmp_path, p)
    c = gchain.Chain(p)
    for i in range(10):
        core.offer_block("p", c.extend(ws[0].addr), NOW)
    t = core.tip.time
    assert body_of(p, make(core, p)).snapshots == []
    s = snap_for(p, t - 100, 3)
    assert core.offer_snapshot("p", s.encode(), NOW).status == "accepted"
    tm = make(core, p)
    assert [x.encode() for x in body_of(p, tm).snapshots] == [s.encode()]
    core.offer_block("p", finish(p, tm), NOW)
    assert core.tip.height == 11                                          # and the block with it is valid
    # a snapshot whose export is after the block's time stays out (it is put in the list past the offer check)
    late = snap_for(p, core.tip.time + 5000, 4, user=2)
    core.waiting.snap = (late.encode(), late, 99)
    assert body_of(p, make(core, p, now=core.tip.time + 10)).snapshots == []
    assert [x.encode() for x in body_of(p, make(core, p, now=core.tip.time + 6000)).snapshots] == [late.encode()]
    core.close()


# ------------------------------------------------------------------------------------------------ P-3

def test_P3_admin_by_nonce_then_sends_by_fee_with_each_senders_nonces_in_order(tmp_path):
    p, ws = rich_params(short(), 3)
    core = open_core(tmp_path, p, first_state=p.FIRST_STATE)
    admin = gchain.admin_wallet()
    eb = [admin.admin_entry(p, i) for i in range(2)]
    a, b = ws[0], ws[1]
    sa = [a.send(p, BURN, 1000, p.MIN_FEE + f, nonce=i) for i, f in enumerate((5, 900, 3))]       # nonce 1 pays most
    sb = [b.send(p, BURN, 1000, p.MIN_FEE + f, nonce=i) for i, f in enumerate((100, 100))]
    order_in = [sa[0], sa[1], sb[0], sa[2], eb[1], sb[1], eb[0]]
    for i, t in enumerate(order_in):
        r = core.offer_tx("x" if i % 2 else "y", t.encode(), NOW)
        if r.status != "accepted":                                        # the admin entry 1 waits for nonce 0
            assert r.code == "E_ADMIN_NONCE", r
    core.offer_tx("y", eb[1].encode(), NOW)
    tm = make(core, p)
    got = [t.encode() for t in body_of(p, tm).txs]
    want = [eb[0], eb[1],                                                 # admin entries first, by nonce
            sb[0], sb[1], sa[0], sa[1], sa[2]]                            # b: 100 + 100, then a: fee 5 (blocks 900), then 900, then 3
    assert got == [x.encode() for x in want]
    core.offer_block("p", finish(p, tm), NOW)
    assert core.tip.height == 1
    core.close()


def _with_wallets(p, n, balance=10 ** 9):
    from goose3.state import Account, State
    ws = [gchain.Wallet.from_int(2000 + i) for i in range(n)]
    st = p.FIRST_STATE
    accounts = dict(st.accounts)
    for w in ws:
        acc = Account()
        acc.balance = balance
        accounts[w.addr] = acc
    mined = balance * n + st.mined
    return p.replace(FIRST_STATE=State.from_accounts(accounts, mined=mined, sci=st.sci)), ws


# ------------------------------------------------------------------------------------------------ P-3 (limits)

def test_P3_a_template_stays_within_MAX_TXS_and_MAX_BODY_BYTES_and_the_fees_decide_who_stays_out(tmp_path, base):
    p, ws = rich_params(base, 12)
    p = p.replace(MAX_TXS=5)
    core = open_core(tmp_path, p)
    txs = [w.send(p, BURN, 100, p.MIN_FEE + 10 * i, nonce=0) for i, w in enumerate(ws)]
    for t in txs:
        assert core.offer_tx("x", t.encode(), NOW).status == "accepted"
    got = [t.encode() for t in body_of(p, make(core, p)).txs]
    assert got == [t.encode() for t in reversed(txs[-5:])]                # the five highest fees, highest first
    assert len(core.waiting_txs()) == 12                                   # nothing is taken out for being left out
    one = len(txs[0].encode())
    p2 = p.replace(MAX_TXS=80, MAX_BODY_BYTES=len(codec.Body([(ws[0].addr, 1)], (), ()).encode()) + 3 * one + one // 2)
    core2 = open_core(tmp_path, p2, name="two")
    txs = [w.send(p2, BURN, 100, p2.MIN_FEE + 10 * i, nonce=0) for i, w in enumerate(ws)]     # the chain id depends on the parameters
    for t in txs:
        assert core2.offer_tx("x", t.encode(), NOW).status == "accepted"
    tm = make(core2, p2, split=[(ws[0].addr, 1)])
    assert len(body_of(p2, tm).txs) == 3 and len(tm[1]) <= p2.MAX_BODY_BYTES
    core.close(), core2.close()


# ------------------------------------------------------------------------------------------------ P-4

def test_P4_a_split_with_too_many_newcomers_is_answered_with_an_error_not_cut(tmp_path, base):
    p, ws = rich_params(base, 2)
    core = open_core(tmp_path, p)
    new = [bytes([i + 1]) * 32 for i in range(p.MAX_NEW_MEMBERS + 1)]
    tm = make(core, p, split=[(a, 1) for a in new])
    assert tm.code == "E_NEW_MEMBERS" and tm[0] is None and tm.error
    ok = make(core, p, split=[(a, 1) for a in new[:p.MAX_NEW_MEMBERS]])
    assert ok.code is None and len(body_of(p, ok).split) == p.MAX_NEW_MEMBERS
    known = make(core, p, split=[(w.addr, 1) for w in ws] + [(a, 1) for a in new[:p.MAX_NEW_MEMBERS]])
    assert known.code is None                                              # members already in the state are not newcomers
    core.offer_block("p", finish(p, ok), NOW)
    assert core.tip.height == 1
    # a reserved address in the split is refused by the rules, and told as that
    assert make(core, p, split=[(BURN, 1)]).code == "E_SPLIT"
    core.close()


# ------------------------------------------------------------------------------------------------ P-5

def test_P5_an_entry_that_fails_when_it_is_tried_is_taken_out_and_the_template_is_built_without_it(tmp_path, base):
    p, ws = rich_params(base, 3)
    core = open_core(tmp_path, p)
    good = ws[0].send(p, BURN, 1000, p.MIN_FEE, nonce=0)
    assert core.offer_tx("x", good.encode(), NOW).status == "accepted"
    # an entry that the list took in but that the state no longer allows (it is put in past the judgment)
    bad = ws[1].send(p, BURN, 1000, p.MIN_FEE + 50, nonce=4)
    w = core.waiting
    w._add(w._new_entry(bad.encode(), bad, NOW))
    assert bad.encode() in core.waiting_txs()
    tm = make(core, p)
    assert [t.encode() for t in body_of(p, tm).txs] == [good.encode()]
    assert core.waiting_txs() == [good.encode()]
    core.offer_block("p", finish(p, tm), NOW)
    assert core.tip.height == 1
    core.close()


def test_P5_a_template_that_the_library_refuses_is_a_fault_and_is_never_handed_out(tmp_path, base, monkeypatch):
    p, ws = rich_params(base, 2)
    core = open_core(tmp_path, p)
    real = lib.template_state
    calls = []

    def refuse(*a, **k):
        calls.append(1)
        if len(calls) >= 2:                                               # the first call is the split check
            from goose3.errors import BlockError
            raise BlockError("E_TX_FUNDS")
        return real(*a, **k)
    monkeypatch.setattr(lib, "template_state", refuse)
    core.offer_tx("x", ws[0].send(p, BURN, 1000, p.MIN_FEE, nonce=0).encode(), NOW)
    with pytest.raises(NodeFault):
        make(core, p)
    assert core.tip.height == 0
    core.close()


def test_P5_the_state_root_in_the_template_is_the_root_of_the_state_the_block_makes(tmp_path, base):
    p, ws = rich_params(base, 2)
    core = open_core(tmp_path, p)
    core.offer_tx("x", ws[0].send(p, BURN, 1000, p.MIN_FEE, nonce=0).encode(), NOW)
    tm = make(core, p)
    blk = finish(p, tm)
    ns, hdr, bid = apply_block_ex(p, core.tip.state, core.tree.view_of(core.tree.get(core.tip.id)), blk)
    assert hdr.state_root == codec.decode_header(tm[0] + bytes(8)).state_root
    core.close()


# ------------------------------------------------------------------------------------------------ P-6

@pytest.mark.parametrize("seed", range(12))
def test_P6_every_template_made_from_a_random_waiting_list_is_accepted_by_apply_block_ex(tmp_path, base, seed):
    rng = random.Random(seed)
    p, ws = rich_params(base, 8, balance=rng.randint(30_000, 400_000))
    p = p.replace(MAX_TXS=rng.choice((3, 6, 80)))
    core = open_core(tmp_path, p)
    admin = gchain.admin_wallet()
    nonce = {w.addr: 0 for w in ws}
    anonce = 0
    for block in range(4):
        for _ in range(rng.randint(0, 25)):
            r = rng.random()
            if r < 0.08:
                t = admin.admin_entry(p, anonce + rng.randint(0, 1), rng.randint(1, 250))
            else:
                w = rng.choice(ws)
                n = nonce[w.addr] + rng.choice((0, 0, 0, 1, 2))
                t = w.send(p, rng.choice((BURN, ws[0].addr, bytes([9]) * 32)), rng.randint(1, 60_000),
                           p.MIN_FEE + rng.randint(0, 40), nonce=n)
            r = core.offer_tx("x", t.encode(), NOW)
            if r.status == "accepted" and t.type == codec.TX_SEND and t.nonce == nonce[t.sender]:
                nonce[t.sender] += 1
            if r.status == "accepted" and t.type != codec.TX_SEND:
                anonce += 1
        split = [(w.addr, rng.randint(1, 5)) for w in rng.sample(ws, rng.randint(1, 4))]
        tm = make(core, p, split=split, now=NOW + block)
        assert tm.code is None, tm.error
        blk = finish(p, tm)
        parent = core.tree.view_of(core.tree.get(core.tip.id))
        apply_block_ex(p, core.tip.state, parent, blk)                    # the library accepts it
        assert core.offer_block("p", blk, NOW + block).status == "accepted"
        assert core.tip.height == block + 1
        nonce = {w.addr: core.tip.state.get(w.addr).nonce for w in ws}
        anonce = core.tip.state.admin_nonce
    core.close()
