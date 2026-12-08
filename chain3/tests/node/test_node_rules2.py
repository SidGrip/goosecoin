"""The fix round on the waiting list and the template: F-2, F-4, F-5, F-6, F-8, F-9 (07 §3, §4)."""
import pytest

from goose3 import chain as gchain, codec, crypto
from goose3.state import State, map_accounts

import nodehelp
from nodehelp import NOW, open_core, rich_params
from goosenode import Limits
from helpers import fast, short
from sim import Sim

BURN_ = bytes(32)


@pytest.fixture(scope="module")
def base():
    return fast()


@pytest.fixture()
def counts(monkeypatch):
    """Counts of the ML-DSA signature checks."""
    c = {"mldsa": 0}
    real = crypto.verify
    monkeypatch.setattr(crypto, "verify", lambda *a, **k: (c.__setitem__("mldsa", c["mldsa"] + 1), real(*a, **k))[1])
    return c


def offer(core, peer, tx, now=NOW):
    return core.offer_tx(peer, tx.encode(), now)


def hdrs(blocks):
    return [b[:194] for b in blocks]


# ------------------------------------------------------------------------------------------------ F-2

def _next_admin_nonce(state):
    return State.from_accounts(dict(state.accounts), mined=state.mined, admin_nonce=state.admin_nonce + 1, sci=state.sci)


def _change_core(tmp_path, change, balance=100_000, name="n"):
    base_p = fast(VERSION_SCHEDULE=((0, 1), (3, 2)), STATE_CHANGES=((2, change),))
    p, ws = rich_params(base_p, 3, balance=balance)
    c = gchain.Chain(p)
    k = open_core(tmp_path, p, name=name)
    for _ in range(2):
        assert k.offer_block("x", c.extend(ws[2].addr), NOW).status == "accepted"
    return p, ws, c, k


def test_F2_A_an_admin_entry_right_for_the_state_after_the_change_is_taken_and_goes_into_the_template(tmp_path):
    p, ws, c, k = _change_core(tmp_path, _next_admin_nonce)
    admin = gchain.admin_wallet()
    e0, e1 = (admin.admin_entry(p, n) for n in (0, 1))
    assert offer(k, "x", e1).status == "accepted"                    # right for the block that reads S'
    assert offer(k, "x", e0).code == "E_ADMIN_NONCE"
    t = k.template(ws[2].addr, [(ws[2].addr, 1)], NOW)
    assert t.code is None and len(codec.decode_body(p, 2, t[1]).txs) == 1   # T09: a template that starts from S loses it
    k.close()


def test_F2_A2_an_admin_entry_that_stops_passing_at_the_boundary_is_dropped_and_nothing_raises(tmp_path):
    p, ws, c, k = _change_core(tmp_path, _next_admin_nonce)
    admin = gchain.admin_wallet()
    e = [admin.admin_entry(p, n) for n in range(3)]
    k.waiting.admin.clear()
    # n=0 waits (the change is not yet in the view of the block before the boundary: the tip is 2, so offer it as the
    # entry of the old state by putting it in directly, as a node that had it before the tip moved)
    k.waiting._add(k.waiting._new_entry(e[0].encode(), e[0], NOW))
    assert k.offer_block("x", c.extend(ws[2].addr), NOW).status == "accepted"     # the boundary block, no admin entry
    assert k.waiting_txs() == [] and k.tip.state.admin_nonce == 1
    assert offer(k, "anyone", e[2]).code == "E_ADMIN_NONCE"
    assert offer(k, "anyone", e[1]).status == "accepted"
    k.close()


def test_F2_B_a_change_that_lowers_a_balance_never_raises_out_of_the_offer(tmp_path):
    holder = {}

    def cut(state):
        return map_accounts(state, lambda a, acc: setattr(acc, "balance", acc.balance // 10) if a == holder["w0"] else None)

    base_p = fast()
    _, ws0 = rich_params(base_p, 3, balance=100_000)
    holder["w0"] = ws0[0].addr
    p, ws, c, k = _change_core(tmp_path, cut, balance=100_000_000)
    assert ws[0].addr == holder["w0"]
    big = ws[0].send(p, BURN_, 50_000_000, p.MIN_FEE, nonce=0)
    r = offer(k, "x", big)
    assert r.status == "rejected" and r.code == "E_TX_FUNDS"            # judged against S', where w0 has 10,000,000
    small = ws[0].send(p, BURN_, 5_000_000, p.MIN_FEE, nonce=0)
    rr = offer(k, "x", small)
    assert rr.status == "accepted", (rr.code, p.MIN_FEE)
    assert k.offer_block("x", c.extend(ws[2].addr), NOW).status == "accepted"
    assert k.tip.state.get(ws[0].addr).balance == 10_000_000
    nxt = ws[0].send(p, BURN_, 10, p.MIN_FEE, nonce=1)
    assert offer(k, "anyone", nxt).status == "accepted"              # the waiting `small` is still right in S'
    k.close()


def test_F2_C_an_entry_the_template_leaves_out_leaves_the_list_with_the_same_senders_later_nonces(tmp_path, base):
    p, ws = rich_params(base, 3, balance=1_500_000)        # covers one send of 80,000 with the 0.01 GOOSE fee, not two
    k = open_core(tmp_path, p)
    t = [ws[0].send(p, BURN_, 80_000, p.MIN_FEE, nonce=0), ws[0].send(p, BURN_, 80_000, p.MIN_FEE, nonce=1),
         ws[0].send(p, BURN_, 10, p.MIN_FEE, nonce=2)]
    w = k.waiting
    for x in t:                                         # made to wait without the checks of the offer
        w._add(w._new_entry(x.encode(), x, NOW))
    other = ws[1].send(p, BURN_, 10, p.MIN_FEE, nonce=0)
    assert offer(k, "x", other).status == "accepted"
    tm = k.template(ws[2].addr, [(ws[2].addr, 1)], NOW)
    assert tm.code is None
    assert sorted(k.waiting_txs()) == sorted([t[0].encode(), other.encode()])      # nonce 1 failed, nonce 2 went with it
    k.close()


# ------------------------------------------------------------------------------------------------ F-4

def test_F4_expiry_goes_by_each_entrys_own_time_whatever_the_order_of_the_list(tmp_path, base):
    p, ws = rich_params(base, 4, balance=10 ** 8)
    c = gchain.Chain(p)
    k = open_core(tmp_path, p)
    a, b = ws[0], ws[1]
    a0, a1 = a.send(p, BURN_, 100, p.MIN_FEE, nonce=0), a.send(p, BURN_, 100, p.MIN_FEE, nonce=1)
    b0 = b.send(p, BURN_, 100, p.MIN_FEE, nonce=0)
    T0 = NOW
    offer(k, "x", a0, T0), offer(k, "x", a1, T0)
    offer(k, "x", b0, T0 + 40000)
    assert k.offer_block("x", c.extend(ws[3].addr, txs=[a0]), T0 + 40001).status == "accepted"
    assert sorted(k.waiting_txs()) == sorted([a1.encode(), b0.encode()])
    k.tick(T0 + 24 * 3600 + 1)
    assert k.waiting_txs() == [b0.encode()]                              # a1 (seen T0) went though it is last in the list
    k.tick(T0 + 40000 + 24 * 3600)
    assert k.waiting_txs() == []
    k.close()


def test_F4_a_replacement_starts_its_own_24_hours(tmp_path, base):
    p, ws = rich_params(base, 2)
    k = open_core(tmp_path, p)
    t = ws[0].send(p, BURN_, 100, p.MIN_FEE, nonce=0)
    higher = ws[0].send(p, BURN_, 100, p.MIN_FEE + 10, nonce=0)
    offer(k, "x", t, NOW)
    assert offer(k, "x", higher, NOW + 3600).status in ("accepted", "replaced")
    k.tick(NOW + 24 * 3600 + 1)
    assert k.waiting_txs() == [higher.encode()]
    k.tick(NOW + 3600 + 24 * 3600)
    assert k.waiting_txs() == []
    k.close()


# ------------------------------------------------------------------------------------------------ F-5

def test_F5_what_comes_back_after_a_switch_keeps_to_the_bounds_the_lowest_fee_leaves_first(tmp_path, base):
    p, ws = rich_params(base, 6, balance=10 ** 8)
    k = open_core(tmp_path, p, limits=Limits(WAIT_TXS=3))
    A = gchain.Chain(p)
    gone = [ws[0].send(p, BURN_, 10, p.MIN_FEE + 1000 * (i + 1), nonce=i) for i in range(3)]      # high fees
    assert k.offer_block("x", A.extend(ws[5].addr, txs=gone), NOW).status == "accepted"
    mine = [w.send(p, BURN_, 10, p.MIN_FEE + 10 * (i + 1), nonce=0) for i, w in enumerate(ws[1:4])]
    for t in mine:
        assert offer(k, "x", t).status == "accepted"
    B = gchain.Chain(p)
    bb = [B.extend(ws[4].addr, extranonce=7), B.extend(ws[4].addr, extranonce=7)]
    k.offer_headers("x", hdrs(bb), NOW)
    for b in bb:
        k.offer_body("x", k._bid(b[:194]), b[194:], NOW)
    assert k.tip.height == 2
    left = k.waiting_txs()
    assert len(left) == 3 and len(k.waiting.by_seq) == 3
    assert all(g.encode() in left for g in gone)                      # the three with the highest fees stay, a's chain whole
    k.close()


# ------------------------------------------------------------------------------------------------ F-6

def test_F6_a_full_list_the_newcomer_must_beat_the_lowest_fee_and_of_equal_fees_the_one_taken_last_leaves(tmp_path, base):
    p, ws = rich_params(base, 5)
    k = open_core(tmp_path, p, limits=Limits(WAIT_TXS=3))
    f = p.MIN_FEE
    t = [ws[i].send(p, BURN_, 10, f + 5, nonce=0) for i in range(3)]          # three of the same fee, taken in this order
    for x in t:
        assert offer(k, "x", x).status == "accepted"
    assert offer(k, "x", ws[3].send(p, BURN_, 10, f + 5, nonce=0)).status == "too_cheap"        # equal is not beating
    assert offer(k, "x", ws[3].send(p, BURN_, 10, f + 6, nonce=0)).status == "accepted"
    left = k.waiting_txs()
    assert t[2].encode() not in left and t[0].encode() in left and t[1].encode() in left        # the last taken left
    k.close()


def test_F6_nothing_leaves_when_the_newcomer_does_not_fit_before_it_meets_a_fee_not_below_its_own(tmp_path, base):
    p, ws = rich_params(base, 4)
    k = open_core(tmp_path, p, limits=Limits(WAIT_TXS=2))
    f = p.MIN_FEE
    big = ws[0].send(p, BURN_, 10, f + 1, nonce=0)
    k_hi = ws[1].send(p, BURN_, 10, f + 50, nonce=0)
    offer(k, "x", big), offer(k, "x", k_hi)
    before = k.waiting_txs()
    # the newcomer depends on `big` (same sender, nonce 1): `big` is the lowest and would have to leave with it
    dep = ws[0].send(p, BURN_, 10, f + 40, nonce=1)
    assert offer(k, "x", dep).status == "too_cheap"
    assert k.waiting_txs() == before
    k.close()


def test_F6_admin_entries_8(tmp_path, base):
    p, ws = rich_params(base, 2)
    k = open_core(tmp_path, p)
    admin = gchain.admin_wallet()
    out = [offer(k, "x", admin.admin_entry(p, n)) for n in range(10)]
    assert [r.status for r in out[:8]] == ["accepted"] * 8
    assert out[8].status == "limited" and out[8].code == "ADMIN_FULL"
    k.close()


# ------------------------------------------------------------------------------------------------ F-8, F-9

def _snap(p, export_time, base_height=3):
    return gchain.make_snapshot(p, export_time, base_height, [(1, bytes([1]) * 32, 0)], [(1, 5000, p.SCI_TEAM)])


def test_F8_a_snapshot_later_than_the_tip_but_not_than_the_clock_is_kept_aside_and_the_template_carries_it(tmp_path, base):
    p, ws = rich_params(base, 2)
    k = open_core(tmp_path, p)
    c = gchain.Chain(p)
    for _ in range(10):
        k.offer_block("p", c.extend(ws[0].addr), NOW)
    t = k.tip.time
    s = _snap(p, t + 30)
    r = k.offer_snapshot("p", s.encode(), t + 60)
    assert (r.status, r.code, r.penalty, r.relay) == ("early", None, 0, False)
    assert k.waiting_snapshot() is None
    assert k.offer_snapshot("p", s.encode(), t + 60).status == "known"
    assert k.offer_snapshot("p", _snap(p, t + 10 ** 6).encode(), t + 60).code == "E_SNAP_TIME"
    m = ws[1].addr
    tm = k.template(m, [(m, 1)], t + 60)
    assert tm.code is None and len(codec.decode_body(p, 1, tm[1]).snapshots) == 1
    k.close()


def test_F8_the_one_kept_aside_is_judged_again_after_a_new_tip_and_the_result_carries_a_snapshot_event(tmp_path, base):
    p, ws = rich_params(base, 2)
    k = open_core(tmp_path, p)
    c = gchain.Chain(p)
    for _ in range(10):
        k.offer_block("p", c.extend(ws[0].addr), NOW)
    t = k.tip.time
    s = _snap(p, t + 30)
    assert k.offer_snapshot("p", s.encode(), t + 60).status == "early"
    r = k.offer_block("p", c.extend(ws[0].addr), NOW)                  # the next block's time is past the export
    assert r.status == "accepted"
    assert k.tip.time >= t + 30
    assert any(e.kind == "snapshot" for e in r.events)
    assert k.waiting_snapshot() == s.encode()
    k.close()


def test_F9_no_template_while_not_ready(tmp_path, base):
    p = base
    m = gchain.Wallet.from_int(5).addr
    k = open_core(tmp_path, p, min_work=10 ** 9)
    t = k.template(m, [(m, 1)], NOW)
    assert k.ready(NOW) is False and t.code == "NOT_READY" and t[0] is None
    k.close()
    k = open_core(tmp_path, p, name="b")
    k._version_work = k.tip.work + 10 ** 70             # a newer-version chain far ahead of the tip (07 §5)
    k._version_update()
    assert k.version_state() == "blocking" and [a["kind"] for a in k.alarms()] == ["version"]
    assert k.template(m, [(m, 1)], NOW).code == "NOT_READY"
    k.close()
