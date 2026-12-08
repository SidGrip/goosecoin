"""08 §4 to §6: the checks of a snapshot, what it does to the science state, bookings, oracle sets and the
gains of a payout day. The three table-driven rules are at the end of the checks and of the effects."""
import pytest

from goose3 import science
from goose3.chain import make_snapshot, oracle_keys
from goose3.errors import BlockError
from goose3.params import POOL
from goose3.state import State, View, ZERO32

from helpers import acct, sci_of, short, user

P = short()
KEYS = oracle_keys(P)
A1, A2, A3, A4 = (bytes([i]) * 32 for i in (11, 12, 13, 14))
CAP, FLOOR, TEAM = P.CAP_MILLI, P.FLOOR_MILLI, P.SCI_TEAM
R, SA, W = P.REBIND_BLOCKS, P.SNAP_AGE_BLOCKS, P.WINDOW_BLOCKS


def state(users=(), accounts=None, last_export=0, next_oracles=None, params=P):
    accounts = accounts if accounts is not None else {}
    for u in users:
        accounts.setdefault(u.addr, acct())
    return State.from_accounts(accounts, sci=sci_of(params, users, last_export=last_export,
                                                    next_oracles=next_oracles))


def snap(export_time=100, base_height=50, confirms=(), entries=(), signers=None, params=P):
    return make_snapshot(params, export_time, base_height, confirms=confirms, entries=entries, signers=signers,
                         keys=oracle_keys(params))


def code(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except BlockError as e:
        return e.code
    return None


def chk(S, sn, h=60, time=1000, sigs=False):
    return code(science.check_snapshot, P, S, sn, h, time, sigs)


# ---------------------------------------------------------------- 08 §4.1

def test_snapshot_addrs():
    assert code(science.check_snapshot_addrs, snap(confirms=[(1, A1, 0)])) is None
    assert code(science.check_snapshot_addrs, snap(confirms=[(1, POOL, 0)])) == "E_SNAP_ADDR"
    assert code(science.check_snapshot_addrs, snap(confirms=[(1, b"goosecoin-2/\x00\x00" + bytes(18), 0)])) is None   # a plain address
    assert code(science.check_snapshot_addrs, snap(confirms=[(1, A1, 0), (2, bytes(32), 1)])) == "E_SNAP_ADDR"


# ---------------------------------------------------------------- 08 §4.2 c: time

@pytest.mark.parametrize("last, export, h, time, base, ok", [
    (0, 1, 60, 1000, 59, True),
    (5, 5, 60, 1000, 59, False),          # export_time must be above last_export
    (5, 6, 60, 1000, 59, True),
    (0, 1000, 60, 1000, 59, True),        # export_time == header time is allowed
    (0, 1001, 60, 1000, 59, False),
    (0, 1, 60, 1000, 60, False),          # base_height must be below h
    (0, 1, 60, 1000, 48, True),           # age exactly SNAP_AGE_BLOCKS
    (0, 1, 60, 1000, 47, False),          # one more
    (0, 1, 60, 1000, 0, False),
])
def test_check_c(last, export, h, time, base, ok):
    S = state(last_export=last)
    got = chk(S, snap(export_time=export, base_height=base), h, time)
    assert got == (None if ok else "E_SNAP_TIME")


# ---------------------------------------------------------------- d: signers

def test_check_d():
    S = state()
    assert chk(S, snap(signers=[0, 1])) is None
    assert chk(S, snap(signers=[0, 1, 2])) is None
    assert chk(S, snap(signers=[0])) == "E_SNAP_SIGNERS"                # fewer than k = 2
    assert chk(S, snap(signers=[])) == "E_SNAP_SIGNERS"
    # a bit at or above the number of keys (3)
    sn = snap(signers=[0, 1])
    sn.signers = 0b1011
    sn.sigs = sn.sigs + [bytes(2420)]
    assert chk(S, sn) == "E_SNAP_SIGNERS"


def test_check_d_uses_the_set_in_force_at_h():
    new_keys = [KEYS[0], KEYS[1]]
    S = state(next_oracles=(1, tuple(new_keys), 60))
    assert chk(S, snap(signers=[0]), h=59) == "E_SNAP_SIGNERS"          # old set, k = 2
    assert chk(S, snap(signers=[0]), h=60) is None                       # new set, k = 1
    assert chk(S, snap(signers=[2]), h=60) == "E_SNAP_SIGNERS"           # position 2 does not exist in the new set
    assert chk(S, snap(signers=[2, 0]), h=59) is None


# ---------------------------------------------------------------- h: signatures

def test_check_h():
    S = state()
    sn = snap(signers=[0, 1, 2])
    assert chk(S, sn, sigs=True) is None
    sn.sigs[1] = bytes([sn.sigs[1][0] ^ 1]) + sn.sigs[1][1:]
    assert code(science.check_snapshot, P, S, sn, 60, 1000, True) == "E_SNAP_SIG"
    assert chk(S, sn, sigs=False) is None
    other = snap(signers=[0, 1], base_height=51)
    other.sigs = snap(signers=[0, 1]).sigs                                 # signatures of another core
    assert code(science.check_snapshot, P, S, other, 60, 1000, True) == "E_SNAP_SIG"


# ---------------------------------------------------------------- f: entries of unknown users

def test_check_f():
    S = state([user(1, A1)])
    assert chk(S, snap(entries=[(1, 5, TEAM)])) is None
    assert chk(S, snap(entries=[(2, 5, TEAM)])) == "E_SNAP_USER"
    assert chk(S, snap(entries=[(0, 5, TEAM)])) == "E_SNAP_USER"
    assert chk(S, snap(confirms=[(2, A2, 0)], entries=[(2, 5, TEAM)])) is None     # the confirm creates it
    assert chk(S, snap(confirms=[(2, A2, 0)], entries=[(3, 5, TEAM)])) == "E_SNAP_USER"


# ---------------------------------------------------------------- e: confirms (table-driven)

def u1(**kw):
    base = dict(since=0, move_to=ZERO32, move_at=0)
    base.update(kw)
    return user(1, A1, **base)


# (name, users, accounts-extra {addr: unused}, confirm, h, ok)
E_TABLE = [
    # a move without the old wallet's signature (how 0): at or after move_at
    ("ask at move_at", [u1(move_at=100)], {}, (1, A2, 0), 100, True),
    ("ask one before move_at", [u1(move_at=100)], {}, (1, A2, 0), 99, False),
    ("ask after move_at", [u1(move_at=100)], {}, (1, A2, 0), 101, True),
    ("ask with move_at 0", [u1()], {}, (1, A2, 0), 60, True),
    ("ask, finish the wait, at move_at", [u1(move_to=A2, move_at=100)], {}, (1, A2, 0), 100, True),
    ("ask, finish the wait, before move_at", [u1(move_to=A2, move_at=100)], {}, (1, A2, 0), 99, False),
    ("ask, another address while waiting", [u1(move_to=A2, move_at=100)], {}, (1, A3, 0), 100, True),
    # how 1, the agreed move: REBIND_BLOCKS after since
    ("agreed at since+REBIND", [u1(since=10)], {}, (1, A2, 1), 10 + R, True),
    ("agreed one before", [u1(since=10)], {}, (1, A2, 1), 10 + R - 1, False),
    ("agreed ignores move_at", [u1(since=10, move_at=500)], {}, (1, A2, 1), 10 + R, True),
    # how 2, keep
    ("keep with a waiting move", [u1(move_to=A2, move_at=100)], {}, (1, A1, 2), 5, True),
    ("keep without a waiting move", [u1()], {}, (1, A1, 2), 60, False),
    ("keep with another address", [u1(move_to=A2, move_at=100)], {}, (1, A3, 2), 60, False),
    # a new user: only how 0
    ("new user asked", [], {}, (7, A2, 0), 60, True),
    ("new user agreed", [], {}, (7, A2, 1), 60, False),
    ("new user keep", [], {}, (7, A2, 2), 60, False),
    # the address of any user in S
    ("ask for the user's own address", [u1()], {}, (1, A1, 0), 60, False),
    ("ask for another user's address", [u1(), user(2, A2)], {}, (1, A2, 0), 60, False),
    ("agreed for another user's address", [u1(), user(2, A2)], {}, (1, A2, 1), 60, False),
    ("new user for a user's address", [u1()], {}, (7, A1, 0), 60, False),
]


@pytest.mark.parametrize("name, users, bl, confirm, h, ok", E_TABLE, ids=[t[0] for t in E_TABLE])
def test_check_e_table(name, users, bl, confirm, h, ok):
    S = state(users, {a: acct(balance=1) for a in bl})
    got = chk(S, snap(confirms=[confirm], base_height=h - 1, export_time=1), h)
    assert got == (None if ok else "E_SNAP_CONFIRM"), name


def test_a_move_without_the_old_wallet_starts_once_per_rebind_blocks():
    """The wait starts at h0 (move_at = h0 + REBIND_BLOCKS). Another wait can start only from move_at on, and
    the first one is complete only by a second ask at or after move_at."""
    h0 = 40
    S = state([u1(move_at=0)])
    assert chk(S, snap(confirms=[(1, A2, 0)], base_height=h0 - 1), h0) is None
    view = View(S)
    science.apply_snapshot(P, view, snap(confirms=[(1, A2, 0)], export_time=h0), h0)
    S2 = view.build()
    U = S2.sci.users[1]
    assert (U.addr, U.move_to, U.move_at) == (A1, A2, h0 + R)
    for h, ok in ((h0 + 1, False), (h0 + R - 1, False), (h0 + R, True), (h0 + R + 7, True)):
        for a in (A2, A3):                         # finishing and starting another
            got = chk(S2, snap(confirms=[(1, a, 0)], base_height=h - 1, export_time=h0 + 1), h)
            assert got == (None if ok else "E_SNAP_CONFIRM"), (h, a)
    # the move itself does not push move_at
    view = View(S2)
    science.apply_snapshot(P, view, snap(export_time=200, confirms=[(1, A2, 0)]), h0 + R)
    U = view.build().sci.users[1]
    assert (U.addr, U.move_to, U.move_at, U.since) == (A2, ZERO32, h0 + R, h0 + R)


# ---------------------------------------------------------------- no blacklist: an address with coins is like any other

@pytest.mark.parametrize("confirm", [(7, A2, 0), (1, A2, 0), (1, A2, 1)])
def test_an_address_that_holds_coins_may_be_linked_and_moved_to(confirm):
    """goosecoin-3 has no blacklist (g, 2026-12-02): nothing in check e looks at the account of an address."""
    S = state([u1()] if confirm[0] == 1 else [], {A2: acct(balance=5, held=[(7, 90)])})
    assert chk(S, snap(confirms=[confirm], base_height=59, export_time=1), 60) is None


def test_two_confirms_for_one_address():
    S = state()
    assert chk(S, snap(confirms=[(1, A1, 0), (2, A2, 0)])) is None
    assert chk(S, snap(confirms=[(1, A1, 0), (2, A1, 0)])) == "E_SNAP_CONFIRM"


# ---------------------------------------------------------------- effects: confirms (08 §5, C7)

def run(users, sn, h=60):
    S = state(users)
    view = View(S)
    science.apply_snapshot(P, view, sn, h)
    return view.build()


def test_effect_new_user():
    S = run([], snap(export_time=777, confirms=[(4, A1, 0)]), 60)
    U = S.sci.users[4]
    assert (U.addr, U.since, U.move_to, U.move_at, U.milli, U.team, U.at, U.elig) == (A1, 60, ZERO32, 0, 0, 0, 0, 0)
    assert list(U.booked) == [60, 0]
    assert S.sci.last_export == 777 and S.sci.by_addr[A1] == 4 and S.sci.sorted_ids == [4]


def test_effect_ask_starts_a_wait():
    S = run([u1()], snap(confirms=[(1, A2, 0)]), 60)
    U = S.sci.users[1]
    assert (U.addr, U.since, U.move_to, U.move_at) == (A1, 0, A2, 60 + R)
    assert S.sci.moves == {A2: 1} and S.sci.by_addr == {A1: 1}


def test_effect_ask_completes_a_wait():
    S = run([u1(move_to=A2, move_at=70)], snap(confirms=[(1, A2, 0)]), 80)
    U = S.sci.users[1]
    assert (U.addr, U.since, U.move_to, U.move_at) == (A2, 80, ZERO32, 70)
    assert S.sci.by_addr == {A2: 1} and S.sci.moves == {}


def test_effect_ask_for_another_target_replaces_the_wait():
    S = run([u1(move_to=A2, move_at=70)], snap(confirms=[(1, A3, 0)]), 80)
    U = S.sci.users[1]
    assert (U.addr, U.move_to, U.move_at) == (A1, A3, 80 + R)
    assert S.sci.moves == {A3: 1}


def test_effect_agreed_moves_at_once_and_drops_a_wait():
    S = run([u1(since=3, move_to=A3, move_at=500)], snap(confirms=[(1, A2, 1)]), 60)
    U = S.sci.users[1]
    assert (U.addr, U.since, U.move_to, U.move_at) == (A2, 60, ZERO32, 500)
    assert S.sci.by_addr == {A2: 1} and S.sci.moves == {}


def test_effect_keep_drops_the_wait():
    S = run([u1(move_to=A2, move_at=70)], snap(confirms=[(1, A1, 2)]), 60)
    U = S.sci.users[1]
    assert (U.addr, U.since, U.move_to, U.move_at) == (A1, 0, ZERO32, 70)
    assert S.sci.moves == {}


def test_effects_leave_the_base_state_alone():
    S = state([u1()])
    root = S.root() if hasattr(S, "root") else None
    view = View(S)
    science.apply_snapshot(P, view, snap(confirms=[(1, A2, 0)], entries=[(1, 9, TEAM)]), 60)
    assert S.sci.users[1].move_to == ZERO32 and S.sci.users[1].milli == 0 and S.sci.last_export == 0
    assert root is None or S.root() == root


# ---------------------------------------------------------------- effects: entries and the cap on a rise

# (name, old milli, old team, new milli, new team, old elig, expected elig)
RISE_TABLE = [
    ("rise below the cap", 100, TEAM, 250, TEAM, 7, 7 + 150),
    ("rise equal to the cap", 0, TEAM, CAP, TEAM, 0, CAP),
    ("rise one above the cap", 0, TEAM, CAP + 1, TEAM, 0, CAP),
    ("a huge rise", 5, TEAM, (1 << 63) - 1, TEAM, 3, 3 + CAP),
    ("no rise", 100, TEAM, 100, TEAM, 4, 4),
    ("a fall", 100, TEAM, 40, TEAM, 4, 4),
    ("a fall does not undo", 100, TEAM, 0, TEAM, 9, 9),
    ("old team is another", 100, 5, 900, TEAM, 4, 4),
    ("new team is another", 100, TEAM, 900, 5, 4, 4),
    ("neither is the team", 100, 5, 900, 5, 4, 4),
    ("first sight of the team", 0, 0, 900, TEAM, 0, 0),
    ("sum stops at 2^64-1", 0, TEAM, CAP, TEAM, (1 << 64) - 1 - 5, (1 << 64) - 1),
    ("sum exactly 2^64-1", 0, TEAM, 5, TEAM, (1 << 64) - 6, (1 << 64) - 1),
]


@pytest.mark.parametrize("name, m0, t0, m1, t1, e0, e1", RISE_TABLE, ids=[t[0] for t in RISE_TABLE])
def test_the_cap_on_a_rise(name, m0, t0, m1, t1, e0, e1):
    S = run([user(1, A1, elig=e0, booked=[(0, e0)], milli=m0, team=t0, at=1)], snap(entries=[(1, m1, t1)]), 60)
    U = S.sci.users[1]
    assert (U.elig, U.milli, U.team, U.at) == (e1, m1, t1, 60), name


def test_two_rises_each_capped_once():
    S = run([user(1, A1, milli=0, team=TEAM)], snap(entries=[(1, 5 * CAP, TEAM)]), 60)
    assert S.sci.users[1].elig == CAP
    view = View(S)
    science.apply_snapshot(P, view, snap(export_time=300, entries=[(1, 10 * CAP, TEAM)]), 70)
    assert view.build().sci.users[1].elig == 2 * CAP          # a second rise, a second cap: the cap is per rise


def test_entries_of_a_confirmed_new_user():
    S = run([], snap(confirms=[(4, A1, 0)], entries=[(4, 123, TEAM)]), 60)
    U = S.sci.users[4]
    assert (U.milli, U.team, U.at, U.elig) == (123, TEAM, 60, 0)        # the old team was 0: no rise


# ---------------------------------------------------------------- C7 second part: bookings

def test_bookings_for_members():
    users = [user(1, A1, elig=10, booked=[(0, 0)]), user(2, A2, elig=0, booked=[(0, 0)]),
             user(3, A3, elig=5, booked=[(0, 0), (30, 5)])]
    S = state(users)
    view = View(S)
    science.book(P, view, [A1, A2, A3, A4], 40)
    out = view.build().sci.users
    assert list(out[1].booked) == [0, 0, 40, 10]
    assert list(out[2].booked) == [0, 0]                    # elig not above the latest booking
    assert list(out[3].booked) == [0, 0, 30, 5]
    view = View(S)
    science.book(P, view, [A2], 40)
    assert list(view.build().sci.users[1].booked) == [0, 0]  # not a member of this block


def test_booking_sees_the_confirms_of_the_same_block():
    S = state([user(1, A1, elig=10, booked=[(0, 0)])])
    view = View(S)
    science.apply_snapshot(P, view, snap(confirms=[(1, A2, 1)]), 40)       # the user now pays A2
    science.book(P, view, [A1], 40)
    assert list(view.build().sci.users[1].booked) == [0, 0]
    science.book(P, view, [A2], 40)
    assert list(view.build().sci.users[1].booked) == [0, 0, 40, 10]


# ---------------------------------------------------------------- C6 and D: oracle sets

def test_c6_swap():
    S = state(next_oracles=(1, (KEYS[0][0],), 50))
    for h, swapped in ((49, False), (50, True), (51, True)):
        view = View(S)
        science.oracles_fall_due(view, h)
        out = view.build().sci
        assert (out.next_oracles is None) == swapped
        assert out.oracles == ((1, (KEYS[0][0],)) if swapped else (P.ORACLE_K, P.ORACLE_KEYS))


def test_d_oracle_sets_in_body_order_last_wins():
    from goose3.chain import admin_wallet, make_body
    T = admin_wallet()
    t1 = T.oracle_set(P, 1, 1, [KEYS[0][0]])
    t2 = T.oracle_set(P, 2, 2, [KEYS[1][0], KEYS[2][0]])
    S = state()
    view = View(S)
    science.apply_oracle_sets(P, view, make_body(txs=[t1, t2]), 33)
    n = view.sci.next_oracles
    assert n[0] == 2 and n[1] == tuple(sorted([KEYS[1][0], KEYS[2][0]])) and n[2] == 33 + P.ORACLE_DELAY_BLOCKS
    view = View(S)
    science.apply_oracle_sets(P, view, make_body(txs=[]), 33)
    assert view.sci.next_oracles is None


# ---------------------------------------------------------------- 08 §6: the gains of a payout day

def gstate(users, accounts=None, params=P):
    return state(users, accounts, params=params)


def gain_of(S, h, params=P):
    return science.gains(params, S, h)


def test_gain_boundary_and_earliest():
    # tip = 30, boundary = 10: the latest booking at or before height 10 counts as "then"
    S = gstate([user(1, A1, booked=[(0, 0), (10, 100), (25, 5000)], elig=5000),
                user(2, A2, booked=[(0, 0), (11, 100), (25, 5000)], elig=5000),
                user(3, A3, booked=[(15, 200), (18, 1900)], elig=1900)])
    g = gain_of(S, 31)
    assert g == {A1: 4900, A2: 5000, A3: 1700}


def test_gain_young_chain_uses_zero_boundary():
    S = gstate([user(1, A1, booked=[(0, 0), (3, 4000)], elig=4000)])
    assert gain_of(S, 10) == {A1: 4000}                    # tip 9 < WINDOW: boundary 0, then = booking at 0


def test_gain_cap_then_floor():
    S = gstate([user(1, A1, booked=[(0, 0), (25, CAP + 5)], elig=CAP + 5),
                user(2, A2, booked=[(0, 0), (25, FLOOR - 1)], elig=FLOOR - 1),
                user(3, A3, booked=[(0, 0), (25, FLOOR)], elig=FLOOR)])
    assert gain_of(S, 31) == {A1: CAP, A3: FLOOR}


def test_gain_one_rise_counts_for_one_window():
    # one rise of CAP booked at 5 and one at 25; elig is the sum
    S = gstate([user(1, A1, booked=[(0, 0), (5, CAP), (25, 2 * CAP)], elig=2 * CAP)])
    assert gain_of(S, 31) == {A1: CAP}                     # window (10, 30]: only the second rise
    assert gain_of(S, 21) == {A1: CAP}                     # tip 20, boundary 0: then = booking at 0 -> 2*CAP capped to CAP
    S = gstate([user(1, A1, booked=[(0, 0), (5, CAP), (25, 2 * CAP)], elig=2 * CAP)])
    assert gain_of(S, 51) == {}                            # tip 50, boundary 30: no rise inside the window


def test_gain_sum_of_two_rises_in_one_window_is_capped_once():
    S = gstate([user(1, A1, booked=[(0, 0), (12, CAP), (25, 2 * CAP)], elig=2 * CAP)])
    assert gain_of(S, 31) == {A1: CAP}


def test_gain_min_accounts():
    P2 = short(MIN_ACCOUNTS=2)
    S = gstate([user(1, A1, booked=[(0, 0), (25, 5000)], elig=5000), user(2, A2, booked=[(0, 0), (2, 1)], elig=1)], params=P2)
    assert gain_of(S, 31, P2) == {}                        # only A1 has a gain: one below MIN_ACCOUNTS
    S = gstate([user(1, A1, booked=[(0, 0), (25, 5000)], elig=5000), user(2, A2, booked=[(0, 0), (25, 5000)], elig=5000)],
               params=P2)
    assert gain_of(S, 31, P2) == {A1: 5000, A2: 5000}


def test_gain_follows_the_address_the_user_pays_now():
    S = gstate([user(1, A2, booked=[(0, 0), (25, 5000)], elig=5000)])
    assert gain_of(S, 31) == {A2: 5000}
