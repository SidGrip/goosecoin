import hashlib
import random
import struct
from array import array

import pytest

from goose3 import state as st
from goose3.params import BURN, POOL, VAULT
from goose3.state import Account, State, View

from helpers import acct, addr, fast, sci_of, short, user

P = fast()
Z = bytes(32)


def u64(*xs):
    return b"".join(struct.pack("<Q", x) for x in xs)


def ext_by_hand(p, sci):
    """08 §7 written out here from the text, from the fields of the science state."""
    def set_bytes(k, keys):
        return bytes([k, len(keys)]) + b"".join(keys)
    k, keys = sci.oracles
    n = sci.next_oracles
    oh = p.H("oracles", set_bytes(k, keys) + (b"\x00" if n is None else b"\x01" + set_bytes(n[0], n[1]) + u64(n[2])))
    uh = []
    for uid in sorted(sci.users):
        u = sci.users[uid]
        b = b"".join(u64(x, y) for x, y in zip(u.booked[0::2], u.booked[1::2]))
        uh.append(p.H("sci-user", struct.pack("<I", uid) + u.addr + u64(u.since) + u.move_to + u64(u.move_at)
                      + u64(u.milli) + struct.pack("<I", u.team) + u64(u.at, u.elig)
                      + struct.pack("<I", len(u.booked) // 2) + b))
    users_hash = p.H("sci-users", struct.pack("<I", len(uh)) + b"".join(uh))
    days, pool, vault = sci.pile
    return p.H("ext", oh + u64(sci.last_export) + bytes([days]) + u64(pool, vault) + users_hash)


def test_genesis_root_is_the_formula_of_05_5():
    s = P.genesis_state()
    want = P.H("state", u64(0) + u64(0) + ext_by_hand(P, s.sci) + u64(0))
    assert st.state_root(P, s) == st.state_root_naive(P, s) == want == P.genesis_state_root
    assert s.sci.oracles == (P.ORACLE_K, P.ORACLE_KEYS) and s.sci.next_oracles is None
    assert s.sci.last_export == 0 and not s.sci.users and s.sci.pile == (255, 0, 0)


def test_the_pile_is_in_the_ext_root_of_08_7():
    """08 §7: pile_bytes = u8 pile.days || u64 pile.pool || u64 pile.vault, after last_export."""
    assert st.pile_bytes((255, 0, 0)) == b"\xff" + bytes(16)
    assert st.pile_bytes((3, 1, 2)) == b"\x03" + u64(1, 2)
    roots = set()
    for pile in ((255, 0, 0), (0, 0, 0), (3, 0, 0), (3, 7, 0), (3, 0, 7), (2**8 - 2, 2**64 - 1, 2**64 - 1)):
        sci = sci_of(P, pile=pile)
        r = st.ext_root(P, sci)
        assert r == ext_by_hand(P, sci)
        roots.add(r)
    assert len(roots) == 6


def test_leaf_bytes_layout_of_05_3():
    a = bytes([5]) * 32
    acc = acct(balance=100, nonce=2, vesting=[(10, 7)], held=[(20, 30), (21, 31)],
               presence=[4, 5, 6], pk=bytes(1312))
    hh = P.H("held", struct.pack("<I", 2) + u64(20, 30, 21, 31))
    want = (a + u64(100, 2)
            + struct.pack("<I", 1) + u64(10, 7)
            + hh
            + struct.pack("<I", 3) + u64(4, 5, 6))
    assert st.leaf_bytes(a, acc, hh) == want
    assert st.held_hash_naive(P, acc.held) == hh == st.held_hash_cached(P, acc)
    assert st.leaf_hash_naive(P, a, acc) == P.H("leaf", want) == st.leaf_hash_cached(P, a, acc)
    # the smallest leaf: 32 + 8 + 8 + 4 + 32 + 4 = 88 bytes (there is no flags byte: no blacklist, g 2026-12-02)
    assert len(st.leaf_bytes(a, acct(balance=1), Z)) == 88


def random_account(rng, p):
    return acct(balance=rng.randint(0, 10**9), nonce=rng.choice([0, 0, 3]),
                vesting=[(rng.randint(2, 99), rng.randint(1, 2)) for _ in range(rng.choice([0, 0, 2]))],
                held=[(rng.randint(1, 99), 100 + 10 * i) for i in range(rng.choice([0, 0, 3]))],
                presence=sorted(rng.sample(range(1, 200), rng.choice([0, 3, 10]))))


def test_cached_root_equals_naive_root_after_random_changes():
    rng = random.Random(5)
    accounts = {addr(rng): random_account(rng, P) for _ in range(300)}
    users = [user(i, addr(rng), since=i, elig=100 * i, booked=[(i, 10 * i), (i + 5, 100 * i)]) for i in range(1, 40)]
    s = State.from_accounts(accounts, mined=12345, admin_nonce=3, sci=sci_of(P, users))
    assert st.state_root(P, s) == st.state_root_naive(P, s)
    keys = list(s.accounts)
    for step in range(60):
        v = View(s)
        for a in rng.sample(keys, 7):
            w = v.mut(a)
            w.balance += rng.randint(0, 50)
            if rng.random() < 0.5:
                w.presence = w.presence + array("Q", [1000 + step])
        for _ in range(rng.choice([0, 1, 3])):               # a new address
            a = addr(rng)
            v.mut(a).balance = rng.randint(1, 99)
            keys.append(a)
        for a in rng.sample(keys, 2):                        # an address that becomes default leaves the state
            w = v.mut(a)
            w.__init__()
        for uid in rng.sample(sorted(s.sci.users), 3):       # some users change, one is new
            u = v.sci.mut(uid)
            u.elig += 5
            u.booked = u.booked + array("Q", [2000 + step, u.elig])
        v.sci.add_user(user(100 + step, addr(rng), since=step, elig=1, booked=[(step, 1)]))
        v.sci.last_export = step
        v.sci.pile = (step % 5, step, 2 * step)
        s = v.build()
        keys = [k for k in keys if k in s.accounts]
        assert s.sorted_keys == sorted(s.accounts)
        assert st.state_root(P, s) == st.state_root_naive(P, s), step
    st.drop_caches(s)
    assert st.state_root(P, s) == st.state_root_naive(P, s)


def test_an_all_default_address_is_not_in_the_state():
    s = State.from_accounts({bytes([1]) * 32: acct(), bytes([2]) * 32: acct(balance=1)}, sci=sci_of(P, pile=st.PILE_START))
    assert len(s) == 1 and list(s.accounts) == [bytes([2]) * 32]
    v = View(s)
    v.mut(bytes([3]) * 32)                    # touched but still default
    v.mut(bytes([2]) * 32).balance = 0        # back to default: leaves
    s2 = v.build()
    assert len(s2) == 0 and s2.sorted_keys == []
    assert st.state_root(P, s2) == P.genesis_state_root


def test_build_leaves_the_old_state_alone_and_shares_untouched_accounts():
    rng = random.Random(8)
    s = State.from_accounts({addr(rng): random_account(rng, P) for _ in range(20)}, mined=5)
    before = st.state_root(P, s)
    v = View(s)
    k = s.sorted_keys[3]
    v.mut(k).balance += 1
    v.mined += 7
    s2 = v.build()
    assert st.state_root(P, s) == before == st.state_root_naive(P, s)
    assert st.state_root(P, s2) != before
    assert s2.accounts[s.sorted_keys[4]] is s.accounts[s.sorted_keys[4]]
    assert s2.accounts[k] is not s.accounts[k] and s2.mined == 12 and s.mined == 5


def test_state_root_formula_of_05_4():
    rng = random.Random(1)
    s = State.from_accounts({addr(rng): random_account(rng, P) for _ in range(5)}, mined=77, admin_nonce=4,
                            sci=sci_of(P, [user(3, addr(rng), elig=9, booked=[(0, 0), (4, 9)])], last_export=55,
                                       next_oracles=(1, P.ORACLE_KEYS[:2], 99)))
    leaves = b"".join(st.leaf_hash_naive(P, a, s.accounts[a]) for a in sorted(s.accounts))
    assert st.state_root(P, s) == P.H("state", u64(77, 4) + ext_by_hand(P, s.sci) + u64(5) + leaves)
    assert st.state_root_naive(P, s) == st.state_root(P, s)


# ---------------------------------------------------------------- 05 §2 the daily tidy-up

def tidy(p, acc, h):
    w = st.tidy_account(p, acc, h)
    return acc if w is None else w


def test_tidy_presence():
    p = short(DAY_BLOCKS=10)
    w = tidy(p, acct(presence=[30, 40, 41, 49]), 50)
    assert list(w.presence) == [41, 49]          # p + 10 <= 50 goes: 30 and 40
    assert st.tidy_account(p, acct(presence=[41]), 50) is None


def test_tidy_bookings_keep_the_latest_at_or_before_the_boundary():
    p = short(DAY_BLOCKS=10, WINDOW_DAYS=2)      # WINDOW_BLOCKS = 20
    recs = [(1, 10), (5, 20), (30, 40), (45, 50)]
    a = bytes([4]) * 32
    # h = 50: c = 30: bookings with height <= 30 are (1,10), (5,20), (30,40): keep only the latest of them
    w = st.tidy_user(p, user(1, a, booked=recs), 50)
    assert list(w.booked) == [30, 40, 45, 50]
    # below WINDOW_BLOCKS nothing is trimmed
    assert st.tidy_user(p, user(1, a, booked=recs), 19) is None
    # exactly one booking at or before c: unchanged
    assert st.tidy_user(p, user(1, a, booked=[(30, 40), (45, 50)]), 50) is None
    # the other fields are copied
    u = user(1, a, since=3, elig=77, milli=5, team=79, at=4, booked=recs)
    w = st.tidy_user(p, u, 50)
    assert (w.uid, w.addr, w.since, w.elig, w.milli, w.team, w.at) == (1, a, 3, 77, 5, 79, 4)
    assert list(u.booked) == [x for r in recs for x in r]             # the original is untouched


def test_bookings_do_not_expire():
    """05 §2: a user keeps its latest booking for good."""
    p = short(DAY_BLOCKS=10, WINDOW_DAYS=2)
    u = user(1, bytes([4]) * 32, booked=[(5, 1), (10, 2)])
    for h in (49, 50, 60, 5_000, 1_000_000):
        w = st.tidy_user(p, u, h)
        assert list((w or u).booked) == [10, 2]


def test_the_boundary_of_the_tidy_up_is_inclusive():
    p = short(DAY_BLOCKS=10, WINDOW_DAYS=2)
    u = user(1, bytes([4]) * 32, booked=[(10, 1), (20, 2), (30, 3)])
    assert list(st.tidy_user(p, u, 40).booked) == [20, 2, 30, 3]      # c = 20: the booking at 20 counts as old
    assert st.tidy_user(p, u, 39) is None                              # c = 19: only the booking at 10 is old


def test_tidy_runs_on_every_account_on_a_payout_day_and_only_then():
    from goose3.chain import Wallet
    p = short()
    quiet = bytes([9]) * 32
    old = acct(balance=5, presence=[1, 2])
    c = __import__("helpers").chain_at(p, {quiet: old}, 19)
    m = Wallet.from_int(2000)
    c.extend(m.addr)                           # height 20 is a payout day (DAY_BLOCKS = 10)
    assert len(c.state.accounts[quiet].presence) == 0
    c = __import__("helpers").chain_at(p, {quiet: old}, 20)
    c.extend(m.addr)                           # height 21 is not
    assert list(c.state.accounts[quiet].presence) == [1, 2]


def test_held_hash_is_zero_without_tranches_and_cached_by_content():
    acc = acct(balance=1)
    assert st.held_hash_naive(P, acc.held) == Z == st.held_hash_cached(P, acc)
    acc = acct(balance=1, held=[(5, 10), (6, 20)])
    first = st.held_hash_cached(P, acc)
    assert first == st.held_hash_naive(P, acc.held) and acc._held is not None
    cached = acc._held
    assert st.held_hash_cached(P, acc) == first and acc._held is cached      # reused, not re-hashed
    # a copy shares the cache; a changed list is noticed by content
    w = acc.copy()
    assert w._held is cached
    w.held = array("Q", [5, 10, 6, 20, 7, 30])
    assert st.held_hash_cached(P, w) == st.held_hash_naive(P, w.held) != first
    w.held = array("Q", [5, 10, 6, 21])
    assert st.held_hash_cached(P, w) == st.held_hash_naive(P, w.held)
    # a change to a tranche list changes the leaf; the balance alone leaves the held hash alone
    w2 = acc.copy()
    w2.balance += 5
    assert st.leaf_hash_cached(P, bytes(32), w2) == st.leaf_hash_naive(P, bytes(32), w2)
    assert w2._held is cached


def test_the_caches_are_not_shared_between_networks():
    """The same state hashed under two networks: each cached root equals that network's naive root,
    whatever was hashed first (the held cache is keyed on the network's tag as well)."""
    pa = P
    pb = fast(NET_ID="goosecoin-3-rehearsal", POW_ALGO=1)
    a, b = bytes([7]) * 32, bytes([8]) * 32
    accounts = {a: acct(balance=100, held=[(50, 999)]),
                b: acct(balance=9, held=[(5, 20), (6, 30)])}
    s = State.from_accounts(accounts, mined=150)
    for first, second in ((pa, pb), (pb, pa)):
        s = State.from_accounts(accounts, mined=150)
        r1, r2 = st.state_root(first, s), st.state_root(second, s)
        assert r1 == st.state_root_naive(first, s) and r2 == st.state_root_naive(second, s)
        assert r1 != r2
        # a copy of an account carries the caches along, and still gives the right answer
        v = View(s)
        v.mut(a).balance += 1
        s2 = v.build()
        assert st.state_root(first, s2) == st.state_root_naive(first, s2)
        assert st.state_root(second, s2) == st.state_root_naive(second, s2)
