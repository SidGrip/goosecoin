"""05 §6: the state file, and the constants of 06 §2."""
import os
import re
import struct

import pytest

from goose3 import invariants, statefile
from goose3.errors import StateFileError
from goose3.hashing import address_of
from goose3.params import POOL, VAULT, params_for_test
from goose3.state import Account, State, state_root, state_root_naive, ZERO32
from goose3 import crypto

from helpers import total_of, acct, sci_of, short, user, wallet
from sim import Sim

P = short()
H = 100
W = wallet(7)
KEYS = tuple(bytes([i]) * 1312 for i in (1, 2, 3))
SPEC = os.path.join(os.path.dirname(__file__), "..", "..", "spec")


def rich(params=P):
    """A state with every field in use, valid at height H (item 4 and 5 hold, `mined` is what it holds).
    The pool and the vault hold enough for the pile (3, 40, 20) that the state carries."""
    a1, a2, a3 = (bytes([i]) * 32 for i in (21, 22, 23))
    acc = {
        a1: acct(balance=500, vesting=[(100, 60), (50, 50)], held=[(1000, 110), (500, 125)],
                 presence=[70, 99]),
        a2: acct(balance=7),
        a3: acct(vesting=[(10, 10)]),
        bytes([24]) * 32: acct(balance=1_000, held=[(300, H + params.HOLD_BLOCKS)]),
        W.addr: acct(balance=90, nonce=3, pk=W.pk),
        POOL: acct(balance=30),
        VAULT: acct(balance=20),
    }
    users = [user(1, a1, since=10, elig=50, booked=[(5, 10), (60, 50)], milli=9, team=79, at=60),
             user(5, bytes([31]) * 32, since=20, elig=7, booked=[(30, 7)], move_to=bytes([32]) * 32,
                  move_at=20 + params.REBIND_BLOCKS)]
    sci = sci_of(params, users, last_export=77, next_oracles=(2, KEYS, H + 5), pile=(3, 40, 20))
    st = State.from_accounts(acc, mined=0, admin_nonce=4, sci=sci)
    st.mined = total_of(params, st, H)
    invariants.check_state(params, st, H)
    return st


def write(st=None, params=P, h=H):
    return statefile.write_state(params, st if st is not None else rich(params), h)


def refused(data, item, params=P, root=None):
    with pytest.raises(StateFileError) as e:
        statefile.read_state(params, data, root)
    assert e.value.item == item, e.value


# ---------------------------------------------------------------- round trips

def check_roundtrip(st, h, params=P):
    data = statefile.write_state(params, st, h)
    back, h2 = statefile.read_state(params, data, state_root_naive(params, st))
    assert h2 == h and statefile.write_state(params, back, h2) == data
    assert state_root(params, back) == state_root_naive(params, back) == state_root_naive(params, st)
    for a, acc in st.accounts.items():
        assert back.accounts[a].pk == acc.pk
    return back


def test_empty_state():
    check_roundtrip(P.genesis_state(), 0)


def test_every_field_in_use():
    st = rich()
    back = check_roundtrip(st, H)
    assert back.sci.next_oracles == (2, KEYS, H + 5) and back.sci.last_export == 77 and back.sci.pile == (3, 40, 20)
    assert back.accounts[W.addr].pk == W.pk and len(back.sci.users) == 2


def test_layout_by_hand():
    data = write(P.genesis_state(), h=0)
    k, keys = P.ORACLE_K, P.ORACLE_KEYS
    want = (b"GOOSE3ST" + struct.pack("<I", 2) + bytes([len(P.NET_ID)]) + P.NET_ID.encode() + struct.pack("<QQQ", 0, 0, 0)
            + bytes([k, len(keys)]) + b"".join(keys) + b"\x00"
            + struct.pack("<Q", 0)
            + b"\xff" + struct.pack("<QQ", 0, 0)                  # pile (255, 0, 0)
            + struct.pack("<I", 0) + struct.pack("<Q", 0))
    assert data == want


def test_end_state_of_a_simulation():
    sim = Sim(short(MIN_ACCOUNTS=2), 1)
    sim.run(120)
    st = sim.chain.state
    check_roundtrip(st, sim.chain.height, sim.p)
    assert any(a.nonce > 0 for a in st.accounts.values())


# ---------------------------------------------------------------- the conditions

def test_item_1():
    d = write()
    refused(b"GOOSE3SX" + d[8:], 1)
    refused(d[:8] + struct.pack("<I", 1) + d[12:], 1)          # format 1, before 2026-12-02
    refused(d[:8] + struct.pack("<I", 3) + d[12:], 1)
    refused(d[:8] + struct.pack("<I", 0) + d[12:], 1)
    other = short(NET_ID="goosecoin-3-rehearsal")
    refused(write(rich(P), P), 1, params=other)
    refused(b"", 2)
    refused(d[:5], 2)


def test_item_2_truncated_at_every_section_and_trailing():
    d = write()
    for n in range(len(d)):
        if n >= 12 and n < 12:
            continue
        with pytest.raises(StateFileError) as e:
            statefile.read_state(P, d[:n])
        assert e.value.item in (1, 2), (n, e.value)
        if n >= 13:
            assert e.value.item == 2, n
    refused(d + b"\x00", 2)
    refused(d[:-1], 2)


def _patch(d, off, new):
    return d[:off] + new + d[off + len(new):]


def _offsets(params=P):
    head = 8 + 4 + 1 + len(params.NET_ID) + 8 * 3
    return head


def test_item_2_counts_too_large_for_the_bytes_left():
    d = write(P.genesis_state(), h=0)
    # users count sits 4 + 8 bytes before the end (users u32, accounts u64)
    users_at = len(d) - 12
    refused(_patch(d, users_at, struct.pack("<I", 1)), 2)
    refused(_patch(d, users_at, struct.pack("<I", 2**32 - 1)), 2)
    refused(_patch(d, len(d) - 8, struct.pack("<Q", 1)), 2)
    refused(_patch(d, len(d) - 8, struct.pack("<Q", 2**64 - 1)), 2)
    # a single account with a huge vesting count
    st = State.from_accounts({bytes([9]) * 32: acct(balance=5)}, mined=5, sci=P.genesis_state().sci)
    d = write(st, h=0)
    vest_at = len(d) - 4 - 4 - 4                 # the vesting count, then the held and presence counts
    for cnt in (1, 2**32 - 1):
        refused(_patch(d, vest_at, struct.pack("<I", cnt)), 2)


def test_smallest_sizes_are_the_layout():
    # one user with no bookings, 116 bytes; one account of 60 bytes
    st = State.from_accounts({bytes([9]) * 32: acct(balance=5)}, mined=5, sci=P.genesis_state().sci)
    d = write(st, h=0)
    empty = write(P.genesis_state(), h=0)
    assert len(d) - len(empty) == 60
    u = user(1, bytes([3]) * 32, booked=[(0, 0)])
    sci = sci_of(P, [u])
    d1 = write(State.from_accounts({}, sci=sci), h=0)
    assert len(d1) - len(empty) == 116 + 16                # the bookings of this user: one entry of 16
    assert statefile.USER_MIN == 116 and statefile.ACCOUNT_MIN == 60 and statefile.ENTRY == 16
    assert statefile.PRESENCE == 8 and statefile.PK_LEN == 1312


def test_a_user_without_bookings_is_framed_but_refused_by_item_4():
    u = user(1, bytes([3]) * 32, booked=[])
    d = write(State.from_accounts({}, sci=sci_of(P, [u])), h=0)
    refused(d, 4)


def test_item_3():
    d = write()
    nxt_at = 8 + 4 + 1 + len(P.NET_ID) + 24 + 2 + 1312 * len(P.ORACLE_KEYS)
    assert d[nxt_at] == 1
    e = write(P.genesis_state(), h=0)                      # next is 0 here: another value changes nothing else
    assert e[nxt_at] == 0
    refused(_patch(e, nxt_at, b"\x02"), 3)
    refused(_patch(e, nxt_at, b"\xff"), 3)
    # there is no flags byte (no blacklist, g 2026-12-02): the vesting count follows the nonce
    i = d.index(bytes([22]) * 32 + struct.pack("<QQ", 7, 0))
    assert d[i + 48:i + 60] == bytes(12)
    # users out of order: swap the user IDs 1 and 5
    j = d.index(struct.pack("<I", 1) + bytes([21]) * 32)
    k = d.index(struct.pack("<I", 5) + bytes([31]) * 32)
    refused(_patch(_patch(d, j, struct.pack("<I", 5)), k, struct.pack("<I", 1)), 3)
    refused(_patch(d, k, struct.pack("<I", 1)), 3)                          # twice


def test_item_3_addresses_and_defaults():
    a, b = bytes([9]) * 32, bytes([10]) * 32
    sci = P.genesis_state().sci
    st = State.from_accounts({a: acct(balance=1), b: acct(balance=2)}, mined=3, sci=sci)
    d = write(st, h=0)
    i = d.index(a)
    j = d.index(b)
    refused(_patch(_patch(d, i, b), j, a), 3)                               # descending
    refused(_patch(d, j, a), 3)                                             # twice
    # an all-default account
    z = Account()
    st = State.from_accounts({a: acct(balance=1)}, mined=1, sci=sci)
    d = write(st, h=0)
    i = d.index(a)
    refused(_patch(d, i + 32, bytes(8)), 3)


def test_item_4_each_item_of_03_5_that_a_file_can_break():
    def bad(st, h=H, item=4, settle=True):
        if settle:
            st.mined = total_of(P, st, h)
        refused(statefile.write_state(P, st, h), item)
    base = rich()
    # 1: conservation
    st = rich(); st.mined += 1
    bad(st, settle=False)
    # 4: a vesting tranche with left above orig
    st = State.from_accounts({bytes([1]) * 32: acct(vesting=[(5, 6)])}, mined=6, sci=base.sci)
    bad(st)
    # 9: held out of order
    st = State.from_accounts({bytes([1]) * 32: acct(held=[(5, H + 2), (5, H + 1)])}, mined=10, sci=base.sci)
    bad(st)
    # 11: presence
    st = State.from_accounts({bytes([1]) * 32: acct(balance=1, presence=[5, 5])}, mined=1, sci=base.sci)
    bad(st)
    # 12: a presence height above h, a release above h + HOLD_BLOCKS, a booking above h
    st = State.from_accounts({bytes([1]) * 32: acct(balance=5, presence=[H + 1])}, mined=5, sci=base.sci)
    bad(st)
    st = State.from_accounts({bytes([1]) * 32: acct(held=[(5, H + P.HOLD_BLOCKS + 1)])}, mined=5, sci=base.sci)
    bad(st)
    # 10, 13: users
    for u in (user(1, bytes([3]) * 32, booked=[(H + 1, 0)]),
              user(1, bytes([3]) * 32, booked=[(5, 10), (5, 11)], elig=11),
              user(0, bytes([3]) * 32),                                         # ID 0 (03 §5 item 13)
              user(1, bytes([3]) * 32, since=H + 1)):
        bad(State.from_accounts({}, sci=sci_of(P, [u])))
    two = [user(1, bytes([3]) * 32), user(2, bytes([3]) * 32)]
    bad(State.from_accounts({}, sci=sci_of(P, two)))
    # 14: oracle set
    bad(State.from_accounts({}, sci=sci_of(P, oracles=(0, ()))))
    bad(State.from_accounts({}, sci=sci_of(P, oracles=(3, KEYS[:2]))))
    bad(State.from_accounts({}, sci=sci_of(P, oracles=(2, (KEYS[1], KEYS[0], KEYS[2])))))
    bad(State.from_accounts({}, sci=sci_of(P, oracles=(1, KEYS))))
    bad(State.from_accounts({}, sci=sci_of(P, oracles=(3, KEYS))))
    bad(State.from_accounts({}, sci=sci_of(P, oracles=(2, KEYS[:2]))))
    bad(State.from_accounts({}, sci=sci_of(P, next_oracles=(1, KEYS[:1], H + 1))))
    bad(State.from_accounts({}, sci=sci_of(P, next_oracles=(2, KEYS, H))))        # start not above h


def test_item_4_the_height_is_the_one_in_the_file():
    d = write()
    refused(_patch(d, 8 + 4 + 1 + len(P.NET_ID), struct.pack("<Q", 50)), 4)       # a presence height of 99 is above 50


def test_item_5_a_wrong_key_and_a_missing_key():
    d = write()
    pk = W.pk
    i = d.rindex(pk)
    refused(_patch(d, i, bytes([pk[0] ^ 1])), 5)
    # a missing key: the file ends inside the keys
    refused(d[:-1312], 2)
    # the key of another address
    other = wallet(8).pk
    refused(_patch(d, i, other), 5)


def test_item_6_the_root():
    st = rich()
    d = write(st)
    root = state_root_naive(P, st)
    s, h = statefile.read_state(P, d, root)
    refused(d, 6, root=bytes([root[0] ^ 1]) + root[1:])
    statefile.read_state(P, d)                                  # no expected root: not checked


def test_a_file_that_fails_gives_no_state_and_loading_leaves_nothing_behind():
    d = write()
    with pytest.raises(StateFileError):
        statefile.read_state(P, d + b"x")


def test_writer_needs_a_key_for_every_nonce():
    st = State.from_accounts({bytes([1]) * 32: acct(balance=1, nonce=2)}, mined=1, sci=rich().sci)
    with pytest.raises(ValueError):
        statefile.write_state(P, st, H)


# ---------------------------------------------------------------- 06 §2 constants

def test_constants_of_06_section_2_are_the_libraries():
    text = open(os.path.join(SPEC, "06-parameters.md")).read()
    p = params_for_test()
    for label, value in (("PARAMS_HASH", p.PARAMS_HASH), ("root of the first state", p.genesis_state_root),
                         ("CHAIN_ID", p.CHAIN_ID)):
        m = re.search(r"\|\s*`?" + re.escape(label) + r"`?\s*\|\s*`([0-9a-f]{64})`", text)
        assert m, label
        assert m.group(1) == value.hex(), label


# ---------------------------------------------------------------- ordering traps

IDS = [1, 255, 256, 65535, 65536, 2**32 - 1]


def _users(ids):
    return [user(i, bytes([40 + n]) * 32) for n, i in enumerate(ids)]


def test_user_ids_ascend_by_number_not_by_bytes():
    st = State.from_accounts({}, sci=sci_of(P, _users(IDS)))
    check_roundtrip(st, 0)
    d = write(st, h=0)
    # the same users written in the order of their four little-endian bytes: 256 (00 01 ..) before 1 (01 00 ..)
    by_bytes = sorted(IDS, key=lambda i: struct.pack("<I", i))
    assert by_bytes != IDS
    users = {u.uid: u for u in _users(IDS)}
    start = d.index(struct.pack("<I", 1) + bytes([40]) * 32)
    size = 116 + 16
    blob = b"".join(d[start + n * size:start + (n + 1) * size] for n in range(len(IDS)))
    parts = {struct.unpack_from("<I", blob, n * size)[0]: blob[n * size:(n + 1) * size] for n in range(len(IDS))}
    swapped = d[:start] + b"".join(parts[i] for i in by_bytes) + d[start + len(blob):]
    refused(swapped, 3)


def test_addresses_ascend_as_unsigned_bytes():
    a = [bytes([0x7F]) + bytes(31), bytes([0x80]) + bytes(31), bytes([0xFF]) * 32,
         bytes(31) + b"\x01", bytes(31) + b"\x02"]
    accs = {x: acct(balance=1) for x in a}
    st = State.from_accounts(accs, mined=5, sci=P.genesis_state().sci)
    check_roundtrip(st, 0)
    d = write(st, h=0)
    i7, i8 = d.index(a[0]), d.index(a[1])
    assert i7 > d.index(a[3]) and i8 > i7
    first = d.index(a[3])
    chunks = [d[first + n * 60:first + (n + 1) * 60] for n in range(5)]
    signed = sorted(a, key=lambda x: [b - 256 if b > 127 else b for b in x])
    order = {c[:32]: c for c in chunks}
    refused(d[:first] + b"".join(order[x] for x in signed) + d[first + 5 * 60:], 3)


# ---------------------------------------------------------------- the clauses added to 05 §6 in e9f60b0

def test_item_2_a_count_that_would_wrap_is_refused_by_n_greater_than_r_over_m():
    d = write(P.genesis_state(), h=0)
    accounts_at = len(d) - 8
    for m in (60, 116):
        n = (1 << 64) // m + 1                              # n * m wraps to a small number in 64 bits
        assert (n * m) % (1 << 64) < 100
        refused(_patch(d, accounts_at, struct.pack("<Q", n)), 2)
    users_at = len(d) - 12
    n = (1 << 32) // 116 + 1                                # the same in 32 bits
    refused(_patch(d, users_at, struct.pack("<I", n)), 2)
    # an oracle set whose key count cannot fit
    refused(_patch(d, 12 + 1 + len(P.NET_ID) + 24 + 1, bytes([255])), 2)


def test_item_4_height_admin_nonce_and_nonce_fit_in_32_bits():
    top = 2**32 - 1
    e = P.genesis_state()
    statefile.read_state(P, statefile.write_state(P, e, top))
    refused(statefile.write_state(P, e, top + 1), 4)
    st = State.from_accounts({}, admin_nonce=top, sci=e.sci)
    statefile.read_state(P, statefile.write_state(P, st, 0))
    st = State.from_accounts({}, admin_nonce=top + 1, sci=e.sci)
    refused(statefile.write_state(P, st, 0), 4)
    for nonce, ok in ((top, True), (top + 1, False)):
        st = State.from_accounts({W.addr: acct(balance=1, nonce=nonce, pk=W.pk)}, mined=1, sci=e.sci)
        data = statefile.write_state(P, st, 0)
        if ok:
            statefile.read_state(P, data)
        else:
            refused(data, 4)


def test_item_4_a_gross_above_mined_and_an_orig_above_mined():
    e = P.genesis_state()
    st = State.from_accounts({bytes([1]) * 32: acct(balance=5, held=[(100, 10)])}, mined=5, sci=e.sci)
    refused(statefile.write_state(P, st, 0), 4)
    st = State.from_accounts({bytes([1]) * 32: acct(balance=5, vesting=[(100, 1)])}, mined=6, sci=e.sci)
    refused(statefile.write_state(P, st, 0), 4)


def test_item_4_a_waiting_set_too_far_ahead_and_item_14():
    keys = P.ORACLE_KEYS
    for start, ok in ((10 + P.ORACLE_DELAY_BLOCKS, True), (10 + P.ORACLE_DELAY_BLOCKS + 1, False), (2**64 - 1, False)):
        st = State.from_accounts({}, sci=sci_of(P, next_oracles=(2, keys, start)))
        data = statefile.write_state(P, st, 10)
        if ok:
            statefile.read_state(P, data)
        else:
            refused(data, 4)


def test_item_4_item_16():
    from goose3.params import BURN, POOL, VAULT
    e = P.genesis_state()
    for a in (BURN, POOL, VAULT):
        statefile.read_state(P, statefile.write_state(P, State.from_accounts({a: acct(balance=5)}, mined=5, sci=e.sci), 0))
    refused(statefile.write_state(P, State.from_accounts({bytes(31) + b"\x07": acct(balance=5)}, mined=5, sci=e.sci), 0), 4)
    refused(statefile.write_state(P, State.from_accounts({POOL: acct(balance=5, presence=[0])}, mined=5, sci=e.sci), 0), 4)


def test_item_6_first_state_of_a_rehearsal_network_holds_the_starting_science_state():
    from goose3.params import get_params, public_oracle_keys
    pr = get_params("goosecoin-3-rehearsal", START_TARGET=P.START_TARGET, POW_LIMIT=P.POW_LIMIT)
    ok = State.from_accounts({}, sci=pr.genesis_state().sci)
    ok_p = pr.replace(FIRST_STATE=ok)
    ok_p.genesis_state()
    for label, st in (("users", State.from_accounts({}, sci=sci_of(pr, [user(1, bytes([7]) * 32)]))),
                      ("last_export", State.from_accounts({}, sci=sci_of(pr, last_export=3, pile=(255, 0, 0)))),
                      ("pile", State.from_accounts({}, sci=sci_of(pr, pile=(0, 0, 0)))),
                      ("waiting", State.from_accounts({}, sci=sci_of(pr, next_oracles=(2, pr.ORACLE_KEYS, 5)))),
                      ("admin_nonce", State.from_accounts({}, admin_nonce=1, sci=pr.genesis_state().sci)),
                      ("oracles", State.from_accounts({}, sci=sci_of(pr, oracles=(2, KEYS))))):
        with pytest.raises(StateFileError) as e:
            pr.replace(FIRST_STATE=st).genesis_state()
        assert e.value.item == 6, label
    # a test variant starts with whatever its file holds
    P.replace(FIRST_STATE=State.from_accounts({}, admin_nonce=3, sci=sci_of(P, [user(1, bytes([7]) * 32)]))).genesis_state()


def test_item_4_sums_are_worked_out_in_128_bits():
    big = 1 << 63
    st = State.from_accounts({bytes([1]) * 32: acct(balance=big), bytes([2]) * 32: acct(balance=big + 1000)}, mined=1000, sci=rich().sci)
    refused(statefile.write_state(P, st, 0), 4)


def test_item_4_item_17_the_pile():
    """03 §5 item 17 (08 §6.1): the pile is (255, 0, 0) or has days below SPREAD_DAYS, and the pool and the vault
    hold at least what it still locks."""
    sd = P.SPREAD_DAYS
    assert sd >= 3

    def st(pile, pool, vault, other=1000):
        accs = {a: acct(balance=b) for a, b in ((POOL, pool), (VAULT, vault), (bytes([1]) * 32, other)) if b}
        return State.from_accounts(accs, mined=pool + vault + other, sci=sci_of(P, pile=pile))

    def ok(*a):
        statefile.read_state(P, statefile.write_state(P, st(*a), H))

    def no(*a):
        refused(statefile.write_state(P, st(*a), H), 4)
    ok((255, 0, 0), 0, 0)
    ok((255, 0, 0), 9, 9)
    no((255, 1, 0), 9, 9)
    no((255, 0, 1), 9, 9)
    no((sd, 0, 0), 0, 0)                     # days is SPREAD_DAYS only inside step A
    no((254, 0, 0), 0, 0)
    ok((0, 50, 70), 0, 0)                    # paid out: nothing is locked
    # sd - 1 days left lock pile * (sd - 1) // sd
    pool = 1000
    lock = pool * (sd - 1) // sd
    ok((sd - 1, pool, pool), lock, lock)
    no((sd - 1, pool, 0), lock - 1, 0)
    no((sd - 1, 0, pool), 0, lock - 1)
    ok((1, pool, pool), pool // sd, pool // sd)
    no((1, pool, 0), pool // sd - 1, 0)
    # the amounts of the pile are at most `mined`
    ok((0, 10, 0), 5, 0, 5)
    no((0, 11, 0), 5, 0, 5)
    no((0, 0, 11), 5, 0, 5)
