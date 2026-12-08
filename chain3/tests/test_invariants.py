"""03 §5: check_state accepts a good state and refuses a state that breaks each item."""
import pytest

from goose3 import invariants
from goose3.invariants import InvariantError
from goose3.state import State

from helpers import acct, sci_of, short, user

P = short()
H = 100
A, B = bytes([5]) * 32, bytes([6]) * 32


Z = bytes(32)
U1, U2 = bytes([11]) * 32, bytes([12]) * 32
OLD_PREFIX = b"goosecoin-2/\x00\x00" + bytes([7]) * 18          # was a carried address; now a plain one
KEYS = tuple(bytes([i]) * 1312 for i in (1, 2, 3))


def good(**kw):
    base = dict(balance=100, vesting=[(10, 5)], held=[(1000, 120), (2000, 125)],
                presence=[90, 91])
    base.update(kw)
    return base


def gu(uid=1, addr=U1, **kw):
    """A good science user at height H."""
    base = dict(since=10, elig=20, booked=[(5, 10), (7, 20)], milli=50, team=79, at=40)
    base.update(kw)
    return user(uid, addr, **base)


def state_of(accounts, mined=None, users=(), sci=None):
    """A state whose `mined` is what the accounts hold, so that item 1 does not interfere."""
    if mined is None:
        mined = 0
        for a in accounts.values():
            mined += a.balance + sum(a.vesting[1::2])
            for i in range(0, len(a.held), 2):
                gross, release = a.held[i], a.held[i + 1]
                if release > H:
                    mined += gross
                else:
                    mined += gross - gross * min(P.VAULT_DRIP_BLOCKS, H - release + 1) // P.VAULT_DRIP_BLOCKS
    return State.from_accounts(accounts, mined=mined, sci=sci if sci is not None else sci_of(P, users))


def refused(number, accounts, users=(), sci=None, **kw):
    with pytest.raises(InvariantError, match=f"invariant {number}:"):
        invariants.check_state(P, state_of(accounts, users=users, sci=sci, **kw), H)


def test_a_good_state_passes():
    invariants.check_state(P, state_of({A: acct(**good()), B: acct(balance=7)}, users=[gu(), gu(2, U2)]), H)


def test_item_1_nothing_is_created_or_lost():
    refused(1, {A: acct(**good())}, mined=10**6)


def test_item_2_mined_at_most_max_supply():
    refused(2, {A: acct(balance=P.MAX_SUPPLY + 1)})


def test_item_4_vesting_and_started_held_tranches():
    refused(4, {A: acct(**good(vesting=[(10, 0)]))})
    refused(4, {A: acct(**good(vesting=[(10, 11)]))})
    # a tranche that has started and is fully paid (due == size) must have been removed
    refused(4, {A: acct(**good(held=[(1000, H - P.VAULT_DRIP_BLOCKS + 1)]))})
    invariants.check_state(P, state_of({A: acct(**good(balance=10**6, held=[(1000, H - P.VAULT_DRIP_BLOCKS + 2)]))}), H)


def test_item_9_held_tranches_have_releases_that_do_not_decrease_and_gross_above_zero():
    refused(9, {A: acct(**good(held=[(1000, 125), (2000, 120)]))})
    refused(9, {A: acct(**good(held=[(0, 120)]))})
    # blocks never make two tranches with one release (a release is h + HOLD_BLOCKS, one a block), but the item allows it
    invariants.check_state(P, state_of({A: acct(**good(held=[(1000, 120), (2000, 120)]))}), H)


def test_item_10_bookings_strictly_rise_in_height_and_elig_and_there_is_one():
    refused(10, {}, [gu(booked=[(5, 10), (5, 20)])])
    refused(10, {}, [gu(booked=[(7, 10), (5, 20)])])
    refused(10, {}, [gu(booked=[(5, 10), (7, 10)])])
    refused(10, {}, [gu(booked=[(5, 20), (7, 10)])])
    refused(10, {}, [gu(booked=[])])
    refused(10, {}, [gu(elig=19)])                       # the latest booking (20) is above the user's elig
    invariants.check_state(P, state_of({}, users=[gu(elig=20), gu(2, U2, elig=2**64 - 1)]), H)


def test_item_11_presence_strictly_rises():
    refused(11, {A: acct(**good(presence=[91, 91]))})
    refused(11, {A: acct(**good(presence=[92, 91]))})


def test_item_12_nothing_is_above_the_height():
    R = P.REBIND_BLOCKS
    refused(12, {}, [gu(booked=[(10, 5), (H + 1, 7)], elig=7)])
    refused(12, {A: acct(**good(presence=[90, H + 1]))})
    refused(12, {}, [gu(since=H + 1)])
    refused(12, {}, [gu(at=H + 1)])
    refused(12, {}, [gu(move_at=H + R + 1)])
    # a held tranche is released at most HOLD_BLOCKS after h
    refused(12, {A: acct(**good(held=[(1000, H + P.HOLD_BLOCKS + 1)]))})
    invariants.check_state(P, state_of({A: acct(**good(held=[(1000, H + P.HOLD_BLOCKS)]))}), H)
    ok = [gu(since=H, at=H, move_at=H + R, booked=[(10, 5), (H, 7)], elig=7)]
    invariants.check_state(P, state_of({A: acct(**good(presence=[H]))}, users=ok), H)


def test_item_13_science_users_and_their_waiting_moves():
    R = P.REBIND_BLOCKS
    refused(13, {}, [gu(1, U1), gu(2, U1)])                                    # two users pay one address
    refused(13, {}, [gu(addr=bytes(31) + b"\x01")])                             # a reserved address
    invariants.check_state(P, state_of({}, users=[gu(addr=OLD_PREFIX)]), H)  # the goosecoin-2 prefix is a plain address
    wait = dict(move_to=U2, move_at=10 + R)
    invariants.check_state(P, state_of({}, users=[gu(**wait)]), H + 10)       # a good waiting move
    refused(13, {}, [gu(**{**wait, "move_to": bytes(31) + b"\x02"})])          # to a reserved address
    refused(13, {}, [gu(**{**wait, "move_to": U1})])                          # to its own address
    refused(13, {}, [gu(**{**wait, "move_at": 10 + R - 1})])                  # less than since + REBIND_BLOCKS
    # without a waiting move move_at is free below the limit of item 12
    invariants.check_state(P, state_of({}, users=[gu(move_at=3)]), H)
    invariants.check_state(P, state_of({}, users=[gu(move_at=H + R)]), H)


def test_item_14_the_oracle_sets():
    # every oracle set is k = 2 of 3 keys (01 §7.4)
    refused(14, {}, sci=sci_of(P, oracles=(1, ())))
    refused(14, {}, sci=sci_of(P, oracles=(0, KEYS)))
    refused(14, {}, sci=sci_of(P, oracles=(1, KEYS)))
    refused(14, {}, sci=sci_of(P, oracles=(3, KEYS)))
    refused(14, {}, sci=sci_of(P, oracles=(4, KEYS)))
    refused(14, {}, sci=sci_of(P, oracles=(2, KEYS[::-1])))
    refused(14, {}, sci=sci_of(P, oracles=(2, (KEYS[0], KEYS[0], KEYS[1]))))
    refused(14, {}, sci=sci_of(P, oracles=(1, KEYS[:1])))
    refused(14, {}, sci=sci_of(P, oracles=(2, KEYS[:2])))
    refused(14, {}, sci=sci_of(P, oracles=(2, KEYS + (bytes([9]) * 1312,))))
    refused(14, {}, sci=sci_of(P, oracles=(1, tuple(bytes([i]) * 1312 for i in range(1, 10)))))
    invariants.check_state(P, state_of({}, sci=sci_of(P, oracles=(2, KEYS))), H)
    # a waiting set: the same shape, and a start above h
    refused(14, {}, sci=sci_of(P, next_oracles=(2, KEYS, H)))
    refused(14, {}, sci=sci_of(P, next_oracles=(4, KEYS, H + 1)))
    refused(14, {}, sci=sci_of(P, next_oracles=(3, KEYS, H + 1)))
    refused(14, {}, sci=sci_of(P, next_oracles=(1, KEYS, H + 1)))
    refused(14, {}, sci=sci_of(P, next_oracles=(2, KEYS[:2], H + 1)))
    refused(14, {}, sci=sci_of(P, next_oracles=(2, KEYS + (bytes([9]) * 1312,), H + 1)))
    refused(14, {}, sci=sci_of(P, next_oracles=(2, KEYS[::-1], H + 1)))
    invariants.check_state(P, state_of({}, sci=sci_of(P, next_oracles=(2, KEYS, H + 1))), H)


def test_the_indexes_of_the_science_state_are_checked_too():
    s = state_of({}, users=[gu()])
    s.sci.by_addr[U2] = 9
    with pytest.raises(InvariantError, match="by_addr"):
        invariants.check_state(P, s, H)
    s = state_of({}, users=[gu(move_to=U2, move_at=10 + P.REBIND_BLOCKS)])
    s.sci.moves.clear()
    with pytest.raises(InvariantError, match="moves"):
        invariants.check_state(P, s, H + 10)


def test_item_4_no_orig_and_no_gross_above_mined():
    # mined is what the state holds; here a gross of 2000 is in a state that holds 100 + 20 + 2000: fine
    invariants.check_state(P, state_of({A: acct(balance=1, held=[(2000, H + 1)])}), H)
    st = state_of({A: acct(balance=1, held=[(2000, H + 1)])})
    st.mined = 1999 + 1                                 # a bound against mined: gross 2000 is above it
    with pytest.raises(InvariantError, match="invariant (1|4)"):
        invariants.check_state(P, st, H)
    st = state_of({A: acct(balance=0, vesting=[(50, 5)])})
    st.mined = 5
    with pytest.raises(InvariantError, match="invariant 4: an orig above mined"):
        invariants.check_state(P, st, H)
    # conservation=False leaves the bound out, like items 1 and 2
    invariants.check_state(P, st, H, conservation=False)


def test_item_14_a_waiting_set_starts_at_most_oracle_delay_blocks_after_h():
    k, keys = P.ORACLE_K, P.ORACLE_KEYS
    invariants.check_state(P, state_of({}, sci=sci_of(P, next_oracles=(k, keys, H + P.ORACLE_DELAY_BLOCKS))), H)
    refused(14, {}, sci=sci_of(P, next_oracles=(k, keys, H + P.ORACLE_DELAY_BLOCKS + 1)))
    refused(14, {}, sci=sci_of(P, next_oracles=(k, keys, 2**64 - 1)))


def test_item_16_reserved_addresses():
    from goose3.params import BURN, POOL, VAULT
    for a in (BURN, POOL, VAULT):
        invariants.check_state(P, state_of({a: acct(balance=5)}), H)
    odd = bytes(31) + b"\x09"
    refused(16, {odd: acct(balance=5)})
    for kw in (dict(nonce=1, pk=bytes(1312)), dict(vesting=[(5, 5)]), dict(held=[(5, H + 1)]),
               dict(presence=[H])):
        refused(16, {POOL: acct(balance=50, **kw)})


def test_items_3_5_7_8_and_15_are_not_used():
    """03 §5: items 3, 5 and 7 were about the lots of the maturity tax, removed on 2026-12-01; item 15 was about the
    carried addresses, removed on 2026-12-02 (goosecoin-3 starts with fresh balances); item 8 was about blacklisted
    addresses, removed on 2026-12-02 (there is no blacklist). The numbers stay free."""
    import inspect
    src = inspect.getsource(invariants)
    assert not hasattr(invariants, "check_pair")
    for n in (3, 5, 7, 8, 15):
        assert f"invariant {n}:" not in src


def test_item_17_the_pile_of_08_6_1():
    from goose3.params import POOL, VAULT
    sd = P.SPREAD_DAYS

    def with_pile(pile, pool, vault, h=H):
        accs = {a: acct(balance=b) for a, b in ((POOL, pool), (VAULT, vault), (A, 10**6)) if b}
        return state_of(accs, sci=sci_of(P, pile=pile))
    ok = lambda *a: invariants.check_state(P, with_pile(*a), H)              # noqa: E731

    def no(*a):
        with pytest.raises(InvariantError, match="invariant 17:"):
            invariants.check_state(P, with_pile(*a), H)
    ok((255, 0, 0), 0, 0)
    no((255, 1, 0), 0, 0)
    no((255, 0, 1), 0, 0)
    no((sd, 5, 5), 10, 10)
    no((200, 0, 0), 0, 0)
    ok((0, 7, 9), 0, 0)
    for days in range(1, sd):
        lock_p, lock_v = 1000 * days // sd, 3000 * days // sd
        ok((days, 1000, 3000), lock_p, lock_v)
        if lock_p:
            no((days, 1000, 3000), lock_p - 1, lock_v)
        if lock_v:
            no((days, 1000, 3000), lock_p, lock_v - 1)
    # the amounts are at most mined (left out with conservation=False, like item 4's bound)
    st = with_pile((0, 2 * 10**6, 0), 0, 0)
    with pytest.raises(InvariantError, match="invariant 17:"):
        invariants.check_state(P, st, H)
    invariants.check_state(P, st, H, conservation=False)
