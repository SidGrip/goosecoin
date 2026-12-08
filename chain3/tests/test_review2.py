"""The changes of review 2 that need scenarios of their own (changed where revision 3 changed the rule):
6.1 counts the members only, the one-time state change of a version (01 §9), an address that returns to
default, a send above the balance, plus replay identity and single-byte-flip fuzzing. (The blacklist cases
went with the blacklist, g 2026-12-02.)"""
import collections
import random

import pytest

from goose3 import chain as gchain, codec, state as st
from goose3.block import apply_block_ex
from goose3.chain import Chain, make_snapshot, mine
from goose3.codec import Body
from goose3.difficulty import HeaderChain
from goose3.errors import BlockError, UnknownParent
from goose3.params import BURN, POOL, VAULT
from goose3.state import Account, SciState, State

from helpers import acct, chain_at, fast, reward_of, sci_of, short, user, wallet
from sim import Sim

M, A, B, C = wallet(1), wallet(2), wallet(3), wallet(4)
T = gchain.admin_wallet()


def tr(acc, name):
    a = getattr(acc, name)
    return [tuple(a[i:i + 2]) for i in range(0, len(a), 2)]


# ---------------------------------------------------------------- 02 §6.1 counts the members only

def test_6_1_counts_the_members_and_not_the_miner():
    """Changed by revision 3 (02 §6.1 says "the addresses in `members`", and 02 §10 says a miner that is
    not in the split is not brought into the state by the block, so it does not count)."""
    p = short()
    many = [wallet(200 + i).addr for i in range(p.MAX_NEW_MEMBERS)]
    # exactly MAX_NEW_MEMBERS new members and a miner already in the state: allowed
    c = chain_at(p, {M.addr: acct(balance=1)}, 20)
    c.extend(M.addr, split=[(a, 1) for a in many])
    # the same members and a miner that is new: also allowed now, the miner is not a member
    c = chain_at(p, {}, 20)
    c.extend(M.addr, split=[(a, 1) for a in many])
    assert M.addr not in c.state.accounts                # and it was not brought into the state either
    # one member too many is refused, a miner that is also a member counts once
    c = chain_at(p, {}, 20)
    with pytest.raises(BlockError) as e:
        c.extend(M.addr, split=[(a, 1) for a in many] + [(M.addr, 1)])
    assert e.value.code == "E_NEW_MEMBERS"
    c = chain_at(p, {}, 20)
    c.extend(M.addr, split=[(a, 1) for a in many[:-1]] + [(M.addr, 1)])
    # with no split the miner is the one member, and counts
    c = chain_at(p, {}, 20)
    c.extend(M.addr)
    p1 = short(MAX_NEW_MEMBERS=0)
    c = chain_at(p1, {}, 20)
    with pytest.raises(BlockError) as e:
        c.extend(M.addr)
    assert e.value.code == "E_NEW_MEMBERS"


# ---------------------------------------------------------------- 01 §9 the one-time state change

X, Y = wallet(90).addr, wallet(91).addr


def retune(state):
    """A one-time change for the tests: X's balance goes to the goose pool and last_export goes back to 0."""
    accs = dict(state.accounts)
    pool = accs[POOL].copy() if POOL in accs else Account()
    if X in accs:
        pool.balance += accs.pop(X).balance
    accs[POOL] = pool
    sci = state.sci
    new = SciState(sci.oracles, sci.next_oracles, 0, [sci.users[u] for u in sci.sorted_ids], sci.pile)
    return State.from_accounts(accs, mined=state.mined, admin_nonce=state.admin_nonce, sci=new)


def two_versions(**kw):
    return short(VERSION_SCHEDULE=((0, 1), (30, 2)), STATE_CHANGES=((2, retune),), **kw)


def change_scenario(p):
    big = 9_000_000
    base = {X: acct(balance=500_000), Y: acct(balance=1), POOL: acct(balance=1_000_000), VAULT: acct(balance=2_000_000)}
    users = [user(1, A.addr, since=3, elig=big, booked=[(3, 0), (25, big)]),
             user(2, B.addr, since=3, elig=big, booked=[(3, 0), (25, big)])]
    return chain_at(p, base, 29, sci=sci_of(p, users, last_export=5000))


def test_the_first_block_of_a_version_reads_the_changed_state_everywhere():
    p = two_versions()
    plain = short(VERSION_SCHEDULE=((0, 1), (30, 2)))
    assert p.CHAIN_ID == plain.CHAIN_ID and p.PARAMS_HASH == plain.PARAMS_HASH      # not hashed
    z = wallet(92).addr
    sn = make_snapshot(p, 1000, 28, confirms=[(3, z, 0)])
    # without the change the snapshot is too old: last_export is 5000 (08 §4.2 check c)
    with pytest.raises(BlockError) as e:
        change_scenario(plain).build(M.addr, split=[(A.addr, 1)], snapshots=[sn])
    assert e.value.code == "E_SNAP_TIME"
    # with it the same snapshot is fine: last_export was set back before the checks (02 §6)
    c = change_scenario(p)
    before = st.state_root(p, c.state)
    c.extend(M.addr, split=[(A.addr, 1)], snapshots=[sn])
    assert st.state_root(p, c.state) != before and c.state.sci.users[3].addr == z
    # block 30 is a payout day (DAY_BLOCKS = 10): step A (03 §2) read S', where the goose pool holds X's coins
    # too, so the pool payouts are larger than in S
    c1 = change_scenario(plain)
    c1.extend(M.addr, split=[(A.addr, 1)])
    va, va1 = c.state.get(A.addr).vesting, c1.state.get(A.addr).vesting
    assert va and va1 and va[0] > va1[0]
    assert X not in c.state.accounts and X in c1.state.accounts
    # the change is made once: the second block of the version does not set last_export back again
    c.extend(M.addr, split=[(A.addr, 1)])
    c.extend(M.addr, split=[(A.addr, 1)])
    with pytest.raises(BlockError) as e:
        c.build(M.addr, split=[(A.addr, 1)], snapshots=[make_snapshot(p, 500, c.height - 1, confirms=[(4, Y, 0)])])
    assert e.value.code == "E_SNAP_TIME"


def test_the_state_change_does_not_touch_the_state_it_was_given():
    p = two_versions()
    base = {A.addr: acct(balance=5), X: acct(balance=7), POOL: acct(balance=10)}
    c = chain_at(p, base, 29)
    before = st.state_root(p, c.state)
    keep = c.state.accounts[X]
    c.extend(M.addr)
    assert keep.balance == 7 and before != st.state_root(p, c.state)
    # X has nothing left after the change and leaves the state; A stays
    assert X not in c.state.accounts and A.addr in c.state.accounts
    assert st.state_root(p, c.state) == st.state_root_naive(p, c.state)


def test_a_version_without_a_change_and_the_first_block_are_left_alone():
    p = short(VERSION_SCHEDULE=((0, 1), (30, 2)))
    assert p.state_change_at(30) is None and p.state_change_at(0) is None
    p2 = two_versions()
    assert p2.state_change_at(30) is retune and p2.state_change_at(31) is None and p2.state_change_at(29) is None
    # the first block counts from GENESIS_HEIGHT, not from 0
    p3 = short(GENESIS_HEIGHT=100, VERSION_SCHEDULE=((100, 1), (130, 2)), STATE_CHANGES=((2, retune),))
    assert p3.state_change_at(100) is None and p3.state_change_at(130) is retune and p3.state_change_at(129) is None


# ---------------------------------------------------------------- 02 §6.4 b a send above the balance

def test_a_send_above_the_balance_is_refused():
    p = short()
    h = 100
    s_ = wallet(50)
    c = chain_at(p, {s_.addr: acct(balance=100)}, h - 1)
    with pytest.raises(BlockError) as e:
        c.build(M.addr, txs=[s_.send(p, A.addr, 500, p.MIN_FEE)])
    assert e.value.code == "E_TX_FUNDS"


# ---------------------------------------------------------------- 05 §1 back to default

def test_an_address_that_returns_to_default_leaves_the_state_and_counts_as_new_again():
    p = short(MAX_NEW_MEMBERS=1)
    x, y = wallet(70).addr, wallet(71).addr
    c = chain_at(p, {M.addr: acct(balance=1), x: acct(presence=[1])}, 19)
    assert x in c.state.accounts
    # while it is in the state it does not count: x plus one newcomer is within the limit of 1
    c1 = Chain(p, c.state, c.headers)
    c1.build(M.addr, split=sorted([(x, 1), (y, 1)]))
    # block 20 is a payout day: the tidy-up drops its old presence, it is all default and leaves the state
    c.extend(M.addr)
    assert x not in c.state.accounts and len(c.state.sorted_keys) == len(c.state.accounts)
    # and now it counts as new again for 6.1: two new addresses over a limit of 1
    with pytest.raises(BlockError) as e:
        c.build(M.addr, split=sorted([(x, 1), (y, 1)]))
    assert e.value.code == "E_NEW_MEMBERS"
    st_ = c.state
    assert st.state_root(p, st_) == st.state_root_naive(p, st_)


def test_the_tidy_up_removes_an_address_whose_last_field_goes_back_to_default():
    p = short()
    quiet = bytes([9]) * 32
    c = chain_at(p, {quiet: acct(presence=[1, 2])}, 19)
    c.extend(M.addr)                          # block 20 is a payout day
    assert quiet not in c.state.accounts
    assert quiet not in c.state.sorted_keys


# ---------------------------------------------------------------- the same chain twice

def replay(params, blocks, drop_every=None):
    """Run `blocks` from a fresh genesis state and fresh headers, returning every block's root."""
    c = Chain(params)
    roots = []
    for i, blk in enumerate(blocks):
        ns, hdr, bid = apply_block_ex(params, c.state, c.headers, blk)
        c.state = ns
        c.headers.append_header(hdr, bid)
        roots.append(st.state_root(params, ns))
        if drop_every and i % drop_every == 0:
            st.drop_caches(ns)
    return roots


def random_chain(seed, blocks, params=None, **kw):
    p = params or short(MIN_ACCOUNTS=2, HOLD_BLOCKS=12, VAULT_DRIP_BLOCKS=7, DAY_BLOCKS=5,
                        WINDOW_DAYS=3, SPREAD_DAYS=3)
    sim = Sim(p, seed, fault_every=0, **kw)
    sim.run(blocks)
    return sim.p, sim.chain.blocks


def test_the_same_random_chain_gives_the_same_root_in_every_block_twice():
    p, blocks = random_chain(21, 220)
    first = replay(p, blocks)
    second = replay(p, blocks, drop_every=7)             # independent objects, caches dropped now and then
    assert first == second
    assert first == [codec.decode_header(b[:194]).state_root for b in blocks]


# ---------------------------------------------------------------- one flipped byte per block

def test_a_single_flipped_byte_is_a_clean_error_or_a_block_with_the_same_root():
    p, blocks = random_chain(22, 130)
    rng = random.Random(99)
    outcomes = collections.Counter()
    cases = 0
    c = Chain(p)
    for blk in blocks:
        orig_root = codec.decode_header(blk[:194]).state_root
        before_root = st.state_root(p, c.state)
        before_accounts = dict(c.state.accounts)
        for k in range(10):
            for variant in ("raw", "remined"):
                bad = bytearray(blk)
                pos = rng.randrange(len(blk)) if rng.random() < 0.5 else rng.randrange(min(len(blk), 194 + 80))
                bad[pos] ^= 1 << rng.randrange(8)
                bad = bytes(bad)
                if variant == "remined":
                    bad = _fix_up(p, bad)
                cases += 1
                try:
                    ns, hdr, _ = apply_block_ex(p, c.state, c.headers, bad)
                except BlockError as e:
                    outcomes[e.code] += 1
                except UnknownParent:
                    outcomes["UNKNOWN_PARENT"] += 1
                else:
                    outcomes["valid"] += 1
                    assert st.state_root(p, ns) == hdr.state_root == orig_root
                # whatever happened, the state given is exactly as it was
                assert st.state_root(p, c.state) == before_root and c.state.accounts == before_accounts
                assert all(before_accounts[a] is c.state.accounts[a] for a in before_accounts)
        ns, hdr, bid = apply_block_ex(p, c.state, c.headers, blk)
        c.state = ns
        c.headers.append_header(hdr, bid)
    assert cases >= 2500
    assert len([k for k in outcomes if k != "valid"]) >= 8, outcomes


def _fix_up(p, bad):
    """Give a damaged block a matching body root and a valid proof of work where that can be done, so
    that the damage is looked at by the later checks too."""
    try:
        hdr = codec.decode_header(bad[:194])
        body = codec.frame_body(p, hdr.version, bad[194:])
        hdr = hdr.with_(body_root=codec.body_root(p, body))
        if (1 << 200) <= hdr.target_int:
            hdr = mine(p, hdr)
        return hdr.encode() + bad[194:]
    except Exception:
        return bad
