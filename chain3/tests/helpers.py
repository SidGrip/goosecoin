"""Shared helpers for the tests."""
import random

from goose3.codec import Body, OracleSet, Send, Snapshot, PK_LEN, SIG_LEN
from goose3.params import POOL, BURN


def addr(rng):
    a = rng.randbytes(32)
    return a if a[:31] != bytes(31) else bytes([1]) + a[1:]


def sorted_addrs(rng, n):
    s = set()
    while len(s) < n:
        s.add(addr(rng))
    return sorted(s)


def rand_snapshot(rng, params, big=False):
    """A random snapshot that is canonical under `params` (the signatures are random bytes)."""
    nc = rng.choice([0, 1, 4, 9]) if not big else params.MAX_SNAP_CONFIRMS
    ids = sorted(rng.sample(range(1, 4 * max(nc, 1) + 5), nc))
    confirms = [(u, addr(rng), rng.randint(0, 2)) for u in ids]
    ne = rng.choice([0, 1, 4, 9]) if not big else params.MAX_SNAP_ENTRIES
    eids = sorted(rng.sample(range(1, 4 * max(ne, 1) + 5), ne))
    entries = [(u, rng.choice([0, 1, rng.randint(0, (1 << 63) - 1), (1 << 63) - 1]), rng.choice([0, 79, rng.randint(0, (1 << 32) - 1)]))
               for u in eids]
    signers = rng.choice([0, 1, 3, 7, 0xFF]) if not big else 0xFF
    sigs = [rng.randbytes(SIG_LEN) for _ in range(bin(signers).count("1"))]
    return Snapshot(rng.randint(0, (1 << 64) - 1), rng.randint(0, (1 << 64) - 1), confirms, entries, signers, sigs,
                    rng.randbytes(32))


def rand_body(rng, params, big=False):
    """A random body that is canonical under `params` (the signatures are random bytes)."""
    ns = rng.choice([0, 0, 1, 2, 5, 30]) if not big else params.MAX_SPLIT
    split = [(a, rng.randint(1, params.MAX_WEIGHT)) for a in sorted_addrs(rng, ns)]
    snaps = [rand_snapshot(rng, params, big)] if (big or rng.random() < 0.5) else []
    txs = []
    for _ in range(rng.choice([0, 0, 1, 2, 4]) if not big else params.MAX_TXS):
        r = rng.random()
        if r < 0.6:
            nonce = rng.choice([0, 0, 1, 7, (1 << 64) - 1])
            txs.append(Send(addr(rng), rng.choice([addr(rng), POOL, BURN]), rng.randint(0, (1 << 64) - 1),
                            rng.randint(0, (1 << 64) - 1), nonce,
                            rng.randbytes(PK_LEN) if nonce == 0 else None, rng.randbytes(SIG_LEN)))
        else:
            keys = sorted(rng.randbytes(PK_LEN) for _ in range(3))          # every oracle set is 2 of 3 (01 §7.4)
            txs.append(OracleSet(rng.randint(0, (1 << 64) - 1), 2, keys, rng.randbytes(SIG_LEN)))
    return Body(split, snaps, txs)


# ---------------------------------------------------------------- chains and states for scenarios
from array import array

from goose3 import chain as gchain
from goose3.difficulty import HeaderChain
from goose3.params import MAX, params_for_test
from goose3.state import Account, State


def fast(**kw):
    """goosecoin-3-test with an easy proof of work (about 16 tries), plus any overrides."""
    base = dict(START_TARGET=MAX >> 4, POW_LIMIT=MAX >> 4)
    base.update(kw)
    return params_for_test(**base)


def short(**kw):
    """Shortened rules: a payout day of 10 blocks, a credit window of 20, and so on (06 §1 holds)."""
    base = dict(DAY_BLOCKS=10, WINDOW_DAYS=2, HOLD_BLOCKS=30, VAULT_DRIP_BLOCKS=20,
                MIN_ACCOUNTS=1, CAP_MILLI_PER_SEC=40_000,
                REBIND_BLOCKS=30, SNAP_AGE_BLOCKS=12, ORACLE_DELAY_BLOCKS=20)
    base.update(kw)
    return fast(**base)


def acct(balance=0, nonce=0, vesting=(), held=(), presence=(), pk=None):
    a = Account()
    a.balance, a.nonce, a.pk = balance, nonce, pk
    a.vesting = array("Q", [x for t in vesting for x in t])
    a.held = array("Q", [x for t in held for x in t])
    a.presence = array("Q", presence)
    return a


def sci_of(params, users=(), next_oracles=None, last_export=0, oracles=None, pile=(0, 0, 0)):
    """A SciState with the launch oracle set of `params` and the given users (User objects). Its `pile`
    is (0, 0, 0) unless given: the first payout's spread (08 §6.1) is over, so a payout day pays from
    the whole balance of the pool and the vault. Tests of the spread give their own."""
    from goose3.state import SciState
    return SciState(oracles if oracles is not None else (params.ORACLE_K, params.ORACLE_KEYS),
                    next_oracles, last_export, users, pile)


def user(uid, addr, since=0, elig=0, booked=((0, 0),), milli=0, team=0, at=0, move_to=bytes(32), move_at=0):
    """A science user. `booked` is a list of (height, elig)."""
    from goose3.state import User
    return User(uid, addr, since, move_to, move_at, milli, team, at, elig,
                array("Q", [x for t in booked for x in t]))


def chain_at(params, accounts, parent_height, mined=0, admin_nonce=0, check=True, users=(), sci=None, pile=(0, 0, 0)):
    """A Chain whose tip is a synthetic block at parent_height, over a directly built state. A state
    built by hand is passed through invariants.check_state before use (05 §1); items 1 and 2 are left
    out because `mined` here is usually not meant to match the balances. A test that builds a
    deliberately broken state says check=False."""
    state = State.from_accounts(accounts, mined=mined, admin_nonce=admin_nonce,
                                sci=sci if sci is not None else sci_of(params, users, pile=pile))
    if check:
        from goose3 import invariants
        invariants.check_state(params, state, parent_height, conservation=False)
    return gchain.Chain(params, state, HeaderChain.synthetic(params, parent_height))


def wallet(n):
    """A wallet that is not the public test key (secret 1)."""
    return gchain.Wallet.from_int(1000 + n)


def dev_of(r):
    """03 §4.1: 1% of the reward to the dev wallet, taken first (g, 2026-12-02)."""
    return r // 100


def mtot(r):
    """03 §4.1: the miners' 20% of what is left after the dev share."""
    return (r - r // 100) // 5


def pool_of(r):
    """03 §4.1: the goose pool's 30% of what is left after the dev share."""
    return (r - r // 100) * 3 // 10


def vault_solo(r):
    """03 §4.1: the vault's part when the miners' part is paid in full (one member)."""
    return r - dev_of(r) - pool_of(r) - mtot(r)


def fee_split(fee):
    """03 §3.1: (goose pool, dev wallet, burned) of a fee, 40/30/30 (g, 2026-12-02)."""
    dev = burn = fee * 3 // 10
    return fee - dev - burn, dev, burn


def reward_of(params, mined=0):
    return (params.MAX_SUPPLY - mined) // params.EMISSION_K


def total_of(params, st, h):
    """What invariant 1 sums: balances, what is left of vesting, and what is left of held tranches."""
    t = 0
    for a in st.accounts.values():
        t += a.balance + sum(a.vesting[1::2])
        for i in range(0, len(a.held), 2):
            g, r = a.held[i], a.held[i + 1]
            if r > h:
                t += g
            else:
                t += g - g * min(params.VAULT_DRIP_BLOCKS, h - r + 1) // params.VAULT_DRIP_BLOCKS
    return t
