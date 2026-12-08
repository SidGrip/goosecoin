"""Helpers of the pool tests: a core, a pool over it, wallets that sign in, and nonces found by
the cheap proof of work."""
import hashlib
import struct

from goose3 import chain as gchain, crypto, pow as gpow
from goose3.params import MAX
from goosenode import Core
from goosenode.mine.pool import Pool, signin_context, signin_message
from helpers import fast
from nodehelp import NOW

NAME = "pool.example"


def easy(**kw):
    """Blocks cost about 1,024 hashes and a share about 16 (so a share is not always a block)."""
    base = dict(START_TARGET=MAX >> 10, POW_LIMIT=MAX >> 4)
    base.update(kw)
    return fast(**base)


class Env:
    def __init__(self, tmp_path, params=None, limits=None, name="n", rng_seed=1, **kw):
        self.p = params or easy()
        self.tmp = tmp_path
        self.core = Core(self.p, str(tmp_path / (name + "-core")))
        self.core.debug = True
        self.operator = gchain.Wallet.from_int(9000).addr
        self.limits = limits
        self.pool_dir = str(tmp_path / (name + "-pool"))
        self.rng_seed = rng_seed
        self.kw = kw
        self.pool = self.open_pool()
        self.wallets = {}
        self.now = NOW

    def open_pool(self):
        import random
        pool = Pool(self.p, self.core, self.operator, self.pool_dir, NAME, self.limits,
                    rng=random.Random(self.rng_seed), first_extranonce=1000, **self.kw)
        pool.debug = True
        return pool

    def restart(self):
        self.pool.close()
        self.pool = self.open_pool()

    def wallet(self, n):
        w = self.wallets.get(n)
        if w is None:
            w = self.wallets[n] = gchain.Wallet.from_int(n)
        return w

    def signin(self, n, expiry=None, name=NAME, peer="p1", now=None, pool=None):
        w = self.wallet(n)
        now = self.now if now is None else now
        expiry = now + 3600 if expiry is None else expiry
        sig = sign_in(self.p, w, expiry, name)
        return (pool or self.pool).hello(w.addr, w.pk, expiry, sig, peer, now)

    def session(self, n, peer=None, **kw):
        r = self.signin(n, peer=peer or f"peer{n}", **kw)
        assert r["ok"], r
        return r

    def close(self):
        self.pool.close()
        self.core.close()


def sign_in(params, w, expiry, name=NAME):
    return crypto.sign(w.sk, signin_message(params, name, expiry), signin_context(params))


def find_nonce(params, header186, target, start=0, skip=()):
    """The first nonce from `start` whose test hash meets `target` (an int)."""
    pre = params.prefix("pow-test")
    sha = hashlib.sha3_256
    n = start
    while True:
        if n not in skip and int.from_bytes(sha(pre + header186 + struct.pack("<Q", n)).digest(), "big") <= target:
            return n
        n += 1


def find_miss(params, header186, target, start=0):
    """A nonce whose hash does not meet `target`."""
    pre = params.prefix("pow-test")
    n = start
    while int.from_bytes(hashlib.sha3_256(pre + header186 + struct.pack("<Q", n)).digest(), "big") <= target:
        n += 1
    return n


def find_share(params, header186, share_target, target, start=0):
    """The first nonce from `start` that meets the share target but not the block target, so that handing it
    in does not end the job (the tests that hand the same share in twice need the job to stay)."""
    n = start
    while True:
        n = find_nonce(params, header186, share_target, n)
        if int.from_bytes(gpow.pow_hash(params, header186 + struct.pack("<Q", n)), "big") > target:
            return n
        n += 1


def hand_in(env, session, now=None):
    """work + a share that meets the share target (not a block when avoidable). Returns (work,
    nonce, reply)."""
    now = env.now if now is None else now
    w = env.pool.work(session, now)
    assert w["ok"], w
    base = w["header"][:186]
    st, tt = int.from_bytes(w["share_target"], "big"), int.from_bytes(w["target"], "big")
    n = 0
    while True:
        n = find_nonce(env.p, base, st, n)
        if gpow.pow_hash(env.p, base + struct.pack("<Q", n)) and int.from_bytes(
                gpow.pow_hash(env.p, base + struct.pack("<Q", n)), "big") > tt:
            break
        n += 1
    return w, n, env.pool.share(session, w["job"], n, now)


class Rig:
    """A signed-in member that hands in shares one after the other (the nonces it has used are
    remembered)."""

    def __init__(self, env, n, peer=None, **kw):
        self.env, self.n = env, n
        r = env.session(n, peer=peer, **kw)
        self.session, self.xn = r["session"], r["extranonce"]
        self.next = {}                         # job base -> next nonce to try

    @property
    def addr(self):
        return self.env.wallet(self.n).addr

    def share(self, now=None, block=False, avoid_block=True):
        """Hand in one share (a block when `block`). Returns the pool's answer."""
        env = self.env
        now = env.now if now is None else now
        w = env.pool.work(self.session, now)
        assert w["ok"], w
        base = w["header"][:186]
        st, tt = int.from_bytes(w["share_target"], "big"), int.from_bytes(w["target"], "big")
        n = self.next.get(base, 0)
        while True:
            n = find_nonce(env.p, base, tt if block else st, n)
            if block or not avoid_block or int.from_bytes(gpow.pow_hash(env.p, base + struct.pack("<Q", n)), "big") > tt:
                break
            n += 1
        self.next[base] = n + 1
        return env.pool.share(self.session, w["job"], n, now)


def feed(env, rigs, rounds, start=None, per_sec=1):
    """`rounds` rounds in which every rig hands in a share; one second passes after each
    `per_sec` rounds."""
    now = env.now if start is None else start
    for r in range(rounds):
        for g in rigs:
            res = g.share(now)
            assert res["ok"], res
        if (r + 1) % per_sec == 0:
            now += 1
    env.now = now
    return now
