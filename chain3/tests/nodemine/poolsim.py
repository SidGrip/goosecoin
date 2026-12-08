"""A simulated run of a pool: many members of different speed hand in shares, the pool finds
blocks, the chain pays.

The share arrival is the deterministic interleaving of the members' speeds (a member with twice
the speed hands in twice
as many shares, spread evenly): what is random is only which share is also a block (the hash
decides) and so when a
block comes. A member's pay is then compared with its share of the work."""
import time

from goose3 import chain as gchain, codec
from goose3.params import MAX, POOL, VAULT
from nodehelp import NOW
from poolhelp import Env, easy, find_nonce, sign_in


class Member:
    def __init__(self, env, n, now):
        self.n, self.env = n, env
        self.addr = env.wallet(n).addr
        self.sign_in(now)

    def sign_in(self, now):
        """A sign-in of 24 hours; the wallet signs a new one when this one is within an hour of
        its end."""
        env, w = self.env, self.env.wallet(self.n)
        self.exp = now + 86400
        r = env.pool.hello(w.addr, w.pk, self.exp, sign_in(env.p, w, self.exp), f"m{self.n}", now)
        assert r["ok"], r
        self.session, self.next = r["session"], {}


def run(tmp_path, blocks, speeds, name="run", progress=None):
    p = easy(START_TARGET=MAX >> 12)
    env = Env(tmp_path, params=p, name=name)
    members = [Member(env, 300 + i, NOW) for i in range(len(speeds))]
    credit, shares = [0.0] * len(speeds), [0] * len(speeds)
    total = sum(speeds)
    step = p.BLOCK_TIME / env.pool.L.SHARES_PER_BLOCK
    t, t0, n = float(NOW), time.time(), 0
    while env.core.tip.height < blocks:
        for i, s in enumerate(speeds):                       # the next share goes to the member furthest behind its speed
            credit[i] += s / total
        i = max(range(len(speeds)), key=lambda k: credit[k])
        credit[i] -= 1.0
        res = share_of(env, members[i], int(t))
        assert res["ok"], res
        shares[i] += 1
        n += 1
        t += step
        if progress and n % 20000 == 0:
            progress(env.core.tip.height, n, time.time() - t0)
    env.now = int(t)
    return env, members, shares


def share_of(env, m, now):
    """The share the member finds next: it meets the share target; it is a block when its hash
    says so."""
    if now >= m.exp - 3600:
        m.sign_in(now)
    w = env.pool.work(m.session, now)
    assert w["ok"], w
    base = w["header"][:186]
    n = find_nonce(env.p, base, int.from_bytes(w["share_target"], "big"), m.next.get(base, 0))
    m.next[base] = n + 1
    return env.pool.share(m.session, w["job"], n, now)


def audit(env):
    """Replays the whole chain with the rules library (every block must pass). Returns what each
    address was paid, the sum of the rewards, the sum of the three parts of every reward, and
    the chain.

    The three parts are read from the chain's own states, not from the trace of the block: the
    change of the balance of the pool's account, of the science vault, and of every other
    account (members and operator). For every block they add up to the reward and to the change
    of `state.mined`, and the members' part equals what the block's trace says was paid."""
    core = env.core
    c = gchain.Chain(env.p)
    paid, reward_total, parts_total = {}, 0, 0
    for h in range(1, core.tip.height + 1):
        raw = core.block(core.id_at(h))
        before = {a: x.balance for a, x in c.state.accounts.items()}
        mined0 = c.state.mined
        trace = {}
        c.accept(raw, trace=trace)
        delta = {}
        for a, x in c.state.accounts.items():
            d = x.balance - before.get(a, 0)
            if d:
                delta[a] = d
        for a in before:
            if a not in c.state.accounts:
                delta[a] = -before[a]
        pool_part = delta.pop(POOL, 0)
        vault_part = delta.pop(VAULT, 0)
        dev_part = delta.pop(env.p.DEV_ADDR, 0)                     # 1% of the reward, off the top (g, 2026-12-02)
        assert dev_part == trace["dev_part"], h
        rest = sum(delta.values())
        assert pool_part == trace["pool_part"], (h, pool_part, trace["pool_part"])
        assert c.state.mined - mined0 == trace["reward"], h
        assert rest == sum(amt for _, _, amt in trace["shares"]), h
        for a, d in delta.items():
            paid[a] = paid.get(a, 0) + d
        reward_total += trace["reward"]
        parts_total += pool_part + vault_part + dev_part + rest
        assert pool_part + vault_part + dev_part + rest == trace["reward"], (h, pool_part, vault_part, dev_part, rest)
        assert codec.decode_header(raw[:194]).height == h
    return paid, reward_total, parts_total, c


def table(env, members, speeds, shares, paid):
    total_speed = sum(speeds)
    pool_paid = sum(paid.get(m.addr, 0) for m in members)
    rows, worst = [], 0.0
    for m, s, k in zip(members, speeds, shares):
        work = s / total_speed
        got = paid.get(m.addr, 0) / pool_paid
        err = (got - work) / work
        worst = max(worst, abs(err))
        rows.append(f"{m.n - 300:2d}  speed {s:6.2f}  work {100 * work:6.3f}%  shares {k:6d}  "
                    f"paid {paid.get(m.addr, 0):>16,d}  of members {100 * got:6.3f}%  off {100 * err:+6.2f}%")
    return rows, worst
