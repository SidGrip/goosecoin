"""Helpers of the node tests: chains of blocks to offer, cores to offer them to."""
import random

from goose3 import chain as gchain
from goose3.params import BURN

from goosenode import Core
from helpers import fast


def wallets(n, base=100):
    return [gchain.Wallet.from_int(base + i) for i in range(n)]


def plain_chain(params, n, seed=1, sends_every=3, miners=None, chain=None):
    """A chain of `n` blocks on goosecoin-3-test: wallets mine, and every few blocks one sends coins from what it
    earned."""
    rng = random.Random(seed)
    ws = miners or wallets(4)
    c = chain or gchain.Chain(params)
    blocks = []
    for i in range(n):
        miner = ws[i % len(ws)]
        txs = []
        if sends_every and i % sends_every == sends_every - 1:
            s = ws[rng.randrange(len(ws))]
            acc = c.state.get(s.addr)
            if acc.balance > 10 * params.MIN_FEE:
                to = ws[(ws.index(s) + 1) % len(ws)].addr if rng.random() < 0.7 else BURN
                txs.append(s.send(params, to, acc.balance // 20, params.MIN_FEE + rng.randint(0, 9), nonce=acc.nonce))
        blocks.append(c.extend(miner.addr, split=[(miner.addr, 1)], txs=txs))
    return c, blocks


def fork_chain(params, parent_chain, upto, n, seed=2, miner=None, time_step=None, tag=0):
    """A new chain that shares the first `upto` blocks of `parent_chain` and then has `n` blocks of its own
    (a different miner so that the ids differ). Returns (chain, own blocks)."""
    c = gchain.Chain(params)
    for b in parent_chain.blocks[:upto]:
        c.accept(b)
    m = miner or gchain.Wallet.from_int(900 + tag + seed)
    out = []
    for i in range(n):
        t = None if time_step is None else c.headers.tip_time + time_step
        out.append(c.extend(m.addr, extranonce=tag, time=t))
    return c, out


def open_core(tmp_path, params=None, name="node", **kw):
    p = params or fast()
    c = Core(p, str(tmp_path / name), **kw)
    c.debug = True
    return c


NOW = 1_900_000_000          # a clock after every block time the tests build


def feed(core, blocks, now=NOW, peer=None):
    out = []
    for b in blocks:
        out.append(core.offer_block(peer, b, now))
    return out


def rich_params(params, n, balance=10 ** 9, base=1000):
    """The network with a first state in which `n` wallets hold `balance` each, so that tests of the
    waiting list need not mine for them. Returns (params, wallets)."""
    from goose3.state import Account, State
    ws = [gchain.Wallet.from_int(base + i) for i in range(n)]
    accounts = {}
    for w in ws:
        a = Account()
        a.balance = balance
        accounts[w.addr] = a
    state = State.from_accounts(accounts, mined=balance * n, sci=params.genesis_state().sci)
    return params.replace(FIRST_STATE=state), ws


def sends(params, w, n, fee=None, start=0, to=None, amount=1000):
    out = []
    for i in range(n):
        f = fee(i) if callable(fee) else (fee or params.MIN_FEE)
        out.append(w.send(params, to or BURN, amount, f, nonce=start + i))
    return out
