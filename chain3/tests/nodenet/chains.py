"""Chains that the tests build themselves with goose3.chain.Chain (no miner exists yet)."""
from goose3 import chain as gchain
from goose3.params import BURN, params_for_test

P = params_for_test()


def wallets(n=4, base=100):
    return [gchain.Wallet.from_int(base + i) for i in range(n)]


def prefix(n, seed_wallets=None):
    """n blocks on the test network, mined by four wallets in turn. Returns (chain, blocks)."""
    ws = seed_wallets or wallets()
    c = gchain.Chain(P)
    blocks = []
    for i in range(n):
        m = ws[i % len(ws)]
        blocks.append(c.extend(m.addr, split=[(m.addr, 1)]))
    return c, blocks


def copy_chain(blocks):
    c = gchain.Chain(P)
    for b in blocks:
        c.accept(b)
    return c


def extend(c, n, miner, tag=0, send=None, time_step=None):
    """n more blocks by `miner` (a Wallet), the first one holding `send` (a transaction) if given.
    `tag` makes the ids of two branches differ."""
    out = []
    for i in range(n):
        txs = [send] if (send is not None and i == 0) else []
        t = None if time_step is None else c.headers.tip_time + time_step
        out.append(c.extend(miner.addr, split=[(miner.addr, 1)], txs=txs, extranonce=tag, time=t))
    return out


def a_send(c, wallet, to=BURN, share=20):
    """A send from `wallet` of a part of what it holds at the tip of `c`."""
    acc = c.state.get(wallet.addr)
    assert acc.balance > 10 * P.MIN_FEE, "the wallet has not mined enough"
    return wallet.send(P, to, acc.balance // share, P.MIN_FEE, nonce=acc.nonce)
