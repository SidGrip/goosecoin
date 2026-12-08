"""PP-1 to PP-6: the window, the split and the pool's file."""
import os
import signal
import subprocess
import sys
import time

from goose3 import chain as gchain, codec
from goose3.state import Account, State
from goosenode.mine.pool import PoolLimits
from nodehelp import NOW
from poolhelp import Env, Rig, easy, feed

HERE = os.path.dirname(os.path.abspath(__file__))


def split_of(env):
    """The split of the template the pool hands out after the next refresh (30 s on)."""
    env.now += 30
    s = env.session(500 + len(env.pool._sessions), peer=f"probe{len(env.pool._sessions)}")["session"]
    w = env.pool.work(s, env.now)
    hdr = codec.decode_header(w["header"])
    tpl = env.pool._tpls[-1]
    body = codec.decode_body(env.p, hdr.version, tpl.body)
    return [(a, wt) for a, wt in body.split]


def test_PP1_the_window_is_the_last_512_accepted_shares_and_a_weight_is_a_count_in_it(tmp_path):
    env = Env(tmp_path, limits=PoolLimits(WINDOW=20))
    a, b = Rig(env, 1), Rig(env, 2)
    feed(env, [a, a, b], 5)                                  # 10 shares of a, 5 of b
    assert env.pool.status(env.now)["window"] == sorted([(a.addr, 10), (b.addr, 5)])
    feed(env, [b], 12)                                       # the last 20 of 27 shares: the 12 new ones and the last 8 of the 15 (a b a a b a a b)
    st = dict(env.pool.status(env.now)["window"])
    assert st == {a.addr: 5, b.addr: 15} and env.pool.status(env.now)["shares"] == 20
    env.close()


def test_PP1_the_default_window_is_512():
    assert PoolLimits().WINDOW == 512 and PoolLimits().SHARES_PER_BLOCK == 64


def test_PP1_an_address_that_holds_coins_is_treated_as_any_other(tmp_path):
    base = easy()
    w = gchain.Wallet.from_int(1)
    bad = Account()
    bad.balance = 5000
    state = State.from_accounts({w.addr: bad}, mined=5000, sci=base.genesis_state().sci)
    p = base.replace(FIRST_STATE=state)
    env = Env(tmp_path, params=p)
    r = Rig(env, 1)
    feed(env, [r], 3)
    sp = split_of(env)
    assert sp == [(w.addr, 3)]
    env.close()


def test_PP3_no_share_in_the_window_the_split_is_empty_and_the_block_pays_the_operator(tmp_path):
    env = Env(tmp_path)
    assert env.pool.status(NOW)["shares"] == 0
    r = Rig(env, 1)
    # the first block: found with the very first share, built before any share was in the window
    assert r.share(block=True) == {"ok": True, "block": True}
    body = codec.decode_body(env.p, 1, env.core.block(env.core.tip.id)[194:])
    assert body.split == [] and env.operator in env.core.tip.state.accounts
    assert r.addr not in env.core.tip.state.accounts          # the one who found it is not paid by that
    env.close()


def test_PP3_weights_order_and_the_bounds_of_the_split():
    from goosenode.mine.pool import Pool
    p = easy().replace(MAX_SPLIT=5, MAX_NEW_MEMBERS=3, MAX_WEIGHT=4)

    class St:
        accounts = {bytes([i]) * 32: 1 for i in (7, 8, 9)}

    class Fake(Pool):
        def __init__(self):
            self.params = p

    f = Fake()
    from collections import deque
    seq = 0
    win = deque()
    for a, n in ((9, 6), (3, 2), (8, 1), (7, 1), (5, 1), (2, 1), (4, 1), (6, 1)):
        for _ in range(n):
            seq += 1
            win.append((seq, bytes([a]) * 32))
    f._win = win
    sp = f._split(St)
    addrs = [a for a, _ in sp]
    assert addrs == sorted(addrs) and len(sp) == 5
    assert all(1 <= w <= 4 for _, w in sp)
    assert dict(sp)[bytes([9]) * 32] == 4                                  # clamped to MAX_WEIGHT
    new = [a for a in addrs if a not in St.accounts]
    assert len(new) <= 3
    # 3, 5, 2, 4, 6 are newcomers; first shares in order: 3 (seq 7), 5, 2, 4, 6: at most 3 go in,
    # the oldest ones
    # but then the cut to 5 members keeps the most shares: 9 (6), 3 (2), then the rest by first
    # share
    assert bytes([3]) * 32 in addrs


def test_PP2_40_newcomers_at_once_every_one_is_in_a_block_within_3_blocks_and_the_ones_who_waited_got_less(tmp_path):
    env = Env(tmp_path)
    rigs = [Rig(env, 10 + i) for i in range(40)]
    feed(env, rigs, 1)                                       # one share each: 40 newcomers, first shares in order
    maxnew = env.p.MAX_NEW_MEMBERS
    assert maxnew == 16
    order = [g.addr for g in rigs]
    seen = []
    for blk in range(3):
        sp = split_of(env)
        newcomers = [a for a, _ in sp if a not in env.core.tip.state.accounts]
        assert len(newcomers) <= maxnew
        assert [a for a in order if a in newcomers] == order[blk * 16:blk * 16 + 16]       # the oldest first
        env.now += 1
        finder = rigs[blk]
        assert finder.share(block=True)["block"] is True
        seen.append(set(a for a, _ in sp))
    accounts = env.core.tip.state.accounts
    assert all(g.addr in accounts for g in rigs), [i for i, g in enumerate(rigs) if g.addr not in accounts]
    assert env.core.tip.height == 3
    first = sum(env.core.tip.state.get(g.addr).balance + sum(env.core.tip.state.get(g.addr).vesting[1::2] or [0])
                for g in rigs[:16])
    last = sum(env.core.tip.state.get(g.addr).balance + sum(env.core.tip.state.get(g.addr).vesting[1::2] or [0])
               for g in rigs[32:])
    assert first > 0 and last > 0
    assert first / 16 > last / 8                              # those who waited were paid less
    env.close()


def test_PP4_the_operator_is_in_the_split_only_through_shares_of_its_own(tmp_path):
    env = Env(tmp_path)
    a = Rig(env, 1)
    feed(env, [a], 3)
    assert env.operator not in [x for x, _ in split_of(env)]
    # the operator's own wallet (the address of the pool) signs in like any member
    r = env.signin(9000, peer="op")
    assert r["ok"]
    g = Rig.__new__(Rig)
    g.env, g.n, g.session, g.xn, g.next = env, 9000, r["session"], r["extranonce"], {}
    feed(env, [g], 2)
    sp = dict(split_of(env))
    assert sp[env.operator] == 2 and sp[a.addr] == 3          # exactly its shares, no fee
    assert sum(sp.values()) == env.pool.status(env.now)["shares"]
    env.close()


def test_PP5_the_window_and_the_blocks_survive_a_restart_and_the_next_block_is_split_the_same(tmp_path):
    env = Env(tmp_path)
    rigs = [Rig(env, 1), Rig(env, 2), Rig(env, 3)]
    feed(env, rigs, 4)
    rigs[0].share(block=True)
    sp0 = split_of(env)
    before = env.pool.status(env.now)
    env.restart()
    after = env.pool.status(env.now)
    assert after["window"] == before["window"] and after["blocks_found"] == 1 == before["blocks_found"]
    env.now += 40
    assert split_of(env) == sp0
    env.close()


def test_PP5_a_kill_at_any_moment_loses_at_most_the_share_being_handed_in(tmp_path):
    import random
    rng = random.Random(3)
    for trial in range(6):
        d = tmp_path / f"t{trial}"
        d.mkdir()
        child = subprocess.Popen([sys.executable, os.path.join(HERE, "poolchild.py"), str(d)],
                                 stdout=subprocess.PIPE, text=True)
        assert child.stdout.readline().strip() == "OPEN"
        want = rng.randint(5, 60 if trial % 2 else 700)
        last = 0
        while last < want:
            line = child.stdout.readline().split()
            assert line and line[0] == "S", line
            last = int(line[1])
        time.sleep(rng.random() * 0.02)
        child.send_signal(signal.SIGKILL)
        rest = child.stdout.read()
        child.wait()
        whole = rest.split("\n")[:-1]                      # a line cut by the kill is not one the child finished
        for ln in whole:
            f = ln.split()
            if len(f) == 3 and f[0] == "S":
                last = int(f[1])
        env = Env(d, name="c")                                  # the same folders: the pool opens its file again
        st = env.pool.status(NOW)
        total = min(512, last)
        assert total <= st["shares"] <= min(512, last + 1), (trial, last, st["shares"])
        assert env.pool.store.check()
        env.close()


def test_PP6_a_reorg_takes_nothing_back_shares_stay_counted_and_the_blocks_found_stay_counted(tmp_path):
    env = Env(tmp_path)
    a, b = Rig(env, 1), Rig(env, 2)
    feed(env, [a, b], 3)
    assert a.share(block=True)["block"] is True and env.core.tip.height == 1
    assert env.pool.status(env.now)["blocks_found"] == 1
    win = env.pool.status(env.now)["window"]
    # a longer chain from the first block's parent takes the tip away from the pool's block
    c = gchain.Chain(env.p)
    side = [c.extend(gchain.Wallet.from_int(70).addr, extranonce=1), c.extend(gchain.Wallet.from_int(70).addr, extranonce=1)]
    env.core.offer_headers("x", [blk[:194] for blk in side], env.now)          # a sequence with more work (07 §2)
    for blk in side:
        env.core.offer_block("x", blk, env.now)
    assert env.core.tip.height == 2 and env.core.tip.id == codec.block_id(env.p, side[-1][:194])
    st = env.pool.status(env.now)
    assert st["window"] == win and st["blocks_found"] == 1
    env.restart()
    assert env.pool.status(env.now)["window"] == win
    env.close()
