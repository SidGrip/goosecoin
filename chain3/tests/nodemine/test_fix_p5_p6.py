"""P-5 and P-6 of FIX-POOL-1: the file, the name, the nonce sets, the minute, a solo block."""
import sqlite3
import struct

import pytest

from goose3 import chain as gchain
from goosenode.mine.miner import Miner
from goosenode.mine.pool import Pool, PoolLimits
from goosenode.mine.solo import SoloMining
from nodehelp import NOW, open_core
from poolhelp import Env, Rig, easy
from helpers import fast


def test_P5_a_restart_keeps_the_order_of_the_window_and_so_the_next_splits(tmp_path):
    p = easy().replace(MAX_SPLIT=5, MAX_NEW_MEMBERS=3, MAX_WEIGHT=4)
    env = Env(tmp_path, params=p)
    rigs = {n: Rig(env, n) for n in (7, 3, 9, 1, 8, 2)}
    order = [7, 3, 3, 9, 1, 7, 8, 2, 9, 3, 1, 8, 2, 7, 9]            # not sorted, interleaved
    now = NOW
    for i, n in enumerate(order):
        assert rigs[n].share(now + i // 5)["ok"]
    before = list(env.pool._win)
    splits = [env.pool._split(env.core.tip.state) for _ in range(20)]
    assert [a for _, a in before] == [rigs[n].addr for n in order]
    env.restart()
    assert list(env.pool._win) == before
    after = [env.pool._split(env.core.tip.state) for _ in range(20)]
    assert after == splits and len(set(map(tuple, after))) == 1
    env.close()


def test_P5_the_file_keeps_no_share_that_left_the_window(tmp_path):
    env = Env(tmp_path, limits=PoolLimits(WINDOW=8))
    a, b = Rig(env, 1), Rig(env, 2)
    for i in range(10):
        assert a.share(NOW + i)["ok"] and b.share(NOW + i)["ok"]
    assert len(env.pool._win) == 8
    db = sqlite3.connect(env.pool.store.path)
    n, lo, hi = db.execute("SELECT COUNT(*), MIN(seq), MAX(seq) FROM shares").fetchone()
    db.close()
    assert n == 8 and hi - lo == 7 and lo == min(s for s, _ in env.pool._win)
    env.restart()
    assert len(env.pool._win) == 8
    env.close()


def test_P5_the_count_of_blocks_found_is_in_the_file_with_the_share(tmp_path):
    env = Env(tmp_path)
    a = Rig(env, 1)
    assert a.share(NOW, block=True)["block"] is True
    db = sqlite3.connect(env.pool.store.path)
    assert db.execute("SELECT v FROM meta WHERE k='blocks'").fetchone()[0] in (b"1", "1")
    assert db.execute("SELECT COUNT(*) FROM shares").fetchone()[0] == 1
    db.close()
    env.restart()
    assert env.pool.status(NOW)["blocks_found"] == 1
    env.close()


@pytest.mark.parametrize("name", ["Pool.example", "https://pool.example", "pool.example/x", "",
                                  "a b", "pool\texample", "a\\b", "a:b", "a?b", "a#b", "u@pool"])
def test_P6_a_pool_name_with_capitals_a_scheme_a_path_or_a_blank_is_refused(tmp_path, name):
    core = open_core(tmp_path, fast())
    with pytest.raises(ValueError):
        Pool(fast(), core, gchain.Wallet.from_int(9000).addr, str(tmp_path / "p"), name)
    core.close()


def test_P6_nonce_sets_are_kept_only_for_the_valid_templates_at_most_three(tmp_path):
    env = Env(tmp_path, limits=PoolLimits(TEMPLATE_SECONDS=1))
    r = Rig(env, 1)
    for i in range(8):                                     # a new template every second
        assert r.share(NOW + i * 2)["ok"]
        assert len(env.pool._sessions[r.session].jobs) <= env.pool.L.TEMPLATES_KEPT == 3
    assert len(env.pool._sessions[r.session].jobs) == 3
    env.close()


def test_P6_the_sixty_second_window_of_sign_ins_59_refused_60_allowed(tmp_path):
    env = Env(tmp_path)
    assert env.signin(1, peer="q", now=NOW)["ok"] and env.signin(2, peer="q", now=NOW + 1)["ok"]
    assert env.signin(3, peer="q", now=NOW + 59)["error"] == "too_many"
    assert env.signin(3, peer="q", now=NOW + 60)["ok"]                      # the one at NOW is 60 s old
    env2 = Env(tmp_path, name="m")
    assert env2.signin(1, peer="q", now=NOW)["ok"] and env2.signin(2, peer="q", now=NOW)["ok"]
    assert env2.signin(3, peer="q", now=NOW + 59)["error"] == "too_many"
    assert env2.signin(3, peer="q", now=NOW + 60)["ok"]
    env.close()
    env2.close()


def test_P6_solo_offers_a_block_found_on_the_job_before_the_newest(tmp_path):
    p = fast()
    core = open_core(tmp_path, p)
    me = gchain.Wallet.from_int(10).addr
    m = Miner(p, 1)
    solo = SoloMining(core, m, me)
    solo._new_job(NOW)
    old = solo.serial
    solo._new_job(NOW + 30)                                # a second job on the same tip
    assert solo.serial == old + 1 and old in solo.jobs
    hdr = solo.jobs[old][0]
    n = 0
    while True:                                            # a nonce that makes a block (test hash)
        from goose3 import pow as gpow
        h = gpow.pow_hash(p, hdr + struct.pack("<Q", n))
        if int.from_bytes(h, "big") <= int.from_bytes(hdr[50:82], "big"):
            break
        n += 1
    m._found.append((old, n, h, True))
    out = solo._offer_found(NOW + 31)
    assert [r.status for r in out] == ["accepted"] and core.tip.height == 1
    m.stop()
    core.close()


def test_P6_the_first_template_after_a_block_holds_the_share_that_found_it(tmp_path):
    p = easy().replace(MAX_SPLIT=5, MAX_NEW_MEMBERS=3, MAX_WEIGHT=4)
    env = Env(tmp_path, params=p)
    a, b = Rig(env, 1), Rig(env, 2)
    assert b.share(NOW)["ok"]                       # b is in the window first
    r = a.share(NOW, block=True)                    # a finds a block with its first share
    assert r["block"] is True and env.core.tip.height == 1
    assert env.pool._win[-1][1] == a.addr
    w = env.pool.work(a.session, NOW)               # the template of the new tip
    assert w["ok"] and env.pool._tpls[-1].tip_id == env.core.tip.id
    assert a.addr in [x[0] for x in env.pool._tpls[-1].split]
    env.close()
