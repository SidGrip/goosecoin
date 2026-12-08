"""PD-1 to PD-4: what a stranger can cost."""
import os
import random
import struct
import time
import tracemalloc


from goose3 import crypto
from goose3.params import MAX
from goosenode.mine.pool import PoolLimits
from nodehelp import NOW
from poolhelp import Env, Rig, easy, find_nonce, sign_in


def test_PD1_before_sign_in_a_peer_causes_one_bounded_parse_and_within_PH2_one_ml_dsa_check(tmp_path):
    env = Env(tmp_path)
    w = env.wallet(1)
    exp = NOW + 100
    sig = sign_in(env.p, w, exp)
    # (1) the parse: the largest thing a peer can hand in is cut by its length, nothing is read
    # or copied
    big = bytes(50 * 1024 * 1024)
    t = time.perf_counter()
    for _ in range(100):
        r = env.pool.hello(big, w.pk, exp, sig, "p", NOW)
        r = env.pool.hello(w.addr, big, exp, sig, "p", NOW)
        r = env.pool.hello(w.addr, w.pk, exp, big, "p", NOW)
    parse = (time.perf_counter() - t) / 300
    assert r["error"] == "bad_request" and parse < 0.001, parse
    # (2) the check: exactly one ML-DSA verify for a sign-in that passes the cheap tests, none
    # for the others
    calls = []
    real = crypto.verify
    crypto.verify = lambda *a: calls.append(1) or real(*a)
    try:
        t = time.perf_counter()
        for i in range(2):
            assert env.pool.hello(w.addr, w.pk, exp, bytes(2420), "q", NOW)["error"] == "not_allowed"
        check = (time.perf_counter() - t) / 2
        assert len(calls) == 2
        for i in range(20):                                      # the third and later of one peer: refused first
            assert env.pool.hello(w.addr, w.pk, exp, bytes(2420), "q", NOW)["error"] == "too_many"
        assert len(calls) == 2
    finally:
        crypto.verify = real
    t = time.perf_counter()
    good = env.pool.hello(w.addr, w.pk, exp, sig, "r", NOW)
    valid = time.perf_counter() - t
    assert good["ok"] and check < 0.05 and valid < 0.05, (check, valid)
    with open(os.environ.get("POOL_PD1_OUT", os.devnull), "w") as f:
        f.write(f"parse {parse * 1e6:.1f} us; one ML-DSA check: wrong signature {check * 1e3:.2f} ms, "
                f"valid sign-in with session {valid * 1e3:.2f} ms\n")
    env.close()


def test_PD2_a_signed_in_miner_causes_at_most_10_hashes_a_second_and_holds_a_bounded_amount(tmp_path):
    p = easy(START_TARGET=MAX >> 40)
    env = Env(tmp_path, params=p, limits=PoolLimits(TEMPLATE_SECONDS=30, BAD_SHARES=10 ** 9))
    n = [0]
    real = env.pool.checker.hash
    env.pool.checker.hash = lambda h, ht: n.__setitem__(0, n[0] + 1) or real(h, ht)
    s = env.session(1)["session"]
    w = env.pool.work(s, NOW)
    for i in range(1000):
        env.pool.share(s, w["job"], i, NOW)
    assert n[0] == 10
    for i in range(1000):
        env.pool.share(s, w["job"], 5000 + i, NOW + 1)
    assert n[0] == 20
    env.close()


def test_PD2_the_memory_of_4_sessions_with_3_jobs_of_4096_nonces_each_is_stated(tmp_path):
    p = easy(START_TARGET=MAX >> 40)
    env = Env(tmp_path, params=p, limits=PoolLimits(HASHES_PER_SECOND=10 ** 9, BAD_SHARES=10 ** 9))
    rigs = []
    for i in range(4):
        w = env.wallet(1)
        exp = NOW + 3600 + i
        r = env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp), f"p{i}", NOW)
        assert r["ok"]
        rigs.append(r["session"])
    assert len(env.pool._by_addr[w.addr]) == 4
    tracemalloc.start()
    base = tracemalloc.get_traced_memory()[0]
    for k in range(3):
        for s in rigs:
            j = env.pool.work(s, NOW + 30 * k)["job"]
            for i in range(4096):
                assert env.pool.share(s, j, i * 7919 + k, NOW + 30 * k)["error"] == "low_share"
                env.pool._sessions[s].bad.clear()              # (the real bound is 20 bad shares and the session ends)
    used = tracemalloc.get_traced_memory()[0] - base
    tracemalloc.stop()
    nonces = sum(len(a) * a.itemsize for s in rigs for a in env.pool._sessions[s].jobs.values())
    assert nonces == 4 * 3 * 4096 * 8 == 393_216
    assert used < 4 * 3 * 4096 * 8 * 1.5, used
    with open(os.environ.get("POOL_PD2_OUT", os.devnull), "w") as f:
        f.write(f"nonce sets {nonces} bytes; all that was allocated while filling them {used} bytes\n")
    env.close()


def test_PD3_20000_random_and_damaged_calls_nothing_raises_memory_stays_flat_and_the_file_is_readable(tmp_path):
    env = Env(tmp_path)
    rng = random.Random(7)
    good = []
    for i in range(6):
        r = env.session(i + 1)
        good.append(r)
    wal = env.wallet(1)
    exp = NOW + 3000
    sig = sign_in(env.p, wal, exp)
    w0 = env.pool.work(good[0]["session"], NOW)

    def junk():
        k = rng.randrange(14)
        if k == 0:
            return None
        if k == 1:
            return rng.randrange(-2 ** 70, 2 ** 70)
        if k == 2:
            return rng.randbytes(rng.choice([0, 1, 31, 32, 33, 1312, 2420, 5000]))
        if k == 3:
            return rng.randbytes(rng.randrange(40)).hex()
        if k == 4:
            return rng.random() * 1e12
        if k == 5:
            return [rng.randrange(9)] * rng.randrange(5)
        if k == 6:
            return {"a": 1}
        if k == 7:
            return float("nan")
        if k == 8:
            return bytearray(rng.randbytes(32))
        if k == 9:
            return True
        if k == 10:
            return rng.choice(good)["session"]
        if k == 11:
            return "%x." % rng.randrange(1, 9) + rng.choice(good)["session"]
        if k == 12:
            return w0["job"]
        return rng.choice([0, 1, 2 ** 64 - 1, 2 ** 64, NOW, NOW + 86400, NOW + 86401])

    def damaged():
        which = rng.randrange(3)
        s = bytearray(sig)
        if which == 0:
            s[rng.randrange(len(s))] ^= 1 << rng.randrange(8)
        a = bytearray(wal.addr)
        if which == 1:
            a[rng.randrange(32)] ^= 1
        pk = bytearray(wal.pk)
        if which == 2:
            pk[rng.randrange(len(pk))] ^= 1
        return bytes(a), bytes(pk), exp, bytes(s)

    tracemalloc.start()
    marks = []
    for i in range(20000):
        kind = i % 4
        now = NOW + i // 50
        if kind == 0:
            env.pool.hello(junk(), junk(), junk(), junk(), junk(), now)
        elif kind == 1:
            a, pk, e, sg = damaged()
            env.pool.hello(a, pk, e, sg, f"peer{i % 3000}", now)
        elif kind == 2:
            env.pool.work(junk(), now)
        else:
            env.pool.share(junk(), junk(), junk(), now)
        if i % 100 == 0:
            env.pool.tick(now)
        if i in (5000, 10000, 20000 - 1):
            marks.append(tracemalloc.get_traced_memory()[0])
    tracemalloc.stop()
    assert marks[2] - marks[0] < 3 * 1024 * 1024, marks            # flat: nothing that grows with the calls
    assert env.pool.store.check()
    st = env.pool.status(NOW + 500)
    assert st["shares"] >= 0
    env.restart()
    assert env.pool.store.check()
    env.close()


def test_PD4_a_nonce_found_for_one_extranonce_does_not_meet_the_target_under_another(tmp_path):
    p = easy(START_TARGET=MAX >> 14)               # a block is 1 in 16,384
    env = Env(tmp_path, params=p)
    a, b = Rig(env, 1), Rig(env, 2)
    wa, wb = env.pool.work(a.session, NOW), env.pool.work(b.session, NOW)
    base_a, base_b = wa["header"][:186], wb["header"][:186]
    assert base_a[:178] == base_b[:178] and base_a != base_b
    st = int.from_bytes(wa["share_target"], "big")
    tt = int.from_bytes(wa["target"], "big")
    from goose3 import pow as gpow
    # nonces that are shares for a (tens of them): none of them is a share for b except by the
    # chance of 1 in 64
    mine, n = [], 0
    while len(mine) < 40:
        n = find_nonce(p, base_a, st, n)
        mine.append(n)
        n += 1
    hits = sum(1 for n in mine if int.from_bytes(gpow.pow_hash(p, base_b + struct.pack("<Q", n)), "big") <= st)
    assert hits <= 6                                                # about 40 / 64 expected: far from 40
    # a block of a: the same nonce under b is no block, and the pool says so
    nb = find_nonce(p, base_a, tt)
    assert int.from_bytes(gpow.pow_hash(p, base_b + struct.pack("<Q", nb)), "big") > tt
    r = env.pool.share(b.session, wb["job"], nb, NOW)
    assert r.get("block") is not True and env.core.tip.height == 0
    # a's job under b's session, and b's job under a's session, are no jobs
    assert env.pool.share(b.session, wa["job"], nb, NOW)["error"] == "old_job"
    assert env.pool.share(a.session, wb["job"], nb, NOW)["error"] == "old_job"
    # two sessions of one address have their own extranonces too
    w = env.wallet(1)
    exp = NOW + 4000
    c = env.pool.hello(w.addr, w.pk, exp, sign_in(p, w, exp), "z", NOW)
    assert c["ok"] and c["extranonce"] != a.xn
    assert env.pool.share(a.session, wa["job"], nb, NOW)["block"] is True
    env.close()


def test_PD5_a_miner_that_hands_in_shares_but_withholds_blocks_cannot_be_seen_by_the_pool(tmp_path):
    """Known limit: the pool cannot tell. The shares of such a miner are all valid, none is a
    block, the pool takes
    them and pays that miner as its work is paid; no error, no alarm, no way to ask for the
    block."""
    env = Env(tmp_path)
    r = Rig(env, 1)
    for i in range(300):                     # about 5 blocks' worth of shares at 1 block in 64 shares: none is a block
        assert r.share(env.now + i // 5, avoid_block=True) == {"ok": True, "block": False}
    assert env.core.tip.height == 0 and env.pool.faults == 0 and env.pool.status(env.now + 100)["shares"] == 300
    env.close()
