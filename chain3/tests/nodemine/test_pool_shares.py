"""PS-1 to PS-4: shares."""
import logging
import os
import struct

import pytest

from goose3 import chain as gchain, pow as gpow
from goosenode.mine.pool import PoolLimits
from nodehelp import NOW
from poolhelp import Env, Rig, easy, find_miss, find_nonce, find_share


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.close()


class Counter:
    def __init__(self, pool):
        self.n = 0
        real = pool.checker.hash

        def h(hdr, height):
            self.n += 1
            return real(hdr, height)
        pool.checker.hash = h


def test_PS1_cheap_checks_first_and_one_hash_only_for_the_share_that_passes_them(env):
    cnt = Counter(env.pool)
    s = env.session(1)["session"]
    w = env.pool.work(s, NOW)
    base = w["header"][:186]
    st = int.from_bytes(w["share_target"], "big")
    good = find_share(env.p, base, st, int.from_bytes(w["target"], "big"))      # a share, not a block
    for call in (lambda: env.pool.share("nope", w["job"], good, NOW),                 # no session
                 lambda: env.pool.share(s, "1.xx", good, NOW),                       # unknown job
                 lambda: env.pool.share(s, w["job"], -1, NOW),                       # a bad nonce
                 lambda: env.pool.share(s, w["job"], 2 ** 64, NOW),
                 lambda: env.pool.share(s, w["job"], "5", NOW),
                 lambda: env.pool.share(s, w["job"], True, NOW)):
        assert call()["ok"] is False
    assert cnt.n == 0
    r = env.pool.share(s, w["job"], good, NOW)
    assert r["ok"] and cnt.n == 1
    assert env.pool.share(s, w["job"], good, NOW)["error"] == "duplicate" and cnt.n == 1          # a duplicate: no hash


def test_PS1_this_nonce_was_handed_in_for_this_job_by_this_session_not_by_another(env):
    a, b = Rig(env, 1), Rig(env, 2)
    wa = env.pool.work(a.session, NOW)
    wb = env.pool.work(b.session, NOW)
    st = int.from_bytes(wa["share_target"], "big")
    n = find_share(env.p, wa["header"][:186], st, int.from_bytes(wa["target"], "big"))
    assert env.pool.share(a.session, wa["job"], n, NOW)["ok"]
    assert env.pool.share(a.session, wa["job"], n, NOW)["error"] == "duplicate"
    # the same number for the other session is another header (another extranonce): not a
    # duplicate
    r = env.pool.share(b.session, wb["job"], n, NOW)
    assert r.get("error") != "duplicate"


def test_PS1_at_most_4096_nonces_a_job_and_session_then_duplicate_before_any_hash(tmp_path):
    from goose3.params import MAX
    e = Env(tmp_path, params=easy(START_TARGET=MAX >> 40), limits=PoolLimits(TEMPLATE_SECONDS=10 ** 6, BAD_SHARES=10 ** 9))
    cnt = Counter(e.pool)
    s = e.session(1)["session"]
    w = e.pool.work(s, NOW)
    for i in range(4096):
        r = e.pool.share(s, w["job"], i, NOW + i // 10)
        assert r.get("error") in (None, "low_share"), (i, r)
    assert cnt.n == 4096
    assert e.pool.share(s, w["job"], 5000, NOW + 500)["error"] == "duplicate" and cnt.n == 4096
    assert e.pool.share(s, w["job"], 3, NOW + 500)["error"] == "duplicate"
    assert len(e.pool._sessions[s].jobs[1]) == 4096
    e.close()


def test_PS2_a_hash_that_misses_the_share_target_is_low_share_and_counts_against_the_session(env):
    s = env.session(1)["session"]
    w = env.pool.work(s, NOW)
    base = w["header"][:186]
    st = int.from_bytes(w["share_target"], "big")
    miss = find_miss(env.p, base, st)
    r = env.pool.share(s, w["job"], miss, NOW)
    assert r == {"ok": False, "error": "low_share", "detail": r["detail"]}
    assert len(env.pool._sessions[s].bad) == 1 and env.pool.status(NOW)["shares"] == 0


def test_PS2_at_20_bad_shares_in_10_minutes_the_session_ends_and_the_peer_is_barred_for_10_minutes(env):
    r1 = env.session(1)
    s = r1["session"]
    w = env.pool.work(s, NOW)
    base, st = w["header"][:186], int.from_bytes(w["share_target"], "big")
    n, now = 0, NOW
    for i in range(19):
        n = find_miss(env.p, base, st, n)
        assert env.pool.share(s, w["job"], n, now + i)["error"] == "low_share"
        n += 1
    assert env.pool.work(s, NOW + 19)["ok"]                        # still alive after 19
    n = find_miss(env.p, base, st, n)
    assert env.pool.share(s, w["job"], n, NOW + 19)["error"] == "low_share"
    assert env.pool.work(s, NOW + 20)["error"] == "no_session"      # the 20th ended it
    assert env.signin(1, peer="peer1", now=NOW + 21)["error"] == "not_allowed"      # the peer that opened it is barred
    assert env.signin(1, peer="peer1", now=NOW + 19 + 599)["error"] == "not_allowed"
    assert env.signin(1, peer="somebody else", now=NOW + 21)["ok"]            # the address never is
    assert env.signin(1, peer="peer1", now=NOW + 19 + 600, expiry=NOW + 9000)["ok"]
    assert env.signin(2, peer="other")["ok"]
    assert [e["why"] for e in env.pool.tick(NOW + 700) if e["kind"] == "session_end"][:1] == ["bad_shares"]


def test_PS2_bad_shares_older_than_10_minutes_do_not_add_up(env):
    s = env.session(1, expiry=NOW + 80000)["session"]
    w = env.pool.work(s, NOW)
    base, st = w["header"][:186], int.from_bytes(w["share_target"], "big")
    n = 0
    for i in range(19):
        n = find_miss(env.p, base, st, n)
        env.pool.share(s, w["job"], n, NOW + i)
        n += 1
    w2 = env.pool.work(s, NOW + 700)
    base2 = w2["header"][:186]
    for i in range(19):
        n = find_miss(env.p, base2, st, i * 100)
        assert env.pool.share(s, w2["job"], n, NOW + 700 + i)["error"] == "low_share"
    assert env.pool.work(s, NOW + 720)["ok"]


def test_PS2_at_most_10_shares_a_second_for_one_session_more_are_refused_before_the_hash(env):
    cnt = Counter(env.pool)
    s = env.session(1)["session"]
    w = env.pool.work(s, NOW)
    got = [env.pool.share(s, w["job"], i, NOW).get("error") for i in range(15)]
    assert cnt.n == 10 and got.count("too_many") == 5
    assert env.pool.share(s, w["job"], 100, NOW + 1).get("error") != "too_many"       # the next second
    # the refused nonce was not used up
    assert env.pool.share(s, w["job"], 12, NOW + 2).get("error") != "duplicate"


def test_PS3_a_share_that_meets_the_block_target_is_a_block_and_goes_to_the_core(env):
    r = Rig(env, 1)
    res = r.share(block=True)
    assert res == {"ok": True, "block": True}
    assert env.core.tip.height == 1
    assert env.pool.status(NOW)["blocks_found"] == 1
    ev = env.pool.tick(NOW)
    b = [e for e in ev if e["kind"] == "block"]
    assert len(b) == 1 and b[0]["height"] == 1 and b[0]["id"] == env.core.tip.id and b[0]["addr"] == r.addr
    # the block is an ordinary share too
    assert env.pool.status(NOW)["shares"] == 1
    hdr = env.core.header(env.core.tip.id)
    assert hdr[82:114] == env.operator and struct.unpack_from("<Q", hdr, 178)[0] == r.xn   # nobody signs for the pool


def test_PS3_a_block_the_core_does_not_take_is_logged_with_the_block_and_the_share_still_counts(env, caplog):
    r = Rig(env, 1)
    real = env.core.offer_block

    class Res:
        status, code, id = "invalid_block", "E_TEST", None
    env.core.offer_block = lambda peer, b, now: Res()
    with caplog.at_level(logging.ERROR, logger="goosenode.mine"):
        res = r.share(block=True)
    env.core.offer_block = real
    assert res == {"ok": True, "block": False}
    assert env.pool.status(NOW)["shares"] == 1 and env.pool.status(NOW)["blocks_found"] == 0
    assert env.pool.faults == 1
    msgs = [m.getMessage() for m in caplog.records]
    assert any("E_TEST" in m and "height 1" in m and "header " in m for m in msgs)
    files = os.listdir(os.path.join(env.pool_dir, "faults"))
    assert len(files) == 1
    blk = open(os.path.join(env.pool_dir, "faults", files[0]), "rb").read()
    assert real(None, blk, NOW).status == "accepted"                 # the kept block is the block, whole
    assert [e["kind"] for e in env.pool.tick(NOW)] == ["block_fault"]


def test_PS3_a_block_of_the_pool_after_another_block_took_the_tip_is_an_old_job(env):
    r = Rig(env, 1)
    w = env.pool.work(r.session, NOW)
    c = gchain.Chain(env.p)
    env.core.offer_block("x", c.extend(gchain.Wallet.from_int(70).addr), NOW)
    n = find_nonce(env.p, w["header"][:186], int.from_bytes(w["target"], "big"))
    assert env.pool.share(r.session, w["job"], n, NOW)["error"] == "old_job"


def test_PS4_the_proof_of_work_checks_run_on_a_fixed_number_of_vms_not_one_for_each_session():
    """RandomX, light mode: 30 sessions' headers, 2 VMs."""
    from goose3.params import MAX, params_for_test
    from goosenode.mine import rx
    p = params_for_test(POW_ALGO=1, START_TARGET=MAX >> 3, POW_LIMIT=MAX >> 3)
    chk = rx.Checker(p, vms=2)
    try:
        hs = []
        for i in range(30):
            hdr = bytes(2) + struct.pack("<Q", 5) + bytes([i]) * 8 + bytes(176) + bytes(8)
            hs.append(chk.hash(hdr, 5))
        assert chk.vm_count() == 2 and len(set(hs)) == 30
        assert hs[0] == gpow.pow_hash(p, bytes(2) + struct.pack("<Q", 5) + bytes(8) + bytes(176) + bytes(8), 5)
    finally:
        chk.close()
