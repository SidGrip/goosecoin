"""P-1 and P-2 of FIX-POOL-1: a copied sign-in does not hurt its owner; sessions cost work to hold."""
from goose3 import crypto
from goosenode.mine.pool import PoolLimits
from nodehelp import NOW
from poolhelp import Env, Rig, find_miss, sign_in


def test_P1_a_session_belongs_to_its_peer_the_same_sign_in_from_another_peer_is_a_new_session_with_a_check(
        tmp_path, monkeypatch):
    env = Env(tmp_path)
    calls = []
    real = crypto.verify
    monkeypatch.setattr(crypto, "verify", lambda *a: calls.append(1) or real(*a))
    w = env.wallet(1)
    exp = NOW + 3600
    sig = sign_in(env.p, w, exp)
    a = env.pool.hello(w.addr, w.pk, exp, sig, "owner", NOW)
    assert env.pool.hello(w.addr, w.pk, exp, sig, "owner", NOW + 1) == a and len(calls) == 1
    b = env.pool.hello(w.addr, w.pk, exp, sig, "copier", NOW + 2)
    assert b["ok"] and b["session"] != a["session"] and b["extranonce"] != a["extranonce"] and len(calls) == 2
    env.close()


def test_P1_bad_shares_end_that_session_and_bar_the_peer_that_opened_it_never_the_address(tmp_path):
    env = Env(tmp_path)
    w = env.wallet(1)
    exp = NOW + 3600
    sig = sign_in(env.p, w, exp)
    owner = env.pool.hello(w.addr, w.pk, exp, sig, "owner", NOW)
    copy = env.pool.hello(w.addr, w.pk, exp, sig, "copier", NOW)
    wk = env.pool.work(copy["session"], NOW)
    base, st = wk["header"][:186], int.from_bytes(wk["share_target"], "big")
    n = 0
    for i in range(20):
        n = find_miss(env.p, base, st, n)
        env.pool.share(copy["session"], wk["job"], n, NOW + i)
        n += 1
    assert env.pool.work(copy["session"], NOW + 21)["error"] == "no_session"
    assert env.pool.work(owner["session"], NOW + 21)["ok"]                          # the owner is still signed in
    assert env.pool.hello(w.addr, w.pk, exp, sig, "copier", NOW + 22)["error"] == "not_allowed"
    assert env.pool.hello(w.addr, w.pk, exp, sig, "owner", NOW + 22)["session"] == owner["session"]
    assert env.pool.hello(w.addr, w.pk, exp + 1, sign_in(env.p, w, exp + 1), "third", NOW + 22)["ok"]
    r = Rig.__new__(Rig)
    r.env, r.n, r.session, r.xn, r.next = env, 1, owner["session"], owner["extranonce"], {}
    assert r.share(NOW + 23)["ok"]                                                   # and is still paid by its shares
    env.close()


def test_P1_an_active_session_is_never_ended_by_somebody_elses_sign_in_one_silent_for_90_seconds_is(tmp_path):
    env = Env(tmp_path)
    w = env.wallet(1)
    rs = []
    for i in range(4):
        exp = NOW + 3600 + i
        rs.append(env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp), f"p{i}", NOW + 10 * i))
    for r in rs:
        assert env.pool.work(r["session"], NOW + 100)["ok"]
    exp = NOW + 3700
    assert env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp), "x", NOW + 150)["error"] == "busy"
    for r in rs:
        assert env.pool.work(r["session"], NOW + 151)["ok"]                           # none was ended
    assert env.pool.work(rs[1]["session"], NOW + 200)["ok"] and env.pool.work(rs[2]["session"], NOW + 200)["ok"]
    assert env.pool.work(rs[3]["session"], NOW + 200)["ok"]
    r = env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp), "x", NOW + 245)    # rs[0] silent since NOW + 151
    assert r["ok"]
    assert env.pool.work(rs[0]["session"], NOW + 246)["error"] == "no_session"
    for q in rs[1:]:
        assert env.pool.work(q["session"], NOW + 246)["ok"]
    env.close()


def test_P2_a_peer_address_holds_at_most_32_sessions(tmp_path):
    env = Env(tmp_path, limits=PoolLimits(SIGNINS_PER_MINUTE=100))
    got = [env.signin(100 + i, peer="one peer")["ok"] for i in range(32)]
    assert all(got)
    assert env.signin(200, peer="one peer")["error"] == "busy"
    assert env.signin(200, peer="another")["ok"]
    env.close()


def test_P2_a_session_lives_on_accepted_shares_not_on_asking_for_work(tmp_path):
    env = Env(tmp_path)
    a, b = Rig(env, 1, expiry=NOW + 20000), Rig(env, 2, expiry=NOW + 20000)
    for t in range(0, 3600, 600):
        assert env.pool.work(a.session, NOW + t)["ok"] and env.pool.work(b.session, NOW + t)["ok"]
    assert a.share(NOW + 3000)["ok"]                                                   # a share was accepted at 3000
    assert env.pool.work(b.session, NOW + 3601)["error"] == "no_session"               # b only asked for work
    assert env.pool.work(a.session, NOW + 3601)["ok"]
    assert env.pool.work(a.session, NOW + 3000 + 3600)["error"] == "no_session"        # an hour after the share
    env.close()


def test_P2_20000_sessions_cannot_be_held_open_by_work_calls_alone(tmp_path):
    env = Env(tmp_path, limits=PoolLimits(SESSIONS_MAX=40, SIGNINS_PER_MINUTE=1000, SESSIONS_PER_PEER=1000))
    ss = [env.signin(100 + i, peer=f"p{i}", expiry=NOW + 80000) for i in range(40)]
    assert all(s["ok"] for s in ss)
    assert env.signin(300, peer="late", expiry=NOW + 80000)["error"] == "busy"
    for t in range(0, 4000, 300):                                                      # all of them ask for work all the time
        for s in ss:
            env.pool.work(s["session"], NOW + t)
    env.pool.tick(NOW + 4000)
    assert env.pool.status(NOW + 4000)["sessions"] == 0
    assert env.signin(300, peer="late", now=NOW + 4000)["ok"]
    env.close()
