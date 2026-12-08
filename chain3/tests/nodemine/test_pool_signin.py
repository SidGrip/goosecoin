"""PH-1 to PH-4: sign-in."""
import struct

import pytest

from goose3 import crypto
from goose3.params import BURN, POOL
from goosenode.mine.pool import PoolLimits, signin_message
from nodehelp import NOW
from poolhelp import Env, NAME, sign_in


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.close()


def test_PH1_a_good_sign_in_gives_a_session_an_extranonce_and_the_expiry(env):
    r = env.signin(1)
    assert r["ok"] and r["until"] == NOW + 3600 and isinstance(r["extranonce"], int) and len(r["session"]) == 32


def test_PH1_the_signature_of_another_pool_or_another_chain_or_expiry_does_not_verify(env):
    w = env.wallet(1)
    exp = NOW + 3600
    good = sign_in(env.p, w, exp)
    assert env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp, "other.example"), "a", NOW)["error"] == "not_allowed"
    assert env.pool.hello(w.addr, w.pk, exp + 1, good, "b", NOW)["error"] == "not_allowed"
    # a message of another chain, and one with the context of a send
    other = crypto.sign(w.sk, bytes(32) + signin_message(env.p, NAME, exp)[32:], env.p.NET_ID.encode() + b"/pool")
    assert env.pool.hello(w.addr, w.pk, exp, other, "c", NOW)["error"] == "not_allowed"
    wrong_ctx = crypto.sign(w.sk, signin_message(env.p, NAME, exp), env.p.CTX_TX)
    assert env.pool.hello(w.addr, w.pk, exp, wrong_ctx, "d", NOW)["error"] == "not_allowed"
    assert env.pool.hello(w.addr, w.pk, exp, good, "e", NOW)["ok"]


def test_PH1_the_key_must_be_the_key_of_the_address(env):
    a, b = env.wallet(1), env.wallet(2)
    exp = NOW + 100
    r = env.pool.hello(a.addr, b.pk, exp, sign_in(env.p, b, exp), "p", NOW)
    assert r["error"] == "not_allowed"


def test_PH1_reserved_addresses_are_refused(env):
    w = env.wallet(1)
    exp = NOW + 100
    sig = sign_in(env.p, w, exp)
    for a in (BURN, POOL):
        assert env.pool.hello(a, w.pk, exp, sig, "p", NOW)["error"] == "not_allowed"


def test_PH1_expiry_must_be_later_than_now_and_at_most_24_hours_ahead(env):
    w = env.wallet(1)
    for i, (exp, ok) in enumerate(((NOW, False), (NOW - 5, False), (NOW + 1, True), (NOW + 86400, True),
                                   (NOW + 86401, False), (2 ** 64 - 1, False))):
        r = env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp), f"p{i}", NOW)
        assert r["ok"] == ok, (exp, r)
        if not ok:
            assert r["error"] == "bad_request"


def test_PH1_damaged_forms_are_refused_without_a_check(env, monkeypatch):
    calls = []
    real = crypto.verify
    monkeypatch.setattr(crypto, "verify", lambda *a: calls.append(1) or real(*a))
    w = env.wallet(1)
    exp = NOW + 100
    sig = sign_in(env.p, w, exp)
    bad = [(w.addr[:31], w.pk, exp, sig), (w.addr, w.pk[:-1], exp, sig), (w.addr, w.pk, exp, sig[:-1]),
           (w.addr, w.pk, "x", sig), (w.addr, w.pk, -1, sig), (w.addr, w.pk, 2 ** 64, sig), (w.addr, w.pk, True, sig),
           (None, w.pk, exp, sig), (w.addr, w.pk, 1.5, sig), (w.addr.hex(), w.pk, exp, sig)]
    for i, (a, pk, e, s) in enumerate(bad):
        r = env.pool.hello(a, pk, e, s, f"p{i}", NOW)
        assert r["ok"] is False and r["error"] == "bad_request", (i, r)
    assert calls == []


def test_PH2_at_most_2_sign_ins_a_minute_for_one_peer_address_counted_before_the_check(env, monkeypatch):
    calls = []
    real = crypto.verify
    monkeypatch.setattr(crypto, "verify", lambda *a: calls.append(1) or real(*a))
    w = env.wallet(1)
    exp = NOW + 3600
    bad = bytes(2420)
    out = [env.pool.hello(w.addr, w.pk, exp, bad, "same", NOW + i)["error"] for i in range(4)]
    assert out == ["not_allowed", "not_allowed", "too_many", "too_many"] and len(calls) == 2
    assert env.pool.hello(w.addr, w.pk, exp, bad, "same", NOW + 60)["error"] == "not_allowed"      # a minute later
    assert env.pool.hello(w.addr, w.pk, exp, bad, "other", NOW)["error"] == "not_allowed"          # another peer


def test_PH2_at_most_4_live_sessions_for_one_address_and_the_oldest_ends(env):
    w = env.wallet(1)
    rs = []
    for i in range(5):
        exp = NOW + 3600 + i                                # another expiry: another signed message
        rs.append(env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp), f"p{i}", NOW + 100 * i))
    assert all(r["ok"] for r in rs)
    assert env.pool.work(rs[0]["session"], NOW + 500)["error"] == "no_session"
    for r in rs[1:]:
        assert env.pool.work(r["session"], NOW + 500)["ok"]
    ev = env.pool.tick(NOW + 500)
    assert [e["why"] for e in ev if e["kind"] == "session_end"] == ["replaced"]


def test_PH2_at_most_20000_sessions_in_all_a_new_one_is_busy_and_costs_no_check(tmp_path, monkeypatch):
    env = Env(tmp_path, limits=PoolLimits(SESSIONS_MAX=2, SESSIONS_PER_ADDR=1))
    for i in range(2):
        assert env.signin(i + 1, peer=f"p{i}")["ok"]
    calls = []
    real = crypto.verify
    monkeypatch.setattr(crypto, "verify", lambda *a: calls.append(1) or real(*a))
    assert env.signin(10, peer="x")["error"] == "busy" and calls == []
    # an address that is at its own limit may still replace its oldest session: the number of
    # sessions stays
    w = env.wallet(1)
    exp = NOW + 4000
    r = env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp), "q", NOW + 100)
    assert r["ok"] and len(calls) == 1 and len(env.pool._sessions) == 2
    env.close()


def test_PH3_the_same_sign_in_again_costs_no_second_check_while_the_session_lives(env, monkeypatch):
    calls = []
    real = crypto.verify
    monkeypatch.setattr(crypto, "verify", lambda *a: calls.append(1) or real(*a))
    w = env.wallet(1)
    exp = NOW + 3600
    sig = sign_in(env.p, w, exp)
    a = env.pool.hello(w.addr, w.pk, exp, sig, "p", NOW)
    for i in range(10):                                     # from the same peer address, more than 2 a minute
        b = env.pool.hello(w.addr, w.pk, exp, sig, "p", NOW + i)
        assert b == a
    assert len(calls) == 1
    env.pool._end(env.pool._sessions[a["session"]], "test", NOW)       # when the session is gone, the check is back
    c = env.pool.hello(w.addr, w.pk, exp, sig, "p", NOW + 20)
    assert c["ok"] and c["session"] != a["session"] and len(calls) == 2


def test_PH4_extranonces_are_never_given_twice(env):
    seen = set()
    for i in range(40):
        w = env.wallet(100 + i)
        exp = NOW + 3600
        r = env.pool.hello(w.addr, w.pk, exp, sign_in(env.p, w, exp), f"p{i}", NOW)
        assert r["ok"] and r["extranonce"] not in seen
        seen.add(r["extranonce"])
    # and not again after sessions end
    for s in list(env.pool._sessions.values()):
        env.pool._end(s, "t", NOW)
    r = env.signin(5, peer="z")
    assert r["extranonce"] not in seen


def test_PH4_the_extranonce_reaches_the_header_of_the_work(env):
    a, b = env.session(1), env.session(2)
    wa, wb = env.pool.work(a["session"], NOW), env.pool.work(b["session"], NOW)
    assert struct.unpack_from("<Q", wa["header"], 178)[0] == a["extranonce"]
    assert struct.unpack_from("<Q", wb["header"], 178)[0] == b["extranonce"]
    assert wa["header"][:178] == wb["header"][:178] and wa["header"][186:] == bytes(8)
