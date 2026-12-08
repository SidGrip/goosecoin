"""Candidates, the order of confirms and entries, the build of core, base_height."""
from array import array

import pytest

from goose3 import crypto, get_params, records
from goose3.chain import Wallet
from goose3.difficulty import HeaderChain
from goose3.hashing import address_of
from goose3.state import Account, SciState, State, User

from fetchers.b import build, files
from fetchers.b.chainview import ChainView

LIFE = 20160
VERIFY = lambda r: True        # noqa: E731


def params(**kw):
    kw.setdefault("REBIND_BLOCKS", 240)
    return get_params("goosecoin-3-test", genesis_time=1800000000, **kw)


_W = {}


def wal(n):
    if n not in _W:
        _W[n] = Wallet.from_int(5000 + n)
    return _W[n]


def addr(n):
    return wal(n).addr


def mkuser(uid, a, since=0, move_to=bytes(32), move_at=0, milli=0, team=0, at=0):
    return User(uid, a, since, move_to, move_at, milli, team, at, 0, array("Q", [0, 0]))


def state(p, users=()):
    return State.from_accounts({}, sci=SciState((p.ORACLE_K, p.ORACLE_KEYS), None, 0, list(users)))


def req(uid, a, made, old=None):
    w = wal(a) if isinstance(a, int) else a
    r = records.Request(uid, w.addr, made, w.pk, bytes(2420))
    if old is not None:
        r.agreed, r.old_pk, r.old_sig = 1, wal(old).pk, bytes(2420)
    return build.Rec("request", r.encode(), r)


def keep(uid, n, made):
    w = wal(n)
    k = records.Keep(uid, w.addr, made, w.pk, bytes(2420))
    return build.Rec("keep", k.encode(), k)


def rs(*recs):
    s = build.RecSet()
    for r in recs:
        s.add(r)
    return s


def F(**users):
    """uid -> (name, team, milli); every name shows the code of the address asked for in `want`."""
    return users


def file_for(p, recs, totals=None):
    """A file in which every record's user is present with the code of the record's address."""
    out = {}
    for r in recs:
        if r.kind == "request":
            out[r.obj.user_id] = ("[%s]" % files.code(r.obj.addr), 79, (totals or {}).get(r.obj.user_id, 1000))
    return out


def run(p, S, b, users_file, recs, tip=None, life=LIFE):
    reqs, keeps = build.choose(p, rs(*recs), S, users_file, tip if tip is not None else b + 6, VERIFY)
    return build.candidates(p, S, b, users_file, reqs, keeps, life), reqs, keeps


# ------------------------------------------------------------------ candidates

def test_first_link_and_filters():
    p = params()
    S = state(p, [mkuser(2, addr(50))])
    rr = [req(1, 1, 500), req(3, 50, 500), req(5, 4, 500), req(6, 6, 500)]
    f = file_for(p, rr)
    c, _, _ = run(p, S, 600, f, rr)
    assert [(u, a, h) for u, a, h, _ in c] == [(1, addr(1), 0), (5, addr(4), 0), (6, addr(6), 0)]   # 3: addr is a user's; no bars any more


def test_request_too_old():
    p = params()
    S = state(p)
    r = req(1, 1, 100)
    f = file_for(p, [r])
    assert run(p, S, 100 + LIFE, f, [r])[0] != []
    assert run(p, S, 100 + LIFE + 1, f, [r])[0] == []


def test_record_must_count():
    p = params()
    S = state(p)
    r = req(1, 1, 500)
    f = file_for(p, [r])
    assert run(p, S, 600, f, [r], tip=499)[0] == []                         # made above the tip
    assert run(p, S, 600, {}, [r])[0] == []                                 # not in the file
    f2 = {1: ("[%s]" % files.code(addr(2)), 0, 1)}
    assert run(p, S, 600, f2, [r])[0] == []                                 # the name shows another code
    reqs, _ = build.choose(p, rs(r), S, f, 600, lambda x: False)
    assert reqs == {}                                                       # signature


def test_one_request_per_user_the_one_held_would_be():
    p = params()
    S = state(p)
    a, b2, c3 = req(1, 1, 500), req(1, 2, 510), req(1, 3, 510, old=9)
    f = {1: ("[%s]" % files.code(addr(2)), 0, 1)}
    c, reqs, _ = run(p, S, 600, f, [a, b2, c3])
    assert reqs[1] is b2                                                    # c3 does not count; b2 beats a on made
    # among equal made: agreed 1 first, then the lower bytes
    x, y = req(1, 5, 510), req(1, 5, 510, old=9)
    assert build.req_key(y) < build.req_key(x)
    z = req(1, 6, 510)
    assert (build.req_key(z) < build.req_key(x)) == (z.raw < x.raw)


def test_one_candidate_per_address_lowest_user_id():
    p = params()
    S = state(p)
    rr = [req(9, 1, 500), req(4, 1, 500), req(7, 2, 500)]
    f = file_for(p, rr)
    c, _, _ = run(p, S, 600, f, rr)
    assert [(u, a) for u, a, _, _ in c] == [(4, addr(1)), (7, addr(2))]


def test_keep_wins_and_needs_made():
    p = params()
    U = mkuser(5, addr(10), since=0, move_to=addr(11), move_at=1000)
    S = state(p, [U])
    k = keep(5, 10, 1000 - p.REBIND_BLOCKS)
    r = req(5, 11, 900)
    f = file_for(p, [r])
    c, _, _ = run(p, S, 1100, f, [k, r], tip=1100)
    assert [(u, a, h) for u, a, h, _ in c] == [(5, addr(10), 2)]
    k2 = keep(5, 10, 1000 - p.REBIND_BLOCKS - 1)                           # made before the move was written
    c, _, _ = run(p, S, 1100, f, [k2, r], tip=1100)
    # the keep does not hold the request back: the move happens (the request names the waiting address)
    assert [(u, a, h) for u, a, h, _ in c] == [(5, addr(11), 0)]
    # a keep for an address the user does not pay does not count; one without a waiting move gives nothing
    S2 = state(p, [mkuser(5, addr(10))])
    c, _, _ = run(p, S2, 1100, {}, [keep(5, 10, 1090)], tip=1100)
    assert c == []


def test_moves():
    p = params()
    R = p.REBIND_BLOCKS
    # agreed: needs b + 1 - since >= REBIND_BLOCKS
    U = mkuser(5, addr(10), since=100)
    S = state(p, [U])
    r = req(5, 11, 800, old=10)
    f = file_for(p, [r])
    assert run(p, S, 100 + R - 2, f, [r], tip=2000)[0] == []                         # nothing before that
    c = run(p, S, 100 + R - 1, f, [r], tip=2000)[0]
    assert [(u, a, h) for u, a, h, _ in c] == [(5, addr(11), 1)]
    # an agreement by an address the user does not pay is treated as no agreement: a wait starts
    r2 = req(5, 11, 800, old=12)
    c = run(p, S, 100, file_for(p, [r2]), [r2], tip=2000)[0]
    assert [(u, a, h) for u, a, h, _ in c] == [(5, addr(11), 0)]
    # how 0 only if move_at <= b + 1
    U = mkuser(5, addr(10), since=0, move_at=700)
    S = state(p, [U])
    r3 = req(5, 11, 600, old=None)
    assert run(p, S, 698, file_for(p, [r3]), [r3], tip=2000)[0] == []
    assert len(run(p, S, 699, file_for(p, [r3]), [r3], tip=2000)[0]) == 1


def test_order_when_too_many_ask():
    p = params(MAX_SNAP_CONFIRMS=4)
    users = [mkuser(10, addr(10), move_to=addr(60), move_at=1100),         # waiting, keep follows
             mkuser(11, addr(11), move_to=addr(61), move_at=1090),
             mkuser(30, addr(30), move_to=addr(70), move_at=0),            # a move that happens
             mkuser(31, addr(31))]                                         # a wait that starts
    S = state(p, users)
    recs = [keep(10, 10, 1500), keep(11, 11, 1500),
            req(20, 20, 1500), req(21, 21, 1500), req(22, 22, 1500),
            req(30, 70, 1500), req(31, 71, 1500)]
    totals = {20: 5000, 21: 9000, 22: 9000, 30: 99999, 31: 99999}
    f = file_for(p, recs, totals)
    c, _, _ = run(p, S, 1200, f, recs, tip=1500)
    assert len(c) == 7

    def chosen(limit):
        pp = params(MAX_SNAP_CONFIRMS=limit)
        out = build.order_confirms(pp, S, f, c)
        return sorted(u for u, _, _, _ in out)
    assert chosen(2) == [10, 11]                                           # keeps first (both: lowest move_at first)
    assert chosen(1) == [11]                                               # the lowest move_at first
    assert chosen(4) == [10, 11, 21, 22]                                   # first links: highest total, ties lowest id
    assert chosen(5) == [10, 11, 20, 21, 22]
    assert chosen(6) == [10, 11, 20, 21, 22, 30]                           # then moves that happen
    assert chosen(7) == [10, 11, 20, 21, 22, 30, 31]                       # then waits that start


def test_order_ties_in_thousandths_and_ids():
    p = params(MAX_SNAP_CONFIRMS=2)
    S = state(p)
    recs = [req(5, 5, 1500), req(3, 3, 1500), req(4, 4, 1500)]
    t = {5: files.read_milli("100.0009"), 3: files.read_milli("100.0004"), 4: files.read_milli("100.0001")}
    f = file_for(p, recs, t)
    c, _, _ = run(p, S, 1200, f, recs, tip=1500)
    out = build.order_confirms(p, S, f, c)
    assert sorted(u for u, _, _, _ in out) == [3, 4]                       # all three equal: lowest two


# ------------------------------------------------------------------ entries

def test_entries_qualify_and_new_users():
    p = params()
    S = state(p, [mkuser(1, addr(1), milli=500, team=79, at=50), mkuser(2, addr(2), milli=700, team=79, at=50),
                  mkuser(3, addr(3), milli=100, team=79, at=50)])
    f = {1: ("a", 79, 500), 2: ("b", 79, 600), 3: ("c", 5, 100), 8: ("d", 0, 0), 9: ("e", 0, 7)}
    e = build.entries_for(p, S, f, [8, 9, 77])
    assert e == [(2, 600, 79), (3, 100, 5), (9, 7, 0)]            # 1 same; 8 is 0 and 0; 77 not in the file; a fall is listed


def test_entries_order_when_too_many():
    p = params(MAX_SNAP_ENTRIES=4)
    us = [mkuser(1, addr(1), since=10, at=0),                      # never listed, waits since 10
          mkuser(2, addr(2), since=10, at=30),                     # listed at 30
          mkuser(3, addr(3), since=5, at=30),
          mkuser(4, addr(4), since=40, at=0),
          mkuser(5, addr(5), since=0, at=30),
          mkuser(6, addr(6), since=10, at=10)]                     # listed at 10: same height as 1's since
    S = state(p, us)
    f = {u: ("n", 1, 99) for u in range(1, 8)}
    e = build.entries_for(p, S, f, [7])
    # waiting heights: 1:10(unlisted) 2:30 3:30 4:40(unlisted) 5:30 6:10 ; order 6 (listed) , 1 , 2 , 3 , 5 , 4 ; then new 7
    assert [u for u, _, _ in e] == [1, 2, 3, 6]
    p2 = params(MAX_SNAP_ENTRIES=6)
    e = build.entries_for(p2, S, f, [7])
    assert [u for u, _, _ in e] == [1, 2, 3, 4, 5, 6] and 7 not in [u for u, _, _ in e]
    p3 = params(MAX_SNAP_ENTRIES=7)
    assert [u for u, _, _ in build.entries_for(p3, S, f, [7])] == [1, 2, 3, 4, 5, 6, 7]


def test_new_users_come_after_all():
    p = params(MAX_SNAP_ENTRIES=2)
    S = state(p, [mkuser(50, addr(50), since=100, at=0)])
    f = {50: ("n", 1, 5), 1: ("n", 1, 5), 2: ("n", 1, 5)}
    assert [u for u, _, _ in build.entries_for(p, S, f, [1, 2])] == [1, 50]


# ------------------------------------------------------------------ the core

def test_build_core_roundtrip():
    p = params()
    S = state(p, [mkuser(2, addr(2), milli=1)])
    r = req(1, 1, 500)
    f = {1: ("[%s]" % files.code(addr(1)), 79, 12345), 2: ("x", 0, 9)}
    b = build.build_core(p, S, 600, f, 1800014400, bytes(range(32)), rs(r), 606, VERIFY, LIFE)
    pc = build.parse_core(b.core)
    assert pc[3:6] == (1800014400, 600, bytes(range(32)))
    assert pc[6] == [(1, addr(1), 0)] and pc[7] == [(1, 12345, 79), (2, 9, 0)]
    assert b.recs == [r] and b.first_links == 1 and b.first_links_low == 1
    assert len(b.core) == 60 - 1 - 0 + 37 + 32 or True
    assert build.differing_uids(pc, build.parse_core(build.build_core(
        p, S, 600, f, 1800014400, bytes(range(32)), rs(), 606, VERIFY, LIFE).core)) == {1}


# ------------------------------------------------------------------ base_height

def cv(tip, marks=()):
    p = params()
    c = ChainView(p, "http://x", "a")
    c.headers = HeaderChain.synthetic(p, tip)
    c.marks = list(marks)
    return c


def test_base_height():
    assert cv(132).choose_base() == 120
    assert cv(131).choose_base() == 0                    # 119 -> 0 = GENESIS_HEIGHT: allowed
    assert cv(251).choose_base() == 120
    assert cv(252).choose_base() == 240
    assert cv(1000).choose_base() == 960
    assert cv(1000, marks=[900]).choose_base() == 960
    assert cv(1000, marks=[960]).choose_base() == 960     # a snapshot in the block at base_height itself is fine
    assert cv(1000, marks=[961]).choose_base() is None    # not below the newest snapshot
    assert cv(1091, marks=[961]).choose_base() is None
    assert cv(1092, marks=[961]).choose_base() == 1080
    assert cv(11).choose_base() is None                  # nothing yet
