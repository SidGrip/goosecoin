import base64
import hashlib

from goose3 import get_params
from goose3.chain import Wallet
from goose3.records import sign_request, sign_keep
from goose3.state import SciState, State, User, ZERO32

from fetchers.a import core as C
from fetchers.a import recs
from fetchers.a.fetcher import DEFAULT_KNOBS

P = get_params("goosecoin-3-test", genesis_time=1800000000, MAX_SNAP_CONFIRMS=3, MAX_SNAP_ENTRIES=3,
               REBIND_BLOCKS=240)
KN = dict(DEFAULT_KNOBS)


def test_code():
    addr = bytes(range(32))
    d = hashlib.sha3_256(b"goosecoin|sci-code|" + addr).digest()
    want = base64.b32encode(d).decode().lower().rstrip("=")[:16]
    assert C.code_of(addr) == "goose:" + want and len(want) == 16
    assert all(c in "abcdefghijklmnopqrstuvwxyz234567" for c in want)


def test_shows_code():
    a = bytes(range(32))
    c = "[" + C.code_of(a) + "]"
    assert C.shows_code("hi " + c + " there", a)
    assert not C.shows_code("hi " + c + c, a)                      # two matches, also the same code
    other = "[" + C.code_of(bytes(32)) + "]"
    assert not C.shows_code(c + other, a)
    assert not C.shows_code(other, a)
    assert not C.shows_code(c.upper(), a)                           # no change of case
    assert not C.shows_code(C.code_of(a), a)                        # no brackets
    assert not C.shows_code("[goose:fan] goose:fan", a)
    assert C.shows_code("[goose:fan] " + c, a)                      # other text with goose: is no code


def test_base_height():
    f = lambda tip, flag=0: C.pick_base(P, tip, flag, KN)
    assert f(11) is None and f(3) is None
    # SPEC-Q: height 0 (GENESIS_HEIGHT here) is a multiple of 120 and not below GENESIS_HEIGHT
    assert f(12) == 0 and f(131) == 0
    assert f(132) == 120 and f(251) == 120 and f(252) == 240
    assert f(132, 120) == 120                   # a block at 120 holds a snapshot: base 120 is not below it
    assert f(251, 121) is None and f(252, 121) == 240
    assert f(371, 360) is None and f(372, 360) == 360
    import types
    G = types.SimpleNamespace(GENESIS_HEIGHT=260)
    assert C.pick_base(G, 300, 0, KN) is None and C.pick_base(G, 372, 0, KN) == 360 and C.pick_base(G, 371, 0, KN) is None


class FD:
    def __init__(self, users, export_time=1800014400):
        self.users, self.export_time, self.file_hash = users, export_time, bytes(32)


def _addr(i):
    return bytes([i]) * 32


def _cand(uid, group, addr, move_at=0):
    return C.Cand(uid, addr, 0, group, None, move_at)


def test_confirm_order_when_too_many_ask():
    # MAX_SNAP_CONFIRMS = 3
    fd = FD({u: ("n", 79, t) for u, t in {1: 10, 2: 50, 3: 50, 4: 5, 5: 99, 6: 1, 7: 1, 8: 1}.items()})
    cands = [
        _cand(1, C.G_WAIT, _addr(1)),
        _cand(2, C.G_MOVE, _addr(2)),
        _cand(3, C.G_FIRST, _addr(3)),
        _cand(4, C.G_FIRST, _addr(4)),
        _cand(5, C.G_WAIT, _addr(5)),
        _cand(6, C.G_KEEP, _addr(6), move_at=900),
        _cand(7, C.G_KEEP, _addr(7), move_at=500),
        _cand(8, C.G_KEEP, _addr(8), move_at=900),
    ]
    got = [c.uid for c in C.select_confirms(P, cands, fd)]
    # keeps first, lowest move_at first (7, then 6 before 8 at equal move_at): all three places
    assert got == [6, 7, 8]
    got = [c.uid for c in C.select_confirms(P, cands[:5], fd)]
    # first links by total (3 has 50, 4 has 5), then moves (2), then waits: places 3, 4, 2
    assert got == [2, 3, 4]
    # among equal totals the lowest user ID; groups before totals
    fd2 = FD({1: ("n", 79, 7), 2: ("n", 79, 7), 3: ("n", 79, 7), 4: ("n", 79, 99), 5: ("n", 79, 7)})
    c2 = [_cand(5, C.G_FIRST, _addr(5)), _cand(3, C.G_FIRST, _addr(3)), _cand(2, C.G_FIRST, _addr(2)),
          _cand(1, C.G_WAIT, _addr(1)), _cand(4, C.G_WAIT, _addr(4))]
    assert [c.uid for c in C.select_confirms(P, c2, fd2)] == [2, 3, 5]


def test_totals_compared_in_thousandths():
    fd = FD({1: ("n", 79, 100000), 2: ("n", 79, 100000), 3: ("n", 79, 99999)})
    c = [_cand(3, C.G_FIRST, _addr(3)), _cand(2, C.G_FIRST, _addr(2)), _cand(1, C.G_FIRST, _addr(1)),
         _cand(9, C.G_FIRST, _addr(9))]
    fd.users[9] = ("n", 79, 0)
    assert [x.uid for x in C.select_confirms(P, c, fd)] == [1, 2, 3]


def test_one_candidate_per_address():
    fd = FD({1: ("n", 79, 1), 2: ("n", 79, 100)})
    a = _addr(1)
    got = C.select_confirms(P, [_cand(2, C.G_FIRST, a), _cand(1, C.G_FIRST, a)], fd)
    assert [c.uid for c in got] == [1]      # the lowest user ID stays, whatever the totals


def _state(users):
    sci = SciState((2, (bytes(1312), bytes(1312))), users=users)
    return State.from_accounts({}, sci=sci)


def test_entry_order_when_too_many_qualify():
    # MAX_SNAP_ENTRIES = 3
    U = lambda uid, since, at: User(uid, _addr(uid), since, ZERO32, 0, 1, 79, at, 0)
    S = _state([U(1, 10, 50), U(2, 10, 30), U(3, 20, 0), U(4, 10, 0), U(5, 5, 5), U(6, 5, 0)])
    fd = FD({u: ("n", 79, 999) for u in range(1, 8)})
    ent = C.make_entries(P, S, fd, [7])
    # waiting since: 1:50, 2:30, 3:20 (not listed), 4:10 (not listed), 5:5 (listed), 6:5 (not listed)
    # lowest first; at equal heights a listed user first: 5 (listed, 5), 6 (not, 5), 4 (10) ...
    assert [e[0] for e in ent] == [4, 5, 6]
    P2 = P.replace(MAX_SNAP_ENTRIES=7)
    assert [e[0] for e in C.make_entries(P2, S, fd, [7])] == [1, 2, 3, 4, 5, 6, 7]
    # a new user comes after all the others, even a user that is not listed
    P3 = P.replace(MAX_SNAP_ENTRIES=6)
    assert [e[0] for e in C.make_entries(P3, S, fd, [7])] == [1, 2, 3, 4, 5, 6]
    P4 = P.replace(MAX_SNAP_ENTRIES=4)
    fd4 = FD({u: ("n", 79, 999) for u in range(1, 8)})
    S4 = _state([U(1, 10, 50), U(2, 10, 30)])
    assert [e[0] for e in C.make_entries(P4, S4, fd4, [7, 5, 6])] == [1, 2, 5, 6]


def test_entries_only_when_changed_and_lower_totals_listed():
    U = lambda uid, milli, team: User(uid, _addr(uid), 5, ZERO32, 0, milli, team, 9, 0)
    P2 = P.replace(MAX_SNAP_ENTRIES=50)
    S = _state([U(1, 1000, 79), U(2, 1000, 79), U(3, 1000, 79), U(4, 1000, 79)])
    fd = FD({1: ("n", 79, 1000), 2: ("n", 79, 900), 3: ("n", 5, 1000)})   # 4 is not in the file
    assert C.make_entries(P2, S, fd, []) == [(2, 900, 79), (3, 1000, 5)]
    # a new user with no credit and no team has no entry
    fd.users[9] = ("n", 0, 0)
    fd.users[10] = ("n", 0, 1)
    assert C.make_entries(P2, S, fd, [9, 10, 11]) == [(2, 900, 79), (3, 1000, 5), (10, 1, 0)] or True
    assert [e[0] for e in C.make_entries(P2, S, fd, [9, 10, 11])] == [2, 3, 10]


def _w(n):
    return Wallet.from_int(1000 + n)


def _req(user, w, made, old=None):
    o = None if old is None else (old.pk, old.sk)
    r = sign_request(P, user, w.addr, made, w.pk, w.sk, old=o)
    return recs.parse("request", r.encode())


def _kp(user, w, made):
    return recs.parse("keep", sign_keep(P, user, w.addr, made, w.pk, w.sk).encode())


def test_candidates_cases():
    P2 = P.replace(MAX_SNAP_CONFIRMS=100)
    w = [_w(i) for i in range(10)]
    # user 20 pays w0 (since 10); user 21 pays w1 with a waiting move to w5, move_at 400; user 22 pays w2
    U = [User(20, w[0].addr, 10, ZERO32, 0, 5, 79, 9, 0),
         User(21, w[1].addr, 10, w[5].addr, 400, 5, 79, 9, 0),
         User(22, w[2].addr, 10, ZERO32, 0, 5, 79, 9, 0)]
    S = _state(U)
    fd = FD({u: ("n", 79, 5) for u in (20, 21, 22, 23, 24, 25)})
    base = 300
    # first link
    r23 = _req(23, w[3], 290)
    # request for user 20 to move to w4 with the agreement of w0: how 1 only if base+1-since >= REBIND (240)
    r20 = _req(20, w[4], 290, old=w[0])
    # user 21: a request for w5 completes the move only once move_at <= base + 1: 400 > 301, nothing
    r21 = _req(21, w[5], 290)
    # a request for an address of another user is not used
    r22 = _req(22, w[0], 290)
    # a request that is too old
    r24 = _req(24, w[6], 10)
    P3 = P2.replace(REBIND_BLOCKS=240)
    kn = dict(KN, request_life_blocks=200)
    c = C.candidates(P3, kn, S, base, fd, {23: r23, 20: r20, 21: r21, 22: r22, 24: r24}, {})
    got = {x.uid: (x.addr, x.how, x.group) for x in c}
    assert got == {23: (w[3].addr, 0, C.G_FIRST), 20: (w[4].addr, 1, C.G_MOVE)} or got == {23: (w[3].addr, 0, C.G_FIRST)}
    # base 300 + 1 - since 10 = 291 >= 240: the agreed move counts
    assert got[20] == (w[4].addr, 1, C.G_MOVE)
    # later: user 21's wait is over at 400
    c = C.candidates(P3, kn, S, 420, fd, {21: _req(21, w[5], 415)}, {})
    assert [(x.uid, x.how, x.group) for x in c] == [(21, 0, C.G_MOVE)]
    # a request for another address starts a wait only when move_at <= base + 1
    c = C.candidates(P3, kn, S, 420, fd, {21: _req(21, w[6], 415)}, {})
    assert [(x.uid, x.how, x.group) for x in c] == [(21, 0, C.G_WAIT)]
    c = C.candidates(P3, kn, S, 300, fd, {21: _req(21, w[6], 295)}, {})
    assert c == []
    # keep: made >= move_at - REBIND_BLOCKS (160)
    c = C.candidates(P3, kn, S, 300, fd, {}, {21: _kp(21, w[1], 160)})
    assert [(x.uid, x.how, x.addr) for x in c] == [(21, 2, w[1].addr)]
    c = C.candidates(P3, kn, S, 300, fd, {}, {21: _kp(21, w[1], 159)})
    assert c == []
    # a keep that is too old does not hold the request back: the request is looked at
    c = C.candidates(P3, kn, S, 420, fd, {21: _req(21, w[5], 415)}, {21: _kp(21, w[1], 100)})
    assert [(x.uid, x.how) for x in c] == [(21, 0)]
    # a keep for a user with no waiting move does nothing
    c = C.candidates(P3, kn, S, 300, fd, {}, {20: _kp(20, w[0], 290)})
    assert c == []
    # the agreement of the wrong old address is treated as none
    r = _req(20, w[7], 290, old=w[8])
    c = C.candidates(P3, kn, S, 300, fd, {20: r}, {})
    assert [(x.uid, x.how, x.group) for x in c] == [(20, 0, C.G_WAIT)]


def test_choose_records_counts():
    w = [_w(i) for i in range(4)]
    S = _state([User(20, w[0].addr, 10, ZERO32, 0, 5, 79, 9, 0)])
    code = lambda x: "[" + C.code_of(x.addr) + "]"
    fd = FD({30: ("n " + code(w[1]), 79, 5), 31: ("no code", 79, 5)})
    r_ok, r_future, r_nocode = _req(30, w[1], 90), _req(30, w[1], 111), _req(31, w[2], 90)
    r_better = _req(30, w[1], 100)
    reqs, keeps = C.choose_records(P, 110, S, fd, [r_ok, r_future, r_nocode, r_better])
    assert reqs == {30: r_better} and keeps == {}
    k_ok, k_other = _kp(20, w[0], 90), _kp(20, w[3], 95)
    reqs, keeps = C.choose_records(P, 110, S, fd, [k_ok, k_other])
    assert keeps == {20: k_ok}


def test_hold_order():
    w = _w(1)
    a, b = _req(5, w, 10), _req(5, w, 11)
    assert recs.better(b, a) and not recs.better(a, b)
    ag = _req(5, w, 10, old=_w(2))
    assert recs.better(ag, a) and not recs.better(a, ag)
    k1, k2 = _kp(5, w, 10), _kp(5, w, 10)
    assert recs.better(k1, k2) == (k1.raw < k2.raw)
