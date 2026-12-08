import pytest

from goose3 import get_params
from goose3 import records as R
from goose3.chain import Wallet
from goose3.state import Account, SciState, State, User, ZERO32

from fetchers.c import snapbuild
from fetchers.c.chainview import ChainView
from fetchers.c.recs import get_rec
from fetchers.c.xmlread import Row, code_of

P = get_params("goosecoin-3-test", genesis_time=1800000000, REBIND_BLOCKS=240, MAX_SNAP_CONFIRMS=3, MAX_SNAP_ENTRIES=3)
LIFE = 20160
_w = {}


def W(n):
    if n not in _w:
        _w[n] = Wallet.from_int(1000 + n)
    return _w[n]


def req(uid, n, made=100, old=None):
    w = W(n)
    r = R.sign_request(P, uid, w.addr, made, w.pk, w.sk, old=None if old is None else (W(old).pk, W(old).sk))
    return get_rec("request", r.encode())


def keep(uid, n, made=100):
    w = W(n)
    return get_rec("keep", R.sign_keep(P, uid, w.addr, made, w.pk, w.sk).encode())


def row(n, milli=1000, team=0):
    return Row("x [%s]" % code_of(W(n).addr), team, milli)


def state(users=()):
    return State.from_accounts({}, 0, 0, SciState((2, ()), None, 0, users=list(users)))


def go(users_file, SB, recs, base=60, tip=100):
    return snapbuild.build_snapshot(P, LIFE, 5000, bytes(32), users_file, base, SB, tip, recs)


def confs(b):
    return [(u, how) for u, a, how in b.confirms]


def test_first_link():
    b = go({1: row(1)}, state(), [req(1, 1)])
    assert b.confirms == [(1, W(1).addr, 0)]
    assert b.entries == [(1, 1000, 0)]


def test_request_needs_code_and_file():
    r = req(1, 1)
    assert go({}, state(), [r]).confirms == []
    assert go({1: Row("no code", 0, 5)}, state(), [r]).confirms == []
    assert go({1: Row("[%s][%s]" % (code_of(W(1).addr), code_of(W(1).addr)), 0, 5)}, state(), [r]).confirms == []


def test_made_above_tip_does_not_count_and_life():
    assert go({1: row(1)}, state(), [req(1, 1, made=101)], tip=100).confirms == []
    assert go({1: row(1)}, state(), [req(1, 1, made=100)], base=60 + LIFE + 101 + 0).confirms == []
    assert go({1: row(1)}, state(), [req(1, 1, made=100)], base=LIFE + 100, tip=10**6).confirms != []


def test_highest_made_among_those_that_count():
    older, newer = req(1, 1, made=90), req(1, 2, made=95)
    # the newer request names an address whose code is not in the name: only the older one counts
    b = go({1: row(1)}, state(), [older, newer])
    assert b.confirms == [(1, W(1).addr, 0)]
    b = go({1: row(1)}, state(), [req(1, 1, made=90), req(1, 1, made=100)])
    assert b.behind[0].made == 100


def test_address_of_a_user_excluded():
    S = state([User(5, W(1).addr, 1)])
    assert go({1: row(1)}, S, [req(1, 1)]).confirms == []


def test_one_candidate_per_address_lowest_id():
    # users 4 and 2 both ask for the address of wallet 1, whose code both names show
    f = {4: row(1), 2: row(1)}
    r4 = req(4, 1)
    r2 = req(2, 1)
    b = go(f, state(), [r4, r2])
    assert confs(b) == [(2, 0)]


def test_move_cases():
    # user 9 pays wallet 1, since 1. new address wallet 2
    U = User(9, W(1).addr, 1)
    f = {9: row(2, 5000)}
    S = state([U])
    # no agreement, move_at 0: a wait starts
    assert confs(go(f, S, [req(9, 2)])) == [(9, 0)]
    # agreement and old enough: how 1 (base + 1 - since >= REBIND 240)
    r = req(9, 2, old=1)
    assert confs(go(f, S, [r], base=300, tip=400)) == [(9, 1)]
    # agreement but too young: nothing (not how 0)
    assert confs(go(f, S, [r], base=60, tip=400)) == []
    # the agreement does not count if the signer is not the address now paid
    r = req(9, 2, old=3)
    assert confs(go(f, S, [r], base=300, tip=400)) == [(9, 0)]
    # wait not yet over for a new request
    S2 = state([User(9, W(1).addr, 1, move_to=W(3).addr, move_at=400)])
    assert confs(go(f, S2, [req(9, 2)], base=300, tip=400)) == []
    assert confs(go(f, S2, [req(9, 2)], base=399, tip=500)) == [(9, 0)]


def test_keep():
    U = User(9, W(1).addr, 1, move_to=W(3).addr, move_at=1000)
    S = state([U])
    f = {9: row(2)}
    # a keep made at or after the height the move was written (move_at - REBIND = 760)
    b = go(f, S, [keep(9, 1, made=760)], base=300, tip=800)
    assert b.confirms == [(9, W(1).addr, 2)]
    assert go(f, S, [keep(9, 1, made=759)], base=300, tip=800).confirms == []
    # without a waiting move a keep does nothing; a keep does not hold a request back
    S0 = state([User(9, W(1).addr, 1)])
    assert confs(go(f, S0, [keep(9, 1, made=760), req(9, 2)], base=300, tip=800)) == [(9, 0)]
    # a keep beats a request for the same user ID
    assert confs(go(f, S, [keep(9, 1, made=900), req(9, 2)], base=300, tip=1000)) == [(9, 2)]
    # a keep of another address than the user pays does not count
    assert go(f, S, [keep(9, 5, made=900)], base=300, tip=1000).confirms == []


def test_order_when_too_many_ask():
    # MAX_SNAP_CONFIRMS is 3. users: a keep (move_at 900), a keep (move_at 800), first links with totals, a move, a wait
    users = [User(20, W(40).addr, 1, move_to=W(41).addr, move_at=900),
             User(21, W(42).addr, 1, move_to=W(43).addr, move_at=800),
             User(30, W(50).addr, 1, move_to=W(51).addr, move_at=100),     # a move that happens (names the address)
             User(31, W(52).addr, 1)]                                       # a wait starts
    S = state(users)
    recs = [keep(20, 40, 900), keep(21, 42, 900), req(30, 51), req(31, 53),
            req(1, 1), req(2, 2), req(3, 3), req(4, 4)]
    f = {30: row(51, 1), 31: row(53, 99999), 1: row(1, 1000), 2: row(2, 2000), 3: row(3, 2000), 4: row(4, 3000)}
    b = go(f, S, recs, base=300, tip=1000)
    # keeps first, lowest move_at first (21, then 20), then first links with the highest total: user 4
    assert confs(b) == [(4, 0), (20, 2), (21, 2)]
    # without keeps: first links by total (4, then 2 and 3 equal: lowest id 2), then the move
    b = go(f, S, [r for r in recs if r.type == "request"], base=300, tip=1000)
    assert sorted(confs(b)) == [(2, 0), (3, 0), (4, 0)]
    assert {u for u, _ in confs(b)} == {2, 3, 4}
    # only 2 first links: the third place goes to the move that happens before the wait with the larger total
    f2 = {k: v for k, v in f.items() if k not in (3, 4)}
    b = go(f2, S, [r for r in recs if r.type == "request"], base=300, tip=1000)
    assert {u for u, _ in confs(b)} == {1, 2, 30}
    # equal totals: the lowest user ID first
    f3 = {1: row(1, 7), 2: row(2, 7), 3: row(3, 7), 4: row(4, 7)}
    b = go(f3, state(), [req(1, 1), req(2, 2), req(3, 3), req(4, 4)])
    assert {u for u, _ in confs(b)} == {1, 2, 3}
    # totals compared in thousandths: 100.0004 and 100.0009 are equal
    f4 = {1: row(1, 100000), 2: row(2, 100000), 3: row(3, 100000), 4: row(4, 100001)}
    b = go(f4, state(), [req(1, 1), req(2, 2), req(3, 3), req(4, 4)])
    assert {u for u, _ in confs(b)} == {4, 1, 2}


def test_entries_in_state_and_new():
    users = [User(1, W(1).addr, 1, milli=5, team=0, at=7), User(2, W(2).addr, 1, milli=9, team=3, at=8)]
    S = state(users)
    f = {1: Row("a", 0, 5), 2: Row("b", 3, 10), 3: row(3, 0, 0), 4: row(4, 77, 2)}
    b = go(f, S, [req(3, 3), req(4, 4)])
    assert b.entries == [(2, 10, 3), (4, 77, 2)]              # 1 unchanged; new 3 is (0, 0): no entry
    # a lower total is listed too
    f = {1: Row("a", 0, 4)}
    assert go(f, S, []).entries == [(1, 4, 0)]
    # a user not in the file gets none
    assert go({}, S, []).entries == []


def test_entries_order_when_too_many():
    # MAX_SNAP_ENTRIES 3. waited since: at, or since if at == 0. listed before not listed among equal heights
    users = [User(10, W(10).addr, 50, at=0), User(11, W(11).addr, 10, at=0), User(12, W(12).addr, 10, at=10),
             User(13, W(13).addr, 3, at=20), User(14, W(14).addr, 1, at=30)]
    f = {u.uid: Row("n", 0, 999) for u in users}
    b = go(f, state(users), [])
    # heights: 10:50, 11:10 (unlisted), 12:10 (listed), 13:20, 14:30 -> 12, 11, 13 (12 listed before 11)
    assert [e[0] for e in b.entries] == [11, 12, 13]


def test_new_users_after_old_when_full():
    users = [User(10, W(10).addr, 5), User(11, W(11).addr, 6)]
    f = {10: Row("n", 0, 1), 11: Row("n", 0, 1), 1: row(1, 5), 2: row(2, 5), 3: row(3, 5)}
    b = go(f, state(users), [req(1, 1), req(2, 2), req(3, 3)])
    # confirms keep 3 of 3 first links (1,2,3); entries: 10, 11 then the lowest new one (1)
    assert [e[0] for e in b.entries] == [1, 10, 11]


def test_core_bytes_roundtrip():
    b = go({1: row(1)}, state(), [req(1, 1)])
    E, base, fh, c, e = snapbuild.parse_core(b.core)
    assert (E, base, fh) == (5000, 60, bytes(32)) and c == [(1, W(1).addr, 0)] and e == [(1, 1000, 0)]


class FakeChain(ChainView):
    def __init__(self, tip, flagged=(), g0=0):
        self.g0 = g0
        self._tip = tip
        self.flagged = list(flagged)

    @property
    def tip(self):
        return self._tip


@pytest.mark.parametrize("tip,flagged,want", [
    (5, [], None), (6, [], 0), (65, [], 0), (66, [], 60), (125, [], 60), (126, [], 120),
    (200, [120], 180), (200, [181], None), (200, [180], 180), (185, [60], 120), (126, [60], 120),
    (126, [121], None),
])
def test_base_height(tip, flagged, want):
    assert FakeChain(tip, flagged).choose_base(60, 6) == want


def test_base_height_genesis():
    assert FakeChain(70, g0=0).choose_base(60, 6) == 60
    assert FakeChain(62, g0=100).choose_base(60, 6) is None
    assert FakeChain(170, g0=100).choose_base(60, 6) == 120
    assert FakeChain(125, g0=100).choose_base(60, 6) is None     # 60 is below GENESIS_HEIGHT
