import tempfile

from goose3.chain import Wallet
from goose3.records import sign_keep, sign_request
from goose3.state import User, ZERO32

from fetchers.a import core as C
from fetchers.a import recs
from fetchers.a.fetcher import FileData
from fetchers.a.tests.test_turn import E, make

WS = [Wallet.from_int(4000 + i) for i in range(12)]


def setup():
    users = [User(21, WS[1].addr, 10, WS[5].addr, 400, 5, 79, 9, 0), User(22, WS[2].addr, 10, ZERO32, 0, 5, 79, 9, 0)]
    fu = {u: ("n [%s]" % C.code_of(WS[u - 10].addr), 79, 5) for u in range(11, 20)}
    f, p = make(0, users, fu, tempfile.mkdtemp())
    return f, p


def rq(p, uid, w, made):
    return sign_request(p, uid, w.addr, made, w.pk, w.sk).encode()


def test_taken_set_aside_refused_and_known():
    f, p = setup()
    f.chain  # tip 100
    st = f.store
    assert st.submit("request", rq(p, 11, WS[1], 100), "1.1.1.1", wait=0)[0] == "queued"
    st._work(st._next())
    assert st.req[11].made == 100
    assert st.submit("request", rq(p, 11, WS[1], 100), "1.1.1.1")[0] == "known"
    # 12 blocks ahead is allowed and set aside; 13 is refused
    assert st.submit("request", rq(p, 12, WS[2], 113), "1.1.1.2")[0] == "refused"
    assert st.submit("request", rq(p, 12, WS[2], 112), "1.1.1.2")[0] == "queued"
    st._work(st._next())
    assert 12 not in st.req and st.aside_req[12].made == 112
    assert st.counts() == (1, 0, 1)
    # the tip reaches `made`
    from fetchers.a.chainview import Pub
    pub = f.chain.pub
    f.chain.pub = Pub(112, pub.tip_id, pub.tip_time, pub.state)
    st.maintain()
    assert st.req[12].made == 112 and not st.aside_req
    # code not shown, user not in the file
    assert st.submit("request", rq(p, 13, WS[5], 100), "1.1.1.3") == ("refused", "code not seen yet")
    assert st.submit("request", rq(p, 99, WS[5], 100), "1.1.1.3") == ("refused", "user not in the file")
    assert st.submit("request", b"junk", "1.1.1.3")[1] == "layout"


def test_keep_tests_and_delete_rules():
    f, p = setup()
    st = f.store
    kp = lambda uid, w, made: sign_keep(p, uid, w.addr, made, w.pk, w.sk).encode()
    assert st.submit("keep", kp(22, WS[2], 100), "9.9.9.9")[1] == "no waiting move"
    assert st.submit("keep", kp(21, WS[3], 100), "9.9.9.9")[1] == "user does not pay this address"
    assert st.submit("keep", kp(21, WS[1], 100), "9.9.9.9")[0] == "queued"
    st._work(st._next())
    assert 21 in st.keep
    # a better keep replaces it, a worse one does not
    assert st.submit("keep", kp(21, WS[1], 99), "9.9.9.8")[0] == "queued"
    st._work(st._next())
    assert st.keep[21].made == 100
    # the user stops paying the address: the keep is deleted
    S = f.chain.pub.state
    S.sci.users[21].addr = WS[7].addr
    st.maintain()
    assert 21 not in st.keep
    # a request is deleted when the newest file no longer shows its code, or when it is too old
    st.submit("request", rq(p, 11, WS[1], 100), "1.1.1.1")
    st._work(st._next())
    f.files[E].users[11] = ("changed", 79, 5)
    st.maintain()
    assert 11 not in st.req
    f.files[E].users[11] = ("n [%s]" % C.code_of(WS[1].addr), 79, 5)
    st.submit("request", rq(p, 11, WS[1], 100), "1.1.1.1")
    st._work(st._next())
    from fetchers.a.chainview import Pub
    pub = f.chain.pub
    life = f.knobs["request_life_blocks"] + f.params.SNAP_AGE_BLOCKS
    f.chain.pub = Pub(100 + life, pub.tip_id, pub.tip_time, pub.state)
    st.maintain()
    assert 11 in st.req
    f.chain.pub = Pub(100 + life + 1, pub.tip_id, pub.tip_time, pub.state)
    st.maintain()
    assert 11 not in st.req


def test_queues_keeps_first_turns_over_senders_newest_first_and_limit():
    f, p = setup()
    st = f.store
    for uid in (11, 12, 13, 14, 15, 16):                       # six waiting requests from one sender; room for 4
        st.submit("request", rq(p, uid, WS[uid - 10], 100), "5.5.5.5")
    assert [j.rec.uid for j in st.q["request"]["5.5.5.5"]] == [13, 14, 15, 16]
    st.submit("request", rq(p, 17, WS[7], 100), "6.6.6.6")
    kp = sign_keep(p, 21, WS[1].addr, 100, WS[1].pk, WS[1].sk).encode()
    st.submit("keep", kp, "7.7.7.7")
    order = []
    while True:
        j = st._next()
        if j is None:
            break
        order.append((j.rec.kind, j.rec.uid, j.sender))
    assert order[0] == ("keep", 21, "7.7.7.7")                 # keeps before requests
    # one record per sender per turn, the newest of a sender first
    assert order[1:] == [("request", 16, "5.5.5.5"), ("request", 17, "6.6.6.6"), ("request", 15, "5.5.5.5"),
                         ("request", 14, "5.5.5.5"), ("request", 13, "5.5.5.5")]


def test_sender_is_an_ipv4_address_or_an_ipv6_48():
    from fetchers.a.store import sender_of
    assert sender_of("1.2.3.4") == "1.2.3.4"
    assert sender_of("2001:db8:1:2::1") == sender_of("2001:db8:1:2:ffff::9") == "2001:db8:1::/48"
    assert sender_of("2001:db8:2::1") != sender_of("2001:db8:1::1")
    assert sender_of("::ffff:1.2.3.4") == "1.2.3.4"


def test_records_survive_a_restart():
    f, p = setup()
    st = f.store
    st.submit("request", rq(p, 11, WS[1], 100), "1.1.1.1")
    st._work(st._next())
    st.submit("request", rq(p, 12, WS[2], 105), "1.1.1.1")
    st._work(st._next())
    st.save()
    from fetchers.a.store import Store
    st2 = Store(f, st.path)
    assert set(st2.req) == {11} and set(st2.aside_req) == {12}
    assert st2.req[11].raw == st.req[11].raw
