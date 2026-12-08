"""H-7 (points and bans) and H-8 (rate limits)."""
import threading
import time

from goosenode.net.clock import FakeClock
from goosenode.net.guard import Guard
from goosenode.net.limits import NetLimits

from fakecore import FakeCore
from harness import call, connect, read_response, request_bytes, start


def test_H8_burst_then_429_over_a_real_socket():
    n = start()
    try:
        s = connect(n.port)
        codes = []
        for _ in range(75):
            s.sendall(request_bytes("GET", "/p2p/info", port=n.port))
            codes.append(read_response(s)[0])
        assert codes[:60] == [200] * 60, codes[:61]          # the burst is twice 30
        assert 429 in codes[60:]
        time.sleep(1.1)                                      # about 30 tokens back
        s.sendall(request_bytes("GET", "/p2p/info", port=n.port))
        assert read_response(s)[0] == 200
        s.close()
        # posts: 5 a second, burst 10, from another address so the reads above do not count
        codes = [call(n.port, "POST", "/p2p/tx", {"tx": "00"}, source="127.0.0.2")[0] for _ in range(14)]
        assert codes[:10] == [200] * 10 and codes[10:].count(429) >= 3, codes
        # reads and posts have their own buckets
        assert call(n.port, "GET", "/p2p/info", source="127.0.0.2")[0] == 200
    finally:
        n.stop()


def test_H8_31_reads_a_second_and_6_posts_a_second_with_a_clock_we_move():
    clk = FakeClock()
    g = Guard(NetLimits(), clk)
    # 31 reads in each second, for a minute: the burst of 60 is used up at the rate of one a second
    first_refused = None
    for sec in range(120):
        for i in range(31):
            if not g.allow("1.2.3.4", False) and first_refused is None:
                first_refused = (sec, i)
        clk.advance(1.0)
    assert first_refused is not None and 29 <= first_refused[0] <= 31, first_refused
    # 6 posts in each second: the burst of 10 lasts 10 seconds
    first = None
    for sec in range(40):
        for i in range(6):
            if not g.allow("5.6.7.8", True) and first is None:
                first = sec
        clk.advance(1.0)
    assert first is not None and 4 <= first <= 6, first
    # 30 reads a second for ever is allowed
    for sec in range(100):
        for i in range(30):
            assert g.allow("9.9.9.9", False)
        clk.advance(1.0)


def test_H8_the_tables_are_bounded_and_the_oldest_goes():
    clk = FakeClock()
    g = Guard(NetLimits(TABLE_ADDRS=1000), clk)
    for i in range(5000):
        g.allow(f"10.{i // 256}.{i % 256}.1", False)
        g.add_points(f"10.{i // 256}.{i % 256}.2", 10)
    r, p, pts, b = g.sizes()
    assert r <= 1000 and p <= 1000 and pts <= 1000


def test_H7_points_ban_an_address_without_a_job_and_an_honest_peer_still_gets_through():
    core = FakeCore()
    core.delay["offer_block"] = 0.05
    bad = bytes([0xBA]) * 400
    core.penalty_for = lambda b: 100 if bytes(b[:1]) == b"\xba" else 0
    n = start(core=core, limits=NetLimits(RATE_POST=10_000.0))
    try:
        # a flood of blocks with a wrong proof of work from one address (127.0.0.9)
        codes = []

        def flood(k):
            for _ in range(k):
                r = call(n.port, "POST", "/p2p/block", {"block": bad.hex()}, source="127.0.0.9")
                codes.append(r[0] if r else None)

        ts = [threading.Thread(target=flood, args=(30,)) for _ in range(4)]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        jobs_run = [c for c in core.calls if c[0] == "offer_block"]
        assert codes.count(200) <= 4                       # only those already in the door
        assert codes.count(403) >= 100
        assert len(jobs_run) <= 4, len(jobs_run)           # no job for the banned address
        assert n.guard.is_banned("127.0.0.9")
        # the honest peer, another address, within one job
        t0 = time.monotonic()
        good = bytes([0x01]) * 400
        st, hd, body = call(n.port, "POST", "/p2p/block", {"block": good.hex()}, source="127.0.0.10")
        assert st == 200 and time.monotonic() - t0 < 0.5
        # a ban is for 24 hours: the clock of the guard decides
        assert n.guard.points("127.0.0.9") >= 100
    finally:
        n.stop()


def test_H7_ban_lasts_24_hours_and_is_forgotten_after():
    clk = FakeClock()
    g = Guard(NetLimits(), clk)
    assert g.add_points("1.1.1.1", 60) is False and not g.is_banned("1.1.1.1")
    assert g.add_points("1.1.1.1", 40) is True and g.is_banned("1.1.1.1")
    clk.advance(24 * 3600 - 5)
    assert g.is_banned("1.1.1.1")
    clk.advance(10)
    assert not g.is_banned("1.1.1.1") and g.points("1.1.1.1") == 0


def test_the_address_is_the_sockets_unless_the_socket_is_a_named_proxy():
    n = start(limits=NetLimits(RATE_READ=1.0), proxies=["127.0.0.1"])
    try:
        # behind the named proxy (127.0.0.1), two clients have their own tables
        a = call(n.port, "GET", "/p2p/info", headers={"X-Forwarded-For": "1.1.1.1"})
        assert a[0] == 200
        for _ in range(3):
            call(n.port, "GET", "/p2p/info", headers={"X-Forwarded-For": "1.1.1.1"})
        c = call(n.port, "GET", "/p2p/info", headers={"X-Forwarded-For": "1.1.1.1"})
        assert c[0] == 429
        d = call(n.port, "GET", "/p2p/info", headers={"X-Forwarded-For": "2.2.2.2"})
        assert d[0] == 200
        # the last entry counts, not what the client put first
        e = call(n.port, "GET", "/p2p/info", headers={"X-Forwarded-For": "1.1.1.1, 3.3.3.3"})
        assert e[0] == 200
        assert call(n.port, "GET", "/p2p/info", headers={"X-Forwarded-For": "bad"})[0] == 400
        # a socket that is not a proxy: the header means nothing
        for _ in range(4):
            call(n.port, "GET", "/p2p/info", source="127.0.0.2", headers={"X-Forwarded-For": "7.7.7.7"})
        f = call(n.port, "GET", "/p2p/info", source="127.0.0.2", headers={"X-Forwarded-For": "8.8.8.8"})
        assert f[0] == 429
    finally:
        n.stop()
