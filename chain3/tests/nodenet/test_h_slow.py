"""H-1, H-2, H-5: clients that are slow, silent or many."""
import gc
import select
import socket
import threading
import time

from goosenode.net.limits import NetLimits

from fakecore import FakeCore
from harness import call, connect, read_response, request_bytes, start, wait_until


def closed_by_peer(s, wait):
    """True if the server closed the connection within `wait` seconds (reads and drops what comes)."""
    end = time.monotonic() + wait
    while time.monotonic() < end:
        r, _, _ = select.select([s], [], [], 0.1)
        if r:
            try:
                d = s.recv(65536)
            except OSError:
                return True
            if not d:
                return True
    return False


def drip(s, data, gap, stop, out):
    """Send `data` one byte every `gap` seconds until it is cut off. out["cut"] gets the time."""
    t0 = time.monotonic()
    for i in range(len(data)):
        if stop.is_set():
            return
        try:
            s.sendall(data[i:i + 1])
        except OSError:
            out["cut"] = time.monotonic() - t0
            return
        r, _, _ = select.select([s], [], [], gap)
        if r:
            try:
                d = s.recv(65536)
            except OSError:
                d = b""
            if not d:
                out["cut"] = time.monotonic() - t0
                return
    out["done"] = True


LIM = NetLimits(HEAD_SECONDS=1.0, BODY_SECONDS=2.0, WRITE_SECONDS=2.0, IDLE_SECONDS=3.0, WORKERS=2)


def test_H1_one_byte_at_a_time_in_request_line_head_and_body():
    n = start(limits=LIM)
    try:
        stop = threading.Event()
        full = request_bytes("POST", "/p2p/tx", {"tx": "00"}, port=n.port)
        head_end = full.index(b"\r\n\r\n") + 4
        cases = {
            "request line": b"GET /p2p/inf" + b"o" * 30,
            "headers": b"GET /p2p/info HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nX-A: " % n.port + b"a" * 40,
            "body": full[:head_end] + b"{" * 1,
        }
        # the body case sends its head whole at once, then promises more bytes than it sends. (It
        # dripped its head too: at a byte each 0.2 s that head was cut at the head time, 1 s after
        # the accept, and `cut > HEAD_SECONDS` held only by the client's own delay, so it failed
        # now and then on a loaded machine.)
        body_head = b"POST /p2p/tx HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 200\r\n\r\n" % n.port
        cases["body"] = b"x" * 60
        socks, outs, ths = {}, {}, {}
        for k, data in cases.items():
            socks[k] = connect(n.port, "127.0.0.%d" % (10 + len(socks)))
            if k == "body":
                socks[k].sendall(body_head)
            outs[k] = {}
            ths[k] = threading.Thread(target=drip, args=(socks[k], data, 0.2, stop, outs[k]), daemon=True)
            ths[k].start()
        # more slow clients than workers: the workers must still be free
        t0 = time.monotonic()
        for _ in range(5):
            st, hd, body = call(n.port, "GET", "/p2p/info")
            assert st == 200
        assert time.monotonic() - t0 < 1.0
        for t in ths.values():
            t.join(8)
        stop.set()
        assert outs["request line"].get("cut") is not None and outs["request line"]["cut"] < LIM.HEAD_SECONDS + 1.0
        assert outs["headers"].get("cut") is not None and outs["headers"]["cut"] < LIM.HEAD_SECONDS + 1.0
        assert outs["body"].get("cut") is not None and outs["body"]["cut"] < LIM.BODY_SECONDS + 1.2
        assert outs["body"]["cut"] > LIM.HEAD_SECONDS      # it was not cut for the head: the head was whole
        for s in socks.values():
            s.close()
        # and the server is as before
        assert wait_until(lambda: not n.server.conns, 3)
        assert call(n.port, "GET", "/p2p/info")[0] == 200
    finally:
        n.stop()


def test_H1_the_deadline_is_for_the_stage_not_for_each_recv():
    n = start(limits=LIM)
    try:
        s = connect(n.port)
        out = {}
        data = b"GET /p2p/info HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nX-Pad: " % n.port + b"b" * 100
        drip(s, data, 0.4, threading.Event(), out)            # a byte every 0.4 s is never idle for 1 s
        assert "cut" in out and out["cut"] < LIM.HEAD_SECONDS + 1.0
        s.close()
    finally:
        n.stop()


def many_sockets(port, total, per_addr=16):
    socks = []
    for i in range(total):
        socks.append(connect(port, "127.0.0.%d" % (20 + i // per_addr)))
    return socks


def test_H2_300_silent_connections():
    gc.collect()
    gc.freeze()          # a big test process (the whole suite) must not stop the I/O thread in a full collection
    # The real numbers, but a head time of 12 s instead of 5: the 255 silent sockets must all still
    # be held while the 44 refusals below run (about a second; more on a loaded machine). Once the
    # first of them is cut, a slot is free and a new socket is held instead of refused. `cut == 0`
    # after the refusals shows that this held.
    n = start(limits=NetLimits(HEAD_SECONDS=12.0))
    try:
        socks = many_sockets(n.port, 255)
        assert wait_until(lambda: len(n.server.conns) == 255, 5)
        # an honest client behind a named proxy: a different address, still served while they hang
        # (the proxy is 127.0.0.1 here, its own sockets are not among the silent ones)
        n.server.proxies = frozenset(["127.0.0.1"])
        t0 = time.monotonic()
        st, hd, body = call(n.port, "GET", "/p2p/info", headers={"X-Forwarded-For": "203.0.113.9"})
        assert st == 200 and time.monotonic() - t0 < 1.0
        # The honest connection counts among the 256 until the server has read its close (after the
        # answer it lingers, 2 s at most). Waiting for 256 before it is gone held at once, so the
        # 256th silent socket was answered 503 and not held; when the honest one went, a slot was
        # free and the next socket below was held and got no answer, and so every one after it.
        # That was the failure once in about eight loaded runs.
        assert wait_until(lambda: len(n.server.conns) == 255, 5)
        # fill to 256, then the 257th and the rest are answered 503 at once
        socks.append(connect(n.port, "127.0.0.60"))
        assert wait_until(lambda: len(n.server.conns) == 256, 5)
        assert n.server.stats["refused_busy"] == 0
        for i in range(44):
            s = connect(n.port, "127.0.0.%d" % (70 + i), timeout=5)
            t1 = time.monotonic()
            r = read_response(s)
            s.close()
            assert r is not None and r[0] == 503, (i, r, n.server.stats)
            assert time.monotonic() - t1 < 1.0
        assert n.server.stats["refused_busy"] == 44 and n.server.stats["cut"] == 0, n.server.stats
        # after the head time they are all gone
        assert wait_until(lambda: not n.server.conns, 15)
        assert all(closed_by_peer(s, 0.2) for s in socks)
        for s in socks:
            s.close()
        # per address: 17 from one address, the 17th is refused
        more = [connect(n.port, "127.0.0.200") for _ in range(16)]
        s = connect(n.port, "127.0.0.200")
        r = read_response(s)
        assert r is not None and r[0] == 503
        for m in more + [s]:
            m.close()
    finally:
        gc.unfreeze()
        n.stop()


def test_H5_slow_reader_of_blocks_does_not_block_others_or_the_core_thread():
    core = FakeCore()
    core.big = b"\x07" * 3_000_000                      # a block of 3 MB: 6 MB of hex
    n = start(core=core, limits=LIM.with_(WORKERS=4))
    try:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.settimeout(10)
        s.connect(("127.0.0.1", n.port))
        s.sendall(request_bytes("GET", "/p2p/blocks?from=0&bytes=4000000", port=n.port))
        got = 0
        t0 = time.monotonic()
        cut = None
        lat = []
        while time.monotonic() - t0 < LIM.WRITE_SECONDS + 1.5 and cut is None:
            time.sleep(0.25)
            try:
                d = s.recv(1)                        # one byte a time, slowly
            except socket.timeout:
                d = b"?"
            except OSError:
                cut = time.monotonic() - t0
                break
            if d == b"":
                cut = time.monotonic() - t0
                break
            got += len(d)
            if cut is None and n.server.stats["cut"] >= 1:
                cut = time.monotonic() - t0          # the server has cut the connection (the client
            a = time.monotonic()                     # still has bytes in its buffers to read)
            st, hd, body = call(n.port, "GET", "/p2p/info", source="127.0.0.2")
            assert st == 200
            st, hd, body = call(n.port, "GET", "/p2p/headers?from=0&count=2", source="127.0.0.3")
            assert st == 200 and body["headers"] == []        # went through the core thread
            lat.append(time.monotonic() - a)
        assert cut is not None and cut < LIM.WRITE_SECONDS + 1.5, (cut, got)
        assert max(lat) < 0.5, lat
        assert got < 1000
        assert wait_until(lambda: not n.server.conns, 3)
        assert n.server.answer_budget.used == 0
        s.close()
    finally:
        n.stop()
