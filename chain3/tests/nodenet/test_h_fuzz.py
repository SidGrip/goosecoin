"""H-6: 20,000 random and damaged requests against every call. Never a 500, never a trace,
memory stays flat."""
import json
import os
import random
import threading

from goosenode.net.limits import NetLimits

from fakecore import FakeCore
from harness import connect, read_response, request_bytes, start

ROUTES = [("GET", "/p2p/info"), ("POST", "/p2p/locate"), ("GET", "/p2p/headers"), ("GET", "/p2p/block"),
          ("GET", "/p2p/blocks"), ("POST", "/p2p/headers"), ("POST", "/p2p/block"), ("POST", "/p2p/tx"),
          ("POST", "/p2p/snapshot"), ("GET", "/p2p/waiting"), ("GET", "/p2p/tx"), ("GET", "/p2p/snapshot"),
          ("GET", "/p2p/peers"), ("GET", "/api/status"), ("GET", "/api/account"), ("GET", "/api/quote"),
          ("POST", "/api/tx"), ("GET", "/api/waiting"), ("GET", "/api/block"),
          ("GET", "/local/status"), ("POST", "/local/mining"), ("POST", "/local/pool"), ("POST", "/local/quit")]
KEYS = ["ids", "headers", "block", "tx", "snapshot", "on", "threads", "miner", "url", "hello", "x", "id", "from",
        "count", "bytes", "addr", "amount", "fee", "height", "old", "tip"]


def rhex(rng, n=None, upper=False, odd=False):
    n = rng.choice([0, 1, 2, 18, 32, 64, 194, 300]) if n is None else n
    h = "".join(rng.choice("0123456789abcdef") for _ in range(n * 2))
    if odd:
        h = h[:-1] if h else "a"
    return h.upper() if upper else h


def rvalue(rng, depth=0):
    c = rng.randrange(16)
    if c == 0:
        return rhex(rng)
    if c == 1:
        return rhex(rng, upper=True)
    if c == 2:
        return rhex(rng, odd=True)
    if c == 3:
        return rng.choice([0, 1, -1, 2 ** 40, 3.5, 1e300, True, None])
    if c == 4:
        return str(rng.choice([0, 7, -3, 10 ** 30, "05"]))
    if c == 5:
        return [rhex(rng, 32) for _ in range(rng.choice([0, 1, 3, 70]))]
    if c == 6:
        return [rhex(rng, 194) for _ in range(rng.choice([0, 1, 2]))]
    if c == 7 and depth < 6:
        return [rvalue(rng, depth + 1)]
    if c == 8 and depth < 6:
        return {"a": rvalue(rng, depth + 1)}
    if c == 9:
        return "".join(chr(rng.randrange(0x20, 0x2500)) for _ in range(rng.randrange(0, 12)))
    return rng.choice([rhex(rng, 32), rhex(rng, 18), "x" * rng.randrange(0, 40), True, False, None])


def query_string(rng):
    parts = []
    for _ in range(rng.choice([0, 1, 2, 3])):
        k = rng.choice(KEYS)
        v = rng.choice([rhex(rng), rhex(rng, 32), rhex(rng, 32, upper=True), rhex(rng, 32, odd=True), str(rng.randrange(-5, 10 ** 7)),
                        "99999999999999999999999", "", "%zz", "%ff%fe", "a b", "05", "3000", "4000001", "10", "5"])
        parts.append(f"{k}={v}")
        if rng.random() < 0.1:
            parts.append(f"{k}={v}")
    return "&".join(parts)


def body_bytes(rng):
    c = rng.randrange(14)
    if c == 0:
        return b""
    if c == 1:
        return rng.randbytes(rng.randrange(1, 200))
    if c == 2:
        return b'{"tx":"00","tx":"11"}'
    if c == 3:
        return b"[" * rng.choice([5, 100, 5000])
    if c == 4:
        return b'{"a":' * rng.choice([5, 50]) + b"1" + b"}" * 5
    if c == 5:
        return b'{"tx":"\xff\xfe"}'
    if c == 6:
        return b'{"tx":' + b"9" * rng.choice([5, 50, 5000]) + b"}"
    if c == 7:
        return json.dumps({k: rvalue(rng) for k in rng.sample(KEYS, rng.randrange(0, 4))}).encode()
    if c == 8:
        return json.dumps({"ids": [rhex(rng, 32)] * rng.choice([1, 64, 65])}).encode()
    if c == 9:
        return json.dumps({"headers": [rhex(rng, 194)] * rng.choice([0, 1, 5])}).encode()
    if c == 10:
        return json.dumps({"tx": rhex(rng, rng.choice([1, 100, 2509]))}).encode()
    if c == 11:
        return json.dumps({"on": rng.choice([True, False, 1, "true"]), "threads": rng.choice([1, 2.5, -1, "2"]),
                           "miner": rhex(rng, 32)}).encode()
    if c == 12:
        return json.dumps({"url": rng.choice([None, "http://a.b:1", "ftp://x", 5]), "hello": rng.choice([None, {}, 3])}).encode()
    return b"null"


def one(rng, port):
    method, path = rng.choice(ROUTES)
    kind = rng.randrange(20)
    if kind == 0:
        method = rng.choice(["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "get"])
    if kind == 1:
        path = path + rng.choice(["/", "//", "/..", "%2e", "x", "?"])
    q = query_string(rng) if method == "GET" or rng.random() < 0.2 else ""
    body = body_bytes(rng) if method != "GET" else b""
    hdr = {"Host": f"127.0.0.1:{port}"}
    if method == "POST":
        hdr["Content-Length"] = str(len(body))
        if rng.random() < 0.004:
            hdr["Content-Length"] = rng.choice(["-1", "x", "99999999999", str(len(body) + 3)])
    if rng.random() < 0.05:
        hdr["Origin"] = "http://evil.example"
    if rng.random() < 0.05:
        hdr["X-Goose-Token"] = "0" * 64
    if rng.random() < 0.03:
        hdr["X-Forwarded-For"] = rng.choice(["1.2.3.4", "garbage", "::1", "1.2.3.4, 5.6.7.8"])
    head = f"{method} {path}{'?' + q if q else ''} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdr.items()) + "\r\n"
    data = head.encode("latin-1", "replace") + body
    cut = rng.random() < 0.003
    if cut:
        data = data[:rng.randrange(1, len(data))]
    return data, cut


def rss_mb():
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1e6


def test_H6_20000_random_and_damaged_requests():
    core = FakeCore()
    lim = NetLimits(RATE_READ=1e9, RATE_POST=1e9, HEAD_SECONDS=0.4, BODY_SECONDS=0.4, IDLE_SECONDS=5.0)
    n = start(core=core, limits=lim)
    rng = random.Random(6)
    stats = {}
    threads0 = threading.active_count()
    mem = []
    try:
        s = None
        for i in range(20_000):
            if i in (5_000, 12_500, 20_000 - 1):
                mem.append(rss_mb())
            data, truncated = one(rng, n.port)
            if s is None:
                s = connect(n.port)
            try:
                s.sendall(data)
            except OSError:
                s.close()
                s = None
                continue
            if truncated:
                s.settimeout(1.0)
            r = read_response(s)
            if r is None:
                s.close()
                s = None
                continue
            st, hd, b = r
            stats[st] = stats.get(st, 0) + 1
            assert st != 500, data[:300]
            assert b"Traceback" not in b and b"File \"" not in b
            if hd.get("connection") == "close":
                s.close()
                s = None
            s and s.settimeout(10)
        if s is not None:
            s.close()
        assert stats.get(200, 0) > 100, stats
        assert set(stats) <= {200, 400, 403, 404, 413, 429, 503}, stats
        # the node is as before: no thread was added, memory is flat
        assert threading.active_count() <= threads0 + 1
        assert mem[2] - mem[0] < 40, mem
        assert call_ok(n)
    finally:
        n.stop()


def call_ok(n):
    s = connect(n.port)
    s.sendall(request_bytes("GET", "/p2p/info", port=n.port))
    r = read_response(s)
    s.close()
    return r[0] == 200
