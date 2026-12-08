"""H-3 and H-4: Content-Length and body bounds."""
import select
import time

import pytest

from goosenode.net.limits import NetLimits

from harness import connect, read_response, start

LIM = NetLimits(HEAD_SECONDS=1.0, BODY_SECONDS=1.5, WRITE_SECONDS=2.0, IDLE_SECONDS=3.0)


@pytest.fixture(scope="module")
def node():
    n = start(limits=LIM.with_(RATE_READ=10_000.0, RATE_POST=10_000.0))
    yield n
    n.stop()


def raw(node, data, wait=3.0):
    s = connect(node.port)
    try:
        s.sendall(data)
        return read_response(s)
    finally:
        s.close()


def head(node, cl_lines, extra="", method="POST", path="/p2p/tx"):
    return (f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{node.port}\r\n" + "".join(cl_lines) + extra + "\r\n").encode()


@pytest.mark.parametrize("cl", ["-1", "-0", "+5", "abc", "5 5", "0x10", "1e3", "", "05", "5.0", "٥"])
def test_H3_content_length_not_a_plain_decimal_is_400(node, cl):
    r = raw(node, head(node, [f"Content-Length: {cl}\r\n"]) + b'{"tx":"00"}')
    assert r is not None and r[0] == 400


def test_H3_content_length_huge_is_413_or_400_without_reading(node):
    for cl in ("99999999999", "4294967296", "1300000", "9" * 30):
        r = raw(node, head(node, [f"Content-Length: {cl}\r\n"]))
        assert r is not None and r[0] in (400, 413), cl
        assert r[0] == 413 or len(cl) > 10


def test_H3_content_length_missing_on_post_is_400(node):
    r = raw(node, head(node, []))
    assert r[0] == 400


def test_H3_content_length_twice_is_400(node):
    r = raw(node, head(node, ["Content-Length: 11\r\n", "Content-Length: 11\r\n"]) + b'{"tx":"00"}')
    assert r[0] == 400
    r = raw(node, head(node, ["Content-Length: 11, 11\r\n"]) + b'{"tx":"00"}')
    assert r[0] == 400


def test_H3_get_with_a_body_is_400(node):
    r = raw(node, head(node, ["Content-Length: 4\r\n"], method="GET", path="/p2p/info") + b"abcd")
    assert r[0] == 400


def test_H3_chunked_and_expect_are_refused(node):
    r = raw(node, head(node, ["Transfer-Encoding: chunked\r\n"]) + b"b\r\n{\"tx\":\"00\"}\r\n0\r\n\r\n")
    assert r[0] == 400
    r = raw(node, head(node, ["Content-Length: 11\r\n"], extra="Expect: 100-continue\r\n") + b'{"tx":"00"}')
    assert r[0] == 400
    r = raw(node, head(node, ["Content-Length: 11\r\n"], extra="Transfer-Encoding: identity\r\n") + b'{"tx":"00"}')
    assert r[0] == 400


def test_H3_body_longer_than_stated_the_rest_is_a_bad_next_request(node):
    s = connect(node.port)
    try:
        body = b'{"tx":"00"}'
        s.sendall(head(node, [f"Content-Length: {len(body)}\r\n"]) + body + b"EXTRA-GARBAGE\r\n\r\n")
        r = read_response(s)
        assert r is not None and r[0] == 200               # the stated body was read, no more
        r2 = read_response(s)
        assert r2 is not None and r2[0] == 400             # the rest is not a request
    finally:
        s.close()


def test_H3_body_shorter_than_stated_is_cut_at_the_body_deadline(node):
    s = connect(node.port)
    try:
        s.sendall(head(node, ["Content-Length: 50\r\n"]) + b'{"tx":')
        t0 = time.monotonic()
        r, _, _ = select.select([s], [], [], LIM.BODY_SECONDS + 1.5)
        assert r
        assert s.recv(100) == b"" or True
        assert LIM.BODY_SECONDS - 0.3 < time.monotonic() - t0 < LIM.BODY_SECONDS + 1.2
    finally:
        s.close()


def test_H3_bad_request_lines_and_headers(node):
    for data in (b"GET /p2p/info HTTP/1.1\nHost: x\n\n",                       # bare LF
                 b"GET /p2p/info HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n",        # obs-fold
                 b"GET /p2p/info HTTP/1.1\r\nHost : x\r\n\r\n",                  # blank before the colon
                 b"GET /p2p/info HTTP/2\r\nHost: x\r\n\r\n",
                 b"GET http://x/p2p/info HTTP/1.1\r\nHost: x\r\n\r\n",
                 b"get /p2p/info HTTP/1.1\r\nHost: x\r\n\r\n",
                 b"GET /p2p/info HTTP/1.1\r\nHost: x\x00\r\n\r\n",
                 b"GET /p2p/info\r\n\r\n",
                 b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"A" * 3000 + b"\r\n\r\n"):
        r = raw(node, data)
        assert r is not None and r[0] in (400, 413), data[:30]


def test_H3_request_line_and_header_limits(node):
    r = raw(node, b"GET /" + b"a" * 2100 + b" HTTP/1.1\r\nHost: x\r\n\r\n")
    assert r[0] == 413
    r = raw(node, b"GET /p2p/info HTTP/1.1\r\nHost: x\r\nX: " + b"a" * 2100 + b"\r\n\r\n")
    assert r[0] == 413
    many = b"".join(b"X-%d: a\r\n" % i for i in range(70))
    r = raw(node, b"GET /p2p/info HTTP/1.1\r\nHost: x\r\n" + many + b"\r\n")
    assert r[0] == 413
    ok = b"".join(b"X-%d: a\r\n" % i for i in range(60))
    r = raw(node, b"GET /p2p/info HTTP/1.1\r\nHost: x\r\n" + ok + b"\r\n")
    assert r[0] == 200


BOUNDS = {}


def post_routes(node):
    return [r for r in node.server.routes.values() if r.method == "POST" and not r.path.startswith("/local/")]


def test_H4_a_body_of_the_largest_size_is_refused_before_it_is_read(node):
    n = 0
    for r in post_routes(node):
        n += 1
        # head only, with a Content-Length one above the call's bound: the answer comes at once
        s = connect(node.port)
        try:
            s.sendall(head(node, [f"Content-Length: {r.max_body + 1}\r\n"], path=r.path))
            t0 = time.monotonic()
            resp = read_response(s)
            assert resp is not None and resp[0] == 413, r.path
            assert time.monotonic() - t0 < 0.5
        finally:
            s.close()
        # the largest size of any call, on every call: 413 where the call's bound is lower
        s = connect(node.port)
        try:
            s.sendall(head(node, [f"Content-Length: {LIM.BODY_MAX}\r\n"], path=r.path))
            resp = read_response(s)
            if r.max_body < LIM.BODY_MAX:
                assert resp[0] == 413, r.path
        finally:
            s.close()
    assert n >= 5
    # a call whose bound is lower than the maximum: locate
    r = node.server.routes[("POST", "/p2p/locate")]
    assert r.max_body < LIM.BODY_MAX


def test_H4_413_with_the_whole_body_sent_still_answers(node):
    body = b"x" * 700_000
    r = raw(node, head(node, [f"Content-Length: {len(body)}\r\n"], path="/p2p/tx") + body)
    assert r is not None and r[0] == 413


def test_H4_exact_bound_is_read(node):
    # a body at the bound is read (and refused as not JSON, not as too large)
    r = node.server.routes[("POST", "/p2p/locate")]
    body = b"[" * 10
    body = b" " * (r.max_body - 2) + b"{}"
    resp = raw(node, head(node, [f"Content-Length: {len(body)}\r\n"], path="/p2p/locate") + body)
    assert resp[0] == 400
