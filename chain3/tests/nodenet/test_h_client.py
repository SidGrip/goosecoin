"""H-10: a peer that is hostile or broken. The requests the node makes are bounded, and what a
peer says goes through the core's checks."""
import socket
import time

import pytest

from goosenode.net import client
from goosenode.net.client import PeerError, fetch
from goosenode.net.limits import NetLimits
from goosenode.net.p2p import versions_hash

from fakecore import FakeCore
from fakepeer import FakeServer, ScriptedPeer, http
from harness import start, wait_until

LIM = NetLimits(CLIENT_HEAD_SECONDS=1.0, CLIENT_BODY_SECONDS=1.5, CLIENT_TOTAL_SECONDS=2.5, SYNC_EVERY=0.3)


def get(srv, max_bytes=1000, path="/x", **kw):
    return fetch("http", "127.0.0.1", srv.port, "GET", path, None, max_bytes=max_bytes, public_only=False,
                 limits=LIM, **kw)


def test_H10_an_answer_of_50_MB_is_refused_at_its_bound_and_not_read():
    def h(srv, c, head, body):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 52428800\r\n\r\n")
        chunk = b"x" * 65536
        try:
            for _ in range(800):
                srv.send(c, chunk)
        except OSError:
            pass
    srv = FakeServer(h)
    try:
        t0 = time.monotonic()
        with pytest.raises(PeerError) as e:
            get(srv, 10_000)
        assert e.value.kind == "too_large" and time.monotonic() - t0 < 1.0
        assert srv.sent < 20_000_000
    finally:
        srv.close()


def test_H10_an_answer_without_a_length_that_never_ends_is_cut_at_the_bound_or_the_time():
    def fast(srv, c, head, body):
        c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
        try:
            while True:
                srv.send(c, b"y" * 65536)
        except OSError:
            pass

    def slow(srv, c, head, body):
        c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{")
        try:
            for _ in range(100):
                time.sleep(0.3)
                c.sendall(b" ")
        except OSError:
            pass

    def endless_head(srv, c, head, body):
        try:
            c.sendall(b"HTTP/1.1 200 OK\r\n")
            for _ in range(100):
                time.sleep(0.3)
                c.sendall(b"X-A: b\r\n")
        except OSError:
            pass

    for h, kinds, limit in ((fast, {"too_large"}, 1.5), (slow, {"timeout"}, LIM.CLIENT_BODY_SECONDS + 1),
                            (endless_head, {"timeout"}, LIM.CLIENT_HEAD_SECONDS + 1)):
        srv = FakeServer(h)
        try:
            t0 = time.monotonic()
            with pytest.raises(PeerError) as e:
                get(srv, 100_000)
            assert e.value.kind in kinds, e.value
            assert time.monotonic() - t0 < limit
        finally:
            srv.close()


def test_H10_a_redirect_is_not_followed():
    spy = FakeServer(lambda *a: None)

    def h(srv, c, head, body):
        c.sendall(f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{spy.port}/\r\nContent-Length: 0\r\n\r\n".encode())
    srv = FakeServer(h)
    try:
        for code in (301, 302, 307, 308):
            def hh(srv_, c, head, body, code=code):
                c.sendall(f"HTTP/1.1 {code} X\r\nLocation: http://127.0.0.1:{spy.port}/\r\nContent-Length: 0\r\n\r\n".encode())
            srv.handler = hh
            with pytest.raises(PeerError) as e:
                get(srv)
            assert e.value.kind == "redirect"
        time.sleep(0.2)
        assert spy.connections == 0
    finally:
        srv.close()
        spy.close()


def test_H10_answers_that_are_not_json_objects_or_not_http():
    for payload in (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]", b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", b"garbage\r\n\r\n",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"a\":1.5}   ",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n[[[[[[[[[[[[[]",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{\"a\"",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n{}",
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffff\r\n"):
        srv = FakeServer(lambda s, c, h, b, p=payload: c.sendall(p))
        try:
            with pytest.raises(PeerError) as e:
                get(srv)
            assert e.value.kind in ("bad_answer", "too_large", "timeout"), (payload, e.value)
        finally:
            srv.close()
    # a good chunked answer is read
    srv = FakeServer(lambda s, c, h, b: c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                                                   b"5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n"))
    try:
        assert get(srv)[1] == {"a": 1}
    finally:
        srv.close()


def test_H10_no_proxy_from_the_environment_and_nothing_private_when_public_only(monkeypatch):
    for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(k, "http://127.0.0.1:9")
    srv = FakeServer(lambda s, c, h, b: c.sendall(http(200, {"ok": True})))
    try:
        assert get(srv)[1] == {"ok": True} and srv.connections == 1
        with pytest.raises(PeerError) as e:
            fetch("http", "127.0.0.1", srv.port, "GET", "/", None, max_bytes=100, public_only=True, limits=LIM)
        assert e.value.kind == "private" and srv.connections == 1
    finally:
        srv.close()


def test_H10_the_address_that_was_checked_is_the_address_that_is_used(monkeypatch):
    calls = []

    def fake(host, port, *a, **k):
        calls.append(host)
        # first answer: public, the second would be private (a name that changes its mind)
        ip = "93.184.216.34" if len(calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
    monkeypatch.setattr(client.socket, "getaddrinfo", fake)
    fam, sa = client.resolve("rebind.example", 80, True)
    assert sa[0] == "93.184.216.34" and len(calls) == 1
    with pytest.raises(PeerError) as e:
        client.resolve("rebind.example", 80, True)
    assert e.value.kind == "private"
    calls.clear()
    srv = FakeServer(lambda s, c, h, b: c.sendall(http(200, {"ok": True})))
    monkeypatch.setattr(client.socket, "getaddrinfo", lambda h, p, *a, **k: calls.append(h) or
                        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))])
    try:
        assert fetch("http", "name.example", srv.port, "GET", "/", None, max_bytes=100, public_only=False, limits=LIM)[1]
        assert len(calls) == 1                      # resolved once, connected to what was resolved
    finally:
        srv.close()


def test_public_addresses_only():
    for ip in ("127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.5.5", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1",
               "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "ff02::1", "255.255.255.255", "not an ip"):
        assert not client.is_public(ip), ip
    for ip in ("8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"):
        assert client.is_public(ip), ip


def test_https_checks_certificates():
    assert client._tls().verify_mode.name == "CERT_REQUIRED" and client._tls().check_hostname
    srv = FakeServer(lambda s, c, h, b: c.sendall(http(200, {"ok": True})))      # speaks no TLS
    try:
        with pytest.raises(PeerError) as e:
            fetch("https", "127.0.0.1", srv.port, "GET", "/", None, max_bytes=100, public_only=False, limits=LIM)
        assert e.value.kind == "connect"
    finally:
        srv.close()


# ---------------------------------------------------------------- what a hostile peer makes the node do

def peer_script(work="1" + "0" * 70, headers=None, peers=None, core=None):
    core = core or FakeCore()
    p = core.params
    info = {"ok": True, "proto": 1, "net_id": p.NET_ID, "chain_id": p.CHAIN_ID.hex(), "versions": versions_hash(p).hex(),
            "height": "9999999", "tip": "ab" * 32, "work": work, "time": "1900000000", "ready": True, "agent": "x"}
    script = {
        "/p2p/info": lambda q, b: (200, info),
        "/p2p/locate": lambda q, b: (200, {"ok": True, "id": p.CHAIN_ID.hex(), "height": str(p.GENESIS_HEIGHT)}),
        "/p2p/headers": lambda q, b: (200, {"ok": True, "headers": headers if headers is not None else []}),
        "/p2p/waiting": lambda q, b: (200, {"ok": True, "txs": [], "snapshot": None}),
        "/p2p/peers": lambda q, b: (200, {"ok": True, "peers": peers or []}),
    }
    return script


def node_with_peer(srv, core=None):
    core = core or FakeCore()
    return core, start(core=core, limits=LIM, peers=[srv.url], start_sync=True, public=False)


def test_H10_a_peer_that_states_work_of_10_70_and_has_nothing_costs_points_and_changes_nothing():
    srv = ScriptedPeer(peer_script())
    core, n = node_with_peer(srv)
    try:
        p = n.peers.get(srv.url)
        assert wait_until(lambda: p.points >= 20, 8)
        assert core.tip.height == core.params.GENESIS_HEIGHT
        assert not [c for c in core.calls if c[0].startswith("offer_")]
        assert srv.url in n.peers.known                    # the last named peer is kept, only asked less
    finally:
        n.stop()
        srv.close()


def test_H10_headers_that_are_not_hex_are_not_offered_to_the_core():
    srv = ScriptedPeer(peer_script(headers=["zz" * 194, "AB" * 194, "ab" * 193]))
    core, n = node_with_peer(srv)
    try:
        p = n.peers.get(srv.url)
        assert wait_until(lambda: p.points >= 50, 8)
        assert not [c for c in core.calls if c[0].startswith("offer_")]
    finally:
        n.stop()
        srv.close()


def test_H10_peers_that_point_to_private_addresses_are_never_connected_to():
    spy = FakeServer(lambda *a: None)
    bad = [f"http://127.0.0.1:{spy.port}", f"http://localhost:{spy.port}", "http://10.0.0.5", "http://192.168.1.1:8080",
           f"http://[::1]:{spy.port}", "http://169.254.169.254", "ftp://x.example", "http://user@x.example",
           "http://x.example/path", "HTTP://X.EXAMPLE", "http://" + "a" * 130]
    srv = ScriptedPeer(peer_script(work="0", peers=bad))
    core, n = node_with_peer(srv)
    try:
        p = n.peers.get(srv.url)
        assert wait_until(lambda: any(l.startswith("/p2p/info") for l in srv.log), 5)
        n.sync._learn(p)                                    # as a poll does from time to time
        time.sleep(1.5)
        assert spy.connections == 0
        learned = [u for u, q in n.peers.known.items() if not q.named]
        assert all(u not in bad[5:] for u in learned)       # malformed ones never got in
        # the ones that had the right shape and were private were tried (resolved), refused and dropped
        assert wait_until(lambda: not [q for q in n.peers.known.values() if not q.named], 5)
    finally:
        n.stop()
        srv.close()
        spy.close()
