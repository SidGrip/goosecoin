"""H-9: /local/ with a wrong token, no token, another Host, an Origin, another machine."""
import os
import socket
import stat

import pytest

from goosenode.net import local
from goosenode.net.limits import NetLimits

from harness import call, connect, read_response, request_bytes, start


@pytest.fixture
def node(tmp_path):
    n = start(data_dir=str(tmp_path), limits=NetLimits(RATE_READ=1e6, RATE_POST=1e6), origins=["http://panel.local"])
    n.tmp = tmp_path
    yield n
    n.stop()


def good(n, **extra):
    h = {"X-Goose-Token": n.local_token, "Host": f"127.0.0.1:{n.port}"}
    h.update(extra)
    return h


def test_the_token_file_is_random_hex_and_for_its_owner_only(node):
    path = node.tmp / "local-token"
    assert len(node.local_token) == 64 and int(node.local_token, 16) >= 0
    assert path.read_text().strip() == node.local_token
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    # the second start keeps it
    assert local.load_or_create_token(str(node.tmp)) == node.local_token
    # a token file with wide rights is made private again
    os.chmod(path, 0o644)
    assert local.load_or_create_token(str(node.tmp)) == node.local_token
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_H9_the_right_call_works(node):
    st, hd, body = call(node.port, "GET", "/local/status", headers=good(node))
    assert st == 200 and body["mining"] is False and body["pool"] is None and "log" in body
    st, hd, body = call(node.port, "GET", "/local/status", headers=good(node, Host=f"localhost:{node.port}"))
    assert st == 200
    st, hd, body = call(node.port, "GET", "/local/status",
                        headers=good(node, Origin="http://panel.local"))      # an origin the operator listed
    assert st == 200


def test_H9_wrong_token_no_token(node):
    for h in ({"X-Goose-Token": "0" * 64}, {"X-Goose-Token": node.local_token[:-1]}, {"X-Goose-Token": ""},
              {"X-Goose-Token": node.local_token.upper()}, {}):
        hh = good(node)
        hh.pop("X-Goose-Token")
        hh.update(h)
        st, hd, body = call(node.port, "GET", "/local/status", headers=hh)
        assert st == 403 and body["error"] == "not_allowed", h
        assert node.local_token not in str(body)


def test_H9_another_host_name_dns_rebinding(node):
    for host in ("evil.example", f"evil.example:{node.port}", "127.0.0.1", f"127.0.0.1:{node.port + 1}",
                 f"[::1]:{node.port}", f"localhost.evil.example:{node.port}"):
        st, hd, body = call(node.port, "GET", "/local/status", headers=good(node, Host=host))
        assert st == 403, host
    # no Host at all
    s = connect(node.port)
    s.sendall(f"GET /local/status HTTP/1.1\r\nX-Goose-Token: {node.local_token}\r\n\r\n".encode())
    assert read_response(s)[0] == 403
    s.close()


def test_H9_an_origin_of_a_web_page(node):
    for origin in ("http://evil.example", "null", "http://127.0.0.1:%d" % node.port, ""):
        st, hd, body = call(node.port, "GET", "/local/status", headers=good(node, Origin=origin))
        assert st == 403, origin


def test_H9_not_from_this_machine():
    # the node listens on every address and is asked by its own non-loopback address
    n = start(host="0.0.0.0")
    try:
        mine = None
        t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            t.connect(("192.0.2.1", 9))
            mine = t.getsockname()[0]
        except OSError:
            pass
        finally:
            t.close()
        if mine and not mine.startswith("127."):
            s = socket.create_connection((mine, n.port), timeout=5)
            s.sendall(request_bytes("GET", "/local/status", headers={"X-Goose-Token": n.local_token,
                                                                       "Host": f"127.0.0.1:{n.port}"}, port=n.port))
            assert read_response(s)[0] == 403
            s.close()
        # behind a reverse proxy on this machine: the socket is loopback, the header says otherwise
        st, hd, body = call(n.port, "GET", "/local/status", headers={"X-Goose-Token": n.local_token,
                                                                     "Host": f"127.0.0.1:{n.port}",
                                                                     "X-Forwarded-For": "8.8.8.8"})
        assert st == 403
    finally:
        n.stop()


def test_H9_the_checks_come_before_the_body_is_read(node):
    s = connect(node.port)
    s.sendall("POST /local/quit HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 10000\r\n\r\n".encode())
    r = read_response(s)                      # no body was sent: the answer comes at once
    assert r is not None and r[0] == 403
    s.close()
    assert not node.stop_event.is_set()


def test_local_quit_stops_and_mining_and_pool_are_not_ready_yet(node):
    st, hd, body = call(node.port, "POST", "/local/mining", {"on": True, "threads": 2, "miner": "00" * 32}, headers=good(node))
    assert st == 503 and body["error"] == "not_ready"
    st, hd, body = call(node.port, "POST", "/local/mining", {"on": True}, headers=good(node))
    assert st == 400
    st, hd, body = call(node.port, "POST", "/local/pool", {"url": None, "hello": None}, headers=good(node))
    assert st == 503 and body["error"] == "not_ready"
    st, hd, body = call(node.port, "POST", "/local/pool", {"url": "file:///etc", "hello": None}, headers=good(node))
    assert st == 400
    assert not node.stop_event.is_set()
    st, hd, body = call(node.port, "POST", "/local/quit", {}, headers=good(node))
    assert st == 200 and node.stop_event.is_set()


def test_the_plug_for_the_later_part(node):
    node.plugins["mining"] = lambda ctx, a: (200, {"ok": True, "echo": a["threads"]})
    st, hd, body = call(node.port, "POST", "/local/mining", {"on": True, "threads": 2, "miner": "00" * 32}, headers=good(node))
    assert st == 200 and body["echo"] == 2
