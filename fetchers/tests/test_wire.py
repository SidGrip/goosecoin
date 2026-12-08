"""PROTOCOL.md 3a on all three fetchers: only a message signed by an oracle of the list reaches the
program, the sender of a wallet record is an address and never a label the caller picks, bodies and
downloads have a size cap, and the threaded servers have a cap on threads."""
import asyncio
import gzip
import json
import socket
import threading
import time
import types

import pytest

from fetchers.tests.helpers import KEYS, PARAMS, PKS, body, raw_post

from fetchers import wire

PROPOSAL = {"export_time": 1800014400, "t": 1, "core": "00", "sig": "00", "b_hash": "00", "records": []}


# ------------------------------------------------------------------------------- the helper itself

def test_signature_checks_route_positions_and_body():
    path = "/oracle/proposal"
    h = wire.sign_headers(PARAMS, KEYS[1][1], 1, 0, path, PROPOSAL)
    ok = lambda obj=PROPOSAL, frm=h["X-Goose-From"], sig=h["X-Goose-Wire"], own=0, p=path: \
        wire.verified_sender(PARAMS, PKS, own, p, obj, frm, sig)
    assert ok() == 1
    # the relay may parse and re-encode the body: the signature still holds
    assert ok(obj=json.loads(json.dumps(PROPOSAL, indent=2))) == 1
    assert ok(obj=dict(PROPOSAL, t=2)) is None                 # body changed
    assert ok(frm="2") is None                                 # another sender named
    assert ok(own=2) is None                                   # meant for another oracle
    assert ok(p="/oracle/answer") is None                      # another route
    assert ok(sig=None) is None and ok(sig="zz") is None and ok(frm=None) is None
    assert ok(frm="0") is None                                 # never the receiver itself
    assert ok(frm="7") is None                                 # not a position of the list


def test_gunzip_matches_gzip_and_has_a_cap():
    data = b"<users>" + b"<user/>" * 1000 + b"</users>"
    two = gzip.compress(data) + b"\x00\x00" + gzip.compress(b"tail")
    assert wire.gunzip(two) == gzip.decompress(two)
    assert wire.gunzip(b"") == b""
    bomb = gzip.compress(bytes(50 * 1024 * 1024))             # 50 MB of zeros in about 50 kB
    with pytest.raises(wire.TooLarge):
        wire.gunzip(bomb, limit=1024 * 1024)
    with pytest.raises(ValueError):
        wire.gunzip(gzip.compress(data)[:-10])
    with pytest.raises(ValueError):
        wire.gunzip(b"not gzip at all")


def test_content_length():
    assert wire.content_length(None, 10) == 0 and wire.content_length("10", 10) == 10
    for bad in ("-1", "11", "x"):
        with pytest.raises(ValueError):
            wire.content_length(bad, 10)


def test_client_address_is_never_a_label():
    hdr = {"X-Goose-Sender": "oracle:1", "X-Real-IP": "203.0.113.5",
           "X-Forwarded-For": "1.2.3.4, 198.51.100.7"}
    get = hdr.get
    assert wire.client_address({}, get, "10.0.0.1") == "10.0.0.1"
    assert wire.client_address({"trust_sender_header": True}, get, "10.0.0.1") == "10.0.0.1"
    assert wire.client_address({"trust_sender_header": True}, {"X-Goose-Sender": "192.0.2.9"}.get,
                               "10.0.0.1") == "192.0.2.9"
    assert wire.client_address({"client_ip_header": "X-Real-IP"}, get, "10.0.0.1") == "203.0.113.5"
    assert wire.client_address({"client_ip_header": "X-Forwarded-For"}, get, "10.0.0.1") == "198.51.100.7"
    assert wire.client_address({"client_ip_header": "X-Real-IP"}, {"X-Real-IP": "oracle:1"}.get,
                               "10.0.0.1") == "10.0.0.1"


def test_bounded_server_keeps_threads_flat():
    from http.server import BaseHTTPRequestHandler

    class H(BaseHTTPRequestHandler):
        timeout = 2

        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()

    class S(wire.BoundedThreadingHTTPServer):
        max_threads = 16

    srv = S(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    before = threading.active_count()
    socks = []
    for _ in range(200):
        s = socket.create_connection(("127.0.0.1", port))
        s.sendall(b"POST / HTTP/1.1\r\nContent-Length: 2000000000\r\n\r\nabc")
        socks.append(s)
    time.sleep(0.5)
    assert threading.active_count() - before <= 16
    for s in socks:
        s.close()
    time.sleep(2.5)                                            # the stalled reads time out
    assert raw_post(port, "/", b"{}")[0] == 200
    srv.shutdown()


# ------------------------------------------------------------------------------- the three front doors

class Seen:
    def __init__(self):
        self.msgs, self.senders = [], []


def _cases(post, seen):
    path = "/oracle/proposal"
    b = body(PROPOSAL)
    good = wire.sign_headers(PARAMS, KEYS[1][1], 1, 0, path, PROPOSAL)
    # a stranger who only writes the header
    assert post(path, b, {"X-Goose-From": "1"})[0] == 403
    # a signature by position 1 presented as position 2
    assert post(path, b, dict(good, **{"X-Goose-From": "2"}))[0] == 403
    # a message signed for oracle 2, sent to oracle 0
    assert post(path, b, wire.sign_headers(PARAMS, KEYS[1][1], 1, 2, path, PROPOSAL))[0] == 403
    # a body changed after signing
    assert post(path, body(dict(PROPOSAL, t=5)), good)[0] == 403
    assert seen.msgs == []
    # the real thing
    assert post(path, b, good)[0] == 200
    assert seen.msgs == [("proposal", 1)]
    # a wallet that names itself oracle:1 is counted as its own address
    st, _ = post("/submit", body({"type": "request", "hex": "00"}), {"X-Goose-Sender": "oracle:1"})
    assert st == 200 and seen.senders and not any(str(s).startswith("oracle:") for s in seen.senders)
    # bodies over the cap
    st, _ = post("/submit", b"{}", {}, length=wire.MAX_SUBMIT_BODY + 1)
    assert st in (413, None)
    st, _ = post(path, b"{}", {}, length=-1)
    assert st in (413, None)


def _serve(handler):
    srv = wire.BoundedThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    return srv, lambda path, b, h, length=None: raw_post(port, path, b, h, length)


def test_fetcher_a_front_door():
    from fetchers.a import fetcher as AF
    seen = Seen()

    def submit(kind, raw, sender, wait=None):
        seen.senders.append(sender)
        return "taken", ""

    AF.FET = types.SimpleNamespace(
        conf={}, params=PARAMS, pos=0, peers={1: "", 2: ""}, oracle_list=lambda: (2, PKS),
        put=lambda name, obj, frm: seen.msgs.append((name, frm)), status=lambda: {},
        store=types.SimpleNamespace(submit=submit))
    srv, post = _serve(AF.Handler)
    try:
        _cases(post, seen)
    finally:
        srv.shutdown()


def test_fetcher_b_front_door():
    import fetchers.b.__main__ as BM
    seen = Seen()

    def submit(kind, raw, sender, wait=None):
        seen.senders.append(sender)
        return {"result": "taken", "reason": ""}

    BM.ORACLE = types.SimpleNamespace(
        conf={}, params=PARAMS, pos=0, peers={1: "", 2: ""},
        chain=types.SimpleNamespace(oracles=lambda: (2, PKS)),
        post_in=lambda kind, msg, frm: seen.msgs.append((kind, frm)), status=lambda: {},
        store=types.SimpleNamespace(submit=submit))
    srv, post = _serve(BM.H)
    try:
        _cases(post, seen)
    finally:
        srv.shutdown()


def test_fetcher_c_front_door():
    from fetchers.c.core import Fetcher
    from fetchers.c.net import Server
    seen = Seen()
    f = object.__new__(Fetcher)
    f.conf, f.params, f.position, f.peers = {}, PARAMS, 0, {1: "", 2: ""}
    f.oracle_set = lambda: (2, PKS)
    f.on_proposal = lambda obj: seen.msgs.append(("proposal", None))
    f.on_answer = lambda obj, frm: seen.msgs.append(("answer", frm))
    f.on_records = lambda obj, frm: seen.msgs.append(("records", frm))

    def submit(kind, raw, sender):
        seen.senders.append(sender)
        fut = asyncio.get_event_loop().create_future()
        fut.set_result({"result": "taken", "reason": ""})
        return fut

    f.store = types.SimpleNamespace(submit=submit)
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()
    srv = Server(f.handle)
    asyncio.run_coroutine_threadsafe(srv.start("127.0.0.1", 0), loop).result(5)
    port = srv.srv.sockets[0].getsockname()[1]

    def post(path, b, h, length=None):
        r = raw_post(port, path, b, h, length)
        time.sleep(0.05)                                       # C hands the message on with call_soon
        return r

    # C passes a proposal on without a sender: its proposer is checked inside, by item 1
    path = "/oracle/proposal"
    try:
        good = wire.sign_headers(PARAMS, KEYS[1][1], 1, 0, path, PROPOSAL)
        assert post(path, body(PROPOSAL), {"X-Goose-From": "1"})[0] == 403
        assert post(path, body(PROPOSAL), dict(good, **{"X-Goose-From": "2"}))[0] == 403
        assert post(path, body(dict(PROPOSAL, t=5)), good)[0] == 403
        assert seen.msgs == []
        assert post(path, body(PROPOSAL), good)[0] == 200
        assert seen.msgs == [("proposal", None)]
        ans = {"export_time": 1, "t": 1, "core": "00", "user_ids": [], "records": []}
        assert post("/oracle/answer", body(ans), {"X-Goose-From": "2"})[0] == 403
        assert post("/oracle/answer", body(ans),
                    wire.sign_headers(PARAMS, KEYS[2][1], 2, 0, "/oracle/answer", ans))[0] == 200
        assert seen.msgs[-1] == ("answer", 2)
        st, _ = post("/submit", body({"type": "request", "hex": "00"}), {"X-Goose-Sender": "oracle:1"})
        assert st == 200 and seen.senders == ["127.0.0.1"]
        assert post("/submit", b"{}", {}, length=wire.MAX_SUBMIT_BODY + 1)[0] is None
    finally:
        loop.call_soon_threadsafe(loop.stop)


def test_hung_up_client_is_quiet(capsys):
    server = wire.BoundedThreadingHTTPServer.__new__(wire.BoundedThreadingHTTPServer)
    try:
        raise BrokenPipeError(32, "Broken pipe")
    except BrokenPipeError:
        server.handle_error(None, ("127.0.0.1", 1))
    assert capsys.readouterr().err == ""
    try:
        raise ValueError("real bug")
    except ValueError:
        server.handle_error(None, ("127.0.0.1", 1))
    assert "ValueError" in capsys.readouterr().err
