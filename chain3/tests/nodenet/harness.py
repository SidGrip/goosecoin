"""Starting a node on the loopback address and talking to it with raw sockets."""
import json
import socket
import time
import weakref

from goosenode.net.app import Node
from goosenode.net.limits import NetLimits

from fakecore import FakeCore


def start(core=None, limits=None, **kw):
    core = core or FakeCore()
    kw.setdefault("public", True)
    kw.setdefault("start_sync", False)
    node = Node(core, core.params, limits=limits or NetLimits(), **kw)
    node.heard()
    node.start()
    return node


def connect(port, source="127.0.0.1", timeout=10):
    s = socket.socket()
    s.settimeout(timeout)
    s.bind((source, 0))
    s.connect(("127.0.0.1", port))
    return s


def request_bytes(method, path, body=None, headers=None, host=None, port=None, raw_body=None):
    h = {"Host": host or f"127.0.0.1:{port}"}
    data = b""
    if body is not None:
        data = json.dumps(body).encode()
    if raw_body is not None:
        data = raw_body
    if method == "POST":
        h["Content-Length"] = str(len(data))
    h.update(headers or {})
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items() if v is not None) + "\r\n"
    return head.encode() + data


_LEFT = weakref.WeakKeyDictionary()


LAST_ERR = [None]


def read_response(s, limit=20_000_000):
    """(status, headers dict, body bytes) of one answer, or None if the socket closed first."""
    buf = _LEFT.pop(s, b"")
    while b"\r\n\r\n" not in buf:
        try:
            d = s.recv(65536)
        except (socket.timeout, ConnectionError) as e:
            LAST_ERR[0] = repr(e)
            return None
        if not d:
            LAST_ERR[0] = 'eof'
            return None
        buf += d
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    hd = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hd[k.strip().lower()] = v.strip()
    n = int(hd.get("content-length", "0"))
    while len(rest) < n:
        try:
            d = s.recv(65536)
        except (socket.timeout, ConnectionError):
            break
        if not d:
            break
        rest += d
    if len(rest) > n:
        _LEFT[s] = rest[n:]
    return status, hd, rest[:n]


def call(port, method, path, body=None, headers=None, source="127.0.0.1", host=None, raw_body=None):
    """One request on a fresh connection. Returns (status, headers, parsed JSON or raw bytes)."""
    s = connect(port, source)
    try:
        s.sendall(request_bytes(method, path, body, headers, host, port, raw_body))
        r = read_response(s)
    finally:
        s.close()
    if r is None:
        return None
    st, hd, b = r
    try:
        return st, hd, json.loads(b)
    except ValueError:
        return st, hd, b


def wait_until(fn, seconds=10, step=0.05):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(step)
    return fn()
