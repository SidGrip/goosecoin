"""Requests the node makes to its peers (INTERFACE §2, "Requests a node makes").

One function, `fetch`. It follows no redirect, reads no proxy from the environment, checks
certificates for `https`, bounds the bytes it reads and the time of every stage, and connects to
the address it has itself resolved and checked (so that a name that answers differently the
second time gains nothing). Everything that goes wrong is a `PeerError` with a short kind."""
import ipaddress
import json
import socket
import ssl
import time

from . import wire


class PeerError(Exception):
    """kind: connect, timeout, too_large, bad_answer, redirect, private, status, refused"""

    def __init__(self, kind, detail=""):
        super().__init__(f"{kind}: {detail}")
        self.kind, self.detail = kind, detail


def is_public(ip):
    """Not loopback, private, link-local, multicast, reserved or unspecified (INTERFACE §2)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    return a.is_global and not a.is_multicast


def resolve(host, port, public_only):
    """Resolve once; return the address to connect to (checked when `public_only`)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise PeerError("connect", "the name does not resolve") from None
    for fam, _, _, _, sa in infos:
        if fam not in (socket.AF_INET, socket.AF_INET6):
            continue
        if public_only and not is_public(sa[0]):
            continue
        return fam, sa
    raise PeerError("private" if infos else "connect", "no usable address")


_ssl_ctx = None


def _tls():
    global _ssl_ctx
    if _ssl_ctx is None:
        c = ssl.create_default_context()
        c.check_hostname = True
        c.verify_mode = ssl.CERT_REQUIRED
        _ssl_ctx = c
    return _ssl_ctx


class _Reader:
    """Bytes from a socket, each stage with its own end time and one bound on the total."""

    def __init__(self, sock, limit, total_end):
        self.s, self.limit, self.total_end = sock, limit, total_end
        self.buf = bytearray()
        self.read = 0

    def more(self, stage_end):
        end = min(stage_end, self.total_end)
        left = end - time.monotonic()
        if left <= 0:
            raise PeerError("timeout", "too slow")
        self.s.settimeout(left)
        try:
            d = self.s.recv(65536)
        except (socket.timeout, TimeoutError):
            raise PeerError("timeout", "too slow") from None
        except (ssl.SSLError, OSError) as e:
            if isinstance(e, ssl.SSLError) and "timed out" in str(e):
                raise PeerError("timeout", "too slow") from None
            raise PeerError("connect", "read failed") from None
        if not d:
            return False
        self.read += len(d)
        if self.read > self.limit:
            raise PeerError("too_large", "the answer is larger than its bound")
        self.buf += d
        return True


def fetch(scheme, host, port, method, target, obj, *, max_bytes, public_only, limits, head_cap=65536):
    """One request, one answer. `obj` is the JSON body of a POST (or None). Returns
    (HTTP status, answer as a dict, the address connected to). `max_bytes` bounds everything read, headers included."""
    t0 = time.monotonic()
    total_end = t0 + limits.CLIENT_TOTAL_SECONDS
    fam, sa = resolve(host, port, public_only)
    sock = None
    try:
        sock = socket.socket(fam, socket.SOCK_STREAM)
        sock.settimeout(limits.CLIENT_HEAD_SECONDS)
        try:
            sock.connect(sa)
        except (socket.timeout, TimeoutError):
            raise PeerError("timeout", "connect") from None
        except OSError:
            raise PeerError("connect", "refused or unreachable") from None
        if scheme == "https":
            try:
                sock = _tls().wrap_socket(sock, server_hostname=host)
            except (ssl.SSLError, OSError, ssl.CertificateError) as e:
                raise PeerError("connect", "TLS: " + type(e).__name__) from None
        body = b"" if obj is None else json.dumps(obj, separators=(",", ":")).encode("ascii")
        hostline = host if (":" not in host) else f"[{host}]"
        if (scheme, port) not in (("http", 80), ("https", 443)):
            hostline += f":{port}"
        req = [f"{method} {target} HTTP/1.1", f"Host: {hostline}", "Accept: application/json",
               "Connection: close", "User-Agent: goosenode"]
        if method == "POST":
            req += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
        data = ("\r\n".join(req) + "\r\n\r\n").encode("ascii") + body
        sock.settimeout(max(0.1, min(limits.CLIENT_BODY_SECONDS, total_end - time.monotonic())))
        try:
            sock.sendall(data)
        except (socket.timeout, TimeoutError):
            raise PeerError("timeout", "send") from None
        except OSError:
            raise PeerError("connect", "send failed") from None
        r = _Reader(sock, max_bytes + head_cap, total_end)
        head_end = time.monotonic() + limits.CLIENT_HEAD_SECONDS
        while True:
            i = r.buf.find(b"\r\n\r\n")
            if i >= 0:
                break
            if len(r.buf) > head_cap:
                raise PeerError("bad_answer", "headers too long")
            if not r.more(head_end):
                raise PeerError("bad_answer", "closed before the headers ended")
        status, headers = _parse_head(bytes(r.buf[:i]))
        del r.buf[:i + 4]
        if 300 <= status < 400:
            raise PeerError("redirect", f"status {status}")
        if status < 200 or status >= 600 or status == 204 or 100 <= status < 200:
            raise PeerError("bad_answer", f"status {status}")
        body_end = time.monotonic() + limits.CLIENT_BODY_SECONDS
        raw = _read_body(r, headers, max_bytes, body_end)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    try:
        out = wire.parse_object(raw, 4) if raw else _empty()
    except wire.Refused:
        raise PeerError("bad_answer", "not a JSON object") from None
    return status, out, sa[0]


def _parse_head(raw):
    lines = raw.split(b"\r\n")
    if len(lines) > 100:
        raise PeerError("bad_answer", "too many headers")
    first = lines[0].split(b" ", 2)
    if len(first) < 2 or first[0] not in (b"HTTP/1.1", b"HTTP/1.0") or not first[1].isdigit() or len(first[1]) != 3:
        raise PeerError("bad_answer", "status line")
    headers = {}
    for ln in lines[1:]:
        n, c, v = ln.partition(b":")
        if not c or len(ln) > 8192:
            raise PeerError("bad_answer", "header line")
        n = n.strip().lower()
        if n in headers and n in (b"content-length", b"transfer-encoding"):
            raise PeerError("bad_answer", "header twice")
        headers[n] = v.strip()
    return int(first[1]), headers


def _read_body(r, headers, max_bytes, end):
    te = headers.get(b"transfer-encoding")
    cl = headers.get(b"content-length")
    if te is not None:
        if te.lower() != b"chunked" or cl is not None:
            raise PeerError("bad_answer", "transfer coding")
        return _read_chunked(r, max_bytes, end)
    if cl is not None:
        if not cl.isdigit() or len(cl) > 10:
            raise PeerError("bad_answer", "Content-Length")
        n = int(cl)
        if n > max_bytes:
            raise PeerError("too_large", "Content-Length above the bound")
        while len(r.buf) < n:
            if not r.more(end):
                raise PeerError("bad_answer", "closed before the body ended")
        return bytes(r.buf[:n])
    while True:                                    # until the peer closes, within the bound
        if len(r.buf) > max_bytes:
            raise PeerError("too_large", "the answer is larger than its bound")
        if not r.more(end):
            return bytes(r.buf)


def _read_chunked(r, max_bytes, end):
    out = bytearray()
    while True:
        while b"\r\n" not in r.buf:
            if len(r.buf) > 64 or not r.more(end):
                raise PeerError("bad_answer", "chunk size")
        i = r.buf.find(b"\r\n")
        size_text = bytes(r.buf[:i]).split(b";")[0].strip()
        del r.buf[:i + 2]
        try:
            size = int(size_text, 16) if size_text and len(size_text) <= 8 else -1
        except ValueError:
            size = -1
        if size < 0:
            raise PeerError("bad_answer", "chunk size")
        if size == 0:
            return bytes(out)
        if len(out) + size > max_bytes:
            raise PeerError("too_large", "the answer is larger than its bound")
        while len(r.buf) < size + 2:
            if not r.more(end):
                raise PeerError("bad_answer", "closed inside a chunk")
        out += r.buf[:size]
        del r.buf[:size + 2]


def _empty():
    raise wire.Refused("bad_request", "empty answer")
