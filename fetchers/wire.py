"""What the three fetchers share on the network side (PROTOCOL.md section 3a). Nothing here builds or
checks a snapshot: the bytes of 08 sections 9 and 10 stay each program's own code.

- Signed peer messages: every POST to /oracle/* carries X-Goose-From (the sender's position) and
  X-Goose-Wire, an ML-DSA-44 signature by the sender's oracle key over the route, both positions and the
  body. A message whose signature does not check against the key at that position of the oracle list
  in force is refused and changes nothing.
- Limits: request bodies, downloads and the unpacked user file have a size cap, and the threaded
  servers have a cap on threads and a timeout on every read.
- The sender of a wallet record: the socket's address, or the address the hosting platform's proxy
  puts in a set header. X-Goose-Sender is read only when the test harness turns it on.
"""
import hashlib
import ipaddress
import json
import logging
import os
import sys
import threading
import zlib
from http.server import ThreadingHTTPServer

MAX_SUBMIT_BODY = 64 * 1024              # one record of 08 10.1/10.2 as hex in JSON is a few kB
MAX_ORACLE_BODY = 8 * 1024 * 1024        # a proposal with the records behind its confirms
MAX_TABLES_FILE = 4 * 1024 * 1024
MAX_USER_GZ = 64 * 1024 * 1024
MAX_USER_FILE = 256 * 1024 * 1024        # the real unpacked user file is a few hundred kB
MAX_NODE_ANSWER = 64 * 1024 * 1024     # up to 100 blocks from the fetcher's own node
MAX_THREADS = 128
READ_TIMEOUT = 15                        # seconds a connection may sit between reads

ORACLE_ROUTES = ("/oracle/proposal", "/oracle/answer", "/oracle/signature", "/oracle/snapshot",
                 "/oracle/records")


class TooLarge(ValueError):
    pass


# ------------------------------------------------------------------------------- signed peer messages

def canon(obj):
    """The bytes a wire signature covers: the JSON body with sorted keys and no spaces, so that a relay
    that parses and re-encodes the body leaves the signature valid."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def ctx(params):
    """Not a chain context: the node never sees these signatures."""
    return params.NET_ID.encode("ascii") + b"/fetcher-wire"


def message(params, frm, to, path, obj):
    if not (0 <= frm < 256 and 0 <= to < 256):
        raise ValueError("position out of range")
    return (params.CHAIN_ID + b"fetcher-wire" + bytes([frm, to]) + path.encode("ascii") + b"\n"
            + hashlib.sha3_256(canon(obj)).digest())


def sign_headers(params, sk, frm, to, path, obj):
    from goose3 import crypto
    sig = crypto.sign(sk, message(params, frm, to, path, obj), ctx(params), rnd=os.urandom(32))
    return {"X-Goose-From": str(frm), "X-Goose-Wire": sig.hex()}


def verified_sender(params, keys, own, path, obj, frm_text, sig_text):
    """The position of the oracle that signed this message, or None. keys is the oracle list in force
    as the receiver sees it; own is the receiver's position."""
    from goose3 import crypto
    try:
        frm = int(frm_text)
        sig = bytes.fromhex(sig_text)
    except (TypeError, ValueError):
        return None
    if not (0 <= frm < len(keys)) or frm == own or not (0 <= own < 256):
        return None
    try:
        msg = message(params, frm, own, path, obj)
    except (ValueError, TypeError):
        return None
    return frm if crypto.verify(keys[frm], msg, ctx(params), sig) else None


# ------------------------------------------------------------------------------- limits

def body_limit(path):
    return MAX_ORACLE_BODY if path.startswith("/oracle/") else MAX_SUBMIT_BODY


def content_length(text, limit):
    """The declared body length, or TooLarge / ValueError when it is missing the mark."""
    n = int(text or 0)
    if n < 0:
        raise ValueError("negative Content-Length")
    if n > limit:
        raise TooLarge("body over %d bytes" % limit)
    return n


def read_capped(f, limit):
    """Reads a whole response from a file-like object, refusing more than limit bytes."""
    data = f.read(limit + 1)
    if len(data) > limit:
        raise TooLarge("response over %d bytes" % limit)
    return data


def gunzip(data, limit=MAX_USER_FILE):
    """gzip.decompress with a cap on what comes out. Every member is read, as gzip.decompress does,
    and zero bytes between or after members are skipped. Any fault is a ValueError."""
    out = bytearray()
    buf = data
    while buf:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out += d.decompress(buf, limit + 1 - len(out))
        except zlib.error as e:
            raise ValueError("not gzip: %s" % e)
        if len(out) > limit or d.unconsumed_tail:
            raise TooLarge("unpacked file over %d bytes" % limit)
        if not d.eof:
            raise ValueError("gzip data ends early")
        buf = d.unused_data.lstrip(b"\x00")
    return bytes(out)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """A ThreadingHTTPServer with at most max_threads connections at once; one more is closed at once."""
    daemon_threads = True
    max_threads = MAX_THREADS

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._slots = threading.BoundedSemaphore(self.max_threads)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        """A client that hangs up mid-reply is routine: one debug line, no stack trace. Anything else is unchanged."""
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            logging.getLogger("goose.fetcher").debug("client %s hung up: %s", client_address[0], type(exc).__name__)
            return
        super().handle_error(request, client_address)


# ------------------------------------------------------------------------------- the sender of a record

def _ip(text):
    try:
        return str(ipaddress.ip_address(text.strip()))
    except (AttributeError, ValueError):
        return None


def client_address(conf, header, peer):
    """08 10.3 Limits: the address a wallet record came from. header(name) reads a request header.
    conf["trust_sender_header"] (test harness only) lets X-Goose-Sender name the address;
    conf["client_ip_header"] names the header the hosting platform's proxy sets (Railway: X-Real-IP;
    for X-Forwarded-For the right-most entry, the one the proxy added, is used). Anything that is not an
    IP address is ignored, so a caller can never pick a label such as oracle:1."""
    if conf.get("trust_sender_header"):
        v = _ip(header("X-Goose-Sender") or "")
        if v:
            return v
    name = conf.get("client_ip_header")
    if name:
        raw = header(name) or ""
        v = _ip(raw.split(",")[-1])
        if v:
            return v
    return _ip(peer or "") or "unknown"
