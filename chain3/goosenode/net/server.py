"""The HTTP server: reads requests within bounds, routes, answers (INTERFACE §1, §6, §7).

One I/O thread owns every socket. It reads with non-blocking sockets, so a client that sends one
byte every few seconds costs nothing but a table entry and is cut off when the time of the stage
is over (the deadline is for the stage, not for each `recv`). It hands a complete request, with
its body, to one of a fixed number of worker threads. A worker builds the complete answer bytes
and gives them back; the I/O thread writes them with a deadline. So no worker is ever blocked by
a socket, and no lock is held while a socket is read or written.

Above CONN_MAX connections or CONN_PER_ADDR from one address, the I/O thread itself answers 503
and closes, with no worker and no job."""
import errno
import ipaddress
import json
import logging
import os
import queue
import re
import selectors
import socket
import threading
import traceback
from collections import deque

from .wire import Refused, parse_query

log = logging.getLogger("goosenode.net")

REASONS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 413: "Content Too Large",
           429: "Too Many Requests", 500: "Internal Server Error", 503: "Service Unavailable"}
_TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_VALUE_OK = re.compile(rb"[\x20-\x7e\t]*")
_CL = re.compile(rb"0|[1-9][0-9]{0,9}")
_METHOD = re.compile(rb"[A-Z]{1,8}")
_UNIQUE = (b"content-length", b"host", b"origin", b"x-goose-token", b"transfer-encoding", b"expect",
           b"content-type", b"connection")


def esc(text, limit=200):
    """Anything a peer sent, made safe for a log line: ASCII only, escapes, cut short."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("latin-1")
    s = str(text)[:limit].encode("ascii", "backslashreplace").decode("ascii")
    return "".join(c if " " <= c <= "~" else "\\x%02x" % ord(c) for c in s)


class Route:
    """`check(req)` (optional) runs after the head is read and before any byte of the body is
    read; it raises Refused. `big` marks calls whose answer can be megabytes."""
    __slots__ = ("method", "path", "max_body", "handler", "check", "cors", "name")

    def __init__(self, method, path, handler, max_body=0, check=None, cors=False):
        self.method, self.path, self.handler = method, path, handler
        self.max_body, self.check, self.cors = max_body, check, cors
        self.name = f"{method} {path}"


class Request:
    __slots__ = ("method", "path", "query", "headers", "body", "addr", "sock_addr", "route", "port")

    def __init__(self):
        self.body = b""

    def header(self, name):
        return self.headers.get(name.lower().encode("ascii"))


class Budget:
    """A count of bytes in flight, all together and for one address; taken without waiting."""

    def __init__(self, total, per_addr=None):
        self.total, self.per_addr = total, per_addr
        self.used = 0
        self.by_addr = {}
        self._lock = threading.Lock()

    def room(self, addr, n):
        with self._lock:
            return self.used + n <= self.total and (
                self.per_addr is None or self.by_addr.get(addr, 0) + n <= self.per_addr)

    def take(self, addr, n):
        with self._lock:
            if self.used + n > self.total or (
                    self.per_addr is not None and self.by_addr.get(addr, 0) + n > self.per_addr):
                return False
            self.used += n
            self.by_addr[addr] = self.by_addr.get(addr, 0) + n
            return True

    def give(self, addr, n):
        with self._lock:
            self.used -= n
            left = self.by_addr.get(addr, 0) - n
            if left > 0:
                self.by_addr[addr] = left
            else:
                self.by_addr.pop(addr, None)


def answer_bytes(status, obj, *, keep, cors=False):
    body = json.dumps(obj, separators=(",", ":")).encode("ascii")
    head = [f"HTTP/1.1 {status} {REASONS.get(status, 'Error')}",
            "Content-Type: application/json",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            f"Content-Length: {len(body)}",
            "Connection: keep-alive" if keep else "Connection: close"]
    if cors:
        head.append("Access-Control-Allow-Origin: *")
    return ("\r\n".join(head) + "\r\n\r\n").encode("ascii") + body


def error_obj(error, detail=""):
    return {"ok": False, "error": error, "detail": detail[:200]}


class Conn:
    __slots__ = ("sock", "fd", "ip", "state", "rbuf", "deadline", "req", "need", "wview", "keep",
                 "gen", "reserved", "answer_taken", "id", "last_end", "wanted_bytes", "linger_left",
                 "head_started")

    def __init__(self, sock, ip, now, cid):
        self.sock, self.fd, self.ip, self.id = sock, sock.fileno(), ip, cid
        self.state = "head"
        self.rbuf = bytearray()
        self.deadline = now
        self.req = None
        self.need = 0
        self.wview = None
        self.keep = False
        self.gen = 0
        self.reserved = 0
        self.answer_taken = 0
        self.last_end = None
        self.linger_left = 0
        self.head_started = None


class Server:
    def __init__(self, routes, ctx, limits, clock, guard, *, host="127.0.0.1", port=0, proxies=(),
                 on_fault=None):
        self.routes = {(r.method, r.path): r for r in routes}
        self.paths = {r.path for r in routes}
        self.ctx, self.lim, self.clock, self.guard = ctx, limits, clock, guard
        self.proxies = frozenset(proxies)
        self.on_fault = on_fault
        self.listener = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((host, port))
        self.listener.listen(128)
        self.listener.setblocking(False)
        self.port = self.listener.getsockname()[1]
        self.host = host
        self.sel = selectors.DefaultSelector()
        self.conns = {}                 # fd -> Conn
        self.per_ip = {}
        self.body_budget = Budget(limits.BODY_BUDGET)
        self.answer_budget = Budget(limits.ANSWER_BUDGET, limits.ANSWER_PER_ADDR)
        self.work = queue.SimpleQueue()
        self.done = deque()
        self._wr, self._ww = os.pipe()
        os.set_blocking(self._wr, False)
        os.set_blocking(self._ww, False)
        self._stop = False
        self._next_id = 0
        self.io = threading.Thread(target=self._loop, name="http-io", daemon=True)
        self.workers = [threading.Thread(target=self._worker, name=f"http-worker-{i}", daemon=True)
                        for i in range(limits.WORKERS)]
        self.stats = {"accepted": 0, "refused_busy": 0, "requests": 0, "cut": 0}
        self.stopped = threading.Event()

    def add_routes(self, routes):
        """More calls, before the server starts (pool mode adds /pool/)."""
        for r in routes:
            self.routes[(r.method, r.path)] = r
            self.paths.add(r.path)

    # ------------------------------------------------------------ life
    def start(self):
        self.sel.register(self.listener, selectors.EVENT_READ, "listen")
        self.sel.register(self._wr, selectors.EVENT_READ, "wake")
        for w in self.workers:
            w.start()
        self.io.start()

    def stop(self):
        """No new connections; running requests are answered; then everything is closed."""
        self._stop = True
        self._wake()
        self.io.join(15)
        for _ in self.workers:
            self.work.put(None)
        for w in self.workers:
            w.join(2)

    def _wake(self):
        try:
            os.write(self._ww, b"x")
        except (BlockingIOError, OSError):
            pass

    # ------------------------------------------------------------ the I/O thread
    def _loop(self):
        grace_until = None
        try:
            while True:
                if self._stop:
                    if grace_until is None:
                        grace_until = self.clock.mono() + 5.0
                        try:
                            self.sel.unregister(self.listener)
                        except (KeyError, ValueError):
                            pass
                        self.listener.close()
                        for c in list(self.conns.values()):
                            if c.state in ("head", "body", "linger") and not c.rbuf:
                                self._close(c)
                    busy = [c for c in self.conns.values() if c.state in ("work", "write")]
                    if not busy or self.clock.mono() > grace_until:
                        break
                for key, mask in self.sel.select(0.2):
                    tag = key.data
                    try:
                        if tag == "listen":
                            self._accept()
                        elif tag == "wake":
                            try:
                                os.read(self._wr, 4096)
                            except BlockingIOError:
                                pass
                        else:
                            c = tag
                            if c.fd not in self.conns or self.conns[c.fd] is not c:
                                continue
                            if mask & selectors.EVENT_READ:
                                self._readable(c)
                            if mask & selectors.EVENT_WRITE and c.fd in self.conns:
                                self._writable(c)
                    except Exception:
                        log.exception("a fault in the I/O loop")
                        if tag not in ("listen", "wake"):
                            self._close(tag)
                self._drain_done()
                self._expire()
        except BaseException:
            log.exception("the I/O thread stopped")
            if self.on_fault:
                self.on_fault(RuntimeError("io thread"))
        finally:
            for c in list(self.conns.values()):
                self._close(c)
            self.stopped.set()
            try:
                self.sel.close()
            except Exception:
                pass
            for fd in (self._wr, self._ww):
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _accept(self):
        for _ in range(64):
            try:
                s, addr = self.listener.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError as e:
                if e.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                    log.warning("accept: out of descriptors")
                return
            ip = addr[0]
            s.setblocking(False)
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            self.stats["accepted"] += 1
            if len(self.conns) >= self.lim.CONN_MAX or self.per_ip.get(ip, 0) >= self.lim.CONN_PER_ADDR:
                self.stats["refused_busy"] += 1
                try:
                    s.send(answer_bytes(503, error_obj("busy", "too many connections"), keep=False))
                except OSError:
                    pass
                s.close()
                continue
            if ip not in self.proxies and self.guard.is_banned(ip):
                try:
                    s.send(answer_bytes(403, error_obj("not_allowed", "refused"), keep=False))
                except OSError:
                    pass
                s.close()
                continue
            self._next_id += 1
            now = self.clock.mono()
            c = Conn(s, ip, now, self._next_id)
            c.deadline = now + self.lim.HEAD_SECONDS
            self.conns[c.fd] = c
            self.per_ip[ip] = self.per_ip.get(ip, 0) + 1
            self.sel.register(s, selectors.EVENT_READ, c)

    def _close(self, c):
        if self.conns.get(c.fd) is not c:
            return
        del self.conns[c.fd]
        try:
            self.sel.unregister(c.sock)
        except (KeyError, ValueError):
            pass
        try:
            c.sock.close()
        except OSError:
            pass
        n = self.per_ip.get(c.ip, 0) - 1
        if n > 0:
            self.per_ip[c.ip] = n
        else:
            self.per_ip.pop(c.ip, None)
        if c.reserved:
            self.body_budget.give(c.ip, c.reserved)
            c.reserved = 0
        if c.answer_taken:
            self.answer_budget.give(c.req.addr if c.req else c.ip, c.answer_taken)
            c.answer_taken = 0
        c.gen += 1
        c.state = "closed"

    def _expire(self):
        now = self.clock.mono()
        for c in list(self.conns.values()):
            if c.state == "work":
                if now > c.deadline:
                    self.stats["cut"] += 1
                    self._close(c)
            elif now > c.deadline:
                if c.state in ("head", "body", "write"):
                    self.stats["cut"] += 1
                self._close(c)

    # ------------------------------------------------------------ reading
    def _readable(self, c):
        try:
            data = c.sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._close(c)
            return
        if not data:
            self._close(c)
            return
        now = self.clock.mono()
        if c.state == "linger":
            c.linger_left -= len(data)
            if c.linger_left <= 0:
                self._close(c)
            return
        if c.state == "head":
            if not c.rbuf and c.head_started is None:
                c.head_started = now
                if c.last_end is not None:       # a kept connection: the head has 5 seconds from its first byte
                    c.deadline = now + self.lim.HEAD_SECONDS
            c.rbuf += data
            self._try_head(c)
        elif c.state == "body":
            c.rbuf += data
            self._try_body(c)

    def _fail(self, c, status, error, detail, keep=False):
        """Answer from the I/O thread (no worker, no job) and, unless `keep`, close after it."""
        self._send(c, answer_bytes(status, error_obj(error, detail), keep=keep), keep)

    def _try_head(self, c):
        lim = self.lim
        buf = c.rbuf
        end = buf.find(b"\r\n\r\n")
        nl = buf.find(b"\n")
        if (nl < 0 and len(buf) > lim.REQUEST_LINE_MAX) or nl > lim.REQUEST_LINE_MAX:
            return self._fail(c, 413, "too_large", "request line too long")
        if end < 0:
            if b"\n\n" in buf or b"\r\n\n" in buf or b"\n\r\n" in buf:
                return self._fail(c, 400, "bad_request", "bare line ending")
            if len(buf) > lim.REQUEST_LINE_MAX + lim.HEADER_LINES_MAX * (lim.HEADER_LINE_MAX + 2) + 4:
                return self._fail(c, 413, "too_large", "headers too long")
            return
        raw = bytes(buf[:end])
        del buf[:end + 4]
        c.head_started = None
        req = None
        try:
            req = self._parse_head(c, raw)
            keep = self._admit(c, req)
        except Refused as e:
            # a read that is refused (403, 404, 429) has no body to skip: the connection can stay
            stay = (req is not None and c.keep and req.method == "GET" and e.status in (403, 404, 429)
                    and b"content-length" not in req.headers and b"transfer-encoding" not in req.headers)
            return self._fail(c, e.status, e.error, e.detail, keep=stay)
        c.keep = keep
        c.req = req
        c.state = "body" if c.need else "ready"
        if c.need:
            if not self.body_budget.take(c.ip, c.need):
                return self._fail(c, 503, "busy", "too many bodies at once")
            c.reserved = c.need
            c.deadline = self.clock.mono() + lim.BODY_SECONDS
            self._try_body(c)
        else:
            self._dispatch(c)

    def _parse_head(self, c, raw):
        lim = self.lim
        lines = raw.split(b"\r\n")
        if len(lines) - 1 > lim.HEADER_LINES_MAX:
            raise Refused("too_large", "too many header lines", 413)
        if any(len(x) > lim.HEADER_LINE_MAX for x in lines):
            raise Refused("too_large", "a header line is too long", 413)
        if b"\n" in raw.replace(b"\r\n", b"") or b"\r" in raw.replace(b"\r\n", b""):
            raise Refused("bad_request", "bare line ending")
        parts = lines[0].split(b" ")
        if len(parts) != 3 or not _METHOD.fullmatch(parts[0]) or parts[2] not in (b"HTTP/1.1", b"HTTP/1.0"):
            raise Refused("bad_request", "request line")
        method, target, version = parts
        if not target.startswith(b"/") or not _VALUE_OK.fullmatch(target) or b"#" in target:
            raise Refused("bad_request", "target")
        headers = {}
        for ln in lines[1:]:
            name, colon, value = ln.partition(b":")
            if not colon or not _TOKEN.fullmatch(name):
                raise Refused("bad_request", "header line")
            value = value.strip(b" \t")
            if not _VALUE_OK.fullmatch(value):
                raise Refused("bad_request", "header value")
            name = name.lower()
            if name in headers:
                if name in _UNIQUE:
                    raise Refused("bad_request", "a header twice")
                headers[name] += b"," + value
            else:
                headers[name] = value
        req = Request()
        req.method = method.decode("ascii")
        path, _, qs = target.decode("ascii").partition("?")
        req.path, req.headers = path, headers
        req.query = parse_query(qs, lim.QUERY_MAX)
        req.sock_addr = c.ip
        req.port = self.port
        req.addr = c.ip
        req.route = None
        c.keep = version == b"HTTP/1.1" and headers.get(b"connection", b"").lower() != b"close"
        return req

    def _effective_addr(self, c, req):
        """The socket's address, or the last entry of X-Forwarded-For when the socket's address
        is a proxy the operator named, never otherwise."""
        if c.ip not in self.proxies:
            return c.ip
        xff = req.headers.get(b"x-forwarded-for")
        if not xff:
            return c.ip
        last = xff.decode("ascii").rsplit(",", 1)[-1].strip()
        try:
            return str(ipaddress.ip_address(last))
        except ValueError:
            raise Refused("bad_request", "X-Forwarded-For") from None

    def _admit(self, c, req):
        """Everything that is decided before one byte of the body is read. Returns keep-alive."""
        h = req.headers
        keep = c.keep
        if req.method not in ("GET", "POST"):
            raise Refused("bad_request", "method")
        req.addr = self._effective_addr(c, req)
        if self.guard.is_banned(req.addr):
            raise Refused("not_allowed", "this address is refused for a time", 403)
        kind = "pool" if req.path.startswith("/pool/") else req.method == "POST"
        if not self.guard.allow(req.addr, kind):
            raise Refused("too_many", "slow down", 429)
        route = self.routes.get((req.method, req.path))
        if route is None:
            if req.path in self.paths:
                raise Refused("bad_request", "method not allowed for this call")
            raise Refused("not_found", "no such call", 404)
        req.route = route
        if route.check is not None:
            route.check(req)                  # /local/: before the body is read
        if b"transfer-encoding" in h:
            raise Refused("bad_request", "Transfer-Encoding is not accepted")
        if b"expect" in h:
            raise Refused("bad_request", "Expect is not accepted")
        cl = h.get(b"content-length")
        if cl is not None and not _CL.fullmatch(cl):
            raise Refused("bad_request", "Content-Length")
        if req.method == "POST":
            if cl is None:
                raise Refused("bad_request", "Content-Length is required")
        elif cl is not None and cl != b"0":
            raise Refused("bad_request", "a GET has no body")
        n = int(cl) if cl is not None else 0
        if n > route.max_body:
            raise Refused("too_large", f"the body of this call is at most {route.max_body} bytes", 413)
        c.need = n
        self.stats["requests"] += 1
        return keep

    def _try_body(self, c):
        if len(c.rbuf) < c.need:
            return
        req = c.req
        req.body = bytes(c.rbuf[:c.need])
        del c.rbuf[:c.need]
        self.body_budget.give(c.ip, c.reserved)
        c.reserved = 0
        self._dispatch(c)

    # ------------------------------------------------------------ work
    def _dispatch(self, c):
        c.state = "work"
        c.need = 0
        c.deadline = self.clock.mono() + self.lim.HANDLER_SECONDS
        try:
            self.sel.unregister(c.sock)
        except (KeyError, ValueError):
            pass
        self.work.put((c, c.gen, c.req))

    def _worker(self):
        while True:
            item = self.work.get()
            if item is None:
                return
            c, gen, req = item
            try:
                status, obj = req.route.handler(self.ctx, req)
                data = answer_bytes(status, obj, keep=c.keep, cors=req.route.cors)
            except Refused as e:
                data = answer_bytes(e.status, error_obj(e.error, e.detail), keep=c.keep, cors=req.route.cors)
            except Exception as e:
                try:
                    if self.on_fault is not None and self.on_fault(e):
                        pass
                except Exception:
                    pass
                log.error("a fault in %s: %s", req.route.name, esc(traceback.format_exc(), 2000))
                data = answer_bytes(500, {"ok": False, "error": "fault"}, keep=c.keep)
            self.done.append((c, gen, data))
            self._wake()

    def room(self, addr, n):
        """Whether an answer of `n` bytes for `addr` would fit the budget (a handler asks before
        it builds a big one)."""
        return self.answer_budget.room(addr, n)

    def _drain_done(self):
        while self.done:
            c, gen, data = self.done.popleft()
            if c.gen != gen or c.state != "work":
                continue
            taken = self.answer_budget.take(c.req.addr, len(data))
            if not taken:
                data = answer_bytes(503, error_obj("busy", "too many answers waiting"), keep=c.keep)
                taken = self.answer_budget.take(c.req.addr, len(data))
            c.answer_taken = len(data) if taken else 0        # nothing is given back that was not taken
            self._send(c, data, c.keep)

    # ------------------------------------------------------------ writing
    def _send(self, c, data, keep):
        c.keep = keep
        c.wview = memoryview(data)
        c.state = "write"
        c.deadline = self.clock.mono() + self.lim.WRITE_SECONDS
        try:
            self.sel.unregister(c.sock)
        except (KeyError, ValueError):
            pass
        if not self._flush(c):
            return
        if c.fd in self.conns and c.state == "write":
            self.sel.register(c.sock, selectors.EVENT_WRITE, c)

    def _flush(self, c):
        """Write what the socket takes. Returns False if the connection is finished with."""
        try:
            while c.wview is not None and len(c.wview):
                n = c.sock.send(c.wview[:262144])
                c.wview = c.wview[n:]
        except (BlockingIOError, InterruptedError):
            return True
        except OSError:
            self._close(c)
            return False
        c.wview = None
        self._after_write(c)
        return c.fd in self.conns and self.conns.get(c.fd) is c and c.state == "write"

    def _writable(self, c):
        if c.state != "write":
            return
        if self._flush(c):
            return

    def _after_write(self, c):
        if c.answer_taken:
            self.answer_budget.give(c.req.addr, c.answer_taken)
            c.answer_taken = 0
        now = self.clock.mono()
        try:
            self.sel.unregister(c.sock)
        except (KeyError, ValueError):
            pass
        if c.reserved:
            self.body_budget.give(c.ip, c.reserved)
            c.reserved = 0
        if not c.keep:
            # let the client read the answer: stop sending, discard what it still sends for a moment
            try:
                c.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            c.state = "linger"
            c.linger_left = 1_500_000
            c.deadline = now + 2.0
            self.sel.register(c.sock, selectors.EVENT_READ, c)
            c.rbuf.clear()
            return
        c.state = "head"
        c.req = None
        c.need = 0
        c.last_end = now
        c.head_started = None
        c.deadline = now + self.lim.IDLE_SECONDS
        self.sel.register(c.sock, selectors.EVENT_READ, c)
        if c.rbuf:
            c.head_started = now
            c.deadline = now + self.lim.HEAD_SECONDS
            self._try_head(c)
