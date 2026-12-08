"""Fake servers for H-10: they answer as a hostile or broken peer would. Raw sockets, one
thread per connection (a test tool, not the node)."""
import json
import socket
import threading


class FakeServer:
    """`handler(conn, head_bytes, body_bytes)` writes whatever it likes to the connection."""

    def __init__(self, handler):
        self.handler = handler
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.stop = threading.Event()
        self.connections = 0
        self.sent = 0
        self.threads = []
        self.t = threading.Thread(target=self._accept, daemon=True)
        self.t.start()

    def _accept(self):
        self.sock.settimeout(0.2)
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            t = threading.Thread(target=self._one, args=(c,), daemon=True)
            self.threads.append(t)
            t.start()

    def _one(self, c):
        try:
            c.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d:
                    return
                buf += d
            head, _, rest = buf.partition(b"\r\n\r\n")
            n = 0
            for ln in head.split(b"\r\n")[1:]:
                if ln.lower().startswith(b"content-length:"):
                    n = int(ln.split(b":")[1])
            while len(rest) < n:
                rest += c.recv(65536)
            self.handler(self, c, head, rest[:n])
        except (OSError, ValueError):
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def send(self, c, data):
        c.sendall(data)
        self.sent += len(data)

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        for t in self.threads:
            t.join(2)


def http(status, obj, extra=""):
    b = json.dumps(obj).encode()
    return (f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len(b)}\r\n{extra}"
            f"Connection: close\r\n\r\n").encode() + b


def target_of(head):
    return head.split(b"\r\n")[0].split(b" ")[1].decode()


class ScriptedPeer(FakeServer):
    """Answers by path from a dict {path (without query): fn(query_string, body_obj) -> (status, obj)}."""

    def __init__(self, script):
        self.script = script
        self.log = []
        super().__init__(self._handle)

    def _handle(self, srv, c, head, body):
        t = target_of(head)
        path, _, qs = t.partition("?")
        self.log.append(t)
        fn = self.script.get(path)
        if fn is None:
            c.sendall(http(404, {"ok": False, "error": "not_found"}))
            return
        status, obj = fn(qs, json.loads(body) if body else None)
        c.sendall(http(status, obj))
