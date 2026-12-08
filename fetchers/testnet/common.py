"""Small helpers shared by the test network programs (not by the fetchers)."""
import json, os, sys, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "chain3"))


class Clock:
    """Virtual time (PROTOCOL.md §2): now = v0 + (real - r0) * scale + skew."""

    def __init__(self, v0, r0, scale, skew=0.0):
        self.v0, self.r0, self.scale, self.skew = v0, r0, scale, skew

    @classmethod
    def from_conf(cls, c):
        return cls(c["v0"], c["r0"], c["scale"], c.get("skew", 0.0))

    def now(self):
        return self.v0 + (time.time() - self.r0) * self.scale + self.skew

    def real_for(self, vseconds):
        return vseconds / self.scale


def make_params(conf):
    from goose3 import get_params
    ov = dict(conf.get("params_overrides", {}))
    return get_params(conf.get("net", "goosecoin-3-test"), genesis_time=conf["genesis_time"], **ov)


class JsonHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    routes_get = {}
    routes_post = {}

    def log_message(self, *a):
        pass

    def _send(self, code, obj, ctype="application/json", headers=None):
        body = obj if isinstance(obj, (bytes, bytearray)) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _dispatch(self, routes):
        path, _, q = self.path.partition("?")
        query = dict(p.split("=", 1) for p in q.split("&") if "=" in p)
        for prefix, fn in routes.items():
            if path == prefix or (prefix.endswith("/") and path.startswith(prefix)):
                try:
                    return fn(self, path[len(prefix):] if prefix.endswith("/") else "", query)
                except Exception as e:  # report, do not die
                    import traceback
                    traceback.print_exc()
                    return self._send(500, {"error": repr(e)})
        self._send(404, {"error": "no route " + path})

    def do_GET(self):
        self._dispatch(self.routes_get)

    def do_HEAD(self):
        self._dispatch(self.routes_get)

    def do_POST(self):
        self._dispatch(self.routes_post)


def serve(handler_cls, host, port):
    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((host, port), handler_cls)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv
