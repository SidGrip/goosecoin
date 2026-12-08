"""The fetchers' node calls (fetchers/PROTOCOL.md §4) answered from a Rust goosenode of the public
test network: GET /tip, /block/H, /blocks; POST /snapshot. A small local bridge, so the three test
fetchers run unchanged against the real test chain. Not a chain rule; nothing here is trusted: the
fetchers apply every block themselves with the reviewed library.

    python3 rustnode.py LISTEN_PORT NODE_URL [SNAPSHOT_URL ...]

NODE_URL is the node the blocks come from; a finished snapshot goes to every SNAPSHOT_URL (default:
NODE_URL) at /p2p/snapshot."""

import json
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NODE = ""
SNAP_TO = []
MAX_BLOCKS = 50


def call(url, body=None, timeout=20):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json",
                                                          "User-Agent": "goosecoin-fetcher-bridge"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(1 << 24))


def block_at(h):
    b = call("%s/api/block?height=%d" % (NODE, h))
    hdr = bytes.fromhex(b["header"])
    # the header's prev is bytes 10..42 (01 §5: version u16, height u64, prev bytes[32], ...)
    return {"height": int(b["height"]), "id": b["id"], "prev": hdr[10:42].hex(), "hex": b["block"]}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path, _, qs = self.path.partition("?")
        q = dict(x.split("=", 1) for x in qs.split("&") if "=" in x)
        try:
            if path == "/tip":
                st = call(NODE + "/api/status")
                return self.send(200, {"height": int(st["height"]), "id": st["tip"], "time": int(st["time"])})
            if path.startswith("/block/"):
                h = int(path[len("/block/"):])
                if h < 1:
                    return self.send(404, {"error": "no block at that height"})
                return self.send(200, block_at(h))
            if path == "/blocks":
                tip = int(call(NODE + "/api/status")["height"])
                a = max(1, int(q.get("from", 1)))
                b = min(tip, a + min(int(q.get("max", MAX_BLOCKS)), MAX_BLOCKS) - 1)
                return self.send(200, {"blocks": [block_at(h) for h in range(a, b + 1)]})
        except urllib.error.HTTPError as e:
            return self.send(404 if e.code == 404 else 502, {"error": "node: %d" % e.code})
        except Exception as e:
            return self.send(502, {"error": "node: %s" % type(e).__name__})
        self.send(404, {"error": "no route"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(n, 1 << 22))
        if self.path.split("?")[0] != "/snapshot":
            return self.send(404, {"error": "no route"})
        try:
            hexs = json.loads(raw)["hex"]
            bytes.fromhex(hexs)
        except Exception:
            return self.send(400, {"error": "bad body"})
        out = []
        for u in SNAP_TO:
            try:
                a = call(u + "/p2p/snapshot", {"snapshot": hexs}); out.append(("%s %s" % (a.get("status", "?"), a.get("code", ""))).strip())
            except urllib.error.HTTPError as e:
                out.append("refused %d: %s" % (e.code, e.read(300).decode("utf-8", "replace")))
            except Exception as e:
                out.append(type(e).__name__)
        print(json.dumps({"ev": "snapshot_to_node", "answers": out}), flush=True)
        self.send(200, {"result": "waiting", "answers": out})


if __name__ == "__main__":
    port, NODE = int(sys.argv[1]), sys.argv[2].rstrip("/")
    SNAP_TO = [u.rstrip("/") for u in sys.argv[3:]] or [NODE]
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
