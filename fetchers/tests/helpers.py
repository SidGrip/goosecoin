"""Shared pieces of the fetcher network tests."""
import json
import os
import socket
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for p in (ROOT, os.path.join(ROOT, "chain3"), os.path.join(ROOT, "fetchers", "testnet")):
    if p not in sys.path:
        sys.path.insert(0, p)

from goose3 import crypto, get_params  # noqa: E402
from goose3.params import ORACLE_SECRETS  # noqa: E402

GENESIS = 1800000000
PARAMS = get_params("goosecoin-3-test", genesis_time=GENESIS)
KEYS = [crypto.wallet_keys(s) for s in ORACLE_SECRETS]       # (pk, sk) at positions 0, 1, 2
PKS = [k[0] for k in KEYS]


def conf(tmp, position=0, **kw):
    now = time.time()
    c = {"position": position, "secret_hex": ORACLE_SECRETS[position].hex(), "listen": "127.0.0.1:0",
         "peers": {str(j): "http://127.0.0.1:9/to/%d" % j for j in range(3) if j != position},
         "node": "http://127.0.0.1:9", "view": "t", "kessler": "http://127.0.0.1:9",
         "data_dir": str(tmp), "net": "goosecoin-3-test", "genesis_time": GENESIS, "params_overrides": {},
         "clock": {"v0": GENESIS + 60, "r0": now, "scale": 1.0, "skew": 0.0}}
    c.update(kw)
    return c


def raw_post(port, path, body, headers=None, length=None):
    """(status, body) of one POST, or (None, b"") when the server closed the connection."""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        h = {"Host": "x", "Content-Type": "application/json", "Connection": "close",
             "Content-Length": str(len(body) if length is None else length)}
        h.update(headers or {})
        s.sendall(("POST %s HTTP/1.1\r\n" % path + "".join("%s: %s\r\n" % kv for kv in h.items()) + "\r\n").encode()
                  + body)
        data = b""
        while True:
            try:
                chunk = s.recv(65536)
            except (ConnectionResetError, socket.timeout):
                break
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    if not data:
        return None, b""
    head, _, rest = data.partition(b"\r\n\r\n")
    return int(head.split()[1]), rest


def body(obj):
    return json.dumps(obj).encode()
