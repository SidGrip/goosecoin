"""Smoke run of fetcher A: the test node, the Kessler stand-in and three instances of fetcher A.

    python3 -m fetchers.a.smoke            # from the repository root; takes about two real minutes

Ports 17100-17399 only. Scale 60: one virtual minute is one real second."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

from . import core as C  # also puts chain3 on sys.path

from goose3 import crypto, get_params
from goose3.chain import Wallet
from goose3.params import ORACLE_SECRETS
from goose3.records import sign_request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NODE_P, KESS_P, BASE_P = 17200, 17300, 17101
GENESIS = 1800000000
SCALE = 60.0
OV = {"REBIND_BLOCKS": 240}


def call(url, obj=None, headers=None, timeout=30):
    req = urllib.request.Request(url, data=None if obj is None else json.dumps(obj).encode(),
                                 headers=dict(headers or {}, **({"Content-Type": "application/json"} if obj is not None else {})),
                                 method="GET" if obj is None else "POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def main():
    work = tempfile.mkdtemp(prefix="smoke-a-", dir=os.environ.get("SMOKE_DIR"))
    r0 = time.time()
    clock = {"v0": GENESIS + 300, "r0": r0, "scale": SCALE, "skew": 0.0}
    p = get_params("goosecoin-3-test", genesis_time=GENESIS, **OV)
    pks = sorted(crypto.wallet_keys(s)[0] for s in ORACLE_SECRETS)
    secret_at = {pks.index(crypto.wallet_keys(s)[0]): s for s in ORACLE_SECRETS}
    procs = []

    def spawn(args, conf, name):
        path = os.path.join(work, name + ".json")
        json.dump(conf, open(path, "w"))
        log = open(os.path.join(work, name + ".out"), "w")
        procs.append(subprocess.Popen([sys.executable] + args + [path], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT))

    ok = False
    try:
        spawn(["fetchers/testnet/node.py"], {"listen": "127.0.0.1:%d" % NODE_P, "net": "goosecoin-3-test",
              "genesis_time": GENESIS, "params_overrides": OV, "clock": clock,
              "log": os.path.join(work, "node.log")}, "node")
        spawn(["fetchers/testnet/kessler.py"], {"listen": "127.0.0.1:%d" % KESS_P, "clock": clock}, "kessler")
        for i in range(3):
            conf = {"position": i, "trust_sender_header": True, "secret_hex": secret_at[i].hex(), "listen": "127.0.0.1:%d" % (BASE_P + i),
                    "peers": {str(j): "http://127.0.0.1:%d" % (BASE_P + j) for j in range(3) if j != i},
                    "node": "http://127.0.0.1:%d" % NODE_P, "view": "a",
                    "kessler": "http://127.0.0.1:%d" % KESS_P, "data_dir": os.path.join(work, "f%d" % i),
                    "net": "goosecoin-3-test", "genesis_time": GENESIS, "params_overrides": OV, "clock": clock}
            spawn(["-m", "fetchers.a"], conf, "f%d" % i)
        time.sleep(2)
        node, kess = "http://127.0.0.1:%d" % NODE_P, "http://127.0.0.1:%d" % KESS_P
        print("work dir", work)
        # wait until a block at 60 is 6 below the tip
        while call(node + "/tip")["height"] < 67:
            time.sleep(1)
        now = int(call(node + "/tip")["time"])
        wallets = [Wallet.from_int(2001 + i) for i in range(5)]
        ids = [11, 12, 13, 14, 15]
        users = []
        for uid, w, tm in zip(ids, wallets, (79, 79, 5, 0, 79)):
            nm = "name%d [%s]" % (uid, C.code_of(w.addr)) if uid != 15 else "no code here"
            users.append({"id": uid, "name": nm, "total_credit": "%d.%03d9" % (1000 * uid, uid), "teamid": tm})
        users.append({"id": 99, "name": "bystander", "total_credit": "5.5", "teamid": 79})
        call(kess + "/ctl/publish", {"update_time": now, "tables_lm": now, "users": users, "user_lm": now + 1})
        print("published export", now)
        # wait for the fetchers to accept the files
        while True:
            st = [call("http://127.0.0.1:%d/status" % (BASE_P + i)) for i in range(3)]
            if all(s["newest_export"] == now for s in st):
                break
            time.sleep(1)
        tip = call(node + "/tip")["height"]
        for k, (uid, w) in enumerate(zip(ids, wallets)):
            raw = sign_request(p, uid, w.addr, tip, w.pk, w.sk).encode().hex()
            targets = range(3) if k < 3 else [k - 3]
            for i in targets:
                r = call("http://127.0.0.1:%d/submit" % (BASE_P + i), {"type": "request", "hex": raw},
                         headers={"X-Goose-Sender": "10.0.0.%d" % (k + 1)})
                print("submit user", uid, "to", i, r)
        deadline = time.time() + 150
        inc = []
        while time.time() < deadline:
            inc = call(node + "/included")["included"]
            if inc:
                break
            time.sleep(1)
        print("included:", json.dumps(inc)[:1200])
        try:
            print("users:", json.dumps(call(node + "/state/users"))[:800])
        except Exception as e:      # the test node's /state/users cannot print the flat bookings (not ours)
            print("GET /state/users failed:", e)
        want_confirms = [(11, 0), (12, 0), (13, 0), (14, 0)]
        if inc:
            got = [(u, w) for u, a, w in inc[0]["confirms"]]
            got_e = [u for u, m, t in inc[0]["entries"]]
            print("confirms", got, "entries", got_e)
            ok = got == want_confirms and got_e == [11, 12, 13, 14]
        print("RESULT", "OK" if ok else "FAILED")
    finally:
        for pr in procs:
            pr.terminate()
        for pr in procs:
            try:
                pr.wait(5)
            except Exception:
                pr.kill()
        if ok and not os.environ.get("SMOKE_KEEP"):
            shutil.rmtree(work, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
