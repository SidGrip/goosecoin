"""Smoke run of fetcher C: the test node, the Kessler stand-in, three fetchers of this program (positions 0, 1, 2,
peers pointing straight at each other), a few signed requests. Checks that a snapshot with the expected confirms and
entries reaches the chain.

    python3 fetchers/c/smoke.py [--two]        # from the repository root; takes a few real minutes

Ports 19200 to 19299 are used. --two also publishes a second export and checks the second snapshot.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "chain3"))

from goose3 import crypto, get_params, records  # noqa: E402
from goose3.chain import Wallet  # noqa: E402
from goose3.params import ORACLE_SECRETS  # noqa: E402

from fetchers.c.xmlread import code_of  # noqa: E402

GENESIS = 1800000000
SCALE = 60.0
NODE, KESSLER, BASE = 19200, 19201, 19210


def call(url, obj=None, headers=None, timeout=20):
    data = None if obj is None else json.dumps(obj).encode()
    req = urllib.request.Request(url, data=data, headers=dict(headers or {}))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def main():
    two = "--two" in sys.argv
    tmp = tempfile.mkdtemp(prefix="smoke-c-")
    r0 = time.time()
    clock = {"v0": GENESIS + 60, "r0": r0, "scale": SCALE, "skew": 0.0}
    ov = {"REBIND_BLOCKS": 240}
    params = get_params("goosecoin-3-test", genesis_time=GENESIS, **ov)
    procs = []

    def start(args, name):
        f = open(os.path.join(tmp, name + ".log"), "w")
        p = subprocess.Popen([sys.executable] + args, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT)
        procs.append(p)
        return p

    ok = False
    try:
        json.dump({"listen": "127.0.0.1:%d" % NODE, "clock": clock, "genesis_time": GENESIS, "params_overrides": ov,
                   "net": "goosecoin-3-test", "log": os.path.join(tmp, "node.jsonl")}, open(tmp + "/node.json", "w"))
        json.dump({"listen": "127.0.0.1:%d" % KESSLER}, open(tmp + "/kessler.json", "w"))
        start(["fetchers/testnet/node.py", tmp + "/node.json"], "node")
        start(["fetchers/testnet/kessler.py", tmp + "/kessler.json"], "kessler")
        # the three oracle secrets, by position in the oracle list
        by_pos = {}
        for s in ORACLE_SECRETS:
            by_pos[params.ORACLE_KEYS.index(crypto.wallet_keys(s)[0])] = s
        for pos in range(3):
            conf = {"position": pos, "trust_sender_header": True, "secret_hex": by_pos[pos].hex(), "listen": "127.0.0.1:%d" % (BASE + pos),
                    "peers": {str(j): "http://127.0.0.1:%d" % (BASE + j) for j in range(3) if j != pos},
                    "node": "http://127.0.0.1:%d" % NODE, "view": "c%d" % pos,
                    "kessler": "http://127.0.0.1:%d" % KESSLER, "data_dir": os.path.join(tmp, "f%d" % pos),
                    "net": "goosecoin-3-test", "genesis_time": GENESIS, "params_overrides": ov, "clock": clock,
                    "knobs": {}}
            json.dump(conf, open(tmp + "/f%d.json" % pos, "w"))
        time.sleep(1.5)

        def vnow():
            return clock["v0"] + (time.time() - r0) * SCALE

        def tip():
            return call("http://127.0.0.1:%d/tip" % NODE)["height"]

        for pos in range(3):
            start(["-m", "fetchers.c", tmp + "/f%d.json" % pos], "f%d" % pos)
        time.sleep(2)

        wallets = {n: Wallet.from_int(5000 + n) for n in range(1, 8)}
        users1 = [
            {"id": 101, "name": "alice [%s]" % code_of(wallets[1].addr), "total_credit": "123.4567", "teamid": 79},
            {"id": 102, "name": "bob <&> [%s] x" % code_of(wallets[2].addr), "total_credit": "2000", "teamid": 79},
            {"id": 103, "name": "carol [%s]" % code_of(wallets[3].addr), "total_credit": "5.5", "teamid": 12},
            {"id": 104, "name": "dave [%s][%s]" % (code_of(wallets[4].addr), code_of(wallets[4].addr)),
             "total_credit": "9", "teamid": 79},
            {"id": 105, "name": "erin goose:fan", "total_credit": "7", "teamid": 79},
            {"id": 106, "name": "frank [%s]" % code_of(wallets[6].addr), "total_credit": "0", "teamid": None},
        ]
        ut = int(vnow())
        call("http://127.0.0.1:%d/ctl/publish" % KESSLER,
             {"update_time": ut, "tables_lm": ut, "users": users1, "user_lm": ut})
        print("published export", ut, flush=True)

        def send_requests(uids_wallets, extra=None):
            made = tip()
            for uid, n in uids_wallets:
                w = wallets[n]
                rec = records.sign_request(params, uid, w.addr, made, w.pk, w.sk)
                for pos in range(3):
                    try:
                        call("http://127.0.0.1:%d/submit" % (BASE + pos), {"type": "request", "hex": rec.encode().hex()},
                             {"X-Goose-Sender": "10.0.0.%d" % (uid % 250 + 1)})
                    except Exception as e:
                        print("submit failed", e)

        want = [(101, 1), (102, 2), (103, 3), (104, 4), (106, 6)]
        deadline = time.time() + 420
        inc = []
        last = 0
        while time.time() < deadline:
            if time.time() - last > 4:           # a wallet sends again every 5 minutes (5 seconds here)
                send_requests(want)
                last = time.time()
            inc = call("http://127.0.0.1:%d/included" % NODE)["included"]
            if inc:
                break
            time.sleep(1)
        if not inc:
            print("no snapshot reached the chain; logs in", tmp)
            return 1
        s = inc[0]
        print("included at height", s["height"], "base", s["base_height"], "signers", s["signers"],
              "confirms", s["confirms"], "entries", s["entries"], flush=True)
        exp_confirms = [[101, wallets[1].addr.hex(), 0], [102, wallets[2].addr.hex(), 0],
                        [103, wallets[3].addr.hex(), 0], [106, wallets[6].addr.hex(), 0]]
        exp_entries = [[101, 123456, 79], [102, 2000000, 79], [103, 5500, 12]]
        assert s["confirms"] == exp_confirms, s["confirms"]
        assert s["entries"] == exp_entries, s["entries"]
        assert s["base_height"] % 60 == 0 and s["height"] - s["base_height"] >= 6
        try:
            st = call("http://127.0.0.1:%d/state/users" % NODE)
        except Exception as e:      # fetchers/testnet/node.py r_users breaks on the flat `booked` array
            print("GET /state/users failed (%s); the check uses /included only" % e)
            st = None
        if st is not None:
            got = {int(k): v for k, v in st["users"].items()}
            assert set(got) == {101, 102, 103, 106}, set(got)
            assert got[101]["milli"] == 123456 and got[101]["team"] == 79 and got[102]["milli"] == 2000000
            assert st["last_export"] == ut
        for pos in range(3):
            stt = call("http://127.0.0.1:%d/status" % (BASE + pos))
            print("status", pos, json.dumps(stt)[:300])
        ok = True
        if two:
            ut2 = ut + 14400
            users2 = [dict(u) for u in users1]
            users2[0]["total_credit"] = "130.0004"
            users2[2]["teamid"] = 79
            while vnow() < ut2 - 100:
                time.sleep(1)
            # Kessler publishes its next file; the new request is for user 105 (a first link now)
            users2[4]["name"] = "erin [%s]" % code_of(wallets[5].addr)
            call("http://127.0.0.1:%d/ctl/publish" % KESSLER,
                 {"update_time": ut2, "tables_lm": ut2, "users": users2, "user_lm": ut2})
            deadline = time.time() + 420
            while time.time() < deadline:
                if time.time() - last > 4:
                    send_requests([(105, 5)])
                    last = time.time()
                inc = call("http://127.0.0.1:%d/included" % NODE)["included"]
                if len(inc) >= 2:
                    break
                time.sleep(1)
            assert len(inc) >= 2, "no second snapshot"
            s2 = inc[1]
            print("second snapshot", s2["confirms"], s2["entries"])
            assert s2["confirms"] == [[105, wallets[5].addr.hex(), 0]]
            assert s2["entries"] == [[101, 130000, 79], [103, 5500, 79], [105, 7000, 79]], s2["entries"]
        print("SMOKE OK; logs in", tmp)
        return 0
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except Exception:
                p.kill()
        if not ok:
            print("smoke failed; logs in", tmp)


if __name__ == "__main__":
    sys.exit(main())
