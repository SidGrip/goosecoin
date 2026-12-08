"""Smoke run: the node and the Kessler stand-in of fetchers/testnet, one export with a few users whose
names hold codes, a few signed requests, and three fetchers B at positions 0, 1, 2 with peers pointing
straight at each other. Checks that a snapshot with the expected confirms and entries reaches the chain.

    python3 fetchers/b/smoke.py [--keep]        # takes a few real minutes (scale 60)

Ports 18100 to 18399 only.
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "chain3"))

from goose3 import crypto, get_params, records                  # noqa: E402
from goose3.chain import Wallet                                 # noqa: E402
from goose3.params import ORACLE_SECRETS, public_oracle_keys   # noqa: E402

from fetchers.b import files                                    # noqa: E402

NODE, KESS, BASE = 18100, 18101, 18111
GENESIS = 1_800_000_000
SCALE = 60.0
OVERRIDES = {"REBIND_BLOCKS": 240}


def jget(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read())


def jpost(url, obj, headers=None):
    req = urllib.request.Request(url, json.dumps(obj).encode(), {"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def main():
    answer = "--answer" in sys.argv       # fetcher 1 alone holds a record (from disk), so that an answer is needed
    tmp = tempfile.mkdtemp(prefix="fb-smoke-")
    p = get_params("goosecoin-3-test", genesis_time=GENESIS, **OVERRIDES)
    r0 = time.time()
    clock = {"v0": GENESIS + 300, "r0": r0, "scale": SCALE, "skew": 0.0}
    now_v = lambda: clock["v0"] + (time.time() - r0) * SCALE         # noqa: E731

    # the oracle list is sorted by public key: find which secret sits at which position
    keys = [k for k, _ in public_oracle_keys()]
    secrets = {crypto.wallet_keys(s)[0]: s for s in ORACLE_SECRETS}
    order = [secrets[k] for k in keys]

    common = {"net": "goosecoin-3-test", "genesis_time": GENESIS, "params_overrides": OVERRIDES, "clock": clock}
    json.dump(dict(common, listen="127.0.0.1:%d" % NODE, log=os.path.join(tmp, "node.log")), open(tmp + "/node.json", "w"))
    json.dump(dict(common, listen="127.0.0.1:%d" % KESS), open(tmp + "/kessler.json", "w"))
    procs = []

    def spawn(args, log):
        f = open(os.path.join(tmp, log), "w")
        procs.append(subprocess.Popen(args, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT))

    try:
        spawn([sys.executable, "fetchers/testnet/node.py", tmp + "/node.json"], "node.out")
        spawn([sys.executable, "fetchers/testnet/kessler.py", tmp + "/kessler.json"], "kessler.out")
        for pos in range(3):
            peers = {str(j): "http://127.0.0.1:%d" % (BASE + j) for j in range(3) if j != pos}
            conf = dict(common, position=pos, trust_sender_header=True, secret_hex=order[pos].hex(), listen="127.0.0.1:%d" % (BASE + pos),
                        peers=peers, node="http://127.0.0.1:%d" % NODE, view="v%d" % pos,
                        kessler="http://127.0.0.1:%d" % KESS, data_dir=os.path.join(tmp, "f%d" % pos),
                        knobs={})
            json.dump(conf, open(tmp + "/f%d.json" % pos, "w"))
        for _ in range(100):
            try:
                jget("http://127.0.0.1:%d/tip" % NODE)
                break
            except Exception:
                time.sleep(0.2)
        W9 = Wallet.from_int(7009)
        if answer:
            import hashlib
            os.makedirs(tmp + "/f1", exist_ok=True)
            raw9 = records.sign_request(p, 109, W9.addr, 3, W9.pk, W9.sk).encode()
            json.dump({"requests": [raw9.hex()], "passed": [hashlib.sha3_256(raw9).hexdigest()]},
                      open(tmp + "/f1/records.json", "w"))
        for pos in range(3):
            spawn([sys.executable, "-m", "fetchers.b", tmp + "/f%d.json" % pos], "f%d.out" % pos)
        time.sleep(2)

        # the users of the export
        W = {n: Wallet.from_int(7000 + n) for n in range(1, 8)}
        users = [
            {"id": 101, "name": "alice [%s]" % files.code(W[1].addr), "total_credit": "1234.5678", "teamid": 79},
            {"id": 102, "name": "bob [%s] x" % files.code(W[2].addr), "total_credit": "50", "teamid": 79},
            {"id": 103, "name": "carol [%s]" % files.code(W[3].addr), "total_credit": "7.0004", "teamid": 5},   # no request
            {"id": 104, "name": "dave no code", "total_credit": "9.9", "teamid": 79},                          # request, no code
            {"id": 105, "name": "erin [%s]" % files.code(W[5].addr), "total_credit": "300.25", "teamid": 79},
            {"id": 106, "name": "frank [%s]" % files.code(W[5].addr), "total_credit": "400", "teamid": 79},    # same address as 105
            {"id": 107, "name": "grace [%s] [%s]" % (files.code(W[7].addr), files.code(W[6].addr)),
             "total_credit": "1", "teamid": 79},                                                               # two codes
        ]
        E = int(now_v())
        T = E
        if answer:
            users.append({"id": 109, "name": "ivan [%s]" % files.code(W9.addr), "total_credit": "8", "teamid": 79})
            q = E // 14400
            T = (q - q % 3) * 14400 + 5            # turn 0 of this export is position 0's
            want_extra = (109, W9.addr.hex())
        jpost("http://127.0.0.1:%d/ctl/publish" % KESS, {"update_time": T, "tables_lm": E, "users": users, "user_lm": E + 5})
        print("published export", T, "tmp", tmp, flush=True)

        tip = jget("http://127.0.0.1:%d/tip" % NODE)["height"]
        reqs = [(101, 1), (102, 2), (104, 4), (105, 5), (106, 5), (107, 7)]
        for uid, n in reqs:
            w = W[n]
            raw = records.sign_request(p, uid, w.addr, tip, w.pk, w.sk).encode().hex()
            for pos in range(3):
                # like a wallet: send again until a file shows the code (users 104 and 107 never will)
                for _ in range(12):
                    try:
                        res = jpost("http://127.0.0.1:%d/submit" % (BASE + pos), {"type": "request", "hex": raw})
                    except Exception as e:
                        res = {"result": repr(e)}
                    if "code not seen yet (no file yet)" not in res.get("reason", "") and res["result"] != "queued":
                        break
                    time.sleep(1)
                print("submit", uid, "->", pos, res, flush=True)

        want_confirms = {101: W[1].addr.hex(), 102: W[2].addr.hex(), 105: W[5].addr.hex()}
        want_entries = {101: 1234567, 102: 50000, 105: 300250}
        extra = (109, W9.addr.hex(), 8000) if answer else None
        deadline = time.time() + 420
        got = None
        while time.time() < deadline:
            inc = jget("http://127.0.0.1:%d/included" % NODE)["included"]
            if inc:
                got = inc[0]
                break
            time.sleep(2)
        ok = False
        if got is None:
            print("FAIL: no snapshot reached the chain")
        else:
            conf = {u: a for u, a, how in got["confirms"] if how == 0}
            ent = {u: m for u, m, t in got["entries"]}
            print("included at height", got["height"], "base", got["base_height"], "signers", got["signers"],
                  "confirms", got["confirms"], "entries", got["entries"])
            if extra and extra[0] in conf:
                # the 4-confirm snapshot won the race to the chain
                assert conf.pop(109) == extra[1] and ent.pop(109) == extra[2]
            ok = conf == want_confirms and ent == want_entries
            print("first export:", "PASS" if ok else "FAIL (confirms/entries differ from the expected)")
            if answer:
                evs = {}
                for pos in range(3):
                    evs[pos] = [json.loads(l) for l in open(os.path.join(tmp, "f%d" % pos, "events.jsonl"))]
                    print("events", pos, [(e["ev"], e.get("result"), e.get("t"), e.get("item")) for e in evs[pos]
                                          if e["ev"] in ("propose", "check", "signed", "finished")])
                # position 1 holds a record the others lack: it answers, the proposer proposes again, and a
                # snapshot with that user's confirm is finished (it may lose the race to the chain: 08 "Finished")
                answered = any(e["ev"] == "check" and e.get("result") == "answer" for e in evs[1])
                fin4 = any(e["ev"] == "finished" and e.get("confirms") == len(want_confirms) + 1 for e in evs[0])
                print("answer path:", answered, "4-confirm snapshot finished:", fin4)
                ok = ok and answered and fin4
                print("RESULT:", "PASS" if ok else "FAIL")
                return 0 if ok else 1
            # a second export: user 101 gains credit, a new user 108 asks; the base height must be above the first snapshot
            users2 = [dict(u) for u in users]
            users2[0]["total_credit"] = "2000"
            users2.append({"id": 108, "name": "heidi [%s]" % files.code(W[6].addr), "total_credit": "3.5", "teamid": 79})
            E2 = int(now_v())
            jpost("http://127.0.0.1:%d/ctl/publish" % KESS, {"update_time": E2, "tables_lm": E2, "users": users2, "user_lm": E2 + 5})
            tip = jget("http://127.0.0.1:%d/tip" % NODE)["height"]
            raw = records.sign_request(p, 108, W[6].addr, tip, W[6].pk, W[6].sk).encode().hex()
            for pos in range(3):
                for _ in range(12):
                    res = jpost("http://127.0.0.1:%d/submit" % (BASE + pos), {"type": "request", "hex": raw})
                    if res["result"] in ("taken", "known"):
                        break
                    time.sleep(1)
                print("submit 108 ->", pos, res, flush=True)
            got2 = None
            while time.time() < deadline + 200:
                inc = jget("http://127.0.0.1:%d/included" % NODE)["included"]
                if len(inc) >= 2:
                    got2 = inc[1]
                    break
                time.sleep(2)
            if got2 is None:
                print("FAIL: the second snapshot did not reach the chain")
                ok = False
            else:
                c2 = {u: a for u, a, how in got2["confirms"]}
                e2 = {u: m for u, m, t in got2["entries"]}
                print("second included at height", got2["height"], "base", got2["base_height"], "confirms",
                      got2["confirms"], "entries", got2["entries"])
                ok2 = c2 == {108: W[6].addr.hex()} and e2 == {101: 2000000, 108: 3500} and got2["base_height"] >= got["height"]
                print("second export:", "PASS" if ok2 else "FAIL")
                ok = ok and ok2
            print("RESULT:", "PASS" if ok else "FAIL")
        for pos in range(3):
            try:
                print("status", pos, json.dumps(jget("http://127.0.0.1:%d/status" % (BASE + pos))))
            except Exception as e:
                print("status", pos, e)
        return 0 if ok else 1
    finally:
        for pr in procs:
            pr.send_signal(signal.SIGTERM)
        for pr in procs:
            try:
                pr.wait(5)
            except Exception:
                pr.kill()
        print("logs in", tmp)


if __name__ == "__main__":
    sys.exit(main())
