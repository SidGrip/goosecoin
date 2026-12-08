"""The mining part over HTTP against a node process (INTERFACE §4, §5): the same checks as the
in-process forms of test_n_pool.py, written against `python -m goosenode` so that the Rust node runs
them too (node/pytest/goose_rust_node.py swaps the process for the Rust binary). Blocks cost about
128 hashes and a share about 16, for the first blocks."""
import hashlib
import json
import os
import struct
import time

from goose3 import chain as gchain, codec, crypto
from goose3.params import MAX, POOL, get_params
from goosenode.mine.pool import signin_context, signin_message
from harness import call, wait_until
from netharness import CHAIN3, OFFSET

NAME = "pool.example"
OP = gchain.Wallet.from_int(9000).addr
TP = {"START_TARGET": MAX >> 7, "POW_LIMIT": MAX >> 4}
EXTRA = [x for k, v in TP.items() for x in ("--test-param", f"{k}={v}")]
P = get_params("goosecoin-3-test", **TP)
POOL_ARGS = ["--pool-name", NAME, "--pool-operator", OP.hex()]


def now():
    return int(time.time()) + OFFSET()


def hello_obj(n, expiry, name=NAME):
    w = gchain.Wallet.from_int(n)
    sig = crypto.sign(w.sk, signin_message(P, name, expiry), signin_context(P))
    return {"addr": w.addr.hex(), "pk": w.pk.hex(), "expiry": str(expiry), "sig": sig.hex()}


def hash_of(header186, nonce):
    return int.from_bytes(hashlib.sha3_256(P.prefix("pow-test") + header186 + struct.pack("<Q", nonce)).digest(), "big")


def nonce_where(header186, ok):
    n = 0
    while not ok(hash_of(header186, n)):
        n += 1
    return n


def tok(nd):
    t = open(os.path.join(nd.data, "local-token")).read().strip()
    return {"X-Goose-Token": t, "Host": f"127.0.0.1:{nd.port}"}


def height(nd):
    return int(nd.status()["height"])


def test_P1_the_pool_calls_over_http(net):
    nd = net.node("pool", alone=True, extra=EXTRA + POOL_ARGS).start()
    exp = now() + 3600
    good = hello_obj(1, exp)
    # a sign-in for another pool does not verify; numbers of the rulebook are decimal strings
    st, _, b = call(nd.port, "POST", "/pool/hello", hello_obj(1, exp, name="other.example"))
    assert st == 403 and b["error"] == "not_allowed", b
    st, _, b = call(nd.port, "POST", "/pool/hello", dict(good, expiry=exp))
    assert st == 400 and b["error"] == "bad_request"
    st, _, b = call(nd.port, "POST", "/pool/hello", dict(good, more=1))
    assert st == 400
    st, _, b = call(nd.port, "POST", "/pool/hello", good)
    assert st == 200 and b["ok"] is True and b["until"] == str(exp), b
    sess = b["session"]
    assert b["extranonce"].isdigit()
    st, _, b2 = call(nd.port, "POST", "/pool/hello", good)                 # the same sign-in again: the same session
    assert st == 200 and b2["session"] == sess
    st, _, b = call(nd.port, "POST", "/pool/hello", hello_obj(2, exp))     # a third sign-in in a minute (PH-2)
    assert st == 429 and b["error"] == "too_many"
    # work
    st, _, b = call(nd.port, "GET", "/pool/work?session=" + "ab" * 16)
    assert st == 404 and b["error"] == "no_session"
    st, _, w = call(nd.port, "GET", "/pool/work?session=" + sess)
    assert st == 200 and w["height"] == "1" and len(bytes.fromhex(w["header"])) == 194, w
    hdr = bytes.fromhex(w["header"])
    target, share = int(w["target"], 16), int(w["share_target"], 16)
    assert hdr[50:82].hex() == w["target"] and share == min(P.POW_LIMIT, target * 64)
    assert struct.unpack_from("<Q", hdr, 178)[0] == int(b2["extranonce"])
    # shares: a low one, a good one that is no block, the same again, a block
    low = nonce_where(hdr[:186], lambda v: v > share)
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(low)})
    assert st == 400 and b["error"] == "low_share"
    ok = nonce_where(hdr[:186], lambda v: target < v <= share)
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(ok)})
    assert st == 200 and b == {"ok": True, "block": False}, b
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(ok)})
    assert st == 400 and b["error"] == "duplicate"
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": ok})
    assert st == 400 and b["error"] == "bad_request"
    blk = nonce_where(hdr[:186], lambda v: v <= target)
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(blk)})
    assert st == 200 and b == {"ok": True, "block": True}, b
    assert wait_until(lambda: height(nd) == 1, 5)
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(blk + 1)})
    assert st == 400 and b["error"] == "old_job"
    # the pool's state on /local/status
    st, _, s = call(nd.port, "GET", "/local/status", headers=tok(nd))
    pm = s["pool_mode"]
    assert pm["name"] == NAME and pm["blocks_found"] == 1 and pm["shares"] == 2 and pm["sessions"] == 1, pm
    assert pm["window"] == [{"addr": gchain.Wallet.from_int(1).addr.hex(), "shares": 2}]
    # the window and the count of blocks are kept on disk (PP-5)
    nd.stop()
    nd2 = net.node("pool", alone=True, port=nd.port, extra=EXTRA + POOL_ARGS).start()
    st, _, s = call(nd2.port, "GET", "/local/status", headers=tok(nd2))
    assert s["pool_mode"]["blocks_found"] == 1 and s["pool_mode"]["shares"] == 2, s["pool_mode"]


def test_P2_a_node_that_is_no_pool_has_no_pool_calls(net):
    nd = net.node("plain", alone=True, extra=EXTRA).start()
    st, _, b = call(nd.port, "GET", "/pool/work?session=ab")
    assert st == 404 and b["error"] == "not_found"


def test_P3_the_local_mining_and_pool_controls(net):
    nd = net.node("solo", alone=True, extra=EXTRA).start()
    me = gchain.Wallet.from_int(5).addr.hex()
    st, _, b = call(nd.port, "POST", "/local/mining", {"on": True, "threads": 1, "miner": POOL.hex()}, headers=tok(nd))
    assert st == 400                                  # a reserved address is paid by no block
    st, _, b = call(nd.port, "POST", "/local/mining", {"on": True, "threads": 0, "miner": me}, headers=tok(nd))
    assert st == 400
    st, _, b = call(nd.port, "POST", "/local/mining", {"on": True, "threads": 1, "miner": me}, headers=tok(nd))
    assert st == 200 and b["mining"] is True and b["miner"] == me and b["pool"] is None, b
    assert wait_until(lambda: height(nd) >= 2, 20, 0.1)
    st, _, s = call(nd.port, "GET", "/local/status", headers=tok(nd))
    assert s["mining"] is True and s["threads"] == 1 and s["hashrate"].isdigit()
    st, _, b = call(nd.port, "POST", "/local/mining", {"on": False, "threads": 0, "miner": me}, headers=tok(nd))
    assert st == 200 and b["mining"] is False
    assert wait_until(lambda: call(nd.port, "GET", "/local/status", headers=tok(nd))[2]["threads"] == 0, 5)
    h = height(nd)
    time.sleep(1.5)
    assert height(nd) <= h + 1                        # a block found just before the stop may still go in
    # the pool: a sign-in goes over TLS or to this machine only, and must be the key of its address
    exp = now() + 3600
    hello = hello_obj(7, exp)
    st, _, b = call(nd.port, "POST", "/local/pool", {"url": "http://pool.example:8470", "hello": hello}, headers=tok(nd))
    assert st == 403 and b["error"] == "not_allowed"
    st, _, b = call(nd.port, "POST", "/local/pool", {"url": "https://pool.example", "hello": None}, headers=tok(nd))
    assert st == 400
    st, _, b = call(nd.port, "POST", "/local/pool",
                    {"url": "https://pool.example", "hello": dict(hello, addr=me)}, headers=tok(nd))
    assert st == 400
    st, _, b = call(nd.port, "POST", "/local/pool",
                    {"url": "https://pool.example", "hello": dict(hello, expiry=exp)}, headers=tok(nd))
    assert st == 400
    st, _, b = call(nd.port, "POST", "/local/pool", {"url": "https://pool.example", "hello": hello}, headers=tok(nd))
    assert st == 200 and b["pool"] == "https://pool.example" and b["miner"] == hello["addr"], b
    assert b["member"]["signed_in"] is False and b["mining"] is False
    st, _, b = call(nd.port, "POST", "/local/pool", {"url": None, "hello": None}, headers=tok(nd))
    assert st == 200 and b["pool"] is None and "member" not in b and b["miner"] == me


def test_P4_a_member_mines_for_a_pool_over_http(net, tmp_path):
    """The pool and the member on one node (one core, so no syncing), from the command line: the
    member signs in, takes work, hands in shares, and the blocks after the first one pay it by the
    split."""
    from netharness import free_port
    port = free_port()
    exp = now() + 3600
    h = hello_obj(11, exp)
    f = tmp_path / "signin.json"
    f.write_text(json.dumps(h))
    nd = net.node("both", alone=True, port=port,
                  extra=EXTRA + POOL_ARGS + ["--join-pool", f"http://127.0.0.1:{port}", "--signin", str(f)]).start()

    def member():
        return call(nd.port, "GET", "/local/status", headers=tok(nd))[2]["member"]
    # the member counts a block when the reply to its share says so, which can come after the
    # pool's core has taken the block: wait for both
    assert wait_until(lambda: height(nd) >= 3 and member()["blocks"] >= 3, 60, 0.2), (nd.status(), member())
    call(nd.port, "POST", "/local/mining", {"on": False, "threads": 0, "miner": h["addr"]}, headers=tok(nd))
    splits = []
    for ht in (1, 2, 3):
        st, _, b = call(nd.port, "GET", f"/api/block?height={ht}")
        raw = bytes.fromhex(b["block"])
        hdr = codec.decode_header(raw[:194])
        body = codec.decode_body(P, hdr.version, raw[194:])
        assert hdr.miner == OP
        splits.append(body.split)
    addr = bytes.fromhex(h["addr"])
    assert all(s == [] or [a for a, _ in s] == [addr] for s in splits), splits
    assert any(s for s in splits[1:]), splits
    s = member()
    assert s["accepted"] >= 2 and s["blocks"] >= 3 and s["alarms"] == [], s


def test_P5_mining_flags_are_checked_before_the_node_starts(net, tmp_path):
    exp = now() + 3600
    f = tmp_path / "signin.json"
    f.write_text(json.dumps(hello_obj(3, exp, "127.0.0.1")))
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(dict(hello_obj(3, exp, "127.0.0.1"), expiry=exp)))
    op = OP.hex()
    import subprocess
    for args, word in ((["--pool-name", "pool.example"], "go together"),
                       (["--pool-name", "Pool.example", "--pool-operator", op], "lowercase"),
                       (["--pool-name", "pool.example", "--pool-operator", POOL.hex()], "plain address"),
                       (["--join-pool", "http://127.0.0.1:8470"], "go together"),
                       (["--join-pool", "http://pool.example:8470", "--signin", str(f)], "https"),
                       (["--join-pool", "http://127.0.0.1:8470", "--signin", str(bad)], "not a sign-in"),
                       (["--join-pool", "http://127.0.0.1:8470", "--signin", str(tmp_path / "none")], "cannot read"),
                       (["--join-pool", "http://127.0.0.1:8470", "--signin", str(f), "--mine", op], "one or the other"),
                       (["--threads", "0", "--mine", op], "--threads")):
        pr = net.node("cli", alone=True, extra=args)
        out = subprocess.run(pr.args, capture_output=True, text=True, timeout=30, cwd=CHAIN3)
        assert out.returncode != 0 and word in out.stderr, (args, out.returncode, out.stderr[-500:])
