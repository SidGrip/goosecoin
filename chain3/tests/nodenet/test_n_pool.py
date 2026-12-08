"""The mining part in the running node (INTERFACE §4, §5): the /pool/ calls of a node in pool
mode, the /local/mining and /local/pool controls, and a member that mines for a pool over HTTP.
The small forms run in this process with an easy proof of work; the network of real processes
(a pool, a public node, two members and a miner alone) is in the slow set."""
import hashlib
import json
import os
import struct
import time

import pytest

from goose3 import chain as gchain, codec, crypto
from goose3.params import MAX, POOL, VAULT, get_params, params_for_test
from goosenode import Core
from goosenode.mine.pool import signin_context, signin_message
from goosenode.net.app import Node
from goosenode.net.clock import Clock
from goosenode.net.limits import DEFAULT
from goosenode.net.mining import Mining
from harness import call, wait_until
from netharness import OFFSET

NAME = "pool.example"
OP = gchain.Wallet.from_int(9000).addr
SLOW = pytest.mark.slow


def easy(**kw):
    """Blocks cost about 128 hashes and a share about 16, for the first two blocks."""
    base = dict(START_TARGET=MAX >> 7, POW_LIMIT=MAX >> 4)
    base.update(kw)
    return params_for_test(**base)


def sign(p, n, expiry, name=NAME):
    w = gchain.Wallet.from_int(n)
    return w, crypto.sign(w.sk, signin_message(p, name, expiry), signin_context(p))


def hello_obj(p, n, expiry, name=NAME):
    w, sig = sign(p, n, expiry, name)
    return {"addr": w.addr.hex(), "pk": w.pk.hex(), "expiry": str(expiry), "sig": sig.hex()}


def hash_of(p, header186, nonce):
    return int.from_bytes(hashlib.sha3_256(p.prefix("pow-test") + header186 + struct.pack("<Q", nonce)).digest(), "big")


def nonce_where(p, header186, ok, start=0):
    n = start
    while not ok(hash_of(p, header186, n)):
        n += 1
    return n


class Nodes:
    def __init__(self, tmp):
        self.tmp, self.nodes, self.minings = tmp, [], []

    def make(self, name, p, pool=False, **kw):
        core = Core(p, str(self.tmp / name))
        kw.setdefault("alone", True)
        nd = Node(core, p, limits=DEFAULT.with_(RATE_READ=1e6, RATE_POST=1e6, RATE_POOL=1e6), clock=Clock(OFFSET()),
                  host="127.0.0.1", port=0, public=False, peers=[], data_dir=str(self.tmp / name), discovery=False,
                  start_sync=False, **kw)
        m = Mining(nd)
        if pool:
            m.serve_pool(OP, str(self.tmp / (name + "-pool")), NAME)
        nd.start()
        self.nodes.append(nd)
        self.minings.append(m)
        return nd, m

    def close(self):
        for nd, m in zip(self.nodes, self.minings):
            nd.stop()
            m.close()


@pytest.fixture
def nodes(tmp_path):
    n = Nodes(tmp_path)
    yield n
    n.close()


def tok(nd):
    return {"X-Goose-Token": nd.local_token, "Host": f"127.0.0.1:{nd.port}"}


def test_the_pool_calls_over_http(nodes):
    p = easy()
    nd, m = nodes.make("pool", p, pool=True)
    now = nd.clock.now()
    exp = now + 3600
    good = hello_obj(p, 1, exp)
    # a sign-in for another pool does not verify; numbers of the rulebook are decimal strings
    st, _, b = call(nd.port, "POST", "/pool/hello", hello_obj(p, 1, exp, name="other.example"))
    assert st == 403 and b["error"] == "not_allowed"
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
    st, _, b = call(nd.port, "POST", "/pool/hello", hello_obj(p, 2, exp))  # a third sign-in in a minute (PH-2)
    assert st == 429 and b["error"] == "too_many"
    # work
    st, _, b = call(nd.port, "GET", "/pool/work?session=" + "ab" * 16)
    assert st == 404 and b["error"] == "no_session"
    st, _, w = call(nd.port, "GET", "/pool/work?session=" + sess)
    assert st == 200 and w["height"] == "1" and len(bytes.fromhex(w["header"])) == 194, w
    hdr = bytes.fromhex(w["header"])
    target, share = int(w["target"], 16), int(w["share_target"], 16)
    assert hdr[50:82].hex() == w["target"] and share == min(p.POW_LIMIT, target * 64)
    assert struct.unpack_from("<Q", hdr, 178)[0] == int(b2["extranonce"])
    # shares: a low one, a good one that is no block, the same again, a block
    low = nonce_where(p, hdr[:186], lambda v: v > share)
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(low)})
    assert st == 400 and b["error"] == "low_share"
    ok = nonce_where(p, hdr[:186], lambda v: target < v <= share)
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(ok)})
    assert st == 200 and b == {"ok": True, "block": False}, b
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(ok)})
    assert st == 400 and b["error"] == "duplicate"
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": ok})
    assert st == 400 and b["error"] == "bad_request"
    blk = nonce_where(p, hdr[:186], lambda v: v <= target)
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(blk)})
    assert st == 200 and b == {"ok": True, "block": True}, b
    assert wait_until(lambda: nd.core.tip.height == 1, 5)
    st, _, b = call(nd.port, "POST", "/pool/share", {"session": sess, "job": w["job"], "nonce": str(blk + 1)})
    assert st == 400 and b["error"] == "old_job"
    # the pool's state on /local/status
    st, _, s = call(nd.port, "GET", "/local/status", headers=tok(nd))
    pm = s["pool_mode"]
    assert pm["name"] == NAME and pm["blocks_found"] == 1 and pm["shares"] == 2 and pm["sessions"] == 1
    assert pm["window"] == [{"addr": gchain.Wallet.from_int(1).addr.hex(), "shares": 2}]


def test_a_node_that_is_no_pool_has_no_pool_calls(nodes):
    p = easy()
    nd, m = nodes.make("plain", p)
    st, _, b = call(nd.port, "GET", "/pool/work?session=ab")
    assert st == 404 and b["error"] == "not_found"


def test_the_local_mining_and_pool_controls(nodes):
    p = easy()
    nd, m = nodes.make("solo", p)
    me = gchain.Wallet.from_int(5).addr.hex()
    st, _, b = call(nd.port, "POST", "/local/mining", {"on": True, "threads": 1, "miner": POOL.hex()}, headers=tok(nd))
    assert st == 400                                  # a reserved address is paid by no block
    st, _, b = call(nd.port, "POST", "/local/mining", {"on": True, "threads": 0, "miner": me}, headers=tok(nd))
    assert st == 400
    st, _, b = call(nd.port, "POST", "/local/mining", {"on": True, "threads": 1, "miner": me}, headers=tok(nd))
    assert st == 200 and b["mining"] is True and b["miner"] == me and b["pool"] is None, b
    assert wait_until(lambda: nd.core.tip.height >= 2, 20, 0.1)
    st, _, s = call(nd.port, "GET", "/local/status", headers=tok(nd))
    assert s["mining"] is True and s["threads"] == 1 and s["hashrate"].isdigit()
    st, _, b = call(nd.port, "POST", "/local/mining", {"on": False, "threads": 0, "miner": me}, headers=tok(nd))
    assert st == 200 and b["mining"] is False
    assert wait_until(lambda: call(nd.port, "GET", "/local/status", headers=tok(nd))[2]["threads"] == 0, 5)
    h = nd.core.tip.height
    time.sleep(1.5)
    assert nd.core.tip.height <= h + 1                # a block found just before the stop may still go in
    # the pool: a sign-in goes over TLS or to this machine only, and must be the key of its address
    exp = nd.clock.now() + 3600
    hello = hello_obj(p, 7, exp)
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
    assert st == 200 and b["pool"] == "https://pool.example" and b["miner"] == hello["addr"]
    assert b["member"]["signed_in"] is False and b["mining"] is False
    st, _, b = call(nd.port, "POST", "/local/pool", {"url": None, "hello": None}, headers=tok(nd))
    assert st == 200 and b["pool"] is None and "member" not in b and b["miner"] == me


def test_a_member_mines_for_a_pool_over_http(nodes):
    """The pool and the member on one node (one core, so no syncing): the member signs in, takes
    work, hands in shares, and the blocks after the first one pay it by the split."""
    p = easy()
    nd, m = nodes.make("both", p, pool=True)
    exp = nd.clock.now() + 3600
    w, sig = sign(p, 11, exp)
    m.set_pool(f"http://127.0.0.1:{nd.port}", {"addr": w.addr, "pk": w.pk, "expiry": exp, "sig": sig})
    m.set_mining(True, 1, None)
    # The member counts a block when the reply to its share says so, which can come after the
    # pool's core has taken the block: wait for both, not for the tip alone.
    assert wait_until(lambda: nd.core.tip.height >= 3 and m.member.status(0)["blocks"] >= 3, 60, 0.1), \
        (nd.core.tip.height, m.member.status(0))
    m.set_mining(False, 0, None)
    splits = []
    for h in (1, 2, 3):
        st, _, b = call(nd.port, "GET", f"/api/block?height={h}")
        raw = bytes.fromhex(b["block"])
        hdr = codec.decode_header(raw[:194])
        body = codec.decode_body(p, hdr.version, raw[194:])
        assert hdr.miner == OP
        splits.append(body.split)
    assert all(s == [] or [a for a, _ in s] == [w.addr] for s in splits), splits
    assert any(s for s in splits[1:]), splits
    st, _, s = call(nd.port, "GET", "/local/status", headers=tok(nd))
    assert s["member"]["accepted"] >= 2 and s["member"]["blocks"] >= 3 and s["member"]["alarms"] == []


def test_the_command_line_of_the_mining_part(tmp_path):
    from goose3 import statefile
    from goose3.state import Account, SciState, State
    from goosenode.__main__ import UsageError, build, parser

    def plan(*a, net="goosecoin-3-test"):
        return build(parser().parse_args(["--net", net, "--data", str(tmp_path / "d"), *a]))

    p = params_for_test()
    exp = int(time.time()) + OFFSET() + 3600
    f = tmp_path / "signin.json"
    f.write_text(json.dumps(hello_obj(p, 3, exp, "127.0.0.1")))
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(dict(hello_obj(p, 3, exp, "127.0.0.1"), expiry=exp)))
    op = OP.hex()
    for args, word in ((["--pool-name", "pool.example"], "go together"),
                       (["--pool-name", "Pool.example", "--pool-operator", op], "lowercase"),
                       (["--pool-name", "pool.example:8470", "--pool-operator", op], "lowercase"),
                       (["--pool-name", "pool.example", "--pool-operator", POOL.hex()], "plain address"),
                       (["--join-pool", "http://127.0.0.1:8470"], "go together"),
                       (["--join-pool", "http://pool.example:8470", "--signin", str(f)], "https"),
                       (["--join-pool", "http://127.0.0.1:8470", "--signin", str(bad)], "not a sign-in"),
                       (["--join-pool", "http://127.0.0.1:8470", "--signin", str(tmp_path / "none")], "cannot read"),
                       (["--join-pool", "http://127.0.0.1:8470", "--signin", str(f), "--mine", op], "one or the other"),
                       (["--test-param", "NET_ID=1"], "NAME=N"),
                       (["--test-param", "BLOCK_TIME=x"], "NAME=N"),
                       (["--test-param", "BLOCK_TIME=0"], "--test-param")):
        with pytest.raises(UsageError) as e:
            plan(*args)
        assert word in str(e.value), (args, str(e.value))
    with pytest.raises(UsageError) as e:
        plan("--test-param", "BLOCK_TIME=4", net="goosecoin-3-rehearsal")
    assert "goosecoin-3-test only" in str(e.value)
    a = plan("--pool-name", "pool.example", "--pool-operator", op, "--join-pool", "http://127.0.0.1:8470",
             "--signin", str(f), "--test-param", "BLOCK_TIME=4")
    assert a["pool"] == ("pool.example", OP) and a["join"][0] == "http://127.0.0.1:8470"
    assert a["join"][1]["expiry"] == exp and a["params"].BLOCK_TIME == 4 and a["params"].CHAIN_ID != p.CHAIN_ID
    # --first-state: the first block is built on the state of the file
    acc = Account()
    acc.balance = 10 ** 12
    w = gchain.Wallet.from_int(4242)
    st = State.from_accounts({w.addr: acc}, 10 ** 12, 0, SciState.initial(p.ORACLE_K, p.ORACLE_KEYS))
    fs = tmp_path / "first.state"
    fs.write_bytes(statefile.write_state(p, st, 0))
    b = plan("--first-state", str(fs))
    assert b["params"].genesis_state().get(w.addr).balance == 10 ** 12 and b["params"].CHAIN_ID != p.CHAIN_ID
    core = Core(b["params"], str(tmp_path / "fs-core"), first_state=b["first"])
    assert core.tip.state.get(w.addr).balance == 10 ** 12
    core.close()
    fs.write_bytes(b"GOOSE3ST" + bytes(20))
    with pytest.raises(UsageError):
        plan("--first-state", str(fs))


# ---------------------------------------------------------------- real processes (slow)
def payouts(p, blocks, mined=0):
    """03 §4.1 over the blocks from height 1: what each address got by the reward (dev share first)."""
    got = {}
    for raw in blocks:
        hdr = codec.decode_header(raw[:194])
        body = codec.decode_body(p, hdr.version, raw[194:])
        r = (p.MAX_SUPPLY - mined) // p.EMISSION_K
        members = body.split if body.split else [(hdr.miner, 1)]
        W = sum(x for _, x in members)
        dev = r // 100                      # 1% to the dev wallet first (g, 2026-12-02)
        rest = r - dev
        paid = 0
        for a, x in members:
            amt = (rest // 5) * x // W
            got[a] = got.get(a, 0) + amt
            paid += amt
        if dev:
            got[p.DEV_ADDR] = got.get(p.DEV_ADDR, 0) + dev
        got[POOL] = got.get(POOL, 0) + rest * 3 // 10
        got[VAULT] = got.get(VAULT, 0) + rest - rest * 3 // 10 - paid
        mined += r
    return got


@SLOW
def test_N11_a_pool_two_members_and_a_miner_alone_as_processes(net, tmp_path):
    """One pool node (public), one plain public node, two members that mine for the pool, one
    node that mines alone, with the test hash and short blocks (a variant of goosecoin-3-test). It
    runs until the chain holds two blocks of the pool whose split pays both members; then the
    mining stops, and all five nodes agree on the tip and the state root, and every balance is
    what 03 §4.1 makes of the blocks."""
    tp = {"BLOCK_TIME": 4, "START_TARGET": MAX >> 23}
    p = get_params("goosecoin-3-test", **tp)
    TP = []
    for k, v in tp.items():
        TP += ["--test-param", f"{k}={v}"]
    name = "localpool"
    seed = net.node("seed", alone=True, extra=TP).start()
    pool = net.node("pool", peers=[seed.url], extra=TP + ["--pool-name", name, "--pool-operator", OP.hex()]).start()
    now = int(time.time()) + OFFSET()
    members, ws = [], []
    for i in (1, 2):
        w, sig = sign(p, 9200 + i, now + 6 * 3600, name)
        f = os.path.join(str(tmp_path), f"signin{i}.json")
        with open(f, "w") as fh:
            json.dump({"addr": w.addr.hex(), "pk": w.pk.hex(), "expiry": str(now + 6 * 3600), "sig": sig.hex()}, fh)
        ws.append(w)
        members.append(net.node(f"member{i}", public=False, peers=[pool.url],
                                extra=TP + ["--join-pool", pool.url, "--signin", f]).start())
    solo_w = gchain.Wallet.from_int(9100)
    solo = net.node("solo", public=False, peers=[seed.url], extra=TP + ["--mine", solo_w.addr.hex()]).start()
    everyone = [seed, pool] + members + [solo]
    want = {w.addr for w in ws}

    def chain_of(node):
        t = node.tip()
        out = []
        for h in range(1, t[0] + 1):
            st, _, b = call(node.port, "GET", f"/api/block?height={h}")
            out.append(bytes.fromhex(b["block"]))
        return out

    def paying_blocks():
        n = 0
        for raw in chain_of(pool):
            hdr = codec.decode_header(raw[:194])
            if hdr.miner == OP:
                split = codec.decode_body(p, hdr.version, raw[194:]).split
                if want <= {a for a, _ in split}:
                    n += 1
        return n

    try:
        assert wait_until(lambda: paying_blocks() >= 2, 240, 2), [n.tip() for n in everyone]
    finally:
        for n in members + [solo]:
            addr = solo_w.addr.hex() if n is solo else ws[members.index(n)].addr.hex()
            tk = open(os.path.join(n.data, "local-token")).read().strip()
            call(n.port, "POST", "/local/mining", {"on": False, "threads": 0, "miner": addr},
                 headers={"X-Goose-Token": tk, "Host": f"127.0.0.1:{n.port}"})
    # no one mines now: wait for one tip everywhere. Two branches of equal work (the pool and the
    # miner alone found blocks at once) stay apart until the next block: a member then mines for the
    # pool until the pool's height moves on, and everyone follows the pool's branch.
    m1 = members[0]
    mtk = open(os.path.join(m1.data, "local-token")).read().strip()
    mhdr = {"X-Goose-Token": mtk, "Host": f"127.0.0.1:{m1.port}"}
    for _ in range(3):
        if wait_until(lambda: len({n.tip() for n in everyone}) == 1, 20, 0.5):
            break
        h0 = pool.tip()[0]
        call(m1.port, "POST", "/local/mining", {"on": True, "threads": 1, "miner": ws[0].addr.hex()}, headers=mhdr)
        wait_until(lambda: pool.tip()[0] > h0, 30, 0.2)
        call(m1.port, "POST", "/local/mining", {"on": False, "threads": 0, "miner": ws[0].addr.hex()}, headers=mhdr)
    assert wait_until(lambda: len({n.tip() for n in everyone}) == 1, 30, 0.5), [n.tip() for n in everyone]
    time.sleep(2)
    tips = {n.tip() for n in everyone}
    assert len(tips) == 1, tips
    assert len({n.state_root() for n in everyone}) == 1
    blocks = chain_of(seed)
    got = payouts(p, blocks, p.genesis_state().mined)
    for a in [w.addr for w in ws] + [solo_w.addr, OP, POOL, VAULT, p.DEV_ADDR]:
        st, _, acc = call(seed.port, "GET", "/api/account?addr=" + a.hex())
        assert int(acc["balance"]) == got.get(a, 0), (a.hex(), acc["balance"], got.get(a, 0))
    for w in ws:
        assert got[w.addr] > 0
    # the pool's own count of its blocks (a block of the pool can lose a race to the miner alone)
    tk = open(os.path.join(pool.data, "local-token")).read().strip()
    st, _, s = call(pool.port, "GET", "/local/status", headers={"X-Goose-Token": tk, "Host": f"127.0.0.1:{pool.port}"})
    in_chain = sum(1 for raw in blocks if codec.decode_header(raw[:194]).miner == OP)
    assert s["pool_mode"]["blocks_found"] >= in_chain >= 2, (s["pool_mode"], in_chain)
    print("N11: height", len(blocks), "pool blocks", in_chain, "of them paying both members", paying_blocks(),
          "alone", sum(1 for raw in blocks if codec.decode_header(raw[:194]).miner == solo_w.addr),
          "balances", {a.hex()[:4] + ".." + a.hex()[-4:]: v for a, v in got.items()})


@SLOW
def test_N12_the_launcher_of_a_private_test_network(tmp_path):
    """chain3/testnet/run_local.py with a short-block variant: the nodes start, the status lines
    come, the tips agree and the goose pool finds blocks; Ctrl-C (here SIGINT) stops everything."""
    import signal
    import subprocess
    import sys
    from netharness import CHAIN3, free_port
    port = free_port()
    out = tmp_path / "run"
    args = [sys.executable, os.path.join(CHAIN3, "testnet", "run_local.py"), "--out", str(out), "--every", "3",
            "--base-port", str(port), "--sync-every", "0.3", "--test-param", "BLOCK_TIME=4",
            "--test-param", f"START_TARGET={MAX >> 23}"]
    pr = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = []

    def good(ln):
        return "tips agree: yes" in ln and "pool: members 2" in ln and " blocks 0 " not in ln
    try:
        end = time.monotonic() + 120
        while time.monotonic() < end:
            ln = pr.stdout.readline()
            if not ln:
                break
            lines.append(ln)
            if good(ln):
                break
    finally:
        pr.send_signal(signal.SIGINT)
        rest, _ = pr.communicate(timeout=60)
    text = "".join(lines) + rest
    assert pr.returncode == 0, text
    assert any(good(ln) for ln in lines), text
    assert "stopping every node" in rest
    logs = sorted(os.listdir(out / "logs"))
    assert logs == ["member1.log", "member2.log", "node2.log", "pool.log", "seed.log", "solo1.log"]
    assert all("node stopped" in (out / "logs" / f).read_text() for f in logs)
    w = json.loads((out / "wallets.json").read_text())
    assert w["POOL"] == POOL.hex() and len(w["members"]) == 2
