"""Mine for a goose pool of the private goosecoin-3 test network from your own machine.

    python3 chain3/testnet/run_member.py --pool https://POOL-HOST --peer https://NODE-HOST \
        --genesis-time T [--first-state FILE] [--threads 1] [--data DIR] [--wallet FILE]

It starts a home node (`python3 -m goosenode`, loopback only) that follows the network through
--peer and the pool, and mines for the pool with --threads threads. The pool name is the pool's
host name. The test wallet's 32-byte secret is made on this machine the first time and kept in
--wallet (default <data>/test-wallet.json); it never leaves the machine and it is for this test
network only. The sign-in is signed here for 24 hours and signed again every 12 hours. Ctrl-C
stops the node cleanly; started again with the same --data it goes on where it stopped. The node's files
are in <data>/chain-<first 16 hex digits of the CHAIN_ID>, so a new chain never opens an old one's files."""
import argparse
import http.client
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN3 = os.path.dirname(HERE)
sys.path.insert(0, CHAIN3)

from goose3 import chain as gchain, crypto, statefile  # noqa: E402
from goose3.params import get_params  # noqa: E402
from goosenode.__main__ import _file_height  # noqa: E402
from goosenode.mine.pool import signin_context, signin_message  # noqa: E402

NET = "goosecoin-3-test"
SIGNIN_SECONDS = 24 * 3600 - 300
RESIGN_SECONDS = 12 * 3600


def parse():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pool", required=True, help="the pool's address, https://host (or http://127.0.0.1:port)")
    ap.add_argument("--peer", action="append", default=[], help="a public node of the network (repeatable)")
    ap.add_argument("--genesis-time", type=int, required=True, help="the network's GENESIS_TIME")
    ap.add_argument("--first-state", help="the network's first state file (default: none, the empty first state)")
    ap.add_argument("--threads", type=int, default=1, help="threads that mine (default 1)")
    ap.add_argument("--data", default=os.path.expanduser("~/goosecoin3-fresh-member"),
                    help="the node's folder (default ~/goosecoin3-fresh-member: the network restarted with "
                         "fresh balances on 2026-12-02, and the old folder holds the old chain)")
    ap.add_argument("--wallet", help="the test wallet file (default <data>/test-wallet.json)")
    ap.add_argument("--port", type=int, default=18490, help="the node's loopback port (default 18490)")
    ap.add_argument("--allow-private-peers", action="store_true", help="for a test network on one machine")
    return ap.parse_args()


def network_params(a):
    if not a.first_state:
        return get_params(NET, genesis_time=a.genesis_time)
    with open(a.first_state, "rb") as f:
        data = f.read()
    h = _file_height(data)
    base = get_params(NET, genesis_time=a.genesis_time, genesis_height=h)
    state, h = statefile.read_state(base, data)
    return get_params(NET, genesis_time=a.genesis_time, genesis_height=h, first_state=state)


def load_wallet(path):
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"note": "goosecoin-3 TEST network wallet secret; not for goosecoin-2",
                       "secret": secrets.token_bytes(32).hex()}, f)
    with open(path) as f:
        return gchain.Wallet(bytes.fromhex(json.load(f)["secret"]))


def signin(params, wallet, name, now):
    expiry = now + SIGNIN_SECONDS
    sig = crypto.sign(wallet.sk, signin_message(params, name, expiry), signin_context(params))
    return {"addr": wallet.addr.hex(), "pk": wallet.pk.hex(), "expiry": str(expiry), "sig": sig.hex()}


def local_post(port, data_dir, path, body):
    with open(os.path.join(data_dir, "local-token")) as f:
        token = f.read().strip()
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", path, json.dumps(body), {"Host": f"127.0.0.1:{port}", "X-Goose-Token": token,
                                                "Content-Type": "application/json"})
    r = c.getresponse()
    return r.status, r.read()


def main():
    a = parse()
    name = urlsplit(a.pool).hostname
    if not name:
        raise SystemExit("--pool wants an address like https://host")
    params = network_params(a)
    wallet = load_wallet(a.wallet or os.path.join(a.data, "test-wallet.json"))
    print(f"test wallet address {wallet.addr.hex()}", flush=True)
    hello = os.path.join(a.data, "signin.json")
    with open(hello, "w") as f:
        json.dump(signin(params, wallet, name, int(time.time())), f)
    # the node's files go in a folder named after the CHAIN_ID, so a rule change that starts a new chain starts a
    # new folder by itself; the test wallet stays in --data and keeps its address
    node_dir = os.path.join(a.data, "chain-" + params.CHAIN_ID.hex()[:16])
    print(f"node folder {node_dir}", flush=True)
    args = [sys.executable, "-m", "goosenode", "--net", NET, "--data", node_dir,
            "--listen", f"127.0.0.1:{a.port}",
            "--genesis-time", str(a.genesis_time), "--join-pool", a.pool, "--signin", hello,
            "--threads", str(a.threads)]
    if a.first_state:
        args += ["--first-state", os.path.abspath(a.first_state)]
    for p in a.peer:
        args += ["--peer", p]
    if a.allow_private_peers:
        args += ["--allow-private-peers", "--rate-scale", "50"]
    proc = subprocess.Popen(args, cwd=CHAIN3)
    stop = []
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signed = time.monotonic()
    try:
        while not stop and proc.poll() is None:
            time.sleep(1)
            if time.monotonic() - signed >= RESIGN_SECONDS:
                try:
                    st, _ = local_post(a.port, node_dir, "/local/pool",
                                       {"url": a.pool, "hello": signin(params, wallet, name, int(time.time()))})
                    print(f"signed in again: {st}", flush=True)
                except OSError as e:
                    print(f"could not sign in again: {e}", flush=True)
                signed = time.monotonic()
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(20)
            except subprocess.TimeoutExpired:
                proc.kill()
    return proc.returncode or 0


if __name__ == "__main__":
    sys.exit(main())
