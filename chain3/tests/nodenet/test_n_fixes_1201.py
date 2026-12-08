"""The node fix round of 2026-12-01 (spec/REVIEW-LOG.md, "Node fix round of 2026-12-01"): findings of the two reviews
that need the network part, each turned into a regression test. Nodes run in this process on ports the system picks."""
import tempfile
import time

from goosenode import Core, Limits
from goosenode.net.app import Node
from goosenode.net.client import PeerError
from goosenode.net.clock import Clock
from goosenode.net.limits import NetLimits

from chains import P, prefix
from harness import wait_until
import netharness


def _pair(tmp_path, n, core_limits=None, flaky=None, setup=None):
    """A public node A holding `n` blocks, alone, and a node B that names A as its only peer. `flaky(target)` may
    raise a PeerError for B's requests to A."""
    clock = Clock(netharness.OFFSET())
    c, blocks = prefix(n)
    ca = Core(P, str(tmp_path / "a"))
    for b in blocks:
        assert ca.offer_block(None, b, clock.now()).status == "accepted"
    lim = NetLimits(SYNC_EVERY=0.3)
    a = Node(ca, P, limits=lim, clock=clock, port=0, public=True, alone=True, start_sync=False,
             data_dir=str(tmp_path / "a"))
    a.start()
    cb = Core(P, str(tmp_path / "b"), limits=core_limits)
    b = Node(cb, P, limits=lim, clock=clock, port=0, public=False, peers=[f"http://127.0.0.1:{a.port}"],
             allow_private_peers=True, discovery=False, data_dir=str(tmp_path / "b"))
    if flaky is not None:
        orig = b.sync._call

        def call(p, method, target, obj, max_bytes, ok404=False):
            flaky(target)
            return orig(p, method, target, obj, max_bytes, ok404)
        b.sync._call = call
    if setup is not None:
        setup(b)
    b.start()
    return a, b, ca, cb


def test_R2_a_node_whose_first_body_fetch_times_out_still_reaches_its_only_peer(tmp_path):
    """Review (the reviewer's `stuck.py`): one GET /p2p/blocks that timed out left every id it named `asked` for the
    life of the connection, and a named peer's connection never ends: B stayed at height 0 for good."""
    state = {"failed": 0}

    def flaky(target):
        if target.startswith("/p2p/blocks") and state["failed"] == 0:
            state["failed"] += 1
            raise PeerError("timeout", "simulated: a large answer over a slow link")
    a, b, ca, cb = _pair(tmp_path, 60, core_limits=Limits(ASK_RETRY=1), flaky=flaky)
    try:
        assert wait_until(lambda: cb.tip.height == ca.tip.height, 30, 0.2), (cb.tip.height, len(cb.missing))
        assert state["failed"] == 1 and cb.tip.id == ca.tip.id
    finally:
        b.stop()
        a.stop()


def test_R5_local_status_shows_the_version_alarm_and_whether_it_blocks(tmp_path):
    """07 §5 "Versions": the alarm is listed in `alarms` while a newer-version chain has more work than the tip, and
    /local/status says whether it stops building blocks (`version_alarm`: null, "listed" or "blocking")."""
    from goosenode.net.jobs import CONTROL
    from harness import call, start
    core = Core(P, str(tmp_path / "n"))
    node = start(core=core, data_dir=str(tmp_path / "n"), limits=NetLimits(RATE_READ=1e6, RATE_POST=1e6))
    hd = {"X-Goose-Token": node.local_token, "Host": f"127.0.0.1:{node.port}"}
    try:
        st, _, body = call(node.port, "GET", "/local/status", headers=hd)
        assert st == 200 and body["version_alarm"] is None and "version" not in body["alarms"]
        for extra, word, ready in ((1, "listed", True), (10 ** 70, "blocking", False)):
            def job(c):
                c._version_work = c.tip.work + extra
                c._version_update()
            node.jobs.call(CONTROL, job, 10)                 # on the core thread, as the node itself would
            node.jobs.call(CONTROL, lambda c: node._refresh_now(c), 10)
            st, _, body = call(node.port, "GET", "/local/status", headers=hd)
            assert body["version_alarm"] == word and "version" in body["alarms"] and body["ready"] is ready, body
    finally:
        node.stop()


def test_R7_catching_up_posts_one_block_of_a_run_as_news_and_never_to_the_peer_it_came_from(tmp_path):
    """Review: every block taken while catching up was news for every peer, the one it came from included."""
    posts = []

    def setup(b):
        orig = b.peers.post_news

        def record(kind, payload, exclude_ip=None, exclude=None):
            if kind == "block":
                posts.append((payload, exclude))
            return orig(kind, payload, exclude_ip=exclude_ip, exclude=exclude)
        b.peers.post_news = record
    a, b, ca, cb = _pair(tmp_path, 60, setup=setup)
    try:
        assert wait_until(lambda: cb.tip.height == ca.tip.height, 30, 0.2), cb.tip.height
        assert 1 <= len(posts) <= 3, len(posts)                 # 60 blocks in one run: its last block, not 60
        assert all(ex is not None and ex.url.endswith(f":{a.port}") for _, ex in posts)
        assert all(not p.news for p in b.peers.active_peers())  # A, the only peer, got nothing back
    finally:
        b.stop()
        a.stop()


def test_R8_a_named_peer_that_claims_more_work_and_gives_no_headers_is_asked_less_often(tmp_path):
    """INTERFACE §2: such a peer costs itself points; a named one is never dropped for it, only asked less often
    (the wait doubles, up to a minute). Before the fix it was only penalised and asked every SYNC_EVERY."""
    infos = []

    def setup(b):
        orig = b.sync._call

        def call(p, method, target, obj, max_bytes, ok404=False):
            out = orig(p, method, target, obj, max_bytes, ok404)
            if target == "/p2p/info":
                infos.append(time.monotonic())
                out = dict(out, work=str(10 ** 40))                # it claims far more work than it has
            elif target.startswith("/p2p/headers"):
                out = {"headers": []}                              # and shows no headers for it
            return out
        b.sync._call = call
    a, b, ca, cb = _pair(tmp_path, 3, setup=setup)
    try:
        time.sleep(6)
        p = b.peers.active_peers()[0]
        assert p.named and p.empty >= 3                            # still asked (named), but less and less often
        assert len(infos) <= 6, len(infos)                         # every 0.3 s would be about 20
        gaps = [y - x for x, y in zip(infos, infos[1:])]
        assert gaps[-1] > 2 * gaps[0], gaps
        p.empty = 30
        b.peers.schedule(p, 1000.0)
        assert p.next_poll == 1060.0                               # never more than a minute
    finally:
        b.stop()
        a.stop()


def test_R10_an_answer_that_did_not_fit_the_budget_gives_nothing_back(tmp_path):
    """Review: when even the 503 did not fit the answer budget, `answer_taken` was still set, and the bytes that were
    never taken were given back when the answer was written: the budget drifted below zero, a little with each such
    answer, until it bounded nothing."""
    from harness import call, start
    node = start(limits=NetLimits(RATE_READ=1e6, ANSWER_PER_ADDR=20))       # not even a 503 fits
    try:
        for _ in range(5):
            r = call(node.port, "GET", "/api/status")
            assert r is not None and r[0] == 503 and r[2]["error"] == "busy"
        b = node.server.answer_budget
        assert wait_until(lambda: b.used == 0 and b.by_addr == {}, 5), (b.used, b.by_addr)
    finally:
        node.stop()


def test_R13_a_quote_with_a_fee_below_the_minimum_is_not_enough_as_post_api_tx_says(tmp_path):
    """Review: /api/quote answered enough: true for a fee below MIN_FEE, which POST /api/tx then refused. The quote
    now says enough: false with the code the send would get (E_TX_FEE, E_TX_AMOUNT, E_TX_FUNDS)."""
    from goose3.params import BURN
    from harness import call, start
    from nodehelp import rich_params
    p, ws = rich_params(P, 1, balance=10 ** 7)
    core = Core(p, str(tmp_path / "n"), first_state=p.FIRST_STATE)
    node = start(core=core, limits=NetLimits(RATE_READ=1e6, RATE_POST=1e6))
    w = ws[0]
    q = lambda amount, fee: call(node.port, "GET", f"/api/quote?from={w.addr.hex()}&amount={amount}&fee={fee}")[2]
    try:
        low = p.MIN_FEE - 1
        r = q(1000, low)
        assert r["enough"] is False and r["code"] == "E_TX_FEE" and r["total"] == str(1000 + low)
        st, _, t = call(node.port, "POST", "/api/tx", {"tx": w.send(p, BURN, 1000, low, nonce=0).encode().hex()},
                        source="127.0.0.9")
        assert t["ok"] is False and t["code"] == "E_TX_FEE"                         # the same verdict
        r = q(1000, p.MIN_FEE)
        assert r["enough"] is True and "code" not in r
        assert q(0, p.MIN_FEE)["code"] == "E_TX_AMOUNT" and q(10 ** 7, p.MIN_FEE)["code"] == "E_TX_FUNDS"
        assert all(q(a, f)["enough"] is False for a, f in ((0, p.MIN_FEE), (10 ** 7, p.MIN_FEE)))
    finally:
        node.stop()


def test_R14_the_launchers_status_line_survives_error_objects(capsys):
    """Review: testnet/run_local.py read s["tip"] unguarded; an error object from /api/status (busy, too many
    requests) killed the launcher with every node it started."""
    import importlib.util
    import os
    from netharness import CHAIN3
    spec = importlib.util.spec_from_file_location("run_local_t", os.path.join(CHAIN3, "testnet", "run_local.py"))
    rl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rl)

    class N:
        def __init__(self, name, answers):
            self.name, self.answers, self.address, self.dead_told = name, answers, bytes(32), False

        def alive(self):
            return True

        def ask(self, method, path, body=None, local=False):
            return self.answers.get(path.split("?")[0])
    err = {"ok": False, "error": "busy", "detail": "the node is busy"}
    run = rl.Run.__new__(rl.Run)
    run.params, run.t0 = P, 0
    run.nodes = [N("seed", {"/api/status": err, "/api/account": err})]
    run.pool = N("pool", {"/api/status": {"tip": "aa", "height": "3", "ready": True}, "/local/status": err})
    run.members = [N("member1", {"/api/status": err, "/local/status": {"member": {"alarms": ["pool_work"]}}})]
    run.solos = []
    run.status_line()
    out = capsys.readouterr().out
    assert "seed=?" in out and "pool=3" in out and "member1 ? alarms pool_work" in out and "tips agree: no" in out
