"""The command line: refusals, the folder lock, clean stop, SIGKILL then restart, /local/quit,
H-7 with the real core, and the template gate of N-9 in one process."""
import os
import signal
import subprocess
import sys
import time

from chains import P, prefix
from harness import call
from netharness import CHAIN3, NET, POSTER, free_port, tip_id


def run_main(*args, timeout=15):
    return subprocess.run([sys.executable, "-m", "goosenode", *args], cwd=CHAIN3, capture_output=True,
                          text=True, timeout=timeout)


def test_goosecoin_3_is_refused_with_a_sentence(tmp_path):
    r = run_main("--net", "goosecoin-3", "--data", str(tmp_path / "d"))
    assert r.returncode != 0 and "launch values" in r.stderr and "Traceback" not in r.stderr
    assert not (tmp_path / "d").exists()                    # refused before a file is touched


def test_a_listen_address_that_is_not_loopback_needs_public(tmp_path):
    r = run_main("--net", NET, "--data", str(tmp_path / "d"), "--listen", "0.0.0.0:%d" % free_port())
    assert r.returncode != 0 and "loopback" in r.stderr and "Traceback" not in r.stderr


def test_a_second_start_on_the_same_folder_is_refused_and_the_first_goes_on(net):
    a = net.node("a").start()
    second = net.node("a2")
    second.data, second.args[second.args.index("--data") + 1] = a.data, a.data
    p = subprocess.run(second.args, cwd=CHAIN3, capture_output=True, text=True, timeout=15)
    assert p.returncode != 0 and "Traceback" not in p.stderr, p.stderr
    assert "another node is using this data folder" in p.stderr, p.stderr
    assert a.status() is not None


def test_sigterm_and_sigint_stop_cleanly_with_exit_0_and_a_log_line(net):
    for sig, word in ((signal.SIGTERM, "SIGTERM"), (signal.SIGINT, "SIGINT")):
        n = net.node("s" + word).start()
        assert n.status() is not None
        t0 = time.monotonic()
        assert n.stop(sig) == 0
        assert time.monotonic() - t0 < 10
        assert f"stopping: {word}" in n.read_log() and "node stopped" in n.read_log()
        try:
            call(n.port, "GET", "/api/status")
            closed = False
        except OSError:
            closed = True
        assert closed, "the port is still open after the stop"
        n.start()                                       # the folder is free again
        n.stop()


def test_sigkill_then_restart_keeps_what_was_accepted(net):
    c, blocks = prefix(15)
    n = net.node("k", alone=True).start()
    assert n.post_blocks(blocks).count("accepted") == 15
    n.kill()
    n.start()
    assert n.tip() == (15, tip_id(P, blocks[-1]))


def test_local_quit_stops_the_node_with_exit_0(net):
    n = net.node("q", alone=True).start()
    tok = open(os.path.join(n.data, "local-token")).read().strip()
    h = {"X-Goose-Token": tok, "Host": f"127.0.0.1:{n.port}"}
    r = call(n.port, "POST", "/local/quit", {}, headers=h)
    assert r[0] == 200
    assert n.wait(15) == 0 and "asked on /local/quit" in n.read_log()


def test_H7_real_core_one_wrong_proof_of_work_bans_the_address_and_an_honest_peer_gets_through(net):
    c, blocks = prefix(3)
    n = net.node("h7", alone=True).start()
    bad = bytearray(blocks[0])
    bad[150] ^= 0xFF
    first = call(n.port, "POST", "/p2p/block", {"block": bytes(bad).hex()}, source=POSTER)
    assert first[0] == 200 and first[2]["status"] == "invalid_header"
    codes = [call(n.port, "POST", "/p2p/block", {"block": bytes(bad).hex()}, source=POSTER)[0] for _ in range(20)]
    assert set(codes) == {403}, codes                      # refused without a core job
    t0 = time.monotonic()
    r = call(n.port, "POST", "/p2p/block", {"block": blocks[0].hex()}, source="127.0.0.8")
    assert r[0] == 200 and r[2]["status"] == "accepted" and time.monotonic() - t0 < 1.0
    assert n.status() is not None


def test_N9_the_template_gate_in_one_process(tmp_path):
    from goose3.params import params_for_test
    from goosenode import Core
    from goosenode.net.app import Node, NotReady
    from goosenode.net.clock import Clock
    from goosenode.net.limits import DEFAULT
    from netharness import OFFSET
    prm = params_for_test()
    miner = b"\x07" * 32

    def start(name, **kw):
        core = Core(prm, str(tmp_path / name))
        nd = Node(core, prm, limits=DEFAULT.with_(SILENCE_SECONDS=2, SYNC_EVERY=0.3), clock=Clock(OFFSET()),
                  host="127.0.0.1", port=0, public=False, peers=[], data_dir=str(tmp_path / name), **kw)
        nd.start()
        return nd

    lonely = start("lonely", alone=False, discovery=False)
    solo = start("solo", alone=True, discovery=False)
    try:
        time.sleep(3)
        try:
            lonely.template(miner, [(miner, 1)])
            raised = False
        except NotReady:
            raised = True
        assert raised, "a node with no peer gave a template"
        assert solo.template(miner, [(miner, 1)])
    finally:
        lonely.stop()
        solo.stop()


def test_P3_the_ready_function_the_network_part_gives_to_the_mining_part(tmp_path):
    """REVIEW-LOG N-P5, fix P-3: SoloMining, Pool and PoolMember take a `ready` function. The
    network part passes `Node.ready_to_build`: the core is ready AND a peer has answered (or the
    node runs alone). Solo mining wired by the node builds blocks only while that holds."""
    import logging
    from goose3 import chain as gchain
    from goosenode import Core
    from goosenode.mine import Miner
    from goosenode.net.app import Node, NotReady
    from goosenode.net.clock import Clock
    from goosenode.net.limits import DEFAULT
    from harness import wait_until
    from netharness import OFFSET
    me = gchain.Wallet.from_int(10).addr
    nodes, started, miners, closers = [], [], [], []

    def make(name, min_work=0, **kw):
        core = Core(P, str(tmp_path / name), min_work=min_work)
        nd = Node(core, P, limits=DEFAULT.with_(SILENCE_SECONDS=2, SYNC_EVERY=0.3), clock=Clock(OFFSET()),
                  host="127.0.0.1", port=0, public=False, peers=[], data_dir=str(tmp_path / name),
                  discovery=False, **kw)
        nodes.append(nd)
        return nd

    def start(nd):
        nd.start()
        started.append(nd)

    def miner():
        m = Miner(P, 1)
        miners.append(m)
        return m

    try:
        # the function itself: both halves are needed
        lonely = make("lonely")
        assert lonely.core.ready() and not lonely.ready_to_build()        # the core is ready; no peer has answered
        lonely.heard()                                                   # a peer answers a request of ours
        assert lonely.ready_to_build()
        lonely._heard -= 3                                               # ... and then nobody for SILENCE_SECONDS
        assert not lonely.ready_to_build()
        behind = make("behind", min_work=10 ** 30, alone=True)          # alone, but the core is catching up
        assert not behind.core.ready() and not behind.ready_to_build()
        assert behind.core.template(me, [(me, 1)], lonely.clock.now()).code == "NOT_READY"
        start(behind)
        try:
            behind.template(me, [(me, 1)])
            raised = False
        except NotReady:
            raised = True
        assert raised                                                    # the core's NOT_READY is NotReady here
        # the three classes get it
        pool = lonely.pool(me, str(tmp_path / "pool"), "pool.example", checker=object())
        closers.append(pool)
        assert pool._ready == lonely.ready_to_build
        assert lonely.pool_member(miner())._ready == lonely.ready_to_build
        assert lonely.solo_mining(miner(), me)._ready == lonely.ready_to_build
        lonely.parts.clear()
        # solo mining wired by the node: nothing while no peer has answered, blocks when alone
        lonely._heard = None
        solo_l = lonely.solo_mining(miner(), me)
        start(lonely)
        time.sleep(3)
        assert lonely.core.tip.height == 0 and solo_l.found == 0 and solo_l.idle
        alone = make("alone", alone=True)
        alone.solo_mining(miner(), me)
        start(alone)
        assert wait_until(lambda: alone.core.tip.height >= 3, 20, 0.1), alone.core.tip.height
    finally:
        for m in miners:
            m.stop()
        for c in closers:
            c.close()
        for nd in nodes:
            if nd in started:
                nd.stop()
            else:
                nd.server.listener.close()
                nd.core.close()
                logging.getLogger("goosenode").removeHandler(nd.ring)
