"""SoloMining (brief, "SoloMining")."""
import time

from goose3 import chain as gchain
from goosenode.mine.miner import Miner
from goosenode.mine.solo import SoloMining
from nodehelp import NOW, open_core
from helpers import fast


def run(solo, core, now, until, secs=60):   # a ceiling, not a wait: it returns the moment `until` holds
    end = time.time() + secs
    while not until() and time.time() < end:
        solo.tick(now)
        time.sleep(0.01)
    return until()


def test_it_mines_blocks_on_the_tip_and_asks_again_at_once_when_the_tip_changes(tmp_path):
    p = fast()
    core = open_core(tmp_path, p)
    me = gchain.Wallet.from_int(10).addr
    m = Miner(p, 2)
    solo = SoloMining(core, m, me)
    assert run(solo, core, NOW, lambda: core.tip.height >= 5)
    assert solo.found >= 5
    # a block of somebody else moves the tip: the next tick gives the miner a job on it, with no
    # 30 s wait
    other = gchain.Chain(p)
    for b in core.blocks_from(1, 10 ** 8):
        other.accept(b)
    ob = other.extend(gchain.Wallet.from_int(11).addr, extranonce=9)
    h = core.tip.height
    m.clear_job()                                           # nothing runs on the old tip meanwhile
    core.offer_block("x", ob, NOW)
    assert core.tip.height == h + 1
    solo.tick(NOW)
    assert solo.tip_id == core.tip.id
    m.stop()
    core.close()


def test_a_new_template_every_15_seconds(tmp_path):
    p = fast()
    core = open_core(tmp_path, p)
    m = Miner(p, 1)
    solo = SoloMining(core, m, gchain.Wallet.from_int(10).addr)
    m.set_job("x", bytes(194), 0)
    solo.tick(NOW + 10 ** 6)
    s0 = solo.serial
    solo.tick(NOW + 10 ** 6 + 14)
    assert solo.serial == s0
    solo.tick(NOW + 10 ** 6 + 15)
    assert solo.serial == s0 + 1
    m.stop()
    core.close()


def test_it_builds_nothing_while_the_core_is_not_ready(tmp_path):
    p = fast()
    core = open_core(tmp_path, p, min_work=10 ** 12)         # catching up: 07 §2
    assert not core.ready(NOW)
    m = Miner(p, 1)
    solo = SoloMining(core, m, gchain.Wallet.from_int(10).addr)
    solo.tick(NOW)
    time.sleep(0.2)
    assert solo.serial == 0 and m.poll() == [] and core.tip.height == 0
    m.stop()
    core.close()


def test_the_core_takes_what_the_miner_found_and_blocks_on_a_tip_that_is_gone_are_not_offered(tmp_path):
    p = fast()
    core = open_core(tmp_path, p)
    m = Miner(p, 1)
    solo = SoloMining(core, m, gchain.Wallet.from_int(10).addr)
    run(solo, core, NOW, lambda: core.tip.height >= 2)
    assert solo.last[0] == "accepted" and solo.found == core.tip.height
    m.stop()
    core.close()
