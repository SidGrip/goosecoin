"""P-3 and P-4 of FIX-POOL-1: ready comes from outside; a member checks its pool."""

from goose3 import chain as gchain
from goosenode.mine.member import AHEAD_SECONDS, SHARES_PER_SECOND, REFRESH_SECONDS
from goosenode.mine.miner import Miner
from goosenode.mine.solo import SoloMining
from nodehelp import NOW, open_core
from poolhelp import Env, Rig, find_nonce
from test_member import Rigged, work_of
from helpers import fast


def test_P3_work_is_not_ready_while_the_function_of_the_network_part_says_so_though_the_core_is_ready(tmp_path):
    flag = {"ok": True}
    env = Env(tmp_path, ready=lambda now: flag["ok"])
    s = env.session(1)["session"]
    assert env.pool.work(s, NOW)["ok"]
    flag["ok"] = False
    assert env.core.ready(NOW) and env.pool.work(s, NOW + 31)["error"] == "not_ready"
    flag["ok"] = True
    assert env.pool.work(s, NOW + 31)["ok"]
    env.close()


def test_P3_a_share_for_earlier_work_counts_while_not_ready_but_no_block_is_offered(tmp_path):
    flag = {"ok": True}
    env = Env(tmp_path, ready=lambda now: flag["ok"])
    r = Rig(env, 1)
    w = env.pool.work(r.session, NOW)
    base = w["header"][:186]
    n = find_nonce(env.p, base, int.from_bytes(w["target"], "big"))        # a block's worth
    flag["ok"] = False
    res = env.pool.share(r.session, w["job"], n, NOW + 1)
    assert res == {"ok": True, "block": False} and env.core.tip.height == 0
    assert env.pool.status(NOW + 1)["shares"] == 1 and env.pool.status(NOW + 1)["blocks_found"] == 0
    flag["ok"] = True
    n2 = find_nonce(env.p, base, int.from_bytes(w["target"], "big"), n + 1)
    assert env.pool.share(r.session, w["job"], n2, NOW + 2) == {"ok": True, "block": True}
    env.close()


def test_P3_block_is_true_only_when_the_core_took_the_block(tmp_path):
    env = Env(tmp_path)
    r = Rig(env, 1)
    env.core.offer_block = lambda *a: type("R", (), {"status": "invalid_block", "code": "E", "id": None})()
    assert r.share(block=True) == {"ok": True, "block": False}
    assert env.pool.status(NOW)["blocks_found"] == 0 and env.pool.status(NOW)["shares"] == 1
    env.close()


def test_P3_solo_mining_builds_no_work_while_its_ready_function_says_no(tmp_path):
    p = fast()
    core = open_core(tmp_path, p)
    m = Miner(p, 1)
    solo = SoloMining(core, m, gchain.Wallet.from_int(10).addr, ready=lambda now: False)
    assert core.ready(NOW)
    solo.tick(NOW)
    assert solo.serial == 0
    m.stop()
    core.close()


def test_P3_the_member_asks_for_nothing_while_its_ready_function_says_no(tmp_path):
    r = Rigged(tmp_path)
    r.miner.set_threads(0)
    r.settle(NOW)
    assert r.member.job is not None
    r.member._ready = lambda now: False
    assert r.member.actions(NOW + 40) == [] and r.member.job is None
    r.member._ready = lambda now: True
    assert [a[0] for a in r.member.actions(NOW + 41)] == ["work"]
    r.close()


def test_P4_work_on_an_unknown_parent_is_mined_for_20_seconds_then_alarm_pool_ahead(tmp_path):
    r = Rigged(tmp_path, fallback=True)
    r.miner.set_threads(0)
    c = gchain.Chain(r.p)
    b1 = c.extend(gchain.Wallet.from_int(70).addr)
    r.env.core.offer_block("x", b1, NOW)                              # the pool is one block ahead; we never learn it
    r.settle(NOW + 1)
    assert r.member.job is not None and r.member.ahead is not None
    assert r.member.actions(NOW + 1 + AHEAD_SECONDS - 1) is not None and r.member.alarms == []
    r.member.actions(NOW + 1 + AHEAD_SECONDS)
    assert [a["kind"] for a in r.member.alarms] == ["pool_ahead"] and r.member.job is None
    assert r.member.mode == "alone"
    r.close()


def test_P4_when_the_node_learns_the_parent_in_time_there_is_no_alarm(tmp_path):
    r = Rigged(tmp_path)
    r.miner.set_threads(0)
    c = gchain.Chain(r.p)
    b1 = c.extend(gchain.Wallet.from_int(70).addr)
    r.env.core.offer_block("x", b1, NOW)
    r.settle(NOW + 1)
    r.mcore.offer_block("x", b1, NOW + 5)
    r.member.actions(NOW + 5 + AHEAD_SECONDS + 10)
    assert r.member.alarms == [] and r.member.ahead is None
    r.close()


def test_M03_a_share_target_harder_than_one_64th_is_refused(tmp_path):
    r = Rigged(tmp_path)
    good = work_of(r)
    t = int.from_bytes(good["target"], "big")
    for bad in (t * 8, t, t - 1):
        assert "harder" in r.member.check_work(dict(good, share_target=bad.to_bytes(32, "big")))
    assert r.member.check_work(good) is None
    r.close()


def test_M08_work_is_asked_for_again_after_30_seconds(tmp_path):
    r = Rigged(tmp_path)
    r.miner.set_threads(0)
    r.settle(NOW)
    assert r.step(NOW + REFRESH_SECONDS - 1) == [] and [a[0] for a in r.step(NOW + REFRESH_SECONDS)] == ["work"]
    r.close()


def test_M10_nothing_is_handed_in_for_an_old_job(tmp_path):
    r = Rigged(tmp_path)
    r.miner.set_threads(0)
    r.settle(NOW)
    job = r.member.job
    r.miner._found.append(("an old job", 5, bytes(32), False))
    r.miner._found.append((job, 6, bytes(32), False))
    sent = [a for a in r.member.actions(NOW) if a[0] == "share"]
    assert [a[2:] for a in sent] == [(job, 6)]
    r.close()


def test_M11_at_most_10_shares_a_second_are_sent(tmp_path):
    r = Rigged(tmp_path)
    r.miner.set_threads(0)
    r.settle(NOW)
    for i in range(50):
        r.miner._found.append((r.member.job, i, bytes(32), False))
    per_second = []
    for sec in range(4):
        per_second.append(len([a for a in r.member.actions(NOW + sec) if a[0] == "share"])
                          + len([a for a in r.member.actions(NOW + sec) if a[0] == "share"]))
    assert max(per_second) <= 10 and SHARES_PER_SECOND <= 10 and sum(per_second) == 32
    r.close()


def test_M12_the_target_field_must_be_the_headers_own(tmp_path):
    r = Rigged(tmp_path)
    good = work_of(r)
    other = (int.from_bytes(good["target"], "big") // 2).to_bytes(32, "big")
    assert r.member.check_work(dict(good, target=other)) == "the target does not match the header"
    r.close()
