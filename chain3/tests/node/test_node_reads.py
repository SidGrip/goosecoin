"""The read calls the network part needs: locate, waiting_ids, waiting_tx, waiting_info."""
from goose3 import chain as gchain
from goose3.params import BURN

import nodehelp
from nodehelp import NOW, open_core, plain_chain, rich_params
from helpers import fast


def test_locate_gives_the_first_id_on_the_best_chain_and_else_the_first_block(tmp_path):
    p = fast()
    c, bl = plain_chain(p, 10, sends_every=0)
    core = open_core(tmp_path, p)
    for b in bl[:8]:
        core.offer_block("p", b, NOW)
    ids = [core._bid(b[:194]) for b in bl]
    f, own = nodehelp.fork_chain(p, c, 5, 2, seed=1)
    side = core._bid(own[0][:194])
    assert core.locate([ids[7], ids[3]]) == (ids[7], 8)
    assert core.locate([ids[9], ids[8], ids[4]]) == (ids[4], 5)          # unknown ids are passed over
    assert core.locate([side, ids[2]]) == (ids[2], 3)
    assert core.locate([bytes(32), side]) == (core.id_at(core.g0), core.g0)
    assert core.locate([]) == (core.id_at(core.g0), core.g0)
    core.close()


def test_locate_refuses_what_it_cannot_use_without_raising(tmp_path):
    p = fast()
    core = open_core(tmp_path, p)
    good = core.id_at(core.g0)
    assert core.locate([good] * 64) == (good, core.g0)
    for bad in ([good] * 65, [b"short"], [good, 5], "x", None, 7, [bytearray(31)]):
        assert core.locate(bad) is None
    core.close()


def test_waiting_ids_tx_and_info(tmp_path):
    p, ws = rich_params(fast(), 4)
    core = open_core(tmp_path, p)
    f = p.MIN_FEE
    t = [ws[0].send(p, BURN, 100, f + 5, nonce=0), ws[1].send(p, BURN, 100, f + 50, nonce=0), ws[2].send(p, BURN, 100, f + 20, nonce=0)]
    admin = gchain.admin_wallet().admin_entry(p, 0)
    for i, x in enumerate(t + [admin]):
        assert core.offer_tx("x", x.encode(), NOW + i).status == "accepted"
    ids = core.waiting_ids()
    assert len(ids) == 4 and ids == [core.waiting.admin[0].txid] + [core.waiting.by_seq[q].txid for q in sorted(core.waiting.by_seq)]   # admin entries first (fix round 2026-12-01)
    assert core.waiting_ids(2) == ids[:2] and core.waiting_ids(0) == []
    assert [core.waiting_tx(i) for i in ids] == [x.encode() for x in [admin] + t]
    assert core.waiting_tx(bytes(32)) is None and core.waiting_tx("x") is None and core.waiting_tx(None) is None
    info = core.waiting_info()
    assert [row[3] for row in info] == [f + 50, f + 20, f + 5, 0]            # highest fee first, the admin entry (fee 0) last
    assert info[0] == (ids[2], 1, len(t[1].encode()), f + 50, NOW + 1)
    assert info[3][0] == ids[0] and info[3][1] == admin.type and info[0][1] == t[0].type
    assert core.waiting_info(2) == info[:2]
    core.tick(NOW + 86400 + 10)
    assert core.waiting_ids() == [ids[0]] and core.waiting_tx(ids[1]) is None       # gone with their entries
    core.close()
