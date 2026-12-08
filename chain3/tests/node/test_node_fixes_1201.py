"""The node fix round of 2026-12-01 (spec/REVIEW-LOG.md, "Node fix round of 2026-12-01"): each test is a finding of the
two reviews turned into a regression test of the core."""
import struct

import pytest

from goose3.errors import BlockError

from nodehelp import NOW, feed, fork_chain, open_core, plain_chain
from goosenode import Limits, lib
from helpers import fast


@pytest.fixture(scope="module")
def params():
    return fast()


@pytest.fixture(scope="module")
def main(params):
    return plain_chain(params, 40, sends_every=0)


def hdrs(blocks):
    return [b[:194] for b in blocks]


def bid(core, b):
    return lib.codec.block_id(core.params, b[:194])


# ---------------------------------------------------------------- finding 2: a failed fetch frees its ids
def test_R2_a_failed_ask_frees_the_body_for_the_same_peer_after_a_wait_that_doubles(tmp_path, params, main):
    """Review: one failed body fetch stopped catching up for good (ids stayed `asked` for the life of the connection,
    and a named peer's connection never ends). 07 §5 now: an ask that failed frees the body; the same peer is asked
    again after ASK_RETRY, doubling with each failure up to ASK_RETRY_MAX."""
    c, blocks = main
    core = open_core(tmp_path, params)
    lim = core.limits
    core.peer_connected("A", True, NOW)
    core.offer_headers("A", hdrs(blocks[:5]), NOW)
    w = core.wanted(NOW)
    assert len(w) == 5 and all(who == ["A"] for _, who in w)
    for b, _ in w:
        core.asked("A", b, NOW)
    assert core.wanted(NOW + 1) == []                                   # open asks: not asked twice
    for b, _ in w:
        core.ask_failed("A", b, NOW + 1)                                # the fetch failed (a timeout, a 503)
    assert core.wanted(NOW + 1 + lim.ASK_RETRY - 1) == []               # not hammered ...
    assert len(core.wanted(NOW + 1 + lim.ASK_RETRY)) == 5               # ... but asked again after the wait
    t = NOW + 1 + lim.ASK_RETRY
    b0 = w[0][0]
    core.asked("A", b0, t)
    core.ask_failed("A", b0, t)
    assert b0 not in dict(core.wanted(t + 2 * lim.ASK_RETRY - 1))       # the second wait is twice as long
    assert b0 in dict(core.wanted(t + 2 * lim.ASK_RETRY))
    for k in range(10):                                                 # and never longer than ASK_RETRY_MAX
        t += lim.ASK_RETRY_MAX
        core.asked("A", b0, t)
        core.ask_failed("A", b0, t)
    assert b0 not in dict(core.wanted(t + lim.ASK_RETRY_MAX - 1))
    assert b0 in dict(core.wanted(t + lim.ASK_RETRY_MAX))
    # the body comes: an ask_failed after that changes nothing
    core.offer_block("A", blocks[0], t)
    core.ask_failed("A", b0, t)
    assert b0 not in dict(core.wanted(t + 10 ** 4))
    core.close()


def test_R2_an_ask_that_times_out_counts_as_failed_and_peers_never_asked_come_first(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    lim = core.limits
    core.offer_headers("a", hdrs(blocks[:1]), NOW)
    b0 = bid(core, blocks[0])
    for q in "abcde":
        core.peer_connected(q, True, NOW)
    assert core.wanted(NOW) == [(b0, ["a", "b", "c"])]
    for q in "abc":
        core.asked(q, b0, NOW)
    # no answer within ASK_TIMEOUT: the asks are over; d and e were never asked and come first
    assert core.wanted(NOW + lim.ASK_TIMEOUT) == [(b0, ["d", "e"])]
    assert core.wanted(NOW + lim.ASK_TIMEOUT + lim.ASK_RETRY) == [(b0, ["d", "e", "a"])]
    for q in "de":
        core.asked(q, b0, NOW + 300)
    core.ask_failed("d", b0, NOW + 301)
    assert core.wanted(NOW + 301) == [(b0, ["a", "b"])]                 # d's slot is free at once, for another peer
    core.close()


def test_R2_reviewer_script_asked(tmp_path, params):
    """The reviewer's script `asked.py`: after a failed fetch the five bodies were never wanted again (until the
    headers were forgotten after 24 hours)."""
    c, blocks = plain_chain(params, 5, sends_every=0)
    core = open_core(tmp_path, params)
    core.peer_connected("A", True, NOW)
    core.offer_headers("A", hdrs(blocks), NOW)
    w = core.wanted(NOW)
    assert len(w) == 5
    for b, _ in w:
        core.asked("A", b, NOW)                         # the fetch then fails and nobody says so
    for dt in (3600, 86399):
        assert len(core.wanted(NOW + dt)) == 5
    core.close()


# ---------------------------------------------------------------- findings 3 and 4: the side bound and catching up
def test_R3_headers_ahead_of_the_tip_do_not_count_against_the_side_bound_and_no_hash_is_wasted(tmp_path, params):
    """Review (the reviewer's `side_trim.py`, at reduced scale: SIDE_BLOCKS 4096 -> 100, header batches 3000 -> 80,
    bodies per round 512 -> 20): headers of the best header chain ahead of the tip were counted against the bound and
    trimmed right after their proof of work was checked; the next batch was `unknown_parent`, and most hashing was
    wasted. Now every batch is taken, each header is hashed once, and the node reaches the end."""
    c, blocks = plain_chain(params, 260, sends_every=0)
    core = open_core(tmp_path, params, limits=Limits(SIDE_BLOCKS=100))
    core.peer_connected("A", True, NOW)
    lib.POW_CALLS[0] = 0
    ids = [bid(core, b) for b in blocks]
    for frm in range(0, len(blocks), 80):
        r = core.offer_headers("A", hdrs(blocks[frm:frm + 80]), NOW)
        assert r.status == "accepted", (frm, r)
        assert not [e for e in r.events if e.kind == "side_trimmed"]
        assert core.header(ids[min(frm + 79, len(ids) - 1)]) is not None
        want = {b for b, _ in core.wanted(NOW)}
        n = 0
        for b, i in zip(blocks, ids):
            if i in want and n < 20:
                assert core.offer_block("A", b, NOW).status == "accepted"
                n += 1
    assert lib.POW_CALLS[0] == len(blocks)                   # each header hashed once: nothing trimmed and fetched again
    for b in blocks:
        core.offer_block("A", b, NOW)
    assert core.tip.height == 260 and core.tip.id == ids[-1]
    assert len(core.side) == 0
    core.close()


def test_R3_the_bound_still_trims_side_branches_that_are_not_the_way_forward(tmp_path, params):
    """The exemption is only for the chain with the most work, when it is ahead of the tip: other kept branches
    still count, and the weakest leaf still goes first."""
    c, blocks = plain_chain(params, 30, sends_every=0)
    core = open_core(tmp_path, params, limits=Limits(SIDE_BLOCKS=10))
    feed(core, blocks[:20])
    # two branches of headers from height 10, both ahead of the tip: the first taken is the way forward and does not
    # count; the second does, and is trimmed down to the bound from its end
    branches = []
    for tag in (3, 4):
        c2, own = fork_chain(params, c, 10, 11, tag=tag)
        assert core.offer_headers("x", hdrs(own), NOW).status == "accepted"
        branches.append([bid(core, b) for b in own])
    assert all(core.header(i) is not None for i in branches[0])
    assert len(core.side) == 22                     # the call that took the second branch does not trim it
    core.offer_headers("x", hdrs(blocks[20:21]), NOW)    # a later call does, from the end of the second branch
    assert len(core.side) == 21 and core.header(branches[1][-1]) is None   # 11 ahead + 10 counted (one new header)
    assert all(core.header(i) is not None for i in branches[0])
    # our chain moves on: neither branch is ahead any more, and the bound holds for all that is kept
    feed(core, blocks[20:30])
    assert core.tip.id == bid(core, blocks[29])
    assert len(core.side) <= 10
    core.close()


def test_R4_a_block_on_the_tip_is_never_trimmed_by_the_call_that_took_its_header(tmp_path, params):
    """Review (the reviewer's `trim_new.py`): with the side bound full of headers ahead of the tip, a competing block
    on the tip was stored, trimmed at once as the weakest leaf, and `_offer_block` then read None: AttributeError,
    answered INTERNAL with an alarm."""
    c, blocks = plain_chain(params, 30, sends_every=0)
    core = open_core(tmp_path, params, limits=Limits(SIDE_BLOCKS=10))
    core.debug = True                                       # a bug raises instead of being answered INTERNAL
    feed(core, blocks[:5], peer="a")
    assert core.offer_headers("a", hdrs(blocks[5:15]), NOW).status == "accepted"
    c2, own = fork_chain(params, c, 5, 1, tag=7)
    r = core.offer_block("b", own[0], NOW)
    assert r.status == "accepted" and r.code is None, r
    assert not core.alarms()
    assert core.tip.id == bid(core, own[0])
    # the bound with a smaller margin: a header of a branch that is not ahead, stored and trimmed by later calls only
    core.close()


# ---------------------------------------------------------------- finding 5: the version alarm (07 §5, B-9)
def _version_header(core, raw):
    """`raw` with its version raised by one and a nonce that meets its target again."""
    hb = bytearray(raw[:194])
    struct.pack_into("<H", hb, 0, struct.unpack_from("<H", hb, 0)[0] + 1)
    for n in range(1 << 20):
        struct.pack_into("<Q", hb, 186, n)
        try:
            lib.check_pow(core.params, lib.codec.decode_header(bytes(hb)), bytes(hb))
            return bytes(hb)
        except BlockError:
            pass
    raise AssertionError("no nonce")


def test_R5_one_cheap_newer_version_header_raises_the_alarm_but_does_not_stop_templates(tmp_path, params):
    """Review (the reviewer's `version.py`): one header with a newer version and one block of work made ready() False
    until a restart, stopping every pool and miner. Now the alarm is listed and logged, and blocks are still built."""
    from goose3 import chain as gchain
    c, blocks = plain_chain(params, 6, sends_every=0)
    core = open_core(tmp_path, params)
    feed(core, blocks[:5])
    hb = _version_header(core, blocks[5])
    r = core.offer_headers("stranger", [hb], NOW)
    assert (r.status, r.code, r.penalty) == ("invalid_header", "E_VERSION", 0)
    assert [a["kind"] for a in core.alarms()] == ["version"] and core.alarms()[0]["blocking"] is False
    assert any(e.kind == "alarm" for e in r.events)
    assert core.ready(NOW) is True and core.version_state() == "listed"
    me = gchain.Wallet.from_int(5).addr
    assert core.template(me, [(me, 1)], NOW).code is None
    # the next block of our own chain: the newer-version header is no longer ahead, the alarm is over by itself
    r = core.offer_block("p", blocks[5], NOW)
    assert r.status == "accepted" and core.alarms() == [] and core.version_state() is None
    assert any(e.kind == "alarm_cleared" for e in r.events)
    core.close()


def test_R5_a_newer_version_chain_more_than_the_lead_ahead_stops_templates_until_the_tip_catches_up(tmp_path, params):
    from goose3 import chain as gchain
    p2 = fast(VERSION_SCHEDULE=((0, 1), (5, 2)))
    c2, newer = plain_chain(p2, 16, sends_every=0)
    core = open_core(tmp_path, params)
    lead = core.limits.VERSION_LEAD
    feed(core, newer[:4])
    me = gchain.Wallet.from_int(5).addr
    # exactly VERSION_LEAD blocks ahead: listed, not blocking
    core.offer_headers("p", hdrs(newer[4:4 + lead]), NOW)
    assert core.version_state() == "listed" and core.ready(NOW)
    # one more: the network has moved on
    r = core.offer_headers("p", hdrs(newer[4:5 + lead]), NOW)
    assert r.code == "E_VERSION" and core.version_state() == "blocking"
    assert core.ready(NOW) is False and core.template(me, [(me, 1)], NOW).code == "NOT_READY"
    assert core.alarms()[0]["blocking"] is True
    # blocks of our own version from other miners move the tip: listed again, then over
    f, own = fork_chain(params, c2, 4, 1 + lead, seed=3)
    feed(core, own[:2])
    assert core.version_state() == "listed" and core.ready(NOW) is True
    feed(core, own[2:])
    assert core.version_state() is None and core.alarms() == [] and core.ready(NOW)
    core.close()


# ---------------------------------------------------------------- finding 7: news is a new tip only
def test_R7_only_a_block_that_became_the_tip_is_relayed(tmp_path, params, main):
    """Review: every accepted block was marked for relay, side blocks too. INTERFACE §2 "News": a node posts the
    block of a new tip."""
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:5])
    r = core.offer_block("p", blocks[5], NOW)
    assert r.status == "accepted" and r.relay is True                     # our new tip
    c2, own = fork_chain(params, c, 5, 1, tag=4)
    r = core.offer_block("q", own[0], NOW)
    assert r.status == "dropped" and r.relay is False                     # a block at the tip's height: no more work
    c3, side = fork_chain(params, c, 4, 3, tag=5)
    assert core.offer_headers("q", hdrs(side), NOW).status == "accepted"  # a branch ahead, as headers
    r = core.offer_body("q", bid(core, side[0]), side[0][194:], NOW)
    assert r.status == "accepted" and r.relay is False                    # valid, but on the side: not news
    r = core.offer_body("q", bid(core, side[1]), side[1][194:], NOW)
    assert r.status == "accepted" and r.relay is False                    # equal work with the tip: the tip stays
    r = core.offer_body("q", bid(core, side[2]), side[2][194:], NOW)
    assert r.status == "accepted" and r.relay is True and core.tip.id == bid(core, side[2])
    core.close()


# ---------------------------------------------------------------- finding 9: GET /p2p/waiting lists every entry
def test_R9_waiting_ids_lists_admin_entries_then_sends(tmp_path):
    """Review: `/p2p/waiting` listed at most 5,000 ids in arrival order with admin entries last, so with a full list
    of sends the admin entries and the newest entries could never be pulled. Now admin entries come first, then
    sends, and the listing holds every list (5,000 + 8)."""
    from goose3 import chain as gchain
    from goosenode.net.limits import NetLimits
    from helpers import short
    from nodehelp import rich_params, sends
    p, ws = rich_params(short(), 2)
    core = open_core(tmp_path, p, first_state=p.FIRST_STATE)
    s0 = sends(p, ws[0], 3)
    admin = gchain.admin_wallet().admin_entry(p, 0)
    order = [s0[0], s0[1], admin, s0[2]]                                 # the order they come in
    for t in order:
        assert core.offer_tx("x", t.encode(), NOW).status == "accepted", t
    txid = lambda t: p.H("txid", t.core)
    assert core.waiting_ids() == [txid(admin)] + [txid(s) for s in s0]
    assert core.waiting_ids(2) == [txid(admin), txid(s0[0])]
    assert NetLimits().WAITING_MAX == core.limits.WAIT_TXS + core.limits.WAIT_ADMIN
    core.close()


# ---------------------------------------------------------------- finding 11: checkpoint verdicts at start
def test_R11_a_checkpoint_conflict_at_start_is_not_remembered_across_a_restart_with_other_checkpoints(tmp_path, params, main):
    """Review: the blocks a checkpoint made the node give up at start were stored as INVALID/CHECKPOINT for good, so
    a restart with other checkpoints (a corrected release) still refused them. Now the verdict is kept in memory, as
    for a header refused at run time."""
    c, blocks = main
    f, own = fork_chain(params, c, 5, 8, seed=1)
    core = open_core(tmp_path, params)
    feed(core, blocks[:5])
    feed(core, own)
    core.close()
    core = open_core(tmp_path, params, checkpoints=[(6, c.headers.ids[6])])
    assert core.tip.height == 5
    assert core.offer_block("q", own[0], NOW).status == "checkpoint"            # refused while that checkpoint holds
    core.close()
    core = open_core(tmp_path, params)                                          # restarted without it
    assert core.tip.height == 5 and core.alarms() == []
    assert [r.status for r in feed(core, own)] == ["accepted"] * 8
    assert core.tip.height == 13 and core.tip.id == bid(core, own[-1])
    core.close()


def test_R11_a_verdict_an_earlier_version_stored_is_judged_afresh(tmp_path, params, main):
    c, blocks = main
    core = open_core(tmp_path, params)
    feed(core, blocks[:3])
    core._mark_invalid(core.tree.get(bid(core, blocks[2])), "CHECKPOINT", child_code="CHECKPOINT")   # as before the fix
    with core.store.tx(full=False):
        core.store.set_best(2, [])
    core.close()
    core = open_core(tmp_path, params)
    assert core.status(bid(core, blocks[2])) == "unknown"
    assert core.offer_block("p", blocks[2], NOW).status == "accepted" and core.tip.height == 3
    core.close()


# ---------------------------------------------------------------- finding 15: the snapshot id
def test_R15_the_snapshot_id_is_the_one_interface_defines_in_the_answer_and_in_the_event(tmp_path):
    """Review: POST /p2p/snapshot answered `id` null, and the core's `snapshot` event named a snapshot by SHA-256
    while INTERFACE §2 defines SHA3-256 tagged "goosecoin|snapshot|". Both now carry the defined id."""
    import hashlib
    from goose3 import chain as gchain
    from goosenode.net import entries
    from nodehelp import rich_params
    p, ws = rich_params(fast(), 2)
    core = open_core(tmp_path, p)
    c = gchain.Chain(p)
    for i in range(10):
        core.offer_block("p", c.extend(ws[0].addr), NOW)
    t = core.tip.time
    snap = lambda e, b: gchain.make_snapshot(p, e, b, [(1, bytes([1]) * 32, 0)], [(1, 5000, p.SCI_TEAM)]).encode()
    sid = lambda raw: hashlib.sha3_256(b"goosecoin|snapshot|" + raw).digest()
    s1 = snap(t - 100, 3)
    r = core.offer_snapshot("p", s1, NOW)
    assert r.status == "accepted" and r.id == sid(s1) == entries.snapshot_id(s1)
    assert core.offer_snapshot("p", s1, NOW).id == sid(s1)                       # known: the same id
    assert core.offer_snapshot("p", b"junk", NOW).id == sid(b"junk")             # the id is of the bytes
    # kept aside (early), then the waiting one at the next tip: the event names it by the same id
    s2 = snap(t + 30, 4)
    r = core.offer_snapshot("p", s2, t + 60)
    assert r.status == "early" and r.id == sid(s2)
    r = core.offer_block("p", c.extend(ws[0].addr, time=t + 40), t + 60)
    ev = [e for e in r.events if e.kind == "snapshot"]
    assert ev and ev[0].data["id"] == sid(s2)
    core.close()
