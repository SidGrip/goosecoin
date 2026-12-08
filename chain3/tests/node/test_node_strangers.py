"""Brief D (input from strangers): D-1 fuzz, D-2 every list is bounded and a test fills it, D-3 no work proportional to
the height or to the waiting list."""
import collections
import random
import resource
import struct
import time

import pytest

from goose3 import chain as gchain, codec
from goose3.params import BURN

import nodehelp
from nodehelp import NOW, open_core, plain_chain, rich_params, fork_chain
from goosenode import Core, STATUSES
from helpers import fast

N_FUZZ = 20_000


def damage(rng, data, other=()):
    """A random damaged form of `data` (bytes)."""
    k = rng.randrange(9)
    b = bytearray(data)
    if k == 0:
        return bytes(b[:rng.randrange(len(b) + 1)])                       # truncated
    if k == 1:
        return bytes(b) + rng.randbytes(rng.randrange(1, 40))             # extended
    if k == 2:
        for _ in range(rng.randrange(1, 4)):
            i = rng.randrange(len(b))
            b[i] ^= 1 << rng.randrange(8)                                 # bit flips
        return bytes(b)
    if k == 3 and other:
        return rng.choice(other)                                           # valid, from another chain
    if k == 4 and len(b) > 8:
        i = rng.randrange(len(b) - 4)
        b[i:i + 4] = struct.pack("<I", rng.choice((0xFFFFFFFF, 0x7FFFFFFF, 1 << 20, 0)))   # huge counts in length fields
        return bytes(b)
    if k == 5:
        return rng.randbytes(rng.randrange(0, 600))                       # noise
    if k == 6:
        return b""
    if k == 7 and len(b) > 200:
        i = rng.randrange(194, len(b))
        return bytes(b[:i]) + rng.randbytes(rng.randrange(0, 30)) + bytes(b[i:])
    return bytes(b[::-1])


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    p, ws = rich_params(fast(), 6)
    c = gchain.Chain(p)
    blocks = []
    for i in range(12):
        txs = [ws[0].send(p, BURN, 100, p.MIN_FEE, nonce=i)] if i < 3 else []
        blocks.append(c.extend(ws[1 + i % 3].addr, txs=txs))
    p2 = fast(MIN_FEE=fast().MIN_FEE + 1)
    c2, other = plain_chain(p2, 6, sends_every=0)
    snap = gchain.make_snapshot(p, blocks and codec.decode_header(blocks[-1][:194]).time - 50, 1, [(1, bytes([1]) * 32, 0)],
                                [(1, 5000, p.SCI_TEAM)]).encode()
    txs = [ws[4].send(p, BURN, 100, p.MIN_FEE, nonce=i).encode() for i in range(3)]
    return p, ws, blocks, other, snap, txs


def rss():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss          # kilobytes


@pytest.mark.parametrize("call", ["offer_headers", "offer_block", "offer_body", "offer_tx", "offer_snapshot"])
def test_D1_20000_random_and_damaged_inputs_to_each_offer_call_never_raise_and_leave_the_store_openable(tmp_path, world, call):
    p, ws, blocks, other, snap, txs = world
    core = open_core(tmp_path, p)                                         # debug: an exception inside the core is not hidden
    seen = collections.Counter()
    rng = random.Random(call)
    for b in blocks[:5]:
        core.offer_block("seed", b, NOW)
    core.offer_headers("seed", [b[:194] for b in blocks[5:]], NOW)           # headers without bodies: bodies can be offered for them
    before = rss()
    tip0 = core.tip.id
    pool_ = {"offer_headers": [b[:194] for b in blocks], "offer_block": blocks, "offer_body": [b[194:] for b in blocks],
             "offer_tx": txs, "offer_snapshot": [snap]}[call]
    foreign = {"offer_headers": [b[:194] for b in other], "offer_block": other, "offer_body": [b[194:] for b in other],
               "offer_tx": [ws[0].send(p, BURN, 1, 1, nonce=0).encode()], "offer_snapshot": [snap[:-3]]}[call]
    ids = [core._bid(b[:194]) for b in blocks]
    for i in range(N_FUZZ):
        peer = f"f{i % 50}"
        src = rng.choice(pool_)
        data = damage(rng, src, foreign) if rng.random() < 0.9 else src
        if call == "offer_headers":
            r = core.offer_headers(peer, [data] + ([damage(rng, rng.choice(pool_), foreign)] if rng.random() < 0.3 else []), NOW)
        elif call == "offer_body":
            r = core.offer_body(peer, rng.choice(ids[5:]) if rng.random() < 0.8 else rng.randbytes(32), data, NOW)
        else:
            r = getattr(core, call)(peer, data, NOW + i)
        seen[r.status] += 1
    assert set(seen) <= set(STATUSES) and "error" not in seen, seen
    assert len(seen) >= 2, seen                                           # the inputs reached different checks
    print(call, dict(seen))
    # nothing grows without bound
    assert len(core.orphans) <= core.limits.ORPHANS_TOTAL
    assert len(core.bad) <= core.limits.BAD_HEADERS
    assert len(core.held) <= core.limits.HOLD_MAX
    assert len(core.missing) <= core.limits.MAX_MISSING
    assert len(core.waiting) <= core.limits.WAIT_TXS + core.limits.WAIT_ADMIN
    assert rss() - before < 150_000                                       # less than 150 MB more
    h = core.tip.height
    core.close()
    again = Core(p, str(tmp_path / "node"))
    assert again.tip.height == h and again.tip.height >= 5 and (call != "offer_headers" or again.tip.id)
    assert tip0 is not None
    again.close()


def test_D1_each_bad_offer_is_a_result_and_the_peer_state_stays_bounded(tmp_path, world):
    p, ws, blocks, other, snap, txs = world
    core = open_core(tmp_path, p)
    core.debug = False                                                    # the border of the call must hold on its own
    for i in range(300):
        core.peer_connected(f"x{i}", True, NOW)
        core.peer_gone(f"x{i}")
    assert len(core.peers) == 0
    for bad in (None, 5, "x", [], {}, b""):
        for fn in (core.offer_block, core.offer_tx, core.offer_snapshot):
            assert fn("p", bad, NOW).status in ("not_a_block", "malformed")
        core.offer_headers("p", bad, NOW)
        core.offer_body("p", bad, bad, NOW)
    core.close()


# ------------------------------------------------------------------------------------------------ D-2

def test_D2_the_hold_list_holds_64_blocks_and_no_more(tmp_path):
    p = fast()
    c, bl = plain_chain(p, 3, sends_every=0)
    core = open_core(tmp_path, p)
    for b in bl:
        core.offer_block("p", b, NOW)
    now = c.headers.tip_time
    for i in range(150):
        core.offer_block(f"p{i % 7}", c.build(nodehelp.wallets(1)[0].addr, time=now + 300 + i, extranonce=i + 1), now)
    assert len(core.held) == 64
    core.close()


def test_D2_unknown_parent_headers_8_per_peer_64_in_all(tmp_path):
    p = fast()
    c, bl = plain_chain(p, 3, sends_every=0)
    core = open_core(tmp_path, p)
    side = []
    cc = gchain.Chain(p)
    for i in range(40):                                                  # 40 different chains: 40 headers whose parent is unknown
        cc = gchain.Chain(p)
        cc.extend(nodehelp.wallets(1)[0].addr, extranonce=i + 1)
        side.append(cc.extend(nodehelp.wallets(1)[0].addr, extranonce=i + 1))
    for i, b in enumerate(side):
        core.offer_headers("one", [b[:194]], NOW)                          # one peer: at most 8 stay
    assert len(core.orphans) == 8
    for i, b in enumerate(side):
        core.offer_headers(f"peer{i}", [b[:194]], NOW)
    assert len(core.orphans) == 40                                         # one entry per header id: the 8 of the first peer are among the 40
    many = []
    for i in range(100, 200):
        k = gchain.Chain(p)
        k.extend(nodehelp.wallets(1)[0].addr, extranonce=i)
        many.append(k.extend(nodehelp.wallets(1)[0].addr, extranonce=i))
    for i, b in enumerate(many):
        core.offer_headers(f"q{i}", [b[:194]], NOW)
    assert len(core.orphans) == 64
    assert core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == 1       # nothing was stored for them
    core.close()


def test_D2_the_list_of_bad_headers_holds_10000_and_no_more(tmp_path):
    p = fast()
    c, bl = plain_chain(p, 2, sends_every=0)
    core = open_core(tmp_path, p)
    core.offer_block("p", bl[0], NOW)
    h = codec.decode_header(bl[1][:194])
    from goose3.pow import meets_target, pow_hash
    n, got = 1, 0
    while got < 10_300:
        h2 = h.with_(nonce=n)
        n += 1
        if meets_target(pow_hash(p, h2.encode(), h2.height), h2.target):
            continue
        core.offer_headers("p", [h2.encode()], NOW)
        got += 1
    assert len(core.bad) == 10_000
    core.close()


def test_D2_side_branches_cost_work_and_a_branch_with_less_work_is_never_stored(tmp_path):
    p = fast()
    c, bl = plain_chain(p, 12, sends_every=0)
    core = open_core(tmp_path, p)
    for b in bl:
        core.offer_block("p", b, NOW)
    rows = core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0]
    for tag in range(1, 150):
        f, own = fork_chain(p, c, 6, 5, seed=tag, tag=tag)                  # 11 blocks against 12
        assert core.offer_headers(f"p{tag % 9}", [b[:194] for b in own], NOW).status == "dropped"
    assert core.store.q("SELECT COUNT(*) FROM headers").fetchone()[0] == rows
    core.close()


def test_D2_the_waiting_list_holds_5000_entries_and_16_megabytes_at_most(tmp_path):
    p, ws = rich_params(fast(), 330)
    core = open_core(tmp_path, p)
    k = 0
    for w in ws:
        for i in range(16):
            core.offer_tx("x", w.send(p, BURN, 5, p.MIN_FEE + i, nonce=i).encode(), NOW)
            k += 1
    assert k == 5280 and len(core.waiting_txs()) == 5000 and core.waiting.bytes <= 16 * 1024 * 1024
    core.close()


def test_D2_wanted_bodies_are_bounded(tmp_path):
    p = fast()
    c, bl = plain_chain(p, 60, sends_every=0)
    core = open_core(tmp_path, p, limits=core_limits(MAX_MISSING=25))
    core.offer_headers("p", [b[:194] for b in bl], NOW)
    assert len(core.missing) <= 25
    core.close()


def core_limits(**kw):
    from goosenode import Limits
    return Limits().with_(**kw)


# ------------------------------------------------------------------------------------------------ D-3

def test_D3_an_offered_entry_costs_the_same_with_50_or_5000_entries_waiting(tmp_path):
    from goosenode import lib
    costs = {}
    for n_senders in (4, 320):
        p, ws = rich_params(fast(), n_senders + 1)
        core = open_core(tmp_path, p, name=f"n{n_senders}")
        for w in ws[:n_senders]:
            for i in range(16):
                core.offer_tx("x", w.send(p, BURN, 5, p.MIN_FEE + i, nonce=i).encode(), NOW)
        extra = [ws[n_senders].send(p, BURN, 5, p.MIN_FEE + 50, nonce=0).encode() for _ in range(1)]
        calls = []
        real = lib.check_tx
        lib.check_tx = lambda *a, **k: (calls.append(1), real(*a, **k))[1]
        t0 = time.perf_counter()
        try:
            r = core.offer_tx("y", extra[0], NOW)
            core.tick(NOW + 1)
            core.waiting_snapshot()
        finally:
            lib.check_tx = real
        costs[n_senders] = (len(core.waiting_txs()), len(calls), time.perf_counter() - t0)
        assert r.status == "accepted"
        core.close()
    (_, c1, t1), (_, c2, t2) = costs[4], costs[320]
    assert c1 == c2 == 1                                                  # one judgment, however long the list
    assert t2 < 10 * t1 + 0.05, costs


def test_D3_a_header_offer_and_tick_cost_the_same_on_a_chain_of_1000_blocks_as_on_one_of_100(tmp_path):
    p = fast()
    c, bl = plain_chain(p, 1100, sends_every=0)
    times = {}
    for n in (100, 1000):
        core = open_core(tmp_path, p, name=f"c{n}")
        core.offer_headers("p", [b[:194] for b in bl[:n]], NOW)
        for b in bl[:n]:
            core.offer_body("p", core._bid(b[:194]), b[194:], NOW)
        assert core.tip.height == n
        t0 = time.perf_counter()
        for k in range(20):
            core.offer_headers("p", [bl[n + k][:194]], NOW)
            core.tick(NOW + k)
            core.wanted(NOW + k)
            core.locate([core._bid(bl[n - 1][:194]), bytes(32)])
            core.waiting_ids()
            core.waiting_info()
            core.waiting_tx(bytes(32))
        times[n] = time.perf_counter() - t0
        core.close()
    assert times[1000] < 4 * times[100] + 0.1, times
