"""Brief S (on disk) and ST (states): the store, its crash safety, state files and their replay."""
import hashlib
import os
import pickle
import random
import signal
import subprocess
import sys
import time
import tracemalloc

import pytest

from goose3 import chain as gchain
from goose3.errors import NodeFault
from goose3.state import state_root_naive

import nodehelp
from nodehelp import NOW, feed, open_core, plain_chain
from goosenode import Core, Limits, store as gstore
from helpers import fast

HERE = os.path.dirname(os.path.abspath(__file__))
CHILD = os.path.join(HERE, "killchild.py")


@pytest.fixture(scope="module")
def params():
    return fast()


@pytest.fixture(scope="module")
def chain300(params):
    return plain_chain(params, 300)


def test_S1_one_sqlite_file_in_wal_mode(tmp_path, params):
    core = open_core(tmp_path, params)
    mode = core.store.q("PRAGMA journal_mode").fetchone()[0]
    sync = core.store.q("PRAGMA synchronous").fetchone()[0]
    assert os.path.exists(tmp_path / "node" / gstore.DB_NAME) and mode == "wal"
    assert sync == 2                                  # FULL while no block is being stored
    core.close()


def _file_bytes(d):
    return {fn: hashlib.sha256(open(os.path.join(d, fn), "rb").read()).hexdigest() for fn in sorted(os.listdir(d))}


@pytest.mark.parametrize("what", ["schema", "chain_id", "params_hash"])
def test_S1_refuses_a_mismatch_and_changes_nothing(tmp_path, params, what):
    core = open_core(tmp_path, params)
    core.close()
    d = str(tmp_path / "node")
    db = gstore.sqlite3.connect(os.path.join(d, gstore.DB_NAME))
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    key = {"schema": "schema", "chain_id": "chain_id", "params_hash": "params_hash"}[what]
    db.execute("UPDATE meta SET v=? WHERE k=?", (b"9" if what == "schema" else b"x" * 32, key))
    db.commit()
    db.close()
    before = _file_bytes(d)
    with pytest.raises(gstore.StoreMismatch):
        Core(params, d)
    assert _file_bytes(d) == before


def test_S1_refuses_another_network(tmp_path, params):
    open_core(tmp_path, params).close()
    other = fast(MIN_FEE=params.MIN_FEE + 1)
    with pytest.raises(gstore.StoreMismatch):
        Core(other, str(tmp_path / "node"))


def test_S2_headers_bodies_best_chain_and_state_files_are_stored(tmp_path, params, chain300):
    c, blocks = chain300
    core = open_core(tmp_path, params)
    feed(core, blocks[:120])
    q = core.store.q
    assert q("SELECT COUNT(*) FROM headers").fetchone()[0] == 121        # the first block and 120 more
    assert q("SELECT COUNT(*) FROM bodies").fetchone()[0] == 120
    assert q("SELECT COUNT(*) FROM best").fetchone()[0] == 121
    assert [r[1] for r in core.store.statefiles()] == [100]
    row = core.store.header(core.tip.id)
    assert row[7] == NOW and row[8] > 0                                  # seen, and the order it was first seen in
    core.close()


def test_S2_chain_work_is_an_unbounded_integer(tmp_path, params):
    core = open_core(tmp_path, params)
    big = 2 ** 300 + 12345
    with core.store.tx():
        core.store.insert_header(b"\x07" * 32, 5, b"\x00" * 32, bytes(194), big, gstore.HEADER, 1)
    assert gstore.work_from_bytes(core.store.header(b"\x07" * 32)[4]) == big
    core.close()


def _tip_ok(params, d, blocks_by_id):
    """Open without any repair step: the tip is a fully valid block whose body is stored and whose state root is the
    header's."""
    core = Core(params, d)
    core.debug = True
    assert core.store.has_body(core.tip.id) or core.tip.height == 0
    assert state_root_naive(params, core.tip.state) == core.tip.header[146:178]
    h = core.tip.height
    # the best chain is complete below the tip and every block of it is stored
    assert core.store.q("SELECT COUNT(*) FROM best").fetchone()[0] == h + 1
    core.close()
    return h


def _run_child(d, blocks_file, kill_after, env=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.Popen([sys.executable, CHILD, d, blocks_file], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=e)
    t0 = time.time()
    if kill_after is None:
        return p.communicate()[0].decode()
    while time.time() - t0 < kill_after and p.poll() is None:
        time.sleep(0.002)
    if p.poll() is None:
        p.send_signal(signal.SIGKILL)
    out = p.communicate()[0].decode()
    return out


def _kill_rounds(tmp_path, params, chain300, rounds, seed):
    c, blocks = chain300
    bf = str(tmp_path / "blocks.pickle")
    pickle.dump(blocks, open(bf, "wb"))
    rng = random.Random(seed)
    # how long a whole run takes, to spread the kills over it
    d0 = str(tmp_path / "probe")
    t = time.time()
    _run_child(d0, bf, None)
    whole = time.time() - t
    heights = []
    for i in range(rounds):
        d = str(tmp_path / f"n{i % 4}") if i % 2 else str(tmp_path / f"fresh{i}")
        _run_child(d, bf, rng.uniform(0.0, whole))
        h = _tip_ok(params, d, None)
        heights.append(h)
    return heights


def test_S3_kill_during_a_run_leaves_a_valid_tip(tmp_path, params, chain300):
    heights = _kill_rounds(tmp_path, params, chain300, 40, 5)
    assert max(heights) > 0 and len(set(heights)) > 5          # the kills landed at different places


@pytest.mark.slow
def test_S3_kill_during_a_run_leaves_a_valid_tip_400(tmp_path, params, chain300):
    _kill_rounds(tmp_path, params, chain300, 400, 6)


@pytest.mark.parametrize("name,n", [("after_state_file", 1), ("after_state_file", 2), ("before_commit", 99), ("before_commit", 102),
                                     ("after_commit", 102), ("after_commit", 103), ("before_commit", 250)])
def test_S3_kill_at_a_named_point(tmp_path, params, chain300, name, n):
    c, blocks = chain300
    bf = str(tmp_path / "b.pickle")
    pickle.dump(blocks, open(bf, "wb"))
    d = str(tmp_path / "n")
    _run_child(d, bf, 30, env={"GOOSE_CRASH_AT": f"{name}:{n}"})
    h = _tip_ok(params, d, None)
    # two transactions of the store itself come before block 1 (the schema and the first block)
    if name == "before_commit":
        assert h == n - 3                               # the block that was being committed is absent
    if name == "after_commit":
        assert h == n - 2                               # and is whole once its commit has returned
    if name == "after_state_file":
        assert h == 100 * n - 1                         # the file of height 100 was written, the block was not committed
    # the unlisted state file of a crash after the file and before the listing is gone after the next open
    listed = {x[2] for x in gstore.Store(d, params.CHAIN_ID, params.PARAMS_HASH).statefiles()}
    on_disk = {f for f in os.listdir(d) if f.startswith("state-")}
    assert on_disk == listed


def test_S4_a_state_file_that_is_not_listed_is_deleted_at_open(tmp_path, params, chain300):
    c, blocks = chain300
    core = open_core(tmp_path, params)
    feed(core, blocks[:110])
    core.close()
    d = tmp_path / "node"
    (d / "state-777-aaaa").write_bytes(b"junk")
    (d / "state-100-xxxx.tmp").write_bytes(b"half")
    core = open_core(tmp_path, params)
    assert sorted(f for f in os.listdir(d) if f.startswith("state-")) == [n for _, _, n in core.store.statefiles()]
    assert len(core.store.statefiles()) == 1
    core.close()


def test_S4_a_state_file_is_written_under_a_temporary_name_synced_and_renamed(tmp_path, params, monkeypatch):
    core = open_core(tmp_path, params)
    calls = []
    real_fsync, real_replace = os.fsync, os.replace
    monkeypatch.setattr(os, "fsync", lambda fd: (calls.append("fsync"), real_fsync(fd))[1])
    monkeypatch.setattr(os, "replace", lambda a, b: (calls.append(("replace", a.endswith(".tmp"), b.endswith(".tmp"))), real_replace(a, b))[1])
    core.store.write_file_durably("state-5-x", b"data")
    assert calls[0] == "fsync" and calls[1] == ("replace", True, False)
    assert not os.path.exists(tmp_path / "node" / "state-5-x.tmp")
    core.close()


def test_S6_start_reads_the_newest_state_file_and_applies_the_blocks_after_it(tmp_path, params, chain300, monkeypatch):
    c, blocks = chain300
    core = open_core(tmp_path, params)
    feed(core, blocks[:250])
    tip_root = state_root_naive(params, core.tip.state)
    core.close()
    from goosenode import lib
    seen = []
    real = lib.apply
    monkeypatch.setattr(lib, "apply", lambda *a, **k: (seen.append(1), real(*a, **k))[1])
    core = open_core(tmp_path, params)
    assert core.tip.height == 250 and state_root_naive(params, core.tip.state) == tip_root
    assert len(seen) == 50                                  # only the blocks after the file at height 200
    core.close()


def test_S6_a_damaged_state_file_is_skipped_with_a_warning_and_the_next_older_is_used(tmp_path, params, chain300):
    c, blocks = chain300
    core = open_core(tmp_path, params)
    feed(core, blocks[:250])
    names = {h: n for _, h, n in core.store.statefiles()}
    core.close()
    path = tmp_path / "node" / names[200]
    data = bytearray(path.read_bytes())
    data[-5] ^= 0xFF
    path.write_bytes(bytes(data))
    core = open_core(tmp_path, params)
    assert core.tip.height == 250 and any("damaged" in w for w in core.states.warnings)
    assert state_root_naive(params, core.tip.state) == core.tip.header[146:178]
    core.close()


def test_S6_when_every_file_is_damaged_the_first_state_always_works(tmp_path, params, chain300):
    c, blocks = chain300
    core = open_core(tmp_path, params)
    feed(core, blocks[:230])
    core.close()
    for fn in os.listdir(tmp_path / "node"):
        if fn.startswith("state-"):
            (tmp_path / "node" / fn).write_bytes(b"x")
    core = open_core(tmp_path, params)
    assert core.tip.height == 230 and len(core.states.warnings) == 2
    core.close()


def test_ST1_the_tip_and_the_last_eight_states_are_in_memory_and_a_file_is_written_every_hundred(tmp_path, params, chain300):
    c, blocks = chain300
    core = open_core(tmp_path, params, limits=Limits(REORG_LIMIT=10 ** 6))
    feed(core, blocks[:205])
    assert len(core.states.window) == 9
    ids = [core.id_at(h) for h in range(197, 206)]
    assert list(core.states.window) == ids
    assert [h for _, h, _ in core.store.statefiles()] == [100, 200]
    assert core.states.first is not None
    core.close()


def test_ST1_the_first_state_is_given_as_a_file_and_checked(tmp_path, params):
    from goose3 import statefile
    data = statefile.write_state(params, params.genesis_state(), params.GENESIS_HEIGHT)
    core = open_core(tmp_path, params, first_state=data)
    assert core.tip.height == params.GENESIS_HEIGHT
    core.close()
    bad = bytearray(data)
    bad[0] ^= 1
    with pytest.raises(NodeFault):
        Core(params, str(tmp_path / "other"), first_state=bytes(bad))


def test_ST2_a_state_that_is_not_in_memory_is_found_by_replay_from_a_state_file(tmp_path, params, chain300, monkeypatch):
    c, blocks = chain300
    core = open_core(tmp_path, params, limits=Limits(REORG_LIMIT=10 ** 9))
    feed(core, blocks[:260])
    rec = core.tree.get(core.id_at(130))
    want = state_root_naive(params, core.states.get(rec))
    assert want == rec.raw[146:178]
    from goosenode import lib
    n = []
    real = lib.apply
    monkeypatch.setattr(lib, "apply", lambda *a, **k: (n.append(1), real(*a, **k))[1])
    core.states.side.clear()
    rec = core.tree.get(core.id_at(140))
    assert state_root_naive(params, core.states.get(rec)) == rec.raw[146:178]
    assert len(n) == 40                                  # from the file at 100, full checks, never verify_sigs=False
    core.close()


def test_ST3_unreachable_state_files_are_deleted_except_the_first_and_the_newest_below_the_reach(tmp_path, params, chain300):
    c, blocks = chain300
    # a reorg limit of 120 units of work of the fork block: with equal targets, 120 blocks
    core = open_core(tmp_path, params, limits=Limits(REORG_LIMIT=120))
    feed(core, blocks[:300])
    heights = [h for _, h, _ in core.store.statefiles()]
    assert core.lowest_fork_height() == 180
    assert heights == [100, 200, 300]                    # 100 is the newest at or below 180
    core.close()
    core = open_core(tmp_path, params, limits=Limits(REORG_LIMIT=40))
    feed(core, [])
    core.close()


def test_ST3_files_below_the_reach_go_when_the_chain_grows(tmp_path, params):
    c, blocks = plain_chain(params, 420, sends_every=0)
    core = open_core(tmp_path, params, limits=Limits(REORG_LIMIT=50))
    feed(core, blocks)
    # tip 420, reach 370: the file at 300 is the newest at or below it, 400 is above it, 100 and 200 are gone
    assert [h for _, h, _ in core.store.statefiles()] == [300, 400]
    names = sorted(f for f in os.listdir(tmp_path / "node") if f.startswith("state-"))
    assert len(names) == 2 and names[0].startswith("state-300-")
    core.close()


def test_ST4_the_reorg_rule_is_one_function_and_nothing_else_mentions_2880(tmp_path):
    root = os.path.join(HERE, "..", "..", "goosenode")
    for fn in os.listdir(root):
        if fn.endswith(".py"):
            text = open(os.path.join(root, fn)).read()
            assert "2880" not in text.replace("2,880", "2880") or fn == "limits.py", fn
    text = open(os.path.join(root, "core.py")).read()
    assert text.count("reorg_refused(") == 4 and "REORG_LIMIT *" not in text


def _made_up_chain(params, d, n):
    """S-5: a chain of `n` made-up headers put into the store directly, with a state file at the tip."""
    from goose3 import codec, statefile
    core = Core(params, d)
    core.close()
    store = gstore.Store(d, params.CHAIN_ID, params.PARAMS_HASH)
    first = params.genesis_state()
    root = params.genesis_state_root
    prev, work, rows, best = params.CHAIN_ID, 0, [], []
    from goose3.pow import work_of_target
    miner = bytes([9]) + bytes(31)
    for i in range(1, n + 1):
        h = params.GENESIS_HEIGHT + i
        hdr = codec.Header(1, h, prev, params.GENESIS_TIME + i * params.BLOCK_TIME, params.START_TARGET.to_bytes(32, "big"),
                           miner, bytes(32), root)
        raw = hdr.encode()
        bid = codec.block_id(params, raw)
        work += work_of_target(params.START_TARGET)
        rows.append((bid, h, prev, raw, gstore.work_to_bytes(work), gstore.VALID, None, 0))
        best.append((h, bid))
        prev = bid
    with store.tx():
        store.db.executemany("INSERT INTO headers (id, height, parent, raw, work, status, code, seen) VALUES (?,?,?,?,?,?,?,?)", rows)
        store.db.executemany("INSERT INTO best VALUES (?,?)", best)
        store.put_body(prev, b"")
        name = f"state-{params.GENESIS_HEIGHT + n}-{prev.hex()[:16]}"
        store.write_file_durably(name, statefile.write_state(params, first, params.GENESIS_HEIGHT + n))
        store.add_statefile(prev, params.GENESIS_HEIGHT + n, name)
    store.close()
    return prev


def test_S5_adding_a_block_costs_the_same_on_a_long_chain_as_on_a_short_one(tmp_path, params):
    results = {}
    for n in (1000, 100000):
        d = str(tmp_path / f"long{n}")
        _made_up_chain(params, d, n)
        core = Core(params, d)
        core.debug = True
        # one real block on top of the made-up tip (a solo block; the reward changes the empty state)
        v = core.tree.view_of(core.tree.get(core.tip.id))
        ch = gchain.Chain(params, state=core.tip.state, headers=v)
        ch.blocks = []
        blk = ch.build(nodehelp.wallets(1)[0].addr)
        t0 = time.process_time()  # this process's own CPU time: a busy CI machine does not add to it
        tracemalloc.start()
        r = core.offer_block(None, blk, NOW)
        cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        dt = time.process_time() - t0
        assert r.status == "accepted", r
        results[n] = (dt, peak)
        core.close()
    (t1, m1), (t2, m2) = results[1000], results[100000]
    # a chain 100 times longer must not cost more than a small multiple (a cost that grows with the chain is far above this)
    assert t2 < 4 * t1 + 0.2 and m2 < 2 * m1 + 200_000, results
