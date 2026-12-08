"""What a peer message may change: a proposal is kept only once its proposer's signature checks, an
answer counts only for a core the proposer sent, and a finished snapshot is kept only when its
signatures check."""
import types

from goose3 import crypto
from goose3.codec import Snapshot

from fetchers.tests.helpers import KEYS, PARAMS, conf

E = 1800014400
T = 2                                          # (E // 14400 + 2) % 3 is the proposer's position


def owner(t=T):
    return (E // 14400 + t) % 3


def core(base=120, file_hash=b"\x11" * 32):
    return Snapshot(E, base, file_hash=file_hash).core


def proposal(c, sk, t=T):
    sig = crypto.sign(sk, PARAMS.CHAIN_ID + c, PARAMS.CTX_SNAP)
    return {"export_time": E, "t": t, "core": c.hex(), "sig": sig.hex(), "b_hash": "00" * 32, "records": []}


def me_not_owner():
    return next(p for p in range(3) if p != owner())


def snapshot_raw(c, signers):
    sigs = [crypto.sign(KEYS[p][1], PARAMS.CHAIN_ID + c, PARAMS.CTX_SNAP) for p in signers]
    return c + bytes([sum(1 << p for p in signers)]) + b"".join(sigs)


# ------------------------------------------------------------------------------- B

def test_b_junk_proposals_never_push_out_a_signed_one(tmp_path):
    from fetchers.b.oracle import Oracle
    o = Oracle(conf(tmp_path, position=me_not_owner()))
    real = proposal(core(), KEYS[owner()][1])
    o._on_proposal(real, owner())
    for i in range(1000):                       # unsigned, and signed by the wrong key
        junk = proposal(core(file_hash=i.to_bytes(32, "big")), KEYS[me_not_owner()][1])
        junk["sig"] = "00" * 2420 if i % 2 else junk["sig"]
        o._on_proposal(junk, owner())
    assert [p.core.hex() for p in o.pending.values()] == [real["core"]]
    # many signed proposals of one proposer stay within that proposer's places
    for i in range(100):
        o._on_proposal(proposal(core(base=240 + 120 * i), KEYS[owner()][1]), owner())
    assert len(o.pending) <= o.PENDING_PER_PROPOSER


def test_b_answer_counts_only_for_a_proposed_core(tmp_path):
    from fetchers.b.oracle import Oracle
    o = Oracle(conf(tmp_path, position=0))
    called = []
    o._propose = lambda pt, F, answer_from=None, uids=None: called.append(answer_from)
    o.files[E] = object()
    c = core()
    o.pt = {"E": E, "t": T, "rs": types.SimpleNamespace(add=lambda r: None), "proposed": {c}}
    ans = {"export_time": E, "t": T, "core": core(base=240).hex(), "user_ids": [5], "records": []}
    o._on_answer(ans, 1)
    assert called == []
    o._on_answer(dict(ans, core=c.hex()), 1)
    assert called == [1]


# ------------------------------------------------------------------------------- C

def test_c_answer_counts_only_for_a_proposed_core():
    from fetchers.c.core import Fetcher, ProposerTurn
    f = object.__new__(Fetcher)
    f.position, f.peers = 0, {1: "", 2: ""}
    called = []
    f.proposer_work = lambda back_to=None, ids=None: called.append(back_to)
    f.store = types.SimpleNamespace(submit=lambda *a, **k: None)
    c = core()
    f.pturn = ProposerTurn(E, T, types.SimpleNamespace(extra={}))
    f.pturn.proposed.add(c)
    ans = {"export_time": E, "t": T, "core": core(base=240).hex(), "user_ids": [5], "records": []}
    f.on_answer(ans, 1)
    assert called == []
    f.on_answer(dict(ans, core=c.hex()), 1)
    assert called == [1]


# ------------------------------------------------------------------------------- A

def test_a_keeps_only_a_snapshot_whose_signatures_check(tmp_path):
    from fetchers.a.fetcher import Fetcher
    f = Fetcher(conf(tmp_path, position=0))
    c = core()
    good = snapshot_raw(c, [1, 2])
    bad = bytearray(good)
    bad[-5] ^= 1                                # one signature broken
    f.on_snapshot({"hex": bytes(bad).hex()}, 1)
    f.on_snapshot({"hex": (c + bytes([0b110]) + bytes(2 * 2420)).hex()}, 1)
    f.on_snapshot({"hex": snapshot_raw(c, [1]).hex()}, 1)         # fewer than k signers
    assert f.finished == [] and c not in f.finished_cores
    # the real one still goes through, also as A's own assembly
    f.add_sig(c, 1, crypto.sign(KEYS[1][1], PARAMS.CHAIN_ID + c, PARAMS.CTX_SNAP))
    f.add_sig(c, 2, crypto.sign(KEYS[2][1], PARAMS.CHAIN_ID + c, PARAMS.CTX_SNAP))
    assert [x["assembled"] for x in f.finished] == [True]
    f.on_snapshot({"hex": good.hex()}, 1)       # the same core again changes nothing
    assert len(f.finished) == 1


def test_a_finished_list_has_a_cap(tmp_path):
    from fetchers.a.fetcher import Fetcher
    f = Fetcher(conf(tmp_path, position=0))
    for i in range(f.FINISHED_KEEP + 20):
        f.on_snapshot({"hex": snapshot_raw(core(file_hash=i.to_bytes(32, "big")), [1, 2]).hex()}, 1)
    assert len(f.finished) == f.FINISHED_KEEP == len(f.finished_cores)


def test_c_hands_a_snapshot_to_the_node(monkeypatch):
    import asyncio
    from fetchers.c import core as CC
    sent = []

    async def http(method, url, body=None, headers=None, timeout=10.0, limit=None):
        sent.append((url, headers))
        return 200, {}, b"{}"

    monkeypatch.setattr(CC, "http", http)
    f = object.__new__(CC.Fetcher)
    f.position, f.conf = 1, {"node": "http://node"}
    f.chain = types.SimpleNamespace(tip=5)
    f.ev = lambda *a, **k: None
    c = core()
    fin = types.SimpleNamespace(snap=types.SimpleNamespace(encode=lambda: c), E=E, core=c, handed=None)

    async def go():
        f.tasks = set()
        f.hand_in(fin)
        await asyncio.gather(*f.tasks)

    asyncio.run(go())
    assert sent == [("http://node/snapshot", {"X-Goose-From": "1"})]
