"""check_header without the work, check_pow, template_state and the offers of one entry alone (goose3/offer.py)."""
import json
import os
import sys

import pytest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
FOLDER = os.environ.get("VEC_DIR") or os.path.join(ROOT, "spec", "vectors")
sys.path.insert(0, os.path.join(ROOT, "chain3"))

from goose3 import block, codec, offer, validity                     # noqa: E402
from goose3.chain import Chain, Wallet                                # noqa: E402
from goose3.errors import BlockError, CodecError, UnknownParent       # noqa: E402
from goose3.params import params_for_test                             # noqa: E402
from vecgen import ops                                                # noqa: E402


def _outcome(fn):
    try:
        fn()
        return "ok"
    except BlockError as e:
        return e.code
    except UnknownParent:
        return "unknown_parent"


def test_check_pow_after_check_header_without_pow_ends_as_check_header_does():
    objs = {}
    for f in os.listdir(os.path.join(FOLDER, "nets")):
        o = json.load(open(os.path.join(FOLDER, "nets", f)))
        objs[o["name"]] = o
    ctx = ops.Ctx(objs)
    chains = {}
    for f in os.listdir(os.path.join(FOLDER, "chains")):
        rows = [json.loads(x) for x in open(os.path.join(FOLDER, "chains", f))]
        chains[rows[0]["chain"]] = (rows[0], [bytes.fromhex(r["block"]) for r in rows[1:-1]], rows[-1]["end"])
    store = ops.ChainStore(ctx, chains)
    n = pow_only = 0
    for line in open(os.path.join(FOLDER, "cases", "header.jsonl")):
        v = json.loads(line)
        i = v["in"]
        p = ctx.params(i["net"])
        st, hd = store.at(i["net"], i["chain"], int(i["height"]))
        blk = bytes.fromhex(i["block"])

        def two_steps():
            hdr, _, hb = validity.check_header(p, blk, hd, pow=False)
            validity.check_pow(p, hdr, hb)
        full = _outcome(lambda: validity.check_header(p, blk, hd))
        assert _outcome(two_steps) == full, v["id"]
        if full == "E_POW":
            pow_only += 1
            assert _outcome(lambda: validity.check_header(p, blk, hd, pow=False)) == "ok", v["id"]
        n += 1
    assert n >= 100 and pow_only >= 3


def test_template_state_gives_the_state_a_block_gets():
    p = params_for_test(START_TARGET=(1 << 256) - 1 >> 4, POW_LIMIT=(1 << 256) - 1 >> 4, MIN_ACCOUNTS=1)
    ch = Chain(p)
    miner = bytes([0xAA]) * 32
    for _ in range(3):
        ch.extend(miner)
    blk = ch.build(miner, split=[(bytes([1]) * 32, 1), (bytes([2]) * 32, 2)])
    hdr, body = block.decode_block(p, blk)
    ns = block.template_state(p, ch.state, ch.headers, hdr.with_(state_root=bytes(32)), body)
    got = ch.accept(blk)
    from goose3.state import state_root_naive
    assert state_root_naive(p, ns) == state_root_naive(p, got)
    with pytest.raises(UnknownParent):
        block.template_state(p, ch.state, ch.headers, hdr, body)          # the parent is not the tip any more
    blk2 = ch.build(miner)
    hdr2, body2 = block.decode_block(p, blk2)
    with pytest.raises(BlockError) as e:
        block.template_state(p, ch.state, ch.headers, hdr2.with_(body_root=bytes(32)), body2)
    assert e.value.code == "E_BODY_ROOT"
    with pytest.raises(BlockError) as e:
        block.template_state(p, ch.state, ch.headers, hdr2.with_(height=hdr2.height + 1), body2)
    assert e.value.code == "E_HEIGHT"
    # 02 §4 runs on the bytes the body will have: a body that cannot be framed, and one that is too large
    odd = codec.Body(sci_version=2)
    with pytest.raises(BlockError) as e:
        block.template_state(p, ch.state, ch.headers, hdr2.with_(body_root=codec.body_root(p, odd)), odd)
    assert e.value.code == "E_BODY"
    small = params_for_test(START_TARGET=p.START_TARGET, POW_LIMIT=p.POW_LIMIT, MIN_ACCOUNTS=1, MAX_BODY_BYTES=len(body.encode()) - 1)
    ch2 = Chain(small)
    wide = codec.Body(split=body.split)
    hdr3, _ = block.decode_block(small, ch2.build(miner))
    with pytest.raises(BlockError) as e:
        block.template_state(small, ch2.state, ch2.headers, hdr3.with_(body_root=codec.body_root(small, wide)), wide)
    assert e.value.code == "E_BODY_SIZE"


def test_an_offer_of_bytes_that_are_no_entry_is_a_codec_error():
    p = params_for_test()
    st = p.genesis_state()
    for raw in (b"", b"\x01", bytes(100), b"\x09" + bytes(300)):
        with pytest.raises(CodecError):
            offer.check_tx(p, st, 0, raw)
    with pytest.raises(CodecError):
        offer.check_snapshot(p, st, 0, 0, b"\x00")


def test_an_entry_whose_body_would_exceed_max_body_bytes_is_no_entry():
    p = params_for_test(MAX_BODY_BYTES=121)
    st = p.genesis_state()
    w = Wallet(bytes(31) + b"\x05")
    tx = w.send(p, bytes([7]) * 32, 1000, p.MIN_FEE, nonce=0).encode()
    with pytest.raises(CodecError):
        offer.check_tx(p, st, 0, tx)
    with pytest.raises(CodecError):
        offer.check_snapshot(p, st, 0, 0, bytes(109))


def test_a_second_send_is_judged_after_the_first_on_the_running_view():
    from goose3.state import View
    p = params_for_test()
    w = Wallet.from_int(77)
    from vecgen import nets as N
    st = N.first_state(p, N.oracle_set("public3"), {w.addr: N.acc(10 ** 9)}, (), 0)
    first = w.send(p, bytes([5]) * 32, 1000, p.MIN_FEE, nonce=0)
    second = w.send(p, bytes([5]) * 32, 1000, p.MIN_FEE, nonce=1)
    with pytest.raises(BlockError) as e:
        offer.check_tx(p, st, 0, second.encode())
    assert e.value.code == "E_TX_NONCE"
    view = View(st)
    offer.check_tx(p, st, 0, first.encode(), view=view)
    offer.check_tx(p, st, 0, second.encode(), view=view)
    total, enough = offer.send_cost(p, st, w.addr, 1000, p.MIN_FEE)
    assert enough and total == 1000 + p.MIN_FEE
    total2, enough2 = offer.send_cost(p, view, w.addr, 10 ** 9 - 2 * (1000 + p.MIN_FEE) - p.MIN_FEE, p.MIN_FEE)
    assert enough2 and total2 == 10 ** 9 - 2 * (1000 + p.MIN_FEE)              # the whole balance that is left
    assert not offer.send_cost(p, view, w.addr, 10 ** 9, p.MIN_FEE)[1]


def test_ignore_version_leaves_out_check_2_5_and_nothing_else():
    from goose3.chain import mine
    p = params_for_test(START_TARGET=(1 << 256) - 1 >> 4, POW_LIMIT=(1 << 256) - 1 >> 4)
    ch = Chain(p)
    miner = bytes([0xAA]) * 32
    ch.extend(miner)
    blk = ch.build(miner)
    hdr = codec.decode_header(blk[:194])
    wrong = mine(p, hdr.with_(version=hdr.version + 1)).encode()
    with pytest.raises(BlockError) as e:
        validity.check_header(p, wrong, ch.headers)
    assert e.value.code == "E_VERSION"
    validity.check_header(p, wrong, ch.headers, ignore_version=True)
    for patch, code in ((dict(time=ch.headers.tip_time), "E_TIME"), (dict(target=(1).to_bytes(32, "big")), "E_TARGET")):
        bad = mine(p, hdr.with_(version=hdr.version + 1, **patch)) if code == "E_TIME" else hdr.with_(version=hdr.version + 1, **patch)
        with pytest.raises(BlockError) as e:
            validity.check_header(p, bad.encode(), ch.headers, ignore_version=True)
        assert e.value.code == code
    unmined = hdr.with_(version=hdr.version + 1, nonce=0)
    unmined = unmined.with_(nonce=next(n for n in range(10 ** 6) if not _meets(p, unmined.with_(nonce=n))))
    with pytest.raises(BlockError) as e:
        validity.check_header(p, unmined.encode(), ch.headers, ignore_version=True)
    assert e.value.code == "E_POW"
    validity.check_header(p, unmined.encode(), ch.headers, ignore_version=True, pow=False)


def _meets(p, h):
    from goose3.pow import meets_target, pow_hash
    return meets_target(pow_hash(p, h.encode(), h.height), h.target)
