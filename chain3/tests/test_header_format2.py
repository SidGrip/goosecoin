"""Header format 2 (01 §5, 04 §1, 06 §1): the 190-byte layout that stock XMRig mines, on goosecoin-3-xmrig and
test variants only (g, 2026-12-07). The format-1 networks must not change at all."""
import filecmp
import os
import random
import struct
import subprocess
import sys

import pytest

from goose3 import codec
from goose3 import params as P
from goose3.chain import Chain, Wallet
from goose3.errors import BlockError, CodecError, ParamError
from goose3.pow import meets_target

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", ".."))
MAX = P.MAX


def test_format_1_networks_keep_their_constants():
    # 06 §2: the tables published before HEADER_FORMAT existed
    want = {
        "goosecoin-3-test": ("8e637d1a305871ee886ec4ccc7e210d81e8b4ab9a31a318b8b126e1ea1006a4b",
                             "7d272681a63705b1763e437010fb3d9c351d1689f5e3af48a7fca60927110bf6"),
        "goosecoin-3-rehearsal": ("9abd55d36edb06df137042201bb0d296243a307029abe33aed20e35b57e1c498",
                                  "ec6848b87248d236d1925837850fc9305dfcf9175134bfdf7544a01a86946370"),
        "goosecoin-3": ("013123dd9af7bc87f4012b9d28745cbda43df72f88e385284374911a5add082e",
                        "39f574a79020d4b7f4c5fab7db63bd7a1bf82143bdbf12b771383b631d1c4482"),
    }
    for net, (ph, cid) in want.items():
        p = P.get_params(net)
        assert p.HEADER_FORMAT == 1 and p.HEADER_LEN == 194 and len(p.genesis_header) == 194
        assert (p.PARAMS_HASH.hex(), p.CHAIN_ID.hex()) == (ph, cid), net


def test_goosecoin_3_xmrig():
    p = P.get_params("goosecoin-3-xmrig")
    assert p.HEADER_FORMAT == 2 and p.HEADER_LEN == 190 and len(p.genesis_header) == 190
    assert p.POW_ALGO == P.POW_RANDOMX and p.START_TARGET == MAX // 60_000 and p.EPOCH_BLOCKS == 4_096
    assert p.GENESIS_TIME == 1_796_601_600 and p.GENESIS_HEIGHT == 0
    # the public test keys, as on the rehearsal network
    r = P.get_params("goosecoin-3-rehearsal")
    assert (p.ADMIN_PK, p.DEV_ADDR, p.ORACLE_KEYS) == (r.ADMIN_PK, r.DEV_ADDR, r.ORACLE_KEYS)
    # 06 §3: the same values with format 1 hash differently only by the appended byte
    q = P.params_for_test(HEADER_FORMAT=2)
    q1 = P.params_for_test()
    assert q.PARAMS_HASH != q1.PARAMS_HASH and q.CHAIN_ID != q1.CHAIN_ID
    assert q.genesis_state_root == q1.genesis_state_root


def test_constraints():
    with pytest.raises(ParamError):
        P.get_params("goosecoin-3-xmrig", HEADER_FORMAT=1)
    with pytest.raises(ParamError):
        P.get_params("goosecoin-3-rehearsal", HEADER_FORMAT=2)
    for bad in (0, 3, True):
        with pytest.raises(ParamError):
            P.params_for_test(HEADER_FORMAT=bad)


def test_layout_puts_the_nonce_where_xmrig_writes_it():
    rng = random.Random(1)
    prev = rng.randbytes(32)
    h = codec.Header(1, 7, prev, 99, (MAX >> 4).to_bytes(32, "big"), rng.randbytes(32), rng.randbytes(32),
                     rng.randbytes(32), 0x1122334455667788, 0xA1B2C3D4, fmt=2)
    b = h.encode()
    assert len(b) == 190
    assert b[39:43] == struct.pack("<I", 0xA1B2C3D4)
    assert b[10:39] + b[43:46] == prev
    assert b[182:190] == struct.pack("<Q", 0x1122334455667788)
    # XMRig changes only bytes 39 to 42: every other field reads back the same
    for n in (0, 1, 0xFFFFFFFF):
        x = bytearray(b)
        x[39:43] = struct.pack("<I", n)
        d = codec.decode_header(bytes(x), 2)
        assert d.nonce == n and d.with_(nonce=h.nonce) == h
    with pytest.raises(CodecError):
        codec.decode_header(b + b"\x00", 2)
    with pytest.raises(CodecError):
        codec.decode_header(b, 1)
    with pytest.raises(struct.error):
        h.with_(nonce=1 << 32).encode()


def test_work_check_is_moneros_and_xmrig_never_misses_a_block():
    """04 §1: le(hash) <= be(target). XMRig compares only the last 8 hash bytes (little-endian, the top 64 bits)
    with a 64-bit target, strictly; given (target >> 192) + 1 it keeps every hash that meets the full target."""
    rng = random.Random(2)
    for _ in range(20_000):
        h = rng.randbytes(32)
        t = rng.randrange(1, MAX >> rng.randrange(0, 40))
        full = meets_target(h, t.to_bytes(32, "big"), 2)
        assert full == (int.from_bytes(h, "little") <= t)
        top64 = struct.unpack("<Q", h[24:32])[0]
        if full:
            # XMRig keeps a hash only when top64 < target64 (strict); the pool gives it (t >> 192) + 1
            assert top64 < (t >> 192) + 1
    h = bytes(31) + b"\x01"
    assert meets_target(h, (1 << 248).to_bytes(32, "big"), 2) and not meets_target(h, (1 << 247).to_bytes(32, "big"), 2)
    assert meets_target(h, (1).to_bytes(32, "big"), 1)


def test_a_format_2_chain_is_valid_and_a_format_1_block_is_not():
    p = P.params_for_test(HEADER_FORMAT=2)
    c = Chain(p)
    w = Wallet.from_int(9)
    for _ in range(5):
        c.extend(w.addr)
    blk = c.build(w.addr)
    assert len(codec.decode_header(blk[:190], 2).encode()) == 190
    c1 = Chain(P.params_for_test())
    blk1 = c1.build(w.addr)
    from goose3.block import apply_block_ex
    from goose3.errors import UnknownParent
    with pytest.raises((BlockError, UnknownParent)):
        apply_block_ex(p, c.state, c.headers, blk1)


def test_vectors_are_what_the_generator_writes_and_pass(tmp_path):
    out = tmp_path / "v"
    subprocess.run([sys.executable, os.path.join(ROOT, "chain3", "vecgen", "gen_xmrig.py"), "--out", str(out)],
                   check=True, capture_output=True)
    folder = os.path.join(ROOT, "spec", "vectors-xmrig")

    def files(d):
        return sorted(os.path.relpath(os.path.join(a, f), d) for a, _, fs in os.walk(d) for f in fs if f != "README.md")
    assert files(folder) == files(str(out))
    for f in files(folder):
        assert filecmp.cmp(os.path.join(folder, f), os.path.join(str(out), f), shallow=False), f
    r = subprocess.run([sys.executable, os.path.join(ROOT, "chain3", "vecgen", "run.py"), folder],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:]
