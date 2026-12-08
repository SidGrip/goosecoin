import random
import struct

import pytest

from goose3 import codec
from goose3.codec import (Body, Header, OracleSet, Send, Snapshot, decode_body, decode_header,
                          encode_block, PK_LEN, SIG_LEN)
from goose3.errors import CodecError
from goose3.params import POOL, params_for_test

from helpers import addr, rand_body, sorted_addrs

P = params_for_test()


def rt(body):
    raw = body.encode()
    back = decode_body(P, 1, raw)
    assert back.encode() == raw
    return back


def test_header_is_194_bytes_with_the_layout_of_01_5():
    h = Header(1, 7, bytes([1]) * 32, 1234, bytes([2]) * 32, bytes([3]) * 32, bytes([4]) * 32,
               bytes([5]) * 32, 99, 100)
    b = h.encode()
    assert len(b) == 194
    assert b[0:2] == b"\x01\x00" and b[2:10] == struct.pack("<Q", 7) and b[10:42] == bytes([1]) * 32
    assert b[42:50] == struct.pack("<Q", 1234) and b[50:82] == bytes([2]) * 32
    assert b[82:114] == bytes([3]) * 32 and b[114:146] == bytes([4]) * 32 and b[146:178] == bytes([5]) * 32
    assert b[178:186] == struct.pack("<Q", 99) and b[186:194] == struct.pack("<Q", 100)
    assert decode_header(b) == h
    for n in (0, 193, 195):
        with pytest.raises(CodecError):
            decode_header(bytes(n))


def test_send_sizes():
    first = Send(bytes([1]) * 32, bytes([2]) * 32, 5, 10_000, 0, bytes(PK_LEN), bytes(SIG_LEN))
    later = Send(bytes([1]) * 32, bytes([2]) * 32, 5, 10_000, 3, None, bytes(SIG_LEN))
    assert len(first.core) == 89 and len(later.core) == 89
    assert len(first.encode()) == 3821 and len(later.encode()) == 2509
    assert first.encode()[0] == 1 and first.encode()[89:89 + PK_LEN] == bytes(PK_LEN)


def test_type_0x02_is_not_used():
    """01 §7: goosecoin-3 has no blacklist (g, 2026-12-02), so the blacklist entry (type 0x02) is gone and the type is unknown."""
    bl = (struct.pack("<BBQH", 2, 1, 0, 2) + b"".join(sorted_addrs(random.Random(3), 2)) + b"\x00" + bytes(SIG_LEN))
    bad(tx_body(bl))
    bad(tx_body(bytes([2]) + bytes(2430)))
    assert not hasattr(codec, "Blacklist") and not hasattr(codec, "TX_BLACKLIST")


def test_type_0x03_is_not_used():
    """01 §7: goosecoin-3 carries nothing over from goosecoin-2, so the claim (type 0x03) is gone and the type is unknown."""
    bad(tx_body(bytes([3]) + bytes(146)))
    bad(tx_body(bytes([3]) + bytes(2430)))
    assert not hasattr(codec, "Claim") and not hasattr(codec, "TX_CLAIM")
    assert codec.MIN_TX_LEN == 2431 == len(os_raw(keys=[], count=0))


def test_oracle_set_layout_and_size():
    keys = [bytes([i]) * PK_LEN for i in (1, 2, 3)]
    t = OracleSet(9, 2, keys, bytes([7]) * SIG_LEN)
    raw = t.encode()
    assert len(raw) == 6_367 and t.core == raw[:-SIG_LEN]            # 01 §7.4: with three keys it is 6,367 bytes
    assert raw[0] == 4 and raw[1:9] == struct.pack("<Q", 9) and raw[9] == 2 and raw[10] == 3
    assert raw[11:11 + 3 * PK_LEN] == b"".join(keys)
    assert t.txid(P) == P.H("txid", t.core)
    back = rt(Body(txs=[t])).txs[0]
    assert (back.n, back.k, back.keys) == (9, 2, tuple(keys))


def test_snapshot_layout_and_sizes():
    empty = Snapshot(5, 4)
    assert len(empty.encode()) == 60 and empty.core == empty.encode()[:-1]
    sn = Snapshot(1_000, 77, [(1, bytes([9]) * 32, 0), (5, bytes([8]) * 32, 2)], [(1, 5_000, 79), (2, 1, 0)],
                  0b101, [bytes([1]) * SIG_LEN, bytes([2]) * SIG_LEN], bytes([6]) * 32)
    raw = sn.encode()
    assert len(raw) == 60 + 2 * 37 + 2 * 16 + 2 * SIG_LEN
    assert raw[0:3] == b"\x01\x01\x01" and raw[3:11] == struct.pack("<Q", 1000) and raw[11:19] == struct.pack("<Q", 77)
    assert raw[19:51] == bytes([6]) * 32 and raw[51:55] == struct.pack("<I", 2)
    assert raw[55:59] == struct.pack("<I", 1) and raw[59:91] == bytes([9]) * 32 and raw[91] == 0
    assert raw[92:96] == struct.pack("<I", 5) and raw[96:128] == bytes([8]) * 32 and raw[128] == 2
    assert raw[129:133] == struct.pack("<I", 2)
    assert raw[133:149] == struct.pack("<IQI", 1, 5_000, 79) and raw[149:165] == struct.pack("<IQI", 2, 1, 0)
    assert raw[165] == 0b101 and sn.core == raw[:165] and sn.signer_positions() == [0, 2]
    back = rt(Body(snapshots=[sn])).snapshot
    assert back.encode() == raw and back.confirms == sn.confirms and back.entries == sn.entries


def test_sizes_of_the_biggest_block_of_06_1():
    """06 §1 Sizes: 80 first-time sends 305,684; 1,024 split members 36,868; the largest snapshot that can be
    valid 115,864 (2,048 confirms, 2,048 entries, the 3 signatures of a full oracle set, 08 §3.2) plus the 5
    bytes of the science section: 458,421 bytes. The framing maximum is larger: signers = 0xFF (8 signatures)
    frames at 127,964 bytes, 470,521 for the block, and is then refused with E_SNAP_SIGNERS (08 §4.2 d)."""
    rng = random.Random(7)
    txs = [Send(addr(rng), addr(rng), 1, 10_000, 0, rng.randbytes(PK_LEN), rng.randbytes(SIG_LEN))
           for _ in range(80)]
    confirms = [(i + 1, addr(rng), 0) for i in range(2048)]
    entries = [(i + 1, 5, 79) for i in range(2048)]
    split = [(a, 1) for a in sorted_addrs(rng, 1024)]
    for signers, n_sigs, snap_len, body_len in ((0b111, 3, 115_864, 458_421),     # largest valid
                                                (0xFF, 8, 127_964, 470_521)):     # framing maximum
        big = Snapshot(5, 4, confirms, entries, signers, [rng.randbytes(SIG_LEN) for _ in range(n_sigs)])
        assert len(big.encode()) == snap_len
        body = Body(split=split, snapshots=[big], txs=txs)
        s, sci, txb = body.sections()
        assert len(s) == 36_868
        assert 4 + sum(len(t) for t in txb) == 305_684
        assert len(sci) == 5 + snap_len
        assert len(body.encode()) == body_len <= P.MAX_BODY_BYTES
        assert rt(body).encode() == body.encode()


def test_round_trip_of_thousands_of_random_bodies():
    rng = random.Random(2024)
    for _ in range(3000):
        rt(rand_body(rng, P))


def test_round_trip_at_the_limits():
    rt(rand_body(random.Random(5), P, big=True))


def test_body_root_matches_the_formula_of_01_6_4():
    rng = random.Random(3)
    body = rand_body(rng, P)
    split_hash = P.H("split", codec.encode_split(body.split))
    sci_hash = P.H("science", codec.encode_science(1, body.snapshots))
    tx_hashes = b"".join(P.H("tx", t.encode()) for t in body.txs)
    txs_hash = P.H("txs", struct.pack("<I", len(body.txs)) + tx_hashes)
    assert codec.body_root(P, body) == P.H("body", split_hash + sci_hash + txs_hash)
    # decoded bodies hash from their raw sections and agree
    assert codec.body_root(P, decode_body(P, 1, body.encode())) == codec.body_root(P, body)


def test_txid_commits_to_core_only_and_tx_hash_to_the_signature():
    a = Send(bytes([1]) * 32, bytes([2]) * 32, 5, 10_000, 1, None, bytes(SIG_LEN))
    b = Send(bytes([1]) * 32, bytes([2]) * 32, 5, 10_000, 1, None, bytes([1]) * SIG_LEN)
    assert a.txid(P) == b.txid(P) == P.H("txid", a.core) and a.tx_hash(P) != b.tx_hash(P)


# ---------------------------------------------------------------- every non-canonical form

def good_split(n=3):
    return [(a, 5) for a in sorted_addrs(random.Random(11), n)]


def enc(split=None, sci_version=1, snapshots=(), txs=()):
    body = Body(split or [], snapshots, txs, sci_version)
    return body.encode()


def bad(raw, version=1):
    with pytest.raises(CodecError):
        decode_body(P, version, raw)


def split_bytes(entries):
    return struct.pack("<I", len(entries)) + b"".join(a + struct.pack("<I", w) for a, w in entries)


EMPTY_SCI = b"\x01" + struct.pack("<I", 0)
NO_TX = struct.pack("<I", 0)


def test_minimal_body_is_valid():
    assert decode_body(P, 1, split_bytes([]) + EMPTY_SCI + NO_TX).encode() == split_bytes([]) + EMPTY_SCI + NO_TX


def test_split_not_ascending_or_duplicate():
    a, b = sorted_addrs(random.Random(1), 2)
    bad(split_bytes([(b, 1), (a, 1)]) + EMPTY_SCI + NO_TX)
    bad(split_bytes([(a, 1), (a, 1)]) + EMPTY_SCI + NO_TX)


@pytest.mark.parametrize("w", [0, 1_000_000_001, (1 << 32) - 1])
def test_split_weight_out_of_range(w):
    bad(split_bytes([(bytes([9]) * 32, w)]) + EMPTY_SCI + NO_TX)


def test_split_count_over_limit_is_refused_before_reading_entries():
    # a count of 2^32 - 1 with no entries after it: must fail on the count itself
    bad(struct.pack("<I", (1 << 32) - 1) + EMPTY_SCI + NO_TX)
    bad(struct.pack("<I", P.MAX_SPLIT + 1) + bytes(36 * (P.MAX_SPLIT + 1)) + EMPTY_SCI + NO_TX)
    # exactly the limit is fine
    rt(Body(split=[(a, 1) for a in sorted_addrs(random.Random(1), P.MAX_SPLIT)]))


def test_count_that_needs_more_bytes_than_remain():
    bad(struct.pack("<I", 5) + bytes(36 * 4))
    bad(split_bytes([]) + b"\x01" + struct.pack("<I", 100) + bytes(59 * 3))
    bad(split_bytes([]) + EMPTY_SCI + struct.pack("<I", 80))


def test_sci_version():
    for v in (0, 2, 255):
        bad(split_bytes([]) + bytes([v]) + struct.pack("<I", 0) + NO_TX)


def test_sci_version_under_a_later_header_version():
    # 01 §9: a header version that says nothing about the science section keeps version 1's list.
    for v in (0, 2, 255):
        bad(split_bytes([]) + bytes([v]) + struct.pack("<I", 0) + NO_TX, version=2)


def snap_body(sn_bytes_list):
    return split_bytes([]) + b"\x01" + struct.pack("<I", len(sn_bytes_list)) + b"".join(sn_bytes_list) + NO_TX


def snap_raw(ver=1, kind=1, project=1, confirms=(), entries=(), signers=0, sigs=None, ccount=None, ecount=None):
    sigs = [bytes(SIG_LEN)] * bin(signers).count("1") if sigs is None else sigs
    out = struct.pack("<BBBQQ32sI", ver, kind, project, 5, 4, bytes(32), len(confirms) if ccount is None else ccount)
    out += b"".join(struct.pack("<I32sB", *c) for c in confirms)
    out += struct.pack("<I", len(entries) if ecount is None else ecount)
    out += b"".join(struct.pack("<IQI", *e) for e in entries)
    return out + bytes([signers]) + b"".join(sigs)


A1, A2 = bytes([1]) * 32, bytes([2]) * 32


def test_snapshot_rules():
    decode_body(P, 1, snap_body([snap_raw()]))
    decode_body(P, 1, snap_body([snap_raw(confirms=[(1, A1, 0), (2, A2, 2)], entries=[(1, 0, 0), (2, (1 << 63) - 1, 79)],
                                          signers=0b11)]))
    # content rules (E_CANON once the root matches): ver, kind, project
    for kw in (dict(ver=0), dict(ver=2), dict(kind=0), dict(kind=2), dict(kind=255), dict(project=0), dict(project=2)):
        bad(snap_body([snap_raw(**kw)]))
    # a confirm: user_id at least 1, how at most 2, strictly ascending user ids
    bad(snap_body([snap_raw(confirms=[(0, A1, 0)])]))
    bad(snap_body([snap_raw(confirms=[(1, A1, 3)])]))
    bad(snap_body([snap_raw(confirms=[(2, A1, 0), (1, A2, 0)])]))
    bad(snap_body([snap_raw(confirms=[(1, A1, 0), (1, A2, 0)])]))
    # an entry: strictly ascending user ids, milli at most 2^63 - 1
    bad(snap_body([snap_raw(entries=[(2, 1, 0), (1, 1, 0)])]))
    bad(snap_body([snap_raw(entries=[(1, 1, 0), (1, 2, 0)])]))
    bad(snap_body([snap_raw(entries=[(1, 1 << 63, 0)])]))
    decode_body(P, 1, snap_body([snap_raw(entries=[(0, 1, 0)])]))        # user_id 0 in an entry is E_SNAP_USER later, not canon
    # counts over their maximum
    many = [(i + 1, A1, 0) for i in range(P.MAX_SNAP_CONFIRMS + 1)]
    bad(snap_body([snap_raw(confirms=many)]))
    decode_body(P, 1, snap_body([snap_raw(confirms=many[:-1])]))
    many = [(i + 1, 1, 0) for i in range(P.MAX_SNAP_ENTRIES + 1)]
    bad(snap_body([snap_raw(entries=many)]))
    decode_body(P, 1, snap_body([snap_raw(entries=many[:-1])]))
    # at most one snapshot
    bad(snap_body([snap_raw(), snap_raw()]))


def test_snapshot_framing_failures():
    # a signature for each set bit of `signers`: one missing runs past the end
    bad(snap_body([snap_raw(signers=0b11, sigs=[bytes(SIG_LEN)])]))
    bad(snap_body([snap_raw(signers=0b1, sigs=[])]))
    bad(snap_body([snap_raw(signers=0b0, sigs=[bytes(SIG_LEN)])]))     # a signature too many: bytes left over
    # counts that need more bytes than remain
    bad(snap_body([snap_raw(ccount=3)]))
    bad(snap_body([snap_raw(ecount=3)]))
    bad(snap_body([snap_raw(ccount=(1 << 32) - 1)]))
    bad(split_bytes([]) + b"\x01" + struct.pack("<I", 2) + snap_raw())     # snapshot count 2, one present
    bad(split_bytes([]) + b"\x01" + struct.pack("<I", (1 << 32) - 1) + NO_TX)
    # frame_body (stage 1) accepts what only stage 2 refuses, and refuses what cannot be framed
    framed = codec.frame_body(P, 1, snap_body([snap_raw(ver=7)]))
    assert framed.snapshot.ver == 7
    with pytest.raises(CodecError):
        codec.check_content(P, framed)
    with pytest.raises(CodecError):
        codec.frame_body(P, 1, snap_body([snap_raw(signers=1, sigs=[])]))


def tx_body(*txs):
    return split_bytes([]) + EMPTY_SCI + struct.pack("<I", len(txs)) + b"".join(txs)


def send_raw(nonce=0, with_pk=None, sig_len=SIG_LEN, ty=1):
    core = struct.pack("<B32s32sQQQ", ty, bytes([1]) * 32, bytes([2]) * 32, 5, 10_000, nonce)
    if with_pk is None:
        with_pk = nonce == 0
    return core + (bytes(PK_LEN) if with_pk else b"") + bytes(sig_len)


def test_send_key_present_or_absent_at_the_wrong_nonce():
    decode_body(P, 1, tx_body(send_raw(0)))
    decode_body(P, 1, tx_body(send_raw(1)))
    decode_body(P, 1, tx_body(send_raw((1 << 64) - 1)))
    bad(tx_body(send_raw(0, with_pk=False)))        # nonce 0 without key
    bad(tx_body(send_raw(1, with_pk=True)))         # nonce 1 with a key
    bad(tx_body(send_raw(0, with_pk=False), send_raw(1)))
    bad(tx_body(send_raw(1, with_pk=True), send_raw(1)))


def test_send_wrong_lengths_and_types():
    bad(tx_body(send_raw(1, sig_len=SIG_LEN - 1)))
    bad(tx_body(send_raw(1, sig_len=SIG_LEN + 1)))
    for ty in (0, 5, 0x0F, 0x10, 0x1F, 0x20, 0xFF):
        bad(tx_body(send_raw(1, ty=ty)))
    bad(tx_body(send_raw(1)[:50]))


K3 = tuple(bytes([i]) * PK_LEN for i in (1, 2, 3))


def os_raw(n=0, k=2, keys=K3, count=None, sig_len=SIG_LEN):
    return (struct.pack("<BQBB", 4, n, k, len(keys) if count is None else count) + b"".join(keys) + bytes(sig_len))


def test_oracle_set_framing_and_content():
    decode_body(P, 1, tx_body(os_raw()))
    k3 = list(K3)
    k4 = [bytes([i]) * PK_LEN for i in (1, 2, 3, 4)]
    decode_body(P, 1, tx_body(os_raw(k=2, keys=[bytes([i]) * PK_LEN for i in (5, 9, 200)])))
    # 01 §7.4: always k = 2 of count = 3; every other shape frames and breaks a content rule (01 §8 rule 7)
    for k, keys in ((1, k3), (3, k3), (0, k3), (255, k3), (2, k3[:1]), (2, k3[:2]), (2, k4), (1, k3[:1]), (3, k4),
                    (2, [bytes([i]) * PK_LEN for i in range(1, P.MAX_ORACLES + 2)])):
        raw = tx_body(os_raw(k=k, keys=keys))
        codec.frame_body(P, 1, raw)
        bad(raw)
    bad(tx_body(os_raw(k=2, keys=[], count=0)))                     # count 0 is canon, not framing (01 §8)
    bad(tx_body(os_raw(k=2, keys=k3[::-1])))                        # not ascending
    bad(tx_body(os_raw(k=2, keys=[k3[0], k3[0], k3[1]])))           # duplicate
    bad(tx_body(os_raw(count=4)))                                   # count larger than the keys: runs past the end
    bad(tx_body(os_raw(sig_len=SIG_LEN - 1)))
    f = codec.frame_body(P, 1, tx_body(os_raw(k=2, keys=[], count=0)))      # frames fine
    assert f.txs[0].keys == ()
    with pytest.raises(CodecError):
        codec.check_content(P, f)


def test_trailing_bytes_and_truncation():
    raw = tx_body(send_raw(1))
    decode_body(P, 1, raw)
    bad(raw + b"\x00")
    bad(raw + b"\x01\x02")
    bad(raw[:-1])
    bad(b"")
    full = rand_body(random.Random(77), P).encode()
    for cut in (1, 2, 5, 100):
        if cut < len(full):
            bad(full[:-cut])


def test_tx_count_over_max():
    bad(split_bytes([]) + EMPTY_SCI + struct.pack("<I", P.MAX_TXS + 1) + send_raw(1) * (P.MAX_TXS + 1))
    decode_body(P, 1, tx_body(*[send_raw(1)] * P.MAX_TXS))
    decode_body(P, 1, tx_body(*[os_raw()] * P.MAX_TXS))
    bad(tx_body(*[os_raw()] * (P.MAX_TXS + 1)))


def test_hex_wire_form():
    assert codec.from_hex("00ff10") == b"\x00\xff\x10"
    for s in ("00FF", "0", "0x00", " 00", "00 ", "zz", "00\n", "é0"):
        with pytest.raises(CodecError):
            codec.from_hex(s)
    assert codec.to_hex(b"\x01\xab") == "01ab"


def test_encode_block_is_header_then_body():
    h = decode_header(bytes(range(194)))
    body = Body()
    assert encode_block(h, body) == h.encode() + body.encode()
