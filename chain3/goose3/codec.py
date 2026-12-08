"""01 §5 to §8, §10: the exact bytes of a header, a body and each transaction, and strict decoding
that rejects every non-canonical form. Decoding an accepted body and encoding it gives back the
same bytes."""
import struct

from .errors import CodecError
from .params import HEADER_CLASSIC, HEADER_XMRIG, ORACLE_COUNT, ORACLE_SET_K

HEADER_LEN = 194          # format 1 (01 §5); a format-2 header is HEADER_LEN_XMRIG
HEADER_LEN_XMRIG = 190
XMRIG_NONCE_AT = 39       # 01 §5: where stock XMRig writes its 4-byte nonce
PK_LEN, SIG_LEN = 1312, 2420
TX_SEND, TX_ORACLE_SET = 0x01, 0x04          # 0x02 and 0x03 are not used (01 §7)
SEND_CORE_LEN = 89
SEND_LEN, SEND_LEN_WITH_KEY = 2509, 3821
MAX_MILLI = (1 << 63) - 1


_HDR = struct.Struct("<HQ32sQ32s32s32s32sQQ")
# format 2: version, height, prev[0:29], nonce (u32), prev[29:32], time, target, miner, body_root, state_root,
# extranonce
_HDR2 = struct.Struct("<HQ29sI3sQ32s32s32s32sQ")
_SEND_CORE = struct.Struct("<B32s32sQQQ")
assert _HDR.size == HEADER_LEN and _HDR2.size == HEADER_LEN_XMRIG and _SEND_CORE.size == SEND_CORE_LEN
assert struct.calcsize("<HQ29s") == XMRIG_NONCE_AT


def header_len(fmt):
    """01 §5: the length of a header of the given format."""
    return HEADER_LEN_XMRIG if fmt == HEADER_XMRIG else HEADER_LEN


def nonce_span(fmt):
    """01 §5: (offset, size) of the nonce in a header of the given format."""
    return (XMRIG_NONCE_AT, 4) if fmt == HEADER_XMRIG else (186, 8)


# ---------------------------------------------------------------- header (01 §5)

class Header:
    """A header of either format (01 §5). `fmt` is the network's HEADER_FORMAT; it is not a field of the
    bytes. In format 2 the nonce is a u32 and `prev` is written in two parts around it."""
    __slots__ = ("version", "height", "prev", "time", "target", "miner", "body_root", "state_root",
                 "extranonce", "nonce", "fmt")

    def __init__(self, version, height, prev, time, target, miner, body_root, state_root,
                 extranonce=0, nonce=0, fmt=HEADER_CLASSIC):
        self.version, self.height, self.prev, self.time = version, height, prev, time
        self.target, self.miner, self.body_root, self.state_root = target, miner, body_root, state_root
        self.extranonce, self.nonce, self.fmt = extranonce, nonce, fmt

    @property
    def target_int(self):
        """be(target)"""
        return int.from_bytes(self.target, "big")

    def encode(self):
        if self.fmt == HEADER_XMRIG:
            if len(self.prev) != 32:
                raise struct.error("prev is 32 bytes")
            return _HDR2.pack(self.version, self.height, self.prev[:29], self.nonce, self.prev[29:], self.time,
                              self.target, self.miner, self.body_root, self.state_root, self.extranonce)
        return _HDR.pack(self.version, self.height, self.prev, self.time, self.target, self.miner,
                         self.body_root, self.state_root, self.extranonce, self.nonce)

    def with_(self, **kw):
        d = {s: getattr(self, s) for s in self.__slots__}
        d.update(kw)
        return Header(**d)

    def __eq__(self, o):
        return isinstance(o, Header) and self.encode() == o.encode()

    def __repr__(self):
        return f"Header(height={self.height}, time={self.time}, miner={self.miner.hex()[:8]}...)"


def decode_header(b, fmt=HEADER_CLASSIC):
    """A header is exactly 194 bytes in format 1 and 190 in format 2; every value of every field is
    encodable (the checks on the values are in 02 §2)."""
    if fmt == HEADER_XMRIG:
        if len(b) != HEADER_LEN_XMRIG:
            raise CodecError("a format-2 header is exactly 190 bytes")
        (version, height, prev_a, nonce, prev_b, time, target, miner, body_root, state_root,
         extranonce) = _HDR2.unpack(b)
        return Header(version, height, prev_a + prev_b, time, target, miner, body_root, state_root,
                      extranonce, nonce, fmt=HEADER_XMRIG)
    if len(b) != HEADER_LEN:
        raise CodecError("a header is exactly 194 bytes")
    return Header(*_HDR.unpack(b))


def block_id(params, header_bytes):
    """01 §5: block_id = H("block", header bytes)"""
    return params.H("block", header_bytes)


# ---------------------------------------------------------------- transactions (01 §7)

class Send:
    """01 §7.1. `pk` is present if and only if nonce == 0."""
    __slots__ = ("sender", "to", "amount", "fee", "nonce", "pk", "sig", "_raw")
    type = TX_SEND

    def __init__(self, sender, to, amount, fee, nonce, pk, sig):
        self.sender, self.to, self.amount, self.fee, self.nonce = sender, to, amount, fee, nonce
        self.pk, self.sig = pk, sig
        self._raw = None

    @property
    def core(self):
        """type || from || to || amount || fee || nonce (89 bytes)"""
        return _SEND_CORE.pack(TX_SEND, self.sender, self.to, self.amount, self.fee, self.nonce)

    def encode(self):
        if self._raw is None:
            self._raw = self.core + (self.pk if self.nonce == 0 else b"") + self.sig
        return self._raw

    def txid(self, params):
        return params.H("txid", self.core)

    def tx_hash(self, params):
        return params.H("tx", self.encode())


class OracleSet:
    """01 §7.4, admin entry: the keys that sign snapshots from ORACLE_DELAY_BLOCKS blocks later."""
    __slots__ = ("n", "k", "keys", "sig", "_raw")
    type = TX_ORACLE_SET

    def __init__(self, n, k, keys, sig):
        self.n, self.k, self.keys, self.sig = n, k, tuple(keys), sig
        self._raw = None

    @property
    def core(self):
        """every byte before sig"""
        return struct.pack("<BQBB", TX_ORACLE_SET, self.n, self.k, len(self.keys)) + b"".join(self.keys)

    def encode(self):
        if self._raw is None:
            self._raw = self.core + self.sig
        return self._raw

    def txid(self, params):
        return params.H("txid", self.core)

    def tx_hash(self, params):
        return params.H("tx", self.encode())


# ---------------------------------------------------------------- body (01 §6)

class Snapshot:
    """08 §3.2. `confirms` is a list of (user_id, addr, how), `entries` a list of (user_id, milli, team),
    `sigs` one 2,420-byte signature for each set bit of `signers`, lowest bit first."""
    __slots__ = ("ver", "kind", "project", "export_time", "base_height", "file_hash", "confirms",
                 "entries", "signers", "sigs", "_raw")

    def __init__(self, export_time, base_height, confirms=(), entries=(), signers=0, sigs=(),
                 file_hash=bytes(32), ver=1, kind=1, project=1):
        self.ver, self.kind, self.project = ver, kind, project
        self.export_time, self.base_height, self.file_hash = export_time, base_height, file_hash
        self.confirms, self.entries = list(confirms), list(entries)
        self.signers, self.sigs = signers, list(sigs)
        self._raw = None

    @property
    def core(self):
        """every byte before `signers`"""
        out = [_SNAP_HEAD.pack(self.ver, self.kind, self.project, self.export_time, self.base_height,
                               self.file_hash, len(self.confirms))]
        out.extend(_CONFIRM_E.pack(u, a, how) for u, a, how in self.confirms)
        out.append(struct.pack("<I", len(self.entries)))
        out.extend(_ENTRY_E.pack(u, m, t) for u, m, t in self.entries)
        return b"".join(out)

    def encode(self):
        if self._raw is None:
            self._raw = self.core + bytes([self.signers]) + b"".join(self.sigs)
        return self._raw

    def signer_positions(self):
        return [i for i in range(8) if self.signers >> i & 1]


class Body:
    """split: list of (addr, weight); snapshots: list of Snapshot (at most 1); txs: list of Send /
    OracleSet."""
    __slots__ = ("split", "sci_version", "snapshots", "txs", "_sections")

    def __init__(self, split=(), snapshots=(), txs=(), sci_version=1):
        self.split, self.snapshots, self.txs = list(split), list(snapshots), list(txs)
        self.sci_version = sci_version
        self._sections = None

    @property
    def snapshot(self):
        return self.snapshots[0] if self.snapshots else None

    def sections(self):
        """(split section bytes, science section bytes, [transaction bytes])"""
        if self._sections is None:
            self._sections = (encode_split(self.split),
                              encode_science(self.sci_version, self.snapshots),
                              [t.encode() for t in self.txs])
        return self._sections

    def encode(self):
        s, c, txs = self.sections()
        return s + c + struct.pack("<I", len(txs)) + b"".join(txs)


def encode_split(split):
    return struct.pack("<I", len(split)) + b"".join(a + struct.pack("<I", w) for a, w in split)


def encode_science(sci_version, snapshots):
    return bytes([sci_version]) + struct.pack("<I", len(snapshots)) + b"".join(x.encode() for x in snapshots)


def body_root(params, body):
    """01 §6.4"""
    split_b, sci_b, txs_b = body.sections()
    split_hash = params.H("split", split_b)
    science_hash = params.H("science", sci_b)
    txs_hash = params.H("txs", struct.pack("<I", len(txs_b)) + b"".join(params.H("tx", t) for t in txs_b))
    return params.H("body", split_hash + science_hash + txs_hash)


class _Reader:
    __slots__ = ("b", "pos", "end")

    def __init__(self, b):
        self.b, self.pos, self.end = b, 0, len(b)

    def take(self, n):
        if n > self.end - self.pos:
            raise CodecError("truncated")
        p = self.pos
        self.pos = p + n
        return self.b[p:p + n]

    def unpack(self, st):
        if st.size > self.end - self.pos:
            raise CodecError("truncated")
        v = st.unpack_from(self.b, self.pos)
        self.pos += st.size
        return v

    def u8(self):
        return self.unpack(_U8)[0]

    def u32(self):
        return self.unpack(_U32)[0]


_U8, _U16, _U32 = struct.Struct("<B"), struct.Struct("<H"), struct.Struct("<I")
_SPLIT_E = struct.Struct("<32sI")
_SNAP_HEAD = struct.Struct("<BBBQQ32sI")
_CONFIRM_E = struct.Struct("<I32sB")
_ENTRY_E = struct.Struct("<IQI")
_SEND_BODY = struct.Struct("<32s32sQQQ")
_OS_HEAD = struct.Struct("<QBB")


def _count(r, min_entry):
    """01 §8 framing rule 1: a count whose entries do not fit in the bytes that remain is refused
    before anything is reserved, so the memory a body claims is bounded by its size. (The count
    against its stated maximum is a content rule, check_content.)"""
    n = r.u32()
    if n * min_entry > r.end - r.pos:
        raise CodecError("count needs more bytes than remain")
    return n


# 01 §8, the table under framing rule 1: the smallest entry that can be framed. For a snapshot it is
# one with no confirms, no entries and no signature; for a transaction it is an oracle set with no keys
# (1 + 8 + 1 + 1 + 2420 bytes).
# An oracle set count of 0, and a snapshot whose `ver` is not 1, are content faults (rule 7),
# so such a body is E_CANON once the root matches, not E_BODY.
MIN_SPLIT_LEN = 36
MIN_SNAPSHOT_LEN = 60
MIN_CONFIRM_LEN = 37
MIN_ENTRY_LEN = 16
MIN_TX_LEN = 2431


def frame_body(params, version, data):
    """01 §8 stage 1 (02 §4.2): find where every section and entry starts and ends, and nothing
    else. Raises CodecError for a body that cannot be framed. The result is a Body whose content
    may still break the content rules; check_content (02 §5.0) is the second stage."""
    r = _Reader(data)
    start = r.pos
    # 6.1 split section
    n = _count(r, MIN_SPLIT_LEN)
    split = [r.unpack(_SPLIT_E) for _ in range(n)]
    split_end = r.pos
    # 6.2 science section
    sci_version = r.u8()
    # 01 §9: a version that says nothing about the science section keeps the list of the version
    # before it. Only version 1 defines one (sci_version 1), so that is the known value under every
    # header version this library can be given (01 §8 framing rule 2).
    if sci_version != 1:
        raise CodecError("sci_version is not a known value")
    n = _count(r, MIN_SNAPSHOT_LEN)
    snapshots = [_frame_snapshot(r) for _ in range(n)]
    sci_end = r.pos
    # 6.3 transaction section
    n = _count(r, MIN_TX_LEN)
    txs, raws = [], []
    for _ in range(n):
        t0 = r.pos
        txs.append(_frame_tx(r))
        raws.append(data[t0:r.pos])
    if r.pos != r.end:
        raise CodecError("bytes left over after the last transaction")
    body = Body(split, snapshots, txs, sci_version)
    body._sections = (data[start:split_end], data[split_end:sci_end], raws)
    for t, raw in zip(txs, raws):
        t._raw = raw
    return body


def _frame_snapshot(r):
    s0 = r.pos
    ver, kind, project, export_time, base_height, file_hash, ccount = r.unpack(_SNAP_HEAD)
    if ccount * MIN_CONFIRM_LEN > r.end - r.pos:
        raise CodecError("count needs more bytes than remain")
    confirms = [r.unpack(_CONFIRM_E) for _ in range(ccount)]
    ecount = r.u32()
    if ecount * MIN_ENTRY_LEN > r.end - r.pos:
        raise CodecError("count needs more bytes than remain")
    entries = [r.unpack(_ENTRY_E) for _ in range(ecount)]
    signers = r.u8()
    sigs = [r.take(SIG_LEN) for _ in range(bin(signers).count("1"))]
    snap = Snapshot(export_time, base_height, confirms, entries, signers, sigs, file_hash, ver, kind, project)
    snap._raw = r.b[s0:r.pos]
    return snap


def _frame_tx(r):
    ty = r.u8()
    if ty == TX_SEND:
        sender, to, amount, fee, nonce = r.unpack(_SEND_BODY)
        pk = r.take(PK_LEN) if nonce == 0 else None
        sig = r.take(SIG_LEN)
        return Send(sender, to, amount, fee, nonce, pk, sig)
    if ty == TX_ORACLE_SET:
        n, k, count = r.unpack(_OS_HEAD)
        if count * PK_LEN > r.end - r.pos:
            raise CodecError("count needs more bytes than remain")
        keys = [r.take(PK_LEN) for _ in range(count)]
        sig = r.take(SIG_LEN)
        return OracleSet(n, k, keys, sig)
    # 0x10 to 0x1F are reserved and not activated; anything else is unknown (01 §7).
    raise CodecError("unknown transaction type")


def _ascending(items, key):
    prev = None
    for it in items:
        k = key(it)
        if prev is not None and k <= prev:
            return False
        prev = k
    return True


def check_content(params, body):
    """01 §8 stage 2 (02 §5.0): the content rules. Raises CodecError for a framed body that is not
    canonical."""
    if len(body.split) > params.MAX_SPLIT or len(body.snapshots) > 1 or len(body.txs) > params.MAX_TXS:
        raise CodecError("count over its maximum")
    if not _ascending(body.split, lambda e: e[0]):
        raise CodecError("split not strictly ascending")
    for _, weight in body.split:
        if not 1 <= weight <= params.MAX_WEIGHT:
            raise CodecError("weight out of range")
    for sn in body.snapshots:
        if len(sn.confirms) > params.MAX_SNAP_CONFIRMS or len(sn.entries) > params.MAX_SNAP_ENTRIES:
            raise CodecError("count over its maximum")
        if sn.ver != 1 or sn.kind != 1 or sn.project != 1:
            raise CodecError("snapshot ver, kind or project out of range")
        if not _ascending(sn.confirms, lambda e: e[0]):
            raise CodecError("confirms not strictly ascending")
        for u, _, how in sn.confirms:
            if u < 1 or how > 2:
                raise CodecError("confirm user_id or how out of range")
        if not _ascending(sn.entries, lambda e: e[0]):
            raise CodecError("entries not strictly ascending")
        for _, milli, _ in sn.entries:
            if milli > MAX_MILLI:
                raise CodecError("milli over 2^63 - 1")
    for t in body.txs:
        if t.type == TX_ORACLE_SET:
            # 01 §7.4: always 2 of 3 keys (MAX_ORACLES is at least 3, 06 §1)
            if len(t.keys) != ORACLE_COUNT:
                raise CodecError("oracle set count is not 3")
            if t.k != ORACLE_SET_K:
                raise CodecError("oracle set k is not 2")
            if not _ascending(t.keys, lambda a: a):
                raise CodecError("oracle keys not strictly ascending")


def decode_body(params, version, data):
    """Both stages in one call, for callers that do not need the split (tests, tools). Raises
    CodecError for every non-canonical form."""
    body = frame_body(params, version, data)
    check_content(params, body)
    return body


def encode_block(header, body):
    return header.encode() + body.encode()


# ---------------------------------------------------------------- wire form (01 §10)

_HEX = frozenset("0123456789abcdef")


def to_hex(b):
    return b.hex()


def from_hex(s):
    """Lowercase hex only, even length, nothing else; anything else is rejected, not repaired."""
    if not isinstance(s, str) or len(s) % 2 or not _HEX.issuperset(s):
        raise CodecError("not lowercase hex")
    return bytes.fromhex(s)
