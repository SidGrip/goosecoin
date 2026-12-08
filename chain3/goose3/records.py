"""08 §10.1 and §10.2: the records a wallet signs and sends to the oracles, byte for byte: the request
(a sign-up or a move, with an optional agreement of the address the user pays now) and the keep record.

No node ever sees these records, so nothing here can make a block invalid (08 §10). They are written
down because the oracles and the wallets must produce and check the same bytes. This module holds the
layout, the signing and the check of the signatures and of the one rule on the fields (`A(pk) == addr`).
What an oracle does with a record (limits, queues, set-aside, deletion) is its own behaviour (08 §10.3)
and is not here."""
import struct

from . import crypto
from .errors import CodecError
from .hashing import address_of
from .params import is_reserved

PK_LEN, SIG_LEN = crypto.PK_BYTES, crypto.SIG_BYTES
CORE_LEN = 46
REQUEST_LEN, REQUEST_LEN_AGREED = 3_779, 7_511
KEEP_LEN = 3_778

_CORE = struct.Struct("<BBI32sQ")
assert _CORE.size == CORE_LEN


class RecordError(CodecError):
    """Bytes that are not the one layout of a request or a keep record."""


def _core(ver, project, user_id, addr, made):
    return _CORE.pack(ver, project, user_id, addr, made)


class Request:
    """08 §10.1: `user_id` is to pay `addr`. With `agreed` 1 the record also holds the public key and the
    signature of the address the user pays now."""
    __slots__ = ("ver", "project", "user_id", "addr", "made", "pk", "sig", "agreed", "old_pk", "old_sig")

    def __init__(self, user_id, addr, made, pk, sig, agreed=0, old_pk=None, old_sig=None, ver=1, project=1):
        self.ver, self.project, self.user_id, self.addr, self.made = ver, project, user_id, addr, made
        self.pk, self.sig, self.agreed, self.old_pk, self.old_sig = pk, sig, agreed, old_pk, old_sig

    @property
    def core(self):
        """ver || project || user_id || addr || made (46 bytes)"""
        return _core(self.ver, self.project, self.user_id, self.addr, self.made)

    def encode(self):
        out = self.core + self.pk + self.sig + bytes([self.agreed])
        if self.agreed:
            out += self.old_pk + self.old_sig
        return out

    def __eq__(self, o):
        return isinstance(o, Request) and self.encode() == o.encode()

    __hash__ = None


class Keep:
    """08 §10.2: the wallet the user pays now says that a waiting move is to be dropped."""
    __slots__ = ("ver", "project", "user_id", "addr", "made", "pk", "sig")

    def __init__(self, user_id, addr, made, pk, sig, ver=1, project=1):
        self.ver, self.project, self.user_id, self.addr, self.made = ver, project, user_id, addr, made
        self.pk, self.sig = pk, sig

    @property
    def core(self):
        return _core(self.ver, self.project, self.user_id, self.addr, self.made)

    def encode(self):
        return self.core + self.pk + self.sig

    def __eq__(self, o):
        return isinstance(o, Keep) and self.encode() == o.encode()

    __hash__ = None


# ---------------------------------------------------------------- decoding (the layout, nothing else)

def _head(b):
    ver, project, user_id, addr, made = _CORE.unpack_from(b, 0)
    if ver != 1 or project != 1:
        raise RecordError("ver and project must be 1")
    if user_id < 1:
        raise RecordError("user_id must be at least 1")
    return ver, project, user_id, addr, made


def decode_request(b):
    """The layout of 08 §10.1, strictly: one length for each value of `agreed`, `agreed` 0 or 1, `ver`
    and `project` 1, `user_id` at least 1, and an `addr` that is not reserved.
    Whether `A(pk) == addr` and whether the signatures verify is `verify_request`."""
    b = bytes(b)
    if len(b) not in (REQUEST_LEN, REQUEST_LEN_AGREED):
        raise RecordError("a request is 3,779 bytes, or 7,511 with the agreement")
    ver, project, user_id, addr, made = _head(b)
    # 08 §10: "the last column is part of the layout", and the rule of `addr` in 10.1 is "not reserved".
    # The table of 10.2 gives no such rule for a keep record's addr, so none is applied there.
    if is_reserved(addr):
        raise RecordError("addr is reserved")
    pk = b[CORE_LEN:CORE_LEN + PK_LEN]
    sig = b[CORE_LEN + PK_LEN:CORE_LEN + PK_LEN + SIG_LEN]
    agreed = b[REQUEST_LEN - 1]
    if agreed not in (0, 1):
        raise RecordError("agreed must be 0 or 1")
    if (agreed == 1) != (len(b) == REQUEST_LEN_AGREED):
        raise RecordError("the length does not fit the value of agreed")
    old_pk = old_sig = None
    if agreed:
        old_pk = b[REQUEST_LEN:REQUEST_LEN + PK_LEN]
        old_sig = b[REQUEST_LEN + PK_LEN:]
    return Request(user_id, addr, made, pk, sig, agreed, old_pk, old_sig, ver, project)


def decode_keep(b):
    """The layout of 08 §10.2, strictly."""
    b = bytes(b)
    if len(b) != KEEP_LEN:
        raise RecordError("a keep record is 3,778 bytes")
    ver, project, user_id, addr, made = _head(b)
    return Keep(user_id, addr, made, b[CORE_LEN:CORE_LEN + PK_LEN], b[CORE_LEN + PK_LEN:], ver, project)


# ---------------------------------------------------------------- signing

def sign_request(params, user_id, addr, made, pk, sk, old=None):
    """A request signed with the key of `addr` under CTX_BIND. `old` is (old_pk, old_sk) of the address
    the user pays now, to add the agreement (signed under CTX_AGREE)."""
    r = Request(user_id, addr, made, pk, bytes(SIG_LEN))
    msg = params.CHAIN_ID + r.core
    r.sig = crypto.sign(sk, msg, params.CTX_BIND)
    if old is not None:
        r.agreed, r.old_pk = 1, old[0]
        r.old_sig = crypto.sign(old[1], msg, params.CTX_AGREE)
    return r


def sign_keep(params, user_id, addr, made, pk, sk):
    """A keep record signed with the key of `addr`, the address the user pays now, under CTX_KEEP."""
    k = Keep(user_id, addr, made, pk, bytes(SIG_LEN))
    k.sig = crypto.sign(sk, params.CHAIN_ID + k.core, params.CTX_KEEP)
    return k


# ---------------------------------------------------------------- verification

def verify_request(params, r):
    """Returns (ok, agreement_ok): `ok` if A(pk) == addr and sig verifies (CTX_BIND); `agreement_ok` if
    the record carries an agreement whose old_sig verifies (CTX_AGREE) under old_pk. An oracle takes a
    request only if `ok` holds and, when `agreed` is 1, `agreement_ok` holds too (08 §10.3).
    That the agreement counts at all depends on the state a snapshot is built on: `agreement_counts`."""
    msg = params.CHAIN_ID + r.core
    ok = address_of(r.pk) == r.addr and crypto.verify(r.pk, msg, params.CTX_BIND, r.sig)
    agreement_ok = bool(r.agreed) and crypto.verify(r.old_pk, msg, params.CTX_AGREE, r.old_sig)
    return ok, agreement_ok


def agreement_counts(r, current_addr):
    """08 §10.1: the agreement counts only if A(old_pk) is the address the user pays in the state a
    snapshot is built on; otherwise the request is treated as one without it."""
    return bool(r.agreed) and address_of(r.old_pk) == current_addr


def verify_keep(params, k):
    """A(pk) == addr and sig verifies under CTX_KEEP."""
    return address_of(k.pk) == k.addr and crypto.verify(k.pk, params.CHAIN_ID + k.core, params.CTX_KEEP, k.sig)
