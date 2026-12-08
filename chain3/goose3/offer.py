"""02 §9, last two paragraphs: one transaction or one snapshot offered to a node on its own (the waiting list of 07 §4).

This adds no rule. It runs the functions that a block's entries go through (validity.check_tx_stateless,
validity.check_and_apply_tx, science.check_snapshot_addrs, science.check_snapshot), with h = tip height + 1 wherever a check
reads the height and the tip's time in the place of header.time. Bytes that are not the one encoding of an entry raise
CodecError (01 §8): that is not a reason code, the input is not an entry."""
import struct

from . import codec, science, validity
from .errors import CodecError
from .state import View


def _framed(params, tip_height, raw, what):
    """The entry alone in an otherwise empty body (the two framings of 01 §6), read back, with the content rules of 01 §8
    applied. CodecError when the bytes are not exactly one entry."""
    raw = bytes(raw)
    if what == "tx":
        data = struct.pack("<I", 0) + b"\x01" + struct.pack("<I", 0) + struct.pack("<I", 1) + raw
    else:
        data = struct.pack("<I", 0) + b"\x01" + struct.pack("<I", 1) + raw + struct.pack("<I", 0)
    if len(data) > params.MAX_BODY_BYTES:
        raise CodecError("not an entry: the body would be longer than MAX_BODY_BYTES")
    body = codec.frame_body(params, params.version_at(tip_height + 1), data)
    codec.check_content(params, body)
    entries = body.txs if what == "tx" else body.snapshots
    if len(entries) != 1 or entries[0].encode() != raw:
        raise CodecError("not exactly one entry")
    return entries[0]


def decode_tx(params, tip_height, tx_bytes):
    """The transaction that these bytes are as the one entry of the next block's body (02 §9); CodecError if they are no entry.
    Only the framing and the content rules of 01 §8 are looked at: no check of 02 §5 or §6, no signature."""
    return _framed(params, tip_height, tx_bytes, "tx")


def decode_snapshot(params, tip_height, snap_bytes):
    """As decode_tx, for a snapshot."""
    return _framed(params, tip_height, snap_bytes, "snapshot")


def next_state(params, state, tip_height):
    """The state that the next block reads: S' of 01 §9 when that block is the first of a version with a one-time change, and
    `state` itself otherwise. A caller that keeps a view of its own (a waiting list, 07 §4) starts it here."""
    change = params.state_change_at(tip_height + 1)
    return change(state) if change is not None else state


def check_tx(params, state, tip_height, tx_bytes, *, view=None, sig_checked=False):
    """One transaction, judged by 02 §5 and §6 for its type with h = tip_height + 1 (wherever a check reads the height). Returns the transaction; raises BlockError with the block's code, CodecError for bytes that are no entry.

    `view` is the running view to judge against (the waiting list's view, 07 §4); on success the entry is applied to it as step B
    of 03 does, so a sender's second waiting send is judged after the first. Without `view` a fresh View(state) is used and thrown away.
    A caller that gives a view is answerable for where it started: it must have been made from the state the next block reads, which
    is S' of 01 §9 when that block is the first of a version with a one-time change (params.state_change_at(tip_height + 1)).
    `state` is not read when a view is given.

    sig_checked=True leaves out the signature check of an entry whose signature this node has checked already (a waiting entry
    judged again after a new block). It must never be given for bytes that come from outside."""
    tx = _framed(params, tip_height, tx_bytes, "tx")
    validity.check_tx_stateless(params, tx)
    h = tip_height + 1
    if view is None:
        change = params.state_change_at(h)               # 01 §9: S' for S in the first block of a version
        view = View(change(state) if change is not None else state)
    validity.check_and_apply_tx(params, tx, h, view, not sig_checked)
    return tx


def check_snapshot(params, state, tip_height, tip_time, snap_bytes):
    """One snapshot, judged by 08 §4 with h = tip_height + 1 wherever a check reads the height (oracles(h), SNAP_AGE_BLOCKS,
    REBIND_BLOCKS, a user's move_at) and tip_time in the place of header.time. Nothing is applied. Returns the snapshot."""
    snap = _framed(params, tip_height, snap_bytes, "snapshot")
    science.check_snapshot_addrs(snap)                                    # 08 §4.1, 02 §5.7
    h = tip_height + 1
    change = params.state_change_at(h)
    science.check_snapshot(params, change(state) if change is not None else state, snap, h, tip_time)
    return snap


def send_cost(params, state_or_view, sender, amount, fee):
    """(total, enough): what a send of `amount` and `fee` from `sender` takes from its balance (amount + fee, 03 §3.1), and
    whether the balance covers it (02 §6.4 b). No signature and no nonce are looked at (07 §4). It reads the state or view it is
    given as it is: at a version change the caller hands in S' (01 §9), as for check_tx with a view."""
    total = amount + fee
    return total, state_or_view.get(sender).balance >= total
