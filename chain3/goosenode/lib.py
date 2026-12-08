"""The one place where goosenode calls the rules library. Everything else imports from here, so
that a change in the library's calls is a change in one file, and so that the calls of the proof
of work can be counted (`POW_CALLS`).

LIB-Q1: `block.apply_block_ex` runs the proof of work (02 §3.1) again on a block whose header the
node has checked before. Until the library can skip it, a block that is connected costs one more
proof-of-work check than 07 §5 ("never a second proof-of-work check") allows.

N-O10: every view that judges an entry "against the state the next block reads" starts from `next_state` below (S' of
01 §9 at a version with a one-time change). `check_snapshot` and `check_tx` without a view do that themselves."""
from goose3 import codec, validity
from goose3 import block as _block
from goose3 import offer
from goose3.errors import BlockError, CodecError, NodeFault as NodeFaultError, PendingParent, UnknownParent

POW_CALLS = [0]          # number of proof-of-work checks asked of the library through this file


def check_header(params, hb, view, *, parent_invalid=False, pow=True, ignore_version=False):
    """02 §2 (and §3 when pow). Returns (header, block_id, header_bytes)."""
    if pow:
        POW_CALLS[0] += 1
    return validity.check_header(params, hb, view, parent_invalid, pow=pow, ignore_version=ignore_version)


def check_unparented(params, hb):
    """02 §2.1 to §2.3, which need no parent. Raises BlockError, or returns (header, block_id)."""
    try:
        validity.check_header(params, hb, None)
    except UnknownParent:
        pass
    hdr = codec.decode_header(bytes(hb[:codec.HEADER_LEN]))
    return hdr, codec.block_id(params, bytes(hb[:codec.HEADER_LEN]))


def check_pow(params, hdr, hb):
    """02 §3.1. Raises BlockError E_POW."""
    POW_CALLS[0] += 1
    return validity.check_pow(params, hdr, hb)


def check_body(params, hdr, body_bytes):
    """02 §4. Returns the framed body; raises BlockError (wrong body)."""
    return validity.check_body(params, hdr, body_bytes)


def apply(params, state, view, block_bytes, *, parent_invalid=False):
    """Checks 02 completely and applies the block. state=None: checks 2.1 to 5.7 only (raises
    PendingParent when they pass). Returns (new_state, header, block_id)."""
    # F-3: the node holds the header as passed (02 §3), so the proof of work is not computed a second time
    return _block.apply_block_ex(params, state, view, block_bytes, parent_invalid=parent_invalid, pow_checked=True)


def template_state(params, state, parent, hdr, body):
    """07 §3: the state after a block being made, every check of 02 but the work and the state root."""
    return _block.template_state(params, state, parent, hdr, body)


def decode_tx(params, tip_height, raw):
    """The one transaction that `raw` is (01 §7, §8), or CodecError."""
    return offer.decode_tx(params, tip_height, raw)


def next_state(params, state, tip_height):
    """The state that the next block reads (S' of 01 §9 at a version change, else `state`): where a view starts."""
    return offer.next_state(params, state, tip_height)


def check_tx(params, state, tip_height, raw, *, view=None, sig_checked=False):
    return offer.check_tx(params, state, tip_height, raw, view=view, sig_checked=sig_checked)


def check_snapshot(params, state, tip_height, tip_time, raw):
    return offer.check_snapshot(params, state, tip_height, tip_time, raw)


def decode_snapshot(params, tip_height, raw):
    return offer.decode_snapshot(params, tip_height, raw)


__all__ = ["NodeFaultError", "BlockError", "CodecError", "PendingParent", "UnknownParent", "codec", "check_header", "check_unparented",
           "check_pow", "check_body", "apply", "template_state", "decode_tx", "check_tx", "check_snapshot",
           "decode_snapshot", "next_state", "POW_CALLS"]
