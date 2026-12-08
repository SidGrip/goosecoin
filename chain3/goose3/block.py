"""The public entry point: check a block completely (02), apply it to a private copy (03), compare
the state root (02 §7.1), and only then hand back the new state (02 §8). On any failure the state
given is untouched (it is never changed in place at all)."""
from . import codec, transition, validity
from .errors import PendingParent
from .state import View


def decode_block(params, block_bytes):
    """Header and body of a block that is known to be well-formed (no checks of 02 are made)."""
    n = params.HEADER_LEN
    hdr = codec.decode_header(bytes(block_bytes[:n]), params.HEADER_FORMAT)
    body = codec.decode_body(params, hdr.version, bytes(block_bytes[n:]))
    return hdr, body


def apply_block_ex(params, state, parent, block_bytes, *, verify_sigs=True, parent_invalid=False, trace=None,
                   pow_checked=False):
    """Returns (new_state, header, block_id). Raises BlockError (reason code and outcome class) if
    the block is not valid, UnknownParent if `parent` is not header.prev, and PendingParent when
    `state` is None (the parent's header is known and passed 02 §2 and §3, but the parent is not
    fully checked): checks 2.1 to 5.7 have then run and 02 §6 and §7 wait.

    verify_sigs=False skips the ML-DSA checks of 02 §6.4 c and §6.5 b. It exists for the benchmark
    only: a node must never use it.

    pow_checked=True leaves out check 3.1 and nothing else. It is for a node that keeps its verdicts
    (07 §5: the proof of work of a block is computed once): the caller answers for having run
    check_pow on exactly the header bytes at the start of `block_bytes`, with a pass. Bytes
    that come from outside and whose work was never checked must not be given this way."""
    # 02 §2 and §3
    hdr, bid, hb = validity.check_header(params, block_bytes, parent, parent_invalid, pow=not pow_checked)
    # 02 §4
    body = validity.check_body(params, hdr, block_bytes[params.HEADER_LEN:])
    # 02 §5 (5.0 first)
    validity.check_stateless(params, hdr, body)
    if state is None:
        raise PendingParent("the parent is not fully checked")
    # 01 §9: the first block of a version with a one-time change reads S' wherever the text says S
    change = params.state_change_at(hdr.height)
    if change is not None:
        state = change(state)
    # 02 §6, with step B of 03 applied to the running view as each transaction passes
    view = View(state)
    validity.check_against_state(params, hdr, body, state, view, verify_sigs)
    # 03 step A (reads only S), then steps C to E on the private copy
    plan = transition.step_a(params, state, hdr.height)
    transition.apply_after_transactions(params, view, hdr, body, plan, trace)
    new_state = view.build()
    # 02 §7.1
    validity.check_state_root(params, hdr, new_state)
    return new_state, hdr, bid


def apply_block(params, state, parent, block_bytes, **kw):
    """apply_block(params, state, parent, block_bytes) returns new_state"""
    return apply_block_ex(params, state, parent, block_bytes, **kw)[0]


def template_state(params, state, parent, hdr, body):
    """The state after a block that a producer is making (07 §3), before it has a proof of work
    or a state root. Runs every check of 02 but 3.1 (the work) and 7.1 (the state root): §2.2 to
    §2.7 on `hdr` against `parent` (the HeaderChain whose tip is the parent), §4 on the bytes
    that the body will have in the block, then §5, §6 and 03. A producer checks every signature.
    Raises BlockError, or UnknownParent when hdr.prev is not the tip of `parent`. A block made
    from a template that passed, with the root of the state returned and a nonce that meets the
    target, is valid.

    The body's bytes are written here from its lists as they are now, not from bytes the Body
    object may have kept from an earlier call: a producer that changed the lists after it took
    the body root gets E_BODY_ROOT, not a state for a body it did not mean. The producer puts
    those same bytes into the block (write them the same way, after the last change)."""
    if hdr.fmt != params.HEADER_FORMAT:
        raise ValueError("template_state: the header is not in this network's format (01 §5)")
    validity.check_header(params, hdr.encode(), parent, pow=False)
    fresh = codec.Body(body.split, body.snapshots, body.txs, body.sci_version)
    body = validity.check_body(params, hdr, fresh.encode())
    from .chain import compute_next_state       # chain.py imports this module
    return compute_next_state(params, state, hdr, body)
