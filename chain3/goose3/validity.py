"""02: every check a block must pass, in the written order, each failure with its reason code and
outcome class. Section numbers in the comments are those of 02 (the reason code is the first
failing check's, 02 preamble). This file holds the checks; what they apply is in transition.py."""
from . import codec, crypto, science, transition
from .errors import BlockError, CodecError, NodeFault, UnknownParent
from .hashing import address_of
from .params import BURN, POOL, is_reserved
from .pow import meets_target, pow_hash
from .state import state_root


def check_header(params, block_bytes, parent, parent_invalid=False, pow=True, ignore_version=False):
    """02 §2 and §3. Returns (Header, block_id, header_bytes). `parent` is the HeaderChain whose
    tip is P (04 §2), or None when only the checks that need no parent are wanted. With pow=False
    check 3.1 is left out (a node runs 02 §2 on a run of headers before any proof of work, 07 §2;
    check_pow then does 3.1 alone). ignore_version=True leaves out check 2.5 (E_VERSION) and nothing else: it exists for the alarm of 07 §5
    (headers that fail only 2.5 and would otherwise have more work) and a header checked this way is never accepted."""
    # 02 §2.1 (the header is 194 bytes in format 1 and 190 in format 2, 01 §5)
    n = params.HEADER_LEN
    if len(block_bytes) < n:
        raise BlockError("E_SIZE", f"{len(block_bytes)} bytes")
    hb = bytes(block_bytes[:n])
    hdr = codec.decode_header(hb, params.HEADER_FORMAT)
    # 02 §2.2
    t = hdr.target_int
    if not 1 <= t <= params.POW_LIMIT:
        raise BlockError("E_TARGET", "target out of range")
    # 02 §2.3
    if is_reserved(hdr.miner):
        raise BlockError("E_MINER")
    # The parent is looked up (02 §2, after 2.3). An unknown parent is a status, not a reason code.
    # SPEC-Q3: "if P is known to be invalid, the code is E_PARENT" is not a check on the bytes: it needs
    # the node's memory of bad blocks. Reading: the caller says so (parent_invalid), and the check comes
    # right after the parent lookup, before 2.4.
    if parent is None or parent.tip_id != hdr.prev:
        raise UnknownParent("the parent given is not header.prev")
    if parent_invalid:
        raise BlockError("E_PARENT")
    # 02 §2.4
    if hdr.height != parent.tip_height + 1:
        raise BlockError("E_HEIGHT")
    # 02 §2.5
    if not ignore_version and hdr.version != params.version_at(hdr.height):
        raise BlockError("E_VERSION")
    # 02 §2.6
    if hdr.time <= parent.tip_time:
        raise BlockError("E_TIME")
    # 02 §2.7
    if t != parent.next_target():
        raise BlockError("E_TARGET", "target is not next_target(P)")
    # 02 §3.1
    if pow:
        check_pow(params, hdr, hb)
    return hdr, codec.block_id(params, hb), hb


def check_pow(params, hdr, hb=None):
    """02 §3.1 alone: the work check of 04 §1 (be(pow_hash) <= be(target) in format 1, le(pow_hash) <=
    be(target) in format 2). The hash is taken over the header bytes of `hdr` itself. `hb` may be given by a caller that has them; they must be exactly
    those bytes (a ValueError otherwise, which is the caller's fault and says nothing about the
    block), so that the work of one header can never be counted for another."""
    if hdr.fmt != params.HEADER_FORMAT:
        raise ValueError("check_pow: the header is not in this network's format")
    own = hdr.encode()
    if hb is not None and bytes(hb) != own:
        raise ValueError("check_pow: these are not the bytes of this header")
    if not meets_target(pow_hash(params, own, hdr.height), hdr.target, params.HEADER_FORMAT):
        raise BlockError("E_POW")


# ---------------------------------------------------------------- 02 §4 the body belongs to the header

def check_body(params, hdr, body_bytes):
    """02 §4. Returns the framed Body (content not yet checked, see check_canonical). Every failure
    here is 'wrong body': it says nothing about the block id (02 §1)."""
    # 02 §4.1
    # 02 §1: the body is every byte after the header bytes; a block that is only a header has an
    # empty body, which cannot be framed (4.2).
    if len(body_bytes) > params.MAX_BODY_BYTES:
        raise BlockError("E_BODY_SIZE")
    # 02 §4.2
    try:
        body = codec.frame_body(params, hdr.version, bytes(body_bytes))
    except CodecError as e:
        raise BlockError("E_BODY", str(e))
    # 02 §4.3
    if codec.body_root(params, body) != hdr.body_root:
        raise BlockError("E_BODY_ROOT")
    return body


def check_canonical(params, body):
    """02 §5.0: the content rules of 01 §8. The body root has matched, so a failure is final."""
    try:
        codec.check_content(params, body)
    except CodecError as e:
        raise BlockError("E_CANON", str(e))


def members_of(hdr, body):
    """02 §5: the split addresses, or the single address header.miner if the split is empty."""
    return [a for a, _ in body.split] if body.split else [hdr.miner]


# ---------------------------------------------------------------- 02 §5 content that needs no state

def check_stateless(params, hdr, body):
    """02 §5.0 to §5.7."""
    check_canonical(params, body)
    # 02 §5.1
    for a, _ in body.split:
        if is_reserved(a):
            raise BlockError("E_SPLIT")
    # 02 §5.3 (5.2 is not used)
    for tx in body.txs:
        check_tx_stateless(params, tx)
    # 02 §5.7
    for sn in body.snapshots:
        science.check_snapshot_addrs(sn)


def check_tx_stateless(params, tx):
    """02 §5.4 for a send (02 §5.3; §5.5 and §5.6 are not used)."""
    if tx.type == codec.TX_SEND:
        _check_send_stateless(params, tx)         # 02 §5.4
    # an oracle set entry (type 0x04) has no check here


def _check_send_stateless(params, tx):
    # 02 §5.4 a
    if not (1 <= tx.amount <= params.MAX_SUPPLY and tx.fee <= params.MAX_SUPPLY):
        raise BlockError("E_TX_AMOUNT")
    # 02 §5.4 b
    if tx.fee < params.MIN_FEE:
        raise BlockError("E_TX_FEE")
    # 02 §5.4 c
    if is_reserved(tx.sender) or (is_reserved(tx.to) and tx.to not in (POOL, BURN)) or tx.sender == tx.to:
        raise BlockError("E_TX_ADDR")
    # 02 §5.4 d
    if tx.nonce == 0 and address_of(tx.pk) != tx.sender:
        raise BlockError("E_TX_KEY")


# ---------------------------------------------------------------- 02 §6 content against the state

def check_against_state(params, hdr, body, S, view, verify_sigs=True):
    """02 §6.1 to §6.8 against S and the running view, which starts as S and is changed by each
    transaction that passes, exactly as in 03 §3 (step B), before the next one is checked."""
    h = hdr.height
    members = members_of(hdr, body)
    # 02 §6.1: at most MAX_NEW_MEMBERS of the addresses in `members` are absent from S
    new = 0
    for a in members:
        if a not in S.accounts:
            new += 1
    if new > params.MAX_NEW_MEMBERS:
        raise BlockError("E_NEW_MEMBERS")
    # 02 §6.2 is not used
    # 02 §6.3
    for tx in body.txs:
        check_and_apply_tx(params, tx, h, view, verify_sigs)
    # 02 §6.8: the snapshot, against S and not against the running view
    for sn in body.snapshots:
        science.check_snapshot(params, S, sn, h, hdr.time, verify_sigs)


def check_and_apply_tx(params, tx, h, view, verify_sigs):
    """02 §6.4 and §6.7 for one transaction by its type (§6.5 and §6.6 are not used), against the running
    view; a transaction that passes is applied to it (03 §3)."""
    if tx.type == codec.TX_SEND:
        _check_and_apply_send(params, tx, view, verify_sigs)
    else:
        _check_and_apply_admin(params, tx, view, verify_sigs)


def _check_and_apply_send(params, tx, view, verify_sigs):
    acc = view.get(tx.sender)
    # 02 §6.4 a
    if tx.nonce != acc.nonce:
        raise BlockError("E_TX_NONCE")
    # 02 §6.4 b: the balance covers amount + fee
    if acc.balance < tx.amount + tx.fee:
        raise BlockError("E_TX_FUNDS")
    # 02 §6.4 c
    if verify_sigs:
        if tx.nonce == 0:
            pk = tx.pk
        else:
            pk = acc.pk
            if pk is None:
                raise NodeFault("no public key for an address with nonce > 0")   # 02 §8
        if not crypto.verify(pk, params.CHAIN_ID + tx.core, params.CTX_TX, tx.sig):
            raise BlockError("E_TX_SIG")
    transition.apply_send(params, view, tx)


def _check_and_apply_admin(params, tx, view, verify_sigs):
    """02 §6.7: the oracle set, the one admin entry; the admin nonce counts them in body order."""
    # a
    if tx.n != view.admin_nonce:
        raise BlockError("E_ADMIN_NONCE")
    # b
    if verify_sigs and not crypto.verify(params.ADMIN_PK, params.CHAIN_ID + tx.core, params.CTX_ADMIN, tx.sig):
        raise BlockError("E_ADMIN_SIG")
    transition.apply_oracle_set_entry(view)


# ---------------------------------------------------------------- 02 §7 state root

def check_state_root(params, hdr, new_state):
    """02 §7.1: the root of the result of applying the block (03) == header.state_root."""
    if state_root(params, new_state) != hdr.state_root:
        raise BlockError("E_STATE_ROOT")
