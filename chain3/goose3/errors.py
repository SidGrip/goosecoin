"""Typed errors. A block that breaks a rule raises BlockError with the reason code of 02 §9 and
the outcome class of 02 §1. Faults of the node itself are NodeFault and never a reason code (02 §8)."""

# Outcome classes (02 §1).
NOT_A_BLOCK = "not a block"          # input shorter than a header (02 §1, 2.1): none of the four outcomes
INVALID_HEADER = "invalid header"
WRONG_BODY = "wrong body"
INVALID_BLOCK = "invalid block"

# Reason code to outcome class. Codes of 02 §2 and §3 condemn the header, §4 only the body bytes,
# §5 to §7 (5.0 included) the block.
OUTCOME = {
    "E_SIZE": NOT_A_BLOCK, "E_TARGET": INVALID_HEADER, "E_MINER": INVALID_HEADER,
    "E_PARENT": INVALID_HEADER, "E_HEIGHT": INVALID_HEADER, "E_VERSION": INVALID_HEADER,
    "E_TIME": INVALID_HEADER, "E_POW": INVALID_HEADER,
    "E_BODY_SIZE": WRONG_BODY, "E_BODY": WRONG_BODY, "E_BODY_ROOT": WRONG_BODY,
    "E_CANON": INVALID_BLOCK, "E_SPLIT": INVALID_BLOCK, "E_TX_AMOUNT": INVALID_BLOCK,
    "E_TX_FEE": INVALID_BLOCK, "E_TX_ADDR": INVALID_BLOCK, "E_TX_KEY": INVALID_BLOCK,
    "E_SNAP_ADDR": INVALID_BLOCK,
    "E_NEW_MEMBERS": INVALID_BLOCK, "E_TX_NONCE": INVALID_BLOCK,
    "E_TX_FUNDS": INVALID_BLOCK, "E_TX_SIG": INVALID_BLOCK, "E_ADMIN_NONCE": INVALID_BLOCK,
    "E_ADMIN_SIG": INVALID_BLOCK, "E_SNAP_TIME": INVALID_BLOCK, "E_SNAP_SIGNERS": INVALID_BLOCK,
    "E_SNAP_CONFIRM": INVALID_BLOCK, "E_SNAP_USER": INVALID_BLOCK, "E_SNAP_SIG": INVALID_BLOCK,
    "E_STATE_ROOT": INVALID_BLOCK,
}

# The codes in the order 02 §9 lists them.
REASON_CODES = (
    "E_SIZE", "E_TARGET", "E_MINER", "E_PARENT", "E_HEIGHT", "E_VERSION", "E_TIME", "E_POW",
    "E_BODY_SIZE", "E_BODY", "E_BODY_ROOT", "E_CANON", "E_SPLIT", "E_TX_AMOUNT", "E_TX_FEE",
    "E_TX_ADDR", "E_TX_KEY", "E_SNAP_ADDR", "E_NEW_MEMBERS", "E_TX_NONCE", "E_TX_FUNDS",
    "E_TX_SIG", "E_ADMIN_NONCE", "E_ADMIN_SIG",
    "E_SNAP_TIME", "E_SNAP_SIGNERS", "E_SNAP_CONFIRM", "E_SNAP_USER", "E_SNAP_SIG", "E_STATE_ROOT",
)


class BlockError(Exception):
    """A block is not valid. `code` is the reason code, `outcome` the class of 02 §1."""

    def __init__(self, code, detail=""):
        self.code = code
        self.outcome = OUTCOME[code]
        self.detail = detail
        # 02 §2: input that fails 2.1 is not a block and has no id, so there is nothing to remember.
        self.has_id = code != "E_SIZE"
        super().__init__(f"{code} ({self.outcome}){': ' + detail if detail else ''}")


class CodecError(Exception):
    """Bytes that are not the one canonical encoding of an object (01 §8). Becomes E_BODY (framing) or E_CANON (content), 02 §4.2 and §5.0."""


class ParamError(Exception):
    """Parameters that break a constraint of 06 §1. A node refuses to start."""


class WidthError(Exception):
    """A value left the width the rulebook states for it (a fault of the implementation or a
    parameter set outside the stated bounds, never a block rule)."""


class NodeFault(Exception):
    """A fault inside the node (02 §8): a missing public key, a wrong parent given by the caller.
    Never a reason code."""


class UnknownParent(NodeFault):
    """The parent given does not match header.prev (02 §2, status UNKNOWN_PARENT)."""


class PendingParent(NodeFault):
    """The parent's header is known and passed 02 §2 and §3, but the parent is not fully checked,
    so there is no state S yet (02 §2, status PENDING_PARENT). Checks 2.4 to 5.5 have run."""


class StateFileError(Exception):
    """A state file is refused (05 §6). Not a BlockError: it is never a reason code of a block. `item` is
    the number of the condition of 05 §6 that failed (1 to 6)."""

    def __init__(self, item, detail=""):
        self.item = item
        self.detail = detail
        super().__init__(f"05 §6 item {item}: {detail}")
