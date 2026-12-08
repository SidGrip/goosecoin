"""07 §5 "Penalties": which faults cost a peer points at all (the number is each node's own)."""
from goosenode import Limits
from goosenode.waiting import STATELESS_CODES, Waiting

COST = {"E_TX_AMOUNT", "E_TX_FEE", "E_TX_ADDR", "E_TX_KEY", "E_TX_SIG", "E_ADMIN_SIG"}
FREE_TX = {"E_TX_NONCE", "E_TX_FUNDS", "E_TX_TIME", "E_ADMIN_NONCE", "E_VERSION", "E_PARENT",
           "E_SNAP_SIGNERS", "E_SNAP_SIG", "E_SNAP_TIME", "E_SNAP_BASE", "E_SNAP_HEIGHT", "E_SNAP_STATE", "E_SNAP_EXPORT"}


class _W(Waiting):
    def __init__(self):
        self.lim = Limits()


def test_F12_a_transaction_costs_points_for_exactly_the_codes_07_names():
    w = _W()
    for code in COST:
        assert w._penalty(code) > 0, code
    for code in FREE_TX:
        assert w._penalty(code) == 0, code
    assert w._penalty("E_SNAP_ADDR", True) > 0                       # the only snapshot code that costs
    for code in ("E_SNAP_SIGNERS", "E_SNAP_SIG", "E_SNAP_TIME", "E_SNAP_BASE", "E_TX_NONCE"):
        assert w._penalty(code, True) == 0, code
    assert STATELESS_CODES == COST | {"E_SNAP_ADDR"}


def test_F12_a_header_with_the_wrong_version_or_a_bad_parent_costs_nothing_and_the_rest_costs():
    from goosenode import Core
    lim = Limits()
    c = Core.__new__(Core)
    c.limits = lim
    for code in ("E_PARENT", "E_VERSION"):
        assert c._res("invalid_header", code).penalty == 0
    for code in ("E_TIME", "E_TARGET", "E_POW", "E_HEIGHT", "E_MINER"):
        assert c._res("invalid_header", code).penalty > 0
    assert c._res("checkpoint", "CHECKPOINT").penalty == 0
    for status in ("invalid_block", "wrong_body", "not_a_block", "malformed"):
        assert c._res(status, "X").penalty > 0
    for status in ("unknown_parent", "waiting_epoch", "held", "dropped", "refused_deep", "known", "too_far"):
        assert c._res(status).penalty == 0
