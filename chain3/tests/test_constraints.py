"""06 §1 'Constraints': one test per item, at the boundary (accepted) and one past it (refused)."""
import pytest

from goose3 import params as P
from goose3.errors import ParamError

M32, M64 = (1 << 32) - 1, (1 << 64) - 1
PK = bytes(1312)
KEYS = tuple(bytes([i]) * 1312 for i in (1, 2, 3))

# (name, accepted, refused): each side is a dict of overrides for goosecoin-3-test
CASES = [
    # every number fits in 64 bits
    ("fits64 MIN_FEE", dict(MIN_FEE=M64), dict(MIN_FEE=M64 + 1)),
    ("fits64 MAX_BODY_BYTES", dict(MAX_BODY_BYTES=M64), dict(MAX_BODY_BYTES=M64 + 1)),
    ("fits64 GENESIS_TIME", dict(GENESIS_TIME=M64), dict(GENESIS_TIME=M64 + 1)),
    ("fits64 SCI_TEAM", dict(SCI_TEAM=M32), dict(SCI_TEAM=M64 + 1)),
    ("fits64 version height", dict(VERSION_SCHEDULE=((0, 1), (M64, 2))), dict(VERSION_SCHEDULE=((0, 1), (M64 + 1, 2)))),
    ("fits64 negative", dict(MIN_FEE=0), dict(MIN_FEE=-1)),
    # at least 1
    # (EPOCH_BLOCKS = 1 cannot be accepted: REORG_LIMIT < EPOCH_BLOCKS needs more than 2,880)
    *[(f"at least 1 {n}", {n: 2881 if n == "EPOCH_BLOCKS" else 1}, {n: 0}) for n in (
        "HOLD_BLOCKS", "DAY_BLOCKS", "WINDOW_DAYS", "VAULT_DRIP_BLOCKS", "EMISSION_K",
        "RETARGET_WINDOW", "EPOCH_BLOCKS", "MIN_ACCOUNTS", "FLOOR_MILLI", "BLOCK_TIME",
        "COIN", "MAX_SUPPLY", "SCI_TEAM", "ORACLE_DELAY_BLOCKS", "REBIND_BLOCKS", "SNAP_AGE_BLOCKS", "SPREAD_DAYS")],
    ("SPREAD_DAYS at most 254", dict(SPREAD_DAYS=254), dict(SPREAD_DAYS=255)),
    # upper bounds
    ("MAX_SUPPLY 2^56", dict(MAX_SUPPLY=1 << 56), dict(MAX_SUPPLY=(1 << 56) + 1)),
    ("DAY_BLOCKS 2^20", dict(DAY_BLOCKS=1 << 20, WINDOW_DAYS=2), dict(DAY_BLOCKS=(1 << 20) + 1, WINDOW_DAYS=2)),
    ("32 bits HOLD_BLOCKS", dict(HOLD_BLOCKS=M32), dict(HOLD_BLOCKS=M32 + 1)),
    ("32 bits WINDOW_DAYS", dict(WINDOW_DAYS=M32, DAY_BLOCKS=1), dict(WINDOW_DAYS=M32 + 1, DAY_BLOCKS=1)),
    ("32 bits VAULT_DRIP_BLOCKS", dict(VAULT_DRIP_BLOCKS=M32), dict(VAULT_DRIP_BLOCKS=M32 + 1)),
    ("32 bits RETARGET_WINDOW", dict(RETARGET_WINDOW=M32), dict(RETARGET_WINDOW=M32 + 1)),
    ("32 bits EPOCH_BLOCKS", dict(EPOCH_BLOCKS=M32), dict(EPOCH_BLOCKS=M32 + 1)),
    ("32 bits MIN_ACCOUNTS", dict(MIN_ACCOUNTS=M32), dict(MIN_ACCOUNTS=M32 + 1)),
    ("32 bits BLOCK_TIME", dict(BLOCK_TIME=M32), dict(BLOCK_TIME=M32 + 1)),
    ("32 bits CAP_MILLI_PER_SEC", dict(CAP_MILLI_PER_SEC=M32), dict(CAP_MILLI_PER_SEC=M32 + 1)),
    ("32 bits SCI_TEAM", dict(SCI_TEAM=M32), dict(SCI_TEAM=M32 + 1)),
    ("32 bits ORACLE_DELAY_BLOCKS", dict(ORACLE_DELAY_BLOCKS=M32), dict(ORACLE_DELAY_BLOCKS=M32 + 1)),
    ("32 bits REBIND_BLOCKS", dict(REBIND_BLOCKS=M32), dict(REBIND_BLOCKS=M32 + 1)),
    ("32 bits SNAP_AGE_BLOCKS", dict(SNAP_AGE_BLOCKS=M32), dict(SNAP_AGE_BLOCKS=M32 + 1)),
    ("32 bits GENESIS_HEIGHT", dict(GENESIS_HEIGHT=M32, VERSION_SCHEDULE=((M32, 1),)),
     dict(GENESIS_HEIGHT=M32 + 1, VERSION_SCHEDULE=((M32 + 1, 1),))),
    ("32 bits WINDOW_BLOCKS", dict(DAY_BLOCKS=1 << 20, WINDOW_DAYS=4095), dict(DAY_BLOCKS=1 << 20, WINDOW_DAYS=4096)),
    # CAP_MILLI = 153,092,023 * 92,737 * 649,657 * 1 = 2^63 - 1 exactly
    ("CAP_MILLI 2^63 - 1", dict(CAP_MILLI_PER_SEC=153092023, BLOCK_TIME=92737, DAY_BLOCKS=649657, WINDOW_DAYS=1,
                                FLOOR_MILLI=1),
     dict(CAP_MILLI_PER_SEC=153092023, BLOCK_TIME=92737, DAY_BLOCKS=649657, WINDOW_DAYS=2, FLOOR_MILLI=1)),
    ("START_TARGET at least 1", dict(START_TARGET=1), dict(START_TARGET=0)),
    ("START_TARGET at most POW_LIMIT", dict(START_TARGET=P.MAX >> 8), dict(START_TARGET=(P.MAX >> 8) + 1)),
    ("POW_LIMIT at most MAX", dict(POW_LIMIT=P.MAX, START_TARGET=1), dict(POW_LIMIT=P.MAX + 1, START_TARGET=1)),
    ("FLOOR_MILLI at most CAP_MILLI", dict(FLOOR_MILLI=6_912_000_000), dict(FLOOR_MILLI=6_912_000_001)),
    ("MAX_NEW_MEMBERS at most MAX_SPLIT", dict(MAX_NEW_MEMBERS=1024), dict(MAX_NEW_MEMBERS=1025)),
    ("32 bits MAX_SPLIT", dict(MAX_SPLIT=M32), dict(MAX_SPLIT=M32 + 1)),
    ("32 bits MAX_SNAP_ENTRIES", dict(MAX_SNAP_ENTRIES=M32), dict(MAX_SNAP_ENTRIES=M32 + 1)),
    ("32 bits MAX_SNAP_CONFIRMS", dict(MAX_SNAP_CONFIRMS=M32), dict(MAX_SNAP_CONFIRMS=M32 + 1)),
    ("32 bits MAX_TXS", dict(MAX_TXS=M32), dict(MAX_TXS=M32 + 1)),
    ("32 bits MAX_WEIGHT", dict(MAX_WEIGHT=M32), dict(MAX_WEIGHT=M32 + 1)),
    ("MAX_ORACLES low", dict(MAX_ORACLES=3), dict(MAX_ORACLES=2)),
    ("MAX_ORACLES zero", dict(MAX_ORACLES=3), dict(MAX_ORACLES=0, ORACLE_KEYS=())),
    ("MAX_ORACLES high", dict(MAX_ORACLES=8), dict(MAX_ORACLES=9)),
    ("ORACLE_KEYS not empty", dict(ORACLE_KEYS=KEYS), dict(ORACLE_KEYS=())),
    ("ORACLE_KEYS not one", dict(ORACLE_KEYS=KEYS), dict(ORACLE_KEYS=KEYS[:1])),
    ("ORACLE_KEYS not two", dict(ORACLE_KEYS=KEYS), dict(ORACLE_KEYS=KEYS[:2])),
    ("ORACLE_KEYS not four", dict(ORACLE_KEYS=KEYS), dict(ORACLE_KEYS=KEYS + (bytes([9]) * 1312,))),
    ("ORACLE_KEYS not one with k 1", dict(ORACLE_KEYS=KEYS, ORACLE_K=2), dict(ORACLE_KEYS=KEYS[:1], ORACLE_K=1)),
    ("ORACLE_KEYS strictly ascending", dict(ORACLE_KEYS=KEYS), dict(ORACLE_KEYS=KEYS[::-1])),
    ("ORACLE_KEYS no duplicates", dict(ORACLE_KEYS=KEYS), dict(ORACLE_KEYS=(KEYS[0], KEYS[0], KEYS[1]))),
    ("ORACLE_KEYS 1,312 bytes", dict(ORACLE_KEYS=KEYS), dict(ORACLE_KEYS=KEYS[:2] + (bytes([9]) * 1311,))),
    ("ORACLE_K is 2 not 1", dict(ORACLE_K=2), dict(ORACLE_K=1)),
    ("ORACLE_K is 2 not 0", dict(ORACLE_K=2), dict(ORACLE_K=0)),
    ("ORACLE_K is 2 not 3", dict(ORACLE_K=2), dict(ORACLE_K=3)),
    ("ORACLE_K is 2 not 4", dict(ORACLE_K=2), dict(ORACLE_K=4)),
    ("POW_ALGO 1", dict(POW_ALGO=1), dict(POW_ALGO=0)),
    ("POW_ALGO 2", dict(POW_ALGO=2), dict(POW_ALGO=3)),
    ("NET_ID not empty", dict(NET_ID="x"), dict(NET_ID="")),
    ("NET_ID lowest byte", dict(NET_ID="a!b"), dict(NET_ID="a b")),
    ("NET_ID highest byte", dict(NET_ID="a~b"), dict(NET_ID="a\x7fb")),
    ("NET_ID not ASCII", dict(NET_ID="ab"), dict(NET_ID="aéb")),
    ("tag under 256 bytes", dict(NET_ID="x" * 243), dict(NET_ID="x" * 244)),
    ("ADMIN_PK length low", dict(ADMIN_PK=PK), dict(ADMIN_PK=bytes(1311))),
    ("ADMIN_PK length high", dict(ADMIN_PK=PK), dict(ADMIN_PK=bytes(1313))),
    ("DEV_ADDR length", dict(DEV_ADDR=bytes([9]) * 32), dict(DEV_ADDR=bytes([9]) * 31)),
    ("DEV_ADDR not reserved", dict(DEV_ADDR=bytes(30) + b"\x01\x00"), dict(DEV_ADDR=bytes(31) + b"\x03")),
    ("schedule starts at 0", dict(VERSION_SCHEDULE=((0, 1),)), dict(VERSION_SCHEDULE=((1, 1),))),
    ("schedule starts at GENESIS_HEIGHT", dict(GENESIS_HEIGHT=5, VERSION_SCHEDULE=((5, 1),)),
     dict(GENESIS_HEIGHT=5, VERSION_SCHEDULE=((0, 1),))),
    ("schedule not empty", dict(VERSION_SCHEDULE=((0, 1),)), dict(VERSION_SCHEDULE=())),
    ("schedule heights ascend", dict(VERSION_SCHEDULE=((0, 1), (5, 2))), dict(VERSION_SCHEDULE=((0, 1), (0, 2)))),
    ("schedule versions ascend", dict(VERSION_SCHEDULE=((0, 1), (5, 2))), dict(VERSION_SCHEDULE=((0, 2), (5, 2)))),
    ("version 16 bits", dict(VERSION_SCHEDULE=((0, 65535),)), dict(VERSION_SCHEDULE=((0, 65536),))),
    ("REORG_LIMIT below EPOCH_BLOCKS", dict(EPOCH_BLOCKS=2881), dict(EPOCH_BLOCKS=2880)),
]


@pytest.mark.parametrize("name,ok,bad", CASES, ids=[c[0] for c in CASES])
def test_constraint_boundary_and_one_past(name, ok, bad):
    P.params_for_test(**ok)
    with pytest.raises(ParamError):
        P.params_for_test(**bad)


def test_goosecoin_3_refuses_the_public_test_keys():
    pk, _, addr = P.public_test_keys()
    launch = dict(admin_pk=bytes([1]) * 1312, genesis_time=1, oracle_keys=KEYS, dev_addr=bytes([2]) * 32)
    P.get_params("goosecoin-3", **launch)
    with pytest.raises(ParamError):
        P.get_params("goosecoin-3", **{**launch, "admin_pk": pk})
    with pytest.raises(ParamError):
        P.get_params("goosecoin-3", **{**launch, "oracle_keys": tuple(k for k, _ in P.public_oracle_keys())})
    with pytest.raises(ParamError):
        P.get_params("goosecoin-3", **{**launch, "dev_addr": P.public_dev_address()})


def test_the_checks_run_in_the_written_order():
    """A number that does not fit 64 bits is reported before a later rule (06 §1, 'in the order written')."""
    with pytest.raises(ParamError, match="64 bits"):
        P.params_for_test(MIN_FEE=M64 + 1, SPREAD_DAYS=0)
    with pytest.raises(ParamError, match="SPREAD_DAYS"):
        P.params_for_test(SPREAD_DAYS=0, MAX_SUPPLY=(1 << 56) + 1)
