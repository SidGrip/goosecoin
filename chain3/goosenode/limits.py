"""Every number of 07, each with its section, in one place. A test (or a later release) can
give the Core a Limits with other values; nothing else in goosenode holds a policy number."""
from dataclasses import dataclass, replace

from goose3.params import REORG_LIMIT as _REORG_LIMIT
from goose3.pow import work_of_target


@dataclass(frozen=True)
class Limits:
    # 07 §1 blocks from the future
    FUTURE_LIMIT: int = 120            # seconds ahead of the clock that a block may be connected
    FUTURE_KEEP: int = 7200            # "more than 2 hours ahead is not kept at all"
    HOLD_MAX: int = 64                 # held blocks, one per id
    CLOCK_MIN_PEERS: int = 8           # outgoing peers with a clock value before the check runs
    CLOCK_OFF: int = 60                # seconds away from the middle value that is a warning
    # 07 §2 best chain
    REORG_LIMIT: int = _REORG_LIMIT    # in units of the work of the fork block (see reorg_refused)
    MAX_HEADERS_PER_OFFER: int = 3000  # brief B-2; "the largest header sequence" is Phase 3 (07 §5)
    # 07 §2 what is kept of side branches
    SIDE_BLOCKS: int = 4096
    SIDE_BYTES: int = 256 * 1024 * 1024
    # brief ST-1
    KEEP_STATES: int = 8
    STATE_EVERY: int = 100
    # 07 §4 waiting transactions
    WAIT_TXS: int = 5000
    WAIT_BYTES: int = 16 * 1024 * 1024
    WAIT_PER_SENDER: int = 16
    WAIT_SECONDS: int = 24 * 3600
    WAIT_ADMIN: int = 8                # brief W-6, 07 §4 (at most 8)
    # 07 §5 talking to peers
    BAD_HEADERS: int = 10000           # brief V-4: remembered bad headers
    ORPHANS_PER_PEER: int = 8          # headers with an unknown parent
    ORPHANS_TOTAL: int = 64
    WANT_PEERS: int = 3                # peers asked at a time for one body
    MISSING_SECONDS: int = 24 * 3600   # a header without a body is forgotten after this
    ASK_TIMEOUT: int = 120             # seconds an ask counts as outstanding (07 leaves it to Phase 3)
    ASK_RETRY: int = 10                # after a failed ask, the wait before the same peer is asked for that body again;
    ASK_RETRY_MAX: int = 120           # it doubles with each failure up to this (07 §5 "Missing bodies")
    MAX_MISSING: int = 50000           # headers without a body kept (bound; 07 gives none)
    WANTED_BATCH: int = 128            # entries one call of wanted() returns
    WANTED_SCAN: int = 1000            # entries one call of wanted() looks at
    MAX_PEERS: int = 4096              # peers the core keeps counters for
    FAR_SEEN: int = 1024               # remembered "too far ahead" ids (so they cost no second look)
    ALARMS: int = 64                   # alarms kept
    VERSION_LEAD: int = 6              # 07 §5 "Versions": blocks of work a newer-version chain may be ahead of the tip
                                       # before the alarm stops building blocks (a node's own number)
    # penalties (points against the peer); 07 says only "may penalise"
    PEN_NOT_A_BLOCK: int = 10
    PEN_MALFORMED: int = 20
    PEN_WRONG_BODY: int = 20
    PEN_INVALID_HEADER: int = 100
    PEN_INVALID_BLOCK: int = 100
    PEN_BAD_TX: int = 10
    PEN_BAD_SNAPSHOT: int = 10

    def reorg_refused(self, own_work, fork_unit_work):
        """07 §2, the one place that says how far back a reorg can reach: the other chain is
        refused if `own > REORG_LIMIT * work(fork)`, with `own` the chain work of the node's
        blocks above the fork and `work(fork)` the work of the fork block itself (04 §4).
        Plain integers. Nothing else in goosenode may assume a number of blocks."""
        return own_work > self.REORG_LIMIT * fork_unit_work

    def with_(self, **kw):
        return replace(self, **kw)


DEFAULT = Limits()


def unit_work(target_int):
    """work(block) of 04 §4 for a target."""
    return work_of_target(target_int)
