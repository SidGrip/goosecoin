"""Every default of `Limits` against the numbers of 07 written out here (F-14: L08, L09, L10, W20 and the rest)."""
from dataclasses import fields

from goose3.params import REORG_LIMIT
from goosenode import Limits

# name -> (value, where 07 (or 06 §8) says it). A number that 07 does not give is marked "own".
TABLE = {
    "FUTURE_LIMIT": (120, "07 §1: more than 2 minutes ahead of the clock is kept aside"),
    "FUTURE_KEEP": (7200, "07 §1: more than 2 hours ahead is not kept at all"),
    "HOLD_MAX": (64, "07 §1: at most 64 held blocks"),
    "CLOCK_MIN_PEERS": (8, "07 §1: at least 8 outgoing peers"),
    "CLOCK_OFF": (60, "07 §1: more than 60 seconds from zero"),
    "REORG_LIMIT": (REORG_LIMIT, "07 §2 and 06: the library's number"),
    "MAX_HEADERS_PER_OFFER": (3000, "07 §5: the largest header sequence of one offer"),
    "SIDE_BLOCKS": (4096, "07 §2: a bound of the node's own (this node's choice)"),
    "SIDE_BYTES": (256 * 1024 * 1024, "07 §2: a bound of the node's own (this node's choice)"),
    "WAIT_TXS": (5000, "07 §4: at most 5,000 sends"),
    "WAIT_BYTES": (16 * 1024 * 1024, "07 §4: 16 MB in total, read as 16 MiB"),
    "WAIT_PER_SENDER": (16, "07 §4: at most 16 per sender"),
    "WAIT_SECONDS": (24 * 3600, "07 §4: dropped 24 hours after the node took it"),
    "WAIT_ADMIN": (8, "07 §4: at most 8 admin entries"),
    "WANT_PEERS": (3, "07 §5: at most 3 peers at a time for a missing body"),
    "MISSING_SECONDS": (24 * 3600, "07 §5: the header is forgotten after 24 hours without a body"),
}
OWN = {"KEEP_STATES", "STATE_EVERY", "BAD_HEADERS", "ORPHANS_PER_PEER", "ORPHANS_TOTAL", "ASK_TIMEOUT", "ASK_RETRY", "ASK_RETRY_MAX", "VERSION_LEAD", "MAX_MISSING",
       "WANTED_BATCH", "WANTED_SCAN", "MAX_PEERS", "FAR_SEEN", "ALARMS", "PEN_NOT_A_BLOCK", "PEN_MALFORMED", "PEN_WRONG_BODY",
       "PEN_INVALID_HEADER", "PEN_INVALID_BLOCK", "PEN_BAD_TX", "PEN_BAD_SNAPSHOT"}


def test_every_default_is_the_number_of_07():
    lim = Limits()
    for name, (value, _) in TABLE.items():
        assert getattr(lim, name) == value, name


def test_no_limit_is_missing_from_the_table_and_none_is_left_over():
    names = {f.name for f in fields(Limits)}
    assert names == set(TABLE) | OWN, sorted(names ^ (set(TABLE) | OWN))
