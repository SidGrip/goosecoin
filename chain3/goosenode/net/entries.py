"""Reading the outside of waiting entries, for lists. Nothing here judges an entry: the core did
that. The id of a send or admin entry is H("txid", core) as the library makes it (01 §7:
every byte before the signature, and for a send before the key too)."""
import struct

from goose3.codec import SEND_CORE_LEN, SIG_LEN, TX_ORACLE_SET, TX_SEND

TYPE_NAMES = {TX_SEND: "send", TX_ORACLE_SET: "oracle_set"}


def describe(params, raw):
    """(id, type word, fee) of the bytes of one waiting entry, or None if they are not one."""
    if not raw:
        return None
    t = raw[0]
    if t == TX_SEND and len(raw) > SEND_CORE_LEN:
        core = raw[:SEND_CORE_LEN]
        fee = struct.unpack_from("<Q", raw, 73)[0]
    elif t == TX_ORACLE_SET and len(raw) > SIG_LEN:
        core, fee = raw[:-SIG_LEN], 0
    else:
        return None
    return params.H("txid", core), TYPE_NAMES[t], fee


def snapshot_id(raw):
    """INTERFACE §2: SHA3-256( ASCII("goosecoin|snapshot|") || bytes ). The core's one (`waiting.snapshot_id`)."""
    from ..waiting import snapshot_id as sid
    return sid(raw)


def snapshot_facts(raw):
    """(export_time, base_height) from the fixed head of a snapshot (08 §3.2)."""
    if len(raw) < 19:
        return None
    return struct.unpack_from("<QQ", raw, 3)
