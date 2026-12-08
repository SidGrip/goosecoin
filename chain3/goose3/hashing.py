"""01 §2: SHA3-256 with a domain tag per kind of data."""
import hashlib

_sha3 = hashlib.sha3_256

KINDS = (
    "block", "body", "split", "science", "txs", "tx", "txid", "leaf", "held",
    "state", "oracles", "sci-user", "sci-users", "ext", "params", "admin-key", "randomx-key", "pow-test",
)


def tag(net_id, kind):
    """tag(kind) = ASCII(NET_ID) || ASCII("/") || ASCII(kind)"""
    return net_id.encode("ascii") + b"/" + kind.encode("ascii")


def prefix(net_id, kind):
    """u8(len(tag(kind))) || tag(kind): everything H puts before the data."""
    t = tag(net_id, kind)
    if len(t) > 255:
        raise ValueError("tag longer than 255 bytes")
    return bytes([len(t)]) + t


def H(net_id, kind, data):
    """H(kind, data) = SHA3-256( u8(len(tag(kind))) || tag(kind) || data )"""
    return _sha3(prefix(net_id, kind) + data).digest()


def address_of(pk):
    """01 §3: A(pk) = SHA3-256( ASCII("goosecoin|addr|") || pk ). Does not depend on the network."""
    return _sha3(b"goosecoin|addr|" + pk).digest()
