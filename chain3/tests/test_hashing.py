import hashlib

from goose3 import hashing


def test_tag_and_h():
    assert hashing.tag("goosecoin-3", "block") == b"goosecoin-3/block"
    data = b"hello"
    t = b"goosecoin-3-test/leaf"
    expect = hashlib.sha3_256(bytes([len(t)]) + t + data).digest()
    assert hashing.H("goosecoin-3-test", "leaf", data) == expect
    assert hashing.prefix("goosecoin-3-test", "leaf") == bytes([len(t)]) + t


def test_kinds_are_domain_separated():
    outs = {hashing.H("goosecoin-3", k, b"x") for k in hashing.KINDS}
    assert len(outs) == len(hashing.KINDS)
    assert hashing.H("goosecoin-3", "tx", b"x") != hashing.H("goosecoin-3-test", "tx", b"x")


def test_sha3_not_sha2():
    # SHA3-256 of the empty string (FIPS 202)
    assert hashlib.sha3_256(b"").hexdigest() == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    assert hashing.address_of(b"\x00" * 1312) == hashlib.sha3_256(b"goosecoin|addr|" + bytes(1312)).digest()
