import json
import os

import pytest

from goose3 import crypto
from goose3.hashing import address_of
from goose3.params import public_test_keys

VEC = os.path.join(os.path.dirname(__file__), "..", "..", "node", "crates", "goose-ffi", "tests", "vectors")


def load(name):
    with open(os.path.join(VEC, name)) as f:
        return json.load(f)


def test_sizes():
    pk, sk = crypto.keypair_from_seed(bytes(32))
    assert (len(pk), len(sk)) == (1312, 2560)
    assert len(crypto.sign(sk, b"m", b"c")) == 2420


def test_native_known_answer():
    k = load("mldsa44_native_kat.json")
    pk, sk = crypto.keypair_from_seed(bytes.fromhex(k["seed"]))
    assert pk.hex() == k["pk"] and sk.hex() == k["sk"]
    sig = crypto.sign(sk, bytes.fromhex(k["message"]), bytes.fromhex(k["context"]), bytes.fromhex(k["rnd"]))
    assert sig.hex() == k["sig"]
    assert crypto.verify(pk, bytes.fromhex(k["message"]), bytes.fromhex(k["context"]), sig)


def test_nist_acvp():
    a = load("mldsa44_acvp.json")
    for k in a["keygen"]:
        pk, sk = crypto.keypair_from_seed(bytes.fromhex(k["seed"]))
        assert pk.hex() == k["pk"] and sk.hex() == k["sk"]
    for s in a["siggen"]:
        sig = crypto.sign(bytes.fromhex(s["sk"]), bytes.fromhex(s["message"]), bytes.fromhex(s["context"]), bytes(32))
        assert sig.hex() == s["signature"]
    ok = bad = 0
    for v in a["sigver"]:
        got = crypto.verify(bytes.fromhex(v["pk"]), bytes.fromhex(v["message"]),
                            bytes.fromhex(v["context"]), bytes.fromhex(v["signature"]))
        assert got == v["valid"], v["reason"]
        ok += v["valid"]
        bad += not v["valid"]
    assert ok >= 1 and bad >= 4


def test_golden_wallet_cases_match_the_shim_byte_for_byte():
    g = load("mldsa44_golden.json")
    assert len(g["cases"]) >= 6
    for c in g["cases"]:
        pk, sk = crypto.keypair_from_seed(bytes.fromhex(c["seed"]))
        assert pk.hex() == c["pk"]
        sig = crypto.sign(sk, bytes.fromhex(c["message"]), bytes.fromhex(c["context"]), bytes.fromhex(c["rnd"]))
        assert sig.hex() == c["sig"]
        assert crypto.verify(pk, bytes.fromhex(c["message"]), bytes.fromhex(c["context"]), sig)
        # the wallet derivation of 01 §4 reproduces the seed
        wpk, _ = crypto.wallet_keys(bytes.fromhex(c["wallet_secret"]))
        assert wpk == pk


def test_must_reject_cases():
    pk, sk = crypto.keypair_from_seed(bytes([7]) * 32)
    pk2, _ = crypto.keypair_from_seed(bytes([8]) * 32)
    msg, ctx = b"pay 5 geese", b"goosecoin tx"
    sig = crypto.sign(sk, msg, ctx)
    assert crypto.verify(pk, msg, ctx, sig)
    assert crypto.sign(sk, msg, ctx, bytes([9]) * 32) != sig                 # hedged signatures differ
    assert crypto.verify(pk, msg, ctx, crypto.sign(sk, msg, ctx, bytes([9]) * 32))
    flipped = bytearray(sig)
    flipped[1000] ^= 1
    assert not crypto.verify(pk, msg, ctx, bytes(flipped))
    assert not crypto.verify(pk, msg, b"other", sig)
    assert not crypto.verify(pk, msg, b"", sig)
    assert not crypto.verify(pk, b"pay 6 geese", ctx, sig)
    assert not crypto.verify(pk2, msg, ctx, sig)
    assert not crypto.verify(pk, msg, ctx, sig[:-1])
    assert not crypto.verify(pk, msg, ctx, sig + b"\x00")
    assert not crypto.verify(pk[1:], msg, ctx, sig)
    assert not crypto.verify(pk, msg, bytes(256), sig)
    assert crypto.verify(pk, b"", ctx, crypto.sign(sk, b"", ctx))


def test_wallet_derivation_and_the_public_test_key():
    import hashlib
    secret = bytes(31) + b"\x01"
    xi = hashlib.sha3_256(b"goosecoin|mldsa44|" + secret).digest()
    assert crypto.wallet_keys(secret) == crypto.keypair_from_seed(xi)
    pk, sk, a = public_test_keys()
    assert a == address_of(pk) == crypto.address_from_secret(secret)


def test_contexts():
    assert crypto.ctx_tx("goosecoin-3") == b"goosecoin-3/tx"
    assert crypto.ctx_admin("goosecoin-3-test") == b"goosecoin-3-test/admin"
