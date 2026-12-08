#!/usr/bin/env python3
"""Make RandomX golden vectors with the library the live chain ships (chain/lib/librandomx.so).

    python3 node/tools/gen_randomx_vectors.py > node/crates/goose-ffi/tests/vectors/randomx_golden.json

Each case is (key, input, hash) in hex. Keys include the real seed_key derivation.
Hashes are made with the chain's own flags (hardware AES and JIT where the CPU has them).
"""
import json
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "chain"))
import randomx  # noqa: E402  (chain/randomx.py, loads chain/lib/librandomx.so)


def pattern(n, salt):
    return bytes((i * 31 + salt) & 0xFF for i in range(n))


keys = [("seed_key", randomx.seed_key("goosecoin-3", 0)),
        ("seed_key", randomx.seed_key("goosecoin-3", 2048)),
        ("seed_key", randomx.seed_key("testnet", 5000)),
        ("raw", b"test key 000")]
cases = []
for kind, key in keys:
    for n in (0, 1, 76, 194, 1000):
        data = pattern(n, n)
        cases.append({"key_kind": kind, "key": key.hex(), "input": data.hex(),
                      "hash": randomx.hash_light(key, data).hex()})
json.dump({"generator": "chain/randomx.py + chain/lib/librandomx.so (RandomX v1.2.1)",
           "base_flags": randomx.BASE_FLAGS, "cases": cases}, sys.stdout, indent=1)
print()
