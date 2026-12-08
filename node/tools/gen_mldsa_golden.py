#!/usr/bin/env python3
"""ML-DSA-44 golden vectors from the library the Python side uses (chain/mldsa.py + libmldsa44.so).

    python3 node/tools/gen_mldsa_golden.py <dir> > node/crates/goose-ffi/tests/vectors/mldsa44_golden.json

<dir> holds mldsa.py, goosekeys.py (and what it imports: bech32m.py, ed25519.py) and lib/libmldsa44.so,
all extracted from the quantum-safe-signature branch with `git show <branch>:chain/<file>`.
Cases use the real wallet derivation (goosekeys: ML-DSA seed = SHA3-256("goosecoin|mldsa44|" + secret))
and the real contexts, with fixed rnd values so the output is reproducible.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.abspath(sys.argv[1]))
import goosekeys as gk  # noqa: E402
import mldsa  # noqa: E402

assert not gk.HYBRID, "run without GOOSECOIN_SIG_HYBRID"
cases = []
for i, (msg_len, ctx) in enumerate([(0, gk.CTX_TX), (1, gk.CTX_TX), (100, gk.CTX_MSG), (1000, b""),
                                    (33, b"x" * 255), (64, gk.CTX_TX)]):
    secret = hashlib.sha256(b"golden wallet secret %d" % i).digest()
    seed = gk._mldsa_seed(secret)
    msg = bytes((j * 7 + i) & 0xFF for j in range(msg_len))
    rnd = bytes(32) if i % 2 == 0 else hashlib.sha256(b"golden rnd %d" % i).digest()
    pk, sk = mldsa.keypair(seed)
    sig = mldsa.sign(sk, msg, ctx, rnd)
    assert mldsa.verify(pk, msg, sig, ctx) and gk.public_key(secret) == pk
    cases.append({"wallet_secret": secret.hex(), "seed": seed.hex(), "pk": pk.hex(), "message": msg.hex(),
                  "context": ctx.hex(), "rnd": rnd.hex(), "sig": sig.hex()})
json.dump({"generator": "chain/mldsa.py + chain/lib/libmldsa44.so from the PQ-signature branch", "cases": cases},
          sys.stdout, separators=(",", ":"))
print()
