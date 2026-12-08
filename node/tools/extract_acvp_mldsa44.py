#!/usr/bin/env python3
"""Pick ML-DSA-44 cases out of NIST's ACVP-Server vector files (internalProjection.json).

    git clone --depth 1 --filter=blob:none --sparse https://github.com/usnistgov/ACVP-Server.git srv
    (cd srv && git sparse-checkout set gen-val/json-files/ML-DSA-keyGen-FIPS204 \
        gen-val/json-files/ML-DSA-sigGen-FIPS204 gen-val/json-files/ML-DSA-sigVer-FIPS204)
    python3 node/tools/extract_acvp_mldsa44.py srv > node/crates/goose-ffi/tests/vectors/mldsa44_acvp.json

Only the "external / pure" interface is taken: message + context, FIPS 204 Sign/Verify with no
pre-hash, which is exactly what GOOSECOIN uses. sigGen cases are the deterministic ones (rnd = 0).
"""
import json
import subprocess
import sys

root = sys.argv[1]
J = root + "/gen-val/json-files/ML-DSA-%s-FIPS204/internalProjection.json"
low = lambda s: s.lower()


def groups(kind, **want):
    for g in json.load(open(J % kind))["testGroups"]:
        if g["parameterSet"] == "ML-DSA-44" and all(g.get(k) == v for k, v in want.items()):
            yield g


keygen = [{"seed": low(t["seed"]), "pk": low(t["pk"]), "sk": low(t["sk"])}
          for g in groups("keyGen") for t in g["tests"][:8]]
siggen = [{"sk": low(t["sk"]), "message": low(t["message"]), "context": low(t["context"]),
           "signature": low(t["signature"])}
          for g in groups("sigGen", signatureInterface="external", preHash="pure", deterministic=True)
          for t in g["tests"][:8]]
sigver = []
for g in groups("sigVer", signatureInterface="external", preHash="pure"):
    for t in g["tests"]:
        sigver.append({"pk": low(t["pk"]), "message": low(t["message"]), "context": low(t["context"]),
                       "signature": low(t["signature"]), "valid": t["testPassed"] in (True, "True", "true"),
                       "reason": t.get("reason", "")})
valid = [t for t in sigver if t["valid"]][:6]
invalid = []
seen = set()
for t in sigver:               # one or two of each reason the NIST generator uses
    if not t["valid"] and (t["reason"] not in seen or sum(r["reason"] == t["reason"] for r in invalid) < 2):
        seen.add(t["reason"])
        invalid.append(t)
commit = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
json.dump({"source": "usnistgov/ACVP-Server gen-val/json-files ML-DSA-{keyGen,sigGen,sigVer}-FIPS204, ML-DSA-44",
           "source_commit": commit, "keygen": keygen, "siggen": siggen, "sigver": valid + invalid},
          sys.stdout, indent=0, separators=(",", ":"))
print()
