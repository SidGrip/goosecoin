#!/usr/bin/env python3
"""Writes the whole folder of vectors from nothing:

    python3 chain3/vecgen/gen.py --out spec/vectors

Deterministic: seeded generators, ML-DSA signing with zero random bytes, no clock, no dependence on dict or set
order. Running it twice gives the same bytes."""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..")))

from vecgen import fmt, nets as N, ops, prim  # noqa: E402
from vecgen.writer import Writer  # noqa: E402


def generate(out):
    w = Writer()
    nets = N.build_all()
    objs = {name: net.obj for name, net in nets.items()}
    ctx = ops.Ctx(objs)
    for name, net in sorted(nets.items()):
        w.text(f"nets/{name}.json", json.dumps(net.obj, sort_keys=True, indent=1) + "\n")
    w.text("regress/README.txt", "Vectors that come from bugs found later go here, one file per bug, in the format of the folder above.\n")
    prim.gen(w, ctx, nets)
    try:
        from vecgen import blocks
        blocks.gen(w, ctx, nets)
    except ImportError:
        pass
    return w.finish(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    t = time.time()
    m = generate(a.out)
    print(f"wrote {m['total']} vectors in {len(m['files'])} files in {time.time() - t:.0f} s")


if __name__ == "__main__":
    main()
