"""Child of the kill test (brief PP-5): a pool over a core, one session that hands in shares one
after the other and
prints the number after each answer it got. The parent kills it with SIGKILL at a random
moment."""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
for d in (os.path.join(ROOT, "node"), ROOT, HERE, os.path.normpath(os.path.join(ROOT, ".."))):
    sys.path.insert(0, d)

import pathlib  # noqa: E402

from poolhelp import Env, Rig  # noqa: E402


def main():
    base = pathlib.Path(sys.argv[1])
    env = Env(base, name="c")
    rigs = [Rig(env, n) for n in (1, 2, 3)]
    print("OPEN", flush=True)
    rng = random.Random(5)
    n = 0
    now = env.now
    while True:
        g = rigs[rng.randrange(3)]
        r = g.share(now)
        if not r["ok"]:
            print("ERR", r, flush=True)
            return
        n += 1
        if n % 10 == 0:
            now += 1
        print("S", n, g.n, flush=True)


main()
