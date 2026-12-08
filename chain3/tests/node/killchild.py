"""Child of the kill test (brief S-3): opens a store, offers the blocks of a file one after the other, prints the
height after each one. The parent kills it with SIGKILL at a random moment. With GOOSE_CRASH_AT=<name>:<n> it
kills itself at the n-th pass of a named point of the store instead (a deterministic crash)."""
import os
import pickle
import signal
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for d in (os.path.dirname(HERE), HERE, os.path.normpath(os.path.join(HERE, "..", ".."))):
    sys.path.insert(0, d)

from goosenode import Core, store as gstore  # noqa: E402
from helpers import fast  # noqa: E402


def main():
    data_dir, blocks_file = sys.argv[1], sys.argv[2]
    blocks = pickle.load(open(blocks_file, "rb"))
    crash = os.environ.get("GOOSE_CRASH_AT")
    if crash:
        name, n = crash.split(":")
        count = [0]
        orig = gstore.Store.write_file_durably
        orig_tx = gstore.Store.tx

        def die():
            os.kill(os.getpid(), signal.SIGKILL)
        if name == "after_state_file":
            def wf(self, nm, data):
                orig(self, nm, data)
                count[0] += 1
                if count[0] == int(n):
                    die()
            gstore.Store.write_file_durably = wf
        elif name in ("before_commit", "after_commit"):
            import contextlib

            @contextlib.contextmanager
            def tx(self, full=True):
                with orig_tx(self, full) as db:
                    yield db
                    if full:
                        count[0] += 1
                        if name == "before_commit" and count[0] == int(n):
                            die()
                if full and name == "after_commit" and count[0] == int(n):
                    die()
            gstore.Store.tx = tx
    core = Core(fast(), data_dir)
    print("OPEN", core.tip.height, flush=True)
    now = 1_900_000_000
    for b in blocks:
        core.offer_block(None, b, now)
        print("H", core.tip.height, flush=True)
    print("DONE", flush=True)


main()
