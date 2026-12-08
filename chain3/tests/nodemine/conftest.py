import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
for d in (os.path.join(ROOT, "node"), ROOT, HERE, os.path.normpath(os.path.join(ROOT, ".."))):
    if d not in sys.path:
        sys.path.insert(0, d)


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _stop_every_miner(monkeypatch):
    """Stop every Miner a test made, whether or not the test got to its own m.stop().

    A test that fails halfway (an assertion, a timeout) would otherwise leave its miner threads hashing
    for the rest of the run; on a two-core runner they starve every later test and the job crawls
    until the job timeout (issue 77). stop() is safe to call twice."""
    from goosenode.mine import miner as _miner

    made = []
    real_init = _miner.Miner.__init__

    def init(self, *a, **kw):
        real_init(self, *a, **kw)
        made.append(self)

    monkeypatch.setattr(_miner.Miner, "__init__", init)
    yield
    for m in made:
        m.stop()
