"""A pytest plugin that runs the Python reference's network tests (chain3/tests/nodenet) against
the Rust node: every `python -m goosenode` process the tests start is the Rust binary instead.
Nothing in chain3/ is changed.

    cd chain3
    GOOSENODE_BIN=../node/target/release/goosenode PYTHONPATH=../node/pytest \
        python -m pytest -p goose_rust_node tests/nodenet/test_n_network.py
"""
import os
import sys

import pytest


def _bin():
    b = os.environ.get("GOOSENODE_BIN")
    if not b:
        raise pytest.UsageError("goose_rust_node: set GOOSENODE_BIN to the Rust goosenode binary")
    b = os.path.abspath(b)
    if not os.access(b, os.X_OK):
        raise pytest.UsageError(f"goose_rust_node: {b} is not an executable")
    return b


def pytest_configure(config):
    binary = _bin()
    here = os.path.normpath(os.path.join(str(config.rootpath), "tests", "nodenet"))
    for p in (here, os.path.dirname(here), os.path.dirname(os.path.dirname(here))):
        if p not in sys.path:
            sys.path.insert(0, p)
    import netharness

    orig = netharness.Proc.__init__

    def init(self, *a, **kw):
        orig(self, *a, **kw)
        assert self.args[1:3] == ["-m", "goosenode"], self.args[:3]
        self.args = [binary] + self.args[3:]

    netharness.Proc.__init__ = init
