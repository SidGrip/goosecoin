import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: long simulations, run with -m slow")
    # make sure the native library exists
    lib = os.path.join(ROOT, "native", "build", "libgoose_mldsa44.so")
    if not os.path.exists(lib):
        subprocess.run([os.path.join(ROOT, "native", "build.sh")], check=True)
