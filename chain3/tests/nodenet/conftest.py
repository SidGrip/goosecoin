import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (os.path.normpath(os.path.join(HERE, "..")), os.path.normpath(os.path.join(HERE, "..", "..", "tests")),
          os.path.normpath(os.path.join(HERE, "..", "node"))):
    if p not in sys.path:
        sys.path.insert(0, p)


@pytest.fixture
def net(tmp_path):
    from netharness import Net
    n = Net(tmp_path)
    yield n
    n.close()
