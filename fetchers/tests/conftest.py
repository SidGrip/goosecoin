import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for p in (ROOT, os.path.join(ROOT, "chain3"), os.path.join(ROOT, "fetchers", "testnet")):
    if p not in sys.path:
        sys.path.insert(0, p)
