import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_C3 = os.path.join(_ROOT, "chain3")
if _C3 not in sys.path:
    sys.path.insert(0, _C3)
