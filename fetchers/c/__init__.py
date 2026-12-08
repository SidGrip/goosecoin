"""Fetcher C: an oracle for goosecoin-3, written from spec/08 section 9 and 10 (see fetchers/PROTOCOL.md)."""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_CHAIN3 = os.path.join(_ROOT, "chain3")
if _CHAIN3 not in sys.path:
    sys.path.insert(0, _CHAIN3)
