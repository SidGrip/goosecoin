import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for d in (os.path.dirname(HERE), HERE, os.path.normpath(os.path.join(HERE, "..", ".."))):
    if d not in sys.path:
        sys.path.insert(0, d)
