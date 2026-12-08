import json
import sys

from .fetcher import Fetcher

if __name__ == "__main__":
    Fetcher(json.load(open(sys.argv[1]))).run()
