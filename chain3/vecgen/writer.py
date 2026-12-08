"""Collects the files of spec/vectors in memory, then writes them with a manifest."""
import hashlib
import json
import os

from .fmt import line
from goose3.errors import REASON_CODES

FORMAT = "1"


class Writer:
    def __init__(self):
        self.files = {}              # path -> list of lines (JSON Lines) or str (other)
        self.ids = set()
        self.counts = {}             # path -> number of vectors
        self.codes = {}              # reason code -> number of block vectors that end in it
        self.seeds = []

    def add(self, path, obj):
        """One vector (an object with an id) or a plain line object."""
        if obj.get("op") in ("block", "offer_tx", "offer_snapshot"):
            # an id that names a code, or accept, unknown_parent or pending_parent, names what the vector ends in
            out = obj["out"]
            real = out["code"] if out["verdict"] == "reject" else out["verdict"]
            names = set(REASON_CODES) | {"accept", "unknown_parent", "pending_parent", "not_an_entry"}
            new = "/".join(real if part in names else part for part in obj["id"].split("/"))
            if new != obj["id"]:
                k, base = 2, new
                while new in self.ids:
                    new = f"{base}-{k}"
                    k += 1
                obj["id"] = new
        if "id" in obj:
            assert obj["id"] not in self.ids, "duplicate id " + obj["id"]
            self.ids.add(obj["id"])
            self.counts[path] = self.counts.get(path, 0) + 1
            if obj.get("op") == "block" and obj["out"]["verdict"] == "reject":
                c = obj["out"]["code"]
                self.codes[c] = self.codes.get(c, 0) + 1
        self.files.setdefault(path, []).append(line(obj))

    def text(self, path, s):
        self.files[path] = s

    def count_only(self, path, k):
        self.counts[path] = self.counts.get(path, 0) + k

    def finish(self, out):
        names = {}
        for path, content in sorted(self.files.items()):
            data = content.encode("ascii") if isinstance(content, str) else "".join(content).encode("ascii")
            full = os.path.join(out, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as f:
                f.write(data)
            names[path] = {"sha256": hashlib.sha256(data).hexdigest(), "vectors": str(self.counts.get(path, 0))}
        manifest = {"format": FORMAT, "seeds": [str(s) for s in self.seeds], "files": names,
                    "reason_codes": {k: str(v) for k, v in sorted(self.codes.items())},
                    "total": str(sum(self.counts.values()))}
        with open(os.path.join(out, "MANIFEST.json"), "w") as f:
            json.dump(manifest, f, sort_keys=True, indent=1)
            f.write("\n")
        return manifest
