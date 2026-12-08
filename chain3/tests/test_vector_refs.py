"""Every `NN §x.y` that the README or a note of a vector names is a heading that exists in spec/NN-*.md."""
import glob
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
FOLDER = os.environ.get("VEC_DIR") or os.path.join(ROOT, "spec", "vectors")
SPEC = os.path.join(ROOT, "spec")

REF = re.compile(r"(?:\b(\d\d)\s*)?§(\d+(?:\.\d+)?)")
LEAD = re.compile(r"\b(\d\d) §")


def headings():
    """{"08": {"1", "2", ..., "4.2", ...}}: the numbered headings of each file of the rulebook, and the numbered checks of its tables."""
    out = {}
    for path in sorted(glob.glob(os.path.join(SPEC, "[0-9][0-9]-*.md"))):
        nn = os.path.basename(path)[:2]
        s = set()
        for ln in open(path, encoding="utf-8"):
            m = re.match(r"#{2,4} (\d+(?:\.\d+)?)[. ]", ln)
            if m:
                s.add(m.group(1))
            m = re.match(r"\| (\d+\.\d+) \|", ln)          # a numbered check of a table, as 02 §2.5
            if m:
                s.add(m.group(1))
        out[nn] = s
    return out


def references(text):
    """(NN, section) of every § reference in `text`; a § with no number before it takes the last NN named before it."""
    cur = None
    res = []
    for m in REF.finditer(text):
        if m.group(1):
            cur = m.group(1)
        res.append((cur, m.group(2), m.group(0)))
    return res


def texts():
    readme = os.path.join(FOLDER, "README.md")
    if os.path.exists(readme):
        yield "README.md", open(readme, encoding="utf-8").read()
    for path in sorted(glob.glob(os.path.join(FOLDER, "**", "*"), recursive=True)):
        rel = os.path.relpath(path, FOLDER)
        if rel.endswith(".jsonl"):
            for i, ln in enumerate(open(path)):
                o = json.loads(ln)
                for key in ("note",):
                    if isinstance(o.get(key), str):
                        yield f"{rel}:{i + 1}:{o.get('id', '')}", o[key]
        elif rel.startswith("nets" + os.sep) and rel.endswith(".json"):
            o = json.load(open(path))
            yield rel, o.get("note", "")


def test_every_section_a_note_names_is_a_heading():
    heads = headings()
    bad = []
    for where, text in texts():
        for nn, sec, raw in references(text):
            if nn is None:
                bad.append((where, raw, "no file number before the section"))
            elif nn not in heads or sec not in heads[nn]:
                bad.append((where, f"{nn} §{sec}", "no such heading"))
    assert not bad, "\n".join(map(str, bad[:60])) + f"\n({len(bad)} in all)"
