#!/usr/bin/env python3
"""Runs the vectors of a folder against goose3.

    python3 chain3/vecgen/run.py spec/vectors [--only <file>] [--results <file>]
    python3 chain3/vecgen/run.py spec/vectors --state <chain> <height> [--json]
    python3 chain3/vecgen/run.py spec/vectors --trace <chain> <height>

One JSON line per vector, {"id":..,"ok":true|false,"got":{...}}, then a summary line. Exits 0 only if every
vector passed. Reads only the files under the folder it is given (and never the generator's scenarios)."""
import argparse
import glob
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..")))

from vecgen import fmt, ops  # noqa: E402
from vecgen.fmt import line  # noqa: E402


def read_lines(path):
    with open(path) as f:
        return [json.loads(x) for x in f if x.strip()]


def randomx_available():
    path = os.environ.get("VEC_RANDOMX_LIB") or os.path.normpath(os.path.join(HERE, "..", "..", "chain", "lib", "librandomx.so"))
    return os.path.exists(path)


def check_manifest(folder, result):
    """MANIFEST.json first: every listed file is there with its sha256 and its number of vectors, nothing else is there,
    and the total adds up. Returns the manifest, or None when it cannot be read."""
    mpath = os.path.join(folder, "MANIFEST.json")
    try:
        with open(mpath) as f:
            m = json.load(f)
        files = m["files"]
        total = int(m["total"])
    except (OSError, ValueError, KeyError) as e:
        result("manifest/MANIFEST.json", False, {"error": "MANIFEST.json cannot be read: " + repr(e)[:120]})
        return None
    ok_all = True
    count_sum = 0
    for path, e in sorted(files.items()):
        full = os.path.join(folder, path)
        if not os.path.isfile(full):
            result("manifest/" + path, False, {"error": "listed in MANIFEST.json but missing: " + path})
            ok_all = False
            continue
        data = open(full, "rb").read()
        if hashlib.sha256(data).hexdigest() != e["sha256"]:
            result("manifest/" + path, False, {"error": "sha256 differs from MANIFEST.json: " + path})
            ok_all = False
        want = int(e["vectors"])
        count_sum += want
        if path.split("/")[0] in ("prim", "cases") and path.endswith(".jsonl"):
            have = len([x for x in data.split(b"\n") if x.strip()])
            if have != want:
                result("manifest/" + path, False, {"error": f"{path} has {have} vectors, MANIFEST.json says {want}"})
                ok_all = False
    for dp, _, fs in os.walk(folder):
        for fn in fs:
            rel = os.path.relpath(os.path.join(dp, fn), folder)
            if rel in ("MANIFEST.json", "README.md"):
                continue
            if rel not in files:
                result("manifest/" + rel, False, {"error": "in the folder but not in MANIFEST.json: " + rel})
                ok_all = False
    if count_sum != total:
        result("manifest/total", False, {"error": f"the files add up to {count_sum} vectors, MANIFEST.json says {total}"})
        ok_all = False
    if ok_all:
        result("manifest/MANIFEST.json", True, {"files": str(len(files)), "total": str(total)})
    return m


def run_folder(folder, only=None, emit=print, allow_skip=False):
    stats = dict(total=0, passed=0, failed=0, skipped=0)

    def result(vid, ok, got):
        stats["total"] += 1
        stats["passed" if ok else "failed"] += 1
        emit(line({"id": vid, "ok": ok, "got": got}).rstrip("\n"), ok)
    manifest = check_manifest(folder, result)
    objs, bad_nets = {}, {}
    for path in sorted(glob.glob(os.path.join(folder, "nets", "*.json"))):
        name = os.path.basename(path)[:-5]
        try:
            with open(path) as f:
                o = json.load(f)
            objs[o["name"]] = o
        except Exception as e:
            bad_nets[name] = repr(e)[:150]
    ctx = ops.Ctx(objs)
    chains = {}
    for path in sorted(glob.glob(os.path.join(folder, "chains", "*.jsonl"))):
        try:
            rows = read_lines(path)
            head, end = rows[0], rows[-1]
            blocks = [bytes.fromhex(r["block"]) for r in rows[1:-1]]
            chains[head["chain"]] = (head, blocks, end["end"])
        except Exception as e:
            result("chain/" + os.path.basename(path)[:-6], False, {"error": "the chain file cannot be read: " + repr(e)[:150]})
    store = ops.ChainStore(ctx, chains)

    def selected(rel):
        return only is None or rel == only or os.path.basename(rel) == only

    # the networks and the chains check themselves
    for name, why in sorted(bad_nets.items()):
        result("net/" + name, False, {"error": "the network file cannot be read: " + why})
    for name, o in sorted(objs.items()):
        if selected("nets/" + name + ".json"):
            try:
                got = ops.op_net(ctx, {"net": name})
            except Exception as e:
                result("net/" + name, False, {"error": "the network does not load: " + repr(e)[:150]})
                continue
            result("net/" + name, got == o["out"], got)
    for name, (head, blocks, end) in sorted(chains.items()):
        if not selected("chains/" + name + ".jsonl"):
            continue
        try:
            p = ctx.params(head["net"])
            st, hd = store.at(head["net"], name, p.GENESIS_HEIGHT + len(blocks))
            from goose3 import statefile
            got = {"height": fmt.n(hd.tip_height), "tip": fmt.hx(hd.tip_id),
                   "state_root": fmt.hx(ops.state_root_naive(p, st)),
                   "state_sha3": fmt.hx(hashlib.sha3_256(statefile.write_state(p, st, hd.tip_height)).digest()),
                   "work": fmt.n(hd.work)}
        except Exception as e:  # a block of a chain that does not apply, or a network that does not load
            got = {"error": repr(e)[:200]}
        result("chain/" + name, got == end, got)
    for sub in ("prim", "cases"):
        for path in sorted(glob.glob(os.path.join(folder, sub, "*.jsonl"))):
            rel = sub + "/" + os.path.basename(path)
            if not selected(rel):
                continue
            missing_lib = rel.endswith("pow-randomx.jsonl") and not randomx_available()
            if missing_lib and allow_skip:
                n_skip = len(read_lines(path))
                stats["skipped"] += n_skip
                emit(line({"skipped": rel, "vectors": str(n_skip), "why": "chain/lib/librandomx.so is missing"}).rstrip("\n"), False)
                continue
            for v in read_lines(path):
                if missing_lib:
                    result(v["id"], False, {"error": "chain/lib/librandomx.so is missing (--allow-skip skips these vectors)"})
                    continue
                try:
                    if v["op"] in ops.STORE_OPS:
                        got = ops.STORE_OPS[v["op"]](ctx, v["in"], store)
                    else:
                        got = ops.SIMPLE[v["op"]](ctx, v["in"])
                except Exception as e:
                    got = {"error": repr(e)[:200]}
                got.pop("info", None)
                result(v["id"], got == v["out"], got)
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--only")
    ap.add_argument("--results")
    ap.add_argument("--allow-skip", action="store_true", help="skip the RandomX vectors when librandomx is missing (counted and said in the last line)")
    ap.add_argument("--state", nargs=2, metavar=("CHAIN", "HEIGHT"), help="print the state file (hex) after that block")
    ap.add_argument("--json", action="store_true", help="with --state: readable JSON instead of hex")
    ap.add_argument("--trace", nargs=2, metavar=("CHAIN", "HEIGHT"), help="print what that block did, in the order of 03")
    a = ap.parse_args()
    if a.state or a.trace:
        from vecgen import debug
        if a.state:
            debug.show_state(a.folder, a.state[0], int(a.state[1]), a.json)
        else:
            debug.show_trace(a.folder, a.trace[0], int(a.trace[1]))
        return
    t = time.time()
    f = open(a.results, "w") if a.results else None

    def emit(s, ok):
        if f:
            f.write(s + "\n")
        if not ok:
            print(s, flush=True)
    stats = run_folder(a.folder, a.only, emit, a.allow_skip)
    if f:
        f.close()
    stats["seconds"] = int(time.time() - t)
    print(line({"summary": {k: str(v) for k, v in stats.items()}}).rstrip("\n"))
    if stats["skipped"]:
        print(f'{stats["skipped"]} vectors were skipped because librandomx is missing and --allow-skip was given; this is NOT a full pass')
    sys.exit(0 if stats["failed"] == 0 and stats["total"] > 0 else 1)


if __name__ == "__main__":
    main()
