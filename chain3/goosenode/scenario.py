"""Runs the scenario files of chain3/goosenode/scenarios (policy of 07 as data; format in scenarios/README.md).

    python3 -m goosenode.scenario [files...]        (from chain3/; every file of scenarios/ when none is named)

A scenario file is JSON lines: a header, then one step for each call of the Core with the result it must give. A second
program (the Rust node) can run the same files; this module is the reference for how a step is read."""
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCENARIOS = os.path.join(HERE, "scenarios")
NETS = os.path.normpath(os.path.join(HERE, "..", "..", "spec", "vectors", "nets"))

HEX_PARAMS = ("START_TARGET", "POW_LIMIT")           # written as hex in a header, like nets/*.json


def hexify(x):
    """The JSON form of a result: bytes as lowercase hex, tuples as lists."""
    if isinstance(x, (bytes, bytearray)):
        return bytes(x).hex()
    if isinstance(x, dict):
        return {str(k): hexify(v) for k, v in sorted(x.items(), key=lambda kv: str(kv[0]))}
    if isinstance(x, (list, tuple, set, frozenset)):
        return [hexify(v) for v in (sorted(x) if isinstance(x, (set, frozenset)) else x)]
    return x


def load_params(header, nets=NETS):
    """The Params and the first state file (bytes or None) that a header names."""
    from goose3 import statefile
    from vecgen import fmt
    o = json.load(open(os.path.join(nets, header["net"] + ".json")))
    p = fmt.params_from_net(o)
    over = {}
    for k, v in header.get("params", {}).items():
        over[k] = int(v, 16) if k in HEX_PARAMS else int(v)
    if over:
        p = p.replace(**over)
    fs = bytes.fromhex(header["first_state"]) if header.get("first_state") else None
    if fs is not None:
        state, _ = statefile.read_state(p, fs)
        p = p.replace(FIRST_STATE=state)
    return p, fs


def do(core, call, a):
    """One step: the call, and its answer in the form the files hold (points as yes or no, alarms by kind and key)."""
    return compare_form(_do(core, call, a))


def compare_form(x):
    """What a file holds in place of what the core returns: `penalty` (points) becomes `penalised` (true when above 0), an
    alarm event loses its English `text`, and an alarm in the list of `alarms` is only its `kind` and `key`."""
    if isinstance(x, dict):
        out = {}
        for k, v in x.items():
            if k == "penalty":
                out["penalised"] = v > 0
            elif k == "text" and x.get("kind") == "alarm":
                continue
            else:
                out[k] = compare_form(v)
        return out
    if isinstance(x, list):
        return [compare_form(v) for v in x]
    return x


def _do(core, call, a):
    """One call of the Core; returns its result as a dict of JSON values."""
    if call == "offer_headers":
        return core.offer_headers(a["peer"], [bytes.fromhex(h) for h in a["headers"]], a["now"]).to_dict()
    if call == "offer_block":
        return core.offer_block(a["peer"], bytes.fromhex(a["bytes"]), a["now"]).to_dict()
    if call == "offer_body":
        return core.offer_body(a["peer"], bytes.fromhex(a["id"]), bytes.fromhex(a["body"]), a["now"]).to_dict()
    if call == "offer_tx":
        return core.offer_tx(a["peer"], bytes.fromhex(a["bytes"]), a["now"]).to_dict()
    if call == "offer_snapshot":
        return core.offer_snapshot(a["peer"], bytes.fromhex(a["bytes"]), a["now"]).to_dict()
    if call == "tick":
        return {"events": [e.to_dict() for e in core.tick(a["now"])]}
    if call == "peer_connected":
        core.peer_connected(a["peer"], a["outgoing"], a["now"])
        return {}
    if call == "peer_gone":
        core.peer_gone(a["peer"])
        return {}
    if call == "peer_clock":
        core.peer_clock(a["peer"], a["clock"], a["now"])
        return {}
    if call == "clock_warning":
        return {"value": core.clock_warning(a["now"])}
    if call == "wanted":
        return {"wanted": [[bid.hex(), list(peers)] for bid, peers in core.wanted(a["now"])]}
    if call == "asked":
        core.asked(a["peer"], bytes.fromhex(a["id"]), a["now"])
        return {}
    if call == "ask_failed":
        core.ask_failed(a["peer"], bytes.fromhex(a["id"]), a["now"])
        return {}
    if call == "template":
        t = core.template(bytes.fromhex(a["miner"]), [(bytes.fromhex(x), w) for x, w in a["split"]], a["now"],
                          a.get("extranonce", 0))
        return {"code": t.code, "header": None if t[0] is None else t[0].hex(), "body": None if t[1] is None else t[1].hex()}
    if call == "ready":
        return {"value": core.ready(a["now"])}
    if call == "status":
        return {"value": core.status(bytes.fromhex(a["id"]))}
    if call == "next_target":
        t = core.next_target(bytes.fromhex(a["id"]))
        return {"value": None if t is None else t.to_bytes(32, "big").hex()}
    if call == "knows":
        return {"value": core.knows(bytes.fromhex(a["addr"]))}
    if call == "waiting_txs":
        return {"value": [t.hex() for t in core.waiting_txs()]}
    if call == "waiting_snapshot":
        s = core.waiting_snapshot()
        return {"value": None if s is None else s.hex()}
    if call == "alarms":
        return {"value": [{"kind": al["kind"], "key": hexify(al.get("key"))} for al in core.alarms()]}
    if call == "waiting_ids":
        return {"value": [i.hex() for i in core.waiting_ids(a.get("limit", 5000))]}
    if call == "clear_alarm":
        core.clear_alarm(a.get("kind"))
        return {}
    raise ValueError(f"unknown call {call!r}")


def tip_of(core):
    return {"height": core.tip.height, "id": core.tip.id.hex()}


def open_core(header, work, nets=NETS):
    from goosenode import Core, Limits
    p, fs = load_params(header, nets)
    lim = Limits().with_(**{k: int(v) for k, v in header.get("limits", {}).items()})
    cps = [(int(h), bytes.fromhex(i)) for h, i in header.get("checkpoints", [])]
    c = Core(p, work, first_state=fs, checkpoints=cps, min_work=int(header.get("min_work", 0)), limits=lim)
    c.debug = True
    return c


def run_file(path, nets=NETS):
    """Runs one scenario file. Returns (name, steps, [failures]); a failure is (line number, what)."""
    rows = [json.loads(x) for x in open(path) if x.strip()]
    header, steps = rows[0], rows[1:]
    work = tempfile.mkdtemp(prefix="scenario")
    fails = []
    core = open_core(header, os.path.join(work, "node"), nets)
    try:
        for i, s in enumerate(steps):
            got = hexify(do(core, s["call"], s["args"]))
            if got != s["result"]:
                fails.append((i + 2, f"{s['call']}: result {json.dumps(got)[:300]} != {json.dumps(s['result'])[:300]}"))
            tip = tip_of(core)
            if tip != s["tip"]:
                fails.append((i + 2, f"{s['call']}: tip {tip} != {s['tip']}"))
    finally:
        core.close()
        shutil.rmtree(work, ignore_errors=True)
    return header["scenario"], len(steps), fails


def files():
    return sorted(os.path.join(SCENARIOS, f) for f in os.listdir(SCENARIOS) if f.endswith(".jsonl"))


def main(argv):
    t = time.time()
    bad, n, steps = 0, 0, 0
    for path in argv or files():
        name, k, fails = run_file(path)
        n, steps = n + 1, steps + k
        if fails:
            bad += 1
            print(f"FAIL {name}")
            for line, what in fails[:5]:
                print(f"    line {line}: {what}")
    print(f"{n} scenarios, {steps} steps, {bad} failed, {time.time() - t:.1f} s")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.path[:0] = [os.path.normpath(os.path.join(HERE, ".."))]
    sys.exit(main(sys.argv[1:]))
