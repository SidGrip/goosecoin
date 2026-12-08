"""The pool scenarios of chain3/goosenode/mine/scenarios (policy of 07 §6 as data) and their
builder; the table of points."""
import ast
import os
import re

from goosenode.mine import scenario as sc
from goosenode.mine.scenarios import build

HERE = os.path.dirname(os.path.abspath(__file__))
POINTS = {"PH": 4, "PW": 4, "PS": 4, "PP": 6, "PD": 5}


def names():
    return sorted(f[:-6] for f in os.listdir(sc.SCENARIOS) if f.endswith(".jsonl"))


def test_every_pool_scenario_runs_and_gives_the_results_it_holds():
    bad, steps = [], 0
    for path in sc.files():
        name, n, fails = sc.run_file(path)
        steps += n
        if fails:
            bad.append((name, fails[:2]))
    assert not bad, bad
    assert steps > 250


def test_every_ph_pw_ps_and_pp_point_has_a_scenario_with_its_number_in_the_name():
    ns = names()
    missing = [f"{k}-{i}" for k in ("PH", "PW", "PS", "PP") for i in range(1, POINTS[k] + 1)
               if not any(n.startswith(f"pool-{k}-{i}-") for n in ns)]
    assert missing == [], missing


def test_every_point_of_the_brief_has_a_test_with_its_number_in_the_name():
    found = set()
    for f in os.listdir(HERE):
        if f.startswith("test_") and f.endswith(".py"):
            for node in ast.walk(ast.parse(open(os.path.join(HERE, f)).read())):
                if isinstance(node, ast.FunctionDef):
                    m = re.match(r"test_(P[HWSPD])(\d)_", node.name)
                    if m:
                        found.add((m.group(1), int(m.group(2))))
    missing = [f"{k}-{i}" for k, n in POINTS.items() for i in range(1, n + 1) if (k, i) not in found]
    assert missing == [], missing


def test_the_builder_writes_the_committed_files_byte_for_byte():
    out = build.write_all(build.HERE)
    assert len(out) == len(names())
    diff = [os.path.basename(p) for p, data in out if open(p, "rb").read() != data]
    assert diff == []
    assert sorted(os.path.basename(p)[:-6] for p, _ in out) == names()


def test_a_scenario_that_is_changed_is_noticed(tmp_path):
    path = sc.files()[0]
    text = open(path).read().replace('"ok": true', '"ok": false', 1)
    alt = tmp_path / "pool-x.jsonl"
    alt.write_text(text)
    name, n, fails = sc.run_file(str(alt))
    assert fails
