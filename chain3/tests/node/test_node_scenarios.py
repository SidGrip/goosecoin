"""The scenarios of chain3/goosenode/scenarios (policy of 07 as data) and their builder."""
import os
import re

from goosenode import scenario as sc
from goosenode.scenarios import build

# W-5 was the claim policy; goosecoin-3 starts with fresh balances and has no claims, so it is not used
POINTS = [f"{k}-{i}" for k, n in (("F", 5), ("V", 8), ("B", 9), ("W", 8), ("P", 5)) for i in range(1, n + 1)
          if f"{k}-{i}" != "W-5"]


def names():
    return sorted(f[:-6] for f in os.listdir(sc.SCENARIOS) if f.endswith(".jsonl"))


def test_every_scenario_file_runs_and_gives_the_results_it_holds():
    bad = []
    steps = 0
    for path in sc.files():
        name, n, fails = sc.run_file(path)
        steps += n
        if fails:
            bad.append((name, fails[:2]))
    assert not bad, bad
    assert steps > 300


def test_every_policy_point_of_the_brief_has_a_scenario_with_its_number_in_the_name():
    ns = names()
    missing = [p for p in POINTS if not any(re.match(re.escape(p) + r"(-|$)", n) or f"-{p}-" in n for n in ns)]
    assert missing == [], missing


def test_the_builder_writes_the_committed_files_byte_for_byte():
    out = build.write_all(build.HERE)
    assert len(out) == len(names())
    diff = [os.path.basename(p) for p, data in out if open(p, "rb").read() != data]
    assert diff == []
    assert sorted(os.path.basename(p)[:-6] for p, _ in out) == names()


def test_a_scenario_that_is_changed_is_noticed(tmp_path):
    path = sc.files()[0]
    text = open(path).read().replace('"status": "accepted"', '"status": "known"', 1)
    alt = tmp_path / "x.jsonl"
    alt.write_text(text)
    name, n, fails = sc.run_file(str(alt))
    assert fails
