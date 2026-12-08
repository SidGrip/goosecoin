"""The runner of the vectors does not pass by accident: a damaged folder, a missing RandomX library and a network that does
not load are failures that the run names, and --allow-skip is the only way to leave the RandomX vectors out."""
import json
import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
FOLDER = os.environ.get("VEC_DIR") or os.path.join(ROOT, "spec", "vectors")
RUN = os.path.join(ROOT, "chain3", "vecgen", "run.py")


def run(folder, *args, env=None):
    e = dict(os.environ)
    e.update(env or {})
    r = subprocess.run([sys.executable, RUN, str(folder), *args], capture_output=True, text=True, env=e)
    return r.returncode, r.stdout


@pytest.fixture()
def copy(tmp_path):
    dst = tmp_path / "vectors"
    shutil.copytree(FOLDER, dst)
    return dst


def test_a_cut_file_is_a_failure_that_names_the_file(copy):
    path = copy / "prim" / "target.jsonl"
    lines = path.read_text().splitlines(keepends=True)
    path.write_text("".join(lines[:-1]))
    code, out = run(copy, "--only", "nets/short.json")
    assert code == 1 and "prim/target.jsonl" in out and "sha256 differs" in out and "vectors, MANIFEST.json says" in out


def test_an_extra_file_is_a_failure_that_names_the_file(copy):
    (copy / "cases" / "extra.jsonl").write_text("")
    (copy / "nets" / "extra.json").write_text("{}")
    code, out = run(copy, "--only", "nets/short.json")
    assert code == 1 and "cases/extra.jsonl" in out and "nets/extra.json" in out and "not in MANIFEST.json" in out


def test_a_missing_file_is_a_failure_that_names_the_file(copy):
    os.remove(copy / "prim" / "target.jsonl")
    code, out = run(copy, "--only", "nets/short.json")
    assert code == 1 and "prim/target.jsonl" in out and "missing" in out


def test_a_changed_sha_is_a_failure_that_names_the_file(copy):
    path = copy / "prim" / "target.jsonl"
    data = path.read_text()
    path.write_text(data.replace("04", "05", 1))
    assert path.read_text() != data
    code, out = run(copy, "--only", "nets/short.json")
    assert code == 1 and "prim/target.jsonl" in out and "sha256 differs" in out


def test_a_total_that_differs_is_a_failure(copy):
    m = json.load(open(copy / "MANIFEST.json"))
    m["total"] = str(int(m["total"]) + 1)
    json.dump(m, open(copy / "MANIFEST.json", "w"))
    code, out = run(copy, "--only", "nets/short.json")
    assert code == 1 and "MANIFEST.json says" in out


def test_a_missing_randomx_library_is_a_failure_unless_the_flag_is_given(copy):
    env = {"VEC_RANDOMX_LIB": str(copy / "no-such-library.so")}
    code, out = run(copy, "--only", "prim/pow-randomx.jsonl", env=env)
    assert code == 1 and "librandomx.so is missing" in out
    assert json.loads(out.strip().splitlines()[-1])["summary"]["skipped"] == "0"
    code, out = run(copy, "--only", "prim/pow-randomx.jsonl", "--allow-skip", env=env)
    lines = out.strip().splitlines()
    summary = json.loads(lines[-2])["summary"]
    assert int(summary["skipped"]) > 0
    assert "skipped" in lines[-1] and "NOT a full pass" in lines[-1]
    assert code == 0


def test_without_the_flag_nothing_is_skipped_when_the_library_is_there(copy):
    code, out = run(copy, "--only", "prim/pow-randomx.jsonl")
    summary = json.loads(out.strip().splitlines()[-1])["summary"]
    assert summary["skipped"] == "0" and summary["failed"] == "0" and int(summary["passed"]) > 5 and code == 0


def test_a_network_that_does_not_load_fails_its_vectors_and_the_run_goes_on(copy):
    path = copy / "nets" / "short.json"
    o = json.load(open(path))
    o["params"]["DAY_BLOCKS"] = "0"
    json.dump(o, open(path, "w"), sort_keys=True, indent=1)
    # keep the manifest honest about the file so that the only failures are the ones of the network
    import hashlib
    m = json.load(open(copy / "MANIFEST.json"))
    m["files"]["nets/short.json"]["sha256"] = hashlib.sha256(open(path, "rb").read()).hexdigest()
    json.dump(m, open(copy / "MANIFEST.json", "w"), sort_keys=True, indent=1)
    code, out = run(copy)
    fails = [json.loads(x) for x in out.strip().splitlines()[:-1]]
    ids = [f["id"] for f in fails]
    assert code == 1 and "net/short" in ids
    assert any(i.startswith("block/") for i in ids), "a vector that uses the network fails"
    assert all("error" in f["got"] for f in fails if f["id"] != "net/short" and not f["id"].startswith("manifest/"))
    summary = json.loads(out.strip().splitlines()[-1])["summary"]
    assert int(summary["failed"]) == len(fails) and int(summary["passed"]) > 0


def test_only_failed_vectors_are_echoed(copy):
    code, out = run(copy, "--only", "prim/target.jsonl")
    lines = out.strip().splitlines()
    assert code == 0 and len(lines) == 1 and "summary" in lines[0]
