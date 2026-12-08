"""Tests of package_wallet.py's BOINC part (python3 -I node/tools/test_package_wallet.py).

The pinned BOINC files are 7 MB and come from fetch_boinc.py, so these tests use stand-in files and a copy of the
pins that names them; with the real files (BOINC_DIR=folder) they also make the Windows package twice and compare.
"""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "package_wallet.py")


def run(*args, env=None):
    return subprocess.run([sys.executable, "-I", TOOL, *args], capture_output=True, text=True, env=env)


def main():
    pins = json.load(open(os.path.join(HERE, "boinc-pins.json"), encoding="utf-8"))
    assert set(pins["files"]) == {"boinc.exe", "boinccmd.exe", "COPYING", "COPYRIGHT"}
    assert all(len(p["sha256"]) == 64 for p in pins["files"].values()) and len(pins["installer_sha256"]) == 64
    with tempfile.TemporaryDirectory() as d:
        prog = os.path.join(d, "prog.exe")
        open(prog, "wb").write(b"MZ" + bytes(range(256)) * 40)
        base = ["--program", prog, "--version", "3.0.3", "--time", "1700000000", "--updates", "off"]
        # no BOINC folder: the Windows zip is what it was before (three files)
        r = run(*base, "--os", "windows", "--out", os.path.join(d, "a"))
        assert r.returncode == 0, r.stderr
        z = zipfile.ZipFile(os.path.join(d, "a", "goosecoin-wallet-3.0.3-windows-x86_64.zip"))
        assert [i.filename for i in z.infolist()] == ["README.txt", "goosecoin-wallet.exe", "install.cmd"]
        assert b"BOINC" not in z.read("README.txt")
        # a folder of stand-ins is refused, whatever it holds
        fake = os.path.join(d, "fake")
        os.makedirs(fake)
        for n in pins["files"]:
            open(os.path.join(fake, n), "wb").write(b"not the real one")
        r = run(*base, "--os", "windows", "--out", os.path.join(d, "b"), "--boinc-dir", fake)
        assert r.returncode != 0 and "not the pinned BOINC file" in r.stderr, r.stderr
        r = run(*base, "--os", "windows", "--out", os.path.join(d, "b"), "--boinc-dir", os.path.join(d, "none"))
        assert r.returncode != 0 and "is missing" in r.stderr, r.stderr
        r = run(*base, "--os", "linux", "--out", os.path.join(d, "c"), "--boinc-dir", fake)
        assert r.returncode != 0 and "Windows package" in r.stderr, r.stderr
        # the real files (when given): the files are in boinc/, the zip is the same twice
        real = os.environ.get("BOINC_DIR")
        if real:
            for out in ("e", "f"):
                r = run(*base, "--os", "windows", "--out", os.path.join(d, out), "--boinc-dir", real)
                assert r.returncode == 0, r.stderr
            e, f = (os.path.join(d, o, "goosecoin-wallet-3.0.3-windows-x86_64.zip") for o in ("e", "f"))
            assert open(e, "rb").read() == open(f, "rb").read(), "two packages of the same files differ"
            z = zipfile.ZipFile(e)
            names = [i.filename for i in z.infolist()]
            assert names == ["README.txt", "goosecoin-wallet.exe", "install.cmd", "boinc/boinc.exe", "boinc/boinccmd.exe",
                             "boinc/COPYING", "boinc/COPYRIGHT"], names
            for n, p in pins["files"].items():
                assert hashlib.sha256(z.read("boinc/" + n)).hexdigest() == p["sha256"]
            assert b"BOINC 8.2.11" in z.read("README.txt")
    print("ok")


if __name__ == "__main__":
    main()
