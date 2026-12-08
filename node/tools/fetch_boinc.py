#!/usr/bin/env python3
"""Fetch the BOINC files that ship beside the Windows wallet, checked against node/tools/boinc-pins.json.

    fetch_boinc.py --out DIR [--installer FILE]

Downloads the official BOINC 8.2.11 Windows installer (or uses --installer), checks its SHA-256, unpacks it with
7-Zip (`7z`, on the GitHub runners and in every p7zip package) and writes boinc.exe, boinccmd.exe, COPYING and
COPYRIGHT into DIR, each checked against its pinned SHA-256. Nothing else of the installer is kept. It refuses
anything that does not match, and never runs a file from the installer.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PINS = json.load(open(os.path.join(HERE, "boinc-pins.json"), encoding="utf-8"))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_dir(d):
    """The pinned files in `d`, each with its pinned hash; the message of the first fault, or None."""
    for name, pin in PINS["files"].items():
        p = os.path.join(d, name)
        if not os.path.isfile(p):
            return f"{p} is missing"
        if sha256(p) != pin["sha256"]:
            return f"{p} is not the pinned BOINC file (SHA-256 {pin['sha256']})"
    return None


def seven_zip():
    for n in ("7z", "7zz", "7za"):
        p = shutil.which(n)
        if p:
            return p
    sys.exit("7-Zip (7z) is needed to unpack the BOINC installer")


def run7(args):
    r = subprocess.run([seven_zip(), "x", "-y", "-bso0", "-bsp0", *args], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("7z failed: " + (r.stderr or r.stdout)[-300:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--installer", help="an installer already downloaded (it is checked all the same)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if check_dir(a.out) is None:
        print("already there:", a.out)
        return
    with tempfile.TemporaryDirectory() as tmp:
        inst = a.installer
        if not inst:
            inst = os.path.join(tmp, "boinc-installer.exe")
            print("downloading", PINS["installer_url"])
            with urllib.request.urlopen(PINS["installer_url"], timeout=300) as r, open(inst, "wb") as f:
                shutil.copyfileobj(r, f)
        if sha256(inst) != PINS["installer_sha256"]:
            sys.exit(f"{inst} is not the pinned BOINC installer (SHA-256 {PINS['installer_sha256']})")
        # the installer holds an MSI-like package whose one cabinet carries the program files
        step1 = os.path.join(tmp, "step1")
        run7(["-o" + step1, inst, "boinc.cab"])
        cab = os.path.join(step1, "boinc.cab")
        if not os.path.isfile(cab):
            sys.exit("the installer has no boinc.cab: not the layout this tool knows")
        step2 = os.path.join(tmp, "step2")
        run7(["-o" + step2, cab] + [p["in_installer"] for p in PINS["files"].values()])
        for name, pin in PINS["files"].items():
            src = os.path.join(step2, pin["in_installer"])
            if not os.path.isfile(src) or sha256(src) != pin["sha256"]:
                sys.exit(f"{name} from the installer is not the pinned file (SHA-256 {pin['sha256']})")
            shutil.copyfile(src, os.path.join(a.out, name))
    bad = check_dir(a.out)
    if bad:
        sys.exit(bad)
    print("BOINC files written to", a.out)


if __name__ == "__main__":
    main()
