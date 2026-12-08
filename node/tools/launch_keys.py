"""Write (or check) node/crates/goose-rules/src/launch.rs from spec/launch-keys.json.

spec/launch-keys.json holds goosecoin-3's public launch values exactly as the maintainer made them: the
admin key, the dev wallet address and the three oracle keys (06 §1 "set at launch"), and the release and
recovery keys of the wallet's update log. Only public keys are in it. The Rust rules read them from the
module this tool writes; the Python reference reads the JSON file itself. CI runs `--check`.

    python3 -I node/tools/launch_keys.py --check     # exit 1 if launch.rs is not what the JSON gives
    python3 -I node/tools/launch_keys.py --write
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "spec", "launch-keys.json")
OUT = os.path.join(ROOT, "node", "crates", "goose-rules", "src", "launch.rs")
HEX = re.compile(r"[0-9a-f]+")


def load():
    with open(SRC, encoding="utf-8") as f:
        d = json.load(f)

    def key(v, n, what):
        if not (isinstance(v, str) and len(v) == 2 * n and HEX.fullmatch(v)):
            raise SystemExit(f"{what} must be {2 * n} lowercase hex digits")
        return v

    admin = key(d["admin_pk"], 1312, "admin_pk")
    dev = key(d["dev_addr_hex"], 32, "dev_addr_hex")
    oracles = [key(k, 1312, "oracle key") for k in d["oracle_keys"]]
    if len(oracles) != 3 or oracles != sorted(oracles) or len(set(oracles)) != 3:
        raise SystemExit("oracle_keys must be 3 different keys in ascending order")
    if not d["dev_address"].startswith("goose1"):
        raise SystemExit("dev_address must be a goose1 address")
    return admin, dev, d["dev_address"], oracles


def render():
    admin, dev, dev_address, oracles = load()
    out = [
        "//! goosecoin-3's launch keys (06 §1 \"set at launch\"), public keys only.",
        "//!",
        "//! Written by `node/tools/launch_keys.py --write` from `spec/launch-keys.json`; CI checks the two agree.",
        "//! Do not edit by hand. `GENESIS_TIME` is not here: it is set with the launch pin (pinned.rs).",
        "",
        "/// ADMIN_PK: the admin key, ML-DSA-44, 1,312 bytes as hex.",
        f'pub const ADMIN_PK_HEX: &str = "{admin}";',
        "",
        f"/// DEV_ADDR: the dev wallet, {dev_address}.",
        f'pub const DEV_ADDR_HEX: &str = "{dev}";',
        "",
        "/// The dev wallet's address as people write it (a test checks it encodes DEV_ADDR).",
        f'pub const DEV_ADDRESS: &str = "{dev_address}";',
        "",
        "/// ORACLE_KEYS: the launch oracle set, three ML-DSA-44 keys in ascending byte order.",
        "pub const ORACLE_KEYS_HEX: [&str; 3] = [",
    ]
    out += [f'    "{k}",' for k in oracles]
    out += ["];", ""]
    return "\n".join(out)


def main(argv):
    want = render()
    if argv == ["--write"]:
        with open(OUT, "w", encoding="utf-8", newline="\n") as f:
            f.write(want)
        print(f"wrote {os.path.relpath(OUT, ROOT)}")
        return 0
    if argv == ["--check"]:
        try:
            with open(OUT, encoding="utf-8") as f:
                have = f.read()
        except FileNotFoundError:
            have = None
        if have != want:
            print(f"{os.path.relpath(OUT, ROOT)} does not match spec/launch-keys.json: run --write")
            return 1
        print("launch keys: launch.rs matches spec/launch-keys.json")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
