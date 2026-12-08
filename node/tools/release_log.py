"""The public release log of the Goose3 wallet: write a line, sign it, check the log, append to it.

g's release key hardening (card 08:46 UTC 12-02): every release goes in a public, append-only log, and
wallets wait before installing an update by themselves (20 minutes, maintainer 12-04). The format and the wallet's rules are in
node/docs/RELEASES.md; the wallet's own check is node/crates/goose-update (same rules, in Rust).

One line per entry:   <ML-DSA-44 signature, 4,840 hex> <entry JSON>
The signature (ML-DSA-44, FIPS 204, context "goosecoin|release") covers b"goose3 release log v1\\n" + the entry
JSON, byte for byte as in the line. The release key file is one line of 64 hex digits: the 32-byte ML-DSA-44 key
seed, used directly (KeyGen_internal), and `keygen` makes one on the offline PC.

    # with the release files in DIR and the current log (the release-log branch's goosecoin-wallet.log):
    python3 release_log.py manifest --version 3.0.1 --dist DIR                 # goosecoin-wallet-manifest.json + SHA256SUMS.txt
    python3 release_log.py prepare release --version 3.0.1 --dist DIR --log goosecoin-wallet.log
    # then on the signing device, one of:
    python3 release_log.py sign --dist DIR --log goosecoin-wallet.log [--key-file ~/goosecoin-release-key.txt]
    python3 release_log.py targets --dist DIR --log goosecoin-wallet.log       # hardware key: what to sign, then
    python3 release_log.py attach entry --dist DIR --log goosecoin-wallet.log --sig-file entry.sig   # (and the manifest, SHA256SUMS.txt)
    # anyone, anywhere:
    python3 release_log.py verify goosecoin-wallet.log
    python3 release_log.py check --dist DIR --log goosecoin-wallet.log      # a downloaded release, against the log
    # the release-log workflow (CI): checks the new line against the log and every file of the release, then appends it
    python3 release_log.py append goosecoin-wallet.log DIR/release-log-entry.txt --dist DIR --tag TAG

`prepare` also takes `withdraw --version V --why "..."` (pull a release back during the wait) and
`key --new-key HEX --why "..."` (move to a new release key; signed by the recovery key).

This tool never sees a key except in `sign`, which reads a key file on the signing device and nowhere else.
Run it with python3 -I. It needs only the standard library and the ML-DSA-44 library that chain3/native/build.sh
builds from the pinned source (loaded through node/tools/mldsa44.py).
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
# ML-DSA-44 over the project's C shim; loaded by its path, so nothing else can stand in for it
_spec = importlib.util.spec_from_file_location("goose_mldsa44", os.path.join(HERE, "mldsa44.py"))
mldsa44 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mldsa44)

DOMAIN = b"goose3 release log v1\n"
CONTEXT = b"goosecoin|release"                  # goose_update::CONTEXT
LOG_NAME = "goosecoin-wallet"
# goose_update::official::ROOT_KEY_HEX (ML-DSA-44 public key)
ROOT_KEY = "69b5487de1c6c6dd7b98facabdbcb3b916499d116b20b385cae072cfaaef0560ec00841cf72bc900f8e5e2bf057b8d1fe8c02302fe91a8fc696a5c5afe4eed1684cf46666dbed12b88a75339059a27a4f18a06737b478bb06880aa5d372cc943ff4794e0b419843280fbe0061dc602d623f255ab373384c417f7a70d2f53ef50d4b64e54d25e7a5b62467eb704ca4bf3d78e57b4235ed5f90e8ea8984a0fa09cd0c0b212325185c8f6aa41c4f885b7c04aff153e367e6305cc0bcee630e438413c480fd70d34f50ca4e9e5998c459e7cc0cfba59a7344bed09c9224837acd859ae7f1b8295ce5bcb962c82f1e4d5163bd6b89f65670823acb343b27351d8f4c5a04a287f6951a88f0b52bd69ecf5a718f4e233da4f0498ec3ac2fd2ed2a6e2e00e3c9952dd0c22a27701d32f0c78833279c9149900ec4e71effbc5fde8b67f7f1a2ab96336f0205ab663396d45e63607ff80bf83c2a86230ca101e64c63b84dfb11c7a1bb17425348f3377883bd1d060a6b3eb8e6d5f62b20edd7ec1d41c619881f6549f7f03147d2991dafd99a2e8978467632d21afdf75e6300b16311689c1e7690d1e54d5f144943edc60dee10a9d3c3dcbce01185292f22812c72d30e4d9770083a9501e2bcea4de1b5a79ce49cacbcd8cd22a3e35eb9839ce4489f4bd1dddc654d02d58478ed7eec873fdd7501a4d57fb7f46597fdc1b5cbee4f51c31bcff4113b1b44dcd85f509c06c4625e8dbe35313fb105d6d3a3bcbe00fcfc14be5b5dc4c223584f3d2a7ce4b958bc5d9c6744bc92b65a1d2bfedc4685c9d5844f44b4a0c9fc5727d773b22bdb72290ee11f39891a10d0d6cca00e61186fbe6bb1d072b3fe14394f5348a6067ba8bbb13479cbe1e1ff21f4a3de77c5934dcdfcc339c829cf111eeed55fb9ada27e04c1f0462347a9512016f2ecebb74617f0a0b638bf0126b381437f5857865929ac990d57e367fa17cd51ffc9c06157aaa20e5e27a642823a8a8f1452331871c25dd431ad3c54fbc986d907913afb364387c7a6f3c18dc6eef05177464421917a1b47e37a633114256d7c85552df7a139f5cf46add9e630c9c81b2bf64099b4983fe7bc86996c0981fe3e1d8b970692780483ff16f14595171798e4d6fa71cff8ab2e7bb52e37bdfca9bace7f3a05899d47ea34c6ec78e8466c3d704403c35efbd5008860a79d19c91247d784d82f3c04276776bc888591a554442880bc127257c1300b83b83dfe2388dc8fdc423f5db6a7360098c4cf3e4ddc18bf02659de1097d535a6060a03811540a61369d7da0a01464c51facb6b6d8db79fe38ce83b9bbe4ee26d7c8e2fe1e86a64c8dc77f7cfe6e40cb376c01269f78a16aafb9a01726828bbe6e3890daf1696b2a154583b963d5f3e44f7b9f617d4245fa7e09171c6f68d6f40152f0c87ed425d8e20ef87616b4ac20c10ea01204a15b245ddc573ca521e49c3d138498292fb2d7bc4c36212b1d324ce451df2188f3898710486dd2425b885d810593c8c2697ef3a4d69036973c6d3e03c7e0632c771b712d49f99f436604d1474f59e7f034937f4de6870c3902e1a5403cf4e7ca06dab9c0dc1b43583797f1fccdb7c6400ce4a90113c41c77de297f0c92fc2599190b34bab536653d524f535bd3ebb0c6f611b2d9347983d5ca0dd4154ca07f1760a17ed9a476c290d48e005ecee139b223a1a4f332a02c0a0799b71e3638c826b773d65b478ec9003962646a410246863c89ff4f60de4e4c82eadd8a16dff223574d19d46056988d755ededebe2b1a44b2a147b06e16e54bd6099fcce0fcde7b532381de18f13f8547db0b8fd711135a7b3456aac1859d3da5c8843"
# the only key that may sign a `key` line (goose_update::official::RECOVERY_KEY_HEX)
RECOVERY_KEY = "e0003b64c738fffe73cf135ae628b9834d0b87c9add03dda50a6a9e5074fb2ef34b7d3fdae9d0303ad0dcb76b138e0b2d3c303c991b22775fd33b07f353d61bc9ee0c5589b33082d64494b0184557f28ef49773244ddf387090370902b976986b86d5ca1d536b65df9492f867599c87cbd9f6196e105a546d6d76e178f168da66adb832597c1c487b2fe0fd22784368d562068c8fba9870a0cc0a800079b7ec9f22b2a4e31492f4c6394e3fc3b512ff3756529a00a644b4a3588988bedc9c2e14853fe0a202a424bb22eb34687af2b0b1aba7cc2bcdb6b6ccf1063a8d8662540d4c88155111161a5e563bae82f39730b4df30d93517c7568fd1b3888c53c75328f15dd39e44c082c4d26b4db56a9a093564ebb66d8c37bbadb5d18127428996bd0aedebd2fc60e6e00e2ae633281fe7f0049c24b5fdc8f686e45026c58e6c2fd367e5dedc6f64acb18b0248191163de151fdec87be2b6aa9e32e9406c015d0a8df18805e076b99254f6a388d5436d3455fb6783bf7a81e6cbdaaa25f1d82cfe9f0f972ab5124d8304cfe76ba997af4e4c472be07ba9c073d5d575a453a3f927d66cbc1efe18d8406176c5ae6f064fca356731d3748249152951216ce2e90d1f2aab15455fe958b311466b3b50ed438d85d5ad595c12f22fa29b6971bb92d99bcf2ebf616ae97b59f30e706f02feb17704ce60d4c6a9d9aebeb1adc6ee300b86c99f665bec630733a7199f4517bdca1b33cab37967c994aaf24c9c187dca7547705dd6e85b47da0a14bcd27d22b04a72028892d9ea3bb370a2f2c11d676d5fda3ffd6007d9d66dbbbbd35371ecf18aade1f1e9ae72cbc1269fec241488dfe351dd22e753bc31ebb563d89712f8ef9b890ef5b3aaacf4574f89bdbab1cc57a1322f165579b5bb469226e0b33746fcfcfaeae55fd0e82021849f00dbecab622420647e942dba69144e953dd3d65fe97e74d467769f713103360a31ef6ed2d1b14a14592fd2f984ebff127ac9950190518540a9551fb31f07d7c941708dbe6918aa6f396e46e2aea680f12bf2fb140f86e4c82b0076fe3c0ee6d2bf15d586679cab492879d141cb932c34e1c170f9c9c106fbedc3e59e9d2387d1cd8403eac01647db1c49a8be48d9f017701db9a87090e488330b6dea644933b093dd38506033a32b951d619dd1ed9c060dfbb1ce495ba9288abbc2392d90722bdacfa64fcda8276a33c2739a8b820bffae849a09d7f76c386bfd8e5b4324712bf7d96d58e727b48641ead3ca7959e7f5bfe441b1656e9ee23aacb1aa17ae607b68efa2941b7d6a4439c779487ee1bbf67a17bfac3cef5cbe3d21caf35cea137ec134c987aef15b8c3e3b3ac139278d12944a896e9a4f8f6a969a41a85b1d5648675621a1c1b590ac0ea0f035d2108e4ac27e6fdc78a2bee8f1d5d3812f6a6c3440d36cce6fc9d8526ffe3260baee66e17ddb7611a3b98990f8ec276930f8f41c3ec8011887409889cb98ace028587badb2c441f66eb763c09d63dfbfdea369a3bee5630afb4e78564e1a6a290d8441548bf6e4c5f8594c5d49b9ffdbc77754750690ebbb739a948f922cfbf64596d36a12097200fb878fb4310ba654a3f52c05e3630264271cc8dc9b880bcc1f13d93831ed3ea7ac973e95b50bb6189bda45e662392095db1a732f463d7b52c28bd0c6b7425af49cc6b2113832d3338b30861970fbe2a75e144e8da0b18c13c4adc8d93a6aac36ab500b8d85666cecac616eccdceb765f957595170c483af4d29d3cf8026b99be12d588aab6a59e3e29a129b340054cc685004c1694ff9222c6b04bddb1861582b5146f38b974f1b6b0669623850f5f22d413e63"
MANIFEST = "goosecoin-wallet-manifest.json"     # not manifest.json: goosecoin-2's wallets read that one
MAX_PACKAGE = 64 << 20
MAX_MANIFEST = 64 << 10                         # goose_update::MAX_MANIFEST_BYTES
RELEASES_URL = "https://github.com/4gary/goose3/releases/download/"
MAX_LINE = 16_384                               # goose_update::MAX_LINE_BYTES
MAX_LOG = 16 << 20                              # goose_update::MAX_LOG_BYTES
MAX_INT = 1 << 53
ZERO = "0" * 64
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SIG_HEX = 2 * 2420
HEXSIG = re.compile(r"^[0-9a-f]{%d}$" % SIG_HEX)
HEXKEY = re.compile(r"^[0-9a-f]{2624}$")


def fp(key):
    """A short name for a key in messages: the first 16 hex digits of its SHA-256."""
    return hashlib.sha256(bytes.fromhex(key)).hexdigest()[:16]


def verify_sig(key, msg, sig_hex):
    return mldsa44.verify(bytes.fromhex(key), msg, CONTEXT, bytes.fromhex(sig_hex))
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
KIND_RE = re.compile(r"^[A-Za-z0-9_]{1,32}$")
ENTRY_JSON = "release-log-entry.json"
TO_SIGN = "release-log-entry.to-sign"
LINE_FILE = "release-log-entry.txt"


class Bad(Exception):
    pass


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def version(s):
    m = VERSION_RE.fullmatch(s or "")
    if not m:
        raise Bad(f"version {s!r} is not like 1.2.3")
    return tuple(int(x) for x in m.groups())


def words_ok(w):
    return isinstance(w, str) and len(w.encode()) <= 300 and not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in w)


def entry_json(e):
    """One spelling: keys sorted, no spaces, ASCII only."""
    return json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _no_constant(c):
    raise ValueError(c)


def _plain(v, depth=0):
    """Only what every JSON reader reads the same way: no deep nesting, no lone surrogates, no floats."""
    if depth > 16:
        raise Bad("the entry is nested too deep")
    if isinstance(v, dict):
        for k, x in v.items():
            _plain(k, depth + 1)
            _plain(x, depth + 1)
    elif isinstance(v, list):
        for x in v:
            _plain(x, depth + 1)
    elif isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise Bad("the entry has a broken character")
    elif isinstance(v, float):
        raise Bad("the entry has a number with a fraction")
    elif isinstance(v, int) and not isinstance(v, bool) and not 0 <= v <= MAX_INT:
        # the wallet (serde_json) reads numbers past a float's range as no number at all: a line it would
        # refuse must never reach the log, so only whole numbers every JSON reader reads exactly
        raise Bad("the entry has a whole number outside 0 to 2^53")


def loads_entry(body):
    """The entry, strictly: one spelling only (sorted keys, no spaces, ASCII), as entry_json writes it."""
    try:
        e = json.loads(body, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise Bad("the entry is not JSON")
    if not isinstance(e, dict):
        raise Bad("the entry is not a JSON object")
    _plain(e)
    if entry_json(e) != body:
        raise Bad("the entry is not written in its one spelling (sorted keys, no spaces, ASCII)")
    return e


def check_line(line, n, prev, key):
    """One line, as the wallet checks it. Returns (entry dict, key after it)."""
    if len(line.encode()) > MAX_LINE:
        raise Bad("longer than its bound")
    if len(line) < SIG_HEX + 2 or line[SIG_HEX] != " " or not HEXSIG.fullmatch(line[:SIG_HEX]):
        raise Bad("not <signature> <entry>")
    body = line[SIG_HEX + 1:]
    e = loads_entry(body)
    # a key move is signed by the recovery key when there is one; everything else by the key in force
    signer = RECOVERY_KEY if (e.get("kind") == "key" and RECOVERY_KEY) else key
    if not verify_sig(signer, DOMAIN + body.encode(), line[:SIG_HEX]):
        raise Bad("the signature is not the release key's" if signer == key
                  else "a key move must be signed by the recovery key")
    return check_entry(body, n, prev, key)


def signer_of(body, key):
    """The key that must sign this entry."""
    e = loads_entry(body)
    return RECOVERY_KEY if (e.get("kind") == "key" and RECOVERY_KEY) else key


def check_entry(body, n, prev, key):
    """Everything about a line but its signature. Returns (entry dict, key after it)."""
    e = loads_entry(body)
    if not isinstance(e, dict):
        raise Bad("the entry is not a JSON object")
    if e.get("log") != LOG_NAME:
        raise Bad(f"an entry of another log ({e.get('log')!r})")
    if type(e.get("n")) is not int or e["n"] != n:
        raise Bad(f"numbered {e.get('n')!r}, expected {n}")
    if e.get("prev") != prev:
        raise Bad("prev is not the SHA-256 of the line before")
    t = e.get("time")
    if type(t) is not int or not 0 <= t < 1 << 40:
        raise Bad("no time")
    common = {"log", "n", "prev", "time", "kind"}
    kind = e.get("kind")

    def only(extra):
        unknown = set(e) - common - set(extra)
        if unknown:
            raise Bad(f"unknown field {sorted(unknown)[0]}")
        for k in extra:
            if not isinstance(e.get(k), str):
                raise Bad(f"no text {k}")

    if kind == "release":
        only(["version", "tag", "manifest_sha256", "sums_sha256"])
        version(e["version"])
        if not TAG_RE.fullmatch(e["tag"]):
            raise Bad("the tag has other characters")
        for k in ("manifest_sha256", "sums_sha256"):
            if not HEX64.fullmatch(e[k]):
                raise Bad(f"{k} is not 64 lower-case hex digits")
    elif kind == "withdraw":
        only(["version", "why"])
        version(e["version"])
        if not words_ok(e["why"]):
            raise Bad("why is too long or has control characters")
    elif kind == "key":
        only(["new_key", "why"])
        if not HEXKEY.fullmatch(e["new_key"]):
            raise Bad("new_key is not 64 lower-case hex digits")
        if e["new_key"] == key:
            raise Bad("the new key is the same key")
        if not words_ok(e["why"]):
            raise Bad("why is too long or has control characters")
        key = e["new_key"]
    elif not (isinstance(kind, str) and KIND_RE.fullmatch(kind)):
        raise Bad("the kind has other characters")
    return e, key


def read_log(path, root=ROOT_KEY):
    """The whole log, checked from line 1. Returns (entries, lines, key in force)."""
    raw = open(path, "rb").read() if os.path.exists(path) else b""
    if len(raw) > MAX_LOG:
        raise Bad("the release log is larger than its bound")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Bad("the release log is not UTF-8 text")
    if text and not text.endswith("\n"):
        raise Bad("the release log does not end with a new line")
    lines = text[:-1].split("\n") if text else []
    entries, prev, key, top = [], ZERO, root, None
    for i, line in enumerate(lines):
        try:
            e, key = check_line(line, i, prev, key)
        except Bad as x:
            raise Bad(f"release log line {i + 1}: {x}")
        if e["kind"] == "release":
            v = version(e["version"])
            if top is not None and v <= top:
                raise Bad(f"release log line {i + 1}: version {e['version']} is not above the last release")
            top = v
        entries.append(e)
        prev = sha256(line.encode())
    return entries, lines, key


PACKAGES = ("goosecoin-wallet-linux-x86_64", "goosecoin-wallet-windows-x86_64")


def read_sums(path):
    """SHA256SUMS.txt exactly as sha256sum writes it: one `<sha256>  <file>` line per file."""
    try:
        text = open(path, "rb").read().decode("ascii")
    except UnicodeDecodeError:
        raise Bad("SHA256SUMS.txt is not plain text")
    if not text.endswith("\n"):
        raise Bad("SHA256SUMS.txt does not end with a new line")
    sums = {}
    for i, line in enumerate(text[:-1].split("\n")):
        # a name starts with a letter or digit: never read as an option by a command it is given to
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]{0,99})", line)
        if not m:
            raise Bad(f"SHA256SUMS.txt line {i + 1} is not `<sha256>  <file>`")
        if m.group(2) in sums:
            raise Bad(f"SHA256SUMS.txt lists {m.group(2)} twice")
        sums[m.group(2)] = m.group(1)
    if not sums:
        raise Bad("SHA256SUMS.txt lists no file")
    return sums


def check_sig(dist, name, key):
    """<name>.sig (hex text) must be the key's signature of <name>'s exact bytes, as wallets check it."""
    p = os.path.join(dist, name + ".sig")
    if not os.path.exists(p):
        raise Bad(f"{name}.sig is missing (wallets would refuse the release)")
    s = open(p, "rb").read().decode("ascii", "replace").strip().lower()
    if not HEXSIG.fullmatch(s):
        raise Bad(f"{name}.sig is not a signature")
    if not verify_sig(key, open(os.path.join(dist, name), "rb").read(), s):
        raise Bad(f"{name}.sig is not a signature by the release key that signed the line ({fp(key)})")


# what may be in a release folder besides the files SHA256SUMS.txt lists: what g uploads after signing
# (and the two files `prepare` leaves in g's own folder, which never go on a release)
SIGNING_FILES = (MANIFEST, MANIFEST + ".sig", "SHA256SUMS.txt", "SHA256SUMS.txt.sig", LINE_FILE, ENTRY_JSON, TO_SIGN)


def check_release(dist, e, key, complete=True):
    """Every file of a release against its checked log entry `e`, signed by `key`: the manifest and
    SHA256SUMS.txt hash to the entry and carry the key's signatures; the manifest names both programs, each
    on the project's release page and within the wallet's bounds; and every file is exactly the one both
    lists name. With complete=False (a person checking the files they downloaded) a listed file that is not
    in the folder is skipped instead of refused. Returns the names of the files checked."""
    man_p, sums_p = os.path.join(dist, MANIFEST), os.path.join(dist, "SHA256SUMS.txt")
    for p in (man_p, sums_p):
        if not os.path.exists(p):
            raise Bad(f"{os.path.basename(p)} is not in {dist}")
    mb = open(man_p, "rb").read()
    if len(mb) > MAX_MANIFEST:
        raise Bad(f"{MANIFEST} is larger than the wallet's bound")
    if sha256(mb) != e["manifest_sha256"]:
        raise Bad(f"the release's {MANIFEST} is not the one in the entry")
    if sha256(open(sums_p, "rb").read()) != e["sums_sha256"]:
        raise Bad("the release's SHA256SUMS.txt is not the one in the entry")
    check_sig(dist, MANIFEST, key)
    check_sig(dist, "SHA256SUMS.txt", key)
    try:
        m = json.loads(mb, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise Bad(f"{MANIFEST} is not JSON")
    if not isinstance(m, dict) or m.get("version") != e["version"] or m.get("tag") != e["tag"]:
        raise Bad(f"{MANIFEST} names another version or tag than the entry")
    pkgs = m.get("packages")
    if not isinstance(pkgs, dict):
        raise Bad(f"{MANIFEST} has no packages")
    for name in PACKAGES:
        # every wallet looks only at the newest release: one without its program would stop its updates
        if name not in pkgs:
            raise Bad(f"the release has no {name} (wallets on that system could not update)")
    sums = read_sums(sums_p)
    checked = []
    for k, p in sorted(pkgs.items()):
        # the wallet's own bounds (goose_update::check_manifest): a line it would refuse is not logged
        f = p.get("file") if isinstance(p, dict) else None
        if not (isinstance(f, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,100}", f) and not f.startswith(".")):
            raise Bad(f"the package {k} has a bad file name")
        if f != k:
            raise Bad(f"the package {k} names another file ({f})")
        if type(p.get("size")) is not int or not 0 < p["size"] <= MAX_PACKAGE:
            raise Bad(f"the package {k} is outside the size bound")
        if not (isinstance(p.get("sha256"), str) and HEX64.fullmatch(p["sha256"])):
            raise Bad(f"the package {k} has no SHA-256")
        if p.get("url") != f"{RELEASES_URL}{e['tag']}/{f}":
            raise Bad(f"the package {k} is not on the project's release page")
        if sums.get(f) != p["sha256"]:
            raise Bad(f"SHA256SUMS.txt does not list {f} with the manifest's SHA-256")
        fp = os.path.join(dist, f)
        if not os.path.exists(fp):
            if complete:
                raise Bad(f"{f} is not in {dist}")
            continue
        if os.path.getsize(fp) != p["size"]:
            raise Bad(f"{f} is not the size the manifest names")
    for f, h in sorted(sums.items()):
        fp = os.path.join(dist, f)
        if not os.path.exists(fp):
            if complete:
                raise Bad(f"{f} (listed in SHA256SUMS.txt) is not in {dist}")
            continue
        if sha256(open(fp, "rb").read()) != h:
            raise Bad(f"{f} is not the file SHA256SUMS.txt names")
        checked.append(f)
    if complete:
        for n in sorted(os.listdir(dist)):
            if n not in sums and n not in SIGNING_FILES:
                raise Bad(f"{n} is on the release but not in SHA256SUMS.txt")
    return checked


def show_programs(dist):
    """What the manifest in DIST will make every wallet install, for g to compare before signing."""
    man = os.path.join(dist, MANIFEST)
    if not os.path.exists(man):
        return
    try:
        m = json.load(open(man))
    except ValueError:
        raise Bad(f"{MANIFEST} is not JSON")
    pkgs = m.get("packages") if isinstance(m, dict) else None
    if not isinstance(pkgs, dict) or not all(isinstance(p, dict) for p in pkgs.values()):
        raise Bad(f"{MANIFEST} has no list of packages")
    print("The programs every wallet will install. Compare each SHA-256 with the draft release's notes,")
    print("read on ANOTHER device (your phone), before you sign:")
    for k, p in sorted(pkgs.items()):
        fp = os.path.join(dist, str(p.get("file", "")))
        here = ""
        if os.path.isfile(fp):
            if sha256(open(fp, "rb").read()) != p.get("sha256"):
                raise Bad(f"{k} in this folder is not the program the manifest names")
            here = "  (the file in this folder matches)"
        print(f"  {p.get('sha256')}  {k}{here}")


def cmd_manifest(a):
    """manifest.json (the format of wallet/wallet/installer/release_sign.py) and SHA256SUMS.txt for a release
    of the Rust wallet: the bare programs wallets update from, and every goosecoin-wallet* file in DIR."""
    version(a.version)
    tag = a.tag or f"goosecoin-wallet-{a.version}"
    pkgs = {}
    for name in PACKAGES:
        p = os.path.join(a.dist, name)
        if os.path.exists(p):
            pkgs[name] = {"file": name, "size": os.path.getsize(p), "sha256": sha256(open(p, "rb").read()),
                          "url": f"{RELEASES_URL}{tag}/{name}"}
    if not pkgs:
        raise Bad(f"none of {', '.join(PACKAGES)} is in {a.dist}")
    man = {"version": a.version, "tag": tag, "published": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "packages": pkgs, "chains": {}}
    with open(os.path.join(a.dist, MANIFEST), "wb") as f:
        f.write(json.dumps(man, indent=1, sort_keys=True).encode())
    files = sorted(n for n in os.listdir(a.dist)
                   if n.startswith("goosecoin-wallet") and n != MANIFEST and not n.endswith((".sig", ".log")))
    with open(os.path.join(a.dist, "SHA256SUMS.txt"), "w", newline="\n") as f:
        f.write("".join(f"{sha256(open(os.path.join(a.dist, n), 'rb').read())}  {n}\n" for n in files))
    print(f"Wrote {MANIFEST} ({', '.join(pkgs)}) and SHA256SUMS.txt ({len(files)} files) for {a.version} / {tag}.")


def cmd_prepare(a):
    entries, lines, key = read_log(a.log, a.root)
    e = {"log": LOG_NAME, "n": len(lines), "prev": sha256(lines[-1].encode()) if lines else ZERO,
         "time": int(a.time if a.time is not None else time.time()), "kind": a.kind}
    if a.kind == "release":
        version(a.version)
        tag = a.tag or f"goosecoin-wallet-{a.version}"
        man = os.path.join(a.dist, MANIFEST)
        sums = os.path.join(a.dist, "SHA256SUMS.txt")
        m = json.load(open(man))
        if m.get("version") != a.version or m.get("tag") != tag:
            raise Bad(f"{man} is for {m.get('version')} / {m.get('tag')}, not {a.version} / {tag}")
        e.update(version=a.version, tag=tag, manifest_sha256=sha256(open(man, "rb").read()),
                 sums_sha256=sha256(open(sums, "rb").read()))
    elif a.kind == "withdraw":
        version(a.version)
        e.update(version=a.version, why=a.why or "")
    else:
        e.update(new_key=(a.new_key or "").lower(), why=a.why or "")
    body = entry_json(e)
    check_entry(body, len(lines), e["prev"], key)            # only the signature is left to make
    os.makedirs(a.dist, exist_ok=True)
    with open(os.path.join(a.dist, ENTRY_JSON), "w", newline="\n") as f:
        f.write(body)
    with open(os.path.join(a.dist, TO_SIGN), "wb") as f:
        f.write(DOMAIN + body.encode())
    print(f"Line {e['n']} of the release log ({a.kind}), to be signed by the key {fp(signer_of(body, key))}:\n\n  {body}\n")
    print("Sign it with `sign` (a key file on the offline PC) or, with a hardware key, sign the files the")
    print("`targets` command lists and give each signature to `attach` (node/docs/RELEASE-KEY.md).")


# what gets signed, by name: the file whose exact bytes are signed, and where its signature goes
def _targets(dist):
    t = {"entry": (TO_SIGN, None)}
    for name in (MANIFEST, "SHA256SUMS.txt"):
        if os.path.exists(os.path.join(dist, name)):
            t[name] = (name, name + ".sig")
    return t


def _store(a, what, sig_hex, key):
    target, sig_name = _targets(a.dist)[what]
    msg = open(os.path.join(a.dist, target), "rb").read()
    if what == "entry":
        key = signer_of(open(os.path.join(a.dist, ENTRY_JSON)).read(), key)
    if not verify_sig(key, msg, sig_hex):
        raise Bad(f"that signature of {target} is not by the release key in force ({fp(key)})")
    if sig_name:
        with open(os.path.join(a.dist, sig_name), "w", newline="\n") as f:
            f.write(sig_hex + "\n")
        print(f"OK: {sig_name} written.")
        return
    entries, lines, key = read_log(a.log, a.root)
    body = open(os.path.join(a.dist, ENTRY_JSON)).read()
    if DOMAIN + body.encode() != msg:
        raise Bad(f"{TO_SIGN} does not match {ENTRY_JSON}: run prepare again")
    line = f"{sig_hex} {body}"
    check_line(line, len(lines), sha256(lines[-1].encode()) if lines else ZERO, key)
    with open(os.path.join(a.dist, LINE_FILE), "w", newline="\n") as f:
        f.write(line + "\n")
    print(f"OK: {LINE_FILE} written (line {len(lines)}). Upload it with the release, or paste the line into the"
          " release-log workflow.")


def cmd_targets(a):
    _, _, key = read_log(a.log, a.root)
    show_programs(a.dist)
    print(f"The key in force: {fp(key)}. Sign each file's exact bytes (pure ML-DSA-44, context "
          f"{CONTEXT.decode()!r}, no hashing first):")
    for what, (target, _) in _targets(a.dist).items():
        print(f"  {what:15} {os.path.join(a.dist, target)}")


def confirm(a):
    """A typed "yes" after g has read what is about to be signed (--yes only for tests and scripts)."""
    if a.yes:
        return
    try:
        answer = input("Type yes to sign: ")
    except EOFError:
        answer = ""
    if answer.strip() != "yes":
        raise Bad("nothing was signed")


def cmd_sign(a):
    """Signs everything in DIR that this key file is the signer of: only on the offline PC."""
    _, _, key = read_log(a.log, a.root)
    seed = read_seed(a.key_file)
    mine = mldsa44.public_key(seed).hex()
    body = open(os.path.join(a.dist, ENTRY_JSON)).read()
    todo = [(what, target) for what, (target, _) in _targets(a.dist).items()
            if (signer_of(body, key) if what == "entry" else key) == mine]
    if not todo:
        raise Bad(f"that key file is not the key that signs these (the release key in force is {fp(key)})")
    print(f"The release log line to sign:\n\n  {body}\n")
    show_programs(a.dist)
    confirm(a)
    for what, target in todo:
        rnd = bytes(32) if a.deterministic else None
        _store(a, what, mldsa44.sign(seed, open(os.path.join(a.dist, target), "rb").read(), CONTEXT, rnd).hex(), key)


def cmd_attach(a):
    """One signature made elsewhere (another signing device): hex text, or a file of the 2,420 raw bytes."""
    _, _, key = read_log(a.log, a.root)
    if a.sig_file:
        raw = open(a.sig_file, "rb").read()
        s = raw.hex() if len(raw) == SIG_HEX // 2 else raw.decode("ascii", "replace").strip().lower()
    else:
        s = (a.sig or "").strip().lower()
    if not HEXSIG.fullmatch(s):
        raise Bad("the signature is not an ML-DSA-44 signature (2,420 bytes, 4,840 hex digits)")
    if a.what not in _targets(a.dist):
        raise Bad(f"nothing called {a.what} to sign in {a.dist}")
    _store(a, a.what, s, key)


def read_seed(path):
    """A key file: one line of 64 hex digits, the 32-byte ML-DSA-44 key seed."""
    t = open(os.path.expanduser(path)).read().strip().lower()
    if not HEX64.fullmatch(t):
        raise Bad("the key file is not one line of 64 hex digits (a 32-byte key seed)")
    return bytes.fromhex(t)


def _outside_git(path):
    d = os.path.dirname(os.path.abspath(path))
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            raise Bad("refusing to write a private key inside a git repository")
        if os.path.dirname(d) == d:
            return
        d = os.path.dirname(d)


def cmd_keygen(a):
    """A new key file (32 random bytes, hex) for this user only, never over an existing file: only on the
    offline PC. Prints the public key, which is all that ever leaves that PC."""
    out = os.path.expanduser(a.out)
    _outside_git(out)
    seed = os.urandom(32)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(seed.hex() + "\n")
    print(f"Wrote {out}. Back it up on paper. Its public key ({fp(mldsa44.public_key(seed).hex())}):")
    print(mldsa44.public_key(seed).hex())


def cmd_pubkey(a):
    """The public key of a key file (to check it against the one built into the wallet)."""
    pk = mldsa44.public_key(read_seed(a.key_file)).hex()
    print(pk)
    print(f"(short name {fp(pk)}; the release key built in is {fp(ROOT_KEY)}, the recovery key {fp(RECOVERY_KEY)})",
          file=sys.stderr)


def cmd_verify(a):
    entries, lines, key = read_log(a.log, a.root)
    for e in entries:
        t = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(e["time"]))
        what = {"release": lambda: f"release {e['version']} ({e['tag']})",
                "withdraw": lambda: f"WITHDRAW {e['version']}: {e['why']}",
                "key": lambda: f"KEY moves to {e['new_key']}: {e['why']}"}.get(e["kind"], lambda: e["kind"])()
        print(f"{e['n']:>4}  {t}  {what}")
    head = sha256(lines[-1].encode()) if lines else ZERO
    print(f"OK: {len(lines)} line(s), every signature and link checked; head {head}; key now {fp(key)}")


def cmd_check(a):
    """A downloaded release, checked against the log: the line that names it, the key that signed that
    line, both signatures and every file. What the release-log workflow checks before appending."""
    entries, _, _ = read_log(a.log, a.root)
    man = os.path.join(a.dist, MANIFEST)
    tag = a.tag
    if not tag:
        try:
            tag = json.load(open(man)).get("tag")
        except (OSError, ValueError, AttributeError):
            raise Bad(f"give --tag, or put the release's {MANIFEST} in {a.dist}")
    key, found = a.root, None
    for e in entries:
        if e["kind"] == "release" and e["tag"] == tag:
            found = (e, key)
        elif e["kind"] == "key":
            key = e["new_key"]
    if not found:
        raise Bad(f"{tag} is not in the release log: no wallet installs it")
    e, signer = found
    for x in entries:
        if x["kind"] == "withdraw" and x["version"] == e["version"]:
            raise Bad(f"{e['version']} was WITHDRAWN (line {x['n']}): {x['why']}")
    checked = check_release(a.dist, e, signer, complete=not a.partial)
    for f in checked:
        print(f"  ok  {f}")
    print(f"OK: {e['version']} ({tag}) is line {e['n']} of the release log, signed by {signer}; the manifest,"
          f" SHA256SUMS.txt, both signatures and {len(checked)} file(s) check.")


def cmd_append(a):
    entries, lines, key = read_log(a.log, a.root)
    new = open(a.line, "rb").read().decode("utf-8")
    if new.count("\n") != 1 or not new.endswith("\n"):
        raise Bad("the new entry must be exactly one line")
    line = new[:-1]
    e, _ = check_line(line, len(lines), sha256(lines[-1].encode()) if lines else ZERO, key)
    if e["kind"] == "release":
        v = version(e["version"])
        if any(x["kind"] == "release" and version(x["version"]) >= v for x in entries):
            raise Bad(f"version {e['version']} is not above the last release")
        if a.tag and e["tag"] != a.tag:
            raise Bad(f"the entry is for the tag {e['tag']}, this release is {a.tag}")
        if not a.dist:
            raise Bad("a release entry needs --dist: a folder with every file of the release itself")
        check_release(a.dist, e, key)
    with open(a.log, "a", newline="\n") as f:
        f.write(line + "\n")
    read_log(a.log, a.root)                               # the whole log once more, with the new line
    print(f"Appended line {e['n']} ({e['kind']}) to {a.log}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=ROOT_KEY, help="the key the first line must be signed by")
    ap.add_argument("--recovery", default=None, help="the key that signs key moves (empty: none yet)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare", help="write the next entry and the bytes to sign")
    p.add_argument("kind", choices=["release", "withdraw", "key"])
    p.add_argument("--version")
    p.add_argument("--tag")
    p.add_argument("--why")
    p.add_argument("--new-key")
    p.add_argument("--dist", required=True, help="folder with the manifest and SHA256SUMS.txt; the entry is written here")
    p.add_argument("--log", required=True, help="the current log (an empty or missing file for the first line)")
    p.add_argument("--time", type=int)
    p.set_defaults(fn=cmd_prepare)
    p = sub.add_parser("manifest", help="write the manifest and SHA256SUMS.txt for a release (no key)")
    p.add_argument("--version", required=True)
    p.add_argument("--tag")
    p.add_argument("--dist", required=True)
    p.set_defaults(fn=cmd_manifest)
    for name, fn in (("targets", cmd_targets), ("sign", cmd_sign), ("attach", cmd_attach)):
        p = sub.add_parser(name)
        p.add_argument("--dist", required=True)
        p.add_argument("--log", required=True, help="the current log: says which key is in force and where the line goes")
        if name == "sign":
            p.add_argument("--key-file", default="~/goosecoin-release-key.txt")
            p.add_argument("--yes", action="store_true", help="sign without the typed yes (tests only)")
            p.add_argument("--deterministic", action="store_true",
                           help="zero hedging randomness, the same signature every run (test vectors only)")
        if name == "attach":
            p.add_argument("what", help=f"entry, {MANIFEST} or SHA256SUMS.txt")
            p.add_argument("--sig")
            p.add_argument("--sig-file")
        p.set_defaults(fn=fn)
    p = sub.add_parser("keygen", help="make a new key file (offline PC only)")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_keygen)
    p = sub.add_parser("pubkey", help="print the public key of a key file")
    p.add_argument("--key-file", default="~/goosecoin-release-key.txt")
    p.set_defaults(fn=cmd_pubkey)
    p = sub.add_parser("verify")
    p.add_argument("log")
    p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("check", help="check a downloaded release (its files in --dist) against the log")
    p.add_argument("--dist", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--tag", help="the release's tag (default: the one its manifest names)")
    p.add_argument("--partial", action="store_true", help="skip listed files that are not in the folder")
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser("append")
    p.add_argument("log")
    p.add_argument("line")
    p.add_argument("--dist", help="a release line: the folder with every file of the release")
    p.add_argument("--tag")
    p.set_defaults(fn=cmd_append)
    a = ap.parse_args(argv)
    if a.recovery is not None:
        globals()["RECOVERY_KEY"] = a.recovery.lower()
    try:
        a.fn(a)
    except (Bad, OSError, ValueError) as x:
        sys.exit(f"REFUSED: {x}")


if __name__ == "__main__":
    main()
