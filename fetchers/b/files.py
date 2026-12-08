"""08 §9: code(addr), the two Kessler files, who is in the file."""
import base64
import hashlib
import re
from email.utils import parsedate_to_datetime

from . import xmlread

U32 = (1 << 32) - 1
I63 = (1 << 63) - 1
_DIGITS = re.compile(r"[0-9]+")
_CREDIT = re.compile(r"[0-9]+(?:\.[0-9]*)?")
_CODE_IN_NAME = re.compile(r"\[goose:[a-z2-7]{16}\]")


def code(addr):
    """goose: + the first 16 characters of the lowercase base32 (no padding) of
    SHA3-256(ASCII("goosecoin|sci-code|") || addr)."""
    d = hashlib.sha3_256(b"goosecoin|sci-code|" + bytes(addr)).digest()
    return "goose:" + base64.b32encode(d).decode("ascii").lower().rstrip("=")[:16]


def name_shows(name, addr):
    """A name shows code(addr) when it holds exactly one match of \\[goose:[a-z2-7]{16}\\] and that match is
    [ + code(addr) + ]."""
    m = [x.group(0) for x in _CODE_IN_NAME.finditer(name)]
    return len(m) == 1 and m[0] == "[" + code(addr) + "]"


def read_digits(text, limit):
    """ASCII digits only, at least one, nothing around them; the number they write, or None if the text is
    not that or the number is above `limit`."""
    if text is None or _DIGITS.fullmatch(text) is None:
        return None
    t = text.lstrip("0")
    if len(t) > 20:
        return None
    n = int(t) if t else 0
    return n if n <= limit else None


def read_milli(text):
    """total_credit as decimal text: the digits before the point, then the first three digits after it
    (missing ones are 0). Never a float. None if the text is not that form or is above 2^63 - 1 in
    thousandths."""
    if text is None or _CREDIT.fullmatch(text) is None:
        return None
    ip, _, fp = text.partition(".")
    ip = ip.lstrip("0")
    if len(ip) > 20:
        return None
    milli = int(ip or "0") * 1000 + int((fp[:3] + "000")[:3])
    return milli if milli <= I63 else None


def read_users(data):
    """The user file (bytes of the decompressed file). Returns {user_id: (name, team, milli)} for the users
    that are in the file. Raises XMLError for a file that is not usable."""
    root = xmlread.parse(data)
    by_id = {}
    for el in root.children:
        if el.name != "user":
            continue
        ids = [c for c in el.children if c.name == "id"]
        if len(ids) != 1:
            continue
        n = read_digits(ids[0].text(), U32)
        if n is None or n < 1:
            continue
        by_id.setdefault(n, []).append(el)
    out = {}
    for n, els in by_id.items():
        if len(els) != 1:
            continue
        el = els[0]
        names = [c for c in el.children if c.name == "name"]
        teams = [c for c in el.children if c.name == "teamid"]
        creds = [c for c in el.children if c.name == "total_credit"]
        if len(names) != 1 or len(teams) > 1 or len(creds) != 1:
            continue
        name = names[0].text()
        if name is None:
            continue
        team = 0
        if teams:
            team = read_digits(teams[0].text(), U32)
            if team is None:
                continue
        milli = read_milli(creds[0].text())
        if milli is None:
            continue
        out[n] = (name, team, milli)
    return out


def read_update_time(data):
    """tables.xml: the one update_time child of the top element, as a whole number. None if unusable."""
    try:
        root = xmlread.parse(data)
    except xmlread.XMLError:
        return None
    el = [c for c in root.children if c.name == "update_time"]
    if len(el) != 1:
        return None
    return read_digits(el[0].text(), (1 << 63) - 1)


def http_time(value):
    """A Last-Modified header as whole seconds, or None."""
    if not value:
        return None
    try:
        return int(parsedate_to_datetime(value).timestamp())
    except Exception:
        return None


def file_hash(raw):
    return hashlib.sha3_256(raw).digest()
