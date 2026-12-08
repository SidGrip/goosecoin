import hashlib

from fetchers.b import files


def test_code_known_answer():
    addr = bytes(range(32))
    d = hashlib.sha3_256(b"goosecoin|sci-code|" + addr).digest()
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    bits = "".join(format(x, "08b") for x in d)
    expect = "".join(alphabet[int(bits[i:i + 5], 2)] for i in range(0, 80, 5))
    assert files.code(addr) == "goose:" + expect
    assert len(files.code(addr)) == 6 + 16


def test_name_shows():
    a = bytes(range(32))
    c = files.code(a)
    assert files.name_shows("hi [%s] there" % c, a)
    assert files.name_shows("[%s]" % c, a)
    assert not files.name_shows("%s" % c, a)                              # no brackets
    assert not files.name_shows("[%s] [%s]" % (c, c), a)                  # two matches, even the same
    other = files.code(bytes(range(1, 33)))
    assert not files.name_shows("[%s] [%s]" % (c, other), a)
    assert not files.name_shows("[%s]" % c.upper(), a)                    # no change of case
    assert not files.name_shows("[goose:fan]", a)
    assert files.name_shows("[goose:fan] [%s]" % c, a)                    # goose:fan is not a code
    assert not files.name_shows("[%s]" % other, a)
    assert not files.name_shows("[%sx]" % c, a)
