import pytest

from fetchers.c.xmlread import XmlRefused, code_of, milli_of, read_users, shows_code, read_update_time


def doc(*users, head='<?xml version="1.0"?>\n'):
    return (head + "<users>" + "".join(users) + "</users>").encode()


def u(id="1", name="n", credit="1.5", team=None, extra=""):
    t = "" if team is None else "<teamid>%s</teamid>" % team
    return "<user><id>%s</id><name>%s</name><total_credit>%s</total_credit>%s%s</user>" % (id, name, credit, t, extra)


def test_plain():
    r = read_users(doc(u("7", "a", "12.3456", 5), u("8", "b", "3")))
    assert r[7].name == "a" and r[7].milli == 12345 and r[7].team == 5
    assert r[8].milli == 3000 and r[8].team == 0


def test_cdata_counts_as_text():
    r = read_users(doc("<user><id><![CDATA[12]]></id><name><![CDATA[<b>&x]]></name><total_credit>1</total_credit></user>"))
    assert r[12].name == "<b>&x"


def test_comments_do_not_count():
    r = read_users(doc("<user><id>1<!-- c -->2</id><name>a<!--x-->b</name><total_credit>1</total_credit></user>"))
    assert r[12].name == "ab"


def test_entities():
    r = read_users(doc(u("1", "&amp;&lt;&gt;&quot;&apos;&#65;&#x42;")))
    assert r[1].name == "&<>\"'AB"


def test_unknown_entity_refused():
    with pytest.raises(XmlRefused):
        read_users(doc(u("1", "&nbsp;")))


def test_doctype_refused():
    with pytest.raises(XmlRefused):
        read_users(doc(u("1"), head='<?xml version="1.0"?>\n<!DOCTYPE users [<!ENTITY a "b">]>\n'))
    with pytest.raises(XmlRefused):
        read_users(doc(u("1"), head="<!DOCTYPE users>"))


def test_not_well_formed():
    with pytest.raises(XmlRefused):
        read_users(b"<users><user></users>")


def test_two_id_children_ignored():
    r = read_users(doc("<user><id>1</id><id>2</id><name>a</name><total_credit>1</total_credit></user>", u("3")))
    assert list(r) == [3]


def test_leading_zeros_same_id_and_duplicates():
    r = read_users(doc(u("007"), u("8"), u("8"), u("9")))
    assert set(r) == {7, 9}
    r = read_users(doc(u("007"), u("7")))
    assert r == {}


def test_id_rules():
    r = read_users(doc(u(" 5"), u("5 "), u("+5"), u("0"), u("4294967296"), u("4294967295"), u("1e1"), u("٣")))
    assert set(r) == {4294967295}


def test_duplicate_without_valid_id_does_not_count():
    r = read_users(doc(u("4"), "<user><id>x</id><name>a</name></user>"))
    assert set(r) == {4}


def test_child_with_element_or_pi_has_no_text():
    assert read_users(doc("<user><id>1</id><name>a<b/>c</name><total_credit>1</total_credit></user>")) == {}
    assert read_users(doc("<user><id>1</id><name>a<?pi x?>c</name><total_credit>1</total_credit></user>")) == {}
    assert read_users(doc("<user><id>1<i/></id><name>a</name><total_credit>1</total_credit></user>")) == {}
    # a PI directly in the user element is not inside a child
    assert 1 in read_users(doc("<user><?pi x?><id>1</id><name>a</name><total_credit>1</total_credit></user>"))


def test_name_rules():
    assert read_users(doc("<user><id>1</id><total_credit>1</total_credit></user>")) == {}
    assert read_users(doc("<user><id>1</id><name>a</name><name>b</name><total_credit>1</total_credit></user>")) == {}
    r = read_users(doc("<user><id>1</id><name></name><total_credit>1</total_credit></user>"))
    assert r[1].name == ""


def test_team_rules():
    assert read_users(doc(u("1", team="12x"))) == {}
    assert read_users(doc(u("1", team="-1"))) == {}
    assert read_users(doc(u("1", team="4294967296"))) == {}
    assert read_users(doc(u("1", team="")))== {}
    assert read_users(doc(u("1", team="007")))[1].team == 7
    assert read_users(doc(u("1", team="4294967295")))[1].team == 4294967295
    assert read_users(doc(u("1", extra="<teamid>1</teamid>", team=2))) == {}
    assert read_users(doc(u("1")))[1].team == 0


@pytest.mark.parametrize("text,milli", [
    ("1", 1000), ("1.", 1000), ("1.5", 1500), ("100.0004", 100000), ("100.0009", 100000), ("0.123456", 123),
    ("00012.3", 12300), ("9223372036854775.807", (1 << 63) - 1), ("0", 0), ("0.000001", 0),
])
def test_milli_ok(text, milli):
    assert milli_of(text) == milli


@pytest.mark.parametrize("text", ["", ".5", "-1", "+1", "1e3", "1.5.2", " 1", "1 ", "1,5", "9223372036854775.808",
                                  "99999999999999999999", "1\n"])
def test_milli_bad(text):
    assert milli_of(text) is None


def test_credit_rules_in_file():
    assert read_users(doc(u("1", credit="1e3"))) == {}
    assert read_users(doc(u("1", credit=".5"))) == {}
    assert read_users(doc("<user><id>1</id><name>a</name></user>")) == {}
    assert read_users(doc(u("1", extra="<total_credit>1</total_credit>"))) == {}
    r = read_users(doc(u("1", credit="1.9999")))
    assert r[1].milli == 1999        # no rounding


def test_code():
    addr = bytes(range(32))
    c = code_of(addr)
    assert c.startswith("goose:") and len(c) == 22 and c == c.lower()
    import base64, hashlib
    assert c[6:] == base64.b32encode(hashlib.sha3_256(b"goosecoin|sci-code|" + addr).digest()).decode().lower()[:16]
    assert shows_code("x [%s] y" % c, addr)
    assert not shows_code("x %s y" % c, addr)
    assert not shows_code("[%s][%s]" % (c, c), addr)           # two matches, even the same code
    other = code_of(bytes(32))
    assert not shows_code("[%s][%s]" % (c, other), addr)
    assert not shows_code("[%s]" % c.upper(), addr)
    assert not shows_code("[goose:fan]", addr)
    assert shows_code("[goose:fan][%s]" % c, addr)               # not a code, changes nothing
    assert shows_code("[%s]" % c, addr)


def test_update_time():
    assert read_update_time(b"<tables><update_time>1796046304</update_time><x><update_time>1</update_time></x></tables>") == 1796046304
    with pytest.raises(XmlRefused):
        read_update_time(b"<tables><update_time>a</update_time></tables>")
    with pytest.raises(XmlRefused):
        read_update_time(b"<tables></tables>")
