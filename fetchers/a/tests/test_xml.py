import pytest

from fetchers.a import kxml


def users(*bodies):
    return ('<?xml version="1.0" encoding="utf-8"?>\n<users>\n' + "".join(bodies) + "</users>").encode()


def u(id_="<id>7</id>", name="<name>x</name>", team="", total="<total_credit>1.5</total_credit>", extra=""):
    return "<user>%s%s%s%s%s</user>\n" % (id_, name, team, total, extra)


def parse(*b):
    return kxml.parse_user_file(users(*b))


def test_plain():
    assert parse(u()) == {7: ("x", 0, 1500)}
    assert parse(u(team="<teamid>79</teamid>")) == {7: ("x", 79, 1500)}


def test_cdata_counts_comment_does_not():
    r = parse(u(name="<name>a<![CDATA[<b>&amp;]]>c<!-- gone -->d</name>"))
    assert r[7][0] == "a<b>&amp;cd"
    r = parse(u(id_="<id>1<!--x-->2</id>"))
    assert list(r) == [12]
    r = parse(u(id_="<id><![CDATA[7]]></id>"))
    assert list(r) == [7]


def test_entities_and_numbered_references():
    r = parse(u(name="<name>&amp;&lt;&gt;&quot;&apos;&#65;&#x42;</name>"))
    assert r[7][0] == "&<>\"'AB"
    # an entity that is not one of the five is not well-formed without a doctype
    with pytest.raises(kxml.Unusable):
        parse(u(name="<name>&nbsp;</name>"))
    # a numbered reference to a digit is decoded: &#55; is "7"
    assert list(parse(u(id_="<id>&#55;</id>"))) == [7]


def test_doctype_refused():
    data = b'<?xml version="1.0"?>\n<!DOCTYPE users [<!ENTITY e "x">]>\n<users></users>'
    with pytest.raises(kxml.Unusable):
        kxml.parse_user_file(data)
    data = b'<!DOCTYPE users>\n<users></users>'
    with pytest.raises(kxml.Unusable):
        kxml.parse_user_file(data)
    # the word inside a comment or text is no declaration
    assert kxml.parse_user_file(b"<users><!-- <!DOCTYPE x> --></users>") == {}


def test_not_well_formed():
    for bad in (b"<users><user></users>", b"", b"<users></users><x/>", b"not xml", b"<users>&#0;</users>"):
        with pytest.raises(kxml.Unusable):
            kxml.parse_user_file(bad)


def test_two_id_children():
    # two id children that both read: no ID, the element is ignored
    assert parse(u(id_="<id>7</id><id>8</id>")) == {}
    assert parse(u(id_="<id>7</id><id>7</id>")) == {}
    # RESULTS.md F1: exactly one id child; one readable id next to one that is not gives no ID
    assert parse(u(id_="<id>7</id><id>abc</id>")) == {}


def test_id_forms():
    assert list(parse(u(id_="<id>007</id>"))) == [7]
    assert parse(u(id_="<id> 7</id>")) == {}
    assert parse(u(id_="<id>7 </id>")) == {}
    assert parse(u(id_="<id>+7</id>")) == {}
    assert parse(u(id_="<id>0</id>")) == {}
    assert parse(u(id_="<id>00</id>")) == {}
    assert parse(u(id_="<id></id>")) == {}
    assert parse(u(id_="<id>4294967296</id>")) == {}
    assert list(parse(u(id_="<id>4294967295</id>"))) == [4294967295]
    assert list(parse(u(id_="<id>0000000000000000000000000000000007</id>"))) == [7]
    assert parse(u(id_="<id>٧</id>")) == {}        # an Arabic digit is not an ASCII digit
    assert parse(u(id_="<id>7<b/></id>")) == {}          # an element inside: no text
    assert parse(u(id_="<id>7<?pi x?></id>")) == {}      # a processing instruction inside: no text


def test_duplicates():
    assert parse(u(), u()) == {}
    assert parse(u(), u(id_="<id>007</id>")) == {}                 # 007 and 7 are the same ID
    r = parse(u(), u(id_="<id>8</id>"), u(id_="<id>007</id>"))
    assert list(r) == [8]
    # an element without an ID does not count as a duplicate
    assert list(parse(u(), u(id_="<id>x</id>"))) == [7]


def test_name_rules():
    assert parse(u(name="")) == {}
    assert parse(u(name="<name>a</name><name>b</name>")) == {}
    assert parse(u(name="<name>a<i>b</i></name>")) == {}
    assert parse(u(name="<name/>")) == {7: ("", 0, 1500)}


def test_team_rules():
    assert parse(u(team="<teamid>1</teamid><teamid>2</teamid>")) == {}
    assert parse(u(team="<teamid>x</teamid>")) == {}
    assert parse(u(team="<teamid></teamid>")) == {}
    assert parse(u(team="<teamid>4294967296</teamid>")) == {}
    assert parse(u(team="<teamid>-1</teamid>")) == {}
    assert parse(u(team="<teamid>007</teamid>"))[7][1] == 7
    assert parse(u(team="<teamid>4294967295</teamid>"))[7][1] == 4294967295


def test_total_credit_decimal_reading():
    f = kxml.read_milli
    assert f("100.0004") == 100000 and f("100.0009") == 100000
    assert f("100.0") == 100000 and f("100.") == 100000 and f("100") == 100000
    assert f("0.5") == 500 and f("0.05") == 50 and f("0.0000001") == 0
    assert f("694303906.945929") == 694303906945
    assert f("007.1") == 7100
    assert f(".5") is None and f("") is None and f("-1") is None and f("1e3") is None
    assert f("+1") is None and f("1.2.3") is None and f(" 1") is None and f("1 ") is None and f("1,5") is None
    assert f("9223372036854775.807") == 2**63 - 1
    assert f("9223372036854775.808") is None
    assert f("9" * 40) is None
    assert f("9223372036854775.8079999") == 2**63 - 1       # the rest after three digits is dropped, not rounded
    assert f("0" * 5000 + "1") == 1000                       # long runs of leading zeros are fine


def test_total_credit_in_file():
    assert parse(u(total="<total_credit>1.</total_credit>"))[7][2] == 1000
    assert parse(u(total="<total_credit>.5</total_credit>")) == {}
    assert parse(u(total="")) == {}
    assert parse(u(total="<total_credit>1</total_credit><total_credit>2</total_credit>")) == {}


def test_only_children_of_the_top_element():
    data = b"<users><x><user><id>7</id><name>a</name><total_credit>1</total_credit></user></x></users>"
    assert kxml.parse_user_file(data) == {}
    data = b"<top><user><id>7</id><name>a</name><total_credit>1</total_credit></user></top>"
    assert list(kxml.parse_user_file(data)) == [7]


def test_other_children_ignored_and_real_file():
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "..", "testnet", "data", "users-2026-11-30.xml")
    r = kxml.parse_user_file(open(path, "rb").read())
    assert len(r) > 100 and r[1][1:] == (1, 694303906945)


def test_update_time():
    assert kxml.parse_update_time(b"<tables><update_time>1796046304</update_time></tables>") == 1796046304
    with pytest.raises(kxml.Unusable):
        kxml.parse_update_time(b"<tables><update_time>x</update_time></tables>")
    with pytest.raises(kxml.Unusable):
        kxml.parse_update_time(b"<tables></tables>")
