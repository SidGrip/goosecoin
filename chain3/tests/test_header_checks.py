import pytest

from goose3 import codec, validity
from goose3.chain import mine
from goose3.codec import Header
from goose3.difficulty import HeaderChain
from goose3.errors import BlockError, UnknownParent, INVALID_HEADER, NOT_A_BLOCK
from goose3.params import POOL, params_for_test

P = params_for_test(START_TARGET=(1 << 256) - 1 >> 8)           # about 256 tries per block
CH = HeaderChain.synthetic(P, 40)


def good_header(**kw):
    d = dict(version=1, height=CH.tip_height + 1, prev=CH.tip_id, time=CH.tip_time + 60,
             target=CH.next_target().to_bytes(32, "big"), miner=bytes([7]) * 32,
             body_root=bytes(32), state_root=bytes(32))
    d.update(kw)
    h = Header(**d)
    t = h.target_int
    return mine(P, h) if 1 <= t <= (1 << 250) else h        # an impossible target cannot be mined


def code(hdr_bytes, parent=CH, **kw):
    with pytest.raises(BlockError) as e:
        validity.check_header(P, hdr_bytes, parent, **kw)
    assert e.value.outcome == (NOT_A_BLOCK if e.value.code == "E_SIZE" else INVALID_HEADER)
    return e.value.code


def test_a_good_header_passes():
    h = good_header()
    hdr, bid, hb = validity.check_header(P, h.encode() + b"anything", CH)
    assert hdr == h and bid == codec.block_id(P, h.encode()) and hb == h.encode()


def test_each_header_code():
    assert code(good_header().encode()[:193]) == "E_SIZE"
    assert code(b"") == "E_SIZE"
    assert code(good_header(target=bytes(32)).encode()) == "E_TARGET"                       # be(target) = 0
    assert code(good_header(target=(P.POW_LIMIT + 1).to_bytes(32, "big")).encode()) == "E_TARGET"
    assert code(good_header(target=b"\xff" * 32).encode()) == "E_TARGET"
    for miner in (bytes(32), POOL, bytes(31) + b"\x02", bytes(31) + b"\xff"):
        assert code(good_header(miner=miner).encode()) == "E_MINER"
    assert code(good_header(height=CH.tip_height + 2).encode()) == "E_HEIGHT"
    assert code(good_header(height=CH.tip_height).encode()) == "E_HEIGHT"
    assert code(good_header(version=2).encode()) == "E_VERSION"
    assert code(good_header(version=0).encode()) == "E_VERSION"
    assert code(good_header(time=CH.tip_time).encode()) == "E_TIME"
    assert code(good_header(time=CH.tip_time - 5).encode()) == "E_TIME"
    assert code(good_header(target=(CH.next_target() - 1).to_bytes(32, "big")).encode()) == "E_TARGET"
    assert code(good_header(target=(CH.next_target() + 1).to_bytes(32, "big")).encode()) == "E_TARGET"
    assert code(good_header().encode(), parent_invalid=True) == "E_PARENT"
    # work not proven: take a header and spoil the nonce until the work check fails
    h = good_header()
    for n in range(1, 1000):
        bad = h.with_(nonce=h.nonce + n)
        if not validity.meets_target(validity.pow_hash(P, bad.encode()), bad.target):
            assert code(bad.encode()) == "E_POW"
            break
    else:
        pytest.fail("no failing nonce found")


def test_time_may_run_ahead_of_the_parent_by_any_amount():
    # ISSUES T1 / 02 §10: no rule limits how far time may run ahead
    h = good_header(time=CH.tip_time + 10**9)
    validity.check_header(P, h.encode(), CH)


def test_unknown_parent_is_a_status_not_a_reason_code():
    h = good_header(prev=bytes([9]) * 32)
    with pytest.raises(UnknownParent):
        validity.check_header(P, h.encode(), CH)


def test_the_written_order_two_faults_at_a_time():
    # the first failing check wins; lower numbers come first
    ok = dict(version=1, height=CH.tip_height + 1, prev=CH.tip_id, time=CH.tip_time + 60,
              target=CH.next_target().to_bytes(32, "big"), miner=bytes([7]) * 32,
              body_root=bytes(32), state_root=bytes(32))
    order = [
        ("E_TARGET", dict(target=bytes(32))),            # 2.2
        ("E_MINER", dict(miner=bytes(32))),               # 2.3
        ("E_HEIGHT", dict(height=5)),                     # 2.4
        ("E_VERSION", dict(version=9)),                   # 2.5
        ("E_TIME", dict(time=1)),                         # 2.6
        ("E_TARGET", dict(target=(CH.next_target() - 1).to_bytes(32, "big"))),   # 2.7
    ]
    for i in range(len(order)):
        for j in range(i + 1, len(order)):
            kw = dict(ok)
            kw.update(order[i][1])
            kw.update(order[j][1])
            if order[i][0] == "E_TARGET" and order[j][0] == "E_TARGET":
                continue
            h = Header(**kw)         # not mined: the proof of work is checked last
            assert code(h.encode()) == order[i][0], (order[i], order[j])
    # 2.1 before everything
    assert code(b"\x00" * 100) == "E_SIZE"
    # the work (3.1) is checked after 2.7: a spoiled target and no work reports E_TARGET
    h = Header(**dict(ok, target=(CH.next_target() - 1).to_bytes(32, "big")))
    assert code(h.encode()) == "E_TARGET"
    # a miner that is reserved and a parent that is unknown: 2.3 comes before the parent lookup
    h = Header(**dict(ok, miner=bytes(32), prev=bytes([9]) * 32))
    assert code(h.encode()) == "E_MINER"


def test_e_parent_is_reported_before_every_later_header_fault():
    """02 §2: the parent is looked up after 2.3; a bad parent hides 2.4 to 2.7 and the work check 3.1."""
    faults = [dict(height=5), dict(version=9), dict(time=1),
              dict(target=(CH.next_target() - 1).to_bytes(32, "big")),
              dict(height=5, version=9, time=1)]
    for kw in faults:
        base = dict(version=1, height=CH.tip_height + 1, prev=CH.tip_id, time=CH.tip_time + 60,
                    target=CH.next_target().to_bytes(32, "big"), miner=bytes([7]) * 32,
                    body_root=bytes(32), state_root=bytes(32))
        base.update(kw)
        assert code(Header(**base).encode(), parent_invalid=True) == "E_PARENT", kw
    # a spoiled nonce (no work) is hidden too
    h = good_header()
    for n in range(1, 1000):
        bad = h.with_(nonce=h.nonce + n)
        if not validity.meets_target(validity.pow_hash(P, bad.encode()), bad.target):
            assert code(bad.encode(), parent_invalid=True) == "E_PARENT"
            break
    # 2.2 and 2.3 come first
    assert code(good_header(target=bytes(32)).encode(), parent_invalid=True) == "E_TARGET"
    assert code(good_header(miner=bytes(32)).encode(), parent_invalid=True) == "E_MINER"
