"""N-O10: the views that judge entries and build templates start from the state the next block reads (S' of 01 §9)."""
import os
import sys

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))

from goose3.chain import Chain, admin_wallet
from goose3.params import params_for_test
from goose3.state import State
from vecgen import nets as N

from nodehelp import NOW, open_core


def _next_admin_nonce(state):
    return State.from_accounts(dict(state.accounts), mined=state.mined, admin_nonce=state.admin_nonce + 1, sci=state.sci)


def _setup(tmp_path):
    p = params_for_test(VERSION_SCHEDULE=((0, 1), (2, 2)), STATE_CHANGES=((2, _next_admin_nonce),), **N.SHORT)
    st = N.first_state(p, N.oracle_set("public3"), {bytes([0x61]) * 32: N.acc(5)}, (), 0)
    p = p.replace(FIRST_STATE=st)
    ch = Chain(p, st)
    core = open_core(tmp_path, p)
    b1 = ch.extend(bytes([0xAA]) * 32)
    assert core.offer_block("p", b1, NOW).status == "accepted" and core.tip.height == 1
    return p, ch, core


def test_N_O10_an_entry_that_is_right_only_in_the_state_after_the_change_is_taken_kept_and_put_in_the_template(tmp_path):
    p, ch, core = _setup(tmp_path)
    T = admin_wallet()
    bl = lambda n: T.admin_entry(p, n)
    assert core.tip.state.admin_nonce == 0
    r = core.offer_tx("x", bl(0).encode(), NOW)
    assert r.status == "rejected" and r.code == "E_ADMIN_NONCE"                    # right only in S
    assert core.offer_tx("x", bl(1).encode(), NOW).status == "accepted"           # right only in S'
    assert core.offer_tx("x", bl(2).encode(), NOW).status == "accepted"           # continues the sequence on S'
    assert core.offer_tx("x", bl(1).encode(), NOW).status in ("known", "accepted")
    # the template for the first block of the version holds both, and the block made from it is valid
    from goose3 import codec
    from goose3.chain import mine
    t = core.template(bytes([0xBB]) * 32, [], NOW)
    assert t.code is None
    body = codec.decode_body(p, 2, t[1])
    assert [x.n for x in body.txs] == [1, 2]
    hdr = mine(p, codec.decode_header(t[0] + bytes(8)))
    # a snapshot of the same state is judged by the library on S' as well; here the block itself
    assert core.offer_block("p", hdr.encode() + t[1], NOW).status == "accepted" and core.tip.height == 2
    assert core.waiting_txs() == []
    core.close()


def test_N_O10_the_entries_stay_through_the_judgment_after_a_new_tip(tmp_path):
    p, ch, core = _setup(tmp_path)
    T = admin_wallet()
    e1, e2 = (T.admin_entry(p, n) for n in (1, 2))
    for e in (e1, e2):
        assert core.offer_tx("x", e.encode(), NOW).status == "accepted"
    b2 = ch.extend(bytes([0xBB]) * 32, txs=[e1])                                   # the block holds the first
    assert core.offer_block("p", b2, NOW).status == "accepted" and core.tip.height == 2
    assert core.waiting_txs() == [e2.encode()]                                    # the second is judged again and stays
    core.close()


def test_N_O10_without_the_change_the_same_entries_are_judged_on_the_state_itself(tmp_path):
    p = params_for_test(VERSION_SCHEDULE=((0, 1), (2, 2)), **N.SHORT)
    st = N.first_state(p, N.oracle_set("public3"), {bytes([0x61]) * 32: N.acc(5)}, (), 0)
    p = p.replace(FIRST_STATE=st)
    ch = Chain(p, st)
    core = open_core(tmp_path, p)
    core.offer_block("p", ch.extend(bytes([0xAA]) * 32), NOW)
    T = admin_wallet()
    assert core.offer_tx("x", T.admin_entry(p, 1).encode(), NOW).code == "E_ADMIN_NONCE"
    assert core.offer_tx("x", T.admin_entry(p, 0).encode(), NOW).status == "accepted"
    core.close()
