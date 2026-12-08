"""01 §7.4, 06 §1, 03 §5 item 14: every oracle set is 2 of 3 keys, from the first block. The admin key chooses the
three keys, never k or the count. Mirrors node/crates/goose-rules/tests/oracle_two_of_three.rs."""
import pytest

from goose3 import chain as gchain, codec, crypto, invariants
from goose3.chain import make_snapshot, oracle_keys
from goose3.codec import Body, OracleSet
from goose3.errors import BlockError, CodecError, ParamError
from goose3.params import ORACLE_COUNT, ORACLE_SET_K, public_oracle_keys
from goose3.state import State

from helpers import chain_at, sci_of, short, wallet

P = short()
M = wallet(1)
T = gchain.admin_wallet()
PKS = tuple(pk for pk, _ in public_oracle_keys())
FOUR = PKS + (bytes([0xFF]) * 1312,)


def new_pairs():
    """(pk, sk) of the wallet secrets 7, 8 and 9, in the order of their public keys."""
    return sorted(crypto.wallet_keys(bytes(31) + bytes([b])) for b in (7, 8, 9))


def code_of(c, **kw):
    with pytest.raises(BlockError) as e:
        c.build(M.addr, **kw)
    return e.value.code


def test_the_constants():
    assert (ORACLE_SET_K, ORACLE_COUNT) == (2, 3)


@pytest.mark.parametrize("k, keys", [(1, PKS), (3, PKS), (0, PKS), (2, PKS[:2]), (1, PKS[:1]), (1, PKS[:2]),
                                     (2, FOUR), (3, FOUR), (2, ())])
def test_launch_parameters_must_be_two_of_three(k, keys):
    short(ORACLE_K=2, ORACLE_KEYS=PKS)
    with pytest.raises(ParamError):
        short(ORACLE_K=k, ORACLE_KEYS=keys)


@pytest.mark.parametrize("m, ok", [(2, False), (0, False), (3, True), (8, True), (9, False)])
def test_max_oracles_is_at_least_three(m, ok):
    """06 §1: MAX_ORACLES is between 3 and 8. No other constraint reads MAX_ORACLES, so the values refused
    here are refused by this one alone, and the test names its message."""
    if ok:
        short(MAX_ORACLES=m)
    else:
        with pytest.raises(ParamError, match=r"^MAX_ORACLES must be between 3 and 8$"):
            short(MAX_ORACLES=m)


FILL = [bytes([0x10 + i]) * 1312 for i in range(4)]


@pytest.mark.parametrize("k, n", [(1, 3), (3, 3), (0, 3), (255, 3), (2, 1), (2, 2), (2, 4), (2, 0), (1, 1), (3, 4)])
def test_an_entry_that_is_not_two_of_three_breaks_a_content_rule(k, n):
    body = Body(txs=[OracleSet(0, k, FILL[:n], bytes(2420))])
    codec.check_content(P, Body(txs=[OracleSet(0, 2, FILL[:3], bytes(2420))]))
    raw = body.encode()
    codec.frame_body(P, 1, raw)                     # the layout is unchanged: the bytes frame
    with pytest.raises(CodecError):
        codec.decode_body(P, 1, raw)


@pytest.mark.parametrize("k, n", [(1, 3), (3, 3), (2, 2), (2, 4), (1, 1)])
def test_a_block_with_such_an_entry_signed_by_the_admin_key_is_e_canon(k, n):
    c = chain_at(P, {}, 20)
    keys = sorted(pk for pk, _ in new_pairs()) + [bytes([0xFF]) * 1312]
    assert code_of(c, txs=[T.oracle_set(P, 0, k, keys[:n])]) == "E_CANON"
    c.extend(M.addr, txs=[T.oracle_set(P, 0, 2, keys[:3])])           # the control


@pytest.mark.parametrize("k, keys", [(1, PKS), (3, PKS), (2, PKS[:2]), (1, PKS[:1]), (2, FOUR)])
def test_a_state_whose_oracle_set_is_not_two_of_three_breaks_item_14(k, keys):
    invariants.check_state(P, State.from_accounts({}, sci=sci_of(P, oracles=(2, PKS))), 0)
    invariants.check_state(P, State.from_accounts({}, sci=sci_of(P, next_oracles=(2, PKS, 5))), 0)
    with pytest.raises(invariants.InvariantError, match="invariant 14"):
        invariants.check_state(P, State.from_accounts({}, sci=sci_of(P, oracles=(k, keys))), 0)
    with pytest.raises(invariants.InvariantError, match="invariant 14"):
        invariants.check_state(P, State.from_accounts({}, sci=sci_of(P, next_oracles=(k, keys, 5))), 0)


def test_a_two_of_three_key_swap_works_end_to_end():
    c = chain_at(P, {}, 20)
    old = oracle_keys(P)
    new = new_pairs()
    c.extend(M.addr, txs=[T.oracle_set(P, 0, 2, [pk for pk, _ in new])])
    start = 21 + P.ORACLE_DELAY_BLOCKS
    assert c.state.sci.next_oracles == (2, tuple(pk for pk, _ in new), start)

    def snap(keys, signers):
        return make_snapshot(P, c.headers.tip_time + P.BLOCK_TIME, c.height, signers=signers, keys=keys)
    while c.height < start - 2:
        c.extend(M.addr)
    # the block before the start: the old set signs, the new one does not yet
    assert code_of(c, snapshots=[snap(new, (0, 1))]) == "E_SNAP_SIG"
    c.extend(M.addr, snapshots=[snap(old, (0, 2))])
    # the start: any 2 of the 3 new keys, and not the old ones
    assert c.height + 1 == start
    assert code_of(c, snapshots=[snap(old, (0, 1))]) == "E_SNAP_SIG"
    assert code_of(c, snapshots=[snap(new, (2,))]) == "E_SNAP_SIGNERS"
    c.build(M.addr, snapshots=[snap(new, (0, 1))])
    c.extend(M.addr, snapshots=[snap(new, (1, 2))])
    assert c.state.sci.oracles == (2, tuple(pk for pk, _ in new)) and c.state.sci.next_oracles is None
    invariants.check_state(P, c.state, c.height, conservation=False)
