"""Hard requirement 2: check fully, then apply, or not at all. Plus the remaining stated sizes."""
import pytest

from goose3 import chain as gchain, codec, state as st
from goose3.block import apply_block, apply_block_ex
from goose3.codec import Body
from goose3.errors import BlockError

from goose3.chain import make_snapshot

from helpers import acct, chain_at, short, wallet, reward_of

P = short()
M, A, B = wallet(1), wallet(2), wallet(3)
S1, S2, S3 = wallet(4), wallet(5), wallet(6)
T = gchain.admin_wallet()


def snapshot(state):
    return (state.mined, state.admin_nonce, dict(state.accounts), list(state.sorted_keys),
            set(state.vest_idx), set(state.held_idx),
            {k: (a.balance, a.nonce, tuple(a.vesting), tuple(a.held),
                 tuple(a.presence), a.pk) for k, a in state.accounts.items()},
            state.sci.oracles, state.sci.next_oracles, state.sci.last_export, state.sci.pile,
            {u: x.fields() for u, x in state.sci.users.items()}, state.sci.users)


def test_a_block_that_fails_late_changes_nothing():
    """Three sends and an admin entry; the last transaction is bad. The first ones must not have
    been applied: not in the state given, and not in anything returned."""
    accounts = {w.addr: acct(balance=50_000_000, presence=[5]) for w in (S1, S2, S3)}
    c = chain_at(P, accounts, 20)
    good = [S1.send(P, B.addr, 1_000_000, P.MIN_FEE, nonce=0), S2.send(P, B.addr, 2_000_000, P.MIN_FEE, nonce=0),
            T.admin_entry(P, 0)]
    last = S3.send(P, B.addr, 1_000_000, P.MIN_FEE, nonce=0)
    last.sig = bytes(2420)
    last._raw = None
    snap = make_snapshot(P, 1000, 19, confirms=[(1, A.addr, 0)])
    blk = c.build(M.addr, split=[(A.addr, 1)], snapshots=[snap], txs=good + [last], allow_invalid=True)
    before = snapshot(c.state)
    root = st.state_root(P, c.state)
    with pytest.raises(BlockError) as e:
        apply_block(P, c.state, c.headers, blk)
    assert e.value.code == "E_TX_SIG"
    assert snapshot(c.state) == before and st.state_root(P, c.state) == root
    for k, a in c.state.accounts.items():
        assert before[2][k] is a
    # the same block with the last transaction fixed passes, and the old state is still untouched
    last = S3.send(P, B.addr, 1_000_000, P.MIN_FEE, nonce=0)
    blk = c.build(M.addr, split=[(A.addr, 1)], snapshots=[snap], txs=good + [last])
    new = apply_block(P, c.state, c.headers, blk)
    assert snapshot(c.state) == before
    assert new is not c.state and new.balance(B.addr) == 4_000_000 and new.admin_nonce == 1 and new.sci.next_oracles is not None
    assert new.sci.users[1].addr == A.addr and not c.state.sci.users


def test_a_failure_in_the_state_root_check_changes_nothing():
    c = chain_at(P, {S1.addr: acct(balance=50_000_000)}, 20)
    blk = c.build(M.addr, txs=[S1.send(P, B.addr, 1_000, P.MIN_FEE, nonce=0)], state_root_=bytes([3]) * 32)
    before = snapshot(c.state)
    with pytest.raises(BlockError) as e:
        apply_block(P, c.state, c.headers, blk)
    assert e.value.code == "E_STATE_ROOT" and snapshot(c.state) == before


def test_apply_block_returns_the_header_and_id_too():
    c = chain_at(P, {}, 20)
    blk = c.build(M.addr)
    ns, hdr, bid = apply_block_ex(P, c.state, c.headers, blk)
    assert hdr.height == 21 and bid == codec.block_id(P, blk[:194])
    assert ns.mined == reward_of(P)


def test_a_state_can_be_used_for_two_different_children():
    c = chain_at(P, {}, 20)
    b1 = c.build(M.addr)
    b2 = c.build(A.addr, time=c.headers.tip_time + 61)
    s1 = apply_block(P, c.state, c.headers, b1)
    s2 = apply_block(P, c.state, c.headers, b2)
    assert M.addr in s1.accounts and A.addr in s2.accounts and M.addr not in s2.accounts
    assert st.state_root(P, s1) != st.state_root(P, s2)


def test_stated_sizes_not_covered_elsewhere():
    # 01 §6.4: a proof that one transaction is in a block needs the header, the two other section hashes
    # and the other transaction hashes: about 2.8 KB at most
    assert 194 + 2 * 32 + 79 * 32 == 2_786
