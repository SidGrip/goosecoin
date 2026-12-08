"""Block-level cases the code reviews found missing: a send at the edge of the balance, signatures
made under the wrong context or chain, and a vault tranche of the admin key's address."""
import pytest

from goose3 import chain as gchain, crypto, invariants, state as st
from goose3.codec import Body, OracleSet, Send
from goose3.errors import BlockError
from goose3.params import BURN, POOL, VAULT

from helpers import acct, chain_at, short, wallet, reward_of

P = short()
M, A, B = wallet(1), wallet(2), wallet(3)
T = gchain.admin_wallet()


def code_of(c, **kw):
    with pytest.raises(BlockError) as e:
        c.build(M.addr, **kw)
    return e.value.code


def test_a_send_of_the_whole_balance_passes_and_one_unit_more_fails():
    """03 §3.1 since 2026-12-01: E_TX_FUNDS unless balance >= amount + fee, however fresh the coins are."""
    h = 100
    s_ = wallet(30)
    base = {s_.addr: acct(balance=5_000_000)}
    c = chain_at(P, base, h - 1)
    tx = s_.send(P, A.addr, 5_000_000 - P.MIN_FEE + 1, P.MIN_FEE, nonce=0)
    assert code_of(c, txs=[tx]) == "E_TX_FUNDS"
    c = chain_at(P, base, h - 1)
    c.extend(M.addr, txs=[wallet(30).send(P, A.addr, 5_000_000 - P.MIN_FEE, P.MIN_FEE, nonce=0)])
    assert c.state.balance(s_.addr) == 0 and c.state.balance(BURN) == P.MIN_FEE * 3 // 10      # 30% of the fee is burned
    # coins earned in the block before are spent like any others
    c = chain_at(P, {}, h - 1)
    c.extend(s_.addr)
    got = c.state.balance(s_.addr)
    assert got == (reward_of(P) - reward_of(P) // 100) // 5 > P.MIN_FEE
    c.extend(M.addr, txs=[wallet(30).send(P, A.addr, got - P.MIN_FEE, P.MIN_FEE, nonce=0)])
    assert c.state.balance(s_.addr) == 0


def signed_send(s_, ctx, chain_id, amount=100_000):
    tx = Send(s_.addr, A.addr, amount, P.MIN_FEE, 0, s_.pk, bytes(crypto.SIG_BYTES))
    tx.sig = crypto.sign(s_.sk, chain_id + tx.core, ctx)
    tx._raw = None
    return tx


def signed_admin(n, ctx, chain_id):
    tx = OracleSet(n, 2, sorted(gchain.filler_keys(0)), bytes(crypto.SIG_BYTES))
    tx.sig = crypto.sign(T.sk, chain_id + tx.core, ctx)
    tx._raw = None
    return tx


def test_signatures_under_the_wrong_context_or_chain_are_refused():
    s_ = wallet(31)
    base = {s_.addr: acct(balance=5_000_000), A.addr: acct(balance=1)}
    other_chain = bytes([9]) * 32
    # the right context and chain are accepted (control)
    c = chain_at(P, base, 20)
    c.extend(M.addr, txs=[signed_send(s_, P.CTX_TX, P.CHAIN_ID)])
    # a send signed with the admin context
    assert code_of(chain_at(P, base, 20), txs=[signed_send(s_, P.CTX_ADMIN, P.CHAIN_ID)]) == "E_TX_SIG"
    # a send signed over a different chain
    assert code_of(chain_at(P, base, 20), txs=[signed_send(s_, P.CTX_TX, other_chain)]) == "E_TX_SIG"
    # an admin entry signed with the send context
    assert code_of(chain_at(P, base, 20), txs=[signed_admin(0, P.CTX_TX, P.CHAIN_ID)]) == "E_ADMIN_SIG"
    # an admin entry signed over a different chain
    assert code_of(chain_at(P, base, 20), txs=[signed_admin(0, P.CTX_ADMIN, other_chain)]) == "E_ADMIN_SIG"
    # and the control for the admin entry
    c = chain_at(P, base, 20)
    c.extend(M.addr, txs=[signed_admin(0, P.CTX_ADMIN, P.CHAIN_ID)])
    assert c.state.admin_nonce == 1 and c.state.sci.next_oracles[1] == tuple(sorted(gchain.filler_keys(0)))
    # the same text under another network's context does not verify either (06 §1: the context holds NET_ID)
    q = short(NET_ID="goosecoin-3-rehearsal", POW_ALGO=1)
    assert q.CTX_TX != P.CTX_TX and q.CTX_ADMIN != P.CTX_ADMIN


def test_the_admin_key_addresss_own_vault_tranche_drips_like_any_other():
    p = short(VAULT_DRIP_BLOCKS=20)
    t = T.addr
    gross, release = 10_000, 5
    c = chain_at(p, {t: acct(balance=50, held=[(gross, release)])}, release - 1, mined=50 + gross)
    start = 50
    for h in range(release, release + 20):
        c.extend(M.addr)
        invariants.check_state(p, c.state, h)
        paid = gross * min(20, h - release + 1) // 20
        assert c.state.balance(t) == start + paid, h
        assert bool(c.state.get(t).held) == (paid != gross)
    assert c.state.balance(t) == start + gross                # nothing lost, nothing counted twice
    assert st.state_root(p, c.state) == st.state_root_naive(p, c.state)
