"""02 §5.3, §5.4 and §6.3 to §6.7: sends and oracle set entries (02 §5.5 and §6.5 are not used)."""
import hashlib

from . import nets as N
from .fmt import hx
from .scn import Scn, forge, reseal
from goose3 import codec, crypto
from goose3.chain import Wallet, make_body
from goose3.codec import Body, OracleSet, Send
from goose3.hashing import address_of
from goose3.params import BURN, POOL, VAULT


def flip(b, i, bit=0):
    return b[:i] + bytes([b[i] ^ (1 << bit)]) + b[i + 1:]


def gen(w, ctx, nets):
    S = Scn(w, nets["deep"], "deep-tx")
    S.note = "valid blocks on the deep network"
    p = S.p
    MF = p.MIN_FEE
    W = S.W
    T = S.T
    accn = lambda i: S.state.get(W[i].addr).nonce                       # noqa: E731

    def snd(i, to, amount, fee=MF, nonce=None, sign=True):
        return W[i].send(p, to, amount, fee, nonce=accn(i) if nonce is None else nonce, sign=sign)

    def blk(*txs, **kw):
        return S.build(txs=list(txs), **kw)

    def raw_tx(tx, **fields):
        """A copy of a tx with fields changed and the old signature kept."""
        if isinstance(tx, Send):
            d = dict(sender=tx.sender, to=tx.to, amount=tx.amount, fee=tx.fee, nonce=tx.nonce, pk=tx.pk, sig=tx.sig)
            d.update(fields)
            return Send(**d)
        raise TypeError

    def resign(tx, key_sk=None, ctx_=None, chain_id=None):
        sk = key_sk
        tx.sig = crypto.sign(sk, (chain_id or p.CHAIN_ID) + tx.core, ctx_ or p.CTX_TX)
        tx._raw = None
        return tx
    A = "tx"
    # ---- accepted sends
    a = S.case(A, "accept/first-send-with-key", blk(snd(5, W[6].addr, 1_000_000)), "02 §6.4: a send with nonce 0 carries its key", expect="accept")
    S.case(A, "accept/send-known-key", blk(snd(1, W[6].addr, 1_000_000)), "02 §6.4: nonce 2, the key is the one learned from the first send", expect="accept")
    S.case(A, "accept/send-to-pool", blk(snd(5, POOL, 1_000_000)), "02 §5.4 c: POOL may be the target", expect="accept")
    S.case(A, "accept/send-to-burn", blk(snd(5, BURN, 1_000_000)), "02 §5.4 c: BURN may be the target", expect="accept")
    S.case(A, "accept/send-to-vault-refused", blk(snd(5, VAULT, 1_000_000)), "02 §5.4 c: VAULT is reserved and is not POOL or BURN", expect="E_TX_ADDR")
    S.case(A, "accept/two-sends-same-sender", blk(snd(5, W[6].addr, 1_000_000), snd(5, W[6].addr, 2_000_000, nonce=1)), "02 §6: the second send carries the next nonce", expect="accept")
    S.case(A, "accept/spend-what-was-just-received", blk(snd(5, W[9].addr, 5_000_000), W[9].send(p, W[6].addr, 1_000_000, MF, nonce=0)),
           "02 §6: coins received earlier in the block can be sent on", expect="accept")
    S.case(A, "accept/amount-equals-max-supply-fails-funds", blk(snd(5, W[6].addr, p.MAX_SUPPLY)), "02 §5.4 a allows amount = MAX_SUPPLY; the funds do not", expect="E_TX_FUNDS")
    # ---- E_TX_AMOUNT
    for label, amt, fee in (("zero", 0, MF), ("max-supply-plus-1", p.MAX_SUPPLY + 1, MF), ("u64-max", 2**64 - 1, MF),
                            ("fee-max-supply-plus-1", 10, p.MAX_SUPPLY + 1), ("fee-u64-max", 10, 2**64 - 1), ("zero-and-fee-zero", 0, 0),
                            ("2-pow-63", 2**63, MF), ("max-supply-plus-1-fee-0", p.MAX_SUPPLY + 1, 0), ("fee-2-pow-63", 5, 2**63),
                            ("zero-amount-big-fee", 0, 10**9)):
        S.case(A, "E_TX_AMOUNT/" + label, blk(snd(5, W[6].addr, amt, fee)), "02 §5.4 a: 1 <= amount <= MAX_SUPPLY and fee <= MAX_SUPPLY", expect="E_TX_AMOUNT")
    S.case(A, "E_TX_AMOUNT/second-tx", blk(snd(5, W[6].addr, 1000), snd(5, W[6].addr, 0, nonce=1)), "02 §5.4 a on the second transaction", expect="E_TX_AMOUNT")
    S.case(A, "E_TX_AMOUNT/before-first-tx-funds", blk(snd(6, W[5].addr, 10**9), snd(5, W[6].addr, 0)), "02 §5.3: the stateless checks of every transaction come before any state check", expect="E_TX_AMOUNT")
    # ---- E_TX_FEE
    for label, fee in (("zero", 0), ("one", 1), ("min-minus-1", MF - 1), ("half", MF // 2), ("min-minus-2", MF - 2), ("two", 2), ("three", 3), ("quarter", MF // 4), ("min-minus-3", MF - 3), ("min-minus-100", MF - 100)):
        S.case(A, "E_TX_FEE/" + label, blk(snd(5, W[6].addr, 1000, fee)), "02 §5.4 b: fee >= MIN_FEE", expect="E_TX_FEE")
    S.case(A, "accept/fee-equals-min", blk(snd(5, W[6].addr, 1000, MF)), "02 §5.4 b: fee equal to MIN_FEE", expect="accept")
    S.case(A, "accept/fee-large", blk(snd(5, W[6].addr, 1000, 10**8)), "02 §5.4 b: a large fee", expect="accept")
    S.case(A, "E_TX_FEE/after-amount-ok", blk(snd(5, W[6].addr, 1000, MF - 1), snd(5, W[6].addr, 0, nonce=1)), "02 §5.4: the checks run in order of the transactions; a is checked before b for each", expect="E_TX_FEE")
    S.case(A, "E_TX_FEE/amount-before-fee", blk(snd(5, W[6].addr, 0, 0)), "02 §5.4: a (amount) is checked before b (fee)", expect="E_TX_AMOUNT")
    # ---- E_TX_ADDR
    cases = [
        ("from-reserved-pool", Send(POOL, W[6].addr, 1000, MF, 1, None, bytes(2420))),
        ("from-reserved-burn", Send(BURN, W[6].addr, 1000, MF, 1, None, bytes(2420))),
        ("from-reserved-vault", Send(VAULT, W[6].addr, 1000, MF, 1, None, bytes(2420))),
        ("from-reserved-last", Send(bytes(31) + b"\xff", W[6].addr, 1000, MF, 1, None, bytes(2420))),
        ("to-vault", snd(5, VAULT, 1000)),
        ("to-reserved-3", snd(5, bytes(31) + b"\x03", 1000)),
        ("to-reserved-last", snd(5, bytes(31) + b"\xff", 1000)),
        ("from-equals-to", snd(5, W[5].addr, 1000)),
        ("from-equals-to-pool", Send(POOL, POOL, 1000, MF, 1, None, bytes(2420))),
    ]
    for label, tx in cases:
        S.case(A, "E_TX_ADDR/send-" + label, blk(tx), "02 §5.4 c: from not reserved, to not reserved unless POOL or BURN, from != to", expect="E_TX_ADDR")
    S.case(A, "E_TX_ADDR/addr-before-key", blk(Send(W[5].addr, W[5].addr, 1000, MF, 0, W[6].pk, bytes(2420))), "02 §5.4: c (address) before d (key)", expect="E_TX_ADDR")
    # ---- E_TX_KEY
    other = W[6].pk
    for label, pk in (("other-wallet", other), ("zeros", bytes(1312)), ("ones", b"\xff" * 1312), ("bit-0", flip(W[5].pk, 0)),
                      ("last-bit", flip(W[5].pk, 1311, 7)), ("middle-bit", flip(W[5].pk, 600, 3)), ("shifted", W[5].pk[1:] + W[5].pk[:1]),
                      ("admin-key", T.pk), ("miner-key", W[0].pk), ("oracle-key", N.secret_key(2)[0])):
        tx = Send(W[5].addr, W[6].addr, 1000, MF, 0, pk, bytes(2420))
        S.case(A, "E_TX_KEY/" + label, blk(tx), "02 §5.4 d: with nonce 0 the key must hash to the sender address", expect="E_TX_KEY")
    # ---- E_TX_NONCE
    n5 = accn(5)
    for label, nonce, i in (("gap-1", 1, 5), ("gap-2", 2, 5), ("max", 2**64 - 1, 5), ("replay-1", 1, 1), ("replay-0-of-nonce-2", 0, 1),
                            ("ahead-1", 3, 1), ("ahead-2", 4, 1), ("nonce-5-account-with-4", 4, 7), ("nonce-5-account-with-6", 6, 7),
                            ("nonce-5-account-with-0", 0, 7), ("below-by-many", 1, 7)):
        tx = W[i].send(p, W[6].addr, 1000, MF, nonce=nonce)
        S.case(A, "E_TX_NONCE/" + label, blk(tx), "02 §6.4 a: the nonce equals the sender's nonce in the view", expect="E_TX_NONCE")
    S.case(A, "E_TX_NONCE/same-nonce-twice-in-block", blk(snd(5, W[6].addr, 1000), snd(5, W[6].addr, 2000, nonce=0)), "02 §6.4 a: the view moved on after the first", expect="E_TX_NONCE")
    S.case(A, "E_TX_NONCE/unknown-sender", blk(W[9].send(p, W[6].addr, 1000, MF, nonce=1)), "02 §6.4 a: an address that is not in the state has nonce 0", expect="E_TX_NONCE")
    # a key on nonce 0 only: a send with nonce>0 has no key field; the encoding itself says it
    # ---- E_TX_FUNDS
    for label, i, amt in (("balance-1", 6, 1), ("w4-over", 4, 20_000_000), ("unknown-sender", 9, 1000), ("w5-too-much", 5, 10**9 + 1), ("w5-all-no-fee", 5, 10**9),
                          ("w2-broke", 2, 100000), ("max-supply", 5, p.MAX_SUPPLY)):
        S.case(A, "E_TX_FUNDS/" + label, blk(snd(i, W[7].addr, amt) if i != 9 else W[9].send(p, W[7].addr, amt, MF, nonce=0)),
               "02 §6.4 b: balance >= amount + fee", expect="E_TX_FUNDS")
    # the exact limit: the whole balance less the fee
    for i in (0, 4, 5, 3):
        lo = S.state.get(W[i].addr).balance - MF
        if lo < 1:
            continue
        S.case(A, f"accept/exactly-enough-w{i}", blk(snd(i, W[7].addr, lo)), "02 §6.4 b: the balance is exactly amount + fee", expect="accept")
        S.case(A, f"E_TX_FUNDS/one-short-w{i}", blk(snd(i, W[7].addr, lo + 1)), "02 §6.4 b: one unit more than the balance covers", expect="E_TX_FUNDS")
    S.case(A, "E_TX_FUNDS/second-tx-spends-more-than-left", blk(snd(4, W[7].addr, 10_000_000), snd(4, W[7].addr, 10_000_000, nonce=1)), "02 §6.4 b: the view after the first send", expect="E_TX_FUNDS")
    # ---- E_TX_SIG
    good = snd(5, W[6].addr, 1000)
    for label, i, bit in (("first-byte", 0, 0), ("byte-31", 31, 3), ("middle", 1200, 5), ("last-byte", 2419, 7), ("byte-1", 1, 1)):
        tx = Send(good.sender, good.to, good.amount, good.fee, good.nonce, good.pk, flip(good.sig, i, bit))
        S.case(A, "E_TX_SIG/bit-" + label, blk(tx), "02 §6.4 c: one bit of the signature flipped", expect="E_TX_SIG")
    for label, mk in (
            ("amount-changed-after-signing", lambda: raw_tx(good, amount=1001)),
            ("fee-changed-after-signing", lambda: raw_tx(good, fee=MF + 1)),
            ("to-changed-after-signing", lambda: raw_tx(good, to=W[7].addr)),
            ("signed-by-another-wallet", lambda: resign(raw_tx(good), W[6].sk)),
            ("signed-with-admin-context", lambda: resign(raw_tx(good), W[5].sk, p.CTX_ADMIN)),
            ("signed-with-snap-context", lambda: resign(raw_tx(good), W[5].sk, p.CTX_SNAP)),
            ("signed-without-chain-id", lambda: _nochain(raw_tx(good), W[5].sk, p)),
            ("signed-for-another-chain", lambda: resign(raw_tx(good), W[5].sk, None, nets["deep-three-oracles"].p.CHAIN_ID)),
            ("zero-signature", lambda: Send(good.sender, good.to, good.amount, good.fee, good.nonce, good.pk, bytes(2420))),
            ("signature-of-other-nonce", lambda: raw_tx(snd(5, W[6].addr, 1000, nonce=1), nonce=0, pk=W[5].pk)),
            ("nonce-0-key-ok-signature-by-the-other-key", lambda: resign(raw_tx(good), W[0].sk))):
        S.case(A, "E_TX_SIG/" + label, blk(mk()), "02 §6.4 c: the signature does not verify under CTX_TX over CHAIN_ID || core", expect="E_TX_SIG")
    tx1 = snd(1, W[6].addr, 1000)
    S.case(A, "E_TX_SIG/known-key-bad-signature", blk(Send(tx1.sender, tx1.to, tx1.amount, tx1.fee, tx1.nonce, None, flip(tx1.sig, 7))),
           "02 §6.4 c: with nonce above 0 the key is the one the chain learned", expect="E_TX_SIG")
    S.case(A, "E_TX_SIG/known-key-signed-by-other-key", blk(resign(raw_tx(tx1), W[0].sk)), "02 §6.4 c: not the key on record", expect="E_TX_SIG")
    # order within a send: nonce, funds, signature
    S.case(A, "order/nonce-before-funds", blk(Send(W[6].addr, W[7].addr, 10**9, MF, 5, None, bytes(2420))), "02 §6.4: a (nonce) before b (funds)", expect="E_TX_NONCE")
    broke = Send(W[6].addr, W[7].addr, 10**9, MF, 0, W[6].pk, bytes(2420))
    S.case(A, "order/funds-before-signature", blk(broke), "02 §6.4: b (funds) before c (signature)", expect="E_TX_FUNDS")
    # ---- admin: nonce and signature (admin nonce is 3); the oracle set is the only admin entry
    keys3 = sorted(pk for pk, _ in N.oracle_set("public3")[1])
    for label, nn in (("zero", 0), ("one", 1), ("two", 2), ("four", 4), ("five", 5), ("max", 2**64 - 1)):
        S.case(A, "E_ADMIN_NONCE/oracle-set-" + label, blk(T.oracle_set(p, nn, 2, keys3)), "02 §6.7 a: n equals the admin nonce (3)", expect="E_ADMIN_NONCE")
    S.case(A, "E_ADMIN_NONCE/same-n-twice", blk(T.oracle_set(p, 3, 2, keys3), T.oracle_set(p, 3, 2, keys3)),
           "02 §6.7 a: one admin nonce for all entries in body order: the second needs 4", expect="E_ADMIN_NONCE")
    other3 = sorted(keys3[:2] + [N.secret_key(5)[0]])
    S.case(A, "accept/admin-entries-in-order", blk(T.oracle_set(p, 3, 2, keys3), T.oracle_set(p, 4, 2, other3), T.oracle_set(p, 5, 2, keys3)),
           "02 §6: three admin entries with nonces 3, 4, 5 in body order; 08 §5: the last one decides the waiting set", expect="accept")
    S.case(A, "accept/admin-and-send", blk(snd(5, W[6].addr, 1000), T.oracle_set(p, 3, 2, keys3)), "02 §6: admin entries and sends in one block", expect="accept")
    osg = T.oracle_set(p, 3, 2, keys3)
    for label, mk in (("bit-flip", lambda: OracleSet(3, 2, keys3, flip(osg.sig, 10))),
                      ("first-bit", lambda: OracleSet(3, 2, keys3, flip(osg.sig, 0, 0))),
                      ("last-bit", lambda: OracleSet(3, 2, keys3, flip(osg.sig, 2419, 7))),
                      ("keys-changed", lambda: OracleSet(3, 2, other3, osg.sig)),
                      ("signature-of-another-entry", lambda: OracleSet(3, 2, keys3, T.oracle_set(p, 3, 2, other3).sig)),
                      ("signed-by-an-oracle-key", lambda: _sign_admin(p, OracleSet(3, 2, keys3, bytes(2420)), N.secret_key(2)[1], p.CTX_ADMIN)),
                      ("zero", lambda: OracleSet(3, 2, keys3, bytes(2420))),
                      ("signed-by-a-wallet", lambda: _sign_admin(p, OracleSet(3, 2, keys3, bytes(2420)), W[0].sk, p.CTX_ADMIN)),
                      ("tx-context", lambda: _sign_admin(p, OracleSet(3, 2, keys3, bytes(2420)), T.sk, p.CTX_TX)),
                      ("other-chain", lambda: _sign_admin(p, OracleSet(3, 2, keys3, bytes(2420)), T.sk, p.CTX_ADMIN, nets["deep-three-oracles"].p.CHAIN_ID))):
        S.case(A, "E_ADMIN_SIG/oracle-set-" + label, blk(mk()), "02 §6.7 b: the signature does not verify under ADMIN_PK and CTX_ADMIN", expect="E_ADMIN_SIG")
    S.case(A, "order/admin-nonce-before-signature", blk(OracleSet(9, 2, keys3, bytes(2420))), "02 §6.7: a (nonce) before b (signature)", expect="E_ADMIN_NONCE")
    # ---- an oracle set is always 2 of 3 keys: the admin key chooses the keys, not k or the count (01 §7.4)
    ks = sorted(N.secret_key(x)[0] for x in (5, 6, 7, 8))
    S.case(A, "accept/oracle-set-swap-2-of-3", blk(T.oracle_set(p, 3, 2, ks[:3])), "01 §7.4: k = 2 of three new keys", expect="accept")
    for label, k, keys in (("k-1", 1, ks[:3]), ("k-3", 3, ks[:3]), ("k-0", 0, ks[:3]), ("k-255", 255, ks[:3]),
                           ("count-1", 2, ks[:1]), ("count-2", 2, ks[:2]), ("count-4", 2, ks), ("count-1-k-1", 1, ks[:1]),
                           ("count-2-k-1", 1, ks[:2]), ("count-4-k-3", 3, ks)):
        S.case(A, "E_CANON/oracle-set-" + label, blk(T.oracle_set(p, 3, k, keys)),
               "01 §7.4, 01 §8 rule 7: an oracle set has k = 2 and count = 3, whatever the admin key signs", expect="E_CANON")
    S.case(A, "E_CANON/oracle-set-k-1-after-a-good-one", blk(T.oracle_set(p, 3, 2, ks[:3]), T.oracle_set(p, 4, 1, ks[:3])),
           "01 §8 rule 7: the second entry of the block is 1 of 3", expect="E_CANON")
    S.finish()


def _nochain(tx, sk, p):
    tx.sig = crypto.sign(sk, tx.core, p.CTX_TX)
    tx._raw = None
    return tx


def _sign_admin(p, tx, sk, ctx, chain_id=None):
    tx.sig = crypto.sign(sk, (chain_id or p.CHAIN_ID) + tx.core, ctx)
    tx._raw = None
    return tx
