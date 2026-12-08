"""cases/offer.jsonl: one transaction or one snapshot offered alone (02 §9, last two paragraphs), judged by goose3.offer against
the state of a node whose tip is a block of a chain. Every code a single entry can end in, at least three vectors each, with the
twin on the other side where there is one; the height, the time and the entries that only a running view accepts."""
import hashlib

from . import nets as N
from .fmt import hx, n
from .scn import Scn
from . import ops
from . import cases_holes as H
from goose3 import codec, crypto
from goose3.chain import make_snapshot
from goose3.params import BURN, POOL, VAULT

PATH = "cases/offer.jsonl"
CODES = ("E_TX_AMOUNT", "E_TX_FEE", "E_TX_ADDR", "E_TX_KEY", "E_TX_NONCE", "E_TX_FUNDS", "E_TX_SIG", "E_ADMIN_NONCE", "E_ADMIN_SIG",
         "E_SNAP_ADDR", "E_SNAP_TIME", "E_SNAP_SIGNERS", "E_SNAP_CONFIRM", "E_SNAP_USER",
         "E_SNAP_SIG")


class Stub:
    """A store and a context for one chain that the generator holds in memory."""

    def __init__(self, S):
        self.S = S

    def at(self, net, chain, height):
        return self.S.states[height]

    def params(self, name):
        return self.S.p


class Offers:
    def __init__(self, w, S):
        self.w, self.S, self.stub = w, S, Stub(S)

    def one(self, what, label, raw, note, expect=None, at=None):
        S = self.S
        h = S.height if at is None else at
        st, hd = S.states[h]
        inp = {"net": S.net.name, "chain": S.name, "height": n(h), "tip": hx(hd.tip_id), "bytes": hx(raw)}
        out = ops._offer(self.stub, inp, self.stub, what)
        got = out["code"] if out["verdict"] == "reject" else out["verdict"]
        if expect is not None and got != expect:
            raise AssertionError(f"{S.name}/{label}: wanted {expect}, got {out}")
        self.w.add(PATH, {"id": f"offer_{what}/{S.name}/{label}", "op": "offer_" + what, "in": inp, "out": out, "note": note})
        return out


def flip(tx):
    tx.sig = tx.sig[:-1] + bytes([tx.sig[-1] ^ 1])
    tx._raw = None
    return tx


def gen(w, ctx, nets):
    deep(w, nets)
    heights(w, nets)
    snapshots_edges(w, nets)
    more(w, nets)


def deep(w, nets):
    S = Scn(w, nets["deep"], "offer-deep")
    S.note = "single entries offered on the deep network, on the first block"
    O = Offers(w, S)
    p, W, T = S.p, S.W, S.T
    tx_ = lambda label, tx, note, expect: O.one("tx", label, tx.encode() if hasattr(tx, "encode") else tx, note, expect)   # noqa: E731
    fee, to = p.MIN_FEE, bytes([0x77]) * 32
    nonce = lambda i: S.state.get(W[i].addr).nonce                            # noqa: E731
    # ---- accepted
    tx_("accept/send-first", W[5].send(p, to, 1000, fee, nonce=0), "02 §9: a send judged against the state: the first of a wallet with a balance", "accept")
    tx_("accept/send-with-nonce", W[7].send(p, to, 1000, fee, nonce=nonce(7)), "02 §9: a send with the next nonce of a wallet that has a key on record", "accept")
    tx_("accept/send-to-pool", W[5].send(p, POOL, 1000, fee, nonce=0), "02 §5.4 c: POOL may be a recipient", "accept")
    tx_("accept/send-to-burn", W[5].send(p, BURN, 1000, fee, nonce=0), "02 §5.4 c: BURN may be a recipient", "accept")
    # ---- E_TX_AMOUNT
    for lab, amt, f in (("amount-0", 0, fee), ("amount-above-max-supply", p.MAX_SUPPLY + 1, fee), ("fee-above-max-supply", 5, p.MAX_SUPPLY + 1),
                        ("amount-2-pow-63", 1 << 63, fee)):
        tx_("E_TX_AMOUNT/" + lab, W[5].send(p, to, amt, f, nonce=0), "02 §5.4 a: 1 <= amount <= MAX_SUPPLY and fee <= MAX_SUPPLY", "E_TX_AMOUNT")
    tx_("accept/amount-1", W[5].send(p, to, 1, fee, nonce=0), "02 §5.4 a: amount 1 (control)", "accept")
    # ---- E_TX_FEE
    for lab, f in (("fee-0", 0), ("fee-1", 1), ("fee-min-minus-1", fee - 1)):
        tx_("E_TX_FEE/" + lab, W[5].send(p, to, 1000, f, nonce=0), "02 §5.4 b: fee >= MIN_FEE", "E_TX_FEE")
    tx_("accept/fee-min", W[5].send(p, to, 1000, fee, nonce=0), "02 §5.4 b: fee = MIN_FEE (control)", "accept")
    # ---- E_TX_ADDR
    for lab, tx in (("to-reserved", W[5].send(p, bytes(31) + b"\x03", 1000, fee, nonce=0)),
                    ("to-vault", W[5].send(p, VAULT, 1000, fee, nonce=0)),
                    ("to-self", W[5].send(p, W[5].addr, 1000, fee, nonce=0)),
                    ("from-reserved", codec.Send(bytes(31) + b"\x05", to, 1000, fee, 0, W[5].pk, bytes(crypto.SIG_BYTES)))):
        tx_("E_TX_ADDR/" + lab, tx, "02 §5.4 c: neither address reserved (except POOL and BURN as `to`), from != to", "E_TX_ADDR")
    # ---- E_TX_KEY
    for lab, pk in (("pk-of-another-wallet", W[6].pk), ("pk-one-bit-flipped", W[5].pk[:7] + bytes([W[5].pk[7] ^ 1]) + W[5].pk[8:]),
                    ("pk-zeros", bytes(1312))):
        tx = W[5].send(p, to, 1000, fee, nonce=0)
        tx.pk = pk
        tx._raw = None
        tx_("E_TX_KEY/" + lab, tx, "02 §5.4 d: with nonce 0, A(pk) is `from`", "E_TX_KEY")
    # ---- E_TX_NONCE
    for lab, wi, nn in (("nonce-1-for-a-wallet-at-0", 5, 1), ("nonce-0-for-a-wallet-at-2", 1, 0), ("nonce-1-for-a-wallet-at-2", 1, 1),
                        ("nonce-6-for-a-wallet-at-5", 7, 6), ("nonce-4-for-a-wallet-at-5", 7, 4), ("nonce-from-an-absent-account", 9, 3)):
        tx_("E_TX_NONCE/" + lab, W[wi].send(p, to, 1000, fee, nonce=nn), "02 §6.4 a: nonce equals the sender's nonce", "E_TX_NONCE")
    tx_("accept/nonce-2-for-a-wallet-at-2", W[1].send(p, to, 1000, fee, nonce=2), "02 §6.4 a: the next nonce of a wallet at 2 (control)", "accept")
    # ---- E_TX_FUNDS
    for lab, wi, amt in (("one-coin-account", 6, 1), ("balance-minus-fee-plus-1", 5, 10 ** 9 - fee + 1), ("balance", 5, 10 ** 9),
                         ("absent-account", 9, 5)):
        nn = nonce(wi)
        tx_("E_TX_FUNDS/" + lab, W[wi].send(p, to, amt, fee, nonce=nn), "02 §6.4 b: balance >= amount + fee", "E_TX_FUNDS")
    tx_("accept/balance-minus-fee", W[5].send(p, to, 10 ** 9 - fee, fee, nonce=0), "02 §6.4 b: the whole balance less the fee", "accept")
    # ---- E_TX_SIG
    good = W[5].send(p, to, 1000, fee, nonce=0)
    tx_("E_TX_SIG/one-bit-flipped", flip(W[5].send(p, to, 1000, fee, nonce=0)), "02 §6.4 c: the signature verifies", "E_TX_SIG")
    other = W[5].send(p, to, 1000, fee, nonce=0)
    other.sig = crypto.sign(W[6].sk, p.CHAIN_ID + other.core, p.CTX_TX)
    other._raw = None
    tx_("E_TX_SIG/signed-by-another-wallet", other, "02 §6.4 c: a valid signature of another key", "E_TX_SIG")
    zero = W[5].send(p, to, 1000, fee, nonce=0)
    zero.sig = bytes(crypto.SIG_BYTES)
    zero._raw = None
    tx_("E_TX_SIG/zeros", zero, "02 §6.4 c: a signature of zero bytes", "E_TX_SIG")
    wrong_ctx = W[5].send(p, to, 1000, fee, nonce=0)
    wrong_ctx.sig = crypto.sign(W[5].sk, p.CHAIN_ID + wrong_ctx.core, p.CTX_ADMIN)
    wrong_ctx._raw = None
    tx_("E_TX_SIG/context-of-an-admin-entry", wrong_ctx, "02 §6.4 c: the signature is under CTX_TX", "E_TX_SIG")
    tx_("accept/properly-signed", good, "02 §6.4 c: a good signature (control)", "accept")
    # ---- E_ADMIN_NONCE (the admin nonce of the deep state is 3)
    ks = sorted(crypto.wallet_keys(bytes(31) + bytes([120 + i]))[0] for i in range(4))
    k3 = ks[:3]
    for lab, nn in (("n-0", 0), ("n-2", 2), ("n-4", 4), ("n-2-pow-63", 1 << 63)):
        tx_("E_ADMIN_NONCE/oracle-set-" + lab, T.oracle_set(p, nn, 2, k3), "02 §6.7 a: n equals the admin nonce (3)", "E_ADMIN_NONCE")
    tx_("accept/oracle-set-n-3", T.oracle_set(p, 3, 2, k3), "02 §6.7 a: n = 3 (control)", "accept")
    # ---- E_ADMIN_SIG
    tx_("E_ADMIN_SIG/oracle-set-flipped", flip(T.oracle_set(p, 3, 2, k3)), "02 §6.7 b", "E_ADMIN_SIG")
    tx_("E_ADMIN_SIG/oracle-set-signed-by-a-wallet", W[5].oracle_set(p, 3, 2, k3), "02 §6.7 b: signed by another key", "E_ADMIN_SIG")
    tx_("E_ADMIN_SIG/oracle-set-zero-signature", codec.OracleSet(3, 2, k3, bytes(2420)), "02 §6.7 b: a signature of zero bytes", "E_ADMIN_SIG")
    # ---- bytes that are not an entry
    snd = W[5].send(p, to, 1000, fee, nonce=0).encode()
    osr = T.oracle_set(p, 3, 2, k3).encode()
    for lab, raw in (("empty", b""), ("one-byte", b"\x01"), ("send-cut-by-1", snd[:-1]), ("send-plus-1", snd + b"\x00"), ("unknown-type-0x05", b"\x05" + bytes(200)),
                     ("unknown-type-0x00", bytes(100)), ("type-0x03-not-used", b"\x03" + bytes(3820)), ("type-0x02-not-used", b"\x02" + bytes(2464)),
                     ("oracle-set-cut", osr[:-1]), ("oracle-set-count-0", bytes([4]) + bytes(8) + bytes([1, 0]) + bytes(crypto.SIG_BYTES)),
                     ("two-sends-in-a-row", snd + snd)):
        O.one("tx", "not_an_entry/" + lab, raw, "02 §9, 01 §8: bytes that are not the one encoding of a transaction are no entry (not a reason code)", "not_an_entry")
    # ---- an oracle set entry that is not 2 of 3 keys, signed by the admin key
    for lab, k, keys in (("k-1", 1, k3), ("k-3", 3, k3), ("count-1", 2, ks[:1]), ("count-2", 2, ks[:2]), ("count-4", 2, ks)):
        O.one("tx", "not_an_entry/oracle-set-" + lab, T.oracle_set(p, 3, k, keys).encode(),
              "01 §7.4, 01 §8 rule 7: an oracle set is always k = 2 of count = 3 keys; a block refuses this one as E_CANON, offered alone it is no entry",
              "not_an_entry")
    # ---- a second send of one wallet needs the first: refused alone
    second = W[5].send(p, to, 1000, fee, nonce=1)
    O.one("tx", "E_TX_NONCE/second-send-of-a-wallet-alone", second.encode(),
          "02 §6.3, §9: a block accepts this send after the wallet's first send of the same block; offered alone it is judged against the state, where the nonce is still 0", "E_TX_NONCE")
    # ---- the snapshot codes, on the deep state with the 2-of-3 oracle set
    snaps_deep(O, S, nets)
    S.finish()


def snaps_deep(O, S, nets):
    p = S.p
    h = S.height + 1
    tm = S.chain.headers.tip_time
    W = S.W
    new = lambda i: bytes([0xC0 + i]) * 32          # noqa: E731
    sn = lambda confirms=(), entries=(), export=None, base=None, signers=None, keys=None: make_snapshot(   # noqa: E731
        p, tm if export is None else export, h - 1 if base is None else base, confirms, entries, signers, keys=S.keys if keys is None else keys)
    one = lambda lab, s, note, expect: O.one("snapshot", lab, s.encode(), note, expect)       # noqa: E731
    one("accept/new-user", sn([(7, new(1), 0)]), "02 §9, 08 §4: a snapshot offered alone, h = tip + 1", "accept")
    one("accept/empty", sn(), "08 §4: a snapshot with nothing in it", "accept")
    one("accept/entries", sn(entries=[(1, 123, 1)]), "08 §4.2 f: an entry for a user of the state", "accept")
    for lab, a in (("burn", BURN), ("pool", POOL)):
        one("E_SNAP_ADDR/" + lab, sn([(7, a, 0)]), "08 §4.1 (02 §5.7): no confirm names a reserved address", "E_SNAP_ADDR")
    for lab, kw in (("export-equal-last", dict(export=500)), ("export-below-last", dict(export=499)), ("export-after-tip-time", dict(export=tm + 1)),
                    ("base-equal-h", dict(base=h)), ("base-too-old", dict(base=h - p.SNAP_AGE_BLOCKS - 1))):
        one("E_SNAP_TIME/" + lab, sn(**kw), "08 §4.2 c: last_export < export_time <= the tip's time; h - SNAP_AGE_BLOCKS <= base_height < h", "E_SNAP_TIME")
    one("E_SNAP_SIGNERS/no-signers", make_snapshot(p, tm, h - 1, [], [], (), keys=S.keys), "08 §4.2 d: at least k bits of signers", "E_SNAP_SIGNERS")
    s = sn(signers=(0, 1))
    s.signers = 0b1011
    s.sigs = s.sigs + s.sigs[:1]
    s._raw = None
    one("E_SNAP_SIGNERS/bit-above-the-keys", s, "08 §4.2 d: no bit above the number of keys", "E_SNAP_SIGNERS")
    s = sn(signers=(0, 1))
    s.signers = 0b1001
    s._raw = None
    one("E_SNAP_SIGNERS/bit-above-with-two-sigs", s, "08 §4.2 d: bit 3 with three keys", "E_SNAP_SIGNERS")
    one("E_SNAP_SIGNERS/one-signer", sn(signers=(2,)), "08 §4.2 d: one signature is fewer than k = 2", "E_SNAP_SIGNERS")
    for lab, conf in (("how-2-without-a-wait", [(1, W[0].addr, 2)]), ("how-1-too-early-new-user", [(7, new(2), 1)]),
                      ("two-confirms-one-address", [(7, new(3), 0), (8, new(3), 0)]),
                      ):
        one("E_SNAP_CONFIRM/" + lab, sn(conf), "08 §4.2 e: the clauses on a confirm", "E_SNAP_CONFIRM")
    one("not_an_entry/how-3", sn([(7, new(4), 3)]), "08 §3.2: how is 0, 1 or 2; a block refuses it as E_CANON, offered alone it is no entry", "not_an_entry")
    for lab, ent in (("unknown-user", [(999, 1, 1)]), ("user-0", [(0, 1, 1)]), ("max-user", [(2 ** 32 - 1, 1, 1)])):
        one("E_SNAP_USER/" + lab, sn(entries=ent), "08 §4.2 f: every entry names a user of the state or of the confirms", "E_SNAP_USER")
    s = sn()
    s.sigs = [bytes(len(s.sigs[0]))] + s.sigs[1:]
    s._raw = None
    one("E_SNAP_SIG/zeros", s, "08 §4.2 h: every signature verifies under oracles(h)", "E_SNAP_SIG")
    s = sn()
    s.sigs = s.sigs[:2] + [s.sigs[2][:-1] + bytes([s.sigs[2][-1] ^ 1])]
    s._raw = None
    one("E_SNAP_SIG/one-bit-flipped", s, "08 §4.2 h", "E_SNAP_SIG")
    one("E_SNAP_SIG/signed-by-another-key", sn(keys=N.oracle_pairs([9, 10, 11])), "08 §4.2 h: signed by keys that are not in the oracle set", "E_SNAP_SIG")
    snap = sn().encode()
    for lab, raw in (("empty", b""), ("cut", snap[:-1]), ("plus-1", snap + b"\x00"), ("59-bytes", snap[:59]), ("zeros-60", bytes(60))):
        O.one("snapshot", "not_an_entry/" + lab, raw, "02 §9, 08 §3.2: bytes that are not the one encoding of a snapshot are no entry", "not_an_entry")


def heights(w, nets):
    """A send is judged against the tip's state: the largest send grows with the miner's coins of each new block."""
    S = Scn(w, nets["deep"], "offer-height")
    S.note = "sends whose cover depends on the tip"
    O = Offers(w, S)
    p, W = S.p, S.W
    fee = p.MIN_FEE
    to = bytes([0x78]) * 32
    for k in range(4):
        tip = S.height
        top = S.state.get(W[0].addr).balance - fee
        O.one("tx", f"accept/largest-at-tip-h{tip}", W[0].send(p, to, top, fee, nonce=0).encode(),
              f"02 §6.4 b, §9: the largest send covered at tip {tip} is the balance less the fee, {top}", "accept")
        O.one("tx", f"E_TX_FUNDS/one-more-at-tip-h{tip}", W[0].send(p, to, top + 1, fee, nonce=0).encode(),
              f"02 §6.4 b: one coin more than the largest send covered at tip {tip}", "E_TX_FUNDS")
        S.extend()
    S.finish()


def snapshots_edges(w, nets):
    # ---- the edges of 08 §4.2 at tip + 1 on the short network with users bound 29 and 50 blocks before the first block of hole-snap
    S = Scn(w, nets["hole-snap"], "offer-edges")
    S.note = "snapshots at the edges of REBIND_BLOCKS, move_at, SNAP_AGE_BLOCKS and the tip's time"
    O = Offers(w, S)
    p = S.p
    A = lambda i: bytes([0x40 + i]) + bytes([i]) * 31      # noqa: E731

    def sn(confirms=(), entries=(), export=None, base=None):
        h = S.height + 1
        tm = S.chain.headers.tip_time
        return make_snapshot(p, tm if export is None else export, h - 1 if base is None else base, confirms, entries, keys=S.keys).encode()
    one = lambda lab, raw, note, expect: O.one("snapshot", lab, raw, note, expect)       # noqa: E731
    tm = S.chain.headers.tip_time
    h = S.height + 1
    one("E_SNAP_CONFIRM/how1-at-tip-plus-1-minus-since-29", sn([(1, A(2), 1)]), "02 §9, 08 §4.2 e: REBIND_BLOCKS is read at h = tip + 1: h - since = 29", "E_SNAP_CONFIRM")
    one("E_SNAP_CONFIRM/how0-at-move-at-minus-1", sn([(6, A(2), 0)]), "08 §4.2 e: move_at 102 and h = 101", "E_SNAP_CONFIRM")
    one("accept/how0-at-move-at", sn([(5, A(2), 0)]), "08 §4.2 e: move_at 101 and h = 101", "accept")
    one("accept/time-export-equal-to-tip-time", sn(export=tm), "08 §4.2 c with the tip's time: export_time = tip time", "accept")
    one("E_SNAP_TIME/time-export-tip-time-plus-1", sn(export=tm + 1), "08 §4.2 c: one second after the tip's time", "E_SNAP_TIME")
    one("accept/base-oldest", sn(base=h - p.SNAP_AGE_BLOCKS), "08 §4.2 c: h - base_height = SNAP_AGE_BLOCKS counted from h = tip + 1", "accept")
    one("E_SNAP_TIME/base-one-too-old", sn(base=h - p.SNAP_AGE_BLOCKS - 1), "08 §4.2 c: one block older", "E_SNAP_TIME")
    one("accept/base-parent", sn(base=h - 1), "08 §4.2 c: base_height = h - 1 = tip", "accept")
    one("E_SNAP_TIME/base-equal-h", sn(base=h), "08 §4.2 c: base_height = tip + 1", "E_SNAP_TIME")
    S.extend()
    h = S.height + 1
    one("accept/how1-at-tip-plus-1-minus-since-30", sn([(1, A(2), 1)]), "08 §4.2 e: one block later h - since = 30 = REBIND_BLOCKS", "accept")
    one("accept/how0-after-move-at", sn([(6, A(2), 0)]), "08 §4.2 e: move_at 102 and h = 102", "accept")
    one("E_SNAP_TIME/base-one-too-old-next", sn(base=h - p.SNAP_AGE_BLOCKS - 1), "08 §4.2 c: SNAP_AGE_BLOCKS is counted from the new tip + 1", "E_SNAP_TIME")
    S.finish()
    # ---- the next oracle set: tip + 1 is its first height, and one block earlier
    S = Scn(w, nets["deep-three-oracles"], "offer-next-oracles")
    S.note = "the oracle set that waits for height 1007"
    O = Offers(w, S)
    p = S.p
    nxt = N.oracle_pairs([7, 8, 9])
    cur = S.keys
    S.run_to(1005)
    for lab, tip in (("one-block-before-start", 1005), ("at-start", 1006)):
        if tip == 1006:
            S.extend()
        h = S.height + 1
        tm = S.chain.headers.tip_time
        by_next = make_snapshot(p, tm, h - 1, [], [], keys=nxt).encode()
        by_cur = make_snapshot(p, tm, h - 1, [], [], keys=cur).encode()
        w_ = "accept" if tip == 1006 else "E_SNAP_SIG"
        O.one("snapshot", f"{w_}/signed-by-next-set-{lab}", by_next, f"08 §4.2 d, h: the set that waits starts at 1007; the tip is {tip}, so h = {h}", w_)
        c_ = "E_SNAP_SIG" if tip == 1006 else "accept"
        O.one("snapshot", f"{c_}/signed-by-current-set-{lab}", by_cur, f"08 §4.2: the set in force at h = {h}", c_)
    S.finish()


def more(w, nets):
    """A second vector of another shape for the rules that one vector decided alone, the rules of 08 §4.2 e that no other vector decides
    alone, bytes that are no entry because the body that holds them is too long (02 §4.1), and two framings that look like one entry."""
    odd(w, nets)
    users(w, nets)
    tiny(w, nets)
    framing(w, nets)


def odd(w, nets):
    S = Scn(w, nets["odd-economy"], "offer-odd")
    S.note = "single entries offered on a network with other money values (MIN_FEE 1000), two blocks above the first state"
    S.extend()
    S.extend()
    O = Offers(w, S)
    p, W, T = S.p, S.W, S.T
    fee, to = p.MIN_FEE, bytes([0x79]) * 32
    n7 = S.state.get(W[7].addr).nonce
    tx_ = lambda label, tx, note, expect: O.one("tx", label, tx.encode(), note, expect)       # noqa: E731
    ks = sorted(crypto.wallet_keys(bytes(31) + bytes([120 + i]))[0] for i in range(2))
    tx_("accept/odd-send-with-a-key-on-record", W[7].send(p, to, 5_000, fee, nonce=n7), "02 §5.4, §6.4: a send of a wallet with a key on record, MIN_FEE 1000", "accept")
    tx_("E_TX_AMOUNT/odd-amount-0-with-a-key-on-record", W[7].send(p, to, 0, fee, nonce=n7), "02 §5.4 a: amount 0, another wallet and another fee", "E_TX_AMOUNT")
    tx_("E_TX_AMOUNT/odd-fee-above-max-supply-with-a-key-on-record", W[7].send(p, to, 5, p.MAX_SUPPLY + 1, nonce=n7), "02 §5.4 a: fee above MAX_SUPPLY, another wallet", "E_TX_AMOUNT")
    tx_("E_TX_FEE/odd-fee-min-minus-1", W[7].send(p, to, 5_000, fee - 1, nonce=n7), "02 §5.4 b: fee 999 where MIN_FEE is 1000", "E_TX_FEE")
    for lab, tx in (("from-pool", codec.Send(POOL, to, 5_000, fee, 0, W[7].pk, bytes(crypto.SIG_BYTES))),
                    ("to-self-with-a-key-on-record", W[7].send(p, W[7].addr, 5_000, fee, nonce=n7))):
        tx_("E_TX_ADDR/odd-" + lab, tx, "02 §5.4 c: the address rules on another network and with another class of address", "E_TX_ADDR")
    ctx = W[7].send(p, to, 5_000, fee, nonce=n7)
    ctx.sig = crypto.sign(W[7].sk, p.CHAIN_ID + ctx.core, p.CTX_KEEP)
    ctx._raw = None
    tx_("E_TX_SIG/odd-context-of-a-keep", ctx, "02 §6.4 c: a valid signature of the sender's own key under CTX_KEEP", "E_TX_SIG")
    # a send with nonce 0 and a key that is not the key of `from`, from an address that has a key on record
    for lab, wi, pk in (("W1-at-nonce-2", 1, W[6].pk), ("W7-at-nonce-5", 7, W[1].pk)):
        tx = W[wi].send(p, to, 5_000, fee, nonce=0)
        tx.pk = pk
        tx._raw = None
        O.one("tx", "E_TX_KEY/odd-nonce-0-with-the-key-of-another-from-an-address-with-a-key-" + lab, tx.encode(),
              "02 §5.4 d: nonce 0 and A(pk) is not `from`, though the state holds a key for `from`", None)
    # ---- snapshots
    h = S.height + 1
    tm = S.chain.headers.tip_time
    new = lambda i: bytes([0xD0 + i]) * 32          # noqa: E731
    sn = lambda confirms=(), entries=(), export=None: make_snapshot(p, tm if export is None else export, h - 1, confirms, entries, keys=S.keys)   # noqa: E731
    one = lambda lab, s, note, expect: O.one("snapshot", lab, s.encode(), note, expect)        # noqa: E731
    one("E_SNAP_ADDR/odd-confirm-to-vault", sn([(7, VAULT, 0)]), "08 §4.1: a confirm to a reserved address", "E_SNAP_ADDR")
    one("E_SNAP_TIME/odd-export-equal-last-export", sn(export=500), "08 §4.2 c: export_time equal to last_export (500)", "E_SNAP_TIME")
    one("accept/odd-export-last-export-plus-1", sn(export=501), "08 §4.2 c: export_time = last_export + 1 (control)", "accept")
    one("E_SNAP_CONFIRM/odd-new-user-how-1", sn([(7, new(1), 1)]), "08 §4.2 e: a new user with how 1", "E_SNAP_CONFIRM")
    one("E_SNAP_CONFIRM/odd-new-user-how-2", sn([(7, new(2), 2)]), "08 §4.2 e: a new user with how 2", "E_SNAP_CONFIRM")
    one("accept/odd-user-4-how-1", sn([(4, new(5), 1)]), "08 §4.2 e: user 4 moves with how 1 (control)", "accept")
    S.finish()


def users(w, nets):
    h0 = 200
    p0 = nets["short"].p
    R = p0.REBIND_BLOCKS
    B = lambda i: bytes([0x50 + i]) + bytes([i]) * 31      # noqa: E731
    mk = lambda uid, a, since=h0 - 60, **kw: H.user(uid, a, [(since, 0)], since=since, **kw)       # noqa: E731
    us = [mk(1, B(1), since=h0 + 1 - R),                    # h - since = R at h = h0 + 1
          mk(2, B(2), since=h0 + 2 - R),                    # h - since = R - 1
          mk(3, B(3)),
          mk(4, B(4), move_at=h0 + 1),                      # move_at = h
          mk(5, B(5), move_at=h0 + 2),                      # move_at = h + 1
          mk(6, B(6), move_to=B(9), move_at=h0 + R),       # a move to B(9) is waiting
          mk(7, B(7))]
    net = H.hole_net(w, nets, "offer-users", "short rules, the first block at height 201 over seven users: bound R and R - 1 blocks before it, "
                     "move_at at and one after the first block, and a user with a waiting move",
                     h0, {}, us)
    S = Scn(w, net, "offer-users")
    S.note = "snapshots whose confirms each break one clause of 08 §4.2 e"
    O = Offers(w, S)
    p = S.p
    h = S.height + 1
    tm = S.chain.headers.tip_time
    sn = lambda confirms=(), entries=(): make_snapshot(p, tm, h - 1, confirms, entries, keys=S.keys)       # noqa: E731
    one = lambda lab, s, note, expect: O.one("snapshot", lab, s.encode(), note, expect)        # noqa: E731
    F = lambda i: bytes([0x70 + i]) * 32            # noqa: E731
    one("accept/new-user-to-a-free-address", sn([(20, F(1), 0)]), "08 §4.2 e: a new user with how 0 to an address that is free (control)", "accept")
    one("E_SNAP_CONFIRM/new-user-to-the-address-of-a-user", sn([(20, B(7), 0)]), "08 §4.2 e: the address of user 7", "E_SNAP_CONFIRM")
    one("E_SNAP_CONFIRM/user-to-the-address-of-another-user-how-1", sn([(7, B(1), 1)]), "08 §4.2 e: how 1 to the address of user 1", "E_SNAP_CONFIRM")
    one("E_SNAP_CONFIRM/user-to-its-own-address", sn([(7, B(7), 0)]), "08 §4.2 e: how 0 to the user's own address", "E_SNAP_CONFIRM")
    one("accept/user-with-a-free-address-how-1", sn([(7, F(4), 1)]), "08 §4.2 e: user 7 moves with how 1 to a free address (control)", "accept")
    one("accept/rebind-at-the-edge", sn([(1, F(5), 1)]), "08 §4.2 e: h - since = REBIND_BLOCKS", "accept")
    one("E_SNAP_CONFIRM/rebind-one-block-early", sn([(2, F(6), 1)]), "08 §4.2 e: h - since = REBIND_BLOCKS - 1", "E_SNAP_CONFIRM")
    one("accept/move-at-equals-h", sn([(4, F(7), 0)]), "08 §4.2 e: how 0 with move_at = h", "accept")
    one("E_SNAP_CONFIRM/move-at-one-after-h", sn([(5, F(8), 0)]), "08 §4.2 e: how 0 with move_at = h + 1", "E_SNAP_CONFIRM")
    one("E_SNAP_CONFIRM/new-user-how-1", sn([(20, F(9), 1)]), "08 §4.2 e: a new user with how 1", "E_SNAP_CONFIRM")
    one("E_SNAP_CONFIRM/new-user-how-2", sn([(20, F(10), 2)]), "08 §4.2 e: a new user with how 2", "E_SNAP_CONFIRM")
    one("accept/how-2-keeps-the-address-of-a-waiting-move", sn([(6, B(6), 2)]), "08 §4.2 e: how 2 for user 6, whose move is waiting, with its own address (control)", "accept")
    one("E_SNAP_CONFIRM/how-2-without-a-wait", sn([(7, B(7), 2)]), "08 §4.2 e: how 2 for user 7, who has no waiting move", "E_SNAP_CONFIRM")
    one("E_SNAP_CONFIRM/how-2-with-another-address", sn([(6, F(11), 2)]), "08 §4.2 e: how 2 for user 6 with an address that is not its own", "E_SNAP_CONFIRM")
    one("E_SNAP_CONFIRM/same-address-twice-two-users", sn([(4, F(12), 0), (7, F(12), 0)]), "08 §4.2 e: two confirms of two existing users name one address", "E_SNAP_CONFIRM")
    one("accept/two-confirms-two-addresses", sn([(4, F(12), 0), (7, F(13), 0)]), "08 §4.2 e: the same two users with two addresses (control)", "accept")
    S.finish()


def tiny(w, nets):
    S = Scn(w, nets["tiny-body"], "offer-tiny")
    S.note = "single entries on a network whose MAX_BODY_BYTES is 121: the body that holds one entry has 13 bytes besides it"
    O = Offers(w, S)
    p = S.p
    tm = S.chain.headers.tip_time
    sn = lambda e=0, c=0: make_snapshot(p, tm, 0, [(i + 1, bytes([0xC0 + i]) * 32, 0) for i in range(c)], [(i + 1, 5, 1) for i in range(e)], (), keys=S.keys)   # noqa: E731
    one = lambda lab, s, note, expect=None: O.one("snapshot", lab, s.encode(), note, expect)       # noqa: E731
    for lab, s in (("108-bytes", sn(3)), ("124-bytes", sn(4)), ("97-bytes", sn(0, 1)), ("113-bytes", sn(1, 1)), ("134-bytes", sn(0, 2))):
        sz = len(s.encode())
        fits = 13 + sz <= p.MAX_BODY_BYTES
        one(("E_SNAP_SIGNERS/fits-" if fits else "not_an_entry/too-long-") + lab, s,
            f"02 §9, §4.1: a snapshot of {sz} bytes: the body that holds it alone has {13 + sz} bytes and MAX_BODY_BYTES is {p.MAX_BODY_BYTES}",
            None if fits else "not_an_entry")
    snd = N.wallet(1).send(p, bytes([7]) * 32, 1000, p.MIN_FEE, nonce=0)
    O.one("tx", "not_an_entry/too-long-send", snd.encode(), f"02 §9, §4.1: a send of {len(snd.encode())} bytes: its body has {13 + len(snd.encode())} bytes", "not_an_entry")
    S.finish()


def framing(w, nets):
    """Bytes that the minimal body frames as more than the entry that was meant (02 §9)."""
    S = Scn(w, nets["deep"], "offer-framing")
    S.note = "bytes that frame as one snapshot and one transaction"
    O = Offers(w, S)
    p, W = S.p, S.W
    h = S.height + 1
    tm = S.chain.headers.tip_time
    snap = make_snapshot(p, tm, h - 1, [], [], keys=S.keys).encode()
    zero = W[5].send(p, bytes([0x77]) * 32, 1000, p.MIN_FEE, nonce=0)
    zero.sig = bytes(crypto.SIG_BYTES)
    zero._raw = None
    tx = zero.encode()
    assert tx[-4:] == bytes(4)
    raw = snap + (1).to_bytes(4, "little") + tx[:-4]
    O.one("snapshot", "not_an_entry/snapshot-then-a-transaction-with-the-last-four-zero-bytes-cut", raw,
          "02 §9: in the minimal body the four zero bytes that end it complete the transaction, so the body frames as one snapshot and one transaction", "not_an_entry")
    O.one("snapshot", "accept/snapshot-alone-control", snap, "02 §9: the snapshot without anything after it (control)", "accept")
    S.finish()
