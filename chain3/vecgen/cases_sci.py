"""02 §5.1, §5.7, §6.1, §6.8 and 08 §4: split, new members, snapshots, state root."""
from . import nets as N
from .scn import Scn, forge, reseal
from goose3 import codec, crypto
from goose3.chain import make_snapshot
from goose3.hashing import address_of
from goose3.params import BURN, POOL, VAULT


def flip(b, i, bit=0):
    return b[:i] + bytes([b[i] ^ (1 << bit)]) + b[i + 1:]


def gen(w, ctx, nets):
    deep(w, nets)
    three(w, nets)
    swap(w, nets)
    rebind(w, nets)
    members(w, nets)


def mk(S):
    p = S.p

    def sn(confirms=(), entries=(), export=None, base=None, signers=None, keys=None, **kw):
        h = S.height + 1
        tm = S.chain.headers.tip_time + p.BLOCK_TIME
        return make_snapshot(p, tm if export is None else export, h - 1 if base is None else base, confirms, entries,
                             signers, keys=S.keys if keys is None else keys, **kw)
    return sn


def deep(w, nets):
    S = Scn(w, nets["deep"], "deep-snap")
    S.note = "the deep network with the 2-of-3 public oracle set: the snapshot checks of 08 §4.2 at the first block"
    p = S.p
    sn = mk(S)
    W = S.W
    h = S.height + 1
    A = "snap"
    bl = lambda s, **k: S.build(snapshots=[s], **k)     # noqa: E731
    new = lambda i: bytes([0xC0 + i]) * 32              # noqa: E731  an address that is in no state
    # ---- accepted
    S.case(A, "accept/empty-snapshot", bl(sn()), "08 §4.2: a snapshot with nothing in it, signed by all three oracles", expect="accept")
    S.case(A, "accept/new-user", bl(sn([(7, new(1), 0)])), "08 §4.2 e: how 0 for a user the state does not know", expect="accept")
    S.case(A, "accept/new-user-max-id", bl(sn([(2**32 - 1, new(1), 0)])), "08 §4.2 e: user ID 2^32 - 1", expect="accept")
    S.case(A, "accept/new-user-id-1000", bl(sn([(1000, new(1), 0)])), "08 §4.2 e: a user ID with a gap before it", expect="accept")
    S.case(A, "accept/entries-only", bl(sn(entries=[(1, 123, 1), (2, 456, 0)])), "08 §4.2 f: entries for users in the state", expect="accept")
    S.case(A, "accept/entry-for-new-confirmed-user", bl(sn([(9, new(2), 0)], [(9, 1000, 1)])), "08 §4.2 f: an entry for a user the same snapshot confirms", expect="accept")
    S.case(A, "accept/keep-with-wait", bl(sn([(5, W[4].addr, 2)])), "08 §4.2 e: how 2 with the address the user has and a move waiting", expect="accept")
    S.case(A, "accept/ask-move", bl(sn([(1, new(3), 0)])), "08 §4.2 e: how 0 for a user with no move waiting", expect="accept")
    S.case(A, "accept/agree-past-rebind", bl(sn([(1, new(3), 1)])), "08 §4.2 e: how 1 when h - since >= REBIND_BLOCKS", expect="accept")
    S.case(A, "accept/ask-to-the-waiting-address", bl(sn([(5, W[7].addr, 0)])), "08 §4.2 e: how 0 and h < move_at is refused, see E_SNAP_CONFIRM", expect="E_SNAP_CONFIRM")
    S.case(A, "accept/agree-recent-user", bl(sn([(6, new(4), 1)])), "08 §4.2 e: user 6 has since = 969 and h - since = 32 >= 30", expect="accept")
    S.case(A, "accept/many-confirms", bl(sn([(10 + i, new(i), 0) for i in range(10)])), "08 §4.2 e: ten new users", expect="accept")
    S.case(A, "accept/export-equals-time", bl(sn(export=S.chain.headers.tip_time + p.BLOCK_TIME)), "08 §4.2 c: export_time = the block's time", expect="accept")
    S.case(A, "accept/export-last-plus-1", bl(sn(export=501)), "08 §4.2 c: export_time = last_export + 1", expect="accept")
    S.case(A, "accept/base-oldest", bl(sn(base=h - p.SNAP_AGE_BLOCKS)), "08 §4.2 c: h - base_height = SNAP_AGE_BLOCKS", expect="accept")
    S.case(A, "accept/base-parent", bl(sn(base=h - 1)), "08 §4.2 c: base_height = h - 1", expect="accept")
    S.case(A, "accept/base-zero-too-old", bl(sn(base=0)), "08 §4.2 c: base_height 0 is far older than SNAP_AGE_BLOCKS", expect="E_SNAP_TIME")
    S.case(A, "accept/zero-milli-entry", bl(sn(entries=[(2, 0, 1)])), "08 §4.2: a total of 0 is a total", expect="accept")
    for label, tm in (("2", 2), ("255", 255), ("256", 256), ("65535", 65535), ("65536", 65536), ("2-pow-32-minus-1", 2**32 - 1)):
        S.case(A, "accept/entry-team-" + label, bl(sn(entries=[(2, 5, tm)])),
               "08 §3.2: team is a u32, any value is framed; only SCI_TEAM counts (08 §4.1): team " + str(tm), expect="accept")
    S.case(A, "E_CANON/entry-max-milli", bl(sn(entries=[(2, 2**64 - 1, 1)])), "08 §3.2: milli is above the largest total the framing allows", expect="E_CANON")
    # ---- E_SNAP_TIME
    t = S.chain.headers.tip_time + p.BLOCK_TIME
    for label, kw in (("export-equal-last", dict(export=500)), ("export-below-last", dict(export=499)), ("export-zero", dict(export=0)),
                      ("export-time-plus-1", dict(export=t + 1)), ("export-max", dict(export=2**64 - 1)),
                      ("export-far-ahead", dict(export=t + 10**9)), ("base-equals-h", dict(base=h)), ("base-above-h", dict(base=h + 1)),
                      ("base-far-above", dict(base=h + 1000)), ("base-too-old-by-1", dict(base=h - p.SNAP_AGE_BLOCKS - 1)),
                      ("base-max", dict(base=2**64 - 1)), ("base-zero", dict(base=0)), ("export-1", dict(export=1)),
                      ("both-bad", dict(export=0, base=0))):
        S.case(A, "E_SNAP_TIME/" + label, bl(sn(**kw)), "08 §4.2 c: last_export < export_time <= time and h - SNAP_AGE_BLOCKS <= base_height < h", expect="E_SNAP_TIME")
    S.case(A, "E_SNAP_TIME/before-signers", bl(sn(export=500, signers=())), "08 §4.2: c is checked before d", expect="E_SNAP_TIME")
    S.case(A, "E_SNAP_TIME/before-confirm", bl(sn([(1, bytes([0xC9]) * 32, 2)], export=500)), "08 §4.2: c is checked before e", expect="E_SNAP_TIME")
    # ---- E_SNAP_ADDR (02 §5.7, stateless)
    for label, a in (("burn", BURN), ("pool", POOL), ("vault", VAULT), ("reserved-3", bytes(31) + b"\x03"), ("reserved-255", bytes(31) + b"\xff")):
        S.case(A, "E_SNAP_ADDR/" + label, bl(sn([(7, a, 0)])), "02 §5.7: no confirm names a reserved address", expect="E_SNAP_ADDR")
    S.case(A, "E_SNAP_ADDR/second-confirm", bl(sn([(7, new(1), 0), (8, POOL, 0)])), "02 §5.7: any confirm of the snapshot", expect="E_SNAP_ADDR")
    S.case(A, "E_SNAP_ADDR/before-time", bl(sn([(7, POOL, 0)], export=0)), "02 §5: the stateless checks come before the state checks (08 §4.2 c)", expect="E_SNAP_ADDR")
    S.case(A, "E_SNAP_ADDR/before-tx-nonce", S.build(snapshots=[sn([(7, POOL, 0)])], txs=[W[5].send(p, W[6].addr, 1000, p.MIN_FEE, nonce=9)]), "02 §5.7 is before 02 §6.4", expect="E_SNAP_ADDR")
    # ---- E_SNAP_CONFIRM
    for label, conf in (
            ("how0-address-of-other-user", [(1, W[1].addr, 0)]), ("how0-own-address", [(1, W[0].addr, 0)]),
            ("how1-own-address", [(1, W[0].addr, 1)]), 
            ("how1-new-user", [(9, new(1), 1)]), ("how2-new-user", [(9, new(1), 2)]),
            ("how2-other-address", [(1, new(1), 2)]), ("how2-no-move-waiting", [(1, W[0].addr, 2)]),
            ("how0-before-move-at", [(5, new(1), 0)]), ("how1-before-rebind", [(7, new(1), 1)]), 
            ("two-confirms-same-address", [(8, new(1), 0), (9, new(1), 0)]),
            ("two-confirms-same-address-known-user", [(1, new(2), 0), (2, new(2), 0)]),
            ("second-confirm-bad", [(8, new(1), 0), (9, W[1].addr, 0)]),
            ("how0-pool-held-by-user-state", [(9, W[0].addr, 0)]),
            ):
        S.case(A, "E_SNAP_CONFIRM/" + label, bl(sn(conf)), "08 §4.2 e: the clauses of the check on confirms", expect="E_SNAP_CONFIRM")
    S.case(A, "E_SNAP_CONFIRM/before-entry-user", bl(sn([(1, W[1].addr, 0)], [(999, 1, 1)])), "08 §4.2: e is checked before f", expect="E_SNAP_CONFIRM")
    S.case(A, "E_SNAP_CONFIRM/before-sig", bl(sn([(1, W[1].addr, 0)], keys=N.oracle_pairs([9, 10, 11]))), "08 §4.2: e is checked before h", expect="E_SNAP_CONFIRM")
    S.case(A, "accept/how2-without-waiting-move", bl(sn([(1, W[0].addr, 2)])), "08 §4.2 e: how 2 without a waiting move is refused", expect="E_SNAP_CONFIRM")
    S.case(A, "accept/how0-to-own-address-of-the-user", bl(sn([(1, W[0].addr, 0)])),
           "08 §4.2 e: how 0 names the address the user is paid at now", expect=None)
    for label, conf in (("how3-new-user", [(9, new(1), 3)]), ("how3-known-user", [(1, new(1), 3)]), ("how255", [(1, new(1), 255)])):
        S.case(A, "E_CANON/" + label, bl(sn(conf)), "08 §3.2: how is 0, 1 or 2", expect="E_CANON")
    S.case(A, "accept/how0-new-user-to-funded-non-user-address", bl(sn([(9, W[7].addr, 0)])), "08 §4.2 e: an address that holds coins but belongs to no user may be confirmed", expect="accept")
    # ---- E_SNAP_USER
    for label, ent in (("user-0", [(0, 1, 1)]), ("unknown-999", [(999, 1, 1)]), ("unknown-max", [(2**32 - 1, 1, 1)]), ("unknown-7", [(7, 1, 1)]),
                       ("second-entry-unknown", [(1, 1, 1), (8, 1, 1)]), ("confirm-of-other-user", [(2**32 - 2, 5, 0)])):
        conf = [(10, new(1), 0)] if label == "confirm-of-other-user" else []
        S.case(A, "E_SNAP_USER/" + label, bl(sn(conf, ent)), "08 §4.2 f: an entry for a user who is neither in the state nor confirmed", expect="E_SNAP_USER")
    for i in range(4):
        S.case(A, f"E_SNAP_USER/unknown-{i}-with-confirm-elsewhere", bl(sn([(20 + i, new(i), 0)], [(50 + i, 7, 1)])), "08 §4.2 f", expect="E_SNAP_USER")
    S.case(A, "E_SNAP_USER/before-sig", bl(sn(entries=[(999, 1, 1)], keys=N.oracle_pairs([9, 10, 11]))), "08 §4.2: f is checked before h", expect="E_SNAP_USER")
    # ---- E_SNAP_SIG
    pk0, sk0 = S.keys[0]
    good = sn(signers=(0, 1))
    msg = p.CHAIN_ID + good.core

    def with_sigs(sigs):
        """The snapshot signed by keys 0 and 1, with these two signatures in their place."""
        s = sn(signers=(0, 1))
        s.sigs = list(sigs)
        s._raw = None
        return s
    sig = good.sigs[0]
    other_sk = N.secret_key(9)[1]
    for label, sg in (("bit-flip-first", flip(sig, 0)), ("bit-flip-last", flip(sig, 2419, 7)), ("bit-flip-middle", flip(sig, 1200, 3)),
                      ("zeros", bytes(2420)), ("ones", b"\xff" * 2420), ("other-key", crypto.sign(other_sk, msg, p.CTX_SNAP)),
                      ("other-chain", crypto.sign(sk0, bytes([1]) * 32 + good.core, p.CTX_SNAP)),
                      ("tx-context", crypto.sign(sk0, msg, p.CTX_TX)), ("other-message", crypto.sign(sk0, msg + b"\x00", p.CTX_SNAP)),
                      ("signature-of-empty", crypto.sign(sk0, b"", p.CTX_SNAP)), ("shifted", sig[1:] + sig[:1])):
        S.case(A, "E_SNAP_SIG/" + label, bl(with_sigs([sg, good.sigs[1]])), "08 §4.2 h: every signature must verify over CHAIN_ID + core with CTX_SNAP", expect="E_SNAP_SIG")
    S.case(A, "E_SNAP_SIG/second-signature-bad", bl(with_sigs([sig, flip(good.sigs[1], 0)])), "08 §4.2 h: the second of two signatures fails", expect="E_SNAP_SIG")
    # a signature made for another snapshot
    other = sn(export=t + 5 if False else t - 1, signers=(0, 1))
    S.case(A, "E_SNAP_SIG/signature-of-other-snapshot", bl(with_sigs(other.sigs)), "08 §4.2 h: the signature signs this snapshot's bytes", expect="E_SNAP_SIG")
    chg = sn([(7, new(1), 0)])
    chg.confirms = [(7, new(2), 0)]
    chg._raw = None
    S.case(A, "E_SNAP_SIG/confirm-changed-after-signing", bl(chg), "08 §4.2 h: a field changed after signing", expect="E_SNAP_SIG")
    chg = sn(entries=[(1, 5, 1)])
    chg.entries = [(1, 6, 1)]
    chg._raw = None
    S.case(A, "E_SNAP_SIG/entry-changed-after-signing", bl(chg), "08 §4.2 h: an entry changed after signing", expect="E_SNAP_SIG")
    chg = sn()
    chg.file_hash = bytes([1]) * 32
    chg._raw = None
    S.case(A, "E_SNAP_SIG/file-hash-changed-after-signing", bl(chg), "08 §4.2 h: file_hash is signed", expect="E_SNAP_SIG")
    chg = sn(keys=N.oracle_pairs([9, 10, 11]))
    S.case(A, "E_SNAP_SIG/signed-by-a-stranger", bl(chg), "08 §4.2 h: a valid signature of a key that is not in the set", expect="E_SNAP_SIG")
    # ---- E_STATE_ROOT
    base = S.build(snapshots=[sn([(7, new(1), 0)])])
    S.case(A, "accept/baseline-for-root", base, "02 §7: the right state root", expect="accept")
    good_root = codec.decode_header(base[:194]).state_root
    for label, r in (("zero", bytes(32)), ("ones", b"\xff" * 32), ("parent-state", __import__("goose3.state", fromlist=["x"]).state_root(p, S.state)),
                     ("first-bit", flip(good_root, 0)), ("last-bit", flip(good_root, 31, 7)), ("middle-bit", flip(good_root, 15, 3)),
                     ("body-root", codec.decode_header(base[:194]).body_root), ("prev-id", codec.decode_header(base[:194]).prev),
                     ("shifted", good_root[1:] + good_root[:1]), ("reversed", good_root[::-1])):
        S.case(A, "E_STATE_ROOT/" + label, reseal(S, base, state_root=r), "02 §7: the header's state_root must equal the root of the state after the block", expect="E_STATE_ROOT")
    S.extend(snapshots=[sn([(7, new(1), 0)])])
    S.run_to(S.height + 2)
    S.finish()


def three(w, nets):
    S = Scn(w, nets["deep-three-oracles"], "deep3-snap")
    S.note = "the 2-of-3 oracle set and a waiting 2-of-3 set that starts at height 1007"
    p = S.p
    sn = mk(S)
    A = "snap"
    bl = lambda s, **k: S.build(snapshots=[s], **k)     # noqa: E731
    for sg in ((0, 1), (0, 2), (1, 2), (0, 1, 2)):
        S.case(A, "accept/signers-" + "".join(map(str, sg)), bl(sn(signers=sg)), "08 §4.2 d: k of the 3 keys sign", expect="accept")
    for label, sg in (("one", (0,)), ("one-last", (2,)), ("none", ())):
        S.case(A, "E_SNAP_SIGNERS/" + label, bl(sn(signers=sg)), "08 §4.2 d: fewer than k signatures", expect="E_SNAP_SIGNERS")
    # a bit at or above the key count
    for label, bit in (("bit-3", 3), ("bit-4", 4), ("bit-7", 7)):
        s = sn(signers=(0, 1))
        s.signers |= 1 << bit
        s.sigs = s.sigs + [s.sigs[0]]
        s._raw = None
        S.case(A, "E_SNAP_SIGNERS/" + label, bl(s), "08 §4.2 d: signers has a bit set at or above the number of keys", expect="E_SNAP_SIGNERS")
    s = sn(signers=(0, 1, 2))
    s.signers = 0b11111
    s.sigs = s.sigs + s.sigs[:2]
    s._raw = None
    S.case(A, "E_SNAP_SIGNERS/five-bits-three-keys", bl(s), "08 §4.2 d: two bits above the keys", expect="E_SNAP_SIGNERS")
    S.case(A, "E_SNAP_SIGNERS/before-confirm", bl(sn([(1, bytes([0xC1]) * 32, 2)], signers=(0,))), "08 §4.2: d is checked before e", expect="E_SNAP_SIGNERS")
    S.case(A, "E_SNAP_SIGNERS/before-sig-of-bad-count", bl(sn(signers=(0,))), "08 §4.2: d is checked before h", expect="E_SNAP_SIGNERS")
    # a signer set with a signature missing or too many: framing (E_CANON)
    s = sn(signers=(0, 1))
    s.sigs = s.sigs[:1]
    s._raw = None
    S.case(A, "E_CANON/one-signature-for-two-bits", bl(s), "02 §4: a signature for every set bit", expect=None)
    s = sn(signers=(0, 1))
    s.sigs = s.sigs + [bytes(2420)]
    s._raw = None
    S.case(A, "E_CANON/three-signatures-for-two-bits", bl(s), "02 §4: a signature for every set bit", expect=None)
    # the set that waits
    S.run_to(1005)
    nk = N.oracle_pairs([7, 8, 9])
    S.case(A, "accept/old-set-one-block-before", bl(sn(signers=(0, 1))), "08 §2: at height 1006 the waiting set (start 1007) is not yet in force", expect="accept")
    S.case(A, "E_SNAP_SIG/new-keys-one-block-before", bl(sn(signers=(0, 1), keys=nk)), "08 §2: at height 1006 the old keys must sign", expect="E_SNAP_SIG")
    S.case(A, "E_SNAP_SIGNERS/new-key-one-block-before", bl(sn(signers=(0,), keys=nk)), "08 §2: at height 1006 two signatures are needed", expect="E_SNAP_SIGNERS")
    S.extend()
    assert S.height == 1006
    S.case(A, "accept/new-set-at-start", bl(sn(signers=(0, 1), keys=nk)), "08 §2: at height 1007 the waiting set is in force: 2 of its 3 keys sign", expect="accept")
    S.case(A, "accept/new-set-at-start-last-two", bl(sn(signers=(1, 2), keys=nk)), "08 §2: at height 1007, keys 1 and 2 of the new set", expect="accept")
    S.case(A, "E_SNAP_SIG/old-set-at-start", bl(sn(signers=(0, 1))), "08 §2: at height 1007 the old keys no longer sign", expect="E_SNAP_SIG")
    S.case(A, "E_SNAP_SIG/old-key-in-new-set", bl(sn(signers=(0, 1), keys=S.keys[:1] + nk[1:])), "08 §2: the old first key signs where the new key is expected", expect="E_SNAP_SIG")
    S.case(A, "E_SNAP_SIGNERS/one-signer-new-set", bl(sn(signers=(0,), keys=nk)), "08 §4.2 d: one signature is fewer than k = 2", expect="E_SNAP_SIGNERS")
    S.extend()
    S.case(A, "accept/new-set-after-start", bl(sn(signers=(0, 2), keys=nk)), "08 §2: the set stays in force", expect="accept")
    S.finish()


def swap(w, nets):
    """The admin key swaps the three oracle keys (01 §7.4, 08 §5): the new 2-of-3 set signs from ORACLE_DELAY_BLOCKS
    blocks after the entry, the old one until then."""
    S = Scn(w, nets["short"], "swap-snap")
    S.note = "an oracle set entry naming three new keys (k = 2) and the snapshots on both sides of its start"
    p = S.p
    sn = mk(S)
    A = "snap"
    bl = lambda s: S.build(snapshots=[s])     # noqa: E731
    nk = N.oracle_pairs([7, 8, 9])
    S.extend()
    S.extend(txs=[S.T.oracle_set(p, 0, 2, [pk for pk, _ in nk])])
    start = S.height + p.ORACLE_DELAY_BLOCKS
    S.run_to(start - 2)
    S.case(A, "accept/swap/old-set-before-start", bl(sn(signers=(0, 2))), "08 §5: the old set signs until the new one starts", expect="accept")
    S.case(A, "E_SNAP_SIG/swap/new-set-before-start", bl(sn(signers=(0, 1), keys=nk)), "08 §5: the new set is not in force yet", expect="E_SNAP_SIG")
    S.extend(snapshots=[sn(signers=(1, 2))])
    assert S.height + 1 == start
    S.case(A, "accept/swap/new-set-at-start", bl(sn(signers=(0, 1), keys=nk)), "08 §5, 03 C6: at the start the new set is in force", expect="accept")
    S.case(A, "accept/swap/new-set-at-start-0-2", bl(sn(signers=(0, 2), keys=nk)), "08 §4.2 d: any 2 of the 3 new keys", expect="accept")
    S.case(A, "E_SNAP_SIG/swap/old-set-at-start", bl(sn(signers=(0, 1))), "08 §5: the old keys no longer sign", expect="E_SNAP_SIG")
    S.case(A, "E_SNAP_SIGNERS/swap/one-new-key-at-start", bl(sn(signers=(2,), keys=nk)), "08 §4.2 d: one of the new keys is not enough", expect="E_SNAP_SIGNERS")
    S.extend(snapshots=[sn(signers=(1, 2), keys=nk)])
    S.run_to(S.height + 2)
    S.finish()


def rebind(w, nets):
    """The ordinary rules of 08 §4.2 e over a few blocks, on a small network."""
    S = Scn(w, nets["short"], "rebind-snap")
    S.note = "a user is created, then asks, agrees and keeps over the REBIND_BLOCKS edge"
    p = S.p
    sn = mk(S)
    A = "snap"
    a1, a2, a3 = (bytes([0xD0 + i]) * 32 for i in range(3))
    bl = lambda s: S.build(snapshots=[s])     # noqa: E731
    S.extend(snapshots=[sn([(1, a1, 0)])])
    since = S.height
    S.case(A, "accept/rebind/keep-without-move", bl(sn([(1, a1, 2)])), "08 §4.2 e: how 2 needs a move waiting", expect="E_SNAP_CONFIRM")
    S.extend(snapshots=[sn([(1, a2, 0)])])           # a wait starts: move_at = h + REBIND_BLOCKS
    ask = S.height
    move_at = ask + p.REBIND_BLOCKS
    S.run_to(move_at - 3)
    for k in (2, 1, 0):
        # block at height move_at - k
        h = S.height + 1
        want = "E_SNAP_CONFIRM" if h < move_at else "accept"
        S.case(A, f"rebind/ask-at-move-at-minus-{move_at - h}", bl(sn([(1, a2, 0)])), "08 §4.2 e: how 0 needs h >= move_at", expect=want)
        S.extend()
    S.case(A, "rebind/ask-at-move-at-plus-1", bl(sn([(1, a2, 0)])), "08 §4.2 e: how 0 after move_at", expect="accept")
    S.case(A, "rebind/keep-with-wait", bl(sn([(1, a1, 2)])), "08 §4.2 e: how 2 with the address the user has", expect="accept")
    S.case(A, "E_SNAP_CONFIRM/keep-other-address", bl(sn([(1, a3, 2)])), "08 §4.2 e: how 2 must name the user's own address", expect="E_SNAP_CONFIRM")
    S.case(A, "E_SNAP_CONFIRM/keep-the-waiting-address", bl(sn([(1, a2, 2)])), "08 §4.2 e: how 2 must name the user's own address, not the one waiting", expect="E_SNAP_CONFIRM")
    S.case(A, "rebind/ask-new-address-restarts", bl(sn([(1, a3, 0)])), "08 §4.2 e: how 0 for a third address after move_at", expect="accept")
    # how 1 against since
    S.run_to(since + p.REBIND_BLOCKS - 2)
    # the user's `since` is the height of its last move; the first confirm created the user at `since`
    for k in range(3):
        h = S.height + 1
        diff = h - since
        want = "accept" if diff >= p.REBIND_BLOCKS else "E_SNAP_CONFIRM"
        S.case(A, f"rebind/agree-since-plus-{diff}", bl(sn([(1, a3, 1)])), "08 §4.2 e: how 1 needs h - since >= REBIND_BLOCKS", expect=want)
        S.extend()
    S.finish()


def members(w, nets):
    S = Scn(w, nets["small-limits"], "limits-members")
    S.note = "MAX_NEW_MEMBERS = 2 and MAX_SPLIT = 4 on a deep network"
    p = S.p
    W = S.W
    A = "members"
    new = lambda i: bytes([0xE0 + i]) * 32          # noqa: E731
    old = [W[i].addr for i in range(8)]
    sp = lambda *a: [(x, 1) for x in a]             # noqa: E731
    for label, split, wnt in (
            ("two-new", sp(new(1), new(2)), "accept"), ("three-new", sp(new(1), new(2), new(3)), "E_NEW_MEMBERS"),
            ("four-new", sp(new(1), new(2), new(3), new(4)), "E_NEW_MEMBERS"),
            ("one-old-two-new", sp(old[0], new(1), new(2)), "accept"), ("one-old-three-new", sp(old[0], new(1), new(2), new(3)), "E_NEW_MEMBERS"),
            ("four-old", sp(*old[:4]), "accept"), ("two-old-two-new", sp(old[0], old[1], new(1), new(2)), "accept"),
            ("old-pool-old", sp(old[0], POOL if False else old[1]), "accept"),
            ("three-new-one-old", sp(old[3], new(5), new(6), new(7)), "E_NEW_MEMBERS"),
            ("three-new-in-weights", [(new(1), 100), (new(2), 1), (new(3), 1)], "E_NEW_MEMBERS"),
            ("old-member-w2", sp(old[2], new(1)), "accept")):
        S.case(A, "split/" + label, S.build(split=split), "02 §6.1: at most MAX_NEW_MEMBERS of the members are absent from the state", expect=wnt)
    S.case(A, "split/empty-new-miner", S.build(miner=new(9)), "02 §6.1: with no split, the miner is the one member", expect="accept")
    S.case(A, "split/empty-old-miner", S.build(miner=old[3]), "02 §6.1: an old miner", expect="accept")
    # E_SPLIT
    for label, a in (("burn", BURN), ("pool", POOL), ("vault", VAULT), ("reserved-3", bytes(31) + b"\x03"), ("reserved-255", bytes(31) + b"\xff")):
        S.case(A, "E_SPLIT/first-" + label, S.build(split=sp(a, old[0])), "02 §5.1: a split address is not reserved", expect="E_SPLIT")
    S.case(A, "E_SPLIT/last-pool", S.build(split=sp(old[0], old[1], POOL)), "02 §5.1: any entry of the split", expect=None)
    S.case(A, "E_SPLIT/before-new-members", S.build(split=sp(POOL, new(1), new(2), new(3))), "02 §5.1 is before 02 §6.1", expect="E_SPLIT")
    S.case(A, "E_SPLIT/before-tx", S.build(split=sp(POOL), txs=[W[5].send(p, W[6].addr, 1, 0, nonce=9)]), "02 §5.1 is before the checks of the transactions", expect="E_SPLIT")
    S.finish()
