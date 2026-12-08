"""A small helper that builds and 'mines' valid blocks on goosecoin-3-test, for tests, vectors and
benchmarks. It is not a node: no storage, no network, no mempool."""
import functools
import hashlib
import struct

from . import codec, crypto, transition, validity
from .block import apply_block_ex
from .codec import Body, Header, OracleSet, Send, Snapshot
from .difficulty import HeaderChain
from .errors import BlockError
from .hashing import address_of
from .params import HEADER_XMRIG, POW_TEST, public_oracle_keys
from .state import View, state_root


def mine(params, header):
    """Find a nonce so that H("pow-test", header) meets the target (04 §1, in the network's header format).
    Only for POW_ALGO 2."""
    if params.POW_ALGO != POW_TEST:
        raise ValueError("this helper only mines the cheap pow-test proof of work")
    header = header.with_(fmt=params.HEADER_FORMAT)
    target = header.target_int
    prefix = params.prefix("pow-test")
    sha = hashlib.sha3_256
    at, size = codec.nonce_span(params.HEADER_FORMAT)
    enc = header.encode()
    head, tail = enc[:at], enc[at + size:]
    pack = struct.Struct("<I" if size == 4 else "<Q").pack
    order = "little" if params.HEADER_FORMAT == HEADER_XMRIG else "big"
    nonce = header.nonce
    while True:
        if int.from_bytes(sha(prefix + head + pack(nonce) + tail).digest(), order) <= target:
            return header.with_(nonce=nonce)
        nonce += 1
        if nonce >> (8 * size):
            raise ValueError("no nonce meets the target; change the extranonce")


class Wallet:
    """A key made from a 32-byte wallet secret (01 §4), able to sign sends and admin entries."""

    def __init__(self, secret):
        self.secret = secret
        self.pk, self.sk = crypto.wallet_keys(secret)
        self.addr = address_of(self.pk)
        self.nonce = 0               # the next nonce this wallet will use

    @classmethod
    def from_int(cls, n):
        return cls(n.to_bytes(32, "big"))

    def send(self, params, to, amount, fee, nonce=None, sign=True):
        n = self.nonce if nonce is None else nonce
        tx = Send(self.addr, to, amount, fee, n, self.pk if n == 0 else None, bytes(crypto.SIG_BYTES))
        if sign:
            tx.sig = crypto.sign(self.sk, params.CHAIN_ID + tx.core, params.CTX_TX)
        tx._raw = None
        if nonce is None:
            self.nonce += 1
        return tx

    def admin_entry(self, params, n, i=0, sign=True):
        """An admin entry for tests that need one: an oracle set naming three fixed filler keys (k = 2,
        as every oracle set is, 01 §7.4). It has an effect: the set falls due ORACLE_DELAY_BLOCKS later
        (03 §4.10). Since the blacklist went (g, 2026-12-02) the oracle set is the only admin entry."""
        return self.oracle_set(params, n, 2, filler_keys(i), sign)

    def oracle_set(self, params, n, k, keys, sign=True):
        """An oracle set entry (01 §7.4). Only meaningful for the wallet whose key is ADMIN_PK."""
        tx = OracleSet(n, k, sorted(keys), bytes(crypto.SIG_BYTES))
        if sign:
            tx.sig = crypto.sign(self.sk, params.CHAIN_ID + tx.core, params.CTX_ADMIN)
        tx._raw = None
        return tx


@functools.lru_cache(maxsize=None)
def filler_key(i=0):
    """A fixed ML-DSA-44 public key for tests (secret 0xF0 followed by i as 31 bytes)."""
    return crypto.wallet_keys(bytes([0xF0]) + int(i).to_bytes(31, "big"))[0]


def filler_keys(i=0):
    """Three distinct filler keys for an oracle set entry, a different three for each i below 1,000."""
    return [filler_key(i), filler_key(1_000 + i), filler_key(2_000 + i)]


def oracle_keys(params):
    """The (pk, sk) pairs of the public oracle secrets, in the order of params.ORACLE_KEYS (06 §1). Only
    for goosecoin-3-test and the rehearsal networks."""
    pairs = {pk: sk for pk, sk in public_oracle_keys()}
    return [(pk, pairs[pk]) for pk in params.ORACLE_KEYS]


def make_snapshot(params, export_time, base_height, confirms=(), entries=(), signers=None, keys=None,
                  file_hash=bytes(32), **kw):
    """A signed snapshot (08 §3.2). `confirms` are (user_id, addr, how) and `entries` (user_id, milli,
    team), sorted for you. `signers` is the list of key positions that sign (all of the keys in
    `keys` by default; `keys` is a list of (pk, sk) in the order of the oracle set in force)."""
    keys = oracle_keys(params) if keys is None else keys
    positions = list(range(len(keys))) if signers is None else sorted(signers)
    sn = Snapshot(export_time, base_height, sorted(confirms), sorted(entries), 0, (), file_hash, **kw)
    sn.signers = sum(1 << i for i in positions)
    msg = params.CHAIN_ID + sn.core
    sn.sigs = [crypto.sign(keys[i][1], msg, params.CTX_SNAP) for i in positions]
    sn._raw = None
    return sn


def admin_wallet():
    """The wallet of the public test key (06 §1): ADMIN_PK on goosecoin-3-test."""
    from .params import TEST_SECRET
    return Wallet(TEST_SECRET)


def make_body(split=(), snapshots=(), txs=()):
    """A Body with the split sorted by address (canonical)."""
    return Body(sorted(split), list(snapshots), list(txs))


def compute_next_state(params, state, hdr, body, verify_sigs=True, trace=None):
    """Checks 02 §5 and §6 and applies 03, without the header, work, body-root and state-root checks."""
    validity.check_stateless(params, hdr, body)
    change = params.state_change_at(hdr.height)           # 01 §9: S' for S in a version's first block
    if change is not None:
        state = change(state)
    view = View(state)
    validity.check_against_state(params, hdr, body, state, view, verify_sigs)
    plan = transition.step_a(params, state, hdr.height)
    transition.apply_after_transactions(params, view, hdr, body, plan, trace)
    return view.build()


class Chain:
    """One chain: the state after the tip and the headers up to it. build() makes a block on the
    tip, accept() runs the full check (apply_block) and moves the tip."""

    def __init__(self, params, state=None, headers=None):
        self.params = params
        self.state = state if state is not None else params.genesis_state()
        self.headers = headers if headers is not None else HeaderChain(params)
        self.blocks = []

    @property
    def height(self):
        return self.headers.tip_height

    def build(self, miner, split=(), snapshots=(), txs=(), time=None, body=None, state_root_=None,
              allow_invalid=False, version=None, extranonce=0, target=None, verify_sigs=True):
        """The bytes of a mined block on the tip. `body` may be a ready Body (not sorted for you).
        With allow_invalid a template that breaks a rule of 02 §5 or §6 is still built, with a zero
        state root, so that tests can offer it to apply_block."""
        p = self.params
        if body is None:
            body = make_body(split, snapshots, txs)
        h = self.headers.tip_height + 1
        hdr = Header(
            version=p.version_at(h) if version is None else version, height=h, prev=self.headers.tip_id,
            time=self.headers.tip_time + p.BLOCK_TIME if time is None else time,
            target=(self.headers.next_target() if target is None else target).to_bytes(32, "big"),
            miner=miner, body_root=codec.body_root(p, body), state_root=bytes(32), extranonce=extranonce,
            fmt=p.HEADER_FORMAT)
        if state_root_ is None:
            try:
                ns = compute_next_state(p, self.state, hdr, body, verify_sigs)
                root = state_root(p, ns)
            except BlockError:
                if not allow_invalid:
                    raise
                root = bytes(32)
        else:
            root = state_root_
        hdr = mine(p, hdr.with_(state_root=root))
        return codec.encode_block(hdr, body)

    def accept(self, block_bytes, **kw):
        """Full check and apply; on success the tip moves. Returns the new state."""
        ns, hdr, bid = apply_block_ex(self.params, self.state, self.headers, block_bytes, **kw)
        self.state = ns
        self.headers.append_header(hdr, bid)
        self.blocks.append(block_bytes)
        return ns

    def extend(self, miner, **kw):
        b = self.build(miner, **kw)
        self.accept(b)
        return b
