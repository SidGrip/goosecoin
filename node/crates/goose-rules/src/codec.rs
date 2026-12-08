//! 01 §5 to §8, §10: the exact bytes of a header, a body and each transaction, and strict decoding
//! that rejects every non-canonical form. Mirrors `chain3/goose3/codec.py`.

use crate::errors::CodecError;
use crate::hash::{Addr, Hash, Tagged};
use crate::params::{Params, ORACLE_COUNT, ORACLE_SET_K};

/// 01 §5: the length of a format-1 header. A format-2 header is [`HEADER_LEN_XMRIG`]; use [`header_len`] for
/// the length of a network's header.
pub const HEADER_LEN: usize = 194;
/// 01 §5: the length of a format-2 header.
pub const HEADER_LEN_XMRIG: usize = 190;
/// 01 §5: where stock XMRig writes its 4-byte nonce, the offset of the nonce in a format-2 header.
pub const XMRIG_NONCE_AT: usize = 39;
/// 06 §1: HEADER_FORMAT 1 (194 bytes, 8-byte nonce at byte 186) and 2 (190 bytes, 4-byte nonce at byte 39).
pub const HEADER_CLASSIC: u8 = 1;
pub const HEADER_XMRIG: u8 = 2;

/// 01 §5: the length of a header of the given format (194 in format 1, 190 in format 2).
pub fn header_len(fmt: u8) -> usize {
    if fmt == HEADER_XMRIG {
        HEADER_LEN_XMRIG
    } else {
        HEADER_LEN
    }
}

/// 01 §5: (offset, size in bytes) of the nonce in a header of the given format. Little-endian in both:
/// (186, 8) in format 1 and (39, 4) in format 2.
pub fn nonce_span(fmt: u8) -> (usize, usize) {
    if fmt == HEADER_XMRIG {
        (XMRIG_NONCE_AT, 4)
    } else {
        (HEADER_LEN - 8, 8)
    }
}

pub const PK_LEN: usize = 1312;
pub const SIG_LEN: usize = 2420;
pub const TX_SEND: u8 = 0x01;
pub const TX_ORACLE_SET: u8 = 0x04;
pub const SEND_CORE_LEN: usize = 89;
pub const MAX_MILLI: u64 = (1 << 63) - 1;

// 01 §8, the table under framing rule 1: the smallest entry that can be framed.
pub const MIN_SPLIT_LEN: u64 = 36;
pub const MIN_SNAPSHOT_LEN: u64 = 60;
pub const MIN_CONFIRM_LEN: u64 = 37;
pub const MIN_ENTRY_LEN: u64 = 16;
pub const MIN_TX_LEN: u64 = 2431;

/// Little-endian writer.
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u8(&mut self, x: u8) -> &mut Self {
        self.0.push(x);
        self
    }
    pub fn u16(&mut self, x: u16) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn u32(&mut self, x: u32) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn u64(&mut self, x: u64) -> &mut Self {
        self.0.extend_from_slice(&x.to_le_bytes());
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
}

/// Reads exactly what is there; every read past the end is a CodecError.
pub struct Reader<'a> {
    pub b: &'a [u8],
    pub pos: usize,
}

const TRUNC: CodecError = CodecError("truncated");

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Reader<'a> {
        Reader { b, pos: 0 }
    }
    pub fn left(&self) -> usize {
        self.b.len() - self.pos
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if n > self.left() {
            return Err(TRUNC);
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn arr<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    pub fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    /// 01 §8 framing rule 1: a count whose entries do not fit in the bytes that remain is refused
    /// before anything is reserved.
    fn count(&mut self, min_entry: u64) -> Result<usize, CodecError> {
        let n = self.u32()? as u64;
        if n * min_entry > self.left() as u64 {
            return Err(CodecError("count needs more bytes than remain"));
        }
        Ok(n as usize)
    }
}

// ---------------------------------------------------------------- header (01 §5)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u16,
    pub height: u64,
    pub prev: Hash,
    pub time: u64,
    pub target: [u8; 32],
    pub miner: Addr,
    pub body_root: Hash,
    pub state_root: Hash,
    pub extranonce: u64,
    pub nonce: u64,
}

impl Header {
    /// The 194 bytes of a format-1 header. For a network whose HEADER_FORMAT is not known to be 1, use
    /// [`Header::encode_for`].
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut w = Writer(Vec::with_capacity(HEADER_LEN));
        w.u16(self.version)
            .u64(self.height)
            .bytes(&self.prev)
            .u64(self.time)
            .bytes(&self.target);
        w.bytes(&self.miner)
            .bytes(&self.body_root)
            .bytes(&self.state_root)
            .u64(self.extranonce)
            .u64(self.nonce);
        w.0.try_into().unwrap()
    }

    /// 01 §5: the header in the given format. In format 2 `prev` is written in two parts around the 4-byte
    /// nonce; a nonce that does not fit in 32 bits cannot be written (an error, never a truncation).
    pub fn encode_for(&self, fmt: u8) -> Result<Vec<u8>, CodecError> {
        if fmt != HEADER_XMRIG {
            return Ok(self.encode().to_vec());
        }
        if self.nonce > u32::MAX as u64 {
            return Err(CodecError("a format-2 nonce is 32 bits"));
        }
        let mut w = Writer(Vec::with_capacity(HEADER_LEN_XMRIG));
        w.u16(self.version).u64(self.height).bytes(&self.prev[..29]);
        w.u32(self.nonce as u32).bytes(&self.prev[29..]);
        w.u64(self.time).bytes(&self.target).bytes(&self.miner);
        w.bytes(&self.body_root).bytes(&self.state_root).u64(self.extranonce);
        debug_assert_eq!(w.0.len(), HEADER_LEN_XMRIG);
        Ok(w.0)
    }

    /// 01 §5: a header of the given format (190 bytes in format 2, 194 otherwise); every value of every
    /// field is encodable.
    pub fn decode_for(b: &[u8], fmt: u8) -> Result<Header, CodecError> {
        if fmt != HEADER_XMRIG {
            return Header::decode(b);
        }
        if b.len() != HEADER_LEN_XMRIG {
            return Err(CodecError("a format-2 header is exactly 190 bytes"));
        }
        let mut r = Reader::new(b);
        let version = r.u16()?;
        let height = r.u64()?;
        let prev_a: [u8; 29] = r.arr()?;
        let nonce = r.u32()? as u64;
        let prev_b: [u8; 3] = r.arr()?;
        let mut prev = [0u8; 32];
        prev[..29].copy_from_slice(&prev_a);
        prev[29..].copy_from_slice(&prev_b);
        Ok(Header {
            version,
            height,
            prev,
            time: r.u64()?,
            target: r.arr()?,
            miner: r.arr()?,
            body_root: r.arr()?,
            state_root: r.arr()?,
            extranonce: r.u64()?,
            nonce,
        })
    }

    /// The header is exactly 194 bytes; every value of every field is encodable.
    pub fn decode(b: &[u8]) -> Result<Header, CodecError> {
        if b.len() != HEADER_LEN {
            return Err(CodecError("a header is exactly 194 bytes"));
        }
        let mut r = Reader::new(b);
        Ok(Header {
            version: r.u16()?,
            height: r.u64()?,
            prev: r.arr()?,
            time: r.u64()?,
            target: r.arr()?,
            miner: r.arr()?,
            body_root: r.arr()?,
            state_root: r.arr()?,
            extranonce: r.u64()?,
            nonce: r.u64()?,
        })
    }
}

/// 01 §5: block_id = H("block", header bytes)
pub fn block_id(p: &Params, header_bytes: &[u8]) -> Hash {
    p.h("block", header_bytes)
}

// ---------------------------------------------------------------- transactions (01 §7)

/// 01 §7.1. `pk` is present if and only if nonce == 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Send {
    pub from: Addr,
    pub to: Addr,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub pk: Option<Vec<u8>>,
    pub sig: Vec<u8>,
}

impl Send {
    /// type || from || to || amount || fee || nonce (89 bytes)
    pub fn core(&self) -> Vec<u8> {
        let mut w = Writer(Vec::with_capacity(SEND_CORE_LEN));
        w.u8(TX_SEND)
            .bytes(&self.from)
            .bytes(&self.to)
            .u64(self.amount)
            .u64(self.fee)
            .u64(self.nonce);
        w.0
    }
}

/// 01 §7.4, admin entry: the keys that sign snapshots from ORACLE_DELAY_BLOCKS blocks later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleSetTx {
    pub n: u64,
    pub k: u8,
    pub keys: Vec<Vec<u8>>,
    pub sig: Vec<u8>,
}

impl OracleSetTx {
    pub fn core(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.u8(TX_ORACLE_SET).u64(self.n).u8(self.k).u8(self.keys.len() as u8);
        for k in &self.keys {
            w.bytes(k);
        }
        w.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tx {
    Send(Send),
    OracleSet(OracleSetTx),
}

impl Tx {
    pub fn type_byte(&self) -> u8 {
        match self {
            Tx::Send(_) => TX_SEND,
            Tx::OracleSet(_) => TX_ORACLE_SET,
        }
    }
    /// Every byte before `sig`.
    pub fn core(&self) -> Vec<u8> {
        match self {
            Tx::Send(t) => t.core(),
            Tx::OracleSet(t) => t.core(),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.core();
        match self {
            Tx::Send(t) => {
                if t.nonce == 0 {
                    v.extend_from_slice(t.pk.as_deref().unwrap_or(&[]));
                }
                v.extend_from_slice(&t.sig);
            }
            Tx::OracleSet(t) => v.extend_from_slice(&t.sig),
        }
        v
    }
    pub fn txid(&self, p: &Params) -> Hash {
        p.h("txid", &self.core())
    }
    pub fn tx_hash(&self, p: &Params) -> Hash {
        p.h("tx", &self.encode())
    }
}

// ---------------------------------------------------------------- body (01 §6)

/// 08 §3.2. `confirms` are (user_id, addr, how), `entries` (user_id, milli, team), `sigs` one
/// signature for each set bit of `signers`, lowest bit first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub ver: u8,
    pub kind: u8,
    pub project: u8,
    pub export_time: u64,
    pub base_height: u64,
    pub file_hash: Hash,
    pub confirms: Vec<(u32, Addr, u8)>,
    pub entries: Vec<(u32, u64, u32)>,
    pub signers: u8,
    pub sigs: Vec<Vec<u8>>,
}

impl Snapshot {
    /// Every byte before `signers`.
    pub fn core(&self) -> Vec<u8> {
        let mut w = Writer(Vec::with_capacity(
            59 + 37 * self.confirms.len() + 16 * self.entries.len(),
        ));
        w.u8(self.ver)
            .u8(self.kind)
            .u8(self.project)
            .u64(self.export_time)
            .u64(self.base_height);
        w.bytes(&self.file_hash).u32(self.confirms.len() as u32);
        for (u, a, how) in &self.confirms {
            w.u32(*u).bytes(a).u8(*how);
        }
        w.u32(self.entries.len() as u32);
        for (u, m, t) in &self.entries {
            w.u32(*u).u64(*m).u32(*t);
        }
        w.0
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.core();
        v.push(self.signers);
        for s in &self.sigs {
            v.extend_from_slice(s);
        }
        v
    }
    pub fn signer_positions(&self) -> Vec<usize> {
        (0..8).filter(|i| self.signers >> i & 1 == 1).collect()
    }
}

/// A body, with the bytes of its sections as they were read (or written).
#[derive(Clone, Debug)]
pub struct Body {
    pub split: Vec<(Addr, u32)>,
    pub sci_version: u8,
    pub snapshots: Vec<Snapshot>,
    pub txs: Vec<Tx>,
    /// (split section, science section, each transaction)
    pub sections: (Vec<u8>, Vec<u8>, Vec<Vec<u8>>),
}

impl Body {
    /// A body made from its lists; its bytes are written from them.
    pub fn new(split: Vec<(Addr, u32)>, snapshots: Vec<Snapshot>, txs: Vec<Tx>) -> Body {
        let mut s = Writer(Vec::new());
        s.u32(split.len() as u32);
        for (a, w) in &split {
            s.bytes(a).u32(*w);
        }
        let mut c = Writer(Vec::new());
        c.u8(1).u32(snapshots.len() as u32);
        for x in &snapshots {
            c.bytes(&x.encode());
        }
        let raws = txs.iter().map(|t| t.encode()).collect();
        Body {
            split,
            sci_version: 1,
            snapshots,
            txs,
            sections: (s.0, c.0, raws),
        }
    }

    pub fn snapshot(&self) -> Option<&Snapshot> {
        self.snapshots.first()
    }

    pub fn encode(&self) -> Vec<u8> {
        let (s, c, txs) = &self.sections;
        let mut v = Vec::with_capacity(s.len() + c.len() + 4 + txs.iter().map(|t| t.len()).sum::<usize>());
        v.extend_from_slice(s);
        v.extend_from_slice(c);
        v.extend_from_slice(&(txs.len() as u32).to_le_bytes());
        for t in txs {
            v.extend_from_slice(t);
        }
        v
    }
}

/// 01 §6.4
pub fn body_root(p: &Params, body: &Body) -> Hash {
    let (s, c, txs) = &body.sections;
    let split_hash = p.h("split", s);
    let science_hash = p.h("science", c);
    let mut t = Tagged::new(&p.net_id, "txs");
    t.update(&(txs.len() as u32).to_le_bytes());
    for raw in txs {
        t.update(&p.h("tx", raw));
    }
    let txs_hash = t.finish();
    let mut data = Vec::with_capacity(96);
    data.extend_from_slice(&split_hash);
    data.extend_from_slice(&science_hash);
    data.extend_from_slice(&txs_hash);
    p.h("body", &data)
}

/// 01 §8 stage 1 (02 §4.2): find where every section and entry starts and ends, and nothing else.
/// The content may still break the content rules: [`check_content`] is the second stage.
pub fn frame_body(_version: u16, data: &[u8]) -> Result<Body, CodecError> {
    let mut r = Reader::new(data);
    // 6.1 split section
    let n = r.count(MIN_SPLIT_LEN)?;
    let mut split = Vec::with_capacity(n);
    for _ in 0..n {
        split.push((r.arr::<32>()?, r.u32()?));
    }
    let split_end = r.pos;
    // 6.2 science section. 01 §9: only version 1 defines a science section list (sci_version 1).
    let sci_version = r.u8()?;
    if sci_version != 1 {
        return Err(CodecError("sci_version is not a known value"));
    }
    let n = r.count(MIN_SNAPSHOT_LEN)?;
    let mut snapshots = Vec::with_capacity(n);
    for _ in 0..n {
        snapshots.push(frame_snapshot(&mut r)?);
    }
    let sci_end = r.pos;
    // 6.3 transaction section
    let n = r.count(MIN_TX_LEN)?;
    let mut txs = Vec::with_capacity(n);
    let mut raws = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = r.pos;
        txs.push(frame_tx(&mut r)?);
        raws.push(data[t0..r.pos].to_vec());
    }
    if r.left() != 0 {
        return Err(CodecError("bytes left over after the last transaction"));
    }
    Ok(Body {
        split,
        sci_version,
        snapshots,
        txs,
        sections: (data[..split_end].to_vec(), data[split_end..sci_end].to_vec(), raws),
    })
}

fn frame_snapshot(r: &mut Reader) -> Result<Snapshot, CodecError> {
    let ver = r.u8()?;
    let kind = r.u8()?;
    let project = r.u8()?;
    let export_time = r.u64()?;
    let base_height = r.u64()?;
    let file_hash = r.arr()?;
    let cc = r.count(MIN_CONFIRM_LEN)?;
    let mut confirms = Vec::with_capacity(cc);
    for _ in 0..cc {
        confirms.push((r.u32()?, r.arr()?, r.u8()?));
    }
    let ec = r.count(MIN_ENTRY_LEN)?;
    let mut entries = Vec::with_capacity(ec);
    for _ in 0..ec {
        entries.push((r.u32()?, r.u64()?, r.u32()?));
    }
    let signers = r.u8()?;
    let mut sigs = Vec::new();
    for _ in 0..signers.count_ones() {
        sigs.push(r.take(SIG_LEN)?.to_vec());
    }
    Ok(Snapshot {
        ver,
        kind,
        project,
        export_time,
        base_height,
        file_hash,
        confirms,
        entries,
        signers,
        sigs,
    })
}

fn frame_tx(r: &mut Reader) -> Result<Tx, CodecError> {
    match r.u8()? {
        TX_SEND => {
            let from = r.arr()?;
            let to = r.arr()?;
            let amount = r.u64()?;
            let fee = r.u64()?;
            let nonce = r.u64()?;
            let pk = if nonce == 0 {
                Some(r.take(PK_LEN)?.to_vec())
            } else {
                None
            };
            let sig = r.take(SIG_LEN)?.to_vec();
            Ok(Tx::Send(Send {
                from,
                to,
                amount,
                fee,
                nonce,
                pk,
                sig,
            }))
        }
        TX_ORACLE_SET => {
            let n = r.u64()?;
            let k = r.u8()?;
            let count = r.u8()? as usize;
            if count * PK_LEN > r.left() {
                return Err(CodecError("count needs more bytes than remain"));
            }
            let mut keys = Vec::with_capacity(count);
            for _ in 0..count {
                keys.push(r.take(PK_LEN)?.to_vec());
            }
            let sig = r.take(SIG_LEN)?.to_vec();
            Ok(Tx::OracleSet(OracleSetTx { n, k, keys, sig }))
        }
        // 0x10 to 0x1F are reserved and not activated; anything else is unknown (01 §7).
        _ => Err(CodecError("unknown transaction type")),
    }
}

fn ascending<T, K: PartialOrd>(items: &[T], key: impl Fn(&T) -> K) -> bool {
    items.windows(2).all(|w| key(&w[0]) < key(&w[1]))
}

/// 01 §8 stage 2 (02 §5.0): the content rules.
pub fn check_content(p: &Params, body: &Body) -> Result<(), CodecError> {
    if body.split.len() as u64 > p.max_split || body.snapshots.len() > 1 || body.txs.len() as u64 > p.max_txs {
        return Err(CodecError("count over its maximum"));
    }
    if !ascending(&body.split, |e| e.0) {
        return Err(CodecError("split not strictly ascending"));
    }
    for &(_, w) in &body.split {
        if !(1 <= w as u64 && w as u64 <= p.max_weight) {
            return Err(CodecError("weight out of range"));
        }
    }
    for sn in &body.snapshots {
        if sn.confirms.len() as u64 > p.max_snap_confirms || sn.entries.len() as u64 > p.max_snap_entries {
            return Err(CodecError("count over its maximum"));
        }
        // 08a §3: the project is one of SCI_PROJECTS
        if sn.ver != 1 || sn.kind != 1 || p.team_of(sn.project).is_none() {
            return Err(CodecError("snapshot ver, kind or project out of range"));
        }
        if !ascending(&sn.confirms, |e| e.0) {
            return Err(CodecError("confirms not strictly ascending"));
        }
        for &(u, _, how) in &sn.confirms {
            if u < 1 || how > 2 {
                return Err(CodecError("confirm user_id or how out of range"));
            }
        }
        if !ascending(&sn.entries, |e| e.0) {
            return Err(CodecError("entries not strictly ascending"));
        }
        for &(_, milli, _) in &sn.entries {
            if milli > MAX_MILLI {
                return Err(CodecError("milli over 2^63 - 1"));
            }
        }
    }
    for t in &body.txs {
        if let Tx::OracleSet(o) = t {
            // 01 §7.4: always 2 of 3 keys (MAX_ORACLES is at least 3, 06 §1)
            if o.keys.len() != ORACLE_COUNT {
                return Err(CodecError("oracle set count is not 3"));
            }
            if o.k != ORACLE_SET_K {
                return Err(CodecError("oracle set k is not 2"));
            }
            if !ascending(&o.keys, |k| k.clone()) {
                return Err(CodecError("oracle keys not strictly ascending"));
            }
        }
    }
    Ok(())
}

/// Both stages in one call.
pub fn decode_body(p: &Params, version: u16, data: &[u8]) -> Result<Body, CodecError> {
    let b = frame_body(version, data)?;
    check_content(p, &b)?;
    Ok(b)
}

/// 01 §10: lowercase hex only, even length, nothing else.
pub fn from_hex(s: &str) -> Result<Vec<u8>, CodecError> {
    let bad = CodecError("not lowercase hex");
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err(bad);
    }
    let nib = |c: u8| if c.is_ascii_digit() { c - b'0' } else { c - b'a' + 10 };
    Ok(s.as_bytes().chunks(2).map(|c| nib(c[0]) << 4 | nib(c[1])).collect())
}

pub fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * b.len());
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}
