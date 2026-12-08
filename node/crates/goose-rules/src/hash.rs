//! 01 §2: SHA3-256 with a domain tag per kind of data, and 01 §3: the address of a key.
//! Mirrors `chain3/goose3/hashing.py`.

use sha3::{Digest, Sha3_256};

pub type Hash = [u8; 32];
pub type Addr = [u8; 32];

/// The kinds a network's tags must fit (06 §1: every tag shorter than 256 bytes).
pub const KINDS: &[&str] = &[
    "block",
    "body",
    "split",
    "science",
    "txs",
    "tx",
    "txid",
    "leaf",
    "held",
    "state",
    "oracles",
    "sci-user",
    "sci-users",
    "ext",
    "params",
    "admin-key",
    "randomx-key",
    "pow-test",
];

/// u8(len(tag)) || tag, tag = ASCII(net_id) || "/" || ASCII(kind). None if the tag is longer than 255 bytes.
pub fn prefix(net_id: &str, kind: &str) -> Option<Vec<u8>> {
    let len = net_id.len() + 1 + kind.len();
    if len > 255 {
        return None;
    }
    let mut v = Vec::with_capacity(1 + len);
    v.push(len as u8);
    v.extend_from_slice(net_id.as_bytes());
    v.push(b'/');
    v.extend_from_slice(kind.as_bytes());
    Some(v)
}

/// A running H(kind, ...): feed the data in parts.
pub struct Tagged(Sha3_256);

impl Tagged {
    pub fn new(net_id: &str, kind: &str) -> Tagged {
        let p = prefix(net_id, kind).expect("hash tag longer than 255 bytes (06 §1 refuses such a NET_ID)");
        let mut s = Sha3_256::new();
        s.update(&p);
        Tagged(s)
    }
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.update(data);
        self
    }
    pub fn finish(self) -> Hash {
        self.0.finalize().into()
    }
}

/// H(kind, data) = SHA3-256( u8(len(tag(kind))) || tag(kind) || data )
pub fn h(net_id: &str, kind: &str, data: &[u8]) -> Hash {
    let mut t = Tagged::new(net_id, kind);
    t.update(data);
    t.finish()
}

/// Plain SHA3-256 of one byte string.
pub fn sha3(data: &[u8]) -> Hash {
    Sha3_256::digest(data).into()
}

/// 01 §3: A(pk) = SHA3-256( "goosecoin|addr|" || pk ). Does not depend on the network.
pub fn address_of(pk: &[u8]) -> Addr {
    let mut s = Sha3_256::new();
    s.update(b"goosecoin|addr|");
    s.update(pk);
    s.finalize().into()
}

/// Reserved addresses (01 §3): every address whose first 31 bytes are zero.
pub fn is_reserved(addr: &Addr) -> bool {
    addr[..31].iter().all(|&b| b == 0)
}

pub const BURN: Addr = [0; 32];
pub const POOL: Addr = {
    let mut a = [0; 32];
    a[31] = 1;
    a
};
pub const VAULT: Addr = {
    let mut a = [0; 32];
    a[31] = 2;
    a
};
pub const ZERO32: Hash = [0; 32];
