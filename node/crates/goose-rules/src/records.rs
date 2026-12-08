//! 08 §10.1 and §10.2: the records a wallet signs and sends to the oracles: the request (a sign-up
//! or a move, with an optional agreement of the address the user pays now) and the keep record.
//! No node ever sees these records, so nothing here can make a block invalid.
//! Mirrors `chain3/goose3/records.py`.

use crate::crypto::{self, SecretKey};
use crate::errors::CodecError;
use crate::hash::{address_of, is_reserved, Addr};
use crate::params::Params;

pub const PK_LEN: usize = 1312;
pub const SIG_LEN: usize = 2420;
pub const CORE_LEN: usize = 46;
pub const REQUEST_LEN: usize = 3_779;
pub const REQUEST_LEN_AGREED: usize = 7_511;
pub const KEEP_LEN: usize = 3_778;

fn core(ver: u8, project: u8, user_id: u32, addr: &Addr, made: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(CORE_LEN);
    v.push(ver);
    v.push(project);
    v.extend_from_slice(&user_id.to_le_bytes());
    v.extend_from_slice(addr);
    v.extend_from_slice(&made.to_le_bytes());
    v
}

/// 08 §10.1: `user_id` is to pay `addr`; with `agreed` the record also holds the key and signature of
/// the address the user pays now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub ver: u8,
    pub project: u8,
    pub user_id: u32,
    pub addr: Addr,
    pub made: u64,
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
    pub agreed: u8,
    pub old_pk: Option<Vec<u8>>,
    pub old_sig: Option<Vec<u8>>,
}

impl Request {
    pub fn core(&self) -> Vec<u8> {
        core(self.ver, self.project, self.user_id, &self.addr, self.made)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.core();
        v.extend_from_slice(&self.pk);
        v.extend_from_slice(&self.sig);
        v.push(self.agreed);
        if self.agreed == 1 {
            v.extend_from_slice(self.old_pk.as_deref().unwrap_or(&[]));
            v.extend_from_slice(self.old_sig.as_deref().unwrap_or(&[]));
        }
        v
    }
}

/// 08 §10.2: the wallet the user pays now says that a waiting move is to be dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keep {
    pub ver: u8,
    pub project: u8,
    pub user_id: u32,
    pub addr: Addr,
    pub made: u64,
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
}

impl Keep {
    pub fn core(&self) -> Vec<u8> {
        core(self.ver, self.project, self.user_id, &self.addr, self.made)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.core();
        v.extend_from_slice(&self.pk);
        v.extend_from_slice(&self.sig);
        v
    }
}

fn head(b: &[u8]) -> Result<(u8, u8, u32, Addr, u64), CodecError> {
    let (ver, project) = (b[0], b[1]);
    let user_id = u32::from_le_bytes(b[2..6].try_into().unwrap());
    let addr: Addr = b[6..38].try_into().unwrap();
    let made = u64::from_le_bytes(b[38..46].try_into().unwrap());
    if ver != 1 || project != 1 {
        return Err(CodecError("ver and project must be 1"));
    }
    if user_id < 1 {
        return Err(CodecError("user_id must be at least 1"));
    }
    Ok((ver, project, user_id, addr, made))
}

/// The layout of 08 §10.1, strictly.
pub fn decode_request(b: &[u8]) -> Result<Request, CodecError> {
    if b.len() != REQUEST_LEN && b.len() != REQUEST_LEN_AGREED {
        return Err(CodecError("a request is 3,779 bytes, or 7,511 with the agreement"));
    }
    let (ver, project, user_id, addr, made) = head(b)?;
    if is_reserved(&addr) {
        return Err(CodecError("addr is reserved"));
    }
    let pk = b[CORE_LEN..CORE_LEN + PK_LEN].to_vec();
    let sig = b[CORE_LEN + PK_LEN..CORE_LEN + PK_LEN + SIG_LEN].to_vec();
    let agreed = b[REQUEST_LEN - 1];
    if agreed > 1 {
        return Err(CodecError("agreed must be 0 or 1"));
    }
    if (agreed == 1) != (b.len() == REQUEST_LEN_AGREED) {
        return Err(CodecError("the length does not fit the value of agreed"));
    }
    let (old_pk, old_sig) = if agreed == 1 {
        (
            Some(b[REQUEST_LEN..REQUEST_LEN + PK_LEN].to_vec()),
            Some(b[REQUEST_LEN + PK_LEN..].to_vec()),
        )
    } else {
        (None, None)
    };
    Ok(Request {
        ver,
        project,
        user_id,
        addr,
        made,
        pk,
        sig,
        agreed,
        old_pk,
        old_sig,
    })
}

/// The layout of 08 §10.2, strictly.
pub fn decode_keep(b: &[u8]) -> Result<Keep, CodecError> {
    if b.len() != KEEP_LEN {
        return Err(CodecError("a keep record is 3,778 bytes"));
    }
    let (ver, project, user_id, addr, made) = head(b)?;
    Ok(Keep {
        ver,
        project,
        user_id,
        addr,
        made,
        pk: b[CORE_LEN..CORE_LEN + PK_LEN].to_vec(),
        sig: b[CORE_LEN + PK_LEN..].to_vec(),
    })
}

fn msg(p: &Params, core: &[u8]) -> Vec<u8> {
    let mut m = p.chain_id().to_vec();
    m.extend_from_slice(core);
    m
}

/// A request signed with the key of `addr` under CTX_BIND; `old` adds the agreement (CTX_AGREE).
pub fn sign_request(
    p: &Params,
    user_id: u32,
    addr: Addr,
    made: u64,
    pk: Vec<u8>,
    sk: &SecretKey,
    old: Option<(Vec<u8>, &SecretKey)>,
) -> Request {
    let mut r = Request {
        ver: 1,
        project: 1,
        user_id,
        addr,
        made,
        pk,
        sig: Vec::new(),
        agreed: 0,
        old_pk: None,
        old_sig: None,
    };
    let m = msg(p, &r.core());
    r.sig = crypto::sign(sk, &m, &p.ctx_bind, &[0; 32]);
    if let Some((old_pk, old_sk)) = old {
        r.agreed = 1;
        r.old_pk = Some(old_pk);
        r.old_sig = Some(crypto::sign(old_sk, &m, &p.ctx_agree, &[0; 32]));
    }
    r
}

/// A keep record signed with the key of `addr` under CTX_KEEP.
pub fn sign_keep(p: &Params, user_id: u32, addr: Addr, made: u64, pk: Vec<u8>, sk: &SecretKey) -> Keep {
    let mut k = Keep {
        ver: 1,
        project: 1,
        user_id,
        addr,
        made,
        pk,
        sig: Vec::new(),
    };
    k.sig = crypto::sign(sk, &msg(p, &k.core()), &p.ctx_keep, &[0; 32]);
    k
}

/// (ok, agreement_ok): `ok` if A(pk) == addr and sig verifies (CTX_BIND); `agreement_ok` if the
/// record carries an agreement whose old_sig verifies (CTX_AGREE) under old_pk.
pub fn verify_request(p: &Params, r: &Request) -> (bool, bool) {
    let m = msg(p, &r.core());
    let ok = address_of(&r.pk) == r.addr && crypto::verify(&r.pk, &m, &p.ctx_bind, &r.sig);
    let agreement_ok = r.agreed == 1
        && crypto::verify(
            r.old_pk.as_deref().unwrap_or(&[]),
            &m,
            &p.ctx_agree,
            r.old_sig.as_deref().unwrap_or(&[]),
        );
    (ok, agreement_ok)
}

/// 08 §10.1: the agreement counts only if A(old_pk) is the address the user pays in the state a
/// snapshot is built on.
pub fn agreement_counts(r: &Request, current_addr: &Addr) -> bool {
    r.agreed == 1 && r.old_pk.as_deref().is_some_and(|k| address_of(k) == *current_addr)
}

/// A(pk) == addr and sig verifies under CTX_KEEP.
pub fn verify_keep(p: &Params, k: &Keep) -> bool {
    address_of(&k.pk) == k.addr && crypto::verify(&k.pk, &msg(p, &k.core()), &p.ctx_keep, &k.sig)
}
