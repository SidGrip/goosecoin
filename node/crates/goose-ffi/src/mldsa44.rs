//! ML-DSA-44 (FIPS 204, "pure" mode with a context string), the signature scheme of the chain.
//!
//! The construction matches `chain/mldsa.py`: key from a 32-byte seed, signatures are hedged with
//! 32 bytes the caller supplies (pass zeros for a deterministic signature; pass fresh random bytes
//! in production), and the message is bound to the context as `0x00 || len(ctx) || ctx || msg`.

use std::fmt;

pub const PUBLIC_KEY_BYTES: usize = 1312;
pub const SECRET_KEY_BYTES: usize = 2560;
pub const SIGNATURE_BYTES: usize = 2420;
pub const SEED_BYTES: usize = 32;
pub const MAX_CONTEXT_BYTES: usize = 255;

mod sys {
    extern "C" {
        pub fn goose_mldsa44_sizes(out: *mut usize) -> i32;
        pub fn goose_mldsa44_keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> i32;
        pub fn goose_mldsa44_sign(
            sig: *mut u8,
            m: *const u8,
            mlen: usize,
            pre: *const u8,
            prelen: usize,
            rnd: *const u8,
            sk: *const u8,
        ) -> i32;
        pub fn goose_mldsa44_verify(
            sig: *const u8,
            m: *const u8,
            mlen: usize,
            pre: *const u8,
            prelen: usize,
            pk: *const u8,
        ) -> i32;
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(pub [u8; PUBLIC_KEY_BYTES]);

#[derive(Clone, PartialEq, Eq)]
pub struct Signature(pub [u8; SIGNATURE_BYTES]);

/// The secret key. Zeroed when dropped; `Debug` prints no key bytes.
pub struct SecretKey([u8; SECRET_KEY_BYTES]);

impl SecretKey {
    pub fn from_bytes(b: [u8; SECRET_KEY_BYTES]) -> SecretKey {
        SecretKey(b)
    }
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_BYTES] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // Volatile so the compiler cannot drop the writes as "dead stores".
            // SAFETY: `b` is a valid, aligned, exclusive reference to one byte.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}
impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKey({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signature({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// `0x00 || len(ctx) || ctx` (FIPS 204 pure ML-DSA). `None` if the context is over 255 bytes.
fn prefix(ctx: &[u8]) -> Option<Vec<u8>> {
    if ctx.len() > MAX_CONTEXT_BYTES {
        return None;
    }
    let mut p = Vec::with_capacity(2 + ctx.len());
    p.push(0);
    p.push(ctx.len() as u8);
    p.extend_from_slice(ctx);
    Some(p)
}

/// Sizes the C library reports, as `[pk, sk, sig, seed]`. A mismatch with the constants above
/// means the wrong C library got linked.
pub fn c_sizes() -> [usize; 4] {
    let mut out = [0usize; 4];
    // SAFETY: the C function writes exactly four `size_t` values.
    unsafe { sys::goose_mldsa44_sizes(out.as_mut_ptr()) };
    out
}

/// Deterministic key pair from a 32-byte seed (FIPS 204 `KeyGen_internal`).
pub fn keypair_from_seed(seed: &[u8; SEED_BYTES]) -> (PublicKey, SecretKey) {
    let mut pk = [0u8; PUBLIC_KEY_BYTES];
    let mut sk = SecretKey([0u8; SECRET_KEY_BYTES]);
    // SAFETY: pk/sk have exactly the sizes the C code writes, seed is 32 bytes (checked by type).
    let rc = unsafe { sys::goose_mldsa44_keypair(pk.as_mut_ptr(), sk.0.as_mut_ptr(), seed.as_ptr()) };
    assert_eq!(rc, 0, "ML-DSA-44 key generation cannot fail with valid buffers");
    (PublicKey(pk), sk)
}

/// Sign `msg` under context `ctx`. `rnd` is the 32 bytes of hedging randomness.
/// Panics if `ctx` is longer than 255 bytes (a programming error, contexts are constants).
pub fn sign(sk: &SecretKey, msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Signature {
    let pre = prefix(ctx).expect("ML-DSA context must be at most 255 bytes");
    let mut sig = [0u8; SIGNATURE_BYTES];
    // SAFETY: sig/sk/rnd have the sizes the C code uses; msg and pre are valid slices.
    let rc = unsafe {
        sys::goose_mldsa44_sign(
            sig.as_mut_ptr(),
            msg.as_ptr(),
            msg.len(),
            pre.as_ptr(),
            pre.len(),
            rnd.as_ptr(),
            sk.0.as_ptr(),
        )
    };
    assert_eq!(rc, 0, "ML-DSA-44 signing cannot fail with valid buffers");
    Signature(sig)
}

/// Verify a signature. Wrong context, message, key or signature all give `false`.
pub fn verify(pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> bool {
    verify_bytes(&pk.0, msg, ctx, &sig.0)
}

/// Like [`verify`] but from raw byte slices (e.g. straight off the wire); wrong lengths give `false`.
pub fn verify_bytes(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Some(pre) = prefix(ctx) else { return false };
    if pk.len() != PUBLIC_KEY_BYTES || sig.len() != SIGNATURE_BYTES {
        return false;
    }
    // SAFETY: lengths of pk and sig were checked just above; msg and pre are valid slices.
    unsafe {
        sys::goose_mldsa44_verify(
            sig.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            pre.as_ptr(),
            pre.len(),
            pk.as_ptr(),
        ) == 0
    }
}
