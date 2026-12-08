use goose_ffi::mldsa44::*;
use serde::Deserialize;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn arr<const N: usize>(s: &str) -> [u8; N] {
    h(s).try_into().unwrap()
}
fn pk_of(b: &[u8]) -> PublicKey {
    PublicKey(b.try_into().unwrap())
}
fn sig_of(b: &[u8]) -> Signature {
    Signature(b.try_into().unwrap())
}

#[test]
fn sizes_match_the_c_library() {
    assert_eq!(
        c_sizes(),
        [PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES, SEED_BYTES]
    );
    assert_eq!(
        (PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES),
        (1312, 2560, 2420)
    );
}

#[derive(Deserialize)]
struct Native {
    seed: String,
    rnd: String,
    message: String,
    context: String,
    pk: String,
    sk: String,
    sig: String,
}

// mldsa-native's own known answer for ML-DSA-44 (the one its C test suite checks).
#[test]
fn mldsa_native_known_answer() {
    let k: Native = serde_json::from_str(include_str!("vectors/mldsa44_native_kat.json")).unwrap();
    let (pk, sk) = keypair_from_seed(&arr(&k.seed));
    assert_eq!(pk.0.to_vec(), h(&k.pk));
    assert_eq!(sk.as_bytes().to_vec(), h(&k.sk));
    let sig = sign(&sk, &h(&k.message), &h(&k.context), &arr(&k.rnd));
    assert_eq!(sig.0.to_vec(), h(&k.sig));
    assert!(verify(&pk, &h(&k.message), &h(&k.context), &sig));
}

#[derive(Deserialize)]
struct Acvp {
    keygen: Vec<KeyGen>,
    siggen: Vec<SigGen>,
    sigver: Vec<SigVer>,
}
#[derive(Deserialize)]
struct KeyGen {
    seed: String,
    pk: String,
    sk: String,
}
#[derive(Deserialize)]
struct SigGen {
    sk: String,
    message: String,
    context: String,
    signature: String,
}
#[derive(Deserialize)]
struct SigVer {
    pk: String,
    message: String,
    context: String,
    signature: String,
    valid: bool,
    reason: String,
}

// NIST ACVP-Server vectors, ML-DSA-44, pure/external interface (message + context).
#[test]
fn nist_acvp_keygen_siggen_sigver() {
    let a: Acvp = serde_json::from_str(include_str!("vectors/mldsa44_acvp.json")).unwrap();
    assert!(a.keygen.len() >= 8 && a.siggen.len() >= 8 && a.sigver.len() >= 8);
    for k in &a.keygen {
        let (pk, sk) = keypair_from_seed(&arr(&k.seed));
        assert_eq!(pk.0.to_vec(), h(&k.pk), "keygen pk");
        assert_eq!(sk.as_bytes().to_vec(), h(&k.sk), "keygen sk");
    }
    for s in &a.siggen {
        let sk = SecretKey::from_bytes(arr(&s.sk));
        let sig = sign(&sk, &h(&s.message), &h(&s.context), &[0u8; 32]); // "deterministic" = rnd of zeros
        assert_eq!(sig.0.to_vec(), h(&s.signature), "siggen");
    }
    let (mut ok, mut bad) = (0, 0);
    for v in &a.sigver {
        let got = verify_bytes(&h(&v.pk), &h(&v.message), &h(&v.context), &h(&v.signature));
        assert_eq!(got, v.valid, "sigver: {}", v.reason);
        if v.valid {
            ok += 1
        } else {
            bad += 1
        }
    }
    assert!(ok >= 1 && bad >= 4);
}

#[test]
fn must_reject_cases() {
    let (pk, sk) = keypair_from_seed(&[7u8; 32]);
    let (other_pk, _) = keypair_from_seed(&[8u8; 32]);
    let (msg, ctx) = (b"pay 5 geese".as_slice(), b"goosecoin tx".as_slice());
    let sig = sign(&sk, msg, ctx, &[0u8; 32]);
    assert!(verify(&pk, msg, ctx, &sig));

    // hedging changes the signature but both verify
    let sig2 = sign(&sk, msg, ctx, &[9u8; 32]);
    assert_ne!(sig.0, sig2.0);
    assert!(verify(&pk, msg, ctx, &sig2));
    assert_eq!(sig.0, sign(&sk, msg, ctx, &[0u8; 32]).0, "same rnd, same signature");

    let mut flipped = sig.clone();
    flipped.0[1000] ^= 1;
    assert!(!verify(&pk, msg, ctx, &flipped), "flipped signature bit");
    assert!(!verify(&pk, msg, b"goosecoin message", &sig), "wrong context");
    assert!(!verify(&pk, msg, b"", &sig), "empty context");
    assert!(!verify(&pk, b"pay 6 geese", ctx, &sig), "wrong message");
    assert!(!verify(&other_pk, msg, ctx, &sig), "wrong key");
    assert!(
        !verify_bytes(&pk.0, msg, ctx, &sig.0[..SIGNATURE_BYTES - 1]),
        "truncated signature"
    );
    let mut longer = sig.0.to_vec();
    longer.push(0);
    assert!(!verify_bytes(&pk.0, msg, ctx, &longer), "extended signature");
    assert!(!verify_bytes(&pk.0[1..], msg, ctx, &sig.0), "truncated key");
    assert!(!verify_bytes(&pk.0, msg, &[0u8; 256], &sig.0), "context over 255 bytes");
    assert!(
        verify(&pk, b"", ctx, &sign(&sk, b"", ctx, &[1u8; 32])),
        "empty message is fine"
    );
}

#[test]
fn secret_key_debug_is_redacted_and_drop_zeroes() {
    let (_, sk) = keypair_from_seed(&[1u8; 32]);
    assert_eq!(format!("{sk:?}"), "SecretKey(<redacted>)");
    assert!(sk.as_bytes().iter().any(|&b| b != 0));
    let mut sk = std::mem::ManuallyDrop::new(sk);
    // SAFETY: the key is dropped exactly once (ManuallyDrop stops the automatic drop) and the
    // memory stays valid, so we can look at what Drop left behind.
    unsafe { std::ptr::drop_in_place(&mut *sk) };
    assert!(
        sk.as_bytes().iter().all(|&b| b == 0),
        "secret key bytes were not zeroed"
    );
}

#[derive(Deserialize)]
struct Golden {
    cases: Vec<GoldenCase>,
}
#[derive(Deserialize)]
struct GoldenCase {
    seed: String,
    pk: String,
    message: String,
    context: String,
    rnd: String,
    sig: String,
}

// Byte-for-byte against chain/lib/libmldsa44.so + chain/mldsa.py from the PQ-signature branch.
#[test]
fn matches_the_python_side_library() {
    let g: Golden = serde_json::from_str(include_str!("vectors/mldsa44_golden.json")).unwrap();
    assert!(g.cases.len() >= 6);
    for c in &g.cases {
        let (pk, sk) = keypair_from_seed(&arr(&c.seed));
        assert_eq!(pk.0.to_vec(), h(&c.pk), "public key");
        let sig = sign(&sk, &h(&c.message), &h(&c.context), &arr(&c.rnd));
        assert_eq!(sig.0.to_vec(), h(&c.sig), "signature");
        assert!(verify(
            &pk_of(&h(&c.pk)),
            &h(&c.message),
            &h(&c.context),
            &sig_of(&h(&c.sig))
        ));
    }
}
