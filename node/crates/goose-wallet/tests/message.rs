//! Signed messages (node/docs/SIGNED-MESSAGES.md): a fixed proof any other checker (a Discord bot in
//! JavaScript or Python) can test against, and the ways a proof must fail.

use goose_rules::crypto;
use goose_wallet::{keys::Keys, message, params};

fn secret(n: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[24..].copy_from_slice(&n.to_be_bytes());
    s
}

const VECTOR_TEXT: &str =
    "GOOSECOIN Discord check: server 1576794895727992945, user 42, code 7f3a9c, until 2026-12-02 15:00 UTC";

/// The proof of secret 1 over VECTOR_TEXT, signed with the 32 random bytes zero (01 §4), so it is
/// the same every time. `GOOSE_WRITE_VECTORS=1` writes the file again.
#[test]
fn fixed_vector() {
    let (pk, sk) = crypto::wallet_keys(&secret(1));
    let sig = crypto::sign(&sk, &message::signed_bytes(VECTOR_TEXT), message::CONTEXT, &[0; 32]);
    let proof = message::armor(VECTOR_TEXT, &pk, &sig);
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/signed-message-1.txt");
    if std::env::var("GOOSE_WRITE_VECTORS").as_deref() == Ok("1") {
        std::fs::write(path, &proof).unwrap();
    }
    // a Windows checkout may turn the file's line ends into \r\n
    assert_eq!(std::fs::read_to_string(path).unwrap().replace("\r\n", "\n"), proof);
    let v = message::verify(&proof).unwrap();
    assert_eq!(v.message, VECTOR_TEXT);
    assert_eq!(v.address, Keys::from_secret(&secret(1)).address());
}

#[test]
fn sign_then_verify_and_tolerant_reading() {
    let k = Keys::from_secret(&secret(7));
    let proof = message::sign(&k, "I hold this wallet 🪿").unwrap();
    assert_eq!(message::verify(&proof).unwrap().address, k.address());
    // pasted with Windows line ends, blanks, and chat text around it
    let pasted = format!("here you go:\r\n\r\n{}\r\nthanks", proof.replace('\n', "  \r\n"));
    assert_eq!(message::verify(&pasted).unwrap().message, "I hold this wallet 🪿");
}

#[test]
fn bad_proofs_fail() {
    let k = Keys::from_secret(&secret(7));
    let other = Keys::from_secret(&secret(8));
    let proof = message::sign(&k, "code 1234").unwrap();
    // another text
    assert!(message::verify(&proof.replace("code 1234", "code 1235")).is_err());
    // another wallet's address with this key
    assert!(message::verify(&proof.replace(&k.address(), &other.address())).is_err());
    // another wallet's key with this signature
    let theirs = message::sign(&other, "code 1234").unwrap();
    let key_line = |p: &str| p.lines().find(|l| l.starts_with("key: ")).unwrap().to_string();
    let swapped = proof.replace(&key_line(&proof), &key_line(&theirs));
    assert!(message::verify(&swapped).is_err());
    // a second field, an unknown field, a missing end
    let sig_line = proof.lines().find(|l| l.starts_with("sig: ")).unwrap();
    assert!(message::verify(&proof.replace(sig_line, &format!("{sig_line}\n{sig_line}"))).is_err());
    assert!(message::verify(&proof.replace(sig_line, &format!("{sig_line}\nnet: x"))).is_err());
    assert!(message::verify(&proof.replace(message::END, "")).is_err());
    // two lines of message
    assert!(message::verify(&proof.replace("code 1234", "code\n1234")).is_err());
}

/// A signed message can never be a send, and a send's signature is never a signed message: the
/// contexts differ (ML-DSA signs the context with the message).
#[test]
fn never_a_send() {
    let p = params("goosecoin-3-test").unwrap();
    let (pk, sk) = crypto::wallet_keys(&secret(3));
    let m = message::signed_bytes("pay me");
    let as_msg = crypto::sign(&sk, &m, message::CONTEXT, &[0; 32]);
    for ctx in [
        &p.ctx_tx,
        &p.ctx_admin,
        &p.ctx_snap,
        &p.ctx_bind,
        &p.ctx_agree,
        &p.ctx_keep,
    ] {
        assert!(!crypto::verify(&pk, &m, ctx, &as_msg));
        let other = crypto::sign(&sk, &m, ctx, &[0; 32]);
        assert!(!crypto::verify(&pk, &m, message::CONTEXT, &other));
        assert!(message::verify(&message::armor("pay me", &pk, &other)).is_err());
        assert!(ctx.contains(&b'/') && !message::CONTEXT.contains(&b'/'));
    }
    assert!(message::verify(&message::armor("pay me", &pk, &as_msg)).is_ok());
}
