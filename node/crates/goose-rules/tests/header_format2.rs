//! 01 §5, 04 §1, 06 §1: header format 2 (the 190-byte layout that stock XMRig mines, with the Monero-style
//! work check), and that format 1 is exactly what it was. The long vectors are in `spec/vectors-xmrig`
//! (goose-vectors runs them); these are the pieces a reader can check by eye.

use goose_rules::codec::{
    header_len, nonce_span, Header, HEADER_CLASSIC, HEADER_LEN, HEADER_LEN_XMRIG, HEADER_XMRIG, XMRIG_NONCE_AT,
};
use goose_rules::params::{Params, Values, NETWORKS};
use goose_rules::pow::{meets_target, meets_target_fmt, meets_target_for};

fn sample() -> Header {
    let mut prev = [0u8; 32];
    for (i, b) in prev.iter_mut().enumerate() {
        *b = 0x40 + i as u8;
    }
    Header {
        version: 1,
        height: 0x0102_0304_0506_0708,
        prev,
        time: 0x1112_1314_1516_1718,
        target: [0xaa; 32],
        miner: [0xbb; 32],
        body_root: [0xcc; 32],
        state_root: [0xdd; 32],
        extranonce: 0x2122_2324_2526_2728,
        nonce: 0xdead_beef,
    }
}

#[test]
fn format_2_layout_is_the_one_in_01_section_5() {
    let h = sample();
    let b = h.encode_for(HEADER_XMRIG).unwrap();
    assert_eq!(b.len(), 190);
    assert_eq!(b.len(), HEADER_LEN_XMRIG);
    assert_eq!(header_len(HEADER_XMRIG), 190);
    assert_eq!(header_len(HEADER_CLASSIC), 194);
    assert_eq!(&b[0..2], &1u16.to_le_bytes());
    assert_eq!(&b[2..10], &h.height.to_le_bytes());
    assert_eq!(&b[10..39], &h.prev[0..29]);
    // the nonce: u32 little-endian at byte 39, where stock XMRig writes it
    assert_eq!(XMRIG_NONCE_AT, 39);
    assert_eq!(nonce_span(HEADER_XMRIG), (39, 4));
    assert_eq!(&b[39..43], &0xdead_beefu32.to_le_bytes());
    assert_eq!(&b[43..46], &h.prev[29..32]);
    assert_eq!(&b[46..54], &h.time.to_le_bytes());
    assert_eq!(&b[54..86], &h.target);
    assert_eq!(&b[86..118], &h.miner);
    assert_eq!(&b[118..150], &h.body_root);
    assert_eq!(&b[150..182], &h.state_root);
    assert_eq!(&b[182..190], &h.extranonce.to_le_bytes());
    assert_eq!(Header::decode_for(&b, HEADER_XMRIG).unwrap(), h);
}

#[test]
fn format_1_is_unchanged() {
    let h = sample();
    let b1 = h.encode_for(HEADER_CLASSIC).unwrap();
    assert_eq!(b1, h.encode().to_vec());
    assert_eq!(b1.len(), HEADER_LEN);
    assert_eq!(nonce_span(HEADER_CLASSIC), (186, 8));
    assert_eq!(Header::decode_for(&b1, HEADER_CLASSIC).unwrap(), h);
    // the length of each format is exact, and a header of one format is not one of the other
    assert!(Header::decode_for(&b1, HEADER_XMRIG).is_err());
    assert!(Header::decode_for(&h.encode_for(HEADER_XMRIG).unwrap(), HEADER_CLASSIC).is_err());
    assert!(Header::decode_for(&[0u8; 189], HEADER_XMRIG).is_err());
    assert!(Header::decode_for(&[0u8; 191], HEADER_XMRIG).is_err());
}

#[test]
fn a_format_2_nonce_is_32_bits_and_never_truncated() {
    let mut h = sample();
    h.nonce = u32::MAX as u64;
    assert!(h.encode_for(HEADER_XMRIG).is_ok());
    h.nonce = u32::MAX as u64 + 1;
    assert!(h.encode_for(HEADER_XMRIG).is_err());
    // the same value is fine in format 1, which has an 8-byte nonce
    assert!(h.encode_for(HEADER_CLASSIC).is_ok());
}

#[test]
fn every_bit_of_the_header_changes_the_bytes_once() {
    // every field lands in its own place: flipping one input bit flips exactly one output bit
    let base = sample();
    let b0 = base.encode_for(HEADER_XMRIG).unwrap();
    for bit in 0..(190 * 8) {
        let mut b = b0.clone();
        b[bit / 8] ^= 1 << (bit % 8);
        let h = Header::decode_for(&b, HEADER_XMRIG).unwrap();
        assert_eq!(h.encode_for(HEADER_XMRIG).unwrap(), b, "bit {bit} survives a round trip");
        assert_ne!(h, base);
    }
}

#[test]
fn the_work_check_reads_the_hash_little_endian_in_format_2() {
    let mut target = [0u8; 32];
    target[0] = 0x01; // be(target) = 2^248
    // a hash whose LAST byte is zero (a small little-endian number) and whose first byte is large
    let mut small_le = [0u8; 32];
    small_le[0] = 0xff;
    assert!(meets_target_fmt(&small_le, &target, HEADER_XMRIG));
    assert!(!meets_target_fmt(&small_le, &target, HEADER_CLASSIC));
    assert!(!meets_target(&small_le, &target));
    // the mirror image: small as a big-endian number, large as a little-endian one
    let mut small_be = [0u8; 32];
    small_be[31] = 0xff;
    assert!(!meets_target_fmt(&small_be, &target, HEADER_XMRIG));
    assert!(meets_target_fmt(&small_be, &target, HEADER_CLASSIC));
    // equal passes (<=, not <)
    let mut eq = [0u8; 32];
    eq[31] = 0x01;
    assert!(meets_target_fmt(&eq, &target, HEADER_XMRIG));
    eq[0] = 1; // now le(hash) = 2^248 + 1 > be(target)
    assert!(!meets_target_fmt(&eq, &target, HEADER_XMRIG));
    // the all-ones hash and the zero hash
    assert!(!meets_target_fmt(&[0xff; 32], &target, HEADER_XMRIG));
    assert!(meets_target_fmt(&[0; 32], &target, HEADER_XMRIG));
    // a target of all ones is met by every hash in both formats
    assert!(meets_target_fmt(&[0xff; 32], &[0xff; 32], HEADER_XMRIG));
}

#[test]
fn only_goosecoin_3_xmrig_has_format_2_and_the_others_are_unchanged() {
    assert!(NETWORKS.contains(&"goosecoin-3-xmrig"));
    for net in NETWORKS {
        let v = Values::network(net).unwrap();
        assert_eq!(v.header_format, if net == "goosecoin-3-xmrig" { 2 } else { 1 }, "{net}");
    }
    let x = Params::new(Values::network("goosecoin-3-xmrig").unwrap()).unwrap();
    assert_eq!(x.header_format, 2);
    assert_eq!(x.header_len(), 190);
    assert_eq!(x.nonce_span(), (39, 4));
    assert_eq!(x.genesis_header().len(), 190);
    assert_eq!(x.genesis_time, 1_796_601_600);
    assert!(meets_target_for(&x, &[0; 32], &[1; 32]));
    let r = Params::new(Values::network("goosecoin-3-rehearsal").unwrap()).unwrap();
    assert_eq!(r.header_len(), 194);
    assert_eq!(r.genesis_header().len(), 194);
}

#[test]
fn header_format_is_hashed_only_when_it_is_2_and_is_checked() {
    // a format-1 value hashes as before: appending the format to a format-1 hash would change every pin
    let t1 = Params::new(Values::network("goosecoin-3-test").unwrap()).unwrap();
    let mut v2 = Values::network("goosecoin-3-test").unwrap();
    v2.header_format = 2;
    let t2 = Params::new(v2).unwrap();
    assert_ne!(t1.params_hash, t2.params_hash, "format 2 is in PARAMS_HASH");
    assert_ne!(t1.chain_id(), t2.chain_id());
    assert_eq!(t2.genesis_header().len(), 190);
    // 1 or 2 only
    for bad in [0u64, 3, 255, 256, u64::MAX] {
        let mut v = Values::network("goosecoin-3-test").unwrap();
        v.header_format = bad;
        assert!(Params::new(v).is_err(), "HEADER_FORMAT {bad}");
    }
    // goosecoin-3-xmrig must be 2, goosecoin-3-rehearsal and goosecoin-3 must be 1
    let mut v = Values::network("goosecoin-3-xmrig").unwrap();
    v.header_format = 1;
    assert!(Params::new(v).is_err());
    let mut v = Values::network("goosecoin-3-rehearsal").unwrap();
    v.header_format = 2;
    assert!(Params::new(v).is_err());
    // the test-param route
    let mut v = Values::network("goosecoin-3-test").unwrap();
    assert!(v.set("HEADER_FORMAT", 2));
    assert_eq!(v.get("HEADER_FORMAT"), Some(2));
}

#[test]
fn goosecoin_3_xmrig_takes_no_start_option_that_changes_a_value() {
    use goose_rules::pinned::{check_built_in, Deliberate};
    let p = Params::new(Values::network("goosecoin-3-xmrig").unwrap()).unwrap();
    check_built_in(&p, Deliberate::default()).unwrap();
    for d in [
        Deliberate { params: true, ..Deliberate::default() },
        Deliberate { genesis_time: true, ..Deliberate::default() },
        Deliberate { first_state: true, ..Deliberate::default() },
    ] {
        assert!(check_built_in(&p, d).is_err(), "{d:?}");
    }
}
