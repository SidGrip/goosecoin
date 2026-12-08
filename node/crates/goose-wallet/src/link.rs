//! Linking a Kessler@Home account to this wallet (08 §10): the code the person puts into their Kessler
//! user name, and the records the wallet signs and hands to the fetchers (the oracles). These records
//! never go on the chain; the fetchers check them and the chain only sees the confirms they sign.

use goose_rules::params::Params;
use goose_rules::records::{Keep, Request};

use crate::keys::Keys;

/// 08 §10.3: a request is used for about 14 days; the wallet signs a new one when its own is half that
/// old (08 §10.4), so it never runs out before a move is complete.
pub const RESIGN_BLOCKS: u64 = 20_160;
/// 08 §10.4: the wallet sends its records again every 5 minutes.
pub const SEND_SECONDS: u64 = 300;

/// The text that goes into the Kessler user name, brackets included: `[goose:xxxxxxxxxxxxxxxx]`.
pub fn code(keys: &Keys) -> String {
    format!("[{}]", goose_rules::science::sci_code(&keys.addr))
}

fn msg(p: &Params, core: &[u8]) -> Vec<u8> {
    let mut m = p.chain_id().to_vec();
    m.extend_from_slice(core);
    m
}

/// 08 §10.1: "Kessler user `user_id` is to pay this wallet", signed at the wallet's tip `made`.
pub fn request(p: &Params, keys: &Keys, user_id: u32, made: u64) -> Result<Vec<u8>, String> {
    if user_id == 0 {
        return Err("a Kessler user ID is 1 or more".into());
    }
    let mut r = Request {
        ver: 1,
        project: 1,
        user_id,
        addr: keys.addr,
        made,
        pk: keys.pk.clone(),
        sig: Vec::new(),
        agreed: 0,
        old_pk: None,
        old_sig: None,
    };
    r.sig = keys.sign(&msg(p, &r.core()), &p.ctx_bind)?;
    Ok(r.encode())
}

/// 08 §10.2: "drop the waiting move of user `user_id`", signed by the wallet the user pays now.
pub fn keep(p: &Params, keys: &Keys, user_id: u32, made: u64) -> Result<Vec<u8>, String> {
    let mut k = Keep {
        ver: 1,
        project: 1,
        user_id,
        addr: keys.addr,
        made,
        pk: keys.pk.clone(),
        sig: Vec::new(),
    };
    k.sig = keys.sign(&msg(p, &k.core()), &p.ctx_keep)?;
    Ok(k.encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use goose_rules::records::{decode_keep, decode_request, verify_keep, verify_request};

    #[test]
    fn records_the_fetchers_take() {
        let p = crate::params_for("goosecoin-3-test", &[], Some(1_796_216_400)).unwrap();
        let k = Keys::from_secret(&[5u8; 32]);
        let r = decode_request(&request(&p, &k, 4242, 17).unwrap()).unwrap();
        assert_eq!((r.user_id, r.made, r.addr, r.agreed), (4242, 17, k.addr, 0));
        assert_eq!(verify_request(&p, &r), (true, false));
        let kp = decode_keep(&keep(&p, &k, 4242, 18).unwrap()).unwrap();
        assert!(verify_keep(&p, &kp));
        assert!(request(&p, &k, 0, 1).is_err());
        // for the cross-check with Python's goose3.records (GOOSE_LINK_HEX=file)
        if let Ok(f) = std::env::var("GOOSE_LINK_HEX") {
            let req = goose_rules::codec::to_hex(&request(&p, &k, 4242, 17).unwrap());
            let kp = goose_rules::codec::to_hex(&keep(&p, &k, 4242, 18).unwrap());
            std::fs::write(f, format!("{req}\n{kp}\n")).unwrap();
        }
        let c = code(&k);
        assert!(goose_rules::science::name_shows_code(&format!("Ann {c}"), &k.addr));
    }
}
