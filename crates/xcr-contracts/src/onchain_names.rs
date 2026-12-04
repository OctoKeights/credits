// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! **On-chain `@name.xcr` handles.**
//!
//! Resolves human-readable `@alice.xcr` handles directly from Merkle-authenticated Layer-1 state
//! without relying on ICANN domain registrars, DNS servers, or TLS Certificate Authorities:
//! - Canonical names: `3..=24` chars (`a-z`, `0-9`, `_`, `-`), displayed as `@<name>.xcr`.
//! - Anti-squatting fee is **100% protocol-routed** (`85%` PoNC miners + `15%` permanent burn; `0%` company cut).
//! - Maps `@name.xcr` -> `(owner_pocket, owner_pubkey, stealth_meta_uri)` with `1-RTT` key rotation/transfer.

use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

/// Normalizes `@alice.xcr`, `@alice`, or `alice.xcr` into canonical lowercase `alice`.
pub fn normalize_xcr_handle(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(stripped) = s.strip_prefix('@') {
        s = stripped.to_owned();
    }
    if let Some(stripped) = s.strip_suffix(".xcr") {
        s = stripped.to_owned();
    }
    if !(3..=24).contains(&s.len()) || s.starts_with("xcr1_") || s.starts_with("xcrstealth") {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(s)
}

/// Formats a normalized handle (`alice`) in canonical display form (`@alice.xcr`).
pub fn format_xcr_handle(normalized: &str) -> String {
    format!("@{normalized}.xcr")
}

/// Anti-squatting registration fee (`1.00 XCR` for scarce 3-4 char names; `0.10 XCR` for 5+ chars).
pub fn registration_fee_for_handle(normalized: &str) -> Amount {
    if normalized.len() <= 4 {
        Amount::from_credits(1).unwrap()
    } else {
        Amount::from_chips(10).unwrap()
    }
}

pub fn handle_register_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    owner: &Address,
    stealth_uri: &str,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.REGISTER.V2",
        chain,
        &[
            normalized_name.as_bytes(),
            owner.as_bytes(),
            stealth_uri.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

pub type SignedHandleRegistration = (String, Address, PublicKey, Amount, Hash32, Vec<u8>);

pub fn sign_handle_register(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    raw_handle: &str,
    stealth_uri: &str,
) -> Result<SignedHandleRegistration, &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("handle must be 3..=24 chars of [a-z0-9_-] (e.g. `@alice.xcr`)");
    };
    if stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return Err("stealth URI exceeds 200 bytes");
    }
    let fee = registration_fee_for_handle(&name);
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let owner = kp.address();
    let tx_id = handle_register_digest(chain, &name, &owner, stealth_uri, fee);
    let sig65 = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((name, owner, kp.public_key(), fee, tx_id, sig65))
}

pub fn handle_transfer_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    current_owner: &Address,
    new_owner: &Address,
    new_stealth_uri: &str,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.TRANSFER.V2",
        chain,
        &[
            normalized_name.as_bytes(),
            current_owner.as_bytes(),
            new_owner.as_bytes(),
            new_stealth_uri.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn sign_handle_transfer(
    chain: &ChainDomain,
    current_owner_seed: &[u8; 32],
    raw_handle: &str,
    new_owner: &Address,
    new_stealth_uri: &str,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(String, Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("invalid handle name");
    };
    if new_stealth_uri.len() > xcr_crypto::STEALTH_URI_MAX_LEN {
        return Err("stealth URI exceeds 200 bytes");
    }
    let mut kp = crate::keys::pocket_keypair(current_owner_seed);
    let owner = kp.address();
    let tx_id =
        handle_transfer_digest(chain, &name, &owner, new_owner, new_stealth_uri, fee, &salt);
    let sig65 = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((name, owner, kp.public_key(), tx_id, sig65))
}

pub fn verify_handle_sig(
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    pubkey.to_address() == *owner
        && Signature::from_bytes(sig65).is_some_and(|s| pubkey.verify(digest.as_bytes(), &s))
}

/// Default `@name.xcr` proof-of-life lease (`5 years` = `2,628,000` 1-minute epochs) before a
/// zero-burn renewal is required (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
pub const DEFAULT_HANDLE_LEASE_EPOCHS: u64 = 2_628_000;

/// Additional grace window (`6 months` = `262,800` epochs) during which only the current owner may
/// renew before an unrenewed handle returns to the open namespace.
pub const DEFAULT_HANDLE_GRACE_EPOCHS: u64 = 262_800;

/// Domain-separated zero-burn proof-of-life renewal digest extending `@name.xcr` at `renewal_epoch`.
pub fn handle_renew_digest(
    chain: &ChainDomain,
    normalized_name: &str,
    owner: &Address,
    renewal_epoch: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.HANDLE.RENEW.V2",
        chain,
        &[
            normalized_name.as_bytes(),
            owner.as_bytes(),
            &renewal_epoch.to_le_bytes(),
        ],
    )
}

/// Signs a zero-burn `@name.xcr` proof-of-life heartbeat renewal.
pub fn sign_handle_renew(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    raw_handle: &str,
    renewal_epoch: u64,
) -> Result<(String, Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    let Some(name) = normalize_xcr_handle(raw_handle) else {
        return Err("invalid handle name");
    };
    let mut kp = crate::keys::pocket_keypair(owner_seed);
    let owner = kp.address();
    let digest = handle_renew_digest(chain, &name, &owner, renewal_epoch);
    let sig = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    Ok((name, owner, kp.public_key(), digest, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_normalization_pricing_and_signing_work() {
        assert_eq!(normalize_xcr_handle("@Alice.XCR").as_deref(), Some("alice"));
        assert_eq!(
            normalize_xcr_handle("bob_2027").as_deref(),
            Some("bob_2027")
        );
        assert!(normalize_xcr_handle("ab").is_none());
        assert!(normalize_xcr_handle("xcr1_deadbeef").is_none());

        assert_eq!(
            registration_fee_for_handle("dao"),
            Amount::from_credits(1).unwrap()
        );
        assert_eq!(
            registration_fee_for_handle("alice"),
            Amount::from_chips(10).unwrap()
        );

        let (name, owner, pk, _fee, digest, sig) = sign_handle_register(
            &crate::TEST_CHAIN,
            &[0x77; 32],
            "@Sam.xcr",
            "xcrstealth2_demo",
        )
        .unwrap();
        assert_eq!(name, "sam");
        assert!(verify_handle_sig(&pk, &owner, &digest, &sig));
    }
}
