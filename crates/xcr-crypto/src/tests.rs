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

//! Tests that span the crate's modules.

use crate::account_keys::{
    EphemeralLeafStore, Keypair, OneTimeLeafStore, OneTimeSignError, Signature, SignatureScheme,
    WOTS_MAX_SIGNATURES, WOTS_SIGNATURE_BYTES,
};
use crate::hybrid::HYBRID_SIGNATURE_WITH_KEY_BYTES;
use crate::sha256::{Sha256, chain_domain_hash, domain_hash, sha256};
use crate::stealth::{
    STEALTH_KEM_CT_BYTES, STEALTH_META_ADDRESS_BYTES, STEALTH_VIEW_KEY_BYTES, StealthKeypair,
    StealthMetaAddress, StealthOutput, StealthViewKey, derive_stealth_output,
    derive_stealth_output_with_memo_key, parse_stealth_short_code, stealth_address_id,
    verify_stealth_claim,
};
use crate::wots::wots_chain_advance;
use crate::x25519::{x25519, x25519_basepoint};
use xcr_types::{Address, Hash32};

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        Hash32(sha256(b"")).to_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        Hash32(sha256(b"abc")).to_hex(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn x25519_matches_rfc7748_section_6_1_vector() {
    let alice_priv: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    let bob_priv: [u8; 32] = [
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e,
        0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88,
        0xe0, 0xeb,
    ];
    let alice_pub = x25519_basepoint(&alice_priv);
    let bob_pub = x25519_basepoint(&bob_priv);
    let shared_ab = x25519(&alice_priv, &bob_pub);
    let shared_ba = x25519(&bob_priv, &alice_pub);
    assert_eq!(shared_ab, shared_ba);
    assert_eq!(
        Hash32(shared_ab).to_hex(),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
}

#[test]
fn asymmetric_wots_merkle_signature_and_tamper_rejection() {
    // Fast 65-byte Schnorr Pocket signature:
    let mut fast_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x42; 32]);
    let fast_pk = fast_kp.public_key();
    let msg = b"FastTransfer: 25.000000 XCR";
    let fast_sig = fast_kp.sign(msg);
    assert_eq!(fast_sig.to_bytes().len(), 65);
    assert!(fast_pk.verify(msg, &fast_sig));
    assert!(!fast_pk.verify(b"FastTransfer: 250.000000 XCR", &fast_sig));
    let fast_dec = Signature::from_bytes(&fast_sig.to_bytes()).unwrap();
    assert!(fast_pk.verify(msg, &fast_dec));

    // Hash-based 2,469-byte WOTS+/Merkle Vault guardian signature:
    let mut pq_kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x43; 32]);
    let mut store = EphemeralLeafStore::default();
    let pq_pk = pq_kp.public_key();
    let pq_sig = pq_kp.sign_one_time(msg, &mut store).unwrap();
    assert_eq!(pq_sig.to_bytes().len(), WOTS_SIGNATURE_BYTES);
    assert_eq!(WOTS_SIGNATURE_BYTES, 2_469);
    assert!(pq_pk.verify(msg, &pq_sig));
    assert!(!pq_pk.verify(b"FastTransfer: 250.000000 XCR", &pq_sig));
    let pq_dec = Signature::from_bytes(&pq_sig.to_bytes()).unwrap();
    assert!(pq_pk.verify(msg, &pq_dec));

    // A WOTS+ signature relabelled as another scheme, or a truncated one, never decodes.
    let mut relabelled = pq_sig.to_bytes();
    relabelled[0] = SignatureScheme::Ed25519 as u8;
    assert!(Signature::from_bytes(&relabelled).is_none());
    assert!(Signature::from_bytes(&pq_sig.to_bytes()[..WOTS_SIGNATURE_BYTES - 32]).is_none());
}

/// Test store that starts at an arbitrary leaf, can fail on demand, and logs every leaf it
/// hands out.
struct ScriptedLeafStore {
    next: u32,
    fail: bool,
    handed_out: Vec<u32>,
}

impl ScriptedLeafStore {
    fn starting_at(next: u32) -> Self {
        Self {
            next,
            fail: false,
            handed_out: Vec::new(),
        }
    }
}

impl OneTimeLeafStore for ScriptedLeafStore {
    fn reserve_next_leaf(&mut self, _key_root: &Hash32) -> Result<u32, String> {
        if self.fail {
            return Err(String::from("disk full"));
        }
        let leaf = self.next;
        self.next = self.next.saturating_add(1);
        self.handed_out.push(leaf);
        Ok(leaf)
    }
}

fn leaf_of(sig: &Signature) -> u32 {
    match sig {
        Signature::PqWots { leaf_index, .. } => *leaf_index,
        _ => panic!("expected a WOTS+ signature"),
    }
}

#[test]
fn wots_one_time_keys_are_never_reused_across_restarts_and_clones() {
    let seed = [0x5a; 32];
    let mut store = EphemeralLeafStore::default();
    let mut kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, seed);
    let pk = kp.public_key();
    assert!(kp.is_stateful());

    let s0 = kp.sign_one_time(b"recovery #1", &mut store).unwrap();
    let s1 = kp.sign_one_time(b"recovery #2", &mut store).unwrap();
    assert_eq!((leaf_of(&s0), leaf_of(&s1)), (0, 1));

    // The original bug: rebuilding the keypair from its seed (e.g. after an app restart)
    // started again at leaf 0. With the store as the source of truth it continues.
    let mut rebuilt = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, seed);
    assert_eq!(rebuilt.public_key(), pk);
    let s2 = rebuilt.sign_one_time(b"recovery #3", &mut store).unwrap();
    assert_eq!(leaf_of(&s2), 2);

    // Clones sharing a store never collide either.
    let mut clone = rebuilt.clone();
    let s3 = clone.sign_one_time(b"recovery #4", &mut store).unwrap();
    let s4 = rebuilt.sign_one_time(b"recovery #5", &mut store).unwrap();
    assert_eq!((leaf_of(&s3), leaf_of(&s4)), (3, 4));

    for (msg, sig) in [
        (&b"recovery #1"[..], &s0),
        (b"recovery #2", &s1),
        (b"recovery #3", &s2),
        (b"recovery #4", &s3),
        (b"recovery #5", &s4),
    ] {
        assert!(pk.verify(msg, sig));
    }
}

#[test]
fn wots_refuses_to_sign_on_stale_failed_or_exhausted_store() {
    let mut kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x6b; 32]);
    let pk = kp.public_key();

    // Use leaves 0..=2, then present a store that was reset back to 0.
    let mut store = ScriptedLeafStore::starting_at(0);
    for _ in 0..3 {
        kp.sign_one_time(b"vault", &mut store).unwrap();
    }
    let mut reset_store = ScriptedLeafStore::starting_at(0);
    assert_eq!(
        kp.sign_one_time(b"forged?", &mut reset_store),
        Err(OneTimeSignError::StaleStore {
            reserved: 0,
            already_used_below: 3
        })
    );

    // A failing store means no signature at all.
    store.fail = true;
    assert_eq!(
        kp.sign_one_time(b"vault", &mut store),
        Err(OneTimeSignError::StoreFailed(String::from("disk full")))
    );

    // The final leaf works; the one after it is refused instead of wrapping to leaf 0.
    let mut fresh = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x6b; 32]);
    let mut near_end = ScriptedLeafStore::starting_at(WOTS_MAX_SIGNATURES - 1);
    let last = fresh.sign_one_time(b"last", &mut near_end).unwrap();
    assert_eq!(leaf_of(&last), WOTS_MAX_SIGNATURES - 1);
    assert!(pk.verify(b"last", &last));
    assert_eq!(
        fresh.sign_one_time(b"one more", &mut near_end),
        Err(OneTimeSignError::Exhausted)
    );
    assert_eq!(
        fresh.sign_one_time(b"one more", &mut near_end),
        Err(OneTimeSignError::Exhausted)
    );

    // EphemeralLeafStore also stops at the end instead of wrapping.
    let mut eph = EphemeralLeafStore {
        next: vec![(pk.merkle_root, WOTS_MAX_SIGNATURES)],
    };
    assert_eq!(
        fresh.sign_one_time(b"x", &mut eph),
        Err(OneTimeSignError::Exhausted)
    );

    // Out-of-range leaf indexes never verify.
    let Signature::PqWots {
        scheme,
        chains,
        auth_path,
        ..
    } = last
    else {
        unreachable!()
    };
    let bogus = Signature::PqWots {
        scheme,
        leaf_index: WOTS_MAX_SIGNATURES,
        chains,
        auth_path,
    };
    assert!(!pk.verify(b"last", &bogus));

    // Stateless keys reject the one-time API.
    let mut fast = Keypair::from_seed(SignatureScheme::Ed25519, [0x01; 32]);
    assert_eq!(
        fast.sign_one_time(b"x", &mut EphemeralLeafStore::default()),
        Err(OneTimeSignError::NotStateful)
    );
}

#[test]
#[should_panic(expected = "stateful one-time-signature keys")]
fn wots_keys_cannot_use_the_stateless_sign_api() {
    let mut kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x7c; 32]);
    let _ = kp.sign(b"would silently reuse leaf 0");
}

#[test]
fn parallel_stealth_scan_matches_the_serial_scan() {
    let bob = StealthKeypair::from_seed(&[0x11; 32]);
    let carol = StealthKeypair::from_seed(&[0x22; 32]);
    let outputs: Vec<StealthOutput> = (0..40u8)
        .map(|i| {
            let to = if i % 3 == 0 { &bob } else { &carol };
            derive_stealth_output(&to.meta_address(), &[i; 32])
                .unwrap()
                .0
        })
        .collect();
    let serial: Vec<_> = outputs.iter().map(|o| bob.scan_and_open(o)).collect();
    assert_eq!(bob.scan_and_open_many(&outputs), serial);
    assert_eq!(serial.iter().filter(|m| m.is_some()).count(), 14);
    assert!(bob.scan_and_open_many(&[]).is_empty());
}

#[test]
fn a_view_key_finds_what_the_full_keys_find_and_claims_nothing() {
    let seed = [0x11; 32];
    let bob = StealthKeypair::from_seed(&seed);
    let view = StealthViewKey::from_seed(&seed);
    assert_eq!(view.meta_address(), bob.meta_address());
    assert_eq!(view.spend_pub(), bob.meta_address().spend_pub);

    // It travels as 128 bytes and comes back the same keys.
    let bytes = view.to_bytes();
    assert_eq!(bytes.len(), STEALTH_VIEW_KEY_BYTES);
    let back = StealthViewKey::from_bytes(&bytes).unwrap();
    assert_eq!(back.meta_address(), bob.meta_address());
    assert!(StealthViewKey::from_bytes(&bytes[..127]).is_none());

    let carol = StealthKeypair::from_seed(&[0x22; 32]);
    let chain = crate::TEST_CHAIN;
    for i in 0..6u8 {
        let to = if i % 2 == 0 { &bob } else { &carol };
        let (out, kdf, memo_key) =
            derive_stealth_output_with_memo_key(&to.meta_address(), &[i; 32]).unwrap();
        let found = back.scan_and_open_with_memo_key(&out);
        assert_eq!(found, bob.scan_and_open_with_memo_key(&out));
        if i % 2 == 0 {
            assert_eq!(found, Some((kdf, memo_key)));
            // The witness it learns is not a claim: only the spend key signs one.
            let pocket = Address([0x44; 32]);
            let forged = carol.sign_claim(&chain, &out.one_time_address, &pocket);
            assert!(!verify_stealth_claim(
                &chain,
                &out.one_time_address,
                &pocket,
                &view.spend_pub(),
                &kdf,
                &forged
            ));
            let real = bob.sign_claim(&chain, &out.one_time_address, &pocket);
            assert!(verify_stealth_claim(
                &chain,
                &out.one_time_address,
                &pocket,
                &view.spend_pub(),
                &kdf,
                &real
            ));
        } else {
            assert_eq!(found, None);
        }
    }
}

#[test]
fn stealth_address_roundtrip_and_unlinkability() {
    let bob = StealthKeypair::from_seed(&[0x11; 32]);
    let carol = StealthKeypair::from_seed(&[0x22; 32]);

    let (out1, kdf1) = derive_stealth_output(&bob.meta_address(), &[0xaa; 32]).unwrap();
    let (out2, _) = derive_stealth_output(&bob.meta_address(), &[0xbb; 32]).unwrap();
    assert_ne!(out1.one_time_address, out2.one_time_address);
    assert_eq!(out1.kem_ciphertext.len(), STEALTH_KEM_CT_BYTES);
    assert_eq!(bob.scan_and_open(&out1), Some(kdf1));
    assert!(bob.scan_output(&out2).is_some());
    assert!(carol.scan_output(&out1).is_none());
}

#[test]
fn short_codes_name_exactly_one_address() {
    let a = StealthKeypair::from_seed(&[0x41; 32]).meta_address();
    let b = StealthKeypair::from_seed(&[0x42; 32]).meta_address();
    let code = a.short_code();
    assert!(code.starts_with("xcrsid1_"));
    assert_eq!(code.len(), 8 + 64);
    assert_eq!(parse_stealth_short_code(&code), Some(a.id()));
    assert_eq!(a.id(), stealth_address_id(&a.to_bytes()));
    assert_ne!(a.id(), b.id());
    for bad in [
        "xcrsid1_",
        &code[..code.len() - 1],
        &format!("{code}0"),
        &code.replacen("xcrsid1_", "xcrsid2_", 1),
        &format!("xcrsid1_{}", "zz".repeat(32)),
    ] {
        assert_eq!(parse_stealth_short_code(bad), None, "{bad}");
    }
}

#[test]
fn hybrid_stealth_needs_both_secrets_and_a_hybrid_claim() {
    let bob = StealthKeypair::from_seed(&[0x31; 32]);
    let meta = bob.meta_address();

    // URI round trip; old Schnorr-only addresses and broken ML-KEM keys are refused.
    let uri = meta.to_uri();
    assert!(uri.starts_with("address/private:"));
    assert_eq!(
        uri.len(),
        "address/private:".len() + 2 * STEALTH_META_ADDRESS_BYTES + 8
    );
    assert_eq!(StealthMetaAddress::from_uri(&uri), Some(meta.clone()));
    assert!(
        StealthMetaAddress::from_uri(&format!("address/private:{}", "ab".repeat(64))).is_none()
    );
    let mut bad = meta.to_bytes();
    bad[32..34].copy_from_slice(&[0xff, 0xff]);
    assert!(StealthMetaAddress::from_bytes(&bad).is_none());

    let (out, kdf) = derive_stealth_output(&meta, &[0x01; 32]).unwrap();
    // Tampering with either half of the key exchange breaks the match: a quantum attacker who
    // recovers the X25519 secret still lacks the ML-KEM secret, and vice versa.
    let mut kem_tampered = out.clone();
    kem_tampered.kem_ciphertext[3] ^= 1;
    assert!(bob.scan_and_open(&kem_tampered).is_none());
    let mut dh_tampered = out.clone();
    dh_tampered.ephemeral_pub = x25519_basepoint(&[0x55; 32]);
    assert!(bob.scan_and_open(&dh_tampered).is_none());

    // Claims need the hybrid spend key.
    let pocket = Address([0x77; 32]);
    let sig = bob.sign_claim(&crate::TEST_CHAIN, &out.one_time_address, &pocket);
    assert_eq!(sig.len(), HYBRID_SIGNATURE_WITH_KEY_BYTES);
    assert!(verify_stealth_claim(
        &crate::TEST_CHAIN,
        &out.one_time_address,
        &pocket,
        &meta.spend_pub,
        &kdf,
        &sig
    ));
    // ...for this pocket and output only.
    assert!(!verify_stealth_claim(
        &crate::TEST_CHAIN,
        &out.one_time_address,
        &Address([0x78; 32]),
        &meta.spend_pub,
        &kdf,
        &sig
    ));
    let (other, other_kdf) = derive_stealth_output(&meta, &[0x02; 32]).unwrap();
    assert!(!verify_stealth_claim(
        &crate::TEST_CHAIN,
        &other.one_time_address,
        &pocket,
        &meta.spend_pub,
        &other_kdf,
        &sig
    ));
    // The sender knows kdf but not the spend key: another key's signature fails.
    let mallory = StealthKeypair::from_seed(&[0x32; 32]);
    let forged = mallory.sign_claim(&crate::TEST_CHAIN, &out.one_time_address, &pocket);
    assert!(!verify_stealth_claim(
        &crate::TEST_CHAIN,
        &out.one_time_address,
        &pocket,
        &meta.spend_pub,
        &kdf,
        &forged
    ));
    // A corrupted ML-DSA half alone is enough to reject (byte 100 is inside the ML-DSA-65
    // signature, which follows the scheme byte and the 64-byte Schnorr half)...
    let mut half = sig.clone();
    half[100] ^= 1;
    assert!(!verify_stealth_claim(
        &crate::TEST_CHAIN,
        &out.one_time_address,
        &pocket,
        &meta.spend_pub,
        &kdf,
        &half
    ));
    // ...and so is a corrupted Schnorr half with the ML-DSA half intact.
    let mut half = sig.clone();
    half[1 + 33] ^= 1;
    assert!(!verify_stealth_claim(
        &crate::TEST_CHAIN,
        &out.one_time_address,
        &pocket,
        &meta.spend_pub,
        &kdf,
        &half
    ));
}

#[test]
fn sha256_streaming_and_wots_chain_match_reference() {
    let mut msg = Vec::with_capacity(512);
    for i in 0..512u16 {
        msg.push((i.wrapping_mul(37) ^ 0x5a) as u8);
    }
    for len in [
        0usize, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 128, 257, 512,
    ] {
        let one_shot = sha256(&msg[..len]);
        let mut chunked = Sha256::new();
        for chunk in msg[..len].chunks(7) {
            chunked.update(chunk);
        }
        assert_eq!(one_shot, chunked.finalize());
    }

    let start = [0x9du8; 32];
    let mut expected = start;
    for step in 3u8..(3 + 11) {
        expected = domain_hash(
            "XCR.WOTS.STEP.V1",
            &[&expected, &7u32.to_le_bytes(), &[42u8, step]],
        )
        .0;
    }
    assert_eq!(wots_chain_advance(&start, 3, 11, 7, 42), expected);
}

#[test]
fn chain_domain_hash_puts_the_network_before_the_parts() {
    let chain = xcr_types::ChainDomain::new("xcr-test-chain", Hash32([9; 32]));
    let parts: [&[u8]; 2] = [b"one", b"two"];
    assert_eq!(
        chain_domain_hash("XCR.TEST.V1", &chain, &parts),
        domain_hash(
            "XCR.TEST.V1",
            &[b"xcr-test-chain", &[9; 32], b"one", b"two"]
        )
    );
    let other_genesis = xcr_types::ChainDomain::new("xcr-test-chain", Hash32([8; 32]));
    assert_ne!(
        chain_domain_hash("XCR.TEST.V1", &chain, &parts),
        chain_domain_hash("XCR.TEST.V1", &other_genesis, &parts)
    );
}
