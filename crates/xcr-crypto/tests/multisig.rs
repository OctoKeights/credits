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

//! k-of-n hybrid multisig accounts (`docs/QUANTUM_READINESS.md` item 10, replacing FROST).

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, Keypair, MAX_MULTISIG_MEMBERS, MAX_MULTISIG_SIGNATURE_BYTES,
    MultisigPolicy, PublicKey, Signature, SignatureScheme, verify_account_spend,
};

const HYBRID: SignatureScheme = SignatureScheme::HybridSchnorr25519MlDsa65;
const MSG: &[u8] = b"spend 5 XCR from the treasury";

fn members(seeds: &[u8]) -> Vec<Keypair> {
    seeds
        .iter()
        .map(|&s| Keypair::from_seed(HYBRID, [s; 32]))
        .collect()
}

fn policy_of(threshold: u8, kps: &[Keypair]) -> MultisigPolicy {
    MultisigPolicy::new(threshold, kps.iter().map(Keypair::public_key).collect()).unwrap()
}

fn shares(policy: &MultisigPolicy, kps: &mut [Keypair], msg: &[u8]) -> Vec<(u8, Signature)> {
    kps.iter_mut()
        .map(|kp| policy.sign_share(kp, msg).unwrap())
        .collect()
}

fn multisig_parts(sig: &Signature) -> (MultisigPolicy, Vec<(u8, Signature)>) {
    match sig {
        Signature::Multisig { policy, shares } => (policy.clone(), shares.clone()),
        other => panic!("expected a multisig signature, got {other:?}"),
    }
}

#[test]
fn scheme_id_and_address_follow_the_policy() {
    assert_eq!(SignatureScheme::HybridMultisig as u8, 5);
    assert_eq!(
        SignatureScheme::from_u8(5),
        Some(SignatureScheme::HybridMultisig)
    );
    assert!(SignatureScheme::HybridMultisig.is_quantum_safe_account());
    assert!(HYBRID.is_quantum_safe_account());
    assert!(!SignatureScheme::PocketSchnorr25519.is_quantum_safe_account());

    let kps = members(&[1, 2, 3]);
    let p = policy_of(2, &kps);
    let account = p.account_public_key();
    assert_eq!(account.scheme, SignatureScheme::HybridMultisig);
    assert_eq!(account.merkle_root, p.commitment());

    // Member order does not matter: the same set is the same account.
    let reversed = MultisigPolicy::new(2, kps.iter().rev().map(Keypair::public_key).collect());
    assert_eq!(reversed.unwrap().account_public_key(), account);
    // A different threshold or member set is a different account.
    assert_ne!(policy_of(3, &kps).account_public_key(), account);
    assert_ne!(policy_of(2, &kps[..2]).account_public_key(), account);
}

#[test]
fn policies_must_be_well_formed() {
    let kps = members(&[1, 2, 3]);
    let pks: Vec<PublicKey> = kps.iter().map(Keypair::public_key).collect();
    assert!(MultisigPolicy::new(0, pks.clone()).is_none());
    assert!(MultisigPolicy::new(4, pks.clone()).is_none());
    assert!(MultisigPolicy::new(1, Vec::new()).is_none());
    // The same member twice.
    assert!(MultisigPolicy::new(2, vec![pks[0], pks[0], pks[1]]).is_none());
    // Classical-only members would make the account forgeable by a quantum attacker.
    let schnorr = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [9; 32]).public_key();
    assert!(MultisigPolicy::new(1, vec![pks[0], schnorr]).is_none());
    // At most MAX_MULTISIG_MEMBERS members.
    let many: Vec<PublicKey> = (0..=MAX_MULTISIG_MEMBERS as u8)
        .map(|i| PublicKey {
            scheme: HYBRID,
            merkle_root: xcr_types::Hash32::from_bytes([i; 32]),
        })
        .collect();
    assert!(MultisigPolicy::new(1, many[..MAX_MULTISIG_MEMBERS].to_vec()).is_some());
    assert!(MultisigPolicy::new(1, many).is_none());

    // Encoding round-trips, and a non-canonical (unsorted) encoding is refused.
    let p = policy_of(2, &kps);
    let bytes = p.to_bytes();
    assert_eq!(
        MultisigPolicy::from_bytes_prefix(&bytes),
        Some((p, bytes.len()))
    );
    let mut swapped = bytes.clone();
    swapped[2..35].copy_from_slice(&bytes[35..68]);
    swapped[35..68].copy_from_slice(&bytes[2..35]);
    assert_eq!(MultisigPolicy::from_bytes_prefix(&swapped), None);
}

#[test]
fn two_of_three_spend_verifies_and_round_trips() {
    let mut kps = members(&[11, 12, 13]);
    let p = policy_of(2, &kps);
    let account = p.account_public_key();
    let all = shares(&p, &mut kps, MSG);

    // Any two members suffice, in any order.
    for pick in [[0, 1], [0, 2], [2, 1]] {
        let chosen: Vec<_> = pick.iter().map(|&i| all[i].clone()).collect();
        let sig = p
            .combine(&chosen, MSG)
            .expect("two valid shares meet the threshold");
        assert!(account.verify(MSG, &sig));
        assert!(!account.verify(b"a different spend", &sig));
        // The shared node rule accepts it with no stored key bundle.
        assert_eq!(verify_account_spend(&account, MSG, &sig, None), Ok(None));

        let bytes = sig.to_bytes();
        assert_eq!(bytes[0], 5);
        assert!(bytes.len() <= MAX_MULTISIG_SIGNATURE_BYTES);
        let back = Signature::from_bytes(&bytes).unwrap();
        assert_eq!(back, sig);
        assert!(account.verify(MSG, &back));
    }

    // One share is not enough, and neither is the same member twice.
    assert!(p.combine(&all[..1], MSG).is_none());
    assert!(p.combine(&[all[0].clone(), all[0].clone()], MSG).is_none());
}

#[test]
fn forged_or_mismatched_spends_are_refused() {
    let mut kps = members(&[21, 22, 23]);
    let p = policy_of(2, &kps);
    let account = p.account_public_key();
    let all = shares(&p, &mut kps, MSG);
    let good = p.combine(&all, MSG).unwrap();
    let (policy, good_shares) = multisig_parts(&good);
    assert_eq!(good_shares.len(), 2);

    // Too few shares.
    let under = Signature::Multisig {
        policy: policy.clone(),
        shares: good_shares[..1].to_vec(),
    };
    assert!(!account.verify(MSG, &under));

    // The same member counted twice.
    let dup = Signature::Multisig {
        policy: policy.clone(),
        shares: vec![good_shares[0].clone(), good_shares[0].clone()],
    };
    assert!(!account.verify(MSG, &dup));

    // A valid share filed under another member's index.
    let relabelled = Signature::Multisig {
        policy: policy.clone(),
        shares: vec![
            (good_shares[0].0, good_shares[1].1.clone()),
            good_shares[1].clone(),
        ],
    };
    assert!(!account.verify(MSG, &relabelled));

    // Shares out of order (the encoding is canonical: strictly increasing indices).
    let unordered = Signature::Multisig {
        policy: policy.clone(),
        shares: vec![good_shares[1].clone(), good_shares[0].clone()],
    };
    assert!(!account.verify(MSG, &unordered));

    // A policy with a lower threshold over the same members is a different account.
    let weaker = policy_of(1, &kps);
    let one = weaker
        .combine(&shares(&weaker, &mut kps[..1], MSG), MSG)
        .unwrap();
    assert!(weaker.account_public_key().verify(MSG, &one));
    assert!(!account.verify(MSG, &one));

    // Shares made for another account with the same members can't be replayed here: each
    // member's signature is bound to the policy commitment.
    let replay: Vec<_> = multisig_parts(
        &weaker
            .combine(&shares(&weaker, &mut kps, MSG), MSG)
            .unwrap(),
    )
    .1
    .into_iter()
    .chain(std::iter::once(
        shares(&weaker, &mut kps[1..2], MSG)[0].clone(),
    ))
    .collect();
    assert!(p.combine(&replay, MSG).is_none());

    // A multisig signature does not verify for a plain hybrid key, nor a plain signature for
    // the multisig account.
    assert!(!kps[0].public_key().verify(MSG, &good));
    let plain = kps[0].sign_publishing_key_bundle(MSG).unwrap();
    assert!(!account.verify(MSG, &plain));
    // A 65-byte Schnorr signature tagged with scheme 5 is not accepted.
    let fake = Signature::FastSchnorr {
        scheme: SignatureScheme::HybridMultisig,
        sig64: [7; 64],
    };
    assert!(!account.verify(MSG, &fake));
    let mut fake_bytes = vec![5u8];
    fake_bytes.extend_from_slice(&[7; 64]);
    assert_eq!(Signature::from_bytes(&fake_bytes), None);

    // Truncated or extended encodings are refused.
    let bytes = good.to_bytes();
    assert_eq!(Signature::from_bytes(&bytes[..bytes.len() - 1]), None);
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Signature::from_bytes(&longer), None);
}

#[test]
fn largest_policy_fits_the_size_bound() {
    let n = MAX_MULTISIG_MEMBERS;
    let mut kps = members(&(1..=n as u8).collect::<Vec<_>>());
    let p = policy_of(n as u8, &kps);
    let sig = p.combine(&shares(&p, &mut kps, MSG), MSG).unwrap();
    let bytes = sig.to_bytes();
    assert_eq!(bytes.len(), MAX_MULTISIG_SIGNATURE_BYTES);
    assert_eq!(
        MAX_MULTISIG_SIGNATURE_BYTES,
        1 + 2 + 33 * n + 1 + n * (3 + HYBRID_SIGNATURE_WITH_KEY_BYTES)
    );
    assert!(
        p.account_public_key()
            .verify(MSG, &Signature::from_bytes(&bytes).unwrap())
    );
}

/// A share with a valid Schnorr half and a broken ML-DSA-65 half (or the reverse) does not
/// count: every share goes through the same hybrid check as a single account.
#[test]
fn a_share_with_one_broken_half_is_refused() {
    let mut kps = members(&[41, 42, 43]);
    let p = policy_of(2, &kps);
    let account = p.account_public_key();
    let all = shares(&p, &mut kps, MSG);
    let good = p.combine(&all, MSG).unwrap();
    assert!(account.verify(MSG, &good));
    let (policy, good_shares) = multisig_parts(&good);
    for schnorr in [true, false] {
        let mut broken = good_shares.clone();
        let Signature::Hybrid {
            sig64, ml_dsa_sig, ..
        } = &mut broken[1].1
        else {
            panic!("shares are hybrid signatures");
        };
        if schnorr {
            sig64[33] ^= 0x01;
        } else {
            ml_dsa_sig[7] ^= 0x01;
        }
        assert!(!p.verify_share(broken[1].0, &broken[1].1, MSG));
        let sig = Signature::Multisig {
            policy: policy.clone(),
            shares: broken.clone(),
        };
        assert!(!account.verify(MSG, &sig), "schnorr broken: {schnorr}");
        assert!(!account.verify(MSG, &Signature::from_bytes(&sig.to_bytes()).unwrap()));
        assert!(verify_account_spend(&account, MSG, &sig, None).is_err());
        // Nor can it make up the threshold when combining.
        assert!(p.combine(&broken, MSG).is_none());
    }
}
