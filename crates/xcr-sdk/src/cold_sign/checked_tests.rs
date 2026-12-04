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

//! Checked cold requests (`xcrunsigned2_`) and cold-signed claims.

use super::*;
use crate::handles::LocalHandleBook;
use crate::multisig::{
    multisig_combine_cold_transfer, multisig_sign_cold_request, policy_from_uri, policy_to_uri,
};
use crate::text_parts::QR_PART_CHARS;
use crate::wallet_keys::{pocket_keypair, stealth_keypair, stealth_view_key};
use xcr_crypto::{
    MultisigPolicy, StealthMetaAddress, StealthOutput, derive_stealth_output, open_stealth_memo,
    verify_stealth_claim,
};
use xcr_zk::BulletproofRange64;

const COLD_SEED: [u8; 32] = [0x81; 32];
const SHOP_SEED: [u8; 32] = [0x5B; 32];
const MALLORY_SEED: [u8; 32] = [0x6D; 32];

fn meta(seed: &[u8; 32]) -> StealthMetaAddress {
    stealth_keypair(seed).meta_address()
}

fn request_from(from: Address, nonce: u64, memo: &str) -> (ColdTransferRequest, ColdPaymentOutput) {
    ColdTransferRequest::prepare(
        from,
        nonce,
        meta(&SHOP_SEED),
        Amount::from_chips(1_250).unwrap(),
        Amount::from_bits(500),
        memo,
        [0x11; 32],
    )
    .unwrap()
}

fn cold_request() -> ColdTransferRequest {
    request_from(pocket_keypair(&COLD_SEED).address(), 7, "table 4").0
}

/// Reads a request the way the offline device's camera does: its parts in the order given.
fn scan_request(parts: &[String]) -> ColdSignRequest {
    let mut c = ColdRequestCollector::new();
    for p in parts {
        if let ColdRequestProgress::Complete(r) = c.add(p).unwrap() {
            return r;
        }
    }
    panic!("the request was not complete");
}

#[test]
fn a_checked_request_round_trips_and_signs_the_same_digest_as_today() {
    let (request, output) = request_from(pocket_keypair(&COLD_SEED).address(), 7, "table 4");

    // Three QR codes, read in any order with repeats; the whole text works too.
    let uri = request.to_uri();
    assert!(uri.starts_with("xcrunsigned2_"));
    assert_eq!(
        uri.len(),
        13 + ((ColdTransferRequest::MIN_RAW_LEN + 7) * 4).div_ceil(3)
    );
    let parts = request.to_qr_parts();
    assert_eq!(parts.len(), 3);
    assert!(parts.iter().all(|p| p.len() <= QR_PART_CHARS + 30));
    let mut shuffled = parts.clone();
    shuffled.reverse();
    shuffled.insert(1, parts[2].clone());
    let read = scan_request(&shuffled);
    assert_eq!(read, ColdSignRequest::Transfer(Box::new(request.clone())));
    assert_eq!(ColdTransferRequest::from_uri(&uri).unwrap(), request);
    assert_eq!(scan_request(&[parts.join(", ")]), read);

    // What is signed is exactly the bare transfer, with today's digest.
    let bare = UnsignedColdTransfer::from_uri(&request.transfer.to_uri()).unwrap();
    assert_eq!(bare, request.transfer);
    assert_eq!(
        read.transfer().unwrap().signing_digest(&crate::TEST_CHAIN),
        bare.signing_digest(&crate::TEST_CHAIN)
    );

    // The output is a real payment to the shop: it finds it, and reads the note sealed with the
    // memo key. The range proof the online device makes is for the commitment the request names.
    let shop = stealth_keypair(&SHOP_SEED);
    let (kdf, memo_key) = shop
        .scan_and_open_with_memo_key(&output.stealth_output)
        .unwrap();
    assert_eq!(kdf, output.kdf);
    let sealed = xcr_crypto::seal_stealth_memo(&output.memo_key, &request.memo);
    assert_eq!(
        open_stealth_memo(&memo_key, &sealed).as_deref(),
        Some("table 4")
    );
    let (v_commit, proof) = BulletproofRange64::prove(
        request.transfer.amount,
        output.gamma,
        64,
        &output.bulletproof_seed,
    )
    .unwrap();
    assert_eq!(v_commit.to_bytes(), request.transfer.value_commitment);
    assert!(proof.verify(&v_commit, 64));

    // Review, then sign: the reply attaches as any reply does.
    let review = read.review(&COLD_SEED, None).unwrap();
    assert!(review.recipient_checked());
    assert_eq!(review.warning(), None);
    assert_eq!(review.amount, Amount::from_chips(1_250).unwrap());
    assert_eq!(review.fee, Amount::from_bits(500));
    assert_eq!(
        review.total,
        Amount::from_chips(1_250)
            .unwrap()
            .checked_add(Amount::from_bits(500))
            .unwrap()
    );
    assert_eq!(review.memo.as_deref(), Some("table 4"));
    let short_code = meta(&SHOP_SEED).short_code();
    assert_eq!(
        review.recipient,
        ColdReviewRecipient::Private {
            contact: None,
            short_code: short_code.clone(),
            private_address: meta(&SHOP_SEED).to_uri(),
        }
    );
    let lines = review.lines();
    assert!(
        lines[0].starts_with("Pay: the private address xcrsid1_"),
        "{lines:?}"
    );
    assert!(lines[0].contains(&short_code));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("Total leaving your account: "))
    );
    assert!(lines.iter().any(|l| l.starts_with("Recipient checked")));

    // A recipient saved on this device is shown by name.
    let mut contacts = LocalHandleBook::default();
    contacts.upsert("corner shop", &meta(&SHOP_SEED).to_uri());
    contacts.upsert("mallory", &meta(&MALLORY_SEED).to_uri());
    let named = read.review(&COLD_SEED, Some(&contacts)).unwrap();
    assert!(
        named.lines()[0].starts_with("Pay: corner shop (saved on this device)"),
        "{:?}",
        named.lines()
    );

    let (signed_review, signature) = read
        .sign_offline(&crate::TEST_CHAIN, &COLD_SEED, None)
        .unwrap();
    assert_eq!(signed_review, review);
    let ColdSignature::Transfer(signed) = signature else {
        panic!("a transfer request gets a transfer reply");
    };
    let key = pocket_keypair(&COLD_SEED).public_key();
    let tx = request
        .transfer
        .attach_verified_signature(&crate::TEST_CHAIN, &signed, &key)
        .unwrap();
    assert_eq!(tx.id, bare.signing_digest(&crate::TEST_CHAIN));
    assert_eq!(tx.kind, bare.to_transaction_kind());

    // Another wallet doesn't sign it.
    assert_eq!(
        request.sign_offline(&crate::TEST_CHAIN, &MALLORY_SEED),
        Err(ColdSignError::WrongWallet)
    );
}

#[test]
fn a_changed_recipient_or_amount_is_refused() {
    let request = cold_request();
    let refused = |r: &ColdTransferRequest| {
        let read = ColdSignRequest::from_uri(&r.to_uri()).unwrap();
        let review = read.review(&COLD_SEED, None).map(|_| ());
        let signed = read
            .sign_offline(&crate::TEST_CHAIN, &COLD_SEED, None)
            .map(|_| ());
        assert_eq!(review, signed);
        review.unwrap_err()
    };

    // The attack the check exists for: the recipient shown is the shop, but the one-time
    // address is Mallory's.
    let mallory_out = derive_stealth_output(&meta(&MALLORY_SEED), &[0x11; 32])
        .unwrap()
        .0;
    let mut r = request.clone();
    r.transfer.to_stealth = mallory_out.one_time_address;
    r.transfer.stealth_view_tag = mallory_out.view_tag;
    assert_eq!(refused(&r), ColdSignError::RecipientMismatch);
    // Or the other way round: the shop's one-time address, shown as someone else.
    let mut r = request.clone();
    r.recipient = meta(&MALLORY_SEED);
    assert_eq!(refused(&r), ColdSignError::RecipientMismatch);
    // A view tag, or the entropy, changed alone.
    let mut r = request.clone();
    r.transfer.stealth_view_tag ^= 1;
    assert_eq!(refused(&r), ColdSignError::RecipientMismatch);
    let mut r = request.clone();
    r.entropy[0] ^= 1;
    assert_eq!(refused(&r), ColdSignError::RecipientMismatch);

    // The amount changed, with or without the commitment.
    let mut r = request.clone();
    r.transfer.amount = Amount::from_chips(9_999).unwrap();
    assert_eq!(refused(&r), ColdSignError::AmountMismatch);
    let mut r = request.clone();
    r.transfer.value_commitment[3] ^= 1;
    assert_eq!(refused(&r), ColdSignError::AmountMismatch);
    let mut r = request.clone();
    r.transfer.nonce += 1;
    assert_eq!(refused(&r), ColdSignError::AmountMismatch);
    // An amount and fee that overflow.
    let mut r = request.clone();
    r.transfer.fee = Amount::from_bits(u64::MAX);
    assert_eq!(refused(&r), ColdSignError::AmountOverflow);

    // The fee is in the signed transfer itself: changing it changes what is signed, and the
    // review shows the new one.
    let mut r = request.clone();
    r.transfer.fee = Amount::from_bits(900);
    let review = ColdSignRequest::Transfer(Box::new(r))
        .review(&COLD_SEED, None)
        .unwrap();
    assert_eq!(review.fee, Amount::from_bits(900));

    // Damaged text, a reserved recipient kind, or a note longer than its length byte.
    let uri = request.to_uri();
    assert_eq!(
        ColdTransferRequest::from_uri(&uri[..uri.len() - 8]),
        Err(ColdSignError::NotARequest)
    );
    let mut raw = crate::text_parts::b64url_decode(&uri[13..]).unwrap();
    raw[UnsignedColdTransfer::RAW_LEN + 32] = 2;
    assert_eq!(
        ColdTransferRequest::from_uri(&format!(
            "xcrunsigned2_{}",
            crate::text_parts::b64url_encode(&raw)
        )),
        Err(ColdSignError::NotARequest)
    );
    assert_eq!(
        ColdSignRequest::from_uri("xcrunsigned3_AAAA"),
        Err(ColdSignError::NotARequest)
    );
}

#[test]
fn an_old_request_still_signs_but_says_the_recipient_was_not_checked() {
    let request = cold_request();
    let v1 = request.transfer.to_uri();
    assert_eq!(v1.len(), 255);
    let read = scan_request(std::slice::from_ref(&v1));
    assert_eq!(
        read,
        ColdSignRequest::UncheckedTransfer(request.transfer.clone())
    );

    let review = read.review(&COLD_SEED, None).unwrap();
    assert!(!review.recipient_checked());
    assert_eq!(review.warning(), Some(RECIPIENT_NOT_CHECKED));
    assert_eq!(review.lines()[0], RECIPIENT_NOT_CHECKED);
    assert!(review.lines()[1].contains("recipient not checked"));
    assert_eq!(
        review.total,
        request
            .transfer
            .amount
            .checked_add(request.transfer.fee)
            .unwrap()
    );

    let (_, signature) = read
        .sign_offline(&crate::TEST_CHAIN, &COLD_SEED, None)
        .unwrap();
    let ColdSignature::Transfer(signed) = signature else {
        panic!("a transfer request gets a transfer reply");
    };
    assert_eq!(
        signed.tx_id(),
        request.transfer.signing_digest(&crate::TEST_CHAIN)
    );
    assert!(
        request
            .transfer
            .attach_verified_signature(
                &crate::TEST_CHAIN,
                &signed,
                &pocket_keypair(&COLD_SEED).public_key()
            )
            .is_ok()
    );
}

/// Outputs on the network: three payments to the cold wallet and two to someone else.
fn network_outputs() -> Vec<(StealthOutput, Amount)> {
    (0..5u8)
        .map(|i| {
            let to = if i % 2 == 0 {
                meta(&COLD_SEED)
            } else {
                meta(&MALLORY_SEED)
            };
            let out = derive_stealth_output(&to, &[0xE0 + i; 32]).unwrap().0;
            (out, Amount::from_chips(100 * (u64::from(i) + 1)).unwrap())
        })
        .collect()
}

#[test]
fn a_watch_only_device_prepares_claims_and_the_offline_device_signs_them() {
    // Once: the view key crosses to the online device.
    let view_uri = view_key_to_uri(&stealth_view_key(&COLD_SEED));
    assert!(view_uri.starts_with(VIEW_KEY_PREFIX));
    assert_eq!(view_uri.len(), 9 + 256);
    let view = view_key_from_uri(&view_uri).unwrap();
    assert_eq!(view.meta_address(), meta(&COLD_SEED));

    // Online: find this wallet's payments.
    let claims: Vec<ColdClaim> = network_outputs()
        .iter()
        .filter_map(|(out, amount)| {
            view.scan_and_open_with_memo_key(out)
                .map(|(kdf, _)| ColdClaim {
                    one_time_address: out.one_time_address,
                    kdf,
                    amount: *amount,
                })
        })
        .collect();
    assert_eq!(claims.len(), 3);
    let pocket = pocket_keypair(&COLD_SEED).address();
    let request = ColdClaimRequest::new(pocket, claims.clone()).unwrap();
    assert_eq!(request.total(), Some(Amount::from_chips(900).unwrap()));
    let parts = request.to_qr_parts();
    assert_eq!(parts.len(), 1);
    assert!(parts[0].starts_with("xcrclaimreq1_"));

    // Offline: read, review, sign.
    let read = scan_request(&parts);
    assert_eq!(read, ColdSignRequest::Claim(request.clone()));
    let (review, signature) = read
        .sign_offline(&crate::TEST_CHAIN, &COLD_SEED, None)
        .unwrap();
    assert_eq!(review.claims, 3);
    assert_eq!(review.recipient, ColdReviewRecipient::OwnPocket { pocket });
    assert!(
        review.lines()[0].starts_with("Claim 3 private payments into this wallet's own Pocket")
    );
    let ColdSignature::Claims(signed) = signature else {
        panic!("a claim request gets a claim reply");
    };
    assert_eq!(signed.request_id(), request.id());
    let reply_parts = signed.to_qr_parts();
    assert_eq!(reply_parts.len(), 27);

    // Online: collect the parts in any order; every signature is what a node accepts.
    let spend_pub = view.spend_pub();
    let mut collector =
        ColdClaimReplyCollector::new(crate::TEST_CHAIN, request.clone(), spend_pub).unwrap();
    let mut done = None;
    for p in reply_parts.iter().rev() {
        if let ColdClaimReplyProgress::Complete(v) = collector.add(p).unwrap() {
            done = Some(v);
        }
    }
    let verified = done.expect("every part was scanned");
    assert_eq!(verified.len(), 3);
    for v in &verified {
        assert!(verify_stealth_claim(
            &crate::TEST_CHAIN,
            &v.claim.one_time_address,
            &pocket,
            &spend_pub,
            &v.claim.kdf,
            &v.signature
        ));
    }
    assert_eq!(
        SignedColdClaims::from_uri(&signed.to_uri()).unwrap(),
        signed
    );
}

#[test]
fn claims_into_another_pocket_or_of_other_payments_are_refused() {
    let view = stealth_view_key(&COLD_SEED);
    let outputs = network_outputs();
    let (mine, amount) = &outputs[0];
    let kdf = view.scan_and_open_with_memo_key(mine).unwrap().0;
    let claim = ColdClaim {
        one_time_address: mine.one_time_address,
        kdf,
        amount: *amount,
    };
    let pocket = pocket_keypair(&COLD_SEED).address();

    // Into Mallory's Pocket: the one thing a dishonest online device would want.
    let to_mallory =
        ColdClaimRequest::new(pocket_keypair(&MALLORY_SEED).address(), vec![claim]).unwrap();
    assert_eq!(
        ColdSignRequest::Claim(to_mallory.clone()).review(&COLD_SEED, None),
        Err(ColdSignError::ClaimToAnotherPocket)
    );
    assert_eq!(
        to_mallory.sign_offline(&crate::TEST_CHAIN, &COLD_SEED),
        Err(ColdSignError::ClaimToAnotherPocket)
    );

    // A payment that isn't this wallet's, with the witness its owner would use.
    let (theirs, _) = &outputs[1];
    let their_kdf = stealth_keypair(&MALLORY_SEED)
        .scan_and_open(theirs)
        .unwrap();
    let not_mine = ColdClaimRequest::new(
        pocket,
        vec![
            claim,
            ColdClaim {
                one_time_address: theirs.one_time_address,
                kdf: their_kdf,
                amount: Amount::from_chips(1).unwrap(),
            },
        ],
    )
    .unwrap();
    assert_eq!(
        not_mine.sign_offline(&crate::TEST_CHAIN, &COLD_SEED),
        Err(ColdSignError::NotYourPayment)
    );
    assert_eq!(
        ColdClaimReplyCollector::new(crate::TEST_CHAIN, not_mine, view.spend_pub()).unwrap_err(),
        ColdSignError::NotYourPayment
    );

    // Requests with no payment, too many, or one twice.
    assert_eq!(
        ColdClaimRequest::new(pocket, Vec::new()),
        Err(ColdSignError::TooManyClaims)
    );
    assert_eq!(
        ColdClaimRequest::new(pocket, vec![claim; MAX_COLD_CLAIMS + 1]),
        Err(ColdSignError::TooManyClaims)
    );
    assert_eq!(
        ColdClaimRequest::new(pocket, vec![claim, claim]),
        Err(ColdSignError::NotARequest)
    );

    // A reply to a different request is refused at its first part, and as a whole.
    let one = ColdClaimRequest::new(pocket, vec![claim]).unwrap();
    let (other_out, other_amount) = &outputs[2];
    let other = ColdClaimRequest::new(
        pocket,
        vec![ColdClaim {
            one_time_address: other_out.one_time_address,
            kdf: view.scan_and_open_with_memo_key(other_out).unwrap().0,
            amount: *other_amount,
        }],
    )
    .unwrap();
    let other_reply = other.sign_offline(&crate::TEST_CHAIN, &COLD_SEED).unwrap();
    let mut c =
        ColdClaimReplyCollector::new(crate::TEST_CHAIN, one.clone(), view.spend_pub()).unwrap();
    assert_eq!(
        c.add(&other_reply.to_qr_parts()[0]),
        Err(ColdSignError::DifferentClaimRequest)
    );
    assert_eq!(
        c.add(&other_reply.to_uri()),
        Err(ColdSignError::DifferentClaimRequest)
    );
    // Its signatures under this request's id don't verify.
    let spliced = SignedColdClaims::new(one.id(), other_reply.signatures().to_vec()).unwrap();
    assert_eq!(
        c.add(&spliced.to_uri()),
        Err(ColdSignError::InvalidSignature)
    );
    // The right reply still completes.
    let good = one.sign_offline(&crate::TEST_CHAIN, &COLD_SEED).unwrap();
    assert!(matches!(
        c.add(&good.to_uri()),
        Ok(ColdClaimReplyProgress::Complete(_))
    ));
    // A transfer reply is not a claim reply.
    assert_eq!(
        c.add(&cold_request().to_uri()),
        Err(ColdSignError::NotAReply)
    );
}

#[test]
fn multisig_members_check_the_recipient_of_a_checked_request() {
    let seeds = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];
    let members = seeds
        .iter()
        .map(|s| pocket_keypair(s).public_key())
        .collect();
    let policy = MultisigPolicy::new(2, members).unwrap();
    let policy = policy_from_uri(&policy_to_uri(&policy)).unwrap();
    let account = policy.account_public_key();
    let (request, _) = request_from(account.to_address(), 0, "");
    let read = scan_request(&request.to_qr_parts());

    let (review_a, share_a) =
        multisig_sign_cold_request(&crate::TEST_CHAIN, &policy, &seeds[0], &read, None).unwrap();
    let (_, share_c) =
        multisig_sign_cold_request(&crate::TEST_CHAIN, &policy, &seeds[2], &read, None).unwrap();
    assert!(review_a.recipient_checked());
    assert_eq!(review_a.from, Some(account.to_address()));
    assert_eq!(review_a.memo, None);
    let signed = multisig_combine_cold_transfer(
        &crate::TEST_CHAIN,
        &policy,
        read.transfer().unwrap(),
        &[share_a, share_c],
    )
    .unwrap();
    let tx = request
        .transfer
        .attach_verified_signature(&crate::TEST_CHAIN, &signed, &account)
        .unwrap();
    assert_eq!(tx.id, request.transfer.signing_digest(&crate::TEST_CHAIN));

    // A member refuses a request whose recipient was changed, and an outsider can't sign.
    let mut changed = request.clone();
    changed.recipient = meta(&MALLORY_SEED);
    let changed = ColdSignRequest::Transfer(Box::new(changed));
    assert_eq!(
        multisig_sign_cold_request(&crate::TEST_CHAIN, &policy, &seeds[1], &changed, None)
            .unwrap_err(),
        ColdSignError::RecipientMismatch.message()
    );
    assert!(
        multisig_sign_cold_request(&crate::TEST_CHAIN, &policy, &[0xB9; 32], &read, None).is_err()
    );
    // A claim request is not something a member signs.
    let claim = ColdSignRequest::Claim(
        ColdClaimRequest::new(
            account.to_address(),
            vec![ColdClaim {
                one_time_address: Address::from_bytes([1; 32]),
                kdf: [2; 32],
                amount: Amount::from_bits(1),
            }],
        )
        .unwrap(),
    );
    assert!(
        multisig_sign_cold_request(&crate::TEST_CHAIN, &policy, &seeds[0], &claim, None).is_err()
    );
}
