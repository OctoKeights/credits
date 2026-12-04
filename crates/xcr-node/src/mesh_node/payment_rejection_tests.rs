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

use super::*;

/// Receipts carry these texts to clients, so they must not change by accident.
#[test]
fn rejection_texts_are_what_clients_have_always_seen() {
    let cases = [
        (
            PaymentRejection::Duplicate,
            "rejected: duplicate transaction",
        ),
        (
            PaymentRejection::FeeTooLow,
            "rejected: fee below base minimum",
        ),
        (
            PaymentRejection::EquivocationLock,
            "rejected: double-spend equivocation lock conflict",
        ),
        (
            PaymentRejection::UnknownSender,
            "rejected: unknown sender Pocket",
        ),
        (
            PaymentRejection::InvalidSignature,
            "rejected: invalid sender signature",
        ),
        (
            PaymentRejection::InvalidBulletproof,
            "rejected: 64-bit Bulletproof verification failed",
        ),
        (
            PaymentRejection::AmountOverflow,
            "fixed-point XCR amount overflow",
        ),
    ];
    for (reason, text) in cases {
        assert_eq!(reason.to_string(), text);
    }
    // An unknown sender is reported as such, and code can tell it apart.
    let dir = std::env::temp_dir().join(format!("xcr_rejection_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [3; 32]);
    let vc = [7u8; 32];
    let kind = TransactionKind::FastTransfer {
        from: kp.address(),
        to_stealth: Address::from_bytes([1; 32]),
        stealth_view_tag: 0,
        amount: Amount::from_bits(10),
        fee: Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        nonce: 0,
        commitment: domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&vc]),
        innocence_nullifier: None,
    };
    let tx = Transaction {
        id: tx_signing_digest(&crate::test_chain(), &kind),
        kind,
        signature_bytes: Vec::new(),
    };
    assert_eq!(
        validate_fast_transfer_state(
            &crate::test_chain(),
            &tx,
            &vc,
            &ledger,
            &mut BTreeMap::new(),
            false,
            xcr_types::MIN_BASE_FEE_BITS,
            0,
            None,
        ),
        Err(PaymentRejection::UnknownSender)
    );
    let _ = fs::remove_dir_all(&dir);
}
