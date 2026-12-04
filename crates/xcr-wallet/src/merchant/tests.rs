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
use xcr_crypto::derive_stealth_output;

#[test]
fn receipt_book_round_trips_encrypted() {
    let dir = std::env::temp_dir().join(format!("xcr_receipt_book_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let seed = [0x44; 32];
    let path = receipt_book_path(&dir, &seed, "practice");
    let shop = xcr_sdk::stealth_keypair(&[0x45; 32]);
    let customer = xcr_sdk::stealth_keypair(&seed);
    let (output, _) = derive_stealth_output(&shop.meta_address(), &[1; 32]).unwrap();
    let receipt = PaymentReceipt {
        created_unix: 5,
        invoice: "INV-1".into(),
        payment: PaymentEvidence::Private {
            from: Address([3; 32]),
            amount: Amount::from_credits(2).unwrap(),
            fee: fee(),
            nonce: 1,
            commitment: Hash32([4; 32]),
            output,
        },
        iso20022: None,
        travel_rule: None,
        return_address: ReturnAddress::new(&customer.meta_address(), [2; 32], "Refund"),
    };
    let mut book = ReceiptBook::default();
    book.records.push(ReceiptRecord {
        receipt: receipt.clone(),
        received_unix: 9,
        confirmed: true,
        refunded: Amount::ZERO,
        refund_tx: None,
    });
    book.save(&path, &seed).unwrap();
    let raw = fs::read(&path).unwrap();
    assert!(!raw.windows(5).any(|w| w == b"INV-1"));
    let back = ReceiptBook::load(&path, &seed);
    assert_eq!(back.records, book.records);
    let rows = back.rows();
    assert!(rows[0].can_refund);
    assert_eq!(back.find_invoice("INV-1").unwrap().receipt, receipt);
    assert!(ReceiptBook::load(&path, &[0x99; 32]).records.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn links_say_where_receipts_go_and_what_they_need() {
    let meta = xcr_sdk::stealth_keypair(&[1; 32]).meta_address().to_uri();
    let link = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{meta}?amount=4&invoice=POS-9"),
        "http://127.0.0.1:1/api/receipt",
        None,
        false,
    );
    let l = read_receipt_link(&link).unwrap();
    assert_eq!(l.invoice, "POS-9");
    assert_eq!(l.amount, Amount::from_credits(4));
    assert_eq!(l.post_to.as_deref(), Some("http://127.0.0.1:1/api/receipt"));
    assert!(!l.public_pocket && !l.wants_travel_rule);

    let deposit = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{}?vasp=Example%20Exchange", "ab".repeat(32)),
        "http://127.0.0.1:1/api/receipt",
        Some("xcrsid1_abc"),
        true,
    );
    let d = read_receipt_link(&deposit).unwrap();
    assert!(d.public_pocket && d.wants_travel_rule);
    assert_eq!(d.vasp, "Example Exchange");
}
