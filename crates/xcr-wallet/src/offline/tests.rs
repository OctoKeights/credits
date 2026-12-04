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

fn ctx<'a>(dir: &'a Path, seed: [u8; 32], now: u64) -> OfflineCtx<'a> {
    OfflineCtx {
        seed: Some(seed),
        // Nothing listens here: every network call fails as if offline.
        node: "127.0.0.1:9".parse().unwrap(),
        dir,
        network: "practice",
        now_unix: now,
    }
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr_offline_wallet_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

/// Puts an allowance straight into the payer's record, as if the network had accepted it.
fn give_allowance(
    dir: &Path,
    seed: [u8; 32],
    amount: Amount,
    pay_until: u64,
) -> OfflineAllowanceTerms {
    let (terms, _) = sign_allowance_open(
        &crate::cli_chain(),
        &seed,
        amount,
        pay_until,
        Amount::from_bits(10),
        [3; 16],
    );
    let me = xcr_sdk::pocket_keypair(&seed).address();
    let path = offline_book_path(dir, &me, "practice");
    let mut book = match OfflineBook::load(&path, &seed) {
        BookLoad::Loaded(b) => b,
        _ => OfflineBook::default(),
    };
    book.allowances.push(terms);
    book.save(&path, &seed, 1).unwrap();
    terms
}

#[test]
fn recipients_offline_need_a_full_address() {
    let a = Address::from_bytes([0xab; 32]);
    let link = offline_receive_link(&a, Some(xcr(3)));
    assert_eq!(parse_offline_recipient(&link).unwrap(), (a, Some(xcr(3))));
    assert_eq!(
        parse_offline_recipient(&hex_encode(a.as_bytes()))
            .unwrap()
            .0,
        a
    );
    assert!(parse_offline_recipient("@maya").is_err());
    assert!(parse_offline_recipient(&a.short_hex()).is_err());
}

#[test]
fn pay_offline_and_receive_offline_with_no_network() {
    let (payer_dir, shop_dir) = (temp("payer"), temp("shop"));
    let (payer, shop) = ([0x11; 32], [0x22; 32]);
    let now = 1_900_000_000;
    let terms = give_allowance(&payer_dir, payer, xcr(20), now + 86_400);
    let shop_addr = xcr_sdk::pocket_keypair(&shop).address();
    let link = offline_receive_link(&shop_addr, None);

    let mut pv = OfflineView::default();
    let pc = ctx(&payer_dir, payer, now);
    run(
        OfflineAction::MakePayment {
            to: link.clone(),
            amount: xcr(5),
        },
        &pc,
        &mut pv,
    )
    .unwrap();
    let first = pv.outgoing.clone().unwrap();
    assert!(
        first.qr_parts.len() > 1,
        "a hybrid-signed payment spans several QR codes"
    );
    assert_eq!(pv.allowances[0].left(), xcr(15));
    // The next payment takes the next slice.
    run(
        OfflineAction::MakePayment {
            to: link.clone(),
            amount: xcr(16),
        },
        &pc,
        &mut pv,
    )
    .unwrap_err();
    run(
        OfflineAction::MakePayment {
            to: link,
            amount: xcr(4),
        },
        &pc,
        &mut pv,
    )
    .unwrap();
    let second = OfflinePayment::from_text(&pv.outgoing.clone().unwrap().text).unwrap();
    assert_eq!((second.counter, second.slice_start), (2, xcr(5)));
    assert_eq!(
        second.allowance_id(&crate::cli_chain()),
        terms.id(&crate::cli_chain())
    );

    // The shop's phone joins the QR parts and checks them, still with no network.
    let mut collector = xcr_sdk::text_parts::PartCollector::new();
    let mut joined = None;
    for p in first.qr_parts.iter().rev() {
        if let xcr_sdk::text_parts::PartProgress::Complete(t) = collector.add(p) {
            joined = Some(t);
        }
    }
    let mut sv = OfflineView::default();
    let sc = ctx(&shop_dir, shop, now + 30);
    run(
        OfflineAction::ReadIncoming {
            text: joined.unwrap(),
        },
        &sc,
        &mut sv,
    )
    .unwrap();
    let review = sv.incoming.clone().unwrap();
    assert_eq!((review.amount, review.verdict.clone()), (xcr(5), Ok(())));
    let msg = run(OfflineAction::AcceptIncoming, &sc, &mut sv).unwrap();
    assert!(msg.contains("next time either phone is online"), "{msg}");
    assert_eq!(sv.received.len(), 1);
    assert_eq!(sv.received[0].status, ReceivedStatus::Waiting);
    // Showing the same payment again is caught.
    run(
        OfflineAction::ReadIncoming {
            text: first.text.clone(),
        },
        &sc,
        &mut sv,
    )
    .unwrap();
    assert_eq!(
        sv.incoming.clone().unwrap().verdict,
        Err(OfflineRefusal::AlreadyReceived.message())
    );
    // So is the payer signing the same slice to this shop again, after restoring a backup.
    let replay = sign_offline_payment(
        &crate::cli_chain(),
        &payer,
        &terms,
        3,
        Amount::ZERO,
        xcr(2),
        &shop_addr,
        now,
    )
    .unwrap();
    run(
        OfflineAction::ReadIncoming {
            text: replay.to_text(),
        },
        &sc,
        &mut sv,
    )
    .unwrap();
    assert_eq!(
        sv.incoming.clone().unwrap().verdict,
        Err(OfflineRefusal::ConflictsWithEarlier.message())
    );
    // Above this phone's limit.
    run(
        OfflineAction::SetLimit {
            limit: Some(xcr(3)),
        },
        &sc,
        &mut sv,
    )
    .unwrap();
    run(
        OfflineAction::ReadIncoming {
            text: OfflinePayment::from_text(&pv.outgoing.unwrap().text)
                .unwrap()
                .to_text(),
        },
        &sc,
        &mut sv,
    )
    .unwrap();
    assert!(sv.incoming.unwrap().verdict.is_err());
    // Refresh with no network changes nothing and says so.
    let mut sv2 = OfflineView::default();
    run(OfflineAction::Refresh, &sc, &mut sv2).unwrap();
    assert!(!sv2.online);
    assert_eq!(sv2.received[0].status, ReceivedStatus::Waiting);
}

#[test]
fn a_damaged_record_stops_offline_payments() {
    let dir = temp("damaged");
    let payer = [0x11; 32];
    give_allowance(&dir, payer, xcr(10), 1_900_100_000);
    let me = xcr_sdk::pocket_keypair(&payer).address();
    fs::write(offline_book_path(&dir, &me, "practice"), b"garbage").unwrap();
    let mut v = OfflineView::default();
    let c = ctx(&dir, payer, 1_900_000_000);
    let err = run(
        OfflineAction::MakePayment {
            to: hex_encode(&[0x22; 32]),
            amount: xcr(1),
        },
        &c,
        &mut v,
    )
    .unwrap_err();
    assert!(err.contains("can't be read"), "{err}");
    assert!(v.book_unreadable);
}

#[test]
fn relay_codes_carry_a_complete_signed_payment() {
    let dir = temp("relay");
    let sender = [0x11; 32];
    let to = Address::from_bytes([0x44; 32]);
    let mut v = OfflineView::default();
    let c = ctx(&dir, sender, 1_900_000_000);
    run(
        OfflineAction::SignForRelay {
            to: hex_encode(to.as_bytes()),
            amount: xcr(2),
        },
        &c,
        &mut v,
    )
    .unwrap();
    let code = v.relay_code.clone().unwrap();
    assert!(code.text.starts_with(RELAY_PREFIX));
    assert!(code.sms_parts.iter().all(|p| p.len() <= 160));
    let r = read_relay_code(&code.text).unwrap();
    assert_eq!((r.to, r.amount, r.tx_id), (to, xcr(2), code.id));
    assert_eq!(v.outbox.len(), 1);
    assert_eq!(v.outbox[0].status, RelayStatus::Waiting);

    // Changing anything in transit makes it unusable.
    let mut bytes = b64url_decode(code.text.strip_prefix(RELAY_PREFIX).unwrap()).unwrap();
    let last = bytes.len() - 100;
    bytes[last] ^= 1;
    assert!(read_relay_code(&format!("{RELAY_PREFIX}{}", b64url_encode(&bytes))).is_err());
    let NodeRpcRequest::ParallelLanePay { mut amount, .. } = r.request.clone() else {
        panic!()
    };
    amount = amount.saturating_add(xcr(1));
    let mut changed = r.request.clone();
    if let NodeRpcRequest::ParallelLanePay { amount: a, .. } = &mut changed {
        *a = amount;
    }
    assert!(read_relay_code(&relay_code(&changed)).is_err());
    // Other requests are not passed on.
    assert!(read_relay_code(&relay_code(&NodeRpcRequest::ShutdownDaemon)).is_err());

    // The outbox survives a restart, and a second payment takes another lane.
    let mut v2 = OfflineView::default();
    run(
        OfflineAction::SignForRelay {
            to: hex_encode(to.as_bytes()),
            amount: xcr(1),
        },
        &c,
        &mut v2,
    )
    .unwrap();
    assert_eq!(v2.outbox.len(), 2);
    run(
        OfflineAction::MarkHandedOver {
            tx_id: code.id,
            via: "text message".into(),
        },
        &c,
        &mut v2,
    )
    .unwrap();
    assert!(v2.outbox.iter().any(|o| o.via == "text message"));
}
