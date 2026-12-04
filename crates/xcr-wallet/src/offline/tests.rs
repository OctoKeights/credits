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

// ---------------------------------------------------------------------------------------------
// The outbox: keeping codes, sending what is due, tries and removal
// ---------------------------------------------------------------------------------------------

/// A node on this machine that answers each request with `answer` (no reply for `None`), and
/// remembers what it was asked.
struct FakeNode {
    addr: SocketAddr,
    asked: std::sync::Arc<std::sync::Mutex<Vec<NodeRpcRequest>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FakeNode {
    fn start(answer: impl Fn(&NodeRpcRequest) -> Option<NodeRpcResponse> + Send + 'static) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        use xcr_net::{ChannelTag, UdpQuicEndpoint};
        let mut ep = UdpQuicEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0xfa4e_0001,
            Duration::from_millis(50),
        )
        .unwrap();
        let addr = ep.local_addr();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (asked2, stop2) = (asked.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let f = pkt.frame;
                if f.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                let Some(req) = NodeRpcRequest::decode(&f.payload) else {
                    continue;
                };
                asked2.lock().unwrap().push(req.clone());
                if let Some(resp) = answer(&req) {
                    let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });
        Self {
            addr,
            asked,
            stop,
            thread: Some(thread),
        }
    }

    /// Lane payments it was sent with this transaction id (each resend of one try counts).
    fn sent(&self, tx: &Hash32) -> usize {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|r| matches!(r, NodeRpcRequest::ParallelLanePay { tx_id, .. } if tx_id == tx))
            .count()
    }
}

impl Drop for FakeNode {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn inspect(found: Option<Hash32>) -> NodeRpcResponse {
    NodeRpcResponse::InspectResult {
        kind: if found.is_some() { 2 } else { 0 },
        target_hex: found.map(|h| h.to_hex()).unwrap_or_default(),
        address: Address::default(),
        balance: Amount::ZERO,
        nonce: 0,
        daily_limit: Amount::ZERO,
        daily_spent: Amount::ZERO,
        current_day: 0,
        epoch: EpochId(0),
        authenticated_root: Hash32::ZERO,
        inclusion_proof_bytes: Vec::new(),
    }
}

fn receipt(accepted: bool, id: Hash32, message: &str) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: Hash32::ZERO,
        message: message.into(),
    }
}

/// A network that settles every lane payment it is sent, and already has those in `settled`.
/// With `take_payments` false it never answers a payment (as if the connection drops).
fn ledger_node(settled: Vec<Hash32>, take_payments: bool) -> FakeNode {
    let settled = std::sync::Mutex::new(settled);
    FakeNode::start(move |req| match req {
        NodeRpcRequest::InspectQuery { query } => {
            let s = settled.lock().unwrap();
            Some(inspect(s.iter().find(|h| h.to_hex() == *query).copied()))
        }
        NodeRpcRequest::ListOfflineAllowances { .. } => {
            Some(NodeRpcResponse::OfflineAllowanceStates { states: Vec::new() })
        }
        NodeRpcRequest::GetDeedsAndEndorsements { .. } => {
            Some(NodeRpcResponse::LaneAndDeedSnapshot {
                next_lane_seq: 0,
                deeds: Vec::new(),
                endorsements: Vec::new(),
            })
        }
        NodeRpcRequest::ParallelLanePay { tx_id, .. } if take_payments => {
            let mut s = settled.lock().unwrap();
            if s.contains(tx_id) {
                return Some(receipt(
                    false,
                    *tx_id,
                    "parallel lane payment already settled",
                ));
            }
            s.push(*tx_id);
            Some(receipt(true, *tx_id, "settled"))
        }
        _ => None,
    })
}

/// Signs a relayed payment of `n` XCR in `dir` for `seed` with no network, and returns its code.
fn signed_for_relay(dir: &Path, seed: [u8; 32], n: u64) -> ShowCode {
    let mut v = OfflineView::default();
    run(
        OfflineAction::SignForRelay {
            to: hex_encode(&[0x44; 32]),
            amount: xcr(n),
        },
        &ctx(dir, seed, 1_900_000_000),
        &mut v,
    )
    .unwrap();
    v.relay_code.unwrap()
}

fn on(dir: &Path, seed: [u8; 32], node: SocketAddr, now: u64) -> OfflineCtx<'_> {
    OfflineCtx {
        node,
        ..ctx(dir, seed, now)
    }
}

fn load_book(dir: &Path, seed: [u8; 32]) -> OfflineBook {
    let me = xcr_sdk::pocket_keypair(&seed).address();
    match OfflineBook::load(&offline_book_path(dir, &me, "practice"), &seed) {
        BookLoad::Loaded(b) => b,
        _ => panic!("no readable record"),
    }
}

fn save_book(dir: &Path, seed: [u8; 32], book: &OfflineBook) {
    let me = xcr_sdk::pocket_keypair(&seed).address();
    book.save(&offline_book_path(dir, &me, "practice"), &seed, 1)
        .unwrap();
}

#[test]
fn a_phone_with_no_connection_keeps_a_code_to_pass_on() {
    let (sender_dir, relay_dir) = (temp("keep_sender"), temp("keep_relay"));
    let (sender, relay) = ([0x31; 32], [0x32; 32]);
    let code = signed_for_relay(&sender_dir, sender, 2);
    let now = 1_900_000_100;
    let c = ctx(&relay_dir, relay, now);
    let mut v = OfflineView::default();
    let msg = run(
        OfflineAction::PassOn {
            code: code.text.clone(),
        },
        &c,
        &mut v,
    )
    .unwrap();
    assert!(msg.contains("keeps the code"), "{msg}");
    assert_eq!(v.outbox.len(), 1);
    let o = &v.outbox[0];
    assert_eq!(
        (o.tx_id, o.mine, o.offline_payment),
        (code.id, false, false)
    );
    assert_eq!(o.from, xcr_sdk::pocket_keypair(&sender).address());
    assert_eq!((o.status.clone(), o.tries), (RelayStatus::Waiting, 1));
    assert_eq!(o.next_try_unix, now + RELAY_RETRY_WAITS_SECS[0]);
    assert_eq!(v.next_relay_try(), Some(now + RELAY_RETRY_WAITS_SECS[0]));

    // Read back with the load action, which reads only: the file is not touched.
    let me = xcr_sdk::pocket_keypair(&relay).address();
    let path = offline_book_path(&relay_dir, &me, "practice");
    let bytes = fs::read(&path).unwrap();
    let mut fresh = OfflineView::default();
    assert_eq!(run(OfflineAction::Load, &c, &mut fresh).unwrap(), "");
    assert_eq!(fresh.outbox, v.outbox);
    assert_eq!(fs::read(&path).unwrap(), bytes);

    // Passing it on again counts another try; it is still kept once.
    run(OfflineAction::PassOn { code: code.text }, &c, &mut v).unwrap();
    assert_eq!((v.outbox.len(), v.outbox[0].tries), (1, 2));
    assert_eq!(v.outbox[0].next_try_unix, now + RELAY_RETRY_WAITS_SECS[1]);

    // Someone else's code can't be cancelled from here, only removed.
    let err = run(OfflineAction::CancelRelayed { tx_id: code.id }, &c, &mut v).unwrap_err();
    assert!(err.contains("Only a payment this wallet signed"), "{err}");
    let msg = run(OfflineAction::RemoveRelayed { tx_id: code.id }, &c, &mut v).unwrap();
    assert!(msg.contains("won't pass it on"), "{msg}");
    assert!(v.outbox.is_empty());
    assert!(run(OfflineAction::RemoveRelayed { tx_id: code.id }, &c, &mut v).is_err());
}

#[test]
fn an_unreadable_record_is_never_written_over() {
    let (sender_dir, relay_dir) = (temp("unreadable_sender"), temp("unreadable_relay"));
    let relay = [0x34; 32];
    let code = signed_for_relay(&sender_dir, [0x33; 32], 1);
    let me = xcr_sdk::pocket_keypair(&relay).address();
    let path = offline_book_path(&relay_dir, &me, "practice");
    fs::write(&path, b"someone else's record").unwrap();
    let c = ctx(&relay_dir, relay, 1_900_000_000);
    let mut v = OfflineView::default();
    run(OfflineAction::Load, &c, &mut v).unwrap();
    assert!(v.book_unreadable);
    let err = run(OfflineAction::PassOn { code: code.text }, &c, &mut v).unwrap_err();
    assert!(err.contains("couldn't keep the code"), "{err}");
    assert_eq!(fs::read(&path).unwrap(), b"someone else's record");
}

#[test]
fn removing_your_own_payment_says_it_is_not_cancelled() {
    let dir = temp("remove_own");
    let seed = [0x35; 32];
    let code = signed_for_relay(&dir, seed, 3);
    let lane = load_book(&dir, seed).outbox[0].lane_id;
    let c = ctx(&dir, seed, 1_900_000_000);
    let mut v = OfflineView::default();
    run(OfflineAction::Load, &c, &mut v).unwrap();
    assert!(v.outbox[0].mine);
    let msg = run(OfflineAction::RemoveRelayed { tx_id: code.id }, &c, &mut v).unwrap();
    assert!(
        msg.contains("didn't cancel") && msg.contains("anyone who has its code"),
        "{msg}"
    );
    assert!(v.outbox.is_empty());
    // Its lane is remembered, so a new payment never takes it.
    let book = load_book(&dir, seed);
    assert_eq!(book.used_lanes, vec![lane]);
    let next = signed_for_relay(&dir, seed, 1);
    let book = load_book(&dir, seed);
    assert_ne!(book.outbox[0].lane_id, lane);
    assert_eq!(book.outbox[0].tx_id, next.id);
}

#[test]
fn tries_wait_longer_each_time_then_stop() {
    let dir = temp("tries");
    let seed = [0x36; 32];
    signed_for_relay(&dir, seed, 1);
    let mut o = load_book(&dir, seed).outbox[0].clone();
    let tx_id = o.tx_id;
    let now = 1_900_000_000;
    let unreachable = RelayOutcome::Unreachable { tx_id };
    for (i, wait) in RELAY_RETRY_WAITS_SECS.iter().enumerate() {
        note_try(&mut o, &unreachable, now);
        assert_eq!((o.tries, o.status.as_str()), (i as u32 + 1, "waiting"));
        assert_eq!(o.next_try_unix, now + wait);
    }
    // The fourth try that can't reach the network is the last.
    note_try(&mut o, &RelayOutcome::NoAnswer { tx_id }, now);
    assert_eq!((o.tries, o.status.as_str()), (MAX_RELAY_TRIES, "gaveup"));
    assert_eq!(decode_relay_status(&o.status), RelayStatus::GaveUp);

    // Waiting for a seal is not a failed try.
    o.status = "waiting".into();
    o.tries = 1;
    note_try(&mut o, &RelayOutcome::Pending { tx_id }, now);
    assert_eq!((o.tries, o.status.as_str()), (1, "waiting"));
    // A refusal keeps the network's reason on one short line, without its prefix.
    let long = format!("rejected: bad\nthing{}", "x".repeat(500));
    note_try(
        &mut o,
        &RelayOutcome::Refused {
            tx_id,
            message: long,
        },
        now,
    );
    let RelayStatus::Refused(m) = decode_relay_status(&o.status) else {
        panic!("{}", o.status)
    };
    assert!(
        m.starts_with("bad thing") && m.chars().count() == 200,
        "{m}"
    );
    note_try(&mut o, &RelayOutcome::AlreadySettled { tx_id }, now);
    assert_eq!(decode_relay_status(&o.status), RelayStatus::Settled);
    note_try(&mut o, &RelayOutcome::Held { tx_id }, now);
    assert_eq!(decode_relay_status(&o.status), RelayStatus::Held);
}

#[test]
fn a_gave_up_payment_is_tried_again_by_hand() {
    let dir = temp("gave_up");
    let seed = [0x37; 32];
    let code = signed_for_relay(&dir, seed, 1);
    let mut book = load_book(&dir, seed);
    book.outbox[0].status = "gaveup".into();
    book.outbox[0].tries = MAX_RELAY_TRIES;
    save_book(&dir, seed, &book);
    let now = 1_900_000_500;
    let c = ctx(&dir, seed, now);
    let mut v = OfflineView::default();
    run(OfflineAction::Load, &c, &mut v).unwrap();
    assert_eq!(v.outbox[0].status, RelayStatus::GaveUp);
    let err = run(OfflineAction::SendNow { tx_id: code.id }, &c, &mut v).unwrap_err();
    assert!(err.contains("Couldn't reach the network"), "{err}");
    // Its tries start over, and it waits to be sent by itself again.
    assert_eq!(v.outbox[0].status, RelayStatus::Waiting);
    assert_eq!(v.outbox[0].tries, 1);
    assert_eq!(v.outbox[0].next_try_unix, now + RELAY_RETRY_WAITS_SECS[0]);
}

#[test]
fn outcomes_come_from_the_kind_of_reply_not_its_words() {
    let tx_id = Hash32::from_bytes([7; 32]);
    let never = || -> Option<RelayState> { panic!("no need to ask") };
    let refused = |m: &str| Ok(receipt(false, tx_id, m));
    // A refusal is "already settled" only if the network has it, whatever the words say.
    assert_eq!(
        classify(tx_id, false, refused("x"), || Some(RelayState::Settled)),
        RelayOutcome::AlreadySettled { tx_id }
    );
    assert_eq!(
        classify(tx_id, false, refused("already settled"), || Some(
            RelayState::NotThere
        )),
        RelayOutcome::Refused {
            tx_id,
            message: "already settled".into()
        }
    );
    assert!(matches!(
        classify(tx_id, false, refused("x"), || None),
        RelayOutcome::Refused { .. }
    ));
    // An accepted offline payment may be held; an accepted relayed payment has settled.
    assert_eq!(
        classify(tx_id, true, Ok(receipt(true, tx_id, "ok")), || Some(
            RelayState::Held
        )),
        RelayOutcome::Held { tx_id }
    );
    assert!(matches!(
        classify(tx_id, false, Ok(receipt(true, tx_id, "ok")), never),
        RelayOutcome::Accepted { .. }
    ));
    let pending = NodeRpcResponse::ContractPending {
        op_id: tx_id,
        retry_after_ms: 10,
    };
    assert_eq!(
        classify(tx_id, false, Ok(pending), never),
        RelayOutcome::Pending { tx_id }
    );
    // A node's own error, or a reply that can't be read, says nothing about the payment.
    assert_eq!(
        classify(
            tx_id,
            false,
            Ok(NodeRpcResponse::Error("forgot it".into())),
            never
        ),
        RelayOutcome::NoAnswer { tx_id }
    );
    let err = |k| Err(io::Error::new(k, "x"));
    assert_eq!(
        classify(tx_id, false, err(io::ErrorKind::InvalidData), never),
        RelayOutcome::NoAnswer { tx_id }
    );
    assert_eq!(
        classify(tx_id, false, err(io::ErrorKind::ConnectionRefused), never),
        RelayOutcome::Unreachable { tx_id }
    );
}

#[test]
fn an_offline_payment_settles_by_its_claim_not_by_a_transaction() {
    let allowance_id = Hash32::from_bytes([1; 32]);
    let payment_id = Hash32::from_bytes([2; 32]);
    let state = |found: bool, status: u8| OfflineAllowanceWire {
        allowance_id,
        found,
        owner: Address::default(),
        amount: xcr(10),
        paid_out: Amount::ZERO,
        pay_until_unix: 0,
        claims_until_unix: 0,
        double_spent: false,
        closed: false,
        claims: vec![xcr_net::OfflineClaimWire {
            payment_id,
            recipient: Address::default(),
            counter: 1,
            amount: xcr(1),
            status,
            paid: xcr(1),
        }],
    };
    let of = |states: &[OfflineAllowanceWire], id: &Hash32| claim_state(states, &allowance_id, id);
    assert_eq!(of(&[state(true, 1)], &payment_id), RelayState::Settled);
    assert_eq!(
        of(&[state(true, CLAIM_SETTLED_AT_CLOSE)], &payment_id),
        RelayState::Settled
    );
    assert_eq!(
        of(&[state(true, CLAIM_HELD)], &payment_id),
        RelayState::Held
    );
    assert_eq!(of(&[state(false, 1)], &payment_id), RelayState::NotThere);
    assert_eq!(of(&[state(true, 1)], &allowance_id), RelayState::NotThere);
    assert_eq!(of(&[], &payment_id), RelayState::NotThere);
}

#[test]
fn a_refresh_sends_each_waiting_payment_once() {
    let (relay_dir, other_dir) = (temp("forward_relay"), temp("forward_other"));
    let (relay, other) = ([0x38; 32], [0x39; 32]);
    let now = 1_900_000_000;
    // The phone's own payment, signed to send later, and two codes it was given while offline.
    let own = signed_for_relay(&relay_dir, relay, 1);
    let theirs = signed_for_relay(&other_dir, other, 2);
    let already = signed_for_relay(&other_dir, other, 3);
    let offline = ctx(&relay_dir, relay, now);
    let mut v = OfflineView::default();
    for code in [&theirs, &already] {
        run(
            OfflineAction::PassOn {
                code: code.text.clone(),
            },
            &offline,
            &mut v,
        )
        .unwrap();
    }
    // An older record listing the same payment twice still sends it once.
    let mut book = load_book(&relay_dir, relay);
    book.outbox.push(book.outbox[1].clone());
    save_book(&relay_dir, relay, &book);
    assert_eq!(load_book(&relay_dir, relay).outbox.len(), 3);

    // Someone else already passed one of them on.
    let node = ledger_node(vec![already.id], true);
    let mut v = OfflineView::default();
    run(
        OfflineAction::Refresh,
        &on(&relay_dir, relay, node.addr, now),
        &mut v,
    )
    .unwrap();
    assert!(v.online);
    let status = |v: &OfflineView, id: Hash32| {
        v.outbox
            .iter()
            .find(|o| o.tx_id == id)
            .unwrap()
            .status
            .clone()
    };
    // The own payment was due and is sent; the kept code waits out its first try's wait.
    assert_eq!((node.sent(&own.id), node.sent(&theirs.id)), (1, 0));
    assert_eq!(status(&v, own.id), RelayStatus::Settled);
    assert_eq!(status(&v, theirs.id), RelayStatus::Waiting);
    // One the network already has is never sent.
    assert_eq!(node.sent(&already.id), 0);
    assert_eq!(status(&v, already.id), RelayStatus::Settled);

    let later = now + RELAY_RETRY_WAITS_SECS[0];
    for _ in 0..2 {
        run(
            OfflineAction::Refresh,
            &on(&relay_dir, relay, node.addr, later),
            &mut v,
        )
        .unwrap();
    }
    assert_eq!(
        (
            node.sent(&own.id),
            node.sent(&theirs.id),
            node.sent(&already.id)
        ),
        (1, 1, 0)
    );
    assert_eq!(status(&v, theirs.id), RelayStatus::Settled);
}

#[test]
fn a_refresh_that_cannot_send_waits_before_trying_again() {
    let dir = temp("forward_backoff");
    let seed = [0x3a; 32];
    let first = signed_for_relay(&dir, seed, 1);
    let second = signed_for_relay(&dir, seed, 2);
    // The network answers questions but every payment it is sent is lost.
    let node = ledger_node(Vec::new(), false);
    let now = 1_900_000_000;
    let mut v = OfflineView::default();
    run(
        OfflineAction::Refresh,
        &on(&dir, seed, node.addr, now),
        &mut v,
    )
    .unwrap();
    assert!(!v.online);
    let tries = |v: &OfflineView, id: Hash32| {
        let o = v.outbox.iter().find(|o| o.tx_id == id).unwrap();
        (o.tries, o.next_try_unix)
    };
    // The first try failed; the other wasn't tried, so it doesn't count one.
    let tried_first = node.sent(&first.id) > 0;
    let (tried, untried) = if tried_first {
        (first.id, second.id)
    } else {
        (second.id, first.id)
    };
    assert_eq!(tries(&v, tried), (1, now + RELAY_RETRY_WAITS_SECS[0]));
    assert_eq!(tries(&v, untried).0, 0);
    // Not sent again before its wait is over.
    let sent = node.sent(&tried);
    run(
        OfflineAction::Refresh,
        &on(&dir, seed, node.addr, now + 60),
        &mut v,
    )
    .unwrap();
    assert_eq!(node.sent(&tried), sent);
    assert_eq!(tries(&v, untried).0, 1);
}

#[test]
fn an_outbox_written_before_tries_were_kept_still_reads() {
    let dir = temp("book_v1");
    let seed = [0x3b; 32];
    let code = signed_for_relay(&dir, seed, 4);
    let o = load_book(&dir, seed).outbox[0].clone();
    // The record as the first version wrote it.
    let v1_memo = format!(
        "{}|{}|{}|a nearby phone|waiting",
        hex_encode(o.to.as_bytes()),
        o.lane_id,
        o.made_unix
    );
    let mut log = EncryptedActivityLog::default();
    log.record_now(K_HEADER_V1, Amount::ZERO, "", "");
    record_long(&mut log, K_OUTBOX, o.amount, &code.text, v1_memo.clone());
    log.record_now(K_LIMIT, xcr(7), "", "");
    let me = xcr_sdk::pocket_keypair(&seed).address();
    let path = offline_book_path(&dir, &me, "practice");
    log.save(&path, &seed, 9).unwrap();

    let book = load_book(&dir, seed);
    let read = &book.outbox[0];
    assert_eq!(
        (read.tx_id, read.from, read.lane_id),
        (code.id, me, o.lane_id)
    );
    assert_eq!((read.tries, read.next_try_unix), (0, 0));
    assert_eq!(
        (read.via.as_str(), read.status.as_str()),
        ("a nearby phone", "waiting")
    );
    assert_eq!(book.limit, Some(xcr(7)));
    // The same memo as a sample of each version.
    assert_eq!(
        parse_outbox(&code.text, &v1_memo, o.amount, 1),
        Some(read.clone())
    );
    let v2_memo = format!(
        "{}|{}|{}|2|1900000600|a nearby phone|refused:no / never",
        hex_encode(o.to.as_bytes()),
        o.lane_id,
        o.made_unix
    );
    let v2 = parse_outbox(&code.text, &v2_memo, o.amount, 2).unwrap();
    assert_eq!((v2.tries, v2.next_try_unix), (2, 1_900_000_600));
    assert_eq!(v2.status, "refused:no / never");
    assert!(parse_outbox(&code.text, &v2_memo, o.amount, 1).is_none_or(|x| x != v2));

    // Saved again, it is written in the current version and reads back the same.
    save_book(&dir, seed, &book);
    let log = EncryptedActivityLog::load(&path, &seed);
    assert_eq!(log.entries()[0].kind, K_HEADER);
    assert_eq!(load_book(&dir, seed), book);
}
