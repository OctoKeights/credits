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

//! Paying with no internet and sending with poor internet, end to end on a real daemon process.
//! Each test drives the same `xcr_cli::offline` code Credits Desktop and Credits Mobile call;
//! "offline" phones are given a node address where nothing answers.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::offline::{
    OfflineAction, OfflineCtx, OfflineView, ReceivedStatus, RelayStatus, offline_receive_link,
    query_states, read_relay_code, relay_code, run,
};
use xcr_cli::{cli_get_balance, cli_init_wallet, cli_shutdown_daemon};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::offline_allowance::{OfflinePayment, sign_offline_payment};
use xcr_sdk::text_parts::{PartCollector, PartProgress};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_OFFLINE_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = cli_shutdown_daemon(self.addr);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn child_daemon() -> bool {
    match env::var(CHILD_DAEMON_ENV) {
        Ok(dir) => {
            run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
            true
        }
        Err(_) => false,
    }
}

fn spawn_daemon(test_name: &str, data_dir: &Path) -> DaemonGuard {
    // The client side of this test signs for the devnet the daemon runs.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let mut child = Command::new(env::current_exe().unwrap())
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = DaemonGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "daemon exited early"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_offline_daemon_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn balance(wallet: &Path, node: SocketAddr) -> Amount {
    match cli_get_balance(&WalletFile::new(wallet), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    }
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Nothing answers here: a phone with no connection.
fn no_network() -> SocketAddr {
    "127.0.0.1:9".parse().unwrap()
}

fn ctx(dir: &Path, seed: [u8; 32], node: SocketAddr) -> OfflineCtx<'_> {
    OfflineCtx {
        seed: Some(seed),
        node,
        dir,
        network: "practice",
        now_unix: now(),
    }
}

/// What the receiving phone's camera does: reads the payer's QR codes in any order until it has
/// them all.
fn scan_all(parts: &[String]) -> String {
    let mut c = PartCollector::new();
    for p in parts.iter().rev().chain(parts.iter()) {
        if let PartProgress::Complete(t) = c.add(p) {
            return t;
        }
    }
    panic!("parts never joined");
}

#[test]
fn offline_payments_settle_and_a_double_spend_never_pays_twice() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("allowance");
    let d = spawn_daemon(
        "offline_payments_settle_and_a_double_spend_never_pays_twice",
        &dir,
    );
    let node = d.addr;
    let (payer_seed, shop_seed, carol_seed, walker_seed) =
        ([0xA1; 32], [0xB2; 32], [0xC3; 32], [0xD4; 32]);
    let payer_w = dir.join("payer.wallet");
    let shop_w = dir.join("shop.wallet");
    let carol_w = dir.join("carol.wallet");
    cli_init_wallet(&WalletFile::new(&payer_w), payer_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let payer_seed = xcr_cli::cli_keys_seed(&payer_seed);
    let (shop, _) = cli_init_wallet(&WalletFile::new(&shop_w), shop_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let shop_seed = xcr_cli::cli_keys_seed(&shop_seed);
    let (carol, _) = cli_init_wallet(&WalletFile::new(&carol_w), carol_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let carol_seed = xcr_cli::cli_keys_seed(&carol_seed);
    // The walker has never been online: no account.
    let walker = xcr_sdk::pocket_keypair(&walker_seed).address();
    let payer_start = balance(&payer_w, node);
    let shop_start = balance(&shop_w, node);
    let carol_start = balance(&carol_w, node);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    let (payer_dir, shop_dir, carol_dir, walker_dir) = (
        dir.join("payer"),
        dir.join("shop"),
        dir.join("carol"),
        dir.join("walker"),
    );

    // 1. Online: the payer sets 10 XCR aside for a day.
    let mut pv = OfflineView::default();
    let msg = run(
        OfflineAction::SetAside {
            amount: xcr(10),
            days: 1,
        },
        &ctx(&payer_dir, payer_seed, node),
        &mut pv,
    )
    .unwrap();
    assert!(msg.contains("Set aside"), "{msg}");
    assert_eq!(
        balance(&payer_w, node),
        payer_start
            .checked_sub(xcr(10))
            .unwrap()
            .checked_sub(fee)
            .unwrap()
    );
    let allowance = pv.allowances[0].id;

    // 2. Offline: pay the shop 3 XCR and the walker 2 XCR.
    let pay = |to: &Address, amount, pv: &mut OfflineView| {
        run(
            OfflineAction::MakePayment {
                to: offline_receive_link(to, None),
                amount,
            },
            &ctx(&payer_dir, payer_seed, no_network()),
            pv,
        )
        .unwrap();
        scan_all(&pv.outgoing.clone().unwrap().qr_parts)
    };
    let to_shop = pay(&shop, xcr(3), &mut pv);
    let to_walker = pay(&walker, xcr(2), &mut pv);
    let to_carol = pay(&carol, xcr(1), &mut pv);
    assert_eq!(pv.can_spend_offline(now()), xcr(4));

    // A passer-by with no connection is given Carol's payment to hand in, and keeps it.
    let passer_dir = dir.join("passer");
    let passer_seed = [0xE5; 32];
    let mut xv = OfflineView::default();
    let msg = run(
        OfflineAction::PassOn {
            code: to_carol.clone(),
        },
        &ctx(&passer_dir, passer_seed, no_network()),
        &mut xv,
    )
    .unwrap();
    assert!(msg.contains("keeps the code"), "{msg}");
    assert!(xv.outbox[0].offline_payment);

    // 3. The shop's phone is offline too: it checks and keeps the payment.
    let mut sv = OfflineView::default();
    let shop_offline = ctx(&shop_dir, shop_seed, no_network());
    run(
        OfflineAction::ReadIncoming {
            text: to_shop.clone(),
        },
        &shop_offline,
        &mut sv,
    )
    .unwrap();
    assert_eq!(sv.incoming.as_ref().unwrap().verdict, Ok(()));
    run(OfflineAction::AcceptIncoming, &shop_offline, &mut sv).unwrap();
    assert_eq!(sv.received[0].status, ReceivedStatus::Waiting);
    assert_eq!(balance(&shop_w, node), shop_start);

    // ... and settles it when it's back online.
    run(
        OfflineAction::Refresh,
        &ctx(&shop_dir, shop_seed, node),
        &mut sv,
    )
    .unwrap();
    assert!(sv.online);
    assert_eq!(sv.received[0].status, ReceivedStatus::Paid);
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(3)).unwrap()
    );

    // 4. The walker, online now, accepts and is paid at once; the network opens an account.
    let mut wv = OfflineView::default();
    let walker_online = ctx(&walker_dir, walker_seed, node);
    run(
        OfflineAction::ReadIncoming { text: to_walker },
        &walker_online,
        &mut wv,
    )
    .unwrap();
    let msg = run(OfflineAction::AcceptIncoming, &walker_online, &mut wv).unwrap();
    assert!(msg.contains("Paid"), "{msg}");
    let walker_balance = match rpc_call(
        node,
        &NodeRpcRequest::GetPocket { address: walker },
        std::time::Duration::from_secs(5),
    )
    .unwrap()
    {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    };
    assert_eq!(walker_balance, xcr(2));

    // The passer-by is online now: Carol's payment is handed in once, and it shows as settled
    // from the allowance's record (an offline payment is a claim, not a transaction).
    let passer_back = OfflineCtx {
        now_unix: now() + xcr_cli::offline::RELAY_RETRY_WAITS_SECS[0],
        ..ctx(&passer_dir, passer_seed, node)
    };
    run(OfflineAction::Refresh, &passer_back, &mut xv).unwrap();
    assert!(xv.online);
    assert_eq!(xv.outbox[0].status, RelayStatus::Settled);
    assert_eq!(
        balance(&carol_w, node),
        carol_start.checked_add(xcr(1)).unwrap()
    );
    let carol_start = balance(&carol_w, node);

    // 5. The double-spend attempt: the payer signs the shop's slice again, this time to Carol.
    //    The wallet would never do this; a modified one could. Carol's phone can't tell
    //    offline, so it accepts.
    let shop_payment = OfflinePayment::from_text(&to_shop).unwrap();
    let cheat = sign_offline_payment(
        &xcr_cli::cli_chain(),
        &payer_seed,
        &shop_payment.terms,
        1,
        Amount::ZERO,
        xcr(3),
        &carol,
        now(),
    )
    .unwrap();
    let mut cv = OfflineView::default();
    let carol_online = ctx(&carol_dir, carol_seed, node);
    run(
        OfflineAction::ReadIncoming {
            text: cheat.to_text(),
        },
        &carol_online,
        &mut cv,
    )
    .unwrap();
    assert_eq!(cv.incoming.as_ref().unwrap().verdict, Ok(()));
    run(OfflineAction::AcceptIncoming, &carol_online, &mut cv).unwrap();
    // The network spots it: Carol's payment is held for the close, not paid twice.
    assert!(
        matches!(cv.received[0].status, ReceivedStatus::Held { .. }),
        "{:?}",
        cv.received[0].status
    );
    assert_eq!(balance(&carol_w, node), carol_start);
    let states = query_states(node, &[allowance]).unwrap();
    let st = &states[0];
    assert!(st.found && st.double_spent && !st.closed);
    assert_eq!(
        st.paid_out,
        xcr(6),
        "only the first use of each slice was paid"
    );
    assert!(st.paid_out <= st.amount);
    assert_eq!(st.claims.len(), 4);
    // Handing the same payment in again pays nothing more.
    run(
        OfflineAction::Refresh,
        &ctx(&shop_dir, shop_seed, node),
        &mut sv,
    )
    .unwrap();
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(3)).unwrap()
    );

    // 6. Nobody can take the rest back before the claim window ends.
    match rpc_call(
        node,
        &NodeRpcRequest::CloseOfflineAllowance {
            allowance_id: allowance,
        },
        std::time::Duration::from_secs(5),
    )
    .unwrap()
    {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => {
            assert!(!accepted);
            assert!(message.contains("too early"), "{message}");
        }
        other => panic!("{other:?}"),
    }

    // 7. A payment against an allowance that was never set aside isn't paid.
    let mut fake_terms = shop_payment.terms;
    fake_terms.salt = [0xEE; 16];
    let fake = sign_offline_payment(
        &xcr_cli::cli_chain(),
        &payer_seed,
        &fake_terms,
        1,
        Amount::ZERO,
        xcr(1),
        &shop,
        now(),
    )
    .unwrap();
    let mut sv2 = sv.clone();
    run(
        OfflineAction::ReadIncoming {
            text: fake.to_text(),
        },
        &ctx(&shop_dir, shop_seed, node),
        &mut sv2,
    )
    .unwrap();
    run(
        OfflineAction::AcceptIncoming,
        &ctx(&shop_dir, shop_seed, node),
        &mut sv2,
    )
    .unwrap();
    assert_eq!(sv2.received[0].status, ReceivedStatus::Waiting);
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(3)).unwrap()
    );

    // 8. The payer's view, once online, shows what was handed in.
    run(
        OfflineAction::Refresh,
        &ctx(&payer_dir, payer_seed, node),
        &mut pv,
    )
    .unwrap();
    xcr_cli::offline::load_on_chain(node, &mut pv);
    let oc = pv.allowances[0].on_chain.clone().unwrap();
    assert!(oc.double_spent && oc.handed_in == 4);

    // 9. Passed on now, a later payment from the double-spent allowance is held, and the
    //    passer-by is told so: the network has it, so it isn't kept to send again.
    let late = pay(&carol, xcr(1), &mut pv);
    let msg = run(
        OfflineAction::PassOn { code: late },
        &ctx(&passer_dir, passer_seed, node),
        &mut xv,
    )
    .unwrap();
    assert!(msg.contains("holds it"), "{msg}");
    assert_eq!(xv.outbox.len(), 1);
    assert_eq!(balance(&carol_w, node), carol_start);
}

#[test]
fn a_payment_signed_offline_is_passed_on_by_a_nearby_phone() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("relay");
    let d = spawn_daemon(
        "a_payment_signed_offline_is_passed_on_by_a_nearby_phone",
        &dir,
    );
    let node = d.addr;
    let (sender_seed, friend_seed, shop_seed) = ([0x51; 32], [0x52; 32], [0x53; 32]);
    let sender_w = dir.join("sender.wallet");
    let shop_w = dir.join("shop.wallet");
    cli_init_wallet(&WalletFile::new(&sender_w), sender_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let sender_seed = xcr_cli::cli_keys_seed(&sender_seed);
    let (shop, _) = cli_init_wallet(&WalletFile::new(&shop_w), shop_seed, node).unwrap();
    let sender_start = balance(&sender_w, node);
    let shop_start = balance(&shop_w, node);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let sender_dir = dir.join("sender");

    // With no connection, the sender signs a complete payment.
    let mut v = OfflineView::default();
    let offline = ctx(&sender_dir, sender_seed, no_network());
    run(
        OfflineAction::SignForRelay {
            to: offline_receive_link(&shop, None),
            amount: xcr(4),
        },
        &offline,
        &mut v,
    )
    .unwrap();
    let code = v.relay_code.clone().unwrap();
    run(
        OfflineAction::MarkHandedOver {
            tx_id: code.id,
            via: "a nearby phone".into(),
        },
        &offline,
        &mut v,
    )
    .unwrap();
    run(OfflineAction::Refresh, &offline, &mut v).unwrap();
    assert!(!v.online);
    assert_eq!(v.outbox[0].status, RelayStatus::Waiting);

    // A friend's phone scans it and passes it on; a changed copy is refused first.
    let mut fv = OfflineView::default();
    let friend = ctx(&dir, friend_seed, node);
    let scanned = scan_all(&code.qr_parts);
    let r = read_relay_code(&scanned).unwrap();
    let mut tampered = r.request.clone();
    if let NodeRpcRequest::ParallelLanePay { recipient, .. } = &mut tampered {
        *recipient = Address::from_bytes([0x66; 32]);
    }
    let err = run(
        OfflineAction::PassOn {
            code: relay_code(&tampered),
        },
        &friend,
        &mut fv,
    )
    .unwrap_err();
    assert!(err.contains("signature"), "{err}");
    let msg = run(
        OfflineAction::PassOn {
            code: scanned.clone(),
        },
        &friend,
        &mut fv,
    )
    .unwrap();
    assert!(msg.starts_with("Passed on"), "{msg}");
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(4)).unwrap()
    );
    assert_eq!(
        balance(&sender_w, node),
        sender_start
            .checked_sub(xcr(4))
            .unwrap()
            .checked_sub(fee)
            .unwrap()
    );
    // Passing it on twice pays nothing more: the network has it, so it isn't sent again.
    let again = run(OfflineAction::PassOn { code: scanned }, &friend, &mut fv).unwrap();
    assert!(again.contains("already passed it on"), "{again}");
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(4)).unwrap()
    );

    // Back online, the sender sees it settled.
    run(
        OfflineAction::Refresh,
        &ctx(&sender_dir, sender_seed, node),
        &mut v,
    )
    .unwrap();
    assert!(v.online);
    assert_eq!(v.outbox[0].status, RelayStatus::Settled);

    // A second one is cancelled before anyone passes it on; then it can never settle.
    run(
        OfflineAction::SignForRelay {
            to: offline_receive_link(&shop, None),
            amount: xcr(1),
        },
        &offline,
        &mut v,
    )
    .unwrap();
    let second = v.relay_code.clone().unwrap();
    let msg = run(
        OfflineAction::CancelRelayed { tx_id: second.id },
        &ctx(&sender_dir, sender_seed, node),
        &mut v,
    )
    .unwrap();
    assert!(msg.starts_with("Cancelled"), "{msg}");
    let late = run(
        OfflineAction::PassOn { code: second.text },
        &friend,
        &mut fv,
    );
    assert!(late.is_err());
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(4)).unwrap()
    );
    let s = v.outbox.iter().find(|o| o.tx_id == second.id).unwrap();
    assert_eq!(s.status, RelayStatus::Cancelled);

    // A third is handed to a phone with no connection either: it keeps the code, and passes it
    // on by itself, once, when it's back online.
    run(
        OfflineAction::SignForRelay {
            to: offline_receive_link(&shop, None),
            amount: xcr(2),
        },
        &offline,
        &mut v,
    )
    .unwrap();
    let third = v.relay_code.clone().unwrap();
    let walker_dir = dir.join("walker");
    let walker_seed = [0x54; 32];
    let mut wv = OfflineView::default();
    let msg = run(
        OfflineAction::PassOn {
            code: third.text.clone(),
        },
        &ctx(&walker_dir, walker_seed, no_network()),
        &mut wv,
    )
    .unwrap();
    assert!(msg.contains("keeps the code"), "{msg}");
    assert_eq!(wv.outbox[0].status, RelayStatus::Waiting);
    // Back online once its first wait is over.
    let back = OfflineCtx {
        now_unix: now() + xcr_cli::offline::RELAY_RETRY_WAITS_SECS[0],
        ..ctx(&walker_dir, walker_seed, node)
    };
    run(OfflineAction::Refresh, &back, &mut wv).unwrap();
    assert!(wv.online);
    assert_eq!(wv.outbox[0].status, RelayStatus::Settled);
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(6)).unwrap()
    );
    run(OfflineAction::Refresh, &back, &mut wv).unwrap();
    assert_eq!(
        balance(&shop_w, node),
        shop_start.checked_add(xcr(6)).unwrap()
    );
    // The sender's own list sees it settled too.
    run(
        OfflineAction::Refresh,
        &ctx(&sender_dir, sender_seed, node),
        &mut v,
    )
    .unwrap();
    let t = v.outbox.iter().find(|o| o.tx_id == third.id).unwrap();
    assert_eq!(t.status, RelayStatus::Settled);
}
