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

//! The apps' payment features end to end on a real daemon process: limited keys, covered fees,
//! pre-signed transfers on payment lanes and local-currency invoices. Each test drives the same
//! `xcr_cli::payments` code Credits Desktop and Credits Mobile call.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use xcr_cli::WalletFile;
use xcr_cli::payments::{KeyStatus, PaymentsAction, PaymentsCtx, PaymentsView, run};
use xcr_cli::{cli_get_balance, cli_init_wallet, cli_session_spend, cli_shutdown_daemon};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::checkout::FeeCoverRequest;
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_PAYMENTS_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(addr) = self.child.as_ref().map(|_| self.addr) {
            let _ = cli_shutdown_daemon(addr);
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Runs the daemon when this test binary was started as the child for `test_name`.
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
    let dir = env::temp_dir().join(format!("xcr_payments_daemon_{tag}_{}", std::process::id()));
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

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hex(a: &Address) -> String {
    xcr_types::Hash32(a.0).to_hex()
}

#[test]
fn limited_key_issue_spend_list_and_revoke() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("limited");
    let d = spawn_daemon("limited_key_issue_spend_list_and_revoke", &dir);
    let node = d.addr;
    let alice_seed = [0xA7; 32];
    let alice = dir.join("alice.wallet");
    let shop = dir.join("shop.wallet");
    cli_init_wallet(&WalletFile::new(&alice), alice_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let alice_seed = xcr_cli::cli_keys_seed(&alice_seed);
    let (shop_addr, _) = cli_init_wallet(&WalletFile::new(&shop), [0x5B; 32], node).unwrap();
    let alice_start = balance(&alice, node);
    let shop_start = balance(&shop, node);

    let ctx = PaymentsCtx {
        seed: Some(alice_seed),
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = PaymentsView::default();
    run(
        PaymentsAction::IssueLimitedKey {
            label: "Arcade".into(),
            max_spend: xcr(5),
            recipient: hex(&shop_addr),
            valid_for_secs: 86_400,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    let key = view.new_limited_key.clone().unwrap();
    assert_eq!(view.limited_keys[0].allowed_recipient, Some(shop_addr));

    // The app pays the shop with the key alone; Alice's seed isn't involved.
    let spend = cli_session_spend(&key.uri, &hex(&shop_addr), xcr(2), None, [1; 16], node).unwrap();
    assert!(
        matches!(
            spend,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "{spend:?}"
    );
    assert_eq!(
        balance(&alice, node),
        alice_start
            .checked_sub(xcr(2).saturating_add(fee()))
            .unwrap()
    );
    assert_eq!(balance(&shop, node), shop_start.saturating_add(xcr(2)));

    // The wallet's list shows what was spent.
    run(PaymentsAction::RefreshLimitedKeys, &ctx, &mut view).unwrap();
    // The fee counts toward the limit: the key cost Alice 2 XCR plus the fee.
    let used = xcr(2).saturating_add(fee());
    assert_eq!(view.limited_keys[0].spent, Some(used));
    assert_eq!(view.limited_keys[0].status(now()), KeyStatus::Active);
    assert_eq!(
        view.limited_keys[0].remaining(),
        xcr(5).checked_sub(used).unwrap()
    );

    // Past the cap is refused.
    let over = cli_session_spend(&key.uri, &hex(&shop_addr), xcr(4), None, [2; 16], node).unwrap();
    assert!(
        matches!(
            over,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ),
        "{over:?}"
    );

    // Revoked: nothing more can be spent.
    run(
        PaymentsAction::RevokeLimitedKey {
            session_id: key.session_id,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    assert!(view.new_limited_key.is_none());
    assert_eq!(view.limited_keys[0].status(now()), KeyStatus::Revoked);
    let after = cli_session_spend(&key.uri, &hex(&shop_addr), xcr(1), None, [3; 16], node).unwrap();
    assert!(
        matches!(
            after,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ),
        "{after:?}"
    );
    assert_eq!(balance(&shop, node), shop_start.saturating_add(xcr(2)));
}

#[test]
fn covered_fee_request_settles_only_when_someone_covers_it() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("covered");
    let d = spawn_daemon(
        "covered_fee_request_settles_only_when_someone_covers_it",
        &dir,
    );
    let node = d.addr;
    let alice_seed = [0xA8; 32];
    let helper_seed = [0x4E; 32];
    let alice = dir.join("alice.wallet");
    let helper = dir.join("helper.wallet");
    let shop = dir.join("shop.wallet");
    cli_init_wallet(&WalletFile::new(&alice), alice_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let alice_seed = xcr_cli::cli_keys_seed(&alice_seed);
    cli_init_wallet(&WalletFile::new(&helper), helper_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let helper_seed = xcr_cli::cli_keys_seed(&helper_seed);
    let (shop_addr, _) = cli_init_wallet(&WalletFile::new(&shop), [0x5D; 32], node).unwrap();
    let (alice_start, helper_start, shop_start) = (
        balance(&alice, node),
        balance(&helper, node),
        balance(&shop, node),
    );

    // Alice signs a 3 XCR payment to the shop that only settles with its fee covered.
    let alice_ctx = PaymentsCtx {
        seed: Some(alice_seed),
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = PaymentsView::default();
    run(
        PaymentsAction::MakeFeeCoverRequest {
            to: hex(&shop_addr),
            amount: xcr(3),
        },
        &alice_ctx,
        &mut view,
    )
    .unwrap();
    let code = view.fee_cover_request.clone();
    let req = FeeCoverRequest::from_code(&xcr_cli::cli_chain(), &code).unwrap();

    // Whoever holds the request can't make Alice pay the fee: without a cover, or with any fee,
    // it's refused, because the one-off key's limit is the payment itself.
    for fee_bits in [MIN_BASE_FEE_BITS, 1_000_000] {
        let resp = rpc_call(
            node,
            &NodeRpcRequest::ExecuteLimitedKey {
                is_revoke: false,
                grant_bytes: req.grant.to_bytes(),
                session_id: req.grant.session_id,
                spend_id: req.spend_id(&xcr_cli::cli_chain()),
                recipient: req.recipient,
                amount: req.amount,
                fee: Amount::from_bits(fee_bits),
                spend_salt: req.spend_salt,
                actor_pubkey: req.grant.session_pubkey,
                actor_sig65: req.spend_sig.clone(),
                sponsor: None,
            },
            Duration::from_secs(8),
        )
        .unwrap();
        assert!(
            matches!(
                resp,
                NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    ..
                }
            ),
            "{resp:?}"
        );
    }
    assert_eq!(balance(&alice, node), alice_start);

    // A friend covers it: Alice pays exactly 3 XCR, the friend pays the fee.
    let helper_ctx = PaymentsCtx {
        seed: Some(helper_seed),
        ..alice_ctx
    };
    let mut helper_view = PaymentsView::default();
    run(
        PaymentsAction::CoverFee { code: code.clone() },
        &helper_ctx,
        &mut helper_view,
    )
    .unwrap();
    assert_eq!(
        balance(&alice, node),
        alice_start.checked_sub(xcr(3)).unwrap()
    );
    assert_eq!(balance(&shop, node), shop_start.saturating_add(xcr(3)));
    assert_eq!(
        balance(&helper, node),
        helper_start.checked_sub(fee()).unwrap()
    );

    // Covering it twice doesn't pay twice.
    assert!(
        run(
            PaymentsAction::CoverFee { code },
            &helper_ctx,
            &mut helper_view
        )
        .is_err()
    );
    assert_eq!(
        balance(&helper, node),
        helper_start.checked_sub(fee()).unwrap()
    );
    assert_eq!(
        balance(&alice, node),
        alice_start.checked_sub(xcr(3)).unwrap()
    );
}

#[test]
fn presigned_transfer_prepared_signed_offline_and_sent_later() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("presigned");
    let d = spawn_daemon(
        "presigned_transfer_prepared_signed_offline_and_sent_later",
        &dir,
    );
    let node = d.addr;
    let alice_seed = [0xA9; 32];
    let bob_seed = [0xB9; 32];
    let alice = dir.join("alice.wallet");
    let bob = dir.join("bob.wallet");
    let (alice_addr, _) = cli_init_wallet(&WalletFile::new(&alice), alice_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let alice_seed = xcr_cli::cli_keys_seed(&alice_seed);
    let (bob_addr, _) = cli_init_wallet(&WalletFile::new(&bob), bob_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let bob_seed = xcr_cli::cli_keys_seed(&bob_seed);

    // Online, with only Alice's address: prepare the transfer on a fresh lane.
    let online = PaymentsCtx {
        seed: None,
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = PaymentsView::default();
    run(
        PaymentsAction::PreparePresigned {
            from: hex(&alice_addr),
            to: hex(&bob_addr),
            amount: xcr(4),
        },
        &online,
        &mut view,
    )
    .unwrap();
    let unsigned = view.presigned_unsigned.clone();
    assert!(unsigned.starts_with("xcrpresigned1_"));

    // Offline (no reachable node), on the device with Alice's key: sign it.
    let offline = PaymentsCtx {
        seed: Some(alice_seed),
        node: "127.0.0.1:9".parse().unwrap(),
        ..online
    };
    let mut cold = PaymentsView::default();
    // Bob's wallet can't sign Alice's transfer.
    let wrong = PaymentsCtx {
        seed: Some(bob_seed),
        ..offline
    };
    assert!(
        run(
            PaymentsAction::SignPresigned {
                unsigned: unsigned.clone()
            },
            &wrong,
            &mut cold
        )
        .is_err()
    );
    run(
        PaymentsAction::SignPresigned { unsigned },
        &offline,
        &mut cold,
    )
    .unwrap();
    let signed = cold.presigned_signed.clone();

    // Meanwhile Alice keeps paying as usual; the pre-signed transfer is on its own lane.
    xcr_cli::cli_free_transfer_with_seed(&alice_seed, &hex(&bob_addr), xcr(1), now(), node)
        .unwrap();
    let (alice_mid, bob_mid) = (balance(&alice, node), balance(&bob, node));

    // Later, from any online device (no key needed): send it.
    run(
        PaymentsAction::BroadcastPresigned {
            signed: signed.clone(),
        },
        &online,
        &mut view,
    )
    .unwrap();
    assert_eq!(
        balance(&alice, node),
        alice_mid.checked_sub(xcr(4).saturating_add(fee())).unwrap()
    );
    assert_eq!(balance(&bob, node), bob_mid.saturating_add(xcr(4)));

    // It can't be sent twice.
    let again = run(
        PaymentsAction::BroadcastPresigned { signed },
        &online,
        &mut view,
    )
    .unwrap_err();
    assert!(again.contains("already"), "{again}");
    assert_eq!(balance(&bob, node), bob_mid.saturating_add(xcr(4)));

    // A second one, signed but then cancelled by Alice, can never be sent.
    run(
        PaymentsAction::PreparePresigned {
            from: hex(&alice_addr),
            to: hex(&bob_addr),
            amount: xcr(2),
        },
        &online,
        &mut view,
    )
    .unwrap();
    let unsigned = view.presigned_unsigned.clone();
    run(
        PaymentsAction::SignPresigned { unsigned },
        &offline,
        &mut cold,
    )
    .unwrap();
    let signed = cold.presigned_signed.clone();
    let alice_ctx = PaymentsCtx {
        seed: Some(alice_seed),
        ..online
    };
    run(
        PaymentsAction::CancelPresigned {
            code: signed.clone(),
        },
        &alice_ctx,
        &mut view,
    )
    .unwrap();
    let bob_before = balance(&bob, node);
    assert!(
        run(
            PaymentsAction::BroadcastPresigned { signed },
            &online,
            &mut view
        )
        .is_err()
    );
    assert_eq!(balance(&bob, node), bob_before);
}

#[test]
fn local_currency_invoice_is_paid_at_the_reference_price() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("local_currency");
    let d = spawn_daemon(
        "local_currency_invoice_is_paid_at_the_reference_price",
        &dir,
    );
    let node = d.addr;
    let payer_seed = [0xAA; 32];
    let payer = dir.join("payer.wallet");
    let cafe = dir.join("cafe.wallet");
    cli_init_wallet(&WalletFile::new(&payer), payer_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let payer_seed = xcr_cli::cli_keys_seed(&payer_seed);
    let (cafe_addr, _) = cli_init_wallet(&WalletFile::new(&cafe), [0xCA; 32], node).unwrap();
    let reporters: Vec<PathBuf> = (0..3u8)
        .map(|i| {
            let w = dir.join(format!("reporter{i}.wallet"));
            cli_init_wallet(&WalletFile::new(&w), [0x90 + i; 32], node).unwrap();
            w
        })
        .collect();

    let invoice = xcr_sdk::checkout::LocalCurrencyInvoice {
        recipient: hex(&cafe_addr),
        currency: String::from("USD"),
        fiat_cents: 1_500,
        invoice: Some(String::from("T-12")),
        memo: None,
    }
    .to_uri();
    let ctx = PaymentsCtx {
        seed: Some(payer_seed),
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = PaymentsView::default();

    // With no USD price on the network the wallet says so instead of guessing.
    let none = run(
        PaymentsAction::QuoteLocalCurrency {
            invoice: invoice.clone(),
        },
        &ctx,
        &mut view,
    )
    .unwrap_err();
    assert!(none.contains("Nobody reports a USD price"), "{none}");

    // Three reporters: the trimmed median is 2.50 USD per XCR.
    let t0 = now();
    for (w, micros) in reporters.iter().zip([2_400_000u64, 2_500_000, 2_600_000]) {
        let r = xcr_cli::cli_submit_price_report(&WalletFile::new(w), "USD/XCR", micros, t0, node)
            .unwrap();
        assert!(
            matches!(r, NodeRpcResponse::ContractReceipt { accepted: true, .. }),
            "{r:?}"
        );
    }
    run(
        PaymentsAction::QuoteLocalCurrency {
            invoice: invoice.clone(),
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    let q = view.local_quote.clone().unwrap();
    assert_eq!(q.price_micros, 2_500_000);
    assert_eq!(q.reporters, 3);
    assert_eq!(q.xcr_due, xcr(6));
    assert_eq!(q.max_xcr, Amount::from_bits(6_120_000));

    let (payer_start, cafe_start) = (balance(&payer, node), balance(&cafe, node));
    run(
        PaymentsAction::PayLocalCurrency {
            invoice: invoice.clone(),
            max_xcr: q.max_xcr,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    assert_eq!(balance(&cafe, node), cafe_start.saturating_add(xcr(6)));
    assert_eq!(
        balance(&payer, node),
        payer_start
            .checked_sub(xcr(6).saturating_add(fee()))
            .unwrap()
    );

    // The price falls to 1.00 USD per XCR: $15 is now 15 XCR, more than the 6.12 XCR the payer
    // agreed to, so the payment is refused and nothing moves.
    for w in &reporters {
        let r = xcr_cli::cli_submit_price_report(
            &WalletFile::new(w),
            "USD/XCR",
            1_000_000,
            t0 + 60,
            node,
        )
        .unwrap();
        assert!(
            matches!(r, NodeRpcResponse::ContractReceipt { accepted: true, .. }),
            "{r:?}"
        );
    }
    let moved = run(
        PaymentsAction::PayLocalCurrency {
            invoice,
            max_xcr: q.max_xcr,
        },
        &ctx,
        &mut view,
    )
    .unwrap_err();
    assert!(moved.contains("price moved"), "{moved}");
    assert_eq!(balance(&cafe, node), cafe_start.saturating_add(xcr(6)));
}
