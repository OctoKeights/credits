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

//! End to end against a real node daemon (a child OS process): the wallet quotes from the
//! live order book with `xcr_sdk`, signs exactly those limits, and the node settles them.
//!
//! - **Converting payments:** pay with one token so the recipient gets exact XCR, or at least
//!   an amount of another token; a payment the book can't cover is refused and nothing moves.
//! - **Bundles:** a sell, payments and a buy settle together with the limit the wallet worked
//!   out; a bundle with one impossible step, or a tighter XCR limit, changes nothing.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::{
    cli_converting_payment_with_seed, cli_get_balance, cli_init_wallet, cli_issue_token_with_seed,
    cli_list_tokens, cli_order_book, cli_place_order_with_seed, cli_run_bundle_steps_with_seed,
    cli_send_token_with_seed, cli_shutdown_daemon,
};
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_sdk::{BookLevel, BundleStep, DraftToken, StepKind, TokenIssue, check_bundle, draft_step};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_EXCHANGE_PAYMENTS_DATADIR";

struct Daemon {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Runs the daemon when this test binary was started as the child; returns `true` if so.
fn run_as_child_daemon() -> bool {
    let Ok(dir) = env::var(CHILD_DAEMON_ENV) else {
        return false;
    };
    run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).expect("child daemon");
    true
}

/// Starts this test binary again as a node daemon over `data_dir`, running test `name`.
fn spawn_daemon(name: &str, data_dir: &Path) -> Daemon {
    // The client side of this test signs for the devnet the daemon runs.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child daemon");
    let stdout = child.stdout.take().unwrap();
    // Owned by the guard from here, so a failed start still kills and reaps it.
    let mut d = Daemon {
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
            d.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            d._stdout = Some(reader);
            return d;
        }
    }
}

struct Wallet {
    seed: [u8; 32],
    path: PathBuf,
    handle: String,
}

fn wallet(dir: &Path, name: &str, byte: u8, node: SocketAddr) -> Wallet {
    let path = dir.join(format!("{name}.wallet"));
    let (addr, resp) = cli_init_wallet(&WalletFile::new(&path), [byte; 32], node).unwrap();
    assert!(matches!(
        resp,
        NodeRpcResponse::PocketInfo { found: true, .. }
    ));
    Wallet {
        // Its keys on the network the CLI runs for.
        seed: xcr_cli::cli_keys_seed(&[byte; 32]),
        path,
        handle: Hash32(addr.0).to_hex(),
    }
}

fn accepted(r: std::io::Result<NodeRpcResponse>) -> String {
    match r.unwrap() {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => message,
        other => panic!("refused: {other:?}"),
    }
}

fn xcr(w: &Wallet, node: SocketAddr) -> Amount {
    match cli_get_balance(&WalletFile::new(&w.path), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    }
}

fn units(w: &Wallet, asset: &Hash32, node: SocketAddr) -> u64 {
    cli_list_tokens(Some(&WalletFile::new(&w.path)), node)
        .unwrap()
        .into_iter()
        .find(|a| &a.0 == asset)
        .map_or(0, |a| a.4)
}

/// `(bids highest first, asks cheapest first)` for `asset`, from the live book.
fn book(asset: &Hash32, node: SocketAddr) -> (Vec<BookLevel>, Vec<BookLevel>) {
    let (mut bids, mut asks) = (Vec::new(), Vec::new());
    for (_, _, aid, sell, remaining, price, escrow) in
        cli_order_book(Some(&asset.to_hex()), node).unwrap()
    {
        if &aid != asset || remaining == 0 {
            continue;
        }
        let l = BookLevel {
            price_bits_per_unit: price,
            remaining_units: remaining,
            escrowed_xcr_bits: escrow.bits(),
        };
        if sell { asks.push(l) } else { bids.push(l) }
    }
    bids.sort_by_key(|l| std::cmp::Reverse(l.price_bits_per_unit));
    asks.sort_by_key(|l| l.price_bits_per_unit);
    (bids, asks)
}

fn salt(n: u8) -> [u8; 16] {
    [n; 16]
}

/// Issues `ticker` from `w` and returns its asset id.
fn issue(w: &Wallet, ticker: &str, supply: u64, s: u8, node: SocketAddr) -> Hash32 {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let id = TokenIssue::sign_new(
        &xcr_cli::cli_chain(),
        &w.seed,
        ticker,
        supply,
        0,
        fee,
        salt(s),
    )
    .unwrap()
    .asset_id;
    accepted(cli_issue_token_with_seed(
        &w.seed,
        ticker,
        supply,
        salt(s),
        node,
    ));
    id
}

#[test]
fn converting_payments_settle_the_quoted_limits_on_a_live_node() {
    if run_as_child_daemon() {
        return;
    }
    let dir = env::temp_dir().join(format!("xcr_converting_pay_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let d = spawn_daemon(
        "converting_payments_settle_the_quoted_limits_on_a_live_node",
        &dir,
    );
    let node = d.addr;

    let alice = wallet(&dir, "alice", 0xA1, node);
    let bob = wallet(&dir, "bob", 0xB2, node);
    let carol = wallet(&dir, "carol", 0xC3, node);
    let dave = wallet(&dir, "dave", 0xD4, node);

    // Alice issues USDX and USDY; Carol gets 100 USDY to sell.
    let usdx = issue(&alice, "USDX", 1_000, 1, node);
    let usdy = issue(&alice, "USDY", 1_000, 2, node);
    accepted(cli_send_token_with_seed(
        &alice.seed,
        &usdy.to_hex(),
        &carol.handle,
        100,
        salt(3),
        node,
    ));
    // Bob bids 0.05 XCR for USDX; Carol asks 0.02 XCR for USDY.
    accepted(cli_place_order_with_seed(
        &bob.seed,
        &usdx.to_hex(),
        false,
        100,
        50_000,
        false,
        salt(4),
        node,
    ));
    accepted(cli_place_order_with_seed(
        &carol.seed,
        &usdy.to_hex(),
        true,
        100,
        20_000,
        false,
        salt(5),
        node,
    ));

    // 1. Dave gets exactly 1.00 XCR, paid in USDX with 1% room: 20 needed, 21 signed.
    let (x_bids, _) = book(&usdx, node);
    let q = xcr_sdk::quote_converting_payment(&x_bids, None, 1_000_000, 100).unwrap();
    assert_eq!((q.needed_in_units, q.max_in_units), (20, 21));
    assert_eq!(q.expected_change_bits, 50_000);
    let (alice_xcr, dave_xcr) = (xcr(&alice, node), xcr(&dave, node));
    accepted(cli_converting_payment_with_seed(
        &alice.seed,
        &dave.handle,
        usdx,
        q.max_in_units,
        None,
        q.min_out,
        salt(6),
        node,
    ));
    assert_eq!(
        xcr(&dave, node),
        dave_xcr.saturating_add(Amount::from_bits(1_000_000))
    );
    assert_eq!(units(&alice, &usdx, node), 1_000 - 21);
    assert_eq!(units(&bob, &usdx, node), 21, "the bid filled");
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    assert_eq!(
        xcr(&alice, node),
        alice_xcr
            .checked_sub(fee)
            .unwrap()
            .saturating_add(Amount::from_bits(50_000)),
        "the spare USDX came back as XCR change"
    );

    // 2. Dave gets at least 10 USDY, paid in USDX: 4 needed, 5 signed, which buys 12.
    let (x_bids, _) = book(&usdx, node);
    let (_, y_asks) = book(&usdy, node);
    let q = xcr_sdk::quote_converting_payment(&x_bids, Some(&y_asks), 10, 100).unwrap();
    assert_eq!(
        (q.needed_in_units, q.max_in_units, q.expected_out),
        (4, 5, 12)
    );
    accepted(cli_converting_payment_with_seed(
        &alice.seed,
        &dave.handle,
        usdx,
        q.max_in_units,
        Some(usdy),
        q.min_out,
        salt(7),
        node,
    ));
    assert_eq!(units(&dave, &usdy, node), q.expected_out);
    assert_eq!(units(&alice, &usdx, node), 1_000 - 21 - 5);

    // 3. A payment the book can't cover is refused, and nothing moves.
    let (before_usdx, before_dave) = (units(&alice, &usdx, node), xcr(&dave, node));
    let refused = cli_converting_payment_with_seed(
        &alice.seed,
        &dave.handle,
        usdx,
        10,
        None,
        5_000_000, // 10 USDX raise 0.50 XCR at most
        salt(8),
        node,
    )
    .unwrap();
    assert!(matches!(
        refused,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));
    assert_eq!(units(&alice, &usdx, node), before_usdx);
    assert_eq!(xcr(&dave, node), before_dave);
    // Paying and receiving in the same token is refused before signing.
    assert!(
        cli_converting_payment_with_seed(
            &alice.seed,
            &dave.handle,
            usdx,
            1,
            Some(usdx),
            1,
            salt(9),
            node
        )
        .is_err()
    );

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    drop(d);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bundles_settle_every_step_or_none_on_a_live_node() {
    if run_as_child_daemon() {
        return;
    }
    let dir = env::temp_dir().join(format!("xcr_bundles_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let d = spawn_daemon("bundles_settle_every_step_or_none_on_a_live_node", &dir);
    let node = d.addr;

    let alice = wallet(&dir, "alice", 0xA1, node);
    let bob = wallet(&dir, "bob", 0xB2, node);
    let carol = wallet(&dir, "carol", 0xC3, node);
    let dave = wallet(&dir, "dave", 0xD4, node);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    // Alice issues USDX. Bob bids 0.05 XCR for 100; Carol asks 0.06 XCR for 50.
    let usdx = issue(&alice, "USDX", 1_000, 1, node);
    accepted(cli_send_token_with_seed(
        &alice.seed,
        &usdx.to_hex(),
        &carol.handle,
        100,
        salt(2),
        node,
    ));
    accepted(cli_place_order_with_seed(
        &bob.seed,
        &usdx.to_hex(),
        false,
        100,
        50_000,
        false,
        salt(3),
        node,
    ));
    accepted(cli_place_order_with_seed(
        &carol.seed,
        &usdx.to_hex(),
        true,
        50,
        60_000,
        false,
        salt(4),
        node,
    ));

    // Build "sell 40 USDX, pay Dave 1 XCR, send Dave 5 USDX, buy 10 USDX" as the apps do.
    let (bids, asks) = book(&usdx, node);
    let tok = || {
        Some(DraftToken {
            asset_id: usdx,
            ticker: "USDX",
            asks: &asks,
            bids: &bids,
        })
    };
    let mut steps: Vec<BundleStep> = Vec::new();
    for (kind, to, amount) in [
        (StepKind::Sell, "", "40"),
        (StepKind::PayXcr, dave.handle.as_str(), "1"),
        (StepKind::SendToken, dave.handle.as_str(), "5"),
        (StepKind::Buy, "", "10"),
    ] {
        let t = if kind == StepKind::PayXcr {
            None
        } else {
            tok()
        };
        steps.push(draft_step(kind, to, amount, t, &steps, 100).unwrap());
    }
    let held = [(usdx, units(&alice, &usdx, node))];
    let most = check_bundle(&steps, fee, xcr(&alice, node), &held).unwrap();
    // Worst case: fee + 1 XCR + 10 at 0.0606 - 40 at 0.0495 = 0 (the sale covers it).
    assert_eq!(most, Amount::ZERO);

    let (alice_xcr, dave_xcr) = (xcr(&alice, node), xcr(&dave, node));
    accepted(cli_run_bundle_steps_with_seed(
        &alice.seed,
        &steps,
        most,
        salt(5),
        node,
    ));
    assert_eq!(units(&alice, &usdx, node), 900 - 40 - 5 + 10);
    assert_eq!(units(&bob, &usdx, node), 40, "the sell filled Bob's bid");
    assert_eq!(units(&dave, &usdx, node), 5);
    assert_eq!(
        xcr(&dave, node),
        dave_xcr.saturating_add(Amount::from_bits(1_000_000))
    );
    // +2.00 (sale) - 1.00 (Dave) - 0.60 (buy at Carol's 0.06) - fee.
    assert_eq!(
        xcr(&alice, node),
        alice_xcr
            .saturating_add(Amount::from_bits(400_000))
            .checked_sub(fee)
            .unwrap()
    );

    // One impossible step (selling more than the book takes) undoes the payment before it.
    let (before_alice, before_dave) = (units(&alice, &usdx, node), xcr(&dave, node));
    let doomed = [
        BundleStep::PayXcr {
            to: dave.handle.clone(),
            amount: Amount::from_bits(1_000_000),
        },
        BundleStep::Sell {
            asset_id: usdx,
            ticker: "USDX".into(),
            units: 500,
            min_price_bits: 1,
        },
    ];
    let most = check_bundle(&doomed, fee, xcr(&alice, node), &[(usdx, before_alice)]).unwrap();
    let refused =
        cli_run_bundle_steps_with_seed(&alice.seed, &doomed, most, salt(6), node).unwrap();
    assert!(matches!(
        refused,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));
    assert_eq!(xcr(&dave, node), before_dave, "the payment step was undone");
    assert_eq!(units(&alice, &usdx, node), before_alice);

    // The signed XCR limit holds: paying 1 XCR under a 0.50 XCR limit is refused.
    let pay = [BundleStep::PayXcr {
        to: dave.handle.clone(),
        amount: Amount::from_bits(1_000_000),
    }];
    let refused = cli_run_bundle_steps_with_seed(
        &alice.seed,
        &pay,
        Amount::from_bits(500_000),
        salt(7),
        node,
    )
    .unwrap();
    assert!(matches!(
        refused,
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));
    assert_eq!(xcr(&dave, node), before_dave);

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    drop(d);
    let _ = fs::remove_dir_all(&dir);
}
