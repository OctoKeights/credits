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

//! Payment lanes and trade-only keys end to end on a real daemon process (a local devnet):
//!
//! 1. a pre-signed payment with an earliest time is refused before that time and settles
//!    after it, the same signed payment both times;
//! 2. a lane advance cancels the rest of a pre-signed subscription, cannot go back and
//!    cannot be replayed;
//! 3. a trade-only key cannot be bound without limits, places orders only inside the limits
//!    its owner bound it with, and loses them when it is revoked;
//! 4. all of it is still there after the daemon restarts.
//!
//! Every operation here runs at a seal, so each call returns once the next seal has run it.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::{
    cli_bind_restricted_key, cli_bind_trade_key, cli_get_balance, cli_init_wallet,
    cli_issue_token_with_seed, cli_lane_advance, cli_order_book, cli_presigned_broadcast,
    cli_presigned_prepare_not_before, cli_presigned_sign_offline, cli_restricted_key_trade,
    cli_shutdown_daemon,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_node::run_node_daemon;
use xcr_sdk::{
    KEY_ROLE_TRADE_ONLY, PresignedTransferV2, SubscriptionTerms, TokenIssue, TradeKeyBand,
    presign_subscription_schedule, sign_restricted_key_bind,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_LANES_TRADE_KEYS_DAEMON_DATADIR";
const TEST_NAME: &str = "lanes_and_trade_keys_on_a_real_daemon";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl DaemonGuard {
    fn wait_clean_exit(mut self) {
        if let Some(mut c) = self.child.take() {
            assert!(c.wait().unwrap().success());
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_daemon(data_dir: &Path) -> DaemonGuard {
    // The client side of this test signs for the devnet the daemon runs.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", TEST_NAME, "--nocapture"])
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
        assert!(reader.read_line(&mut line).unwrap() > 0, "daemon exited");
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn salt(n: u8) -> [u8; 16] {
    [n; 16]
}

struct Wallet {
    path: PathBuf,
    /// The seed the wallet's keys come from on this network.
    seed: [u8; 32],
    address: Address,
}

/// A new wallet, registered with the node. The command-line binary runs for Mainnet, where it
/// only opens wallets whose seed carries the current version mark, so the seed is a fresh one.
fn wallet(dir: &Path, name: &str, node: SocketAddr) -> Wallet {
    let path = dir.join(format!("{name}.wallet"));
    let (address, _) =
        cli_init_wallet(&WalletFile::new(&path), xcr_sdk::new_master_seed(), node).unwrap();
    Wallet {
        seed: xcr_cli::load_wallet_seed(&path).unwrap(),
        path,
        address,
    }
}

fn balance(w: &Wallet, node: SocketAddr) -> Amount {
    match cli_get_balance(&WalletFile::new(&w.path), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    }
}

/// `(accepted, message)` of an operation's receipt.
fn receipt(r: std::io::Result<NodeRpcResponse>) -> (bool, String) {
    match r.unwrap() {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => (accepted, message),
        other => panic!("expected a receipt, got {other:?}"),
    }
}

fn accepted(r: std::io::Result<NodeRpcResponse>) -> String {
    let (ok, message) = receipt(r);
    assert!(ok, "refused: {message}");
    message
}

fn refused(r: std::io::Result<NodeRpcResponse>) -> String {
    let (ok, message) = receipt(r);
    assert!(!ok, "accepted: {message}");
    message
}

/// Broadcasts a signed code `xcrpresigned2_<transfer>:<pubkey>:<signature>`.
fn broadcast(code: &str, node: SocketAddr) -> std::io::Result<NodeRpcResponse> {
    let (uri, signed) = code.split_once(':').unwrap();
    cli_presigned_broadcast(uri, signed, node)
}

/// Runs `xcr-cli <args> --wallet <wallet> --node <node>`: `(succeeded, stdout, stderr)`.
fn cli(wallet: &Path, node: SocketAddr, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_xcr-cli"))
        .args(args)
        .arg("--devnet")
        .arg("--wallet")
        .arg(wallet)
        .arg("--node")
        .arg(node.to_string())
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// What follows `label` on the line of `output` that starts with it.
fn line_after<'a>(output: &'a str, label: &str) -> &'a str {
    output
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` line in:\n{output}"))
        .trim()
}

/// The next sequence number the node holds for `owner`'s lane.
fn lane_seq(owner: Address, lane_id: u32, node: SocketAddr) -> u64 {
    match xcr_net::rpc_call(
        node,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            lane_id,
        },
        Duration::from_secs(8),
    )
    .unwrap()
    {
        NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } => next_lane_seq,
        other => panic!("{other:?}"),
    }
}

#[test]
fn lanes_and_trade_keys_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_lanes_trade_keys_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;

    let alice = wallet(&dir, "alice", node);
    let bob = wallet(&dir, "bob", node);
    // The trade-only key is a wallet of its own, held by someone Alice does not fully trust.
    let key = wallet(&dir, "key", node);
    let bob_hex = bob.address.to_string();

    // --- 1. A payment with an earliest time: refused early, settled later. ---
    let (a0, b0) = (balance(&alice, node), balance(&bob, node));
    let not_before = now() + 6;
    let uri = cli_presigned_prepare_not_before(
        &WalletFile::new(&alice.path),
        &bob_hex,
        5,
        xcr(2),
        not_before,
        node,
    )
    .unwrap();
    assert!(uri.starts_with("xcrpresigned2_"), "{uri}");
    assert_eq!(
        PresignedTransferV2::from_uri(&uri).unwrap().not_before_unix,
        not_before
    );
    let signed = cli_presigned_sign_offline(&WalletFile::new(&alice.path), &uri).unwrap();
    let why = refused(cli_presigned_broadcast(&uri, &signed, node));
    assert!(why.contains("can't be made yet"), "{why}");
    assert!(
        now() < not_before,
        "the machine was too slow for this check"
    );
    assert_eq!(balance(&bob, node), b0, "nothing moved");
    assert_eq!(balance(&alice, node), a0, "no fee for a refusal");
    assert_eq!(lane_seq(alice.address, 5, node), 0);

    // The same signed payment, once seals are dated at or after its time. A seal's time may
    // trail this machine's clock by a moment, so it is sent until a seal takes it.
    let mut settled = false;
    for _ in 0..40 {
        if now() >= not_before {
            let (ok, message) = receipt(cli_presigned_broadcast(&uri, &signed, node));
            if ok {
                settled = true;
                break;
            }
            assert!(message.contains("can't be made yet"), "{message}");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(settled, "the payment never settled after its time");
    assert_eq!(balance(&bob, node), b0.checked_add(xcr(2)).unwrap());
    assert_eq!(
        balance(&alice, node),
        a0.checked_sub(xcr(2)).unwrap().checked_sub(fee()).unwrap()
    );
    assert_eq!(lane_seq(alice.address, 5, node), 1);
    // It settles once.
    let why = refused(cli_presigned_broadcast(&uri, &signed, node));
    assert!(why.contains("already settled"), "{why}");

    // --- 2. A subscription of three payments; a lane advance cancels the last two. ---
    let schedule = presign_subscription_schedule(
        &xcr_cli::cli_chain(),
        &alice.seed,
        &SubscriptionTerms {
            recipient: bob.address,
            lane_id: 9,
            first_lane_seq: lane_seq(alice.address, 9, node),
            amount: xcr(1),
            fee: fee(),
            first_not_before_unix: now().saturating_sub(10),
            interval_secs: 1,
            count: 3,
        },
    )
    .unwrap();
    let codes = schedule.codes();
    let (a1, b1) = (balance(&alice, node), balance(&bob, node));
    // The second payment cannot jump ahead of the first.
    let why = refused(broadcast(&codes[1], node));
    assert!(why.contains("lane sequence"), "{why}");
    accepted(broadcast(&codes[0], node));
    assert_eq!(balance(&bob, node), b1.checked_add(xcr(1)).unwrap());

    let cancel_seq = schedule.cancel_seq().unwrap();
    // Bob cannot move Alice's lane: his own lane 9 moves instead, and hers stays.
    accepted(cli_lane_advance(
        &WalletFile::new(&bob.path),
        9,
        cancel_seq,
        node,
    ));
    assert_eq!(lane_seq(alice.address, 9, node), 1);

    let message = accepted(cli_lane_advance(
        &WalletFile::new(&alice.path),
        9,
        cancel_seq,
        node,
    ));
    assert!(message.contains("cancelled"), "{message}");
    assert_eq!(lane_seq(alice.address, 9, node), cancel_seq);
    // It cost Alice the payment she let through, its fee, and the fee of the advance.
    assert_eq!(
        balance(&alice, node),
        a1.checked_sub(xcr(1))
            .unwrap()
            .checked_sub(fee())
            .unwrap()
            .checked_sub(fee())
            .unwrap()
    );
    for cancelled in &codes[1..] {
        let why = refused(broadcast(cancelled, node));
        assert!(why.contains("lane sequence"), "{why}");
    }
    assert_eq!(
        balance(&bob, node),
        b1.checked_add(xcr(1)).unwrap().checked_sub(fee()).unwrap()
    );
    // The same advance again, and a move backwards, change nothing.
    refused(cli_lane_advance(
        &WalletFile::new(&alice.path),
        9,
        cancel_seq,
        node,
    ));
    let why = refused(cli_lane_advance(&WalletFile::new(&alice.path), 9, 1, node));
    assert!(why.contains("only move forward"), "{why}");
    assert_eq!(lane_seq(alice.address, 9, node), cancel_seq);

    // --- 3. A trade-only key with a band. ---
    let gold = TokenIssue::sign_new(
        &xcr_cli::cli_chain(),
        &alice.seed,
        "GOLD",
        1_000,
        0,
        fee(),
        salt(1),
    )
    .unwrap()
    .asset_id;
    accepted(cli_issue_token_with_seed(
        &alice.seed,
        "GOLD",
        1_000,
        salt(1),
        node,
    ));
    let gold_hex = gold.to_string();
    let key_pubkey = xcr_sdk::pocket_keypair(&key.seed).public_key();
    let key_hex = format!("{:02x}{}", key_pubkey.scheme as u8, key_pubkey.merkle_root);

    // Without limits the wallet refuses, saying what to add, and so does the node when asked
    // directly.
    let e = cli_bind_restricted_key(
        &WalletFile::new(&alice.path),
        &key_hex,
        "trade",
        salt(2),
        node,
    )
    .unwrap_err();
    assert!(e.to_string().contains("--min-sell-bits"), "{e}");
    let (owner, actor_pubkey, tx_id, sig65) = sign_restricted_key_bind(
        &xcr_cli::cli_chain(),
        &alice.seed,
        &key_pubkey,
        KEY_ROLE_TRADE_ONLY,
        salt(2),
    )
    .unwrap();
    let why = refused(xcr_net::rpc_call(
        node,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: false,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey: key_pubkey,
            role: KEY_ROLE_TRADE_ONLY,
            target_id: Hash32::ZERO,
            vote_choice_or_side: 0,
            units: 0,
            price_bits: 0,
            fee: fee(),
            salt: salt(2),
            sig65,
        },
        Duration::from_secs(20),
    ));
    assert!(why.contains("must be bound with its limits"), "{why}");

    // Sells from 1,000 bits a unit, buys up to 900, 4 units an order and 5 a day.
    let band = TradeKeyBand {
        asset_id: gold,
        min_sell_price_bits: 1_000,
        max_buy_price_bits: 900,
        max_units_per_order: Some(4),
        max_units_per_day: 5,
        max_fee_bits_per_order: MIN_BASE_FEE_BITS,
        max_fee_bits_per_day: 100 * MIN_BASE_FEE_BITS,
    };
    // A band that buys above where it sells never reaches the node.
    let mut unsafe_band = band;
    unsafe_band.max_buy_price_bits = 1_001;
    let e = cli_bind_trade_key(
        &WalletFile::new(&alice.path),
        &key_hex,
        &unsafe_band,
        salt(3),
        node,
    )
    .unwrap_err();
    assert!(e.to_string().contains("highest buy price"), "{e}");
    let message = accepted(cli_bind_trade_key(
        &WalletFile::new(&alice.path),
        &key_hex,
        &band,
        salt(3),
        node,
    ));
    assert!(message.contains("TradeOnly"), "{message}");

    // What a thief holding the key would try: sell Alice's GOLD for one bit a unit, buy it
    // far above its price, or place an order bigger than she allows.
    let a3 = balance(&alice, node);
    let alice_hex = alice.address.to_string();
    let trade = |is_sell: bool, units: u64, price: u64, s: u8| {
        cli_restricted_key_trade(
            &WalletFile::new(&key.path),
            &alice_hex,
            &gold_hex,
            is_sell,
            units,
            price,
            salt(s),
            node,
        )
    };
    let why = refused(trade(true, 4, 1, 10));
    assert!(why.contains("may not sell below 1000"), "{why}");
    let why = refused(trade(false, 4, 1_000_000, 11));
    assert!(why.contains("may not buy above 900"), "{why}");
    let why = refused(trade(true, 5, 1_000, 12));
    assert!(why.contains("at most 4 units in one order"), "{why}");
    assert_eq!(balance(&alice, node), a3, "a refused order costs nothing");
    assert!(cli_order_book(Some(&gold_hex), node).unwrap().is_empty());

    // An order inside the band is placed, for Alice.
    let day = now() / 86_400;
    accepted(trade(true, 3, 1_000, 13));
    let book = cli_order_book(Some(&gold_hex), node).unwrap();
    assert_eq!(book.len(), 1);
    let (_, maker, asset, is_sell, units, price, _) = book[0];
    assert_eq!(
        (maker, asset, is_sell, units, price),
        (alice.address, gold, true, 3, 1_000)
    );
    assert_eq!(balance(&alice, node), a3.checked_sub(fee()).unwrap());

    // --- The same three things from the command line. ---
    let key2 = wallet(&dir, "key2", node);
    let key2_pubkey = xcr_sdk::pocket_keypair(&key2.seed).public_key();
    let key2_hex = format!(
        "{:02x}{}",
        key2_pubkey.scheme as u8, key2_pubkey.merkle_root
    );
    let (ok, out, err) = cli(
        &alice.path,
        node,
        &[
            "presigned-prepare",
            "--to",
            &bob_hex,
            "--lane",
            "6",
            "--amount",
            "1",
            "--not-before",
            "1",
        ],
    );
    assert!(ok, "{err}");
    let unsigned = line_after(&out, "Unsigned pre-signed transfer:").to_owned();
    assert!(unsigned.starts_with("xcrpresigned2_"), "{unsigned}");
    let (ok, out, err) = cli(
        &alice.path,
        node,
        &["presigned-sign", "--unsigned", &unsigned],
    );
    assert!(ok, "{err}");
    let signed_cli = line_after(&out, "Signed pre-signed transfer:").to_owned();
    let b_cli = balance(&bob, node);
    let (ok, out, err) = cli(
        &bob.path,
        node,
        &[
            "presigned-broadcast",
            "--unsigned",
            &unsigned,
            "--signed",
            &signed_cli,
        ],
    );
    assert!(ok, "{err}");
    assert!(out.contains("Pre-signed transfer settled: true"), "{out}");
    assert_eq!(balance(&bob, node), b_cli.checked_add(xcr(1)).unwrap());

    let (ok, out, err) = cli(
        &alice.path,
        node,
        &["lane-advance", "--lane", "6", "--to", "5"],
    );
    assert!(ok, "{err}");
    assert!(out.contains("Lane Advanced  : true"), "{out}");
    assert_eq!(lane_seq(alice.address, 6, node), 5);
    let (ok, out, _) = cli(
        &alice.path,
        node,
        &["lane-advance", "--lane", "6", "--to", "2"],
    );
    assert!(ok && out.contains("Lane Advanced  : false"), "{out}");
    let (ok, _, err) = cli(&alice.path, node, &["lane-advance", "--lane", "6"]);
    assert!(!ok && err.contains("--to <SEQ>"), "{err}");

    // A trade-only key without its limits: the command says what to add.
    let bind = [
        "restricted-key-bind",
        "--role",
        "trade",
        "--pubkey",
        &key2_hex,
    ];
    let (ok, _, err) = cli(&alice.path, node, &bind);
    assert!(!ok, "a trade-only key was bound without limits");
    for flag in [
        "--asset",
        "--min-sell-bits",
        "--max-buy-bits",
        "--max-units-day",
    ] {
        assert!(err.contains(flag), "{err}");
    }
    let mut with_band = bind.to_vec();
    with_band.extend([
        "--asset",
        &gold_hex,
        "--min-sell-bits",
        "1000",
        "--max-buy-bits",
        "900",
        "--max-units-day",
        "10",
    ]);
    let (ok, out, err) = cli(&alice.path, node, &with_band);
    assert!(ok, "{err}");
    assert!(out.contains("RestrictedKey Bound: true"), "{out}");
    let order = |price: &str| {
        cli(
            &key2.path,
            node,
            &[
                "restricted-key-trade",
                "--owner",
                &alice_hex,
                "--asset",
                &gold_hex,
                "--sell",
                "--units",
                "2",
                "--price-bits",
                price,
            ],
        )
    };
    let (ok, out, err) = order("1");
    assert!(
        ok && out.contains("RestrictedKey Order: false"),
        "{out}{err}"
    );
    assert!(out.contains("may not sell below 1000"), "{out}");
    let (ok, out, err) = order("1000");
    assert!(ok, "{err}");
    assert!(out.contains("RestrictedKey Order: true"), "{out}");
    assert_eq!(cli_order_book(Some(&gold_hex), node).unwrap().len(), 2);

    // --- 4. Restart: the lane, the band and the day's usage are all still there. ---
    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    assert_eq!(lane_seq(alice.address, 9, node), cancel_seq);
    assert_eq!(lane_seq(alice.address, 5, node), 1);
    for cancelled in &codes[1..] {
        refused(broadcast(cancelled, node));
    }
    let trade = |is_sell: bool, units: u64, price: u64, s: u8| {
        cli_restricted_key_trade(
            &WalletFile::new(&key.path),
            &alice_hex,
            &gold_hex,
            is_sell,
            units,
            price,
            salt(s),
            node,
        )
    };
    let why = refused(trade(true, 1, 999, 20));
    assert!(why.contains("may not sell below 1000"), "{why}");
    // 3 of the day's 5 units are used, so 3 more are too many. (Skipped if midnight UTC fell
    // inside this test: a new day starts the count again.)
    let (ok, why) = receipt(trade(true, 3, 1_000, 21));
    if now() / 86_400 == day {
        assert!(!ok, "{why}");
        assert!(why.contains("5 units a day: 3 used, 3 asked"), "{why}");
        accepted(trade(false, 2, 900, 22));
    }

    // Alice revokes the key: it can place nothing more, inside the old band or not.
    accepted(cli_bind_restricted_key(
        &WalletFile::new(&alice.path),
        &key_hex,
        "revoke",
        salt(4),
        node,
    ));
    // The key's wallet finds no bind in force to sign under, so it sends nothing (an order
    // signed under the old bind would be refused by the node: E16).
    let why = trade(true, 1, 1_000, 23).unwrap_err().to_string();
    assert!(why.contains("not bound to that owner"), "{why}");

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
