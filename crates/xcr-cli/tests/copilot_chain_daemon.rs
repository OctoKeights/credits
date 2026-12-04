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

//! The co-pilot on chain and the sub-bit channel close, end to end: a real daemon process (a
//! local devnet) driven through the `xcr-cli` binary.
//!
//! - An owner registers a co-pilot's key. The co-pilot's wallet then cancels the owner's
//!   cancellable send by itself, and the money goes back to the owner and nowhere else. A
//!   stranger is refused, a send made before the registration is out of the co-pilot's reach,
//!   removing the co-pilot waits, and the record survives a daemon restart.
//! - A payee closes a payment channel with a sub-bit voucher and is paid the total rounded
//!   down to whole bits; a forged voucher pays nothing; the rest goes back to the payer when
//!   the channel ends.
//!
//! Every operation here is a contract operation, so each is confirmed at the next seal.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::cancellable::{list_pending, send_outcome};
use xcr_cli::copilot_chain::{copilot_status, my_copilot_key_code};
use xcr_cli::{cli_init_wallet, cli_shutdown_daemon, load_wallet_seed};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::cancellable_sends::CancellableStatus;
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_COPILOT_CHAIN_DAEMON_DATADIR";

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
        .arg("--exact")
        .arg("a_registered_co_pilot_cancels_and_a_sub_bit_voucher_closes_a_channel")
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

fn balance(addr: Address, node: SocketAddr) -> u64 {
    match rpc_call(
        node,
        &NodeRpcRequest::GetPocket { address: addr },
        Duration::from_secs(8),
    )
    .unwrap()
    {
        NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            ..
        } => balance.bits(),
        other => panic!("unexpected {other:?}"),
    }
}

fn xcr(n: u64) -> u64 {
    Amount::from_credits(n).unwrap().bits()
}

const FEE: u64 = MIN_BASE_FEE_BITS;

fn hex(a: &Address) -> String {
    format!("xcr1_{}", xcr_sdk::hex_encode(a.as_bytes()))
}

/// Runs `xcr-cli <args> --wallet <wallet> --node <node>` and returns `(succeeded, stdout, stderr)`.
fn try_cli(wallet: &Path, node: SocketAddr, args: &[&str]) -> (bool, String, String) {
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

fn cli(wallet: &Path, node: SocketAddr, args: &[&str]) -> String {
    let (ok, stdout, stderr) = try_cli(wallet, node, args);
    assert!(ok, "xcr-cli {args:?} failed: {stderr}\n{stdout}");
    stdout
}

/// What `xcr-cli <args>` says when it must fail.
fn cli_refused(wallet: &Path, node: SocketAddr, args: &[&str]) -> String {
    let (ok, stdout, stderr) = try_cli(wallet, node, args);
    assert!(!ok, "xcr-cli {args:?} must fail, but said:\n{stdout}");
    stderr
}

/// The text after `label` on the line of `stdout` that starts with it.
fn field(stdout: &str, label: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` in:\n{stdout}"))
        .trim()
        .to_owned()
}

/// A cancellable send of `amount` XCR through the binary; returns its id.
fn send_cancellable(wallet: &Path, node: SocketAddr, to: &Address, amount: &str) -> Hash32 {
    let out = cli(
        wallet,
        node,
        &[
            "send-cancellable",
            "--to",
            &hex(to),
            "--amount",
            amount,
            "--window",
            "10m",
        ],
    );
    let id = field(&out, "Send ID        : ");
    Hash32::from_bytes(xcr_sdk::hex_decode_array::<32>(&id).expect("send id"))
}

#[test]
fn a_registered_co_pilot_cancels_and_a_sub_bit_voucher_closes_a_channel() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_copilot_chain_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;

    // The binary only opens wallets whose seed carries the current version mark.
    let wallet = |name: &str| {
        let path = dir.join(format!("{name}.wallet"));
        let (address, _) =
            cli_init_wallet(&WalletFile::new(&path), xcr_sdk::new_master_seed(), node).unwrap();
        (path, address)
    };
    let (erin_w, erin) = wallet("erin");
    let (frank_w, frank) = wallet("frank");
    let (carol_w, carol) = wallet("carol");
    let (mallory_w, mallory) = wallet("mallory");
    let carol_seed = load_wallet_seed(&carol_w).unwrap();

    // ------------------------------------------------------------------------------------
    // 1. A payment channel, opened now so that it is still open while the rest runs.
    // ------------------------------------------------------------------------------------
    let (e0, f0) = (balance(erin, node), balance(frank, node));
    let channel_secs = 60;
    let opened_at = now();
    let out = cli(
        &erin_w,
        node,
        &[
            "channel-open",
            "--to",
            &hex(&frank),
            "--amount",
            "5",
            "--timelock-secs",
            &channel_secs.to_string(),
        ],
    );
    assert!(out.contains("PayChan Opened : true"), "{out}");
    let channel = field(&out, "Channel ID     : ");
    assert_eq!(balance(erin, node), e0 - xcr(5) - FEE);

    // Erin signs a sub-bit voucher offline: 1,234,567.890123 bits in all.
    let voucher_line = "Off-Chain Streaming Voucher: ";
    let out = cli(
        &erin_w,
        node,
        &[
            "channel-tick",
            "--channel-id",
            &channel,
            "--pico",
            "1234567890123",
        ],
    );
    let voucher = field(&out, voucher_line);
    assert!(voucher.starts_with("xcrchanp1_"), "{voucher}");
    // Mallory signs one for more, for the same channel. It is not the payer's.
    let out = cli(
        &mallory_w,
        node,
        &[
            "channel-tick",
            "--channel-id",
            &channel,
            "--pico",
            "4000000000000",
        ],
    );
    let forged = field(&out, voucher_line);
    let out = cli(&frank_w, node, &["channel-close", "--voucher", &forged]);
    assert!(out.contains("PayChan Closed : false"), "{out}");
    assert!(out.contains("signature"), "{out}");
    assert_eq!(balance(frank, node), f0);

    // Frank closes with Erin's voucher: he is paid the whole bits, and not the fraction.
    let out = cli(&frank_w, node, &["channel-close", "--voucher", &voucher]);
    assert!(out.contains("PayChan Closed : true"), "{out}");
    assert_eq!(balance(frank, node), f0 + 1_234_567);
    assert!(
        now() + 5 < opened_at + channel_secs,
        "this machine took most of the channel's minute to open it and close once: run this test alone"
    );
    // Before the channel ends the rest stays in it, and the same voucher is stale.
    assert_eq!(balance(erin, node), e0 - xcr(5) - FEE);
    let out = cli(&frank_w, node, &["channel-close", "--voucher", &voucher]);
    assert!(out.contains("PayChan Closed : false"), "{out}");
    assert!(out.contains("stale"), "{out}");
    assert_eq!(balance(frank, node), f0 + 1_234_567);

    // ------------------------------------------------------------------------------------
    // 2. The co-pilot on chain.
    // ------------------------------------------------------------------------------------
    let (e1, f1, c1) = (
        balance(erin, node),
        balance(frank, node),
        balance(carol, node),
    );
    let out = cli(&erin_w, node, &["copilot-status"]);
    assert!(out.contains("Registered co-pilot: none."), "{out}");

    // A send made before any co-pilot is registered.
    let before = send_cancellable(&erin_w, node, &frank, "3");

    // Carol shows her code; Erin registers it. Adding a co-pilot is in force at once.
    let out = cli(&carol_w, node, &["copilot-key"]);
    let code = out.lines().next().unwrap().trim().to_owned();
    assert_eq!(code, my_copilot_key_code(&carol_seed));
    let out = cli(&erin_w, node, &["copilot-register", "--code", &code]);
    assert!(out.contains("in force now"), "{out}");
    assert!(out.contains("Asking and cancelling are different"), "{out}");
    let out = cli(&erin_w, node, &["copilot-status"]);
    assert!(out.contains(&code), "{out}");
    // Erin cannot name herself, and the same registration again changes nothing.
    let own = cli(&erin_w, node, &["copilot-key"]);
    let why = cli_refused(
        &erin_w,
        node,
        &["copilot-register", "--code", own.lines().next().unwrap()],
    );
    assert!(why.contains("not your own"), "{why}");
    let why = cli_refused(&erin_w, node, &["copilot-register", "--code", &code]);
    assert!(why.contains("already your co-pilot"), "{why}");
    assert_eq!(balance(erin, node), e1 - xcr(3) - 2 * FEE);

    // The send made before the registration is out of Carol's reach.
    let before_hex = before.to_string();
    let erin_hex = hex(&erin);
    let why = cli_refused(
        &carol_w,
        node,
        &[
            "copilot-cancel",
            "--send-id",
            &before_hex,
            "--to",
            &erin_hex,
        ],
    );
    assert!(why.contains("no co-pilot when it was sent"), "{why}");
    assert!(why.contains("copilot-ask-undo"), "{why}");

    // A send made now carries Carol.
    let id = send_cancellable(&erin_w, node, &frank, "6");
    let id_hex = id.to_string();
    let e2 = balance(erin, node);
    assert_eq!(e2, e1 - xcr(3) - xcr(6) - 3 * FEE);
    assert_eq!(list_pending(&frank, node).unwrap().len(), 2);

    // A stranger's key cancels nothing.
    let why = cli_refused(
        &mallory_w,
        node,
        &["copilot-cancel", "--send-id", &id_hex, "--to", &erin_hex],
    );
    assert!(why.contains("co-pilot at the time"), "{why}");
    assert_eq!(balance(erin, node), e2);

    // Carol cancels it from her own wallet. Erin does nothing. All of it comes back to Erin;
    // Frank never had it, and Carol neither pays nor gains.
    let (m2, c2) = (balance(mallory, node), balance(carol, node));
    let out = cli(
        &carol_w,
        node,
        &["copilot-cancel", "--send-id", &id_hex, "--to", &erin_hex],
    );
    assert!(out.contains("back in the sender's Pocket"), "{out}");
    assert_eq!(balance(erin, node), e2 + xcr(6));
    assert_eq!(balance(frank, node), f1);
    assert_eq!(balance(carol, node), c2);
    assert_eq!(c2, c1);
    assert_eq!(balance(mallory, node), m2);
    // Erin's wallet sees the send as cancelled, and Frank no longer sees it coming.
    assert_eq!(
        send_outcome(&id, &erin, node),
        Some(CancellableStatus::Cancelled)
    );
    let pending = list_pending(&frank, node).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].send_id, before);

    // The cancel again moves nothing.
    let _ = try_cli(
        &carol_w,
        node,
        &["copilot-cancel", "--send-id", &id_hex, "--to", &erin_hex],
    );
    assert_eq!(balance(erin, node), e2 + xcr(6));
    assert_eq!(balance(frank, node), f1);

    // Removing the co-pilot waits a full cancel window: Carol stays in force, and a send made
    // now still carries her.
    let out = cli(&erin_w, node, &["copilot-unregister"]);
    assert!(out.contains("takes effect in"), "{out}");
    let status = copilot_status(&erin, node).unwrap();
    assert_eq!(
        status
            .in_force
            .map(|k| xcr_sdk::cancel_copilot::copilot_key_code(&k)),
        Some(code.clone())
    );
    let (waiting, at) = status.pending.expect("the removal is waiting");
    assert_eq!(waiting, None);
    assert!(at >= status.now_unix + status.change_delay_secs - 30);
    let out = cli(&erin_w, node, &["copilot-status"]);
    assert!(out.contains("Change waiting"), "{out}");
    let during = send_cancellable(&erin_w, node, &frank, "2");
    let e3 = balance(erin, node);

    // ------------------------------------------------------------------------------------
    // 3. A restart: the co-pilot record, the send that carries it and the channel survive.
    // ------------------------------------------------------------------------------------
    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    let status = copilot_status(&erin, node).unwrap();
    assert_eq!(status.pending, Some((None, at)));
    assert!(status.in_force.is_some());
    let out = cli(
        &carol_w,
        node,
        &[
            "copilot-cancel",
            "--send-id",
            &during.to_string(),
            "--to",
            &erin_hex,
        ],
    );
    assert!(out.contains("back in the sender's Pocket"), "{out}");
    assert_eq!(balance(erin, node), e3 + xcr(2));
    // Registering the same co-pilot again takes the removal back at once.
    let out = cli(&erin_w, node, &["copilot-register", "--code", &code]);
    assert!(out.contains("in force now"), "{out}");
    assert_eq!(copilot_status(&erin, node).unwrap().pending, None);

    // ------------------------------------------------------------------------------------
    // 4. The channel ends: a later voucher pays the difference, the rest returns to Erin.
    // ------------------------------------------------------------------------------------
    while now() < opened_at + channel_secs + 2 {
        std::thread::sleep(Duration::from_millis(200));
    }
    let (e4, f4) = (balance(erin, node), balance(frank, node));
    let out = cli(
        &erin_w,
        node,
        &[
            "channel-tick",
            "--channel-id",
            &channel,
            "--pico",
            "2000000500000",
        ],
    );
    let last = field(&out, voucher_line);
    let out = cli(&frank_w, node, &["channel-close", "--voucher", &last]);
    assert!(out.contains("PayChan Closed : true"), "{out}");
    assert_eq!(balance(frank, node), f4 + (2_000_000 - 1_234_567));
    assert_eq!(balance(erin, node), e4 + (xcr(5) - 2_000_000));
    // Over the channel's whole life: Frank got 2,000,000 bits, Erin the other 3,000,000 back.
    let (ef, ff) = (balance(erin, node), balance(frank, node));
    let out = cli(&frank_w, node, &["channel-close", "--voucher", &last]);
    assert!(out.contains("already closed"), "{out}");
    assert_eq!((balance(erin, node), balance(frank, node)), (ef, ff));

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
