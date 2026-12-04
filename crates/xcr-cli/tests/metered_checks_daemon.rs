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

//! Metered cheques end to end: a real daemon process (a local devnet) driven through the
//! `xcr-cli` binary.
//!
//! A driver writes a metered cheque to a charging station and signs two readings while the car
//! charges. The station cashes at the second reading and is paid exactly that. A second cash
//! is refused, also with a later reading and also after the daemon restarts. A cheque the
//! driver cancelled cannot be cashed. The wallet refuses to sign a lower total, and a payee is
//! told before anything is sent when it asks for more than the meter shows.
//!
//! Cashing and cancelling are contract operations, so each is confirmed at the next seal.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use xcr_cli::WalletFile;
use xcr_cli::{cli_check_cash, cli_check_issue, cli_init_wallet, cli_shutdown_daemon};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_types::{Address, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_METERED_CHECKS_DAEMON_DATADIR";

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
        .arg("a_station_cashes_a_metered_cheque_at_the_latest_reading_and_only_once")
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

/// Writes a metered cheque through the binary; returns its id and its text.
fn write_cheque(wallet: &Path, node: SocketAddr, to: &Address, ceiling: &str) -> (String, String) {
    let out = cli(
        wallet,
        node,
        &["metered-check-issue", "--to", &hex(to), "--amount", ceiling],
    );
    assert!(out.contains("Nothing is locked"), "{out}");
    let uri = field(&out, "Metered Check  : ");
    assert!(uri.starts_with("xcrmeter1_"), "{uri}");
    (field(&out, "Check ID       : "), uri)
}

/// Signs a reading through the binary; returns its text.
fn sign_reading(wallet: &Path, node: SocketAddr, cheque: &str, total: &str) -> String {
    let out = cli(
        wallet,
        node,
        &[
            "metered-check-reading",
            "--check",
            cheque,
            "--amount",
            total,
        ],
    );
    let reading = field(&out, "Meter Reading  : ");
    assert!(reading.starts_with("xcrreading1_"), "{reading}");
    reading
}

#[test]
fn a_station_cashes_a_metered_cheque_at_the_latest_reading_and_only_once() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_metered_checks_daemon_{}", std::process::id()));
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
    let (driver_w, driver) = wallet("driver");
    let (station_w, station) = wallet("station");
    let (mallory_w, _) = wallet("mallory");
    let (d0, s0) = (balance(driver, node), balance(station, node));
    let bits = |xcr: &str| xcr_sdk::parse_decimal_xcr(xcr).unwrap().bits();
    assert!(d0 > bits("9"), "the test's amounts assume a funded wallet");

    // ------------------------------------------------------------------------------------
    // 1. The driver writes a cheque for up to 8 XCR. Nothing moves and nothing is locked.
    // ------------------------------------------------------------------------------------
    let (id, cheque) = write_cheque(&driver_w, node, &station, "8");
    assert_eq!((balance(driver, node), balance(station, node)), (d0, s0));

    // ------------------------------------------------------------------------------------
    // 2. Two readings while the car charges. The cheque is named by its id or by its text.
    // ------------------------------------------------------------------------------------
    let first = sign_reading(&driver_w, node, &id, "1.25");
    let second = sign_reading(&driver_w, node, &cheque, "3.5");
    assert_ne!(first, second);
    // A total cannot go down, cannot pass the ceiling, and only the wallet that wrote the
    // cheque holds its meter key.
    let err = cli_refused(
        &driver_w,
        node,
        &["metered-check-reading", "--check", &id, "--amount", "2"],
    );
    assert!(err.contains("cannot go down"), "{err}");
    let err = cli_refused(
        &driver_w,
        node,
        &["metered-check-reading", "--check", &id, "--amount", "8.01"],
    );
    assert!(err.contains("ceiling"), "{err}");
    let err = cli_refused(
        &station_w,
        node,
        &["metered-check-reading", "--check", &cheque, "--amount", "8"],
    );
    assert!(err.contains("did not write that metered cheque"), "{err}");

    // ------------------------------------------------------------------------------------
    // 3. Cashing. More than the meter shows, or by someone else, is stopped before sending.
    // ------------------------------------------------------------------------------------
    let cash = |wallet: &Path, node: SocketAddr, cheque: &str, reading: &str| {
        cli(
            wallet,
            node,
            &[
                "metered-check-cash",
                "--check",
                cheque,
                "--reading",
                reading,
            ],
        )
    };
    let err = cli_refused(
        &station_w,
        node,
        &[
            "metered-check-cash",
            "--check",
            &cheque,
            "--reading",
            &second,
            "--amount",
            "8",
        ],
    );
    assert!(err.contains("above the latest meter reading"), "{err}");
    let err = cli_refused(
        &mallory_w,
        node,
        &[
            "metered-check-cash",
            "--check",
            &cheque,
            "--reading",
            &second,
        ],
    );
    assert!(err.contains("only the payee"), "{err}");
    assert_eq!((balance(driver, node), balance(station, node)), (d0, s0));

    // The station cashes at the second reading: it is paid 3.5 XCR, and the driver pays that
    // and the fee.
    let out = cash(&station_w, node, &cheque, &second);
    assert!(out.contains("Check Cashed   : true"), "{out}");
    assert!(out.contains("metered cheque cashed"), "{out}");
    assert_eq!(field(&out, "Check ID       : "), id);
    assert_eq!(balance(station, node), s0 + bits("3.5"));
    assert_eq!(balance(driver, node), d0 - bits("3.5") - FEE);

    // ------------------------------------------------------------------------------------
    // 4. A second cash is refused: with the same reading, the earlier one, and a later one.
    // ------------------------------------------------------------------------------------
    let third = sign_reading(&driver_w, node, &id, "6");
    for reading in [&second, &first, &third] {
        let out = cash(&station_w, node, &cheque, reading);
        assert!(out.contains("Check Cashed   : false"), "{out}");
        assert!(out.contains("already cashed or cancelled"), "{out}");
    }
    assert_eq!(balance(station, node), s0 + bits("3.5"));
    assert_eq!(balance(driver, node), d0 - bits("3.5") - FEE);

    // ------------------------------------------------------------------------------------
    // 5. A cheque the driver cancels first is dead, and a reading does not move between
    //    cheques.
    // ------------------------------------------------------------------------------------
    let (id2, cheque2) = write_cheque(&driver_w, node, &station, "8");
    let reading2 = sign_reading(&driver_w, node, &id2, "2");
    let err = cli_refused(
        &station_w,
        node,
        &[
            "metered-check-cash",
            "--check",
            &cheque2,
            "--reading",
            &third,
        ],
    );
    assert!(err.contains("belongs to another cheque"), "{err}");
    // Only the drawer can cancel. The station's attempt reaches the node and is refused there.
    let out = cli(
        &station_w,
        node,
        &["metered-check-cancel", "--check", &cheque2],
    );
    assert!(out.contains("Check Revoked  : false"), "{out}");
    let out = cli(&driver_w, node, &["metered-check-cancel", "--check", &id2]);
    assert!(out.contains("Check Revoked  : true"), "{out}");
    let out = cash(&station_w, node, &cheque2, &reading2);
    assert!(out.contains("Check Cashed   : false"), "{out}");
    assert!(out.contains("already cashed or cancelled"), "{out}");
    // Cancelling cost the driver the minimum fee.
    assert_eq!(balance(driver, node), d0 - bits("3.5") - 2 * FEE);
    assert_eq!(balance(station, node), s0 + bits("3.5"));

    // ------------------------------------------------------------------------------------
    // 6. A restart: both cheques are still used up, and the driver's wallet still holds its
    //    meter keys and the last totals it signed.
    // ------------------------------------------------------------------------------------
    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    assert_eq!(balance(station, node), s0 + bits("3.5"));
    let out = cash(&station_w, node, &cheque, &third);
    assert!(out.contains("already cashed or cancelled"), "{out}");
    let out = cash(&station_w, node, &cheque2, &reading2);
    assert!(out.contains("already cashed or cancelled"), "{out}");
    let err = cli_refused(
        &driver_w,
        node,
        &["metered-check-reading", "--check", &id, "--amount", "5.99"],
    );
    assert!(err.contains("cannot go down"), "{err}");
    assert_eq!(balance(station, node), s0 + bits("3.5"));
    assert_eq!(balance(driver, node), d0 - bits("3.5") - 2 * FEE);

    // ------------------------------------------------------------------------------------
    // 7. A plain cheque from the same kind of wallet still works beside the metered kind: the
    //    station takes part of its ceiling, once.
    // ------------------------------------------------------------------------------------
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3_600;
    let (_, plain) = cli_check_issue(
        &WalletFile::new(&driver_w),
        &hex(&station),
        xcr_sdk::parse_decimal_xcr("2").unwrap(),
        expiry,
        [7; 16],
        node,
    )
    .unwrap();
    let take = xcr_sdk::parse_decimal_xcr("0.75").unwrap();
    let cashed = |reply: std::io::Result<NodeRpcResponse>| {
        matches!(
            reply,
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. })
        )
    };
    assert!(cashed(cli_check_cash(
        &WalletFile::new(&station_w),
        &plain,
        take,
        node
    )));
    assert!(!cashed(cli_check_cash(
        &WalletFile::new(&station_w),
        &plain,
        take,
        node
    )));
    assert_eq!(balance(station, node), s0 + bits("3.5") + bits("0.75"));
    assert_eq!(
        balance(driver, node),
        d0 - bits("3.5") - bits("0.75") - 3 * FEE
    );

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
