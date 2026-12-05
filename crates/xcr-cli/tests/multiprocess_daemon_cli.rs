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

//! Multi-Process End-to-End Integration Test:
//! Spawns a real OS child daemon process (`xcr-node daemon`), executes `xcr-cli` UDP
//! operations (including a 672-byte 64-bit Logarithmic Bulletproof `FastTransfer`), shuts down
//! the daemon process, spawns a SECOND OS daemon process over the same disk WAL directory, and
//! verifies bit-identical crash-safe state persistence across OS process restarts.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::{
    cli_get_balance, cli_get_status, cli_init_wallet, cli_publish_stealth_address,
    cli_scan_and_claim_stealth, cli_send_bulletproof_payment, cli_shutdown_daemon,
    cli_stealth_address, save_wallet_seed,
};
use xcr_crypto::StealthKeypair;
use xcr_net::NodeRpcResponse;

/// A real stealth address for a test merchant. Sends to arbitrary text are rejected now, so
/// tests pay an address someone could actually spend from.
fn merchant(tag: &str) -> String {
    let seed = xcr_crypto::domain_hash("XCR.TEST.MERCHANT.V1", &[tag.as_bytes()]).0;
    xcr_crypto::StealthKeypair::from_seed(&seed)
        .meta_address()
        .to_uri()
}
use xcr_node::run_node_daemon;
use xcr_types::Amount;

const CHILD_DAEMON_ENV: &str = "XCR_TEST_CHILD_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout_guard: Option<BufReader<std::process::ChildStdout>>,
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

fn spawn_daemon_child(data_dir: &Path) -> DaemonGuard {
    let exe = env::current_exe().expect("locate current test executable");
    // The client side of this test signs for the devnet the daemon runs.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("multiprocess_daemon_cli_bulletproof_pay_and_wal_restart")
        .arg("--nocapture")
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child daemon OS process");

    let stdout = child.stdout.take().expect("capture child stdout");
    let mut guard = DaemonGuard {
        child: Some(child),
        _stdout_guard: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .expect("read READY line from child daemon");
        assert!(n > 0, "daemon child exited before printing READY");
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            let bind_str = rest
                .split_whitespace()
                .next()
                .expect("parse bind socket address");
            guard.addr = bind_str.parse().expect("valid SocketAddr");
            if let Some(tok) = xcr_sdk::read_admin_token(data_dir) {
                let _ = xcr_sdk::register_local_admin_token(guard.addr.port(), tok);
            }
            guard._stdout_guard = Some(reader);
            return guard;
        }
    }
}

#[test]
fn multiprocess_daemon_cli_bulletproof_pay_and_wal_restart() {
    // Entry hook when spawned as the isolated child daemon OS process:
    if let Ok(data_dir_str) = env::var(CHILD_DAEMON_ENV) {
        let bind_ephemeral: SocketAddr = "127.0.0.1:0".parse().unwrap();
        run_node_daemon(bind_ephemeral, Path::new(&data_dir_str))
            .expect("child daemon run cleanly");
        return;
    }

    let mut temp_dir = env::temp_dir();
    temp_dir.push(format!("xcr_multiproc_wal_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();
    let wallet_file = temp_dir.join("alice.wallet");

    // The epoch, supply and state root the first process reports just before it stops.
    let before_restart;

    // --- OS Process #1: Fresh Genesis Boot, Wallet Registration, & 672B Bulletproof Payment ---
    {
        let daemon_1 = spawn_daemon_child(&temp_dir);
        let node_addr = daemon_1.addr;

        let NodeRpcResponse::Status {
            circulating_supply,
            finalized_tx_count,
            ..
        } = cli_get_status(node_addr).unwrap()
        else {
            panic!("expected Status response");
        };
        assert_eq!(circulating_supply, Amount::from_credits(100).unwrap());
        assert_eq!(finalized_tx_count, 0);

        let (alice_addr, init_resp) =
            cli_init_wallet(&WalletFile::new(&wallet_file), [0x55; 32], node_addr).unwrap();
        assert!(matches!(
            init_resp,
            NodeRpcResponse::PocketInfo {
                found: true,
                nonce: 0,
                ..
            }
        ));

        // Send `4.950000 XCR` + `0.000500 XCR` micro-fee backed by a 672-byte 64-bit Bulletproof:
        let pay_resp = cli_send_bulletproof_payment(
            &WalletFile::new(&wallet_file),
            merchant("coffee-merchant-01").as_bytes(),
            Amount::from_chips(495).unwrap(),
            Amount::from_bits(500),
            node_addr,
        )
        .unwrap();

        let NodeRpcResponse::FastPayReceipt {
            accepted,
            fee_worker,
            fee_burned,
            new_state_root,
            ..
        } = pay_resp
        else {
            panic!("expected FastPayReceipt");
        };
        assert!(accepted);
        assert_eq!(fee_worker, Amount::from_bits(350));
        assert_eq!(fee_burned, Amount::from_bits(75)); // 70% worker (350) / 15% endurance (75) / 15% burned (75)
        let _ = new_state_root;

        let (queried_addr, bal_resp) =
            cli_get_balance(&WalletFile::new(&wallet_file), node_addr).unwrap();
        assert_eq!(queried_addr, alice_addr);
        assert_eq!(
            bal_resp,
            NodeRpcResponse::PocketInfo {
                found: true,
                balance: Amount::from_bits(15_049_500), // 20.000000 - 4.950000 - 0.000500 XCR
                nonce: 1,
                daily_limit: xcr_types::DEFAULT_POCKET_DAILY_LIMIT,
            }
        );

        let NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            state_root,
            ..
        } = cli_get_status(node_addr).unwrap()
        else {
            panic!("expected Status response");
        };
        before_restart = (epoch, circulating_supply, state_root);

        assert_eq!(
            cli_shutdown_daemon(node_addr).unwrap(),
            NodeRpcResponse::AckShutdown
        );
        daemon_1.wait_clean_exit();
    }

    // --- OS Process #2: Cold Restart Over Existing `credit.wal` ---
    {
        let daemon_2 = spawn_daemon_child(&temp_dir);
        let node_addr_2 = daemon_2.addr;

        let NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            ..
        } = cli_get_status(node_addr_2).unwrap()
        else {
            panic!("expected Status response after WAL restart");
        };
        assert_eq!(finalized_tx_count, 1);
        assert_eq!(total_burned, Amount::from_bits(75));
        // The account was created by the seal of epoch 1, so at least two epochs have paid
        // their reward of 100 XCR; the payment burned 75 bits of its fee.
        assert!(epoch.0 >= 2);
        assert_eq!((circulating_supply.bits() + 75) % 100_000_000, 0);
        // The restarted node is where the first one stopped, unless an epoch was sealed in the
        // instant between the first one's last answer and its stopping.
        if epoch == before_restart.0 {
            assert_eq!(circulating_supply, before_restart.1);
            assert_eq!(state_root, before_restart.2);
        }

        let (_, bal_resp_2) = cli_get_balance(&WalletFile::new(&wallet_file), node_addr_2).unwrap();
        assert_eq!(
            bal_resp_2,
            NodeRpcResponse::PocketInfo {
                found: true,
                balance: Amount::from_bits(15_049_500),
                nonce: 1,
                daily_limit: xcr_types::DEFAULT_POCKET_DAILY_LIMIT,
            }
        );

        // End-to-end Stealth URI receive, 1-byte view-tag scan, unlinkability, & Schnorr claim:
        let bob_wallet = temp_dir.join("bob.wallet");
        let carol_wallet = temp_dir.join("carol.wallet");
        save_wallet_seed(&WalletFile::new(&bob_wallet), &[0x77; 32]).unwrap();
        save_wallet_seed(&WalletFile::new(&carol_wallet), &[0x88; 32]).unwrap();
        let (_, bob_stealth_uri) = cli_stealth_address(&WalletFile::new(&bob_wallet)).unwrap();
        assert!(bob_stealth_uri.starts_with("address/private:"));

        let stealth_pay = cli_send_bulletproof_payment(
            &WalletFile::new(&wallet_file),
            bob_stealth_uri.as_bytes(),
            Amount::from_chips(300).unwrap(), // 3.000000 XCR
            Amount::from_bits(500),
            node_addr_2,
        )
        .unwrap();
        assert!(matches!(
            stealth_pay,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        // Unrelated Carol sees 0 owned outputs via 1-byte view-tag filter:
        let (_, carol_matches) =
            cli_scan_and_claim_stealth(&WalletFile::new(&carol_wallet), node_addr_2, false)
                .unwrap();
        assert!(carol_matches.is_empty());

        // Bob scans & claims via Curve25519 Schnorr spend-key proof into Bob's Pocket:
        let (_, bob_claimed) =
            cli_scan_and_claim_stealth(&WalletFile::new(&bob_wallet), node_addr_2, true).unwrap();
        assert_eq!(bob_claimed.len(), 1);
        assert!(bob_claimed[0].2);
        assert_eq!(bob_claimed[0].1, Amount::from_bits(2_999_990)); // 3.000000 - MIN_BASE_FEE_BITS (10)

        let (_, bob_bal) = cli_get_balance(&WalletFile::new(&bob_wallet), node_addr_2).unwrap();
        assert!(matches!(
            bob_bal,
            NodeRpcResponse::PocketInfo {
                found: true,
                balance,
                ..
            } if balance == Amount::from_bits(2_999_990)
        ));

        // Short codes: Carol publishes her stealth address; Alice pays the short code, which the
        // wallet resolves through the node and checks against its hash; Carol claims.
        let carol_code =
            cli_publish_stealth_address(&WalletFile::new(&carol_wallet), node_addr_2).unwrap();
        assert!(carol_code.starts_with("xcrsid1_") && carol_code.len() == 72);
        let by_code = cli_send_bulletproof_payment(
            &WalletFile::new(&wallet_file),
            carol_code.as_bytes(),
            Amount::from_chips(100).unwrap(),
            Amount::from_bits(500),
            node_addr_2,
        )
        .unwrap();
        assert!(matches!(
            by_code,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));
        let (_, carol_claimed) =
            cli_scan_and_claim_stealth(&WalletFile::new(&carol_wallet), node_addr_2, true).unwrap();
        assert_eq!(carol_claimed.len(), 1);
        // A short code nobody published is refused before anything is signed.
        let unpublished = StealthKeypair::from_seed(&[0x99; 32])
            .meta_address()
            .short_code();
        assert!(
            cli_send_bulletproof_payment(
                &WalletFile::new(&wallet_file),
                unpublished.as_bytes(),
                Amount::from_chips(100).unwrap(),
                Amount::from_bits(500),
                node_addr_2,
            )
            .is_err()
        );

        assert_eq!(
            cli_shutdown_daemon(node_addr_2).unwrap(),
            NodeRpcResponse::AckShutdown
        );
        daemon_2.wait_clean_exit();
    }

    let _ = fs::remove_dir_all(&temp_dir);
}
