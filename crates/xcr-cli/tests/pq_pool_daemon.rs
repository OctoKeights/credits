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

//! End to end on a real daemon process: shield into the quantum-safe pool, send privately,
//! refuse a double spend, unshield, audit with viewing keys, restart (WAL replay) and keep
//! spending.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::pq_wallet::{
    build_spend_tx, cli_pool_audit, cli_pool_keys, cli_pool_received, cli_pool_scan, cli_pool_send,
    cli_pool_shield, cli_pool_submit, cli_pool_unshield, wait_receipt_settled,
};
use xcr_cli::{cli_get_balance, cli_init_wallet, cli_shutdown_daemon};
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_types::Amount;

const CHILD_DAEMON_ENV: &str = "XCR_TEST_PQ_POOL_DAEMON_DATADIR";
const FEE: u64 = 500;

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
        .arg("quantum_safe_pool_on_a_real_daemon")
        .arg("--nocapture")
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    // The guard owns the child from here, so it is killed and waited on even if we panic.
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

fn accepted(resp: NodeRpcResponse) -> String {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => message,
        other => panic!("expected an accepted receipt, got {other:?}"),
    }
}

fn pocket_balance(wallet: &Path, node: SocketAddr) -> u64 {
    match cli_get_balance(&WalletFile::new(wallet), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance.bits(),
        other => panic!("{other:?}"),
    }
}

fn credits(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

#[test]
fn quantum_safe_pool_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_pq_pool_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let alice = WalletFile::new(dir.join("alice.wallet"));
    let bob = WalletFile::new(dir.join("bob.wallet"));
    let fee = Amount::from_bits(FEE);

    let bob_left;
    {
        let d = spawn_daemon(&dir);
        let node = d.addr;
        cli_init_wallet(&alice, [0xA1; 32], node).unwrap();
        cli_init_wallet(&bob, [0xB2; 32], node).unwrap();
        let alice_start = pocket_balance(&alice, node);
        let bob_start = pocket_balance(&bob, node);

        // Alice shields 10 credits (the 500-bit fee comes out of it).
        let msg = accepted(cli_pool_shield(&alice, credits(10), fee, node).unwrap());
        assert!(msg.contains("shielded"), "{msg}");
        assert_eq!(
            pocket_balance(&alice, node),
            alice_start - credits(10).bits()
        );
        let alice_view = cli_pool_scan(&alice, node).unwrap();
        assert_eq!(alice_view.unspent_value(), credits(10).bits() - FEE);
        assert_eq!(alice_view.pool_balance.bits(), credits(10).bits() - FEE);

        // Alice pays Bob 4 credits privately.
        let (bob_address, _, _) = cli_pool_keys(&bob).unwrap();
        // The payment is final when the node answers (the committee certified it). Bob sees what
        // it paid him at once, from its encrypted outputs, and can spend it after the next seal.
        let sent = cli_pool_send(&alice, &bob_address, credits(4), "rent", fee, node).unwrap();
        let NodeRpcResponse::ContractReceipt {
            contract_id: tx_id, ..
        } = sent.clone()
        else {
            panic!("{sent:?}");
        };
        accepted(sent.clone());
        let (status, paid) = cli_pool_received(&bob, tx_id, node).unwrap();
        assert!(
            matches!(
                status.state,
                xcr_net::POOL_SPEND_FINAL | xcr_net::POOL_SPEND_SETTLED
            ),
            "{status:?}"
        );
        assert_eq!(paid, Some(credits(4).bits()));
        assert_eq!(
            cli_pool_received(&alice, tx_id, node).unwrap().1,
            Some(credits(6).bits() - 2 * FEE)
        );
        wait_receipt_settled(sent, node).unwrap();
        let bob_view = cli_pool_scan(&bob, node).unwrap();
        assert_eq!(bob_view.unspent_value(), credits(4).bits());
        assert_eq!(bob_view.notes[0].0.memo, b"rent");
        let alice_after = cli_pool_scan(&alice, node).unwrap();
        assert_eq!(alice_after.unspent_value(), credits(6).bits() - 2 * FEE);

        // Spending the same note again, from Alice's stale view, is refused.
        let replay = build_spend_tx(
            &alice,
            &alice_view,
            Some((&bob_address, credits(1), b"")),
            None,
            fee,
        )
        .unwrap();
        match cli_pool_submit(&replay, node).unwrap() {
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            } => assert!(message.contains("double spend"), "{message}"),
            other => panic!("double spend accepted: {other:?}"),
        }

        // Bob unshields 3 credits to his own Pocket.
        let bob_pocket = cli_get_balance(&bob, node).unwrap().0;
        accepted(
            wait_receipt_settled(
                cli_pool_unshield(&bob, bob_pocket, credits(3), fee, node).unwrap(),
                node,
            )
            .unwrap(),
        );
        assert_eq!(pocket_balance(&bob, node), bob_start + credits(3).bits());
        let bob_view = cli_pool_scan(&bob, node).unwrap();
        bob_left = credits(1).bits() - FEE;
        assert_eq!(bob_view.unspent_value(), bob_left);

        // Turnstile: the pool holds exactly the unspent notes.
        assert_eq!(
            bob_view.pool_balance.bits(),
            cli_pool_scan(&alice, node).unwrap().unspent_value() + bob_left
        );

        // An auditor with Alice's full viewing key sees her balance; with her incoming key,
        // everything she received.
        let (_, alice_ivk, alice_fvk) = cli_pool_keys(&alice).unwrap();
        assert_eq!(
            cli_pool_audit(&alice_fvk, node).unwrap().unspent_value(),
            credits(6).bits() - 2 * FEE
        );
        let incoming = cli_pool_audit(&alice_ivk, node).unwrap();
        assert_eq!(
            incoming.received_value(),
            (credits(10).bits() - FEE) + (credits(6).bits() - 2 * FEE)
        );
        assert!(incoming.notes.iter().all(|(_, _, spent)| spent.is_none()));

        cli_shutdown_daemon(node).unwrap();
        d.wait_clean_exit();
    }

    // After a restart the pool replays from the WAL and keeps working.
    {
        let d = spawn_daemon(&dir);
        let node = d.addr;
        assert_eq!(cli_pool_scan(&bob, node).unwrap().unspent_value(), bob_left);
        let (alice_address, _, _) = cli_pool_keys(&alice).unwrap();
        accepted(
            wait_receipt_settled(
                cli_pool_send(
                    &bob,
                    &alice_address,
                    Amount::from_bits(400_000),
                    "",
                    fee,
                    node,
                )
                .unwrap(),
                node,
            )
            .unwrap(),
        );
        assert_eq!(
            cli_pool_scan(&bob, node).unwrap().unspent_value(),
            bob_left - 400_000 - FEE
        );
        cli_shutdown_daemon(node).unwrap();
        d.wait_clean_exit();
    }
    let _ = fs::remove_dir_all(&dir);
}
