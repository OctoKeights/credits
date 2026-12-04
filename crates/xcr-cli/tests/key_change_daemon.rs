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

//! Changing an account's key from the command line, against a real daemon process (a local
//! devnet): the wallet builds and signs the requests, and the node refuses each with a message
//! that says key rotation is not switched on yet, charging nothing and changing no key.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use xcr_cli::WalletFile;
use xcr_cli::{cli_init_wallet, cli_shutdown_daemon};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_types::Address;

const CHILD_DAEMON_ENV: &str = "XCR_TEST_KEY_CHANGE_DAEMON_DATADIR";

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
        .arg("the_wallet_builds_a_key_change_and_a_devnet_node_refuses_it_until_switched_on")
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

/// `(balance, nonce, key record)`.
fn pocket(addr: Address, node: SocketAddr) -> (u64, u64, bool) {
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
            nonce,
            ..
        } => (
            balance.bits(),
            nonce,
            xcr_cli::key_change::cli_key_record(&addr, node)
                .unwrap()
                .is_some(),
        ),
        other => panic!("unexpected {other:?}"),
    }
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

/// Proves CLAIM-SAFE-04b: on a running devnet node, `key-change` and `escape-key-register` are
/// refused with the message that key rotation is not switched on, the account keeps its key and
/// its balance, and `key-record` reports a key that never changed.
#[test]
fn the_wallet_builds_a_key_change_and_a_devnet_node_refuses_it_until_switched_on() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let dir = env::temp_dir().join(format!("xcr_key_change_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;

    let wallet = |name: &str| {
        let path = dir.join(format!("{name}.wallet"));
        let (address, _) =
            cli_init_wallet(&WalletFile::new(&path), xcr_sdk::new_master_seed(), node).unwrap();
        (path, address)
    };
    let (old_w, account) = wallet("old");
    let (new_w, _) = wallet("new");
    let before = pocket(account, node);

    let new_arg = new_w.to_string_lossy().into_owned();
    for args in [
        vec!["key-change", "--new-wallet", new_arg.as_str()],
        vec!["escape-key-register", "--escape-only"],
        vec!["escape-key-register"],
    ] {
        let (ok, stdout, stderr) = try_cli(&old_w, node, &args);
        assert!(!ok, "xcr-cli {args:?} must be refused, but said:\n{stdout}");
        assert!(
            stderr.contains(
                "refused: rejected: key rotation is built but not active on this network"
            ),
            "xcr-cli {args:?}: {stderr}"
        );
    }
    assert_eq!(pocket(account, node), before);

    let (ok, stdout, stderr) = try_cli(&old_w, node, &["key-record"]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("its key never changed"), "{stdout}");

    // A wallet that does not hold the account's key builds nothing.
    let account_arg = format!("xcr1_{}", xcr_sdk::hex_encode(account.as_bytes()));
    let old_arg = old_w.to_string_lossy().into_owned();
    let (ok, _, stderr) = try_cli(
        &new_w,
        node,
        &[
            "key-change",
            "--new-wallet",
            old_arg.as_str(),
            "--address",
            account_arg.as_str(),
        ],
    );
    assert!(!ok);
    assert!(
        stderr.contains("is not the current key of account"),
        "{stderr}"
    );

    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
