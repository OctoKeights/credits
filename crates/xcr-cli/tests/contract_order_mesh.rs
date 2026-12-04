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

//! Contract operations across a real P2P mesh of separate OS processes
//! (`docs/CONSENSUS_PONC.md` §4.2.1). Two operations that cannot both succeed are sent to two
//! different nodes at the same moment. Each node, checking against its own ledger, would take
//! the one it was given. Because operations only run in the order the epoch's seal lists them,
//! exactly one succeeds, and it is the same one on every node.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_cli::WalletFile;
use xcr_cli::{
    cli_generate_htlc_secret, cli_get_balance, cli_get_status, cli_htlc_list, cli_htlc_lock,
    cli_init_wallet, cli_shutdown_daemon,
};
use xcr_net::NodeRpcResponse;
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_types::{Amount, Hash32};

const ENV_DIR: &str = "XCR_TEST_ORDER_MESH_DATADIR";
const ENV_SEED: &str = "XCR_TEST_ORDER_MESH_SEED";

struct Peer {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    addr: SocketAddr,
}

impl Peer {
    fn shutdown(mut self) {
        let _ = cli_shutdown_daemon(self.addr);
        if let Some(mut c) = self.child.take() {
            assert!(c.wait().unwrap().success());
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_peer(dir: &Path, seed: Option<SocketAddr>) -> Peer {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.arg("--exact")
        .arg("two_conflicting_operations_sent_to_two_nodes_end_the_same_way_everywhere")
        .arg("--nocapture")
        .env(ENV_DIR, dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(s) = seed {
        cmd.env(ENV_SEED, s.to_string());
    }
    let mut child = cmd.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut peer = Peer {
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
            "peer exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            peer.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            peer._stdout = Some(reader);
            return peer;
        }
    }
}

fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ok() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

fn status_root(node: SocketAddr) -> Option<Hash32> {
    match cli_get_status(node).ok()? {
        NodeRpcResponse::Status { state_root, .. } => Some(state_root),
        _ => None,
    }
}

/// Whether `node` has left Epoch 0, so it is following the committee's seals and no longer
/// waiting to copy its state from a peer.
fn past_genesis(node: SocketAddr) -> bool {
    matches!(
        cli_get_status(node),
        Ok(NodeRpcResponse::Status { epoch, .. }) if epoch.0 >= 1
    )
}

fn pocket(wallet: &Path, node: SocketAddr) -> Option<u64> {
    match cli_get_balance(&WalletFile::new(wallet), node).ok()?.1 {
        NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            ..
        } => Some(balance.bits()),
        _ => None,
    }
}

fn is_accepted(resp: &NodeRpcResponse) -> bool {
    matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    )
}

#[test]
fn two_conflicting_operations_sent_to_two_nodes_end_the_same_way_everywhere() {
    // The wallet signs for the network the peers run: a node refuses anything signed for another.
    xcr_cli::set_cli_network(xcr_node::NetworkProfile::TestnetBeta);
    if let Ok(dir) = env::var(ENV_DIR) {
        run_mesh_peer(MeshPeerConfig {
            network: xcr_node::NetworkProfile::TestnetBeta,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: PathBuf::from(dir),
            seed_peers: env::var(ENV_SEED)
                .ok()
                .map(|s| vec![s.parse().unwrap()])
                .unwrap_or_default(),
            min_quorum_peers: 3,
            epoch_interval: Duration::from_secs(2),
            rules: None,
        })
        .unwrap();
        return;
    }
    let mut base = env::temp_dir();
    base.push(format!("xcr_contract_order_mesh_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let p1 = spawn_peer(&base.join("p1"), None);
    let p2 = spawn_peer(&base.join("p2"), Some(p1.addr));
    let p3 = spawn_peer(&base.join("p3"), Some(p1.addr));
    let peers = [p1.addr, p2.addr, p3.addr];
    wait_until("the mesh to agree", || {
        let roots: Vec<_> = peers.iter().map(|&p| status_root(p)).collect();
        peers.iter().all(|&p| past_genesis(p))
            && roots.iter().all(|r| r.is_some() && *r == roots[0])
    });

    let alice = base.join("alice.wallet");
    let bob = base.join("bob.wallet");
    cli_init_wallet(&WalletFile::new(&alice), [0xA1; 32], p2.addr).unwrap();
    cli_init_wallet(&WalletFile::new(&bob), [0xB2; 32], p2.addr).unwrap();
    for &p in &peers {
        wait_until("Pockets on every peer", || {
            pocket(&alice, p).is_some() && pocket(&bob, p).is_some()
        });
    }
    let start = pocket(&alice, p1.addr).unwrap();
    // Two locks of two thirds of Alice's money each: she can afford either, never both.
    let each = Amount::from_bits(start / 3 * 2);
    let (bob_pocket, _) = cli_get_balance(&WalletFile::new(&bob), p1.addr).unwrap();
    let bob_hex: String = bob_pocket
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let (_, hashlock) = cli_generate_htlc_secret([7; 32]);
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3_600;

    let lock = |salt: u8, node: SocketAddr| {
        let (alice, bob_hex, hashlock) = (alice.clone(), bob_hex.clone(), hashlock.clone());
        thread::spawn(move || {
            cli_htlc_lock(
                &WalletFile::new(&alice),
                &bob_hex,
                each,
                &hashlock,
                expiry,
                [salt; 16],
                node,
            )
            .unwrap()
        })
    };
    let (first, second) = (lock(1, p1.addr), lock(2, p2.addr));
    let (first, second) = (first.join().unwrap(), second.join().unwrap());
    assert!(
        is_accepted(&first) != is_accepted(&second),
        "exactly one of two locks Alice cannot both afford succeeds: {first:?} / {second:?}"
    );

    // Every node holds the same single lock and the same state.
    let held = cli_htlc_list(p1.addr).unwrap();
    assert_eq!(held.len(), 1);
    for &p in &peers {
        wait_until("the same lock on every peer", || {
            cli_htlc_list(p).is_ok_and(|l| l == held)
        });
    }
    wait_until("identical state roots", || {
        let roots: Vec<_> = peers.iter().map(|&p| status_root(p)).collect();
        roots.iter().all(|r| r.is_some() && *r == roots[0])
    });
    let left = pocket(&alice, p1.addr).unwrap();
    assert!(
        left < start - each.bits() && left > start / 4,
        "one lock and one fee left Alice's Pocket"
    );
    for &p in &peers {
        assert_eq!(pocket(&alice, p), Some(left));
    }

    for p in [p1, p2, p3] {
        p.shutdown();
    }
    let _ = fs::remove_dir_all(&base);
}
