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

//! The quantum-safe pool across a real P2P mesh of separate OS processes: transactions
//! submitted to one peer are gossiped to the others, every peer refuses a double spend, all
//! peers agree on the state root, and a peer that joins later catches up on the pool (and on
//! other contract state, here an HTLC) and can spend from it.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_cli::WalletFile;
use xcr_cli::pq_wallet::{
    build_spend_tx, cli_pool_keys, cli_pool_scan, cli_pool_send, cli_pool_shield, cli_pool_submit,
    cli_pool_unshield,
};
use xcr_cli::{
    cli_generate_htlc_secret, cli_get_balance, cli_get_status, cli_htlc_list, cli_htlc_lock,
    cli_init_wallet, cli_shutdown_daemon,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_types::{Amount, Hash32};

const ENV_DIR: &str = "XCR_TEST_PQ_MESH_DATADIR";
const ENV_SEED: &str = "XCR_TEST_PQ_MESH_SEED";
const FEE: u64 = 500;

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
        .arg("quantum_safe_pool_across_a_mesh")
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

/// `(notes, pool balance, root)` as a peer reports its pool.
fn pool_state(node: SocketAddr) -> Option<(u32, u64, [u8; 32])> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetPqPoolNotes {
            start_index: u32::MAX,
        },
        Duration::from_secs(2),
    )
    .ok()?
    {
        NodeRpcResponse::PqPoolNotes {
            total_notes,
            pool_balance,
            root,
            ..
        } => Some((total_notes, pool_balance.bits(), root)),
        _ => None,
    }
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

fn accepted(resp: NodeRpcResponse) {
    assert!(
        matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "{resp:?}"
    );
}

fn credits(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

#[test]
fn quantum_safe_pool_across_a_mesh() {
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
            // Pool transactions run when an epoch is sealed, so the epochs are short.
            epoch_interval: Duration::from_secs(2),
            rules: None,
        })
        .unwrap();
        return;
    }
    let mut base = env::temp_dir();
    base.push(format!("xcr_pq_pool_mesh_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let fee = Amount::from_bits(FEE);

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
    let bob_start = pocket(&bob, p1.addr).unwrap();

    // Alice shields on Peer 1; every peer gets the note.
    accepted(cli_pool_shield(&alice, credits(10), fee, p1.addr).unwrap());
    for &p in &peers {
        wait_until("the deposit on every peer", || {
            pool_state(p).is_some_and(|s| s.0 == 1)
        });
    }

    // Alice pays Bob through Peer 2 (it builds from Peer 2's view of the pool).
    let (bob_address, _, _) = cli_pool_keys(&bob).unwrap();
    let stale = cli_pool_scan(&alice, p2.addr).unwrap();
    accepted(cli_pool_send(&alice, &bob_address, credits(4), "via peer 2", fee, p2.addr).unwrap());
    for &p in &peers {
        wait_until("the transfer on every peer", || {
            pool_state(p).is_some_and(|s| s.0 == 3)
        });
    }

    // The same note spent again is refused by every peer, not just the one that saw it first.
    let replay = build_spend_tx(
        &alice,
        &stale,
        Some((&bob_address, credits(1), b"")),
        None,
        fee,
    )
    .unwrap();
    for &p in &peers {
        match cli_pool_submit(&replay, p).unwrap() {
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                message,
                ..
            } => assert!(message.contains("double spend"), "{message}"),
            other => panic!("peer {p} accepted a double spend: {other:?}"),
        }
    }

    // Bob unshields 3 credits through Peer 3; his Pocket updates everywhere.
    assert_eq!(
        cli_pool_scan(&bob, p3.addr).unwrap().unspent_value(),
        credits(4).bits()
    );
    let bob_pocket = cli_get_balance(&WalletFile::new(&bob), p3.addr).unwrap().0;
    accepted(cli_pool_unshield(&bob, bob_pocket, credits(3), fee, p3.addr).unwrap());
    for &p in &peers {
        wait_until("the withdrawal on every peer", || {
            pocket(&bob, p) == Some(bob_start + credits(3).bits())
        });
    }

    // Other contract state too: Alice locks an HTLC for Bob on Peer 1.
    let (_, hashlock) = cli_generate_htlc_secret([0x33; 32]);
    let bob_hex: String = bob_pocket
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3_600;
    accepted(
        cli_htlc_lock(
            &WalletFile::new(&alice),
            &bob_hex,
            credits(1),
            &hashlock,
            expiry,
            [5; 16],
            p1.addr,
        )
        .unwrap(),
    );
    for &p in &peers {
        wait_until("the HTLC on every peer", || {
            cli_htlc_list(p).is_ok_and(|l| l.len() == 1)
        });
    }

    // All three peers hold the same pool and the same state.
    let expected_pool = credits(10).bits() - 3 * FEE - credits(3).bits();
    for &p in &peers {
        wait_until("identical pools", || pool_state(p) == pool_state(p1.addr));
        assert_eq!(pool_state(p).unwrap().1, expected_pool);
    }
    wait_until("identical state roots", || {
        let roots: Vec<_> = peers.iter().map(|&p| status_root(p)).collect();
        roots.iter().all(|r| *r == roots[0])
    });

    // A peer that joins now catches up on the pool from Peer 2 alone...
    let p4 = spawn_peer(&base.join("p4"), Some(p2.addr));
    wait_until("the late joiner to catch up", || {
        pool_state(p4.addr) == pool_state(p2.addr)
    });
    wait_until("the late joiner's state root", || {
        status_root(p4.addr) == status_root(p2.addr)
    });
    // ...including the HTLC, which catch-up sync didn't carry before...
    assert_eq!(
        cli_htlc_list(p4.addr).unwrap(),
        cli_htlc_list(p2.addr).unwrap()
    );
    let bob_left = credits(1).bits() - FEE;
    assert_eq!(
        cli_pool_scan(&bob, p4.addr).unwrap().unspent_value(),
        bob_left
    );
    // ...refuses the old double spend...
    assert!(matches!(
        cli_pool_submit(&replay, p4.addr).unwrap(),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }
    ));
    // ...and accepts a new spend, which reaches the original peers.
    let (alice_address, _, _) = cli_pool_keys(&alice).unwrap();
    accepted(
        cli_pool_send(
            &bob,
            &alice_address,
            Amount::from_bits(200_000),
            "",
            fee,
            p4.addr,
        )
        .unwrap(),
    );
    for &p in &peers {
        // Notes: the deposit, two from the transfer, the unshield's change, and two now.
        wait_until("the late joiner's spend on every peer", || {
            pool_state(p) == Some((6, expected_pool - FEE, pool_state(p4.addr).unwrap().2))
        });
    }

    p4.shutdown();
    p3.shutdown();
    p2.shutdown();
    p1.shutdown();
    let _ = fs::remove_dir_all(&base);
}
