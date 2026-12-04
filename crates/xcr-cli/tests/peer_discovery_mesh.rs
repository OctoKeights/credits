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

//! **Finding peers without depending on any one server, against real node processes.**
//!
//! Three nodes start, two of them knowing only the first. They find each other through the
//! first node's introductions, and a wallet asking any of them (`GetPeers`) is told about the
//! others. Each node saves the peers it met; restarted with no seed at all, a node finds the
//! network again from that list.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::{MeshPeerConfig, run_mesh_peer};

const ENV_PEER_DATADIR: &str = "XCR_TEST_PEER_DISCOVERY_DATADIR";
const ENV_PEER_SEEDS: &str = "XCR_TEST_PEER_DISCOVERY_SEEDS";

struct RunningPeer {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for RunningPeer {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_peer(data_dir: &Path, seeds: &[SocketAddr]) -> RunningPeer {
    let mut cmd = Command::new(env::current_exe().expect("test binary"));
    cmd.arg("--exact")
        .arg("nodes_find_each_other_and_find_the_network_again_without_seeds")
        .arg("--nocapture")
        .env(ENV_PEER_DATADIR, data_dir.as_os_str())
        .env(
            ENV_PEER_SEEDS,
            seeds
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = cmd.spawn().expect("spawn node process");
    let stdout = child.stdout.take().expect("node stdout");
    let mut peer = RunningPeer {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).expect("read READY") > 0,
            "node exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            peer.addr = rest
                .split_whitespace()
                .next()
                .expect("bind address")
                .parse()
                .expect("socket address");
            peer._stdout = Some(reader);
            return peer;
        }
    }
}

/// The peers `node` introduces a wallet to.
fn peers_of(node: SocketAddr, limit: u16) -> BTreeSet<SocketAddr> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetPeers { limit },
        Duration::from_secs(2),
    ) {
        Ok(NodeRpcResponse::Peers { peers }) => peers.into_iter().collect(),
        _ => BTreeSet::new(),
    }
}

fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn nodes_find_each_other_and_find_the_network_again_without_seeds() {
    // Child process: run one node.
    if let Ok(dir) = env::var(ENV_PEER_DATADIR) {
        let seed_peers = env::var(ENV_PEER_SEEDS)
            .unwrap_or_default()
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().expect("seed address"))
            .collect();
        run_mesh_peer(MeshPeerConfig {
            network: xcr_node::NetworkProfile::TestnetBeta,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: PathBuf::from(dir),
            seed_peers,
            min_quorum_peers: 2,
            epoch_interval: Duration::from_millis(700),
            rules: None,
        })
        .expect("run node");
        return;
    }

    let base = env::temp_dir().join(format!("xcr_peer_discovery_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let a = spawn_peer(&base.join("a"), &[]);
    let b = spawn_peer(&base.join("b"), &[a.addr]);
    let c = spawn_peer(&base.join("c"), &[a.addr]);

    // B and C only knew A. Through A's introductions they meet, and each tells a wallet about
    // the other.
    wait_until("B and C to meet through A", 30, || {
        peers_of(b.addr, 32).contains(&c.addr) && peers_of(c.addr, 32).contains(&b.addr)
    });
    assert_eq!(
        peers_of(a.addr, 32),
        BTreeSet::from([b.addr, c.addr]),
        "A introduces its peers, and never the asker itself"
    );
    assert_eq!(peers_of(a.addr, 1).len(), 1, "no more than asked for");

    // B writes down the peers it met.
    let saved = base.join("b").join(xcr_node::PEERS_FILE);
    wait_until("B to save its peers", 45, || {
        fs::read_to_string(&saved).is_ok_and(|t| {
            t.lines().any(|l| l == a.addr.to_string()) && t.lines().any(|l| l == c.addr.to_string())
        })
    });

    // Restarted with no seed at all, B finds the network again from that list.
    drop(b);
    let b_again = spawn_peer(&base.join("b"), &[]);
    wait_until("B to find A and C again without seeds", 30, || {
        let known = peers_of(b_again.addr, 32);
        known.contains(&a.addr) && known.contains(&c.addr)
    });

    drop((a, c, b_again));
    let _ = fs::remove_dir_all(&base);
}
