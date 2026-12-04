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

//! **Phones don't mine.** A real practice-network node process refuses the retired requests a
//! phone once mined with: it hands out no mining job and takes no earn-only share, so a wallet
//! without a node has no way to earn from mining.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_types::EpochId;

const ENV_PEER_DATADIR: &str = "XCR_TEST_NO_WALLET_MINING_DATADIR";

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

fn spawn_peer(data_dir: &Path) -> RunningPeer {
    let mut child = Command::new(env::current_exe().expect("test binary"))
        .arg("--exact")
        .arg("a_node_refuses_to_hand_out_or_take_wallet_mining_work")
        .arg("--nocapture")
        .env(ENV_PEER_DATADIR, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn node process");
    let stdout = child.stdout.take().expect("node stdout");
    // Held from here on, so the process is killed and waited for even if startup fails.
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

fn refusal(node: SocketAddr, req: &NodeRpcRequest) -> String {
    match rpc_call(node, req, Duration::from_secs(5)) {
        Ok(NodeRpcResponse::Error(msg)) => msg,
        other => panic!("expected a refusal for {req:?}, got {other:?}"),
    }
}

#[test]
fn a_node_refuses_to_hand_out_or_take_wallet_mining_work() {
    // Child process: run one node.
    if let Ok(dir) = env::var(ENV_PEER_DATADIR) {
        run_mesh_peer(MeshPeerConfig {
            network: xcr_node::NetworkProfile::TestnetBeta,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: PathBuf::from(dir),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_millis(700),
            rules: None,
        })
        .expect("run node");
        return;
    }

    let base = env::temp_dir().join(format!("xcr_no_wallet_mining_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let node = spawn_peer(&base.join("node"));

    let phone = xcr_sdk::pocket_keypair(&[0x6d; 32]);
    let job = refusal(node.addr, &NodeRpcRequest::GetMiningJob);
    assert!(job.contains("only for nodes"), "{job}");
    let share = refusal(
        node.addr,
        &NodeRpcRequest::SubmitEarnOnlyShare {
            epoch: EpochId(0),
            nonce: 1,
            signal_bits: 0,
            author_pubkey: phone.public_key(),
        },
    );
    assert!(share.contains("only for nodes"), "{share}");

    drop(node);
    let _ = fs::remove_dir_all(&base);
}
