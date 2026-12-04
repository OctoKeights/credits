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

//! A development node (`xcr-node daemon`) runs a network by itself: it seals Epoch 0 at once,
//! so the first thing a wallet sees is a sealed network (`docs/CONSENSUS_PONC.md` §4.2.1).

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};

/// A development node that runs alone seals Epoch 0 before it answers its first request: the
/// rules that keep nodes started together on one Epoch 0 (a full Epoch 0 interval, no miner
/// still new) are for networks of several nodes and do not hold a lone node back.
#[test]
fn a_lone_development_node_seals_epoch_0_before_its_first_answer() {
    let port = UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .expect("a free loopback port")
        .port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let dir = std::env::temp_dir().join(format!("xcr_dev_daemon_genesis_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a data folder");
    let data_dir = dir.clone();
    std::thread::spawn(move || {
        let _ = xcr_node::run_node_daemon(addr, &data_dir);
    });

    // The first answer the node gives.
    let deadline = Instant::now() + Duration::from_secs(60);
    let first = loop {
        if let Ok(status @ NodeRpcResponse::Status { .. }) =
            rpc_call(addr, &NodeRpcRequest::GetStatus, Duration::from_millis(500))
        {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the development node never answered"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let NodeRpcResponse::Status {
        epoch,
        circulating_supply,
        ..
    } = first
    else {
        unreachable!("matched above")
    };
    assert!(
        epoch.0 >= 1,
        "the first answer came before Epoch 0 was sealed (epoch {})",
        epoch.0
    );
    assert!(!circulating_supply.is_zero(), "Epoch 0 paid its miner");
    let _ = std::fs::remove_dir_all(&dir);
}
