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

//! The real `xcr-node gpu-worker` process: it speaks the worker protocol on its pipes, says so
//! and exits cleanly when the machine has no OpenCL GPU, and otherwise answers work that the CPU
//! can check.

use std::path::Path;
use std::process::{Command, Stdio};

use xcr_gpu_sys::worker::{
    PROTOCOL_VERSION, SearchRequest, WORKER_COMMAND, WorkerMessage, read_message, write_message,
};
use xcr_node::{GpuWorkerLimits, GpuWorkerProver, GpuZkBatchProver};

const XCR_NODE: &str = env!("CARGO_BIN_EXE_xcr-node");

#[test]
fn the_node_binary_runs_the_gpu_worker_protocol() {
    let mut child = Command::new(XCR_NODE)
        .arg(WORKER_COMMAND)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start xcr-node gpu-worker");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    match read_message(&mut stdout).expect("a well-formed first frame") {
        Some(WorkerMessage::NoDevice { version }) => {
            assert_eq!(version, PROTOCOL_VERSION);
            assert!(child.wait().unwrap().success());
        }
        Some(WorkerMessage::Ready { version, .. }) => {
            assert_eq!(version, PROTOCOL_VERSION);
            #[cfg(target_os = "linux")]
            {
                let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()))
                    .unwrap_or_default();
                assert!(status.contains("NoNewPrivs:\t1"), "{status}");
            }
            let req = SearchRequest {
                context_hash: [1; 32],
                base_nonce: 0,
                batch_threads: 16_384,
                min_zero_bits: 6,
            };
            write_message(&mut stdin, &WorkerMessage::Search(req)).unwrap();
            match read_message(&mut stdout).unwrap() {
                Some(WorkerMessage::Found(found)) => {
                    if let Some((nonce, _)) = found {
                        assert!(nonce < 16_384);
                    }
                }
                other => panic!("unexpected answer {other:?}"),
            }
            drop(stdin);
            assert!(
                child.wait().unwrap().success(),
                "exits when the node closes its input"
            );
        }
        other => panic!("unexpected first message {other:?}"),
    }
}

#[test]
fn the_node_uses_the_worker_only_when_it_found_a_gpu() {
    let limits = GpuWorkerLimits::default();
    match GpuWorkerProver::start(Path::new(XCR_NODE), &[WORKER_COMMAND], limits) {
        None => {} // No OpenCL GPU on this machine: CPU work only.
        Some(p) => {
            assert!(!p.device_name().is_empty());
            assert!(p.ready());
        }
    }
}
