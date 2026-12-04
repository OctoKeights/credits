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

//! Tests for [`super::seal_chain_store`]: a node keeps the checkpoints and the recent seals, not
//! every seal since Epoch 0.

use super::seal_chain_store::SealChainStore;
use super::*;
use xcr_consensus::{HandoverCertificate, HandoverSignature, SealCertificate, SealPrecommit};

const NETWORK: NetworkProfile = NetworkProfile::LocalDevnet;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A seal following `prev`, with a stand-in certificate (the store checks no signature).
fn link_after(chain: &ChainDomain, prev: Option<&SealLink>, epoch: u64) -> SealLink {
    let header = SealHeader {
        epoch: EpochId(epoch),
        epoch_seed: Hash32::from_bytes([epoch as u8; 32]),
        prev_seal_id: prev.map_or(Hash32::ZERO, |p| p.seal_id(chain)),
        time_unix: 1_000 + epoch,
        body_digest: Hash32::from_bytes([1; 32]),
        next_epoch_seed: Hash32::from_bytes([epoch as u8 + 1; 32]),
        next_committee_root: Hash32::from_bytes([2; 32]),
        endurance_after: Amount::ZERO,
    };
    let id = xcr_kernel::seal::seal_header_id(chain, &header);
    SealLink {
        header,
        proof: if epoch == 0 {
            SealProof::Genesis(Vec::new())
        } else {
            SealProof::Certified(SealCertificate {
                epoch: EpochId(epoch),
                round: 0,
                seal_id: id,
                precommits: vec![SealPrecommit {
                    validator: Address::from_bytes([3; 32]),
                    state_root: Hash32::from_bytes([4; 32]),
                    signature: vec![5; 64],
                }],
            })
        },
        next_committee: Vec::new(),
    }
}

fn handover(chain: &ChainDomain, from: &SealLink, to: &SealLink) -> HandoverCertificate {
    HandoverCertificate {
        from_epoch: from.header.epoch,
        from_seal_id: from.seal_id(chain),
        to_epoch: to.header.epoch,
        to_seal_id: to.seal_id(chain),
        signatures: vec![HandoverSignature {
            validator: Address::from_bytes([3; 32]),
            signature: vec![6; 64],
        }],
    }
}

fn epochs(links: &[SealLink]) -> Vec<u64> {
    links.iter().map(|l| l.header.epoch.0).collect()
}

/// Once the checkpoints have their handovers, the node keeps Epoch 0, the checkpoints and the
/// last seals, serves joiners a chain that skips from checkpoint to checkpoint, and finds the
/// same after a restart. Without handovers it keeps every seal.
#[test]
fn a_node_keeps_checkpoints_and_recent_seals_once_handovers_cover_them() {
    let chain = NETWORK.chain_domain();
    let dir = temp_dir("xcr_seal_chain_prune");
    let mut store = SealChainStore::open(&dir, chain, NETWORK, EpochId(0));
    let mut all: Vec<SealLink> = Vec::new();
    for epoch in 0..=30 {
        let link = link_after(&chain, all.last(), epoch);
        store.append(link.clone(), &BTreeMap::new()).unwrap();
        all.push(link);
    }
    let full = store.chain_for(EpochId(29)).expect("every seal is kept");
    assert_eq!(epochs(&full), (0..=30).collect::<Vec<_>>());

    // A handover that does not fit two kept checkpoints is not recorded.
    let wrong = handover(&chain, &all[0], &all[9]);
    assert!(!store.add_handover(&chain, wrong).unwrap());
    let skipping = handover(&chain, &all[0], &all[16]);
    assert!(!store.add_handover(&chain, skipping).unwrap());

    for checkpoint in [8, 16, 24] {
        let cert = handover(&chain, &all[checkpoint - 8], &all[checkpoint]);
        assert!(store.add_handover(&chain, cert.clone()).unwrap());
        assert!(!store.add_handover(&chain, cert).unwrap(), "only once");
    }
    let served = store.chain_for(EpochId(29)).expect("the skip chain");
    assert_eq!(epochs(&served), vec![0, 8, 16, 24, 25, 26, 27, 28, 29, 30]);
    for link in &served[1..4] {
        assert!(matches!(link.proof, SealProof::Handover(_)));
    }
    assert!(
        store.get(EpochId(13)).is_none(),
        "seals between checkpoints are dropped"
    );
    assert!(store.get(EpochId(8)).is_some(), "checkpoints are kept");
    assert!(store.checkpoint_awaiting_handover().is_none());

    // The same after a restart, from the file alone.
    drop(store);
    let mut store = SealChainStore::open(&dir, chain, NETWORK, EpochId(31));
    assert_eq!(
        epochs(&store.chain_for(EpochId(29)).expect("after a restart")),
        epochs(&served)
    );
    assert_eq!(store.last_seal_id(&chain), all[30].seal_id(&chain));

    // The next checkpoint waits for its handover, and every seal after the last handed-over
    // one is kept until it comes.
    let mut prev = all[30].clone();
    for epoch in 31..=36 {
        let link = link_after(&chain, Some(&prev), epoch);
        store.append(link.clone(), &BTreeMap::new()).unwrap();
        all.push(link.clone());
        prev = link;
    }
    let (from, to) = store.checkpoint_awaiting_handover().expect("checkpoint 32");
    assert_eq!((from.header.epoch.0, to.header.epoch.0), (24, 32));
    assert!(store.get(EpochId(25)).is_some());
    let cert = handover(&chain, &all[24], &all[32]);
    assert!(store.add_handover(&chain, cert).unwrap());
    assert!(store.get(EpochId(25)).is_none());
    assert_eq!(
        epochs(&store.chain_for(EpochId(35)).expect("the skip chain")),
        vec![0, 8, 16, 24, 32, 33, 34, 35, 36]
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A node asked for a seal it no longer keeps whole proves instead that it was decided, with
/// one link a node missing that seal can check from its own chain: the seal itself while it is
/// kept, else the handover to the next checkpoint, checked from the asker's last checkpoint.
#[test]
fn a_seal_no_longer_kept_is_proven_by_a_link_the_asker_checks_from_its_own_chain() {
    let chain = NETWORK.chain_domain();
    let dir = temp_dir("xcr_seal_chain_proof");
    let (server_dir, asker_dir) = (dir.join("server"), dir.join("asker"));
    fs::create_dir_all(&server_dir).unwrap();
    fs::create_dir_all(&asker_dir).unwrap();
    let mut server = SealChainStore::open(&server_dir, chain, NETWORK, EpochId(0));
    let mut asker = SealChainStore::open(&asker_dir, chain, NETWORK, EpochId(0));
    let mut all: Vec<SealLink> = Vec::new();
    for epoch in 0..=30 {
        let link = link_after(&chain, all.last(), epoch);
        server.append(link.clone(), &BTreeMap::new()).unwrap();
        if epoch <= 12 {
            asker.append(link.clone(), &BTreeMap::new()).unwrap();
        }
        all.push(link);
    }
    for checkpoint in [8, 16, 24] {
        let cert = handover(&chain, &all[checkpoint - 8], &all[checkpoint]);
        assert!(server.add_handover(&chain, cert).unwrap());
    }

    // A recent seal is its own proof, checked from the seal before it.
    let recent = server.proof_of(EpochId(27)).expect("kept whole");
    assert_eq!(recent.header.epoch, EpochId(27));
    assert!(matches!(recent.proof, SealProof::Certified(_)));
    let tip = server.tip_before(&recent).expect("the seal before it");
    assert_eq!(tip.seal_id, all[26].seal_id(&chain));

    // Seal 13 is gone: the handover from checkpoint 8 to checkpoint 16 proves the network
    // went past it, and the asker (last seal 12) checks it from its checkpoint 8.
    let skip = server.proof_of(EpochId(13)).expect("a handover link");
    assert_eq!(skip.header.epoch, EpochId(16));
    let SealProof::Handover(cert) = &skip.proof else {
        panic!("a handover proof")
    };
    let tip = asker.tip_before(&skip).expect("the asker's checkpoint");
    assert_eq!(tip.seal_id, all[8].seal_id(&chain));
    assert_eq!(cert.from_seal_id, tip.seal_id);
    assert_eq!(tip.next_epoch, EpochId(9));

    // A checkpoint whose seal is kept only with its handover is proven the same way.
    let at_checkpoint = server.proof_of(EpochId(16)).expect("the checkpoint");
    assert_eq!(at_checkpoint.header.epoch, EpochId(16));
    assert!(matches!(at_checkpoint.proof, SealProof::Handover(_)));

    // Nothing proves a seal the server never had.
    assert!(server.proof_of(EpochId(31)).is_none());
    let _ = fs::remove_dir_all(&dir);
}
