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

use super::*;

fn sample() -> EpochStateSnapshot {
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x5a; 32]);
    let bundle = kp.hybrid_key_bundle().unwrap().clone();
    EpochStateSnapshot {
        active_epoch: EpochId(7),
        active_epoch_seed: Hash32::from_bytes([3; 32]),
        endurance_balance: Amount::from_bits(1_234),
        unsettled_fee_bits: 5_678,
        members: vec![QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 42,
            wan_rtt_ms: 165,
        }],
        bundles: vec![bundle],
    }
}

#[test]
fn epoch_state_round_trips_and_rejects_damage() {
    let state = sample();
    let bytes = state.encode();
    assert_eq!(EpochStateSnapshot::decode(&bytes), Some(state));
    for i in [0, 9, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        assert_eq!(EpochStateSnapshot::decode(&bad), None, "flip at {i}");
    }
    assert_eq!(EpochStateSnapshot::decode(&bytes[..bytes.len() - 1]), None);
    assert_eq!(EpochStateSnapshot::decode(&[]), None);
}

#[test]
fn epoch_state_file_saves_atomically_and_loads() {
    let dir = std::env::temp_dir().join(format!("xcr_epoch_state_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(load_epoch_state(&dir), None);
    save_epoch_state(&dir, &sample()).unwrap();
    let mut next = sample();
    next.unsettled_fee_bits = 9;
    save_epoch_state(&dir, &next).unwrap();
    assert_eq!(load_epoch_state(&dir), Some(next));
    assert!(!dir.join(format!("{EPOCH_STATE_FILE}.tmp")).exists());
    let _ = fs::remove_dir_all(&dir);
}
