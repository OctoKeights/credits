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

//! Canonical Century Re-Implementation Vectors (`docs/FORMAL_SPECIFICATION.md` §7).
//!
//! Pins deterministic byte-for-byte golden test vectors across every foundational consensus,
//! post-quantum, PoNC, storage, and Reed-Solomon primitive so any future century's independent
//! client implementation can verify exact bit-level agreement from scratch.

use xcr_crypto::{ForsStatelessKeypair, Keypair, SignatureScheme, domain_hash};
use xcr_ponc::{
    PoncVmConfig, canonical_cpu_share_weight_at_q8, digest_difficulty_q8, execute_ponc_vm,
};
use xcr_sdk::{
    encode_century_bytes, format_century_backup_plate, hex_encode, recover_century_backup,
};
use xcr_storage::{RadixMerkleSet, smt_branch_hash, smt_leaf_hash};
use xcr_types::{Address, Amount, EpochId, FeeSplit, Hash32, StateCommitment};

const CANONICAL_SEED_32: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// Proves CLAIM-SAFE-15.
#[test]
fn canonical_century_reimplementation_vectors_are_bit_exact() {
    // 1. Canonical `domain_hash` framing:
    let dh = domain_hash("XCR.SPEC.VECTOR.V1", &[b"alpha", b"beta"]);
    assert_eq!(
        dh.to_hex(),
        "813ad590f63edef9d9278bad3c34fe620665313d67c353e8b0e7abe8547f13d7"
    );

    // 2. Hybrid Schnorr25519 + ML-DSA-65 bundle commitment & `address:` address:
    let hybrid_kp = Keypair::from_seed(
        SignatureScheme::HybridSchnorr25519MlDsa65,
        CANONICAL_SEED_32,
    );
    assert_eq!(
        hybrid_kp.public_key().merkle_root.to_hex(),
        "a1d9b3e27bcd9381f13aae9b1cd658f50e3af6b8d78f9966b1abd5155d54ee39"
    );
    assert_eq!(
        hex_encode(hybrid_kp.address().as_bytes()),
        "8a4da1decd343bc18707b53146452f4b591a4b9467dde9e18f3da9141a92e07b"
    );

    // 3. Post-lattice `ForsStateless` (`FORS-SHA256-32x8`) public root:
    let fors_kp = ForsStatelessKeypair::from_seed(CANONICAL_SEED_32);
    assert_eq!(
        fors_kp.public_key().root.to_hex(),
        "6ac507d162fdd6d6081036478a7d780efa6ac50b10231c8129d9cad7f7d21351"
    );

    // 4. PoNC CPU VM (`devnet_profile`: 4,096 words, 256 rounds), Q8.8 difficulty, and weight:
    let worker = Address::from_bytes([0x01; 32]);
    let epoch_seed = Hash32::from_bytes([0xaa; 32]);
    let ponc_out = execute_ponc_vm(&epoch_seed, &worker, 7, 0, &PoncVmConfig::devnet_profile());
    assert_eq!(
        ponc_out.to_hex(),
        "b418a829ed7d86fd7d564f482fb88a02f296ed858d0718dec7e9766c9df3de7f"
    );
    assert_eq!(digest_difficulty_q8(&ponc_out), 151);
    assert_eq!(canonical_cpu_share_weight_at_q8(&ponc_out, 0), 71);

    // 5. Canonical compressed binary `RadixMerkleSet` root:
    let k0 = Hash32::from_bytes([0x00; 32]);
    let k1 = Hash32::from_bytes([0x80; 32]);
    let mut smt = RadixMerkleSet::new();
    smt.insert(k1);
    smt.insert(k0);
    assert_eq!(
        smt.root(),
        smt_branch_hash(0, &smt_leaf_hash(&k0), &smt_leaf_hash(&k1))
    );
    assert_eq!(
        smt.root().to_hex(),
        "d06e898a332569ff4416214bde8f1185243363e97a07b855c00923fbd32d5d0e"
    );

    // 6. `RS(44, 36)` over `GF(2^8)` (`0x11D`) Century Backup tag + parity tail (`bytes[32..44]`):
    let code44 = encode_century_bytes(&CANONICAL_SEED_32);
    assert_eq!(hex_encode(&code44[32..44]), "afe0f6a9aea4e39597159a18");
    let plate = format_century_backup_plate(&CANONICAL_SEED_32);
    assert_eq!(
        recover_century_backup(&plate).unwrap().as_bytes(),
        &CANONICAL_SEED_32
    );

    // 7. FeeSplit & Versioned StateCommitment invariants:
    let fs = FeeSplit::compute(Amount::from_bits(1_000));
    assert_eq!(
        (
            fs.worker_reward.bits(),
            fs.endurance_deposit.bits(),
            fs.burned.bits()
        ),
        (700, 150, 150)
    );
    assert_eq!(EpochId(0).0, 0);
    let sc = StateCommitment::V1_256(dh);
    assert_eq!(sc.bit_width(), 256);
    assert_eq!(StateCommitment::from_bytes(&sc.to_bytes()), Some(sc));
}
