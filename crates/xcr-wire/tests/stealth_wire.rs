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

//! Round-trips every hybrid stealth message (`docs/QUANTUM_READINESS.md` item 9) through its wire
//! encoding with real ML-KEM ciphertexts and hybrid claim signatures, and checks that wrong-size
//! ciphertexts are refused.

use xcr_crypto::{PublicKey, SignatureScheme, StealthKeypair, derive_stealth_output};
use xcr_types::{Address, Amount, Hash32};
use xcr_wire::p2p::P2pMessage;
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

#[allow(clippy::type_complexity)]
fn sample() -> (
    Address,
    [u8; 32],
    u8,
    Vec<u8>,
    [u8; 32],
    [u8; 32],
    Vec<u8>,
    Address,
) {
    let bob = StealthKeypair::from_seed(&[0x61; 32]);
    let (out, kdf) = derive_stealth_output(&bob.meta_address(), &[0x62; 32]).unwrap();
    let pocket = Address::from_bytes([0x63; 32]);
    let sig = bob.sign_claim(
        &xcr_consensus::NetworkProfile::LocalDevnet.chain_domain(),
        &out.one_time_address,
        &pocket,
    );
    (
        out.one_time_address,
        out.ephemeral_pub,
        out.view_tag,
        out.kem_ciphertext,
        bob.meta_address().spend_pub,
        kdf,
        sig,
        pocket,
    )
}

fn claimant() -> PublicKey {
    PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32::from_bytes([0x64; 32]),
    }
}

#[test]
fn rpc_stealth_messages_round_trip() {
    let (ota, eph, vt, ct, spend_pub, kdf, sig, pocket) = sample();
    let requests = [
        NodeRpcRequest::AnnounceStealthOutput {
            one_time_address: ota,
            ephemeral_pub: eph,
            view_tag: vt,
            kem_ciphertext: ct.clone(),
        },
        NodeRpcRequest::AnnounceStealthOutputV2 {
            one_time_address: ota,
            ephemeral_pub: eph,
            view_tag: vt,
            encrypted_memo: vec![7; 20],
            kem_ciphertext: ct.clone(),
        },
        NodeRpcRequest::ClaimStealthUtxo {
            one_time_address: ota,
            claimant_pocket: pocket,
            claimant_pubkey: claimant(),
            spend_pub,
            kdf,
            claim_signature: sig.clone(),
        },
    ];
    for req in requests {
        assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));
    }

    let amount = Amount::from_credits(3).unwrap();
    let responses = [
        NodeRpcResponse::StealthOutputs {
            outputs: vec![(ota, amount, eph, vt, ct.clone()); 32],
        },
        NodeRpcResponse::StealthOutputsV2 {
            outputs: vec![(ota, amount, eph, vt, vec![1; 40], ct.clone()); 32],
        },
    ];
    for resp in responses {
        let bytes = resp.encode();
        // A full page of 32 hybrid outputs still fits one 64 KiB transport packet.
        assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
    }

    // A ciphertext of the wrong size is refused.
    let short = NodeRpcRequest::AnnounceStealthOutput {
        one_time_address: ota,
        ephemeral_pub: eph,
        view_tag: vt,
        kem_ciphertext: ct[1..].to_vec(),
    };
    assert_eq!(NodeRpcRequest::decode(&short.encode()), None);
}

#[test]
fn p2p_stealth_messages_round_trip() {
    let (ota, eph, vt, ct, ..) = sample();
    let messages = [
        P2pMessage::GossipStealthOutput {
            one_time_address: ota,
            ephemeral_pub: eph,
            view_tag: vt,
            kem_ciphertext: ct.clone(),
        },
        P2pMessage::GossipStealthOutputV2 {
            one_time_address: ota,
            ephemeral_pub: eph,
            view_tag: vt,
            encrypted_memo: vec![9; 16],
            kem_ciphertext: ct.clone(),
        },
    ];
    for msg in messages {
        assert_eq!(P2pMessage::decode(&msg.encode()), Some(msg));
    }
    let short = P2pMessage::GossipStealthOutput {
        one_time_address: ota,
        ephemeral_pub: eph,
        view_tag: vt,
        kem_ciphertext: vec![0; 10],
    };
    assert_eq!(P2pMessage::decode(&short.encode()), None);
}

#[test]
fn stealth_directory_messages_round_trip() {
    let meta = StealthKeypair::from_seed(&[0x71; 32]).meta_address();
    let id = meta.id();
    for req in [
        NodeRpcRequest::PublishStealthAddress {
            meta_bytes: meta.to_bytes(),
        },
        NodeRpcRequest::LookupStealthAddress { id },
    ] {
        assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));
    }
    for resp in [
        NodeRpcResponse::StealthAddressPublished { id },
        NodeRpcResponse::StealthAddressLookup {
            id,
            meta_bytes: meta.to_bytes(),
        },
        NodeRpcResponse::StealthAddressLookup {
            id,
            meta_bytes: Vec::new(),
        },
    ] {
        assert_eq!(NodeRpcResponse::decode(&resp.encode()), Some(resp));
    }
    for msg in [
        P2pMessage::GossipStealthAddress {
            meta_bytes: meta.to_bytes(),
        },
        P2pMessage::RequestStealthAddress { id },
    ] {
        assert_eq!(P2pMessage::decode(&msg.encode()), Some(msg));
    }
    // A truncated address is refused on the wire.
    let short = NodeRpcRequest::PublishStealthAddress {
        meta_bytes: meta.to_bytes()[1..].to_vec(),
    };
    assert_eq!(NodeRpcRequest::decode(&short.encode()), None);
}
