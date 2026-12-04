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

//! Wire-format tests for RPC messages.

#![allow(unused_imports)]

use super::*;
use std::net::SocketAddr;

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, STEALTH_KEM_CT_BYTES, STEALTH_META_ADDRESS_BYTES,
    SignatureScheme,
};
use xcr_types::{Address, Amount, EpochId, Hash32, Transaction, TransactionKind};

mod telemetry_wire_tests {
    use super::*;

    fn sample() -> NodeRpcResponse {
        NodeRpcResponse::NetworkTelemetry {
            epoch: EpochId(2331),
            circulating_supply: Amount::from_bits(233_099_688_684),
            total_burned: Amount::from_bits(311_316),
            finalized_tx_count: 687,
            state_root: Hash32([7; 32]),
            validator_address: Address([9; 32]),
            connected_peers: 4,
            active_miners: 8,
            peers_seen_24h: 11,
        }
    }

    fn counts(r: &NodeRpcResponse) -> (u32, u32, u32) {
        match r {
            NodeRpcResponse::NetworkTelemetry {
                connected_peers,
                active_miners,
                peers_seen_24h,
                ..
            } => (*connected_peers, *active_miners, *peers_seen_24h),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn telemetry_carries_both_peer_counts() {
        let bytes = sample().encode();
        assert_eq!(
            counts(&NodeRpcResponse::decode(&bytes).unwrap()),
            (4, 8, 11)
        );
    }

    #[test]
    fn telemetry_from_an_older_node_still_decodes() {
        // Older nodes end the reply after `active_miners`.
        let bytes = sample().encode();
        let old = &bytes[..bytes.len() - 4];
        assert_eq!(counts(&NodeRpcResponse::decode(old).unwrap()), (4, 8, 4));
        // Anything else stays malformed.
        assert!(NodeRpcResponse::decode(&bytes[..bytes.len() - 2]).is_none());
    }
}

/// The retired phone-mining messages still decode, so a node can refuse them by name.
mod retired_mining_wire_tests {
    use super::*;

    #[test]
    fn mining_job_and_share_submission_round_trip() {
        let req = NodeRpcRequest::GetMiningJob;
        let bytes = req.encode();
        assert_eq!(bytes, vec![160]);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));

        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([9; 32]),
        };
        let req = NodeRpcRequest::SubmitEarnOnlyShare {
            epoch: EpochId(1_440),
            nonce: 0xdead_beef,
            signal_bits: 0,
            author_pubkey: pk,
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 161);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
        // Trailing bytes are refused, as for every request.
        let mut long = bytes.clone();
        long.push(0);
        assert!(NodeRpcRequest::decode(&long).is_none());

        let resp = NodeRpcResponse::MiningJob {
            epoch: EpochId(1_440),
            epoch_seed: Hash32([3; 32]),
            min_cpu_zero_bits: 8,
            scratchpad_words: 262_144,
            rounds: 4_096,
            ms_left_in_epoch: 41_000,
            mining_open: true,
        };
        let bytes = resp.encode();
        assert_eq!(bytes[0], 95);
        assert_eq!(bytes.len(), resp.encoded_size_hint());
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 2;
        assert!(NodeRpcResponse::decode(&bad).is_none());
    }
}

mod limited_key_state_wire_tests {
    use super::*;

    #[test]
    fn limited_key_state_query_and_reply_round_trip() {
        let ids = vec![Hash32([1; 32]), Hash32([2; 32])];
        let req = NodeRpcRequest::GetLimitedKeyStates {
            session_ids: ids.clone(),
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 101);
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));

        let resp = NodeRpcResponse::LimitedKeyStates {
            states: vec![
                (ids[0], Amount::from_bits(1_500_000), false),
                (ids[1], Amount::ZERO, true),
            ],
        };
        let bytes = resp.encode();
        assert_eq!(bytes[0], 61);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
        // A revoked flag other than 0 or 1 is malformed.
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 2;
        assert!(NodeRpcResponse::decode(&bad).is_none());

        // Queries are bounded.
        let mut big = vec![101u8, (MAX_LIMITED_KEY_QUERY + 1) as u8];
        big.extend(std::iter::repeat_n(0u8, 32 * (MAX_LIMITED_KEY_QUERY + 1)));
        assert!(NodeRpcRequest::decode(&big).is_none());
    }
}

mod limited_key_grant_size_tests {
    use super::*;

    fn spend_with_grant_len(len: usize) -> NodeRpcRequest {
        NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: vec![7; len],
            session_id: Hash32([1; 32]),
            spend_id: Hash32([2; 32]),
            recipient: Address([3; 32]),
            amount: Amount::from_bits(1_000_000),
            fee: Amount::from_bits(500),
            spend_salt: [4; 16],
            actor_pubkey: PublicKey {
                scheme: SignatureScheme::PocketSchnorr25519,
                merkle_root: Hash32([5; 32]),
            },
            actor_sig65: vec![6; 65],
            sponsor: None,
        }
    }

    #[test]
    fn a_grant_signed_by_a_hybrid_wallet_fits_on_the_wire() {
        let req = spend_with_grant_len(MAX_LIMITED_KEY_GRANT_BYTES);
        assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));
        let too_big = spend_with_grant_len(MAX_LIMITED_KEY_GRANT_BYTES + 1);
        let mut out = Vec::new();
        too_big.encode_into(&mut out);
        assert!(NodeRpcRequest::decode(&out).is_none());
    }
}

mod cancellable_send_wire_tests {
    use super::*;

    #[test]
    fn cancellable_send_requests_and_reply_round_trip_on_their_own_tags() {
        let kp = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::PocketSchnorr25519,
            [3; 32],
        );
        let pk = kp.public_key();
        let create = NodeRpcRequest::CreateCancellableSend {
            send_id: Hash32([1; 32]),
            sender: pk.to_address(),
            sender_pubkey: pk,
            recipient: Address::from_bytes([2; 32]),
            amount: Amount::from_bits(250_000_000),
            cancel_until_unix: 1_900_000_000,
            fee: Amount::from_bits(10),
            salt: [4; 16],
            sig: vec![5; 65],
        };
        let cancel = NodeRpcRequest::CancelCancellableSend {
            send_id: Hash32([1; 32]),
            sender: pk.to_address(),
            sender_pubkey: pk,
            sig: vec![6; 65],
        };
        let list = NodeRpcRequest::GetCancellableSends {
            address: Address::from_bytes([2; 32]),
        };
        for (req, tag) in [(create, 150u8), (cancel, 151), (list, 152)] {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        let reply = NodeRpcResponse::CancellableSends {
            now_unix: 1_899_999_000,
            settle_grace_secs: 300,
            sends: vec![(
                Hash32([1; 32]),
                Address::from_bytes([7; 32]),
                Address::from_bytes([2; 32]),
                Amount::from_bits(250_000_000),
                1_900_000_000,
            )],
        };
        let bytes = reply.encode();
        assert_eq!(bytes[0], 90);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(reply));

        // Replies are bounded.
        let mut big = vec![90u8];
        big.extend_from_slice(&[0; 16]);
        big.push((MAX_CANCELLABLE_SENDS_REPLY + 1) as u8);
        big.extend(std::iter::repeat_n(
            0u8,
            112 * (MAX_CANCELLABLE_SENDS_REPLY + 1),
        ));
        assert!(NodeRpcResponse::decode(&big).is_none());
    }
}

mod retired_tag_tests {
    use super::*;

    /// The original RingCT pool's tags stay unused: a frame an old wallet or node sends with one
    /// of them is refused like any unknown message, never read as something else.
    #[test]
    fn retired_original_pool_tags_are_refused() {
        for tag in RETIRED_REQUEST_TAGS {
            let mut frame = vec![tag];
            frame.extend_from_slice(&[0u8; 400]);
            assert_eq!(NodeRpcRequest::decode(&frame), None, "request tag {tag}");
            assert_eq!(NodeRpcRequest::decode(&[tag]), None, "request tag {tag}");
        }
        for tag in RETIRED_RESPONSE_TAGS {
            let mut frame = vec![tag];
            frame.extend_from_slice(&[0u8; 64]);
            assert_eq!(NodeRpcResponse::decode(&frame), None, "response tag {tag}");
        }
    }
}

mod htlc_by_id_wire_tests {
    use super::*;

    #[test]
    fn get_htlc_by_id_round_trips_and_rejects_malformed_lengths() {
        let req = NodeRpcRequest::GetHtlcById {
            escrow_id: Hash32::from_bytes([0xa5; 32]),
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 92);
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));
        assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut padded = bytes;
        padded.push(0);
        assert!(NodeRpcRequest::decode(&padded).is_none());

        let wrapped = NodeRpcRequest::WithCookie {
            cookie: [1, 2, 3, 4, 5, 6, 7, 8],
            inner: Box::new(req),
        };
        assert_eq!(NodeRpcRequest::decode(&wrapped.encode()), Some(wrapped));
    }
}
