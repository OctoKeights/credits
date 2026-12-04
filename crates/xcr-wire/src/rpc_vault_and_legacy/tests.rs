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

//! Hand-built vault, legacy split, cookie and genesis header messages: each comes back
//! unchanged, and the ones past a limit are refused. `rpc/wire_tests.rs` checks every message
//! the tables describe.

use super::*;
use crate::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_crypto::SignatureScheme;
use xcr_types::LEGACY_NOTE_SEALED_BYTES;

#[test]
fn vault_legacy_cookie_and_genesis_header_rpcs_roundtrip_exact() {
    let kp = xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x15; 32]);
    let pk = kp.public_key();
    let owner = kp.address();
    let alloc1 = LegacyAllocation {
        destination: Address::from_bytes([0x21; 32]),
        share_bps: 6_000,
        ephemeral_pub: [0x31; 32],
        view_tag: 7,
        kem_ciphertext: vec![0x42; LEGACY_KEM_CT_BYTES],
        sealed_note: [0x55; LEGACY_NOTE_SEALED_BYTES],
    };
    let alloc2 = LegacyAllocation {
        destination: Address::from_bytes([0x22; 32]),
        share_bps: 4_000,
        ephemeral_pub: [0; 32],
        view_tag: 0,
        kem_ciphertext: Vec::new(),
        sealed_note: [0; LEGACY_NOTE_SEALED_BYTES],
    };
    let policy = LegacySplitPolicy {
        owner,
        allocations: vec![alloc1.clone(), alloc2.clone()],
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::from_bytes([0x77; 32]),
    };

    let requests = vec![
        NodeRpcRequest::WithCookie {
            cookie: [1, 2, 3, 4, 5, 6, 7, 8],
            inner: Box::new(NodeRpcRequest::GetPqPoolNotes { start_index: 0 }),
        },
        NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id: Hash32([1; 32]),
            owner,
            owner_pubkey: pk,
            amount: Amount::from_credits(100).unwrap(),
            timelock_ms: 86_400_000,
            fee: Amount::from_bits(10),
            salt: [2; 16],
            sig: vec![3; 65],
        }),
        NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id: Hash32([4; 32]),
            owner,
            owner_pubkey: pk,
            destination: Address::from_bytes([5; 32]),
            amount: Amount::from_credits(25).unwrap(),
            fee: Amount::from_bits(10),
            salt: [6; 16],
            sig: vec![7; 65],
        }),
        NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
            tx_id: Hash32([8; 32]),
            owner,
            withdrawal_id: 1,
            actor_pubkey: pk,
            is_guardian_wots: true,
            salt: [9; 16],
            sig: vec![10; 2469],
        }),
        NodeRpcRequest::GetVaultState { owner },
        NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
            tx_id: Hash32([11; 32]),
            owner,
            owner_pubkey: pk,
            clear: false,
            policy: Some(policy),
            fee: Amount::from_bits(10),
            salt: [12; 16],
            sig: vec![13; 65],
        }),
        NodeRpcRequest::HeartbeatPing(HeartbeatPingWire {
            tx_id: Hash32([14; 32]),
            owner,
            owner_pubkey: pk,
            epoch: EpochId(99),
            salt: [15; 16],
            sig: vec![16; 65],
        }),
        NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
            tx_id: Hash32([17; 32]),
            owner,
            actor_pubkey: pk,
            is_guardian_wots: false,
            epoch: EpochId(100),
            salt: [18; 16],
            sig: vec![19; 65],
        }),
        NodeRpcRequest::GetOwnLegacyStatus(LegacyStatusQueryWire {
            owner,
            owner_pubkey: pk,
            epoch: EpochId(101),
            sig: vec![20; 65],
        }),
        NodeRpcRequest::GetFinalizedLegacies { start_index: 5 },
        NodeRpcRequest::UnlockGenesisWithHeaders {
            headers: (0..9u8).map(|i| [0xa0 | i; 80]).collect(),
        },
    ];

    for req in requests {
        let raw = req.encode();
        assert_eq!(NodeRpcRequest::decode(&raw), Some(req));
    }

    let responses = vec![
        NodeRpcResponse::RetryWithCookie {
            cookie: [9, 8, 7, 6, 5, 4, 3, 2],
        },
        NodeRpcResponse::ContractPending {
            op_id: Hash32([7u8; 32]),
            retry_after_ms: 250,
        },
        NodeRpcResponse::VaultInfo(VaultInfoWire {
            owner,
            balance: Amount::from_credits(75).unwrap(),
            timelock_ms: 86_400_000,
            now_ms: 1_799_000_000_000,
            has_active_guardian: true,
            pending: vec![(
                1,
                Address::from_bytes([5; 32]),
                Amount::from_credits(25).unwrap(),
                1_799_086_400_000,
            )],
            next_withdrawal_id: 2,
        }),
        NodeRpcResponse::LegacyOwnerStatus(LegacyOwnerStatusWire {
            owner,
            has_policy: true,
            recipient_count: 2,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            last_active_epoch: 10,
            claim_started_epoch: Some(525_615),
            finalized_epoch: None,
            active_epoch: 525_700,
        }),
        NodeRpcResponse::FinalizedLegacyPage {
            total_finalized: 1,
            start_index: 0,
            entries: vec![FinalizedLegacyEntryWire {
                deceased_owner: owner,
                finalized_epoch: 568_820,
                pool_owner_commitment: Hash32::from_bytes([0x77; 32]),
                allocations: vec![alloc1, alloc2],
            }],
        },
    ];

    for resp in responses {
        let raw = resp.encode();
        assert_eq!(NodeRpcResponse::decode(&raw), Some(resp));
    }
}

#[test]
fn unlock_genesis_with_headers_is_bounded_and_refuses_the_old_header_pair() {
    use xcr_consensus::{MAX_GENESIS_CHAIN_HEADERS, MIN_GENESIS_CHAIN_HEADERS};
    let request = |n: usize| NodeRpcRequest::UnlockGenesisWithHeaders {
        headers: (0..n).map(|i| [i as u8; 80]).collect(),
    };
    for n in [MIN_GENESIS_CHAIN_HEADERS, MAX_GENESIS_CHAIN_HEADERS] {
        let raw = request(n).encode();
        assert_eq!(raw.len(), 1 + 2 + n * 80);
        assert_eq!(NodeRpcRequest::decode(&raw), Some(request(n)));
        // The loopback admin wrapper every caller uses carries the largest proof.
        let wrapped = NodeRpcRequest::WithAdminToken {
            token: [7; 32],
            inner: Box::new(request(n)),
        };
        assert_eq!(NodeRpcRequest::decode(&wrapped.encode()), Some(wrapped));
    }

    let mut raw = Vec::new();
    for n in [
        0,
        2,
        MIN_GENESIS_CHAIN_HEADERS - 1,
        MAX_GENESIS_CHAIN_HEADERS + 1,
    ] {
        raw.clear();
        request(n).encode_into(&mut raw);
        assert!(NodeRpcRequest::decode(&raw).is_none(), "{n} headers");
    }
    let good = request(8).encode();
    assert!(NodeRpcRequest::decode(&good[..good.len() - 80]).is_none());
    let mut trailing = good.clone();
    trailing.extend_from_slice(&[0u8; 80]);
    assert!(NodeRpcRequest::decode(&trailing).is_none());

    // The retired request: tag 190 followed by exactly two headers and no count.
    let mut legacy = vec![190u8];
    legacy.extend_from_slice(&[0xaa; 80]);
    legacy.extend_from_slice(&[0xbb; 80]);
    assert_eq!(legacy.len(), 161);
    assert!(NodeRpcRequest::decode(&legacy).is_none());
}

fn allocation(share_bps: u16, kem_len: usize) -> LegacyAllocation {
    LegacyAllocation {
        destination: Address::from_bytes([0x21; 32]),
        share_bps,
        ephemeral_pub: [0x31; 32],
        view_tag: 7,
        kem_ciphertext: vec![0x42; kem_len],
        sealed_note: [0x55; LEGACY_NOTE_SEALED_BYTES],
    }
}

fn set_policy(clear: bool, allocations: Option<Vec<LegacyAllocation>>) -> NodeRpcRequest {
    NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id: Hash32([11; 32]),
        owner: Address::from_bytes([1; 32]),
        owner_pubkey: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([2; 32]),
        },
        clear,
        policy: allocations.map(|allocations| LegacySplitPolicy {
            owner: Address::from_bytes([1; 32]),
            allocations,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32([0x77; 32]),
        }),
        fee: Amount::from_bits(10),
        salt: [12; 16],
        sig: vec![13; 65],
    })
}

fn sent(request: &NodeRpcRequest) -> Vec<u8> {
    let mut raw = Vec::new();
    request.encode_into(&mut raw);
    raw
}

#[test]
fn a_legacy_policy_request_clears_or_sets_and_its_shares_are_checked() {
    let kem = LEGACY_KEM_CT_BYTES;
    let accepted = [
        set_policy(true, None),
        set_policy(false, Some(vec![allocation(10_000, 0)])),
        set_policy(false, Some(vec![allocation(1, kem); MAX_LEGACY_RECIPIENTS])),
    ];
    for request in accepted {
        assert_eq!(NodeRpcRequest::decode(&sent(&request)), Some(request));
    }
    let refused = [
        // Neither clears nor sets; does both.
        set_policy(false, None),
        set_policy(true, Some(vec![allocation(10_000, 0)])),
        // No recipients; too many.
        set_policy(false, Some(Vec::new())),
        set_policy(
            false,
            Some(vec![allocation(1, 0); MAX_LEGACY_RECIPIENTS + 1]),
        ),
        // A share outside 1..=10,000 basis points.
        set_policy(false, Some(vec![allocation(0, 0)])),
        set_policy(false, Some(vec![allocation(10_001, 0)])),
        // A ciphertext that is neither absent nor whole.
        set_policy(false, Some(vec![allocation(5, kem - 1)])),
        set_policy(false, Some(vec![allocation(5, kem + 1)])),
    ];
    for request in refused {
        assert_eq!(NodeRpcRequest::decode(&sent(&request)), None, "{request:?}");
    }
}

#[test]
fn a_cookie_wraps_any_request_but_another_cookie() {
    let cookie = |inner: NodeRpcRequest| NodeRpcRequest::WithCookie {
        cookie: [1, 2, 3, 4, 5, 6, 7, 8],
        inner: Box::new(inner),
    };
    let admin = cookie(NodeRpcRequest::WithAdminToken {
        token: [5; 32],
        inner: Box::new(NodeRpcRequest::GetStatus),
    });
    assert_eq!(NodeRpcRequest::decode(&sent(&admin)), Some(admin));
    let nested = cookie(cookie(NodeRpcRequest::GetStatus));
    assert_eq!(NodeRpcRequest::decode(&sent(&nested)), None);
    // An admin request cannot carry a cookie either.
    let inside_admin = NodeRpcRequest::WithAdminToken {
        token: [5; 32],
        inner: Box::new(cookie(NodeRpcRequest::GetStatus)),
    };
    assert_eq!(NodeRpcRequest::decode(&sent(&inside_admin)), None);
}

#[test]
fn replies_past_their_limits_are_refused() {
    let vault = |pending: usize| {
        NodeRpcResponse::VaultInfo(VaultInfoWire {
            pending: vec![(1, Address::from_bytes([5; 32]), Amount::from_bits(25), 9); pending],
            ..VaultInfoWire::default()
        })
    };
    let status = |recipient_count: u8| {
        NodeRpcResponse::LegacyOwnerStatus(LegacyOwnerStatusWire {
            recipient_count,
            ..LegacyOwnerStatusWire::default()
        })
    };
    let page =
        |entries: usize, allocations: Vec<LegacyAllocation>| NodeRpcResponse::FinalizedLegacyPage {
            total_finalized: 1,
            start_index: 0,
            entries: vec![
                FinalizedLegacyEntryWire {
                    deceased_owner: Address::from_bytes([1; 32]),
                    finalized_epoch: 568_820,
                    pool_owner_commitment: Hash32([0x77; 32]),
                    allocations,
                };
                entries
            ],
        };
    let most = MAX_LEGACY_RECIPIENTS;
    let cases = [
        (vault(MAX_VAULT_PENDING_WIRE), true),
        (vault(MAX_VAULT_PENDING_WIRE + 1), false),
        (status(most as u8), true),
        (status(most as u8 + 1), false),
        (
            page(MAX_FINALIZED_LEGACY_PAGE, vec![allocation(1, 0)]),
            true,
        ),
        (
            page(MAX_FINALIZED_LEGACY_PAGE + 1, vec![allocation(1, 0)]),
            false,
        ),
        (page(1, Vec::new()), false),
        (page(1, vec![allocation(1, 0); most + 1]), false),
    ];
    for (reply, accepted) in cases {
        let mut raw = Vec::new();
        reply.encode_into(&mut raw);
        assert_eq!(NodeRpcResponse::decode(&raw), accepted.then_some(reply));
    }
}

/// The unsigned legacy requests are gone (XCR-12): a `BeginLegacyClaim` or
/// `FinalizeLegacyDistribution` naming any account (tags 186 and 188), and a `GetLegacyStatus`
/// naming an owner or none (tag 189), exactly as old wallets sent them, decode as nothing.
#[test]
fn retired_unsigned_legacy_requests_no_longer_decode() {
    let owner = [0x42u8; 32];
    let mut old = Vec::new();
    for tag in [186u8, 188] {
        old.push([&[tag][..], &owner].concat());
    }
    // `GetLegacyStatus { owner: Some(..), finalized_start_index: 0 }` and `{ None, 5 }`.
    old.push([&[189u8, 1][..], &owner, &0u32.to_le_bytes()].concat());
    old.push([&[189u8, 0][..], &5u32.to_le_bytes()].concat());
    for bytes in &old {
        assert_eq!(NodeRpcRequest::decode(bytes), None, "tag {}", bytes[0]);
    }
    for tag in [186u8, 188, 189] {
        assert!(crate::rpc::RETIRED_REQUEST_TAGS.contains(&tag));
    }
}
