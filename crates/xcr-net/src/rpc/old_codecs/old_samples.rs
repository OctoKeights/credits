// SPDX-License-Identifier: Apache-2.0

//! TEMPORARY: hand-built messages for the comparison in `old_codecs.rs`, at and just past
//! every limit. Each comes with whether a decoder must take it back.

use xcr_crypto::{HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, SignatureScheme};
use xcr_types::{
    Address, Amount, EpochId, Hash32, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES,
    LegacyAllocation, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
};

use crate::rpc::offline_wire::MAX_OFFLINE_PAYMENT_WIRE_BYTES;
use crate::rpc::{
    MAX_LIMITED_KEY_GRANT_BYTES, NodeRpcRequest, NodeRpcResponse, OfflineAllowanceWire,
    OfflineClaimWire, request_table,
};
use crate::rpc_family_guardian::*;
use crate::rpc_node_update::*;
use crate::rpc_vault_and_legacy::*;
use xcr_contracts::wire::SampleMode;

type Case<T> = (&'static str, T, bool);

fn pk(b: u8) -> PublicKey {
    PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32::from_bytes([b; 32]),
    }
}

fn hash(b: u8) -> Hash32 {
    Hash32::from_bytes([b; 32])
}

fn addr(b: u8) -> Address {
    Address::from_bytes([b; 32])
}

fn allocation(share_bps: u16, kem_len: usize) -> LegacyAllocation {
    LegacyAllocation {
        destination: addr(0x21),
        share_bps,
        ephemeral_pub: [0x31; 32],
        view_tag: 7,
        kem_ciphertext: vec![0x42; kem_len],
        sealed_note: [0x55; LEGACY_NOTE_SEALED_BYTES],
    }
}

fn policy(allocations: Vec<LegacyAllocation>) -> LegacySplitPolicy {
    LegacySplitPolicy {
        owner: addr(1),
        allocations,
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        deeds_recipient_index: 0,
        pool_owner_commitment: hash(0x77),
    }
}

fn set_policy(clear: bool, policy: Option<LegacySplitPolicy>, sig_len: usize) -> NodeRpcRequest {
    NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id: hash(11),
        owner: addr(1),
        owner_pubkey: pk(2),
        clear,
        policy,
        fee: Amount::from_bits(10),
        salt: [12; 16],
        sig: vec![13; sig_len],
    })
}

fn chunk(
    manifest: usize,
    target: usize,
    index: u32,
    total: u32,
    chunk: usize,
    proof: usize,
) -> NodeRpcRequest {
    NodeRpcRequest::SeedNodeReleaseChunk(SeedNodeReleaseChunkWire {
        manifest_text: "m".repeat(manifest),
        target: "t".repeat(target),
        chunk_index: index,
        total_chunks: total,
        chunk_bytes: vec![0x42; chunk],
        merkle_proof: vec![hash(0x11); proof],
    })
}

fn cookie(inner: NodeRpcRequest) -> NodeRpcRequest {
    NodeRpcRequest::WithCookie {
        cookie: [1, 2, 3, 4, 5, 6, 7, 8],
        inner: Box::new(inner),
    }
}

fn headers(n: usize) -> NodeRpcRequest {
    NodeRpcRequest::UnlockGenesisWithHeaders {
        headers: (0..n).map(|i| [i as u8; 80]).collect(),
    }
}

pub(super) fn edge_requests() -> Vec<Case<NodeRpcRequest>> {
    let vault_sig = MAX_VAULT_OR_LEGACY_SIG_BYTES;
    let deposit = |sig_len: usize| {
        NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id: hash(1),
            owner: addr(2),
            owner_pubkey: pk(3),
            amount: Amount::from_bits(100),
            timelock_ms: 86_400_000,
            fee: Amount::from_bits(10),
            salt: [2; 16],
            sig: vec![3; sig_len],
        })
    };
    let cancel_claim = |sig_len: usize| {
        NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
            tx_id: hash(17),
            owner: addr(2),
            actor_pubkey: pk(3),
            is_guardian_wots: true,
            epoch: EpochId(100),
            salt: [18; 16],
            sig: vec![19; sig_len],
        })
    };
    let heartbeat = |sig_len: usize| {
        NodeRpcRequest::HeartbeatPing(HeartbeatPingWire {
            tx_id: hash(14),
            owner: addr(2),
            owner_pubkey: pk(3),
            epoch: EpochId(99),
            salt: [15; 16],
            sig: vec![16; sig_len],
        })
    };
    let register = |sig_len: usize| {
        NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
            tx_id: hash(1),
            owner: addr(2),
            owner_pubkey: pk(3),
            generation: 7,
            new_root: hash(4),
            active_from_unix: 1_900_000_000,
            sig: vec![5; sig_len],
        })
    };
    let adjust = |grant_len: usize| {
        NodeRpcRequest::AdjustLimitedKey(LimitedKeyAdjustWire {
            tx_id: hash(7),
            grant_bytes: vec![8; grant_len],
            version: 2,
            max_spend: Amount::from_bits(30_000_000),
            expiry_unix: 1_900_086_400,
            owner_pubkey: pk(9),
            sig: vec![10; 100],
        })
    };
    let claim = |len: usize, key: Option<PublicKey>| NodeRpcRequest::ClaimOfflinePayment {
        payment_bytes: vec![6; len],
        recipient_pubkey: key,
    };
    let ids = |n: usize| NodeRpcRequest::GetOfflineAllowances {
        allowance_ids: vec![hash(9); n],
    };
    let hybrid = HYBRID_SIGNATURE_WITH_KEY_BYTES;
    let mut cases = vec![
        (
            "OpenOfflineAllowance sig one too long",
            {
                NodeRpcRequest::OpenOfflineAllowance {
                    allowance_id: hash(1),
                    owner: addr(2),
                    owner_pubkey: pk(3),
                    amount: Amount::from_bits(20),
                    pay_until_unix: 1,
                    fee: Amount::from_bits(1),
                    salt: [4; 16],
                    sig65: vec![5; hybrid + 1],
                }
            },
            false,
        ),
        ("ClaimOfflinePayment none", claim(300, None), true),
        (
            "ClaimOfflinePayment max",
            claim(MAX_OFFLINE_PAYMENT_WIRE_BYTES, Some(pk(7))),
            true,
        ),
        (
            "ClaimOfflinePayment too long",
            claim(MAX_OFFLINE_PAYMENT_WIRE_BYTES + 1, None),
            false,
        ),
        ("GetOfflineAllowances 4", ids(4), true),
        ("GetOfflineAllowances 5", ids(5), false),
        ("GetOfflineAllowances 260", ids(260), false),
        ("RegisterGuardianKey max sig", register(hybrid), true),
        (
            "RegisterGuardianKey sig too long",
            register(hybrid + 1),
            false,
        ),
        (
            "AdjustLimitedKey max grant",
            adjust(MAX_LIMITED_KEY_GRANT_BYTES),
            true,
        ),
        (
            "AdjustLimitedKey grant too long",
            adjust(MAX_LIMITED_KEY_GRANT_BYTES + 1),
            false,
        ),
        (
            "WithCookie admin",
            cookie(NodeRpcRequest::WithAdminToken {
                token: [5; 32],
                inner: Box::new(NodeRpcRequest::GetStatus),
            }),
            true,
        ),
        (
            "WithCookie cookie",
            cookie(cookie(NodeRpcRequest::GetStatus)),
            false,
        ),
        ("WithCookie invalid inner", cookie(ids(5)), false),
        ("WithCookie headers", cookie(headers(576)), true),
        (
            "WithCookie inner too long",
            cookie(NodeRpcRequest::WithAdminToken {
                token: [5; 32],
                inner: Box::new(chunk(88 * 1024, 32, 0, 1, 32 * 1024, 16)),
            }),
            false,
        ),
        ("VaultDeposit max sig", deposit(vault_sig), true),
        ("VaultDeposit sig too long", deposit(vault_sig + 1), false),
        ("CancelLegacyClaim max sig", cancel_claim(vault_sig), true),
        (
            "CancelLegacyClaim sig too long",
            cancel_claim(vault_sig + 1),
            false,
        ),
        ("HeartbeatPing max sig", heartbeat(hybrid), true),
        ("HeartbeatPing sig too long", heartbeat(hybrid + 1), false),
        (
            "SetLegacySplitPolicy clear",
            set_policy(true, None, 65),
            true,
        ),
        (
            "SetLegacySplitPolicy neither",
            set_policy(false, None, 65),
            false,
        ),
        (
            "SetLegacySplitPolicy both",
            { set_policy(true, Some(policy(vec![allocation(10_000, 0)])), 65) },
            false,
        ),
        (
            "SetLegacySplitPolicy two",
            {
                let two = vec![allocation(6_000, LEGACY_KEM_CT_BYTES), allocation(4_000, 0)];
                set_policy(false, Some(policy(two)), 65)
            },
            true,
        ),
        (
            "SetLegacySplitPolicy most",
            {
                let most = vec![allocation(1, LEGACY_KEM_CT_BYTES); MAX_LEGACY_RECIPIENTS];
                set_policy(false, Some(policy(most)), hybrid)
            },
            true,
        ),
        (
            "SetLegacySplitPolicy too many",
            {
                let many = vec![allocation(1, 0); MAX_LEGACY_RECIPIENTS + 1];
                set_policy(false, Some(policy(many)), 65)
            },
            false,
        ),
        (
            "SetLegacySplitPolicy no recipients",
            { set_policy(false, Some(policy(Vec::new())), 65) },
            false,
        ),
        (
            "SetLegacySplitPolicy 256 recipients",
            { set_policy(false, Some(policy(vec![allocation(1, 0); 256])), 65) },
            false,
        ),
        (
            "SetLegacySplitPolicy zero share",
            { set_policy(false, Some(policy(vec![allocation(0, 0)])), 65) },
            false,
        ),
        (
            "SetLegacySplitPolicy share 10000",
            { set_policy(false, Some(policy(vec![allocation(10_000, 0)])), 65) },
            true,
        ),
        (
            "SetLegacySplitPolicy share 10001",
            { set_policy(false, Some(policy(vec![allocation(10_001, 0)])), 65) },
            false,
        ),
        (
            "SetLegacySplitPolicy short kem",
            {
                set_policy(
                    false,
                    Some(policy(vec![allocation(5, LEGACY_KEM_CT_BYTES - 1)])),
                    65,
                )
            },
            false,
        ),
        (
            "SetLegacySplitPolicy long kem",
            {
                set_policy(
                    false,
                    Some(policy(vec![allocation(5, LEGACY_KEM_CT_BYTES + 1)])),
                    65,
                )
            },
            false,
        ),
        (
            "SetLegacySplitPolicy sig too long",
            set_policy(true, None, hybrid + 1),
            false,
        ),
        (
            "GetLegacyStatus owner",
            NodeRpcRequest::GetLegacyStatus {
                owner: Some(addr(1)),
                finalized_start_index: 0,
            },
            true,
        ),
        (
            "GetLegacyStatus page",
            NodeRpcRequest::GetLegacyStatus {
                owner: None,
                finalized_start_index: 5,
            },
            true,
        ),
        (
            "SeedNodeReleaseChunk first",
            chunk(27, 12, 0, 3, 1024, 2),
            true,
        ),
        (
            "SeedNodeReleaseChunk largest",
            chunk(88 * 1024, 32, 6, 7, 32 * 1024, 16),
            true,
        ),
        (
            "SeedNodeReleaseChunk last index",
            chunk(0, 0, u32::MAX - 1, u32::MAX, 1, 0),
            true,
        ),
        (
            "SeedNodeReleaseChunk no chunks",
            chunk(0, 12, 0, 0, 16, 0),
            false,
        ),
        (
            "SeedNodeReleaseChunk index past end",
            chunk(0, 12, 3, 3, 16, 0),
            false,
        ),
        (
            "SeedNodeReleaseChunk empty",
            chunk(0, 12, 0, 1, 0, 0),
            false,
        ),
        (
            "SeedNodeReleaseChunk chunk too long",
            chunk(0, 12, 0, 1, 32 * 1024 + 1, 0),
            false,
        ),
        (
            "SeedNodeReleaseChunk chunk past cap",
            chunk(0, 12, 0, 1, 65_537, 0),
            false,
        ),
        (
            "SeedNodeReleaseChunk long target",
            chunk(0, 33, 0, 1, 16, 0),
            false,
        ),
        (
            "SeedNodeReleaseChunk long manifest",
            chunk(88 * 1024 + 1, 12, 0, 1, 16, 0),
            false,
        ),
        (
            "SeedNodeReleaseChunk long proof",
            chunk(0, 12, 0, 1, 16, 17),
            false,
        ),
    ];
    for (n, valid) in [
        (0, false),
        (2, false),
        (6, false),
        (7, true),
        (576, true),
        (577, false),
    ] {
        cases.push(("UnlockGenesisWithHeaders", headers(n), valid));
    }
    // A cookie around every converted request.
    for mode in [SampleMode::Smallest, SampleMode::Typical] {
        for (sample, (tag, _)) in request_table::samples(mode)
            .into_iter()
            .zip(request_table::TAGS)
        {
            if super::is_converted_request(*tag) && *tag != 175 {
                cases.push(("WithCookie around", cookie(sample), true));
            }
        }
    }
    cases
}

fn states(states: usize, claims: usize, status: u8) -> NodeRpcResponse {
    let one = OfflineAllowanceWire {
        allowance_id: hash(1),
        found: true,
        owner: addr(2),
        amount: Amount::from_bits(20),
        paid_out: Amount::from_bits(5),
        pay_until_unix: 10,
        claims_until_unix: 20,
        double_spent: true,
        closed: false,
        claims: vec![
            OfflineClaimWire {
                payment_id: hash(3),
                recipient: addr(4),
                counter: 1,
                amount: Amount::from_bits(5),
                status,
                paid: Amount::from_bits(5),
            };
            claims
        ],
    };
    let mut all = vec![one; states];
    if states > 1 {
        all[1] = OfflineAllowanceWire::not_found(hash(9));
    }
    NodeRpcResponse::OfflineAllowanceStates { states: all }
}

pub(super) fn edge_responses() -> Vec<Case<NodeRpcResponse>> {
    let family = |limits: bool, recent: usize| {
        NodeRpcResponse::FamilyPocketRecord(FamilyPocketWire {
            session_id: hash(4),
            spent: Amount::from_bits(1_000_500),
            revoked: true,
            limits: limits.then_some((Amount::from_bits(20_000_000), 1_900_000_000, 1)),
            recent: vec![
                (
                    hash(5),
                    addr(6),
                    Amount::from_bits(1_000_000),
                    Amount::from_bits(500),
                    1_899_999_000,
                );
                recent
            ],
        })
    };
    let vault = |pending: usize| {
        NodeRpcResponse::VaultInfo(VaultInfoWire {
            owner: addr(1),
            balance: Amount::from_bits(75),
            timelock_ms: 86_400_000,
            now_ms: 1_799_000_000_000,
            has_active_guardian: true,
            pending: vec![(1, addr(5), Amount::from_bits(25), 1_799_086_400_000); pending],
        })
    };
    let status = |recipient_count: u8, claim: Option<u64>, finalized: Option<u64>| {
        NodeRpcResponse::LegacyOwnerStatus(LegacyOwnerStatusWire {
            owner: addr(1),
            has_policy: true,
            recipient_count,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            last_active_epoch: 10,
            claim_started_epoch: claim,
            finalized_epoch: finalized,
            active_epoch: 525_700,
        })
    };
    let page =
        |entries: usize, allocations: Vec<LegacyAllocation>| NodeRpcResponse::FinalizedLegacyPage {
            total_finalized: 1,
            start_index: 0,
            entries: vec![
                FinalizedLegacyEntryWire {
                    deceased_owner: addr(1),
                    finalized_epoch: 568_820,
                    pool_owner_commitment: hash(0x77),
                    allocations,
                };
                entries
            ],
        };
    let most = MAX_LEGACY_RECIPIENTS;
    vec![
        ("OfflineAllowanceStates none", states(0, 0, 1), true),
        ("OfflineAllowanceStates two", states(2, 1, 1), true),
        ("OfflineAllowanceStates four", states(4, 200, 2), true),
        ("OfflineAllowanceStates five", states(5, 1, 0), false),
        ("OfflineAllowanceStates 255 claims", states(1, 255, 0), true),
        // Past 255 claims the rest are left out, so the message does not come back whole.
        (
            "OfflineAllowanceStates 256 claims",
            states(1, 256, 0),
            false,
        ),
        (
            "OfflineAllowanceStates 300 claims",
            states(3, 300, 0),
            false,
        ),
        ("OfflineAllowanceStates status 3", states(1, 1, 3), false),
        (
            "OfflineAllowanceStates 260 states",
            states(260, 0, 0),
            false,
        ),
        (
            "GuardianKeyRecord none",
            { NodeRpcResponse::GuardianKeyRecord(GuardianKeyWire::default()) },
            true,
        ),
        (
            "FamilyPocketRecord default",
            { NodeRpcResponse::FamilyPocketRecord(FamilyPocketWire::default()) },
            true,
        ),
        ("FamilyPocketRecord limits", family(true, 1), true),
        (
            "FamilyPocketRecord most",
            family(false, MAX_FAMILY_POCKET_SPENDS),
            true,
        ),
        (
            "FamilyPocketRecord too many",
            family(true, MAX_FAMILY_POCKET_SPENDS + 1),
            false,
        ),
        ("FamilyPocketRecord 260 spends", family(true, 260), false),
        ("VaultInfo empty", vault(0), true),
        ("VaultInfo most", vault(MAX_VAULT_PENDING_WIRE), true),
        (
            "VaultInfo too many",
            vault(MAX_VAULT_PENDING_WIRE + 1),
            false,
        ),
        ("VaultInfo 300 pending", vault(300), false),
        ("LegacyOwnerStatus neither", status(0, None, None), true),
        (
            "LegacyOwnerStatus claim",
            status(2, Some(525_615), None),
            true,
        ),
        (
            "LegacyOwnerStatus both",
            status(most as u8, Some(1), Some(2)),
            true,
        ),
        (
            "LegacyOwnerStatus too many",
            status(most as u8 + 1, None, Some(2)),
            false,
        ),
        ("FinalizedLegacyPage empty", page(0, Vec::new()), true),
        (
            "FinalizedLegacyPage two",
            {
                page(
                    1,
                    vec![allocation(6_000, LEGACY_KEM_CT_BYTES), allocation(4_000, 0)],
                )
            },
            true,
        ),
        (
            "FinalizedLegacyPage most",
            {
                page(
                    MAX_FINALIZED_LEGACY_PAGE,
                    vec![allocation(1, LEGACY_KEM_CT_BYTES); most],
                )
            },
            true,
        ),
        (
            "FinalizedLegacyPage too many",
            { page(MAX_FINALIZED_LEGACY_PAGE + 1, vec![allocation(1, 0)]) },
            false,
        ),
        (
            "FinalizedLegacyPage 260 entries",
            page(260, vec![allocation(1, 0)]),
            false,
        ),
        (
            "FinalizedLegacyPage no recipients",
            page(1, Vec::new()),
            false,
        ),
        (
            "FinalizedLegacyPage too many recipients",
            { page(1, vec![allocation(1, 0); most + 1]) },
            false,
        ),
        (
            "FinalizedLegacyPage bad share",
            page(1, vec![allocation(10_001, 0)]),
            false,
        ),
        (
            "FinalizedLegacyPage bad kem",
            page(1, vec![allocation(1, 7)]),
            false,
        ),
    ]
}
