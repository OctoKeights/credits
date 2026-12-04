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
use xcr_consensus::NetworkProfile;
use xcr_contracts::legacy_and_vault::{
    build_direct_legacy_allocation, build_stealth_legacy_allocation, open_legacy_note_512,
    scan_finalized_legacy_allocation, sign_guardian_cancel,
};
use xcr_crypto::{EphemeralLeafStore, Keypair, SignatureScheme, StealthKeypair};
use xcr_storage::{StoredGuardianKey, StoredPocket, StoredToken};
use xcr_types::{LegacySplitPolicy, MIN_BASE_FEE_BITS, PocketState};

fn temp_ledger(tag: &str) -> (std::path::PathBuf, PersistentLedger) {
    let dir = std::env::temp_dir().join(format!("xcr_vault_legacy_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    (dir, ledger)
}

fn sign_hybrid(kp: &mut Keypair, digest: &Hash32) -> Vec<u8> {
    xcr_contracts::legacy_and_vault::sign_vault_or_legacy_owner(kp, digest)
}

#[test]
fn safety_vault_deposit_queue_and_wots_guardian_emergency_cancel_conserve_supply() {
    let (dir, mut ledger) = temp_ledger("vault_wots");
    let rules = crate::test_genesis_rules();
    let mut owner_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
    let thief_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
    let mut guardian_kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x33; 32]);
    let mut leaf_store = EphemeralLeafStore::default();

    let minted = Amount::from_credits(1_000).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(0),
            minted_emission: minted,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: owner_kp.address(),
            public_key: owner_kp.public_key(),
            state: PocketState::new(minted, Amount::from_credits(25).unwrap()),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: thief_kp.address(),
            public_key: thief_kp.public_key(),
            state: PocketState::new(Amount::ZERO, Amount::from_credits(25).unwrap()),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertGuardianKey {
            tx_id: Hash32([0x99; 32]),
            key: StoredGuardianKey {
                owner: owner_kp.address(),
                generation: 1,
                root: guardian_kp.public_key().merkle_root,
                active_from_unix: 100,
                previous_root: Hash32::ZERO,
            },
        })
        .unwrap();

    let mut fees = 0i64;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    // 1. Deposit 800 XCR into Safety Vault (even though Pocket daily_limit is 25 XCR!).
    let dep_amt = Amount::from_credits(800).unwrap();
    let dep_salt = [1u8; 16];
    let dep_id = vault_deposit_digest(
        &crate::test_chain(),
        &owner_kp.address(),
        dep_amt,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        &dep_salt,
    );
    let (_, m1, _) = execute_vault_and_legacy_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id: dep_id,
            owner: owner_kp.address(),
            owner_pubkey: owner_kp.public_key(),
            amount: dep_amt,
            timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            fee,
            salt: dep_salt,
            sig: sign_hybrid(&mut owner_kp, &dep_id),
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_000,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m1);
    assert_eq!(ledger.vaults[&owner_kp.address()].balance, dep_amt);

    // 2. Queue a 500 XCR withdrawal to thief_kp.
    let q_amt = Amount::from_credits(500).unwrap();
    let q_salt = [2u8; 16];
    let q_id = vault_queue_withdrawal_digest(
        &crate::test_chain(),
        &owner_kp.address(),
        &thief_kp.address(),
        q_amt,
        fee,
        &q_salt,
    );
    let (_, m2, _) = execute_vault_and_legacy_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id: q_id,
            owner: owner_kp.address(),
            owner_pubkey: owner_kp.public_key(),
            destination: thief_kp.address(),
            amount: q_amt,
            fee,
            salt: q_salt,
            sig: sign_hybrid(&mut owner_kp, &q_id),
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_010,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m2);
    assert_eq!(
        ledger.vaults[&owner_kp.address()].balance,
        Amount::from_credits(300).unwrap()
    );
    assert_eq!(ledger.vaults[&owner_kp.address()].pending.len(), 1);

    // 3. WOTS+ Guardian key emergency-cancels withdrawal #1 with 0 fee!
    let c_salt = [3u8; 16];
    let c_id =
        vault_emergency_cancel_digest(&crate::test_chain(), &owner_kp.address(), 1, true, &c_salt);
    let (g_pk, g_sig) = sign_guardian_cancel(&mut guardian_kp, &mut leaf_store, &c_id).unwrap();
    let (_, m3, _) = execute_vault_and_legacy_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
            tx_id: c_id,
            owner: owner_kp.address(),
            withdrawal_id: 1,
            actor_pubkey: g_pk,
            is_guardian_wots: true,
            salt: c_salt,
            sig: g_sig,
        }),
        &mut ledger,
        &mut fees,
        EpochId(1),
        1_020,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(m3);
    assert_eq!(ledger.vaults[&owner_kp.address()].balance, dep_amt);
    assert!(ledger.vaults[&owner_kp.address()].pending.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_recipient_legacy_splits_hide_living_plans_veto_premature_claims_and_split_exact_bps() {
    let (dir, mut ledger) = temp_ledger("legacy_splits");
    let rules = crate::test_genesis_rules();
    // Rules without the heirs' claim window, under which an heir with a Pocket is paid into it
    // (`estate_cascade_tests` covers the window).
    let before_windows = ProtocolRules {
        heir_claim_window_epochs: 0,
        ..rules
    };
    let mut owner_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
    let charity_pocket_kp =
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    let spouse_stealth = StealthKeypair::from_seed(&[0x43; 32]);
    let friend_stealth = StealthKeypair::from_seed(&[0x44; 32]);

    let minted = Amount::from_credits(1_000).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(0),
            minted_emission: minted,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: owner_kp.address(),
            public_key: owner_kp.public_key(),
            state: StoredPocket {
                public_key: owner_kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(400).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            }
            .state,
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertVaultState {
            tx_id: None,
            owner: owner_kp.address(),
            vault: VaultState::new(
                Amount::from_credits(600).unwrap(),
                DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
                0,
                Hash32::ZERO,
            ),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    ledger
        .append(WalRecord::UpsertPocket {
            address: charity_pocket_kp.address(),
            public_key: charity_pocket_kp.public_key(),
            state: PocketState::new(Amount::ZERO, Amount::from_credits(25).unwrap()),
        })
        .unwrap();
    let asset_id = Hash32([0x77; 32]);
    ledger
        .append(WalRecord::UpsertToken {
            tx_id: asset_id,
            asset: Some(StoredToken {
                asset_id,
                issuer: owner_kp.address(),
                ticker: "FOUND".to_owned(),
                total_supply: 10_000,
                decimals: 2,
            }),
            balance_updates: vec![(owner_kp.address(), asset_id, 10_000)],
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();

    // 50% spouse (stealth + personal note), 30% friend (stealth + personal note), 20% charity (direct Pocket):
    let a_spouse = build_stealth_legacy_allocation(
        &spouse_stealth.meta_address(),
        5_000,
        "All my love forever.",
        &[0x81; 32],
    )
    .unwrap();
    let a_friend = build_stealth_legacy_allocation(
        &friend_stealth.meta_address(),
        3_000,
        "Build the workshop we talked about.",
        &[0x82; 32],
    )
    .unwrap();
    let a_charity = build_direct_legacy_allocation(charity_pocket_kp.address(), 2_000).unwrap();

    let policy = LegacySplitPolicy {
        owner: owner_kp.address(),
        allocations: vec![a_spouse, a_friend, a_charity],
        inactivity_epochs: 5,
        grace_epochs: 3,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32([0xAB; 32]),
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let salt = [9u8; 16];
    let set_id = legacy_set_policy_digest(
        &crate::test_chain(),
        &owner_kp.address(),
        false,
        Some(&policy),
        fee,
        &salt,
    );
    let mut anns = BTreeMap::new();
    let mut fees = 0i64;

    let (_, mutated, _) = execute_vault_and_legacy_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
            tx_id: set_id,
            owner: owner_kp.address(),
            owner_pubkey: owner_kp.public_key(),
            clear: false,
            policy: Some(policy),
            fee,
            salt,
            sig: sign_hybrid(&mut owner_kp, &set_id),
        }),
        &mut ledger,
        &mut fees,
        EpochId(10),
        2_000,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(mutated);

    // Only the owner learns that a living account has a plan, with a query signed over
    // (network, epoch, owner) for an epoch within one of the node's.
    let stranger = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x45; 32]);
    let query = |kp: &mut Keypair, owner: Address, chain: &ChainDomain, epoch: u64| {
        let digest = legacy_status_query_digest(chain, &owner, EpochId(epoch));
        LegacyStatusQueryWire {
            owner,
            owner_pubkey: kp.public_key(),
            epoch: EpochId(epoch),
            sig: sign_hybrid(kp, &digest),
        }
    };
    let owner = owner_kp.address();
    let other_chain = NetworkProfile::TestnetBeta.chain_domain();
    for epoch in [9, 10, 11] {
        let q = query(&mut owner_kp, owner, &crate::test_chain(), epoch);
        let NodeRpcResponse::LegacyOwnerStatus(st) =
            handle_get_own_legacy_status(&crate::test_chain(), &q, &ledger, EpochId(10))
        else {
            panic!("the owner's own query at epoch {epoch} was refused");
        };
        assert!(st.has_policy && st.recipient_count == 3 && st.inactivity_epochs == 5);
    }
    let refused = [
        // Unsigned: the old query carried no signature at all.
        LegacyStatusQueryWire {
            sig: Vec::new(),
            ..query(&mut owner_kp, owner, &crate::test_chain(), 10)
        },
        // Signed for an epoch two away, for another network, or by someone else.
        query(&mut owner_kp, owner, &crate::test_chain(), 8),
        query(&mut owner_kp, owner, &crate::test_chain(), 12),
        query(&mut owner_kp, owner, &other_chain, 10),
        query(&mut stranger.clone(), owner, &crate::test_chain(), 10),
        // The owner's signature, presented for another account.
        LegacyStatusQueryWire {
            owner: stranger.address(),
            ..query(&mut owner_kp, owner, &crate::test_chain(), 10)
        },
    ];
    for q in &refused {
        assert!(
            matches!(
                handle_get_own_legacy_status(&crate::test_chain(), q, &ledger, EpochId(10)),
                NodeRpcResponse::Error(_)
            ),
            "{q:?}"
        );
    }

    // STRICT "NEVER INFORM WHILE ALIVE" CHECK:
    // Recipient scan (`owner: None`) MUST return 0 entries while alive AND during grace!
    let scan_alive = handle_get_finalized_legacies(0, &ledger);
    assert_eq!(
        scan_alive,
        NodeRpcResponse::FinalizedLegacyPage {
            total_finalized: 0,
            start_index: 0,
            entries: Vec::new(),
        }
    );

    // The seals below reserve the owner's Pocket, as a proposer does for a due estate.
    let reserved = BTreeSet::from([owner_kp.address()]);
    // Premature claim at epoch 15 (`10 + 5`) enters grace...
    advance_legacy_policies_at_epoch(
        &crate::test_chain(),
        &before_windows,
        &mut ledger,
        &mut anns,
        Some(&dir),
        EpochId(15),
        &reserved,
    )
    .unwrap();
    assert!(ledger.legacy_states[&owner_kp.address()].is_claim_in_grace());
    // Still invisible to recipients during grace!
    let scan_grace = handle_get_finalized_legacies(0, &ledger);
    assert_eq!(
        scan_grace,
        NodeRpcResponse::FinalizedLegacyPage {
            total_finalized: 0,
            start_index: 0,
            entries: Vec::new(),
        }
    );

    // Owner vetoes in 1 tap at epoch 16!
    let veto_salt = [10u8; 16];
    let veto_id = legacy_cancel_claim_digest(
        &crate::test_chain(),
        &owner_kp.address(),
        false,
        EpochId(16),
        &veto_salt,
    );
    let (_, veto_ok, _) = execute_vault_and_legacy_rpc(
        &crate::test_chain(),
        &NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
            tx_id: veto_id,
            owner: owner_kp.address(),
            actor_pubkey: owner_kp.public_key(),
            is_guardian_wots: false,
            epoch: EpochId(16),
            salt: veto_salt,
            sig: sign_hybrid(&mut owner_kp, &veto_id),
        }),
        &mut ledger,
        &mut fees,
        EpochId(16),
        2_100,
        &rules,
    )
    .unwrap()
    .unwrap();
    assert!(veto_ok);
    assert!(!ledger.legacy_states[&owner_kp.address()].is_claim_in_grace());

    // Now genuine inactivity (`16 + 5 = 21` begins claim, `21 + 3 = 24` finalizes automatically!):
    advance_legacy_policies_at_epoch(
        &crate::test_chain(),
        &before_windows,
        &mut ledger,
        &mut anns,
        Some(&dir),
        EpochId(21),
        &reserved,
    )
    .unwrap();
    assert!(ledger.legacy_states[&owner_kp.address()].is_claim_in_grace());
    // A seal that does not reserve the owner's Pocket pays nothing out: a payment from it
    // could be final at the same moment. The estate waits for a seal that reserves it.
    assert_eq!(
        crate::vault_and_legacy::estates_due_at(&ledger, EpochId(24)),
        vec![owner_kp.address()]
    );
    let records = ledger.record_count();
    advance_legacy_policies_at_epoch(
        &crate::test_chain(),
        &before_windows,
        &mut ledger,
        &mut anns,
        Some(&dir),
        EpochId(24),
        &BTreeSet::new(),
    )
    .unwrap();
    assert!(!ledger.legacy_states[&owner_kp.address()].is_finalized());
    assert_eq!(ledger.record_count(), records);
    advance_legacy_policies_at_epoch(
        &crate::test_chain(),
        &before_windows,
        &mut ledger,
        &mut anns,
        Some(&dir),
        EpochId(24),
        &reserved,
    )
    .unwrap();
    assert!(ledger.legacy_states[&owner_kp.address()].is_finalized());

    // Verify exact 50% / 30% / 20% split of remaining XCR (`1,000 XCR - fee`) and 10,000 `FOUND` tokens!
    let distributable = minted.checked_sub(fee).unwrap();
    let expected_spouse = Amount::from_bits((distributable.bits() as u128 * 5_000 / 10_000) as u64);
    let expected_friend = Amount::from_bits((distributable.bits() as u128 * 3_000 / 10_000) as u64);
    let expected_charity =
        Amount::from_bits((distributable.bits() as u128 * 2_000 / 10_000) as u64);
    let rem = distributable
        .checked_sub(expected_spouse)
        .unwrap()
        .checked_sub(expected_friend)
        .unwrap()
        .checked_sub(expected_charity)
        .unwrap();

    let NodeRpcResponse::FinalizedLegacyPage { entries, .. } =
        handle_get_finalized_legacies(0, &ledger)
    else {
        panic!("expected FinalizedLegacyPage");
    };
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];

    let (sp_dest, sp_bps, sp_kdf, sp_msg) =
        scan_finalized_legacy_allocation(&spouse_stealth, &entry.allocations[0]).unwrap();
    assert_eq!(sp_bps, 5_000);
    assert_eq!(sp_msg, "All my love forever.");
    assert_eq!(
        ledger.stealth_utxos[&sp_dest],
        expected_spouse.checked_add(rem).unwrap()
    );
    // Friend cannot decrypt spouse's sealed note:
    assert_eq!(
        open_legacy_note_512(&[0x55; 32], &sp_dest, &entry.allocations[0].sealed_note),
        None
    );

    let (fr_dest, fr_bps, _, fr_msg) =
        scan_finalized_legacy_allocation(&friend_stealth, &entry.allocations[1]).unwrap();
    let _ = sp_kdf;
    assert_eq!(fr_bps, 3_000);
    assert_eq!(fr_msg, "Build the workshop we talked about.");
    assert_eq!(ledger.stealth_utxos[&fr_dest], expected_friend);

    assert_eq!(
        ledger.pockets[&charity_pocket_kp.address()].state.balance,
        expected_charity
    );
    assert_eq!(ledger.asset_balances[&(sp_dest, asset_id)], 5_000);
    assert_eq!(ledger.asset_balances[&(fr_dest, asset_id)], 3_000);
    assert_eq!(
        ledger.asset_balances[&(charity_pocket_kp.address(), asset_id)],
        2_000
    );

    // XCR that reaches the finalized account later is paid out at the next seal, on every
    // node, with nobody having to ask (the unsigned finalize RPC is gone).
    let late = Amount::from_credits(10).unwrap();
    let mut pocket = ledger.pockets[&owner_kp.address()].state.clone();
    pocket.balance = late;
    ledger
        .append(WalRecord::UpsertPocket {
            address: owner_kp.address(),
            public_key: owner_kp.public_key(),
            state: pocket,
        })
        .unwrap();
    advance_legacy_policies_at_epoch(
        &crate::test_chain(),
        &before_windows,
        &mut ledger,
        &mut anns,
        Some(&dir),
        EpochId(25),
        &reserved,
    )
    .unwrap();
    assert!(ledger.pockets[&owner_kp.address()].state.balance.is_zero());
    assert_eq!(
        ledger.pockets[&charity_pocket_kp.address()].state.balance,
        expected_charity
            .checked_add(Amount::from_bits(late.bits() / 5))
            .unwrap()
    );
    // Nothing left: the next seal changes nothing.
    let records = ledger.record_count();
    advance_legacy_policies_at_epoch(
        &crate::test_chain(),
        &before_windows,
        &mut ledger,
        &mut anns,
        Some(&dir),
        EpochId(26),
        &reserved,
    )
    .unwrap();
    assert_eq!(ledger.record_count(), records);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Sixteen estates with five quantum-safe recipients each are larger than a packet. A page
/// stops at the byte budget, the reply fits a packet, and asking again from where each page
/// ended reaches every estate once.
#[test]
fn finalized_legacy_pages_fit_one_packet_and_reach_every_estate() {
    let estate = |n: u8, recipients: usize| FinalizedLegacyEntryWire {
        deceased_owner: Address::from_bytes([n; 32]),
        finalized_epoch: u64::from(n),
        pool_owner_commitment: Hash32::from_bytes([n; 32]),
        allocations: vec![
            xcr_types::LegacyAllocation {
                destination: Address::from_bytes([n; 32]),
                share_bps: 100,
                ephemeral_pub: [n; 32],
                view_tag: n,
                kem_ciphertext: vec![n; xcr_types::LEGACY_KEM_CT_BYTES],
                sealed_note: [n; xcr_types::LEGACY_NOTE_SEALED_BYTES],
            };
            recipients
        ],
    };
    let all: Vec<FinalizedLegacyEntryWire> = (0..40u8)
        .map(|n| estate(n, if n % 7 == 0 { 32 } else { 5 }))
        .collect();
    let unbudgeted: usize = all[..MAX_FINALIZED_LEGACY_PAGE]
        .iter()
        .map(FinalizedLegacyEntryWire::wire_len)
        .sum();
    assert!(unbudgeted > xcr_net::transport::MAX_FRAGMENTED_PACKET_BYTES);

    let mut cursor = 0usize;
    let mut seen = Vec::new();
    while cursor < all.len() {
        let page = finalized_legacy_page(all[cursor..].iter().cloned());
        assert!(!page.is_empty() && page.len() <= MAX_FINALIZED_LEGACY_PAGE);
        let reply = NodeRpcResponse::FinalizedLegacyPage {
            total_finalized: all.len() as u32,
            start_index: cursor as u32,
            entries: page.clone(),
        };
        let bytes = reply.encode();
        assert!(bytes.len() <= xcr_net::transport::MAX_FRAGMENTED_PACKET_BYTES);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(reply));
        cursor += page.len();
        seen.extend(page);
    }
    assert_eq!(seen, all);

    // Small estates still come sixteen to a page.
    let small: Vec<FinalizedLegacyEntryWire> = (0..20u8).map(|n| estate(n, 1)).collect();
    assert_eq!(
        finalized_legacy_page(small.into_iter()).len(),
        MAX_FINALIZED_LEGACY_PAGE
    );
}

/// Proves CLAIM-SAFE-19a: the node's legacy-plan handler accepts a 25-year inactivity window on
/// Mainnet and refuses anything longer, while the practice network keeps its five-year limit.
#[test]
fn mainnet_legacy_plans_allow_a_25_year_window_and_no_longer() {
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    const TWENTY_FIVE_YEARS: u64 = 13_140_000;

    let try_plan = |tag: &str, network: NetworkProfile, inactivity_epochs: u64| -> bool {
        let rules = *RuleSchedule::for_network(network).rules_at(EpochId(0));
        let chain = network.chain_domain();
        let (dir, mut ledger) = temp_ledger(tag);
        let mut owner_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
        let heir_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);
        ledger
            .append(WalRecord::UpsertPocket {
                address: owner_kp.address(),
                public_key: owner_kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            })
            .unwrap();
        let policy = LegacySplitPolicy {
            owner: owner_kp.address(),
            allocations: vec![build_direct_legacy_allocation(heir_kp.address(), 10_000).unwrap()],
            inactivity_epochs,
            grace_epochs: 43_200,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32([0xAB; 32]),
        };
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let salt = [7u8; 16];
        let id = legacy_set_policy_digest(
            &chain,
            &owner_kp.address(),
            false,
            Some(&policy),
            fee,
            &salt,
        );
        let (resp, _, _) = execute_vault_and_legacy_rpc(
            &chain,
            &NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
                tx_id: id,
                owner: owner_kp.address(),
                owner_pubkey: owner_kp.public_key(),
                clear: false,
                policy: Some(policy),
                fee,
                salt,
                sig: sign_hybrid(&mut owner_kp, &id),
            }),
            &mut ledger,
            &mut 0i64,
            EpochId(10),
            2_000,
            &rules,
        )
        .unwrap()
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        match resp {
            NodeRpcResponse::ContractReceipt { accepted, .. } => accepted,
            other => panic!("{other:?}"),
        }
    };

    assert!(try_plan(
        "main25",
        NetworkProfile::Mainnet,
        TWENTY_FIVE_YEARS
    ));
    assert!(!try_plan(
        "main25p",
        NetworkProfile::Mainnet,
        TWENTY_FIVE_YEARS + 1
    ));
    assert!(!try_plan(
        "test25",
        NetworkProfile::TestnetBeta,
        TWENTY_FIVE_YEARS
    ));
    assert!(try_plan("test5", NetworkProfile::TestnetBeta, 2_628_000));
}
