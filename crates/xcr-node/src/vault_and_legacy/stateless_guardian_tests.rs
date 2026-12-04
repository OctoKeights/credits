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

//! Stateless hybrid guardian keys in the node's vault and legacy handlers
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #20).

use super::*;
use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::legacy_and_vault::build_direct_legacy_allocation;
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_sdk::guardian_keys::StatelessGuardianKey;
use xcr_storage::StoredGuardianKey;
use xcr_types::{LegacySplitPolicy, MIN_BASE_FEE_BITS, PocketState};

const GUARDIAN_SEED: [u8; 32] = [0x5A; 32];
const OTHER_GUARDIAN_SEED: [u8; 32] = [0x5B; 32];
const NOW: u64 = 10_000;

struct Fixture {
    dir: std::path::PathBuf,
    ledger: PersistentLedger,
    owner: Keypair,
    guardian: StatelessGuardianKey,
    fees: i64,
}

/// An owner with 1,000 XCR in its Pocket and a registered stateless guardian key.
fn fixture(tag: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "xcr_stateless_guardian_{tag}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let owner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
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
            address: owner.address(),
            public_key: owner.public_key(),
            state: PocketState::new(minted, Amount::from_credits(1_000).unwrap()),
        })
        .unwrap();
    let guardian = StatelessGuardianKey::derive(&GUARDIAN_SEED, &owner.address(), 1);
    ledger
        .append(WalRecord::UpsertGuardianKey {
            tx_id: Hash32([0x98; 32]),
            key: StoredGuardianKey {
                owner: owner.address(),
                generation: 1,
                root: guardian.root,
                active_from_unix: 100,
                previous_root: Hash32::ZERO,
            },
        })
        .unwrap();
    Fixture {
        dir,
        ledger,
        owner,
        guardian,
        fees: 0,
    }
}

/// The guardian's authorization of `digest`, signed with `seed`, as `(actor_pubkey, sig)`.
fn guardian_sign(
    f: &Fixture,
    key: &StatelessGuardianKey,
    seed: &[u8; 32],
    digest: &Hash32,
) -> (PublicKey, Vec<u8>) {
    let sig = key
        .authorize(seed, &f.owner.address(), digest.as_bytes())
        .expect("the seed matches the key");
    (
        PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: key.root,
        },
        sig.to_bytes(),
    )
}

fn run(f: &mut Fixture, req: &NodeRpcRequest, rules: &ProtocolRules) -> (bool, bool) {
    let (resp, mutated, _) = execute_vault_and_legacy_rpc(
        &crate::test_chain(),
        req,
        &mut f.ledger,
        &mut f.fees,
        EpochId(1),
        NOW,
        rules,
    )
    .unwrap()
    .unwrap();
    let NodeRpcResponse::ContractReceipt { accepted, .. } = resp else {
        panic!("expected a receipt, got {resp:?}");
    };
    (accepted, mutated)
}

/// Deposits 800 XCR and queues two withdrawals of 100 XCR each (ids 1 and 2).
fn vault_with_two_withdrawals(f: &mut Fixture, rules: &ProtocolRules) {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let owner = f.owner.address();
    let amount = Amount::from_credits(800).unwrap();
    let salt = [1u8; 16];
    let tx_id = vault_deposit_digest(
        &crate::test_chain(),
        &owner,
        amount,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        &salt,
    );
    let sig = xcr_contracts::legacy_and_vault::sign_vault_or_legacy_owner(&mut f.owner, &tx_id);
    let req = NodeRpcRequest::VaultDeposit(VaultDepositWire {
        tx_id,
        owner,
        owner_pubkey: f.owner.public_key(),
        amount,
        timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        salt,
        sig,
    });
    assert_eq!(run(f, &req, rules), (true, true));
    for n in 2u8..4 {
        let salt = [n; 16];
        let amount = Amount::from_credits(100).unwrap();
        let tx_id =
            vault_queue_withdrawal_digest(&crate::test_chain(), &owner, &owner, amount, fee, &salt);
        let sig = xcr_contracts::legacy_and_vault::sign_vault_or_legacy_owner(&mut f.owner, &tx_id);
        let req = NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id,
            owner,
            owner_pubkey: f.owner.public_key(),
            destination: owner,
            amount,
            fee,
            salt,
            sig,
        });
        assert_eq!(run(f, &req, rules), (true, true));
    }
    assert_eq!(f.ledger.vaults[&owner].pending.len(), 2);
}

fn cancel(
    owner: Address,
    withdrawal_id: u64,
    salt: u8,
    signer: (PublicKey, Vec<u8>),
) -> NodeRpcRequest {
    NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
        tx_id: vault_emergency_cancel_digest(
            &crate::test_chain(),
            &owner,
            withdrawal_id,
            true,
            &[salt; 16],
        ),
        owner,
        withdrawal_id,
        actor_pubkey: signer.0,
        is_guardian_wots: true,
        salt: [salt; 16],
        sig: signer.1,
    })
}

fn cancel_digest(f: &Fixture, withdrawal_id: u64, salt: u8) -> Hash32 {
    vault_emergency_cancel_digest(
        &crate::test_chain(),
        &f.owner.address(),
        withdrawal_id,
        true,
        &[salt; 16],
    )
}

/// Proves CLAIM-SAFE-20: the node's vault handler accepts an emergency cancel signed by the
/// registered stateless hybrid guardian key, with no leaf counter, and refuses one signed by any
/// other key, a signature replayed for another withdrawal, a repeat of a cancel, and the hybrid
/// key under rules that predate it.
#[test]
fn a_stateless_guardian_key_cancels_a_vault_withdrawal_and_a_wrong_key_or_replay_does_not() {
    let mut f = fixture("vault");
    let rules = crate::test_genesis_rules();
    vault_with_two_withdrawals(&mut f, &rules);
    let owner = f.owner.address();

    // Another guardian seed's key is not the one registered.
    let impostor = StatelessGuardianKey::derive(&OTHER_GUARDIAN_SEED, &owner, 1);
    let digest = cancel_digest(&f, 1, 7);
    let wrong = guardian_sign(&f, &impostor, &OTHER_GUARDIAN_SEED, &digest);
    assert_eq!(
        run(&mut f, &cancel(owner, 1, 7, wrong.clone()), &rules),
        (false, false)
    );
    // Nor does it pass by naming the registered key.
    let named = (
        guardian_sign(&f, &f.guardian, &GUARDIAN_SEED, &digest).0,
        wrong.1,
    );
    assert_eq!(
        run(&mut f, &cancel(owner, 1, 7, named), &rules),
        (false, false)
    );

    // The practice network's genesis rules take only WOTS+ guardian keys.
    let practice_v1 = *RuleSchedule::for_network(NetworkProfile::TestnetBeta).rules_at(EpochId(0));
    let good = guardian_sign(&f, &f.guardian, &GUARDIAN_SEED, &digest);
    assert_eq!(
        run(&mut f, &cancel(owner, 1, 7, good.clone()), &practice_v1),
        (false, false)
    );
    assert_eq!(f.ledger.vaults[&owner].pending.len(), 2);

    // The registered stateless key cancels withdrawal 1.
    assert_eq!(
        run(&mut f, &cancel(owner, 1, 7, good.clone()), &rules),
        (true, true)
    );
    assert_eq!(f.ledger.vaults[&owner].pending.len(), 1);
    let balance = f.ledger.vaults[&owner].balance;

    // Sent again, it changes nothing.
    let (_, mutated) = run(&mut f, &cancel(owner, 1, 7, good.clone()), &rules);
    assert!(!mutated);
    // Its signature does not cancel withdrawal 2.
    assert_eq!(
        run(&mut f, &cancel(owner, 2, 7, good), &rules),
        (false, false)
    );
    assert_eq!(f.ledger.vaults[&owner].pending.len(), 1);
    assert_eq!(f.ledger.vaults[&owner].balance, balance);

    // The same key signs again, with no state kept between signatures.
    let again = guardian_sign(&f, &f.guardian, &GUARDIAN_SEED, &cancel_digest(&f, 2, 8));
    assert_eq!(
        run(&mut f, &cancel(owner, 2, 8, again), &rules),
        (true, true)
    );
    assert!(f.ledger.vaults[&owner].pending.is_empty());
    let _ = std::fs::remove_dir_all(&f.dir);
}

/// Proves CLAIM-SAFE-20: the node's legacy handler accepts a claim veto signed by the registered
/// stateless hybrid guardian key, and refuses a wrong key and a replayed veto.
#[test]
fn a_stateless_guardian_key_vetoes_a_legacy_claim_and_a_wrong_key_or_replay_does_not() {
    let mut f = fixture("legacy");
    let rules = crate::test_genesis_rules();
    let owner = f.owner.address();
    let heir = Address::from_bytes([0x77; 32]);
    let policy = LegacySplitPolicy {
        owner,
        allocations: vec![build_direct_legacy_allocation(heir, 10_000).unwrap()],
        inactivity_epochs: 5,
        grace_epochs: 3,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let in_grace = || StoredLegacyState {
        policy: Some(policy.clone()),
        last_active_epoch: 0,
        claim_started_epoch: Some(1),
        finalized_epoch: None,
    };
    f.ledger
        .append(WalRecord::UpsertLegacyState {
            owner,
            state: in_grace(),
        })
        .unwrap();

    let veto = |salt: u8, signer: (PublicKey, Vec<u8>)| {
        NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
            tx_id: legacy_cancel_claim_digest(
                &crate::test_chain(),
                &owner,
                true,
                EpochId(1),
                &[salt; 16],
            ),
            owner,
            actor_pubkey: signer.0,
            is_guardian_wots: true,
            epoch: EpochId(1),
            salt: [salt; 16],
            sig: signer.1,
        })
    };
    let digest =
        legacy_cancel_claim_digest(&crate::test_chain(), &owner, true, EpochId(1), &[4; 16]);

    let impostor = StatelessGuardianKey::derive(&OTHER_GUARDIAN_SEED, &owner, 1);
    let wrong = guardian_sign(&f, &impostor, &OTHER_GUARDIAN_SEED, &digest);
    assert_eq!(run(&mut f, &veto(4, wrong), &rules), (false, false));
    assert!(f.ledger.legacy_states[&owner].is_claim_in_grace());

    let good = guardian_sign(&f, &f.guardian, &GUARDIAN_SEED, &digest);
    assert_eq!(run(&mut f, &veto(4, good.clone()), &rules), (true, true));
    assert!(!f.ledger.legacy_states[&owner].is_claim_in_grace());

    // A new claim starts; the old veto sent again does not stop it.
    f.ledger
        .append(WalRecord::UpsertLegacyState {
            owner,
            state: in_grace(),
        })
        .unwrap();
    let (_, mutated) = run(&mut f, &veto(4, good), &rules);
    assert!(!mutated);
    assert!(f.ledger.legacy_states[&owner].is_claim_in_grace());
    let _ = std::fs::remove_dir_all(&f.dir);
}
