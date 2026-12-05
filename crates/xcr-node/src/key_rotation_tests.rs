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

//! Key rotation through the node (`docs/KEY_ROTATION_PLAN.md`): dormant on every network until a
//! signalled upgrade switches it on, and once on, the old key loses every power over the account
//! and the new key gains them, in the same seal.

use std::collections::BTreeMap;

use xcr_consensus::{KeyRotationRules, NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_contracts::key_rotation::{
    KeyRecord, escape_keypair, key_record_commitment, sign_escape_root_register, sign_key_rotation,
    sign_key_rotation_with_escape,
};
use xcr_contracts::keys::{pocket_keypair, sign_self_contained};
use xcr_contracts::polls_and_deposit_filter::deposit_filter_digest;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_net::{EscapeKeyRegistrationWire, KeyRotationWire, NodeRpcRequest, NodeRpcResponse};
use xcr_storage::{PersistentLedger, StoredLegacyState, StoredOnchainHandle, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32, MIN_BASE_FEE_BITS, PocketState};

const OLD: [u8; 32] = [0x11; 32];
const NEW: [u8; 32] = [0x22; 32];
const NEWER: [u8; 32] = [0x33; 32];
const EPOCH: EpochId = EpochId(5);

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

struct Node {
    dir: std::path::PathBuf,
    ledger: PersistentLedger,
    fees: i64,
}

impl Node {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("xcr_keyrot_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(0),
                minted_emission: xcr(100),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        Self {
            dir,
            ledger,
            fees: 0,
        }
    }

    fn open_pocket(&mut self, address: Address, key: PublicKey, balance: Amount) {
        self.ledger
            .append(WalRecord::UpsertPocket {
                address,
                public_key: key,
                state: PocketState::new(balance, xcr(25)),
            })
            .unwrap();
    }

    /// Runs a key rotation request in the seal of [`EPOCH`]: `(accepted, mutated, message)`.
    fn seal(
        &mut self,
        chain: &ChainDomain,
        req: &NodeRpcRequest,
        rules: &ProtocolRules,
    ) -> (bool, bool, String) {
        let (resp, mutated, _) = crate::vault_and_legacy::execute_vault_and_legacy_rpc(
            chain,
            req,
            &mut self.ledger,
            &mut self.fees,
            EPOCH,
            1_000,
            rules,
        )
        .unwrap()
        .expect("a key rotation request is routed with the plans");
        receipt(resp, mutated)
    }

    /// Runs any other contract request: `(accepted, mutated, message)`.
    fn contract(&mut self, req: &NodeRpcRequest, rules: &ProtocolRules) -> (bool, bool, String) {
        let (resp, mutated) = crate::contracts::execute_contract_rpc_with_rules(
            &crate::test_chain(),
            req,
            &mut self.ledger,
            &mut BTreeMap::new(),
            &mut self.fees,
            rules,
        )
        .unwrap();
        receipt(resp, mutated)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn receipt(resp: NodeRpcResponse, mutated: bool) -> (bool, bool, String) {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => (accepted, mutated, message),
        other => panic!("expected a receipt, got {other:?}"),
    }
}

fn active_rules() -> ProtocolRules {
    ProtocolRules {
        key_rotation: KeyRotationRules::DEPLOYMENT,
        ..crate::test_genesis_rules()
    }
}

fn rotation(
    chain: &ChainDomain,
    account: &Address,
    generation: u32,
    from: &[u8; 32],
    to: &[u8; 32],
) -> NodeRpcRequest {
    let cert = sign_key_rotation(chain, account, generation, from, to, EPOCH).unwrap();
    NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert))
}

fn escape_registration(chain: &ChainDomain, escape_signed_only: bool) -> NodeRpcRequest {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let escape = escape_keypair(&OLD).public_key();
    let (account, pubkey, tx_id, sig) =
        sign_escape_root_register(chain, &OLD, &escape, fee, escape_signed_only);
    NodeRpcRequest::RegisterEscapeKey(EscapeKeyRegistrationWire {
        tx_id,
        account,
        pubkey,
        escape_root: escape.root,
        fee,
        escape_signed_only,
        sig,
    })
}

/// A deposit filter for `owner`, signed by the wallet seed `signer` (whatever account its key
/// hashes to).
fn deposit_filter(owner: Address, signer: &[u8; 32], salt: u8) -> NodeRpcRequest {
    let mut kp = pocket_keypair(signer);
    let tx_id = deposit_filter_digest(
        &crate::test_chain(),
        &owner,
        xcr(1),
        false,
        &[],
        &[salt; 16],
    );
    NodeRpcRequest::SetDepositFilter {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        min_deposit: xcr(1),
        strict_allowlist_only: false,
        allowlist: Vec::new(),
        salt: [salt; 16],
        sig65: sign_self_contained(&mut kp, tx_id.as_bytes()),
    }
}

/// Proves CLAIM-SAFE-04b: on every network, under the rules of genesis and of every scheduled
/// upgrade, a node refuses both key rotation requests with `NOT_ACTIVE`, writes nothing and
/// leaves the account's commitment slot zero.
#[test]
fn every_network_refuses_key_rotation_until_a_signalled_upgrade_switches_it_on() {
    for network in [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ] {
        let chain = network.chain_domain();
        let schedule = RuleSchedule::for_network(network);
        for rules in [
            *schedule.rules_at(EpochId(0)),
            *schedule.rules_at(EpochId(u64::MAX)),
        ] {
            assert_eq!(rules.key_rotation, KeyRotationRules::OFF, "{network:?}");
            let mut node = Node::new(&format!("dormant_{network:?}"));
            let account = pocket_keypair(&OLD).address();
            node.open_pocket(account, pocket_keypair(&OLD).public_key(), xcr(9));
            let root = node.ledger.state_merkle_root();
            for req in [
                rotation(&chain, &account, 1, &OLD, &NEW),
                escape_registration(&chain, false),
                escape_registration(&chain, true),
            ] {
                let (accepted, mutated, message) = node.seal(&chain, &req, &rules);
                assert!(!accepted && !mutated, "{network:?}: {message}");
                assert_eq!(
                    message,
                    format!("rejected: {}", xcr_ops::key_rotation::NOT_ACTIVE)
                );
            }
            assert_eq!(node.ledger.state_merkle_root(), root, "{network:?}");
            assert!(node.ledger.key_records.is_empty());
            assert_eq!(
                node.ledger.pockets[&account].state.aux_commitment,
                Hash32::ZERO
            );
            let query = NodeRpcRequest::GetKeyRecord { account };
            let (resp, _, _) = crate::vault_and_legacy::execute_vault_and_legacy_rpc(
                &chain,
                &query,
                &mut node.ledger,
                &mut node.fees,
                EPOCH,
                1_000,
                &rules,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                resp,
                NodeRpcResponse::KeyRecordInfo {
                    account,
                    record: None
                }
            );
        }
    }
}

/// Proves CLAIM-SAFE-04b: once switched on, a key change moves every power over the account
/// from the old key to the new key in one seal: the old key's signature is refused, the new
/// key's is taken, the Pocket, its commitment slot and its handles name the new key, the change
/// counts as a sign of life for the inheritance plan, and the certificate cannot be replayed.
#[test]
fn an_activated_key_change_hands_the_account_to_the_new_key_in_one_seal() {
    let chain = crate::test_chain();
    let rules = active_rules();
    let mut node = Node::new("activated");
    let old = pocket_keypair(&OLD).public_key();
    let new = pocket_keypair(&NEW).public_key();
    let account = old.to_address();
    node.open_pocket(account, old, xcr(9));
    node.ledger
        .append(WalRecord::UpsertHandle {
            tx_id: Hash32::from_bytes([0x44; 32]),
            handle: StoredOnchainHandle {
                name: "alice".to_owned(),
                owner: account,
                owner_pubkey: old,
                stealth_uri: "address/private:demo".to_owned(),
                owner_since_epoch: 1,
            },
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    node.ledger
        .append(WalRecord::UpsertLegacyState {
            owner: account,
            state: StoredLegacyState {
                policy: None,
                last_active_epoch: 1,
                claim_started_epoch: Some(3),
                finalized_epoch: None,
            },
        })
        .unwrap();

    // Before the change the old key acts for the account, and the new key does not.
    assert!(node.contract(&deposit_filter(account, &OLD, 1), &rules).0);
    assert!(!node.contract(&deposit_filter(account, &NEW, 2), &rules).0);

    let change = rotation(&chain, &account, 1, &OLD, &NEW);
    let (accepted, mutated, message) = node.seal(&chain, &change, &rules);
    assert!(accepted && mutated, "{message}");

    let record = KeyRecord {
        generation: 1,
        active_pubkey: new,
        escape_root: None,
        escape_signed_only: false,
    };
    assert_eq!(node.ledger.key_records[&account], record);
    let pocket = &node.ledger.pockets[&account];
    assert_eq!(pocket.public_key, new);
    assert_eq!(
        pocket.state.aux_commitment,
        key_record_commitment(&account, Some(&record))
    );
    assert_eq!(
        pocket.state.balance,
        xcr(9)
            .checked_sub(Amount::from_bits(MIN_BASE_FEE_BITS))
            .unwrap()
    );
    assert_eq!(node.ledger.handles["alice"].owner_pubkey, new);
    let plan = &node.ledger.legacy_states[&account];
    assert_eq!(plan.last_active_epoch, EPOCH.0);
    assert_eq!(plan.claim_started_epoch, None);

    // From this seal on, only the new key acts for the account.
    let (accepted, _, message) = node.contract(&deposit_filter(account, &OLD, 3), &rules);
    assert!(!accepted, "the old key still acts: {message}");
    let (accepted, _, message) = node.contract(&deposit_filter(account, &NEW, 4), &rules);
    assert!(accepted, "the new key does not act: {message}");

    // The same certificate again, or the old key trying to take the account back, is refused.
    let root = node.ledger.state_merkle_root();
    for req in [change, rotation(&chain, &account, 2, &OLD, &NEWER)] {
        let (accepted, mutated, _) = node.seal(&chain, &req, &rules);
        assert!(!accepted && !mutated);
    }
    assert_eq!(node.ledger.state_merkle_root(), root);
    // The new key rotates on.
    let (accepted, _, message) =
        node.seal(&chain, &rotation(&chain, &account, 2, &NEW, &NEWER), &rules);
    assert!(accepted, "{message}");
    assert_eq!(
        node.ledger.pockets[&account].public_key,
        pocket_keypair(&NEWER).public_key()
    );
}

/// Proves CLAIM-SAFE-04b: an account that registered its escape key with the escape-signed-only
/// opt-in refuses a key change signed by its outgoing key and takes one signed by the escape
/// key; the network-wide flag does the same for every account.
#[test]
fn escape_signed_only_accounts_take_key_changes_from_the_escape_key_alone() {
    let chain = crate::test_chain();
    let old = pocket_keypair(&OLD).public_key();
    let account = old.to_address();
    let escape = escape_keypair(&OLD);

    // Per account.
    let rules = active_rules();
    let mut node = Node::new("escape_only");
    node.open_pocket(account, old, xcr(9));
    let (accepted, _, message) = node.seal(&chain, &escape_registration(&chain, true), &rules);
    assert!(accepted, "{message}");
    assert!(node.ledger.key_records[&account].escape_signed_only);
    let (accepted, _, message) =
        node.seal(&chain, &rotation(&chain, &account, 1, &OLD, &NEW), &rules);
    assert!(!accepted, "{message}");
    let cert =
        sign_key_rotation_with_escape(&chain, &account, 1, &old, &escape, &NEW, EPOCH).unwrap();
    let req = NodeRpcRequest::RotateAccountKey(KeyRotationWire::from_cert(&cert));
    let (accepted, _, message) = node.seal(&chain, &req, &rules);
    assert!(accepted, "{message}");
    assert_eq!(
        node.ledger.pockets[&account].public_key,
        pocket_keypair(&NEW).public_key()
    );

    // Network-wide.
    let rules = ProtocolRules {
        key_rotation: KeyRotationRules::ESCAPE_SIGNED_ONLY,
        ..crate::test_genesis_rules()
    };
    let mut node = Node::new("escape_only_network");
    node.open_pocket(account, old, xcr(9));
    let (accepted, _, message) =
        node.seal(&chain, &rotation(&chain, &account, 1, &OLD, &NEW), &rules);
    assert!(!accepted, "{message}");
}

/// Proves CLAIM-SAFE-04b: a multisig account, and an account with no live Pocket, cannot change
/// its key.
#[test]
fn multisig_and_archived_accounts_cannot_change_their_key() {
    let chain = crate::test_chain();
    let rules = active_rules();
    let mut node = Node::new("multisig");
    let policy = PublicKey {
        scheme: SignatureScheme::HybridMultisig,
        merkle_root: Hash32::from_bytes([0x55; 32]),
    };
    let account = policy.to_address();
    node.open_pocket(account, policy, xcr(9));
    let (accepted, mutated, message) =
        node.seal(&chain, &rotation(&chain, &account, 1, &OLD, &NEW), &rules);
    assert!(!accepted && !mutated);
    assert!(message.contains("multisig"), "{message}");

    let missing = pocket_keypair(&OLD).address();
    let (accepted, mutated, message) =
        node.seal(&chain, &rotation(&chain, &missing, 1, &OLD, &NEW), &rules);
    assert!(!accepted && !mutated);
    assert!(message.contains("revive"), "{message}");
}
