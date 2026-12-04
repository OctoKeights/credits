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

//! The script vault operations as pure functions: a lock writes the vault and its opened
//! marker and takes exactly amount plus fee out of the live supply, a spend pays the whole
//! vault out (twice to one Pocket on one update), and a spent vault cannot be locked again.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::credscript::{CredOp, CredScript, encode_witness_stack, sign_script_vault_lock};
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, PocketState};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_800_000_000;

fn with_pockets(seeds: &[[u8; 32]]) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = pocket_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            },
            true,
        );
    }
    state
}

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn write(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Change {
    let Some(Outcome::Write(change)) = crate::execute(chain, req, state, ctx) else {
        panic!("a valid request writes");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn always_true() -> CredScript {
    CredScript::new(vec![CredOp::PushTrue]).unwrap()
}

fn lock_request(chain: &ChainDomain, amount: Amount, fee: Amount) -> NodeRpcRequest {
    let script_hash = always_true().script_hash();
    let (depositor, depositor_pubkey, vault_id, sig65) =
        sign_script_vault_lock(chain, &[1; 32], &script_hash, amount, fee, [6; 16]);
    NodeRpcRequest::LockScriptVault {
        vault_id,
        depositor,
        depositor_pubkey,
        script_hash,
        amount,
        fee,
        salt: [6; 16],
        sig65,
    }
}

/// A lock writes the vault, then its opened marker, splits its fee by the supply rule, and
/// takes the fee out of the live supply (the amount stays live, in the vault).
#[test]
fn a_lock_writes_the_vault_and_its_opened_marker() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    for floor in [0, 5_000] {
        let ctx = ctx(floor);
        let fee = ctx.min_fee;
        let mut state = with_pockets(&[[1; 32]]);
        let req = lock_request(&chain, Amount::from_credits(5).unwrap(), fee);
        let NodeRpcRequest::LockScriptVault { vault_id, .. } = req else {
            unreachable!()
        };
        let before = state.total_live_accounted_bits();
        let change = write(&chain, &req, &mut state, &ctx);
        let split = crate::charge_split(floor, fee);
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertScriptVault { fee_burned, .. },
            WalRecord::RecordSpentNullifiers { nullifiers },
        ] = change.records.as_slice()
        else {
            panic!("a vault record, then the opened marker");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(nullifiers, &vec![crate::opened_marker(&vault_id)]);
        assert_eq!(
            before - state.total_live_accounted_bits(),
            u128::from(fee.bits())
        );
    }
}

/// A spend pays the vault out in full, crediting a Pocket named twice both payouts on one
/// update; the same lock is then refused, because the vault was opened before.
#[test]
fn a_spent_vault_pays_out_once_and_cannot_be_locked_again() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let mut state = with_pockets(&[[1; 32], [2; 32]]);
    let amount = Amount::from_credits(5).unwrap();
    let lock = lock_request(&chain, amount, ctx.min_fee);
    let NodeRpcRequest::LockScriptVault { vault_id, .. } = lock else {
        unreachable!()
    };
    write(&chain, &lock, &mut state, &ctx);
    let heir = pocket_keypair(&[2; 32]).address();
    let half = Amount::from_credits(2).unwrap();
    let rest = amount.checked_sub(half).unwrap();
    let spend = NodeRpcRequest::SpendScriptVault {
        vault_id,
        script_bytes: always_true().to_bytes(),
        witness_bytes: encode_witness_stack(&[]),
        payouts: vec![(heir, half), (heir, rest)],
    };
    let before = state.total_live_accounted_bits();
    let change = write(&chain, &spend, &mut state, &ctx);
    assert!(change.fees.is_empty());
    let [WalRecord::UpsertScriptVault { pocket_updates, .. }] = change.records.as_slice() else {
        panic!("one vault record");
    };
    assert_eq!(
        pocket_updates,
        &vec![(heir, Amount::from_credits(55).unwrap())]
    );
    assert_eq!(before, state.total_live_accounted_bits());
    // Spending again, or locking again, writes nothing.
    assert!(matches!(
        crate::execute(&chain, &spend, &state, &ctx),
        Some(Outcome::Answer(_))
    ));
    state.script_vaults.remove(&vault_id);
    assert!(matches!(
        crate::execute(&chain, &lock, &state, &ctx),
        Some(Outcome::Answer(_))
    ));
}
