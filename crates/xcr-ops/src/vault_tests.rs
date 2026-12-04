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

//! The Safety Vault operations as pure functions: a deposit splits its fee by the supply rule
//! and marks a planning owner alive, a cancel puts a queued withdrawal back, and two vaults
//! paying one destination at the same seal credit it both amounts.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::legacy_and_vault::{
    sign_vault_or_legacy_owner, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire::rpc_vault_and_legacy::{VaultCancelWire, VaultDepositWire, VaultQueueWire};

use crate::legacy_policy::execute_at_epoch;
use crate::vault::settle_matured;
use crate::{Ctx, Outcome, charge_split};

const NOW: u64 = 1_900_000_000;
const TIMELOCK_MS: u64 = 600_000;
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const CAROL: [u8; 32] = [0xC4; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_pockets(seeds: &[[u8; 32]], balance: Amount) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = pocket_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(balance, balance),
            },
            true,
        );
    }
    state
}

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn run(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Outcome {
    let outcome = execute_at_epoch(chain, req, state, ctx, EpochId(10)).expect("a vault request");
    if let Outcome::Write(change) = &outcome {
        for record in change.records.clone() {
            state.apply_in_memory(record, true);
        }
    }
    outcome
}

fn deposit(chain: &ChainDomain, seed: &[u8; 32], amount: Amount, fee: Amount) -> NodeRpcRequest {
    let mut kp = pocket_keypair(seed);
    let owner = kp.address();
    let salt = [1; 16];
    let tx_id = vault_deposit_digest(chain, &owner, amount, TIMELOCK_MS, fee, &salt);
    NodeRpcRequest::VaultDeposit(VaultDepositWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        amount,
        timelock_ms: TIMELOCK_MS,
        fee,
        salt,
        sig: sign_vault_or_legacy_owner(&mut kp, &tx_id),
    })
}

fn queue(chain: &ChainDomain, seed: &[u8; 32], amount: Amount, fee: Amount) -> NodeRpcRequest {
    let mut kp = pocket_keypair(seed);
    let owner = kp.address();
    let destination = pocket_keypair(&CAROL).address();
    let salt = [2; 16];
    let tx_id = vault_queue_withdrawal_digest(chain, &owner, &destination, amount, fee, &salt);
    NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        destination,
        amount,
        fee,
        salt,
        sig: sign_vault_or_legacy_owner(&mut kp, &tx_id),
    })
}

#[test]
fn a_cancel_puts_a_queued_withdrawal_back_into_the_vault() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let ctx = ctx(5_000);
    let fee = ctx.min_fee;
    let mut state = with_pockets(&[ALICE, CAROL], xcr(10));
    let Outcome::Write(change) = run(
        &chain,
        &deposit(&chain, &ALICE, xcr(5), fee),
        &mut state,
        &ctx,
    ) else {
        panic!("a deposit writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    assert!(matches!(
        run(
            &chain,
            &queue(&chain, &ALICE, xcr(2), fee),
            &mut state,
            &ctx
        ),
        Outcome::Write(_)
    ));
    let alice = pocket_keypair(&ALICE).address();
    let id = state.vaults[&alice].pending[0].id;

    let mut kp = pocket_keypair(&ALICE);
    let salt = [3; 16];
    let tx_id = vault_emergency_cancel_digest(&chain, &alice, id, false, &salt);
    let cancel = NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
        tx_id,
        owner: alice,
        actor_pubkey: kp.public_key(),
        withdrawal_id: id,
        is_guardian_wots: false,
        salt,
        sig: sign_vault_or_legacy_owner(&mut kp, &tx_id),
    });
    let Outcome::Write(change) = run(&chain, &cancel, &mut state, &ctx) else {
        panic!("the owner's cancel writes");
    };
    assert!(change.fees.is_empty());
    assert!(state.vaults[&alice].pending.is_empty());
    assert_eq!(state.vaults[&alice].balance, xcr(5));
    let Some(Outcome::Answer(NodeRpcResponse::VaultInfo(info))) = execute_at_epoch(
        &chain,
        &NodeRpcRequest::GetVaultState { owner: alice },
        &state,
        &ctx,
        EpochId(10),
    ) else {
        panic!("the vault's state");
    };
    assert_eq!(info.balance, xcr(5));
}

#[test]
fn two_vaults_paying_one_destination_at_one_seal_credit_it_both() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let ctx = ctx(0);
    let fee = ctx.min_fee;
    let mut state = with_pockets(&[ALICE, BOB, CAROL], xcr(10));
    for (seed, amount) in [(ALICE, xcr(2)), (BOB, xcr(3))] {
        assert!(matches!(
            run(
                &chain,
                &deposit(&chain, &seed, xcr(5), fee),
                &mut state,
                &ctx
            ),
            Outcome::Write(_)
        ));
        assert!(matches!(
            run(&chain, &queue(&chain, &seed, amount, fee), &mut state, &ctx),
            Outcome::Write(_)
        ));
    }
    let now_ms = NOW * 1_000;
    assert_eq!(settle_matured(&state, now_ms + TIMELOCK_MS - 1).1, 0);
    let (records, released) = settle_matured(&state, now_ms + TIMELOCK_MS);
    assert_eq!((records.len(), released), (2, 2));
    for record in records {
        state.apply_in_memory(record, true);
    }
    let carol = pocket_keypair(&CAROL).address();
    assert_eq!(state.pockets[&carol].state.balance, xcr(15));
    assert!(settle_matured(&state, now_ms + TIMELOCK_MS).0.is_empty());
}
