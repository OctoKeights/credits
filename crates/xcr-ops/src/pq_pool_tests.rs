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

//! The shielded pool as pure functions: a deposit proven and signed for this network writes
//! one pool record and splits its fee by the supply rule, the same transaction again is
//! already recorded, one made for another run of the network is refused, and the reads
//! serve the new note and the tree's root.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_stark::pool::{NoteTree, SpendingKey, create_note, digest_bytes};
use xcr_stark::pool_tx::{Deposit, PoolTx, build_pool_tx};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, PocketState};
use xcr_wire::rpc::NodeRpcResponse;

use crate::pq_pool::{notes, nullifier_status, transact};
use crate::{Ctx, Outcome, charge_split};

fn deposit_tx(chain: &ChainDomain, pocket: &mut Keypair, amount: u64, fee: u64) -> PoolTx {
    let alice = SpendingKey::from_seed(&[0x92; 32]);
    let out = create_note(&alice.address(), amount - fee, b"", &[7; 32]).unwrap();
    let deposit = Deposit {
        from: pocket.address(),
        amount,
        public_key: pocket.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        chain,
        NoteTree::new().root(),
        &[],
        &[out],
        fee,
        Some(deposit),
        None,
        [7; 32],
    )
    .unwrap();
    let sig = pocket
        .sign_publishing_key_bundle(tx.tx_id(chain).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    tx
}

#[test]
fn a_deposit_writes_one_pool_record_once_and_only_on_its_own_network() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let ctx = Ctx {
        supply_floor_bps: 5_000,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    };
    let fee = ctx.min_fee.bits();
    let mut pocket = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x91; 32]);
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertPocket {
            address: pocket.address(),
            public_key: pocket.public_key(),
            state: PocketState::new(
                Amount::from_credits(100).unwrap(),
                Amount::from_credits(100).unwrap(),
            ),
        },
        true,
    );
    let amount = 1_000 * fee;

    // Made for another run of the network: refused, nothing written.
    let other_run = ChainDomain::new(chain.chain_id, Hash32([0xee; 32]));
    let foreign = deposit_tx(&other_run, &mut pocket, amount, fee);
    let refused = transact(&chain, &foreign.to_bytes(), &state, &ctx).unwrap();
    assert!(matches!(
        refused.outcome,
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    let tx = deposit_tx(&chain, &mut pocket, amount, fee);
    let done = transact(&chain, &tx.to_bytes(), &state, &ctx).unwrap();
    assert!(done.estate.is_none());
    let Outcome::Write(change) = done.outcome else {
        panic!("a valid deposit writes");
    };
    assert_eq!(
        change.fees,
        vec![charge_split(5_000, Amount::from_bits(fee))]
    );
    assert!(matches!(
        &change.records[..],
        [WalRecord::UpsertPqPool { .. }]
    ));
    for record in change.records {
        state.apply_in_memory(record, true);
    }
    assert_eq!(state.pq_pool_balance, Amount::from_bits(amount - fee));

    // Again: already recorded, accepted, nothing written.
    let again = transact(&chain, &tx.to_bytes(), &state, &ctx).unwrap();
    assert!(matches!(
        again.outcome,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted: true, .. })
    ));

    let mut tree = NoteTree::new();
    tree.append(tx.outputs[0].cm);
    let Ok(Outcome::Answer(NodeRpcResponse::PqPoolNotes {
        total_notes,
        root,
        notes,
        ..
    })) = notes(0, &state)
    else {
        panic!("a page of notes");
    };
    assert_eq!((total_notes, notes.len()), (1, 1));
    assert_eq!(root, digest_bytes(&tree.root()));
    assert!(matches!(
        nullifier_status(&[[3; 32]], &state),
        Outcome::Answer(NodeRpcResponse::PqNullifierStatus { spent }) if spent == vec![false]
    ));
}
