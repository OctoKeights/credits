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

//! The Pocket operations as pure functions: a registration grants at most the network's cap
//! and writes nothing for a Pocket that exists, and a stealth claim at a seal takes only what
//! the seal reserved, opens the claimant's Pocket if need be and gives the rest back.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::pocket_registration::sign_pocket_registration;
use xcr_crypto::stealth::{StealthKeypair, one_time_address_for};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{
    Amount, ChainDomain, DEFAULT_POCKET_DAILY_LIMIT, EpochId, MIN_BASE_FEE_BITS, PocketState,
};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::account_ops::{MAX_TESTNET_STARTING_GRANT_XCR, claim_stealth, register};
use crate::{Change, Ctx, Outcome, Reply, charge_split};

const ALICE: [u8; 32] = [0xA1; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn chain() -> ChainDomain {
    NetworkProfile::TestnetBeta.chain_domain()
}

fn ctx(supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    }
}

fn write(outcome: Outcome, state: &mut LedgerState) -> Change {
    let Outcome::Write(change) = outcome else {
        panic!("a valid request writes: {outcome:?}");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn registration(grant: Amount) -> NodeRpcRequest {
    let limit = xcr(40);
    let (address, public_key, signature) = sign_pocket_registration(&chain(), &ALICE, limit, grant);
    NodeRpcRequest::RegisterPocket {
        address,
        public_key,
        grant_from_miner: grant,
        daily_limit: limit,
        signature,
    }
}

#[test]
fn a_registration_grants_at_most_the_cap_and_only_once() {
    let req = registration(xcr(1_000));
    let mut state = LedgerState::new();
    let mainnet = register(&chain(), &req, &state, &ctx(0), NetworkProfile::Mainnet);
    let Outcome::Write(change) = mainnet else {
        panic!("a new Pocket is written");
    };
    assert!(matches!(
        &change.records[..],
        [WalRecord::UpsertPocket { state, .. }] if state.balance.is_zero()
    ));

    let change = write(
        register(&chain(), &req, &state, &ctx(0), NetworkProfile::TestnetBeta),
        &mut state,
    );
    assert!(change.fees.is_empty());
    let cap = xcr(MAX_TESTNET_STARTING_GRANT_XCR);
    assert!(
        matches!(change.reply, Reply::PocketInfo { balance, daily_limit, .. }
            if balance == cap && daily_limit == xcr(40)),
        "{:?}",
        change.reply
    );
    let address = pocket_keypair(&ALICE).address();
    assert_eq!(state.pockets[&address].state.balance, cap);

    // Again: the Pocket as it stands, and nothing written.
    let again = register(&chain(), &req, &state, &ctx(0), NetworkProfile::TestnetBeta);
    assert!(
        matches!(again, Outcome::Answer(NodeRpcResponse::PocketInfo { found: true, balance, .. }) if balance == cap)
    );
}

#[test]
fn a_registration_signed_for_another_limit_is_refused() {
    let mut req = registration(Amount::ZERO);
    if let NodeRpcRequest::RegisterPocket { daily_limit, .. } = &mut req {
        *daily_limit = xcr(41);
    }
    let out = register(
        &chain(),
        &req,
        &LedgerState::new(),
        &ctx(0),
        NetworkProfile::TestnetBeta,
    );
    assert!(matches!(out, Outcome::Answer(NodeRpcResponse::Error(_))));
}

#[test]
fn a_claim_at_a_seal_takes_what_was_reserved_and_gives_the_rest_back() {
    let stealth = StealthKeypair::from_seed(&[0x5E; 32]);
    let spend_pub = stealth.meta_address().spend_pub;
    let kdf = [0x07; 32];
    let one_time_address = one_time_address_for(&spend_pub, &kdf);
    let claimant = pocket_keypair(&ALICE);
    let claimant_pocket = claimant.address();
    let mut state = LedgerState::new();
    state.add_stealth_utxo_mem(one_time_address, xcr(10), true);
    let req = NodeRpcRequest::ClaimStealthUtxo {
        one_time_address,
        claimant_pocket,
        claimant_pubkey: claimant.public_key(),
        spend_pub,
        kdf,
        claim_signature: stealth.sign_claim(&chain(), &one_time_address, &claimant_pocket),
    };

    // A seal that reserved nothing of the output for this claim.
    let none = claim_stealth(&chain(), &req, &state, &ctx(0), Some(Amount::ZERO));
    assert!(matches!(
        none,
        Outcome::Answer(NodeRpcResponse::StealthClaimReceipt {
            accepted: false,
            ..
        })
    ));

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let net = xcr(6).checked_sub(fee).unwrap();
    let change = write(
        claim_stealth(&chain(), &req, &state, &ctx(5_000), Some(xcr(6))),
        &mut state,
    );
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    let [
        WalRecord::UpsertPocket { state: opened, .. },
        WalRecord::ClaimStealthUtxo {
            new_pocket_balance, ..
        },
        WalRecord::KeepStealthRemainder { amount, .. },
    ] = &change.records[..]
    else {
        panic!("open, claim, remainder: {:?}", change.records);
    };
    assert_eq!(
        opened,
        &PocketState::new(Amount::ZERO, DEFAULT_POCKET_DAILY_LIMIT)
    );
    assert_eq!(*new_pocket_balance, net);
    assert_eq!(*amount, xcr(4));
    assert_eq!(state.stealth_utxos[&one_time_address], xcr(4));
    assert_eq!(state.pockets[&claimant_pocket].state.balance, net);

    // The rest, claimed off-seal, empties the output into the Pocket that now exists.
    let change = write(
        claim_stealth(&chain(), &req, &state, &ctx(0), None),
        &mut state,
    );
    assert!(matches!(
        &change.records[..],
        [WalRecord::ClaimStealthUtxo { .. }]
    ));
    assert!(
        state
            .stealth_utxos
            .get(&one_time_address)
            .is_none_or(|a| a.is_zero())
    );
}
