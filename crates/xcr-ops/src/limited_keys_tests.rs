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

//! The limited key operation as a pure function: a spend writes the key's state and balances,
//! then the owner's note, and its fee counts against the key's cap unless someone covers it.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::limited_keys::{LimitedKeyGrant, sign_covered_fee};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Address, Amount, ChainDomain, EpochId, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, Reply};

const NOW: u64 = 1_800_000_000;
const OWNER: [u8; 32] = [1; 32];
const SHOP: [u8; 32] = [2; 32];
const PARENT: [u8; 32] = [3; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_pockets(seeds: &[[u8; 32]]) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = pocket_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(xcr(50), xcr(50)),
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

fn spend(
    chain: &ChainDomain,
    grant: &LimitedKeyGrant,
    recipient: Address,
    amount: Amount,
    fee: Amount,
    covered_by: Option<&[u8; 32]>,
) -> NodeRpcRequest {
    let (spend_id, actor_sig65) = grant
        .sign_session_spend(chain, recipient, amount, [8; 16])
        .unwrap();
    NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: grant.public_grant().to_bytes(),
        session_id: grant.session_id,
        spend_id,
        recipient,
        amount,
        fee,
        spend_salt: [8; 16],
        actor_pubkey: grant.session_pubkey,
        actor_sig65,
        sponsor: covered_by.map(|seed| sign_covered_fee(chain, seed, &spend_id, fee)),
    }
}

/// An uncovered spend charges amount plus fee to the owner and to the key's cap, splits the
/// fee by the supply rule, and notes the fee; a covered one charges the fee to whoever
/// covers it, counts only the amount, and notes no fee.
#[test]
fn a_spend_counts_its_fee_against_the_cap_unless_covered() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let owner = pocket_keypair(&OWNER).address();
    let shop = pocket_keypair(&SHOP).address();
    let parent = pocket_keypair(&PARENT).address();
    for floor in [0, 5_000] {
        for covered in [false, true] {
            let ctx = ctx(floor);
            let fee = ctx.min_fee;
            let state = with_pockets(&[OWNER, SHOP, PARENT]);
            let grant = LimitedKeyGrant::issue(&chain, &OWNER, xcr(10), None, NOW + 3_600, [4; 32])
                .unwrap();
            let req = spend(
                &chain,
                &grant,
                shop,
                xcr(3),
                fee,
                covered.then_some(&PARENT),
            );
            let Some(Outcome::Write(change)) = crate::execute(&chain, &req, &state, &ctx) else {
                panic!("a valid spend writes");
            };
            let split = crate::charge_split(floor, fee);
            assert_eq!(change.fees, vec![split]);
            let [
                WalRecord::UpsertSessionState {
                    state: key,
                    pocket_updates,
                    fee_burned,
                    ..
                },
                WalRecord::LimitedKeySpendNote(note),
            ] = change.records.as_slice()
            else {
                panic!("the key's state, then the note");
            };
            assert_eq!(*fee_burned, split.burned);
            assert_eq!(note.unix, NOW);
            let Reply::Receipt { message, .. } = &change.reply else {
                panic!("an accepted receipt");
            };
            if covered {
                assert_eq!(key.cumulative_spent, xcr(3));
                assert_eq!(note.fee, Amount::ZERO);
                assert_eq!(
                    pocket_updates,
                    &vec![
                        (owner, xcr(47)),
                        (shop, xcr(53)),
                        (parent, xcr(50).checked_sub(fee).unwrap()),
                    ]
                    .into_iter()
                    .collect::<std::collections::BTreeMap<_, _>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                );
                assert!(message.ends_with(" [fee covered]"));
            } else {
                assert_eq!(key.cumulative_spent, xcr(3).checked_add(fee).unwrap());
                assert_eq!(note.fee, fee);
                assert!(pocket_updates.contains(&(owner, xcr(47).checked_sub(fee).unwrap())));
                assert!(!message.contains("[fee covered]"));
            }
        }
    }
}

/// An uncovered fee above four times the minimum is refused, and writes nothing.
#[test]
fn an_uncovered_fee_above_the_multiple_is_refused() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let state = with_pockets(&[OWNER, SHOP]);
    let grant =
        LimitedKeyGrant::issue(&chain, &OWNER, xcr(10), None, NOW + 3_600, [4; 32]).unwrap();
    let shop = pocket_keypair(&SHOP).address();
    let too_much = Amount::from_bits(
        ctx.min_fee.bits() * crate::limited_keys::LIMITED_KEY_MAX_FEE_MULTIPLE + 1,
    );
    let req = spend(&chain, &grant, shop, xcr(1), too_much, None);
    let Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        message,
        ..
    })) = crate::execute(&chain, &req, &state, &ctx)
    else {
        panic!("refused");
    };
    assert_eq!(message, "rejected: limited key spend fee too high");
}
