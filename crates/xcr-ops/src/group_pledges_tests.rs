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

//! The group pledge operations as pure functions: joins split their fee by the supply rule,
//! and a pledge that missed its goal refunds each backer everything they pledged in one update.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::group_pledges::{sign_group_pledge_create, sign_group_pledge_join};
use xcr_contracts::keys::pocket_keypair;
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, EpochId, Hash32, PocketState};
use xcr_wire::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const CREATOR: [u8; 32] = [1; 32];
const BACKER: [u8; 32] = [2; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_pockets() -> LedgerState {
    let mut state = LedgerState::new();
    for seed in [CREATOR, BACKER] {
        let kp = pocket_keypair(&seed);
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

fn ctx(supply_floor_bps: u16, now_unix: u64) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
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

fn create(chain: &ChainDomain, fee: Amount) -> (Hash32, NodeRpcRequest) {
    let beneficiary = pocket_keypair(&CREATOR).address();
    let (creator, creator_pubkey, group_pledge_id, sig65) = sign_group_pledge_create(
        chain,
        &CREATOR,
        &beneficiary,
        "ROOF",
        xcr(20),
        NOW + 3_600,
        fee,
        [1; 16],
    )
    .unwrap();
    (
        group_pledge_id,
        NodeRpcRequest::CreateGroupPledge {
            group_pledge_id,
            creator,
            creator_pubkey,
            beneficiary,
            title: "ROOF".to_owned(),
            goal_amount: xcr(20),
            deadline_unix: NOW + 3_600,
            fee,
            salt: [1; 16],
            sig65,
        },
    )
}

fn join(chain: &ChainDomain, id: Hash32, amount: Amount, fee: Amount, salt: u8) -> NodeRpcRequest {
    let (backer, backer_pubkey, pledge_id, sig65) =
        sign_group_pledge_join(chain, &BACKER, &id, amount, fee, [salt; 16]);
    NodeRpcRequest::JoinGroupPledge {
        pledge_id,
        group_pledge_id: id,
        backer,
        backer_pubkey,
        amount,
        fee,
        salt: [salt; 16],
        sig65,
    }
}

/// Two joins by one backer, then a finalize after a missed deadline: each join splits its fee
/// by the supply rule, and the refund credits the backer both amounts in one update.
#[test]
fn a_missed_goal_refunds_each_backer_in_one_update() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let backer = pocket_keypair(&BACKER).address();
    for floor in [0, 5_000] {
        let ctx = ctx(floor, NOW);
        let fee = ctx.min_fee;
        let mut state = with_pockets();
        let (id, req) = create(&chain, fee);
        write(&chain, &req, &mut state, &ctx);
        for (amount, salt) in [(xcr(3), 1), (xcr(4), 2)] {
            let change = write(
                &chain,
                &join(&chain, id, amount, fee, salt),
                &mut state,
                &ctx,
            );
            let split = crate::charge_split(floor, fee);
            assert_eq!(change.fees, vec![split]);
            let [WalRecord::UpsertGroupPledge { fee_burned, .. }] = change.records.as_slice()
            else {
                panic!("one pledge record");
            };
            assert_eq!(*fee_burned, split.burned);
        }
        let before = state.pockets[&backer].state.balance;
        let finalize = NodeRpcRequest::FinalizeGroupPledge {
            group_pledge_id: id,
        };
        // Before the deadline, with the goal unmet, nothing happens.
        assert!(matches!(
            crate::execute(&chain, &finalize, &state, &ctx),
            Some(Outcome::Answer(_))
        ));
        let change = write(
            &chain,
            &finalize,
            &mut state,
            &self::ctx(floor, NOW + 3_600),
        );
        assert!(change.fees.is_empty());
        let [
            WalRecord::UpsertGroupPledge {
                group_pledge,
                pocket_updates,
                ..
            },
        ] = change.records.as_slice()
        else {
            panic!("one pledge record");
        };
        assert_eq!(group_pledge.status, 2);
        assert_eq!(
            pocket_updates,
            &vec![(backer, before.checked_add(xcr(7)).unwrap())]
        );
    }
}
