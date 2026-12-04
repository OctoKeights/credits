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

//! **Creating and crediting Pockets**: the node's side of `xcr_ops::account_ops`, which has
//! the rules (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! The rules decide what a registration or a stealth claim writes. The node adds what is its
//! own: how much of a stealth output the seal reserved for a claim, and the announcement of an
//! output a claim empties.

use std::collections::BTreeMap;
use std::io;
use xcr_types::ChainDomain;

use xcr_consensus::{NetworkProfile, ProtocolRules};
use xcr_net::NodeRpcRequest;
use xcr_storage::{PersistentLedger, WalRecord};
use xcr_types::{Address, Amount};

use crate::mesh_node::StealthAnnouncement;
use crate::pq_pool::PoolRpcOutcome;

#[cfg(test)]
use xcr_crypto::PublicKey;
#[cfg(test)]
use xcr_net::NodeRpcResponse;

/// Runs `req` if it creates or credits a Pocket; `None` if it is some other request.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_account_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    stealth_announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    unsettled_fee_bits: &mut i64,
    rules_now: &ProtocolRules,
    network: NetworkProfile,
    reserved_stealth: Option<&mut BTreeMap<Address, Amount>>,
    now_unix: u64,
) -> io::Result<Option<PoolRpcOutcome>> {
    let ctx = xcr_ops::Ctx::new(rules_now, now_unix);
    match req {
        NodeRpcRequest::RegisterPocket { .. } => {
            // The one operation that makes money: a test network's capped starting grant
            // (none on Mainnet). It charges no fee.
            let outcome = xcr_ops::account_ops::register(chain, req, ledger, &ctx, network);
            let (resp, mutated) =
                crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)?;
            Ok(Some((resp, mutated, Vec::new())))
        }
        NodeRpcRequest::ClaimStealthUtxo {
            one_time_address, ..
        } => {
            // At a seal a claim takes exactly what the seal reserved of the output, once.
            let take = reserved_stealth
                .map(|reserved| reserved.remove(one_time_address).unwrap_or(Amount::ZERO));
            let outcome = xcr_ops::account_ops::claim_stealth(chain, req, ledger, &ctx, take);
            let empties = matches!(&outcome, xcr_ops::Outcome::Write(change)
                if !change.records.iter().any(|r| matches!(r, WalRecord::KeepStealthRemainder { .. })));
            let (resp, mutated) =
                crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
                    crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
                })?;
            if empties {
                stealth_announcements.remove(one_time_address);
            }
            Ok(Some((resp, mutated, Vec::new())))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger(name: &str) -> PersistentLedger {
        let dir =
            std::env::temp_dir().join(format!("xcr_account_ops_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        PersistentLedger::open(dir.join("ledger.wal")).unwrap()
    }

    fn register(
        ledger: &mut PersistentLedger,
        address: Address,
        public_key: PublicKey,
        daily_limit: Amount,
        signature: Vec<u8>,
    ) -> NodeRpcResponse {
        let req = NodeRpcRequest::RegisterPocket {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit,
            signature,
        };
        let mut fees = 0;
        execute_account_rpc(
            &crate::test_chain(),
            &req,
            ledger,
            &mut BTreeMap::new(),
            &mut fees,
            &crate::test_genesis_rules(),
            NetworkProfile::LocalDevnet,
            None,
            0,
        )
        .unwrap()
        .unwrap()
        .0
    }

    #[test]
    fn nobody_but_the_pockets_own_key_can_open_it_or_choose_its_limit() {
        use xcr_contracts::pocket_registration::sign_pocket_registration;
        let mut ledger = ledger("third_party");
        let chain = crate::test_chain();
        let victim = [0x61; 32];
        let attacker = [0x62; 32];
        let victim_kp = xcr_contracts::keys::pocket_keypair(&victim);
        let tiny = Amount::from_bits(1);

        // A third party presents the victim's address and key with its own signature.
        let (_, _, attacker_sig) = sign_pocket_registration(&chain, &attacker, tiny, Amount::ZERO);
        let resp = register(
            &mut ledger,
            victim_kp.address(),
            victim_kp.public_key(),
            tiny,
            attacker_sig,
        );
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        // With no signature at all.
        let resp = register(
            &mut ledger,
            victim_kp.address(),
            victim_kp.public_key(),
            tiny,
            Vec::new(),
        );
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        // Replaying the owner's own registration with another limit.
        let limit = Amount::from_credits(40).unwrap();
        let (address, public_key, sig) =
            sign_pocket_registration(&chain, &victim, limit, Amount::ZERO);
        let resp = register(&mut ledger, address, public_key, tiny, sig.clone());
        assert!(matches!(resp, NodeRpcResponse::Error(_)), "{resp:?}");
        assert!(!ledger.pockets.contains_key(&address));

        // The owner's own registration opens it with the limit the owner signed.
        let resp = register(&mut ledger, address, public_key, limit, sig);
        assert!(
            matches!(resp, NodeRpcResponse::PocketInfo { found: true, daily_limit, .. } if daily_limit == limit),
            "{resp:?}"
        );
        assert_eq!(ledger.pockets[&address].state.daily_limit, limit);
    }
}
