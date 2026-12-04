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

//! The supply and open-contracts summary query.

use super::*;

pub(super) fn handle_get_supply_and_contracts_summary(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    _swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let NodeRpcRequest::GetSupplyAndContractsSummary = req else {
        unreachable!("dispatched by request type")
    };
    {
        let audit = ledger.supply_check_report();
        let open_script_vaults = ledger.open_script_vaults_count();
        let group_pledges = ledger
            .group_pledges
            .values()
            .rev()
            .take(16)
            .map(|c| {
                let pl = c
                    .pledges
                    .iter()
                    .fold(Amount::ZERO, |s, (_, a)| s.saturating_add(*a));
                (
                    c.group_pledge_id,
                    c.title.clone(),
                    pl,
                    c.goal_amount,
                    c.deadline_unix,
                    c.status,
                )
            })
            .collect();
        Ok((
            NodeRpcResponse::SupplyAndContractsSummary {
                pockets_total: audit.pockets_total,
                stealth_utxos_total: audit.stealth_utxos_total,
                locked_contracts_total: audit.locked_contracts_total,
                circulating_supply: audit.circulating_supply,
                total_burned: audit.total_burned,
                delta_conserved: audit.delta_conservation_verified,
                open_script_vaults,
                group_pledges,
            },
            false,
        ))
    }
}
