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

//! Posted swap offers: a book this node keeps of signed offers, outside the ledger. (Signed
//! checks are sealed operations: `xcr_ops::checks`.)

use super::*;
use xcr_types::ChainDomain;

pub(super) fn handle_post_swap_offer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    _unsettled_fee_bits: &mut i64,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix, .. } = *ctx;
    let NodeRpcRequest::PostSwapOffer { offer_bytes } = req else {
        unreachable!("dispatched by request type")
    };
    {
        let Some(offer) = AtomicSwapOffer::from_bytes_in(&**ledger, chain, offer_bytes) else {
            return Ok((
                reject(ledger, Hash32::ZERO, "invalid signed AtomicSwapOffer"),
                false,
            ));
        };
        if chain.chain_id == xcr_consensus::NetworkProfile::Mainnet.chain_id()
            && !xcr_contracts::htlc_offers::swap_offer_open_on_mainnet(&offer.counter_asset)
        {
            return Ok((
                reject(
                    ledger,
                    offer.offer_id,
                    xcr_contracts::htlc_offers::EVM_SWAPS_CLOSED_ON_MAINNET,
                ),
                false,
            ));
        }
        if offer.expiry_unix <= now_unix {
            return Ok((
                reject(ledger, offer.offer_id, "swap offer expiry is in the past"),
                false,
            ));
        }
        if swap_offers.contains_key(&offer.offer_id) {
            return Ok((
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: offer.offer_id,
                    amount: offer.xcr_amount,
                    new_state_root: ledger.state_merkle_root(),
                    message: "swap offer already published".to_owned(),
                },
                false,
            ));
        }
        if swap_offers.len() >= 256
            && let Some(&first_key) = swap_offers.keys().next()
        {
            swap_offers.remove(&first_key);
        }
        swap_offers.insert(offer.offer_id, (offer.expiry_unix, offer_bytes.clone()));
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: offer.offer_id,
                amount: offer.xcr_amount,
                new_state_root: ledger.state_merkle_root(),
                message: format!(
                    "published signed P2P atomic swap offer ({} <-> {} {})",
                    offer.xcr_amount.format_symbolic(),
                    offer.counter_amount,
                    offer.counter_asset
                ),
            },
            true,
        ))
    }
}
