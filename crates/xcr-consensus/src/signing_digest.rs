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

//! What a transaction's signature covers: the digest of its kind, bound to one network.

use super::*;

/// The digest a Layer-1 transaction's sender signs, which is also its id. It commits to the
/// network and its genesis (`chain`), so a payment signed for the practice network, or for an
/// earlier run of it, can never be replayed on mainnet or on a later run. There is no digest
/// without a network.
pub fn tx_signing_digest(chain: &ChainDomain, kind: &TransactionKind) -> Hash32 {
    match kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        } => {
            let null_bytes = innocence_nullifier.unwrap_or(Hash32::ZERO);
            let has_poi = [innocence_nullifier.is_some() as u8];
            chain_domain_hash(
                "XCR.TX.FAST_TRANSFER.V3",
                chain,
                &[
                    from.as_bytes(),
                    to_stealth.as_bytes(),
                    &[*stealth_view_tag],
                    &amount.bits().to_le_bytes(),
                    &fee.bits().to_le_bytes(),
                    &nonce.to_le_bytes(),
                    commitment.as_bytes(),
                    &has_poi,
                    null_bytes.as_bytes(),
                ],
            )
        }
        TransactionKind::VaultQueueWithdrawal {
            vault_owner,
            destination,
            amount,
            fee,
            nonce,
        } => chain_domain_hash(
            "XCR.TX.VAULT_QUEUE.V3",
            chain,
            &[
                vault_owner.as_bytes(),
                destination.as_bytes(),
                &amount.bits().to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
        TransactionKind::VaultEmergencyCancel {
            vault_owner,
            withdrawal_id,
            fee,
            nonce,
        } => chain_domain_hash(
            "XCR.TX.VAULT_CANCEL.V3",
            chain,
            &[
                vault_owner.as_bytes(),
                &withdrawal_id.to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
    }
}
