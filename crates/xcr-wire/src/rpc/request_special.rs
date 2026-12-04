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

//! The two requests whose layout is not a plain list of fields: a fast payment, which carries a
//! whole transaction, and an admin request, which wraps another request.

use xcr_types::{Transaction, TransactionKind};

use super::NodeRpcRequest;
use xcr_contracts::wire::{Addr, Amt, Bytes, Codec, Hash, Opt, Raw, U8, U64};

const FAST_PAY_TAG: u8 = 4;
const ADMIN_TOKEN_TAG: u8 = 193;
/// A transaction signature or range proof inside a fast payment.
const FAST_PAY_BLOB: Bytes = Bytes(65_535);
/// The request an admin token wraps.
const ADMIN_INNER: Bytes = Bytes(112 * 1024);

pub(crate) fn request_size_hint(req: &NodeRpcRequest) -> usize {
    match req {
        NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            bulletproof_672,
            ..
        } => {
            let nullifier = match &tx.kind {
                TransactionKind::FastTransfer {
                    innocence_nullifier: Some(_),
                    ..
                } => 32,
                _ => 0,
            };
            195 + nullifier + tx.signature_bytes.len() + bulletproof_672.len()
        }
        NodeRpcRequest::WithAdminToken { inner, .. } => 1 + 32 + 4 + inner.encoded_size_hint(),
        _ => 0,
    }
}

pub(crate) fn encode_request(req: &NodeRpcRequest, out: &mut Vec<u8>) {
    match req {
        NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment,
            bulletproof_672,
        } => {
            let TransactionKind::FastTransfer {
                from,
                to_stealth,
                stealth_view_tag,
                amount,
                fee,
                nonce,
                commitment,
                innocence_nullifier,
            } = &tx.kind
            else {
                panic!("SubmitBulletproofFastPay requires FastTransfer");
            };
            out.push(FAST_PAY_TAG);
            Hash.put(&tx.id, out);
            Addr.put(from, out);
            Addr.put(to_stealth, out);
            U8.put(stealth_view_tag, out);
            Amt.put(amount, out);
            Amt.put(fee, out);
            U64.put(nonce, out);
            Hash.put(commitment, out);
            Opt(Hash).put(innocence_nullifier, out);
            FAST_PAY_BLOB.put(&tx.signature_bytes, out);
            Raw.put(value_commitment, out);
            FAST_PAY_BLOB.put(bulletproof_672, out);
        }
        NodeRpcRequest::WithAdminToken { token, inner } => {
            out.push(ADMIN_TOKEN_TAG);
            Raw.put(token, out);
            ADMIN_INNER.put(&inner.encode(), out);
        }
        _ => {}
    }
}

pub(crate) fn decode_request(tag: u8, bytes: &[u8]) -> Option<NodeRpcRequest> {
    let mut pos = 1usize;
    let pos = &mut pos;
    let request = match tag {
        FAST_PAY_TAG => {
            let id = Hash.take(bytes, pos)?;
            let from = Addr.take(bytes, pos)?;
            let to_stealth = Addr.take(bytes, pos)?;
            let stealth_view_tag = U8.take(bytes, pos)?;
            let amount = Amt.take(bytes, pos)?;
            let fee = Amt.take(bytes, pos)?;
            let nonce = U64.take(bytes, pos)?;
            let commitment = Hash.take(bytes, pos)?;
            let innocence_nullifier = Opt(Hash).take(bytes, pos)?;
            let signature_bytes = FAST_PAY_BLOB.take(bytes, pos)?;
            let value_commitment = Raw.take(bytes, pos)?;
            let bulletproof_672 = FAST_PAY_BLOB.take(bytes, pos)?;
            NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction {
                    id,
                    kind: TransactionKind::FastTransfer {
                        from,
                        to_stealth,
                        stealth_view_tag,
                        amount,
                        fee,
                        nonce,
                        commitment,
                        innocence_nullifier,
                    },
                    signature_bytes,
                },
                value_commitment,
                bulletproof_672,
            }
        }
        ADMIN_TOKEN_TAG => {
            let token = Raw.take(bytes, pos)?;
            let inner_bytes = ADMIN_INNER.take(bytes, pos)?;
            // An admin request cannot wrap another admin request or a genesis unlock.
            if matches!(inner_bytes.first(), Some(&ADMIN_TOKEN_TAG | &175)) {
                return None;
            }
            let inner = Box::new(NodeRpcRequest::decode(&inner_bytes)?);
            NodeRpcRequest::WithAdminToken { token, inner }
        }
        _ => return None,
    };
    (*pos == bytes.len()).then_some(request)
}
