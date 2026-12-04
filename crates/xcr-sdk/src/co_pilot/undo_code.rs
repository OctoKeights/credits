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

//! The short code a co-pilot reads out to undo a send.

use super::*;
use xcr_types::ChainDomain;

/// The owner's signed cancel of one cancellable send, made in advance (`xcrundo1_…`).
///
/// Whoever holds it can hand it to a node while the send's window is open; the money goes back
/// to the owner. It can't be turned into anything else: the signature covers the cancel of
/// that one send and nothing more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoCode {
    pub send_id: Hash32,
    pub sender: Address,
    pub sender_pubkey: PublicKey,
    pub sig: Vec<u8>,
}

impl UndoCode {
    pub const PREFIX: &'static str = "xcrundo1_";

    /// The owner signs the cancel of `send_id`.
    pub fn sign(chain: &ChainDomain, owner_seed: &[u8; 32], send_id: &Hash32) -> Self {
        let (sender, sender_pubkey, _, sig) =
            sign_cancellable_send_cancel(chain, owner_seed, send_id);
        Self {
            send_id: *send_id,
            sender,
            sender_pubkey,
            sig,
        }
    }

    /// True if the code is the sender's own signature over the cancel of `send_id`: what a node
    /// checks before it cancels.
    pub fn verify(&self, chain: &ChainDomain) -> bool {
        crate::verify_gift_or_burn_sig(
            &self.sender_pubkey,
            &self.sender,
            &cancellable_send_cancel_id(chain, &self.send_id, &self.sender),
            &self.sig,
        )
    }

    pub fn to_code(&self) -> String {
        let mut out = Vec::with_capacity(32 + 32 + 33 + 4 + self.sig.len());
        out.extend_from_slice(self.send_id.as_bytes());
        out.extend_from_slice(self.sender.as_bytes());
        out.push(self.sender_pubkey.scheme as u8);
        out.extend_from_slice(self.sender_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&(self.sig.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.sig);
        format!("{}{}", Self::PREFIX, hex_encode(&out))
    }

    pub fn parse(code: &str) -> Option<Self> {
        let raw = hex_decode(code.trim().strip_prefix(Self::PREFIX)?)?;
        let send_id = Hash32::from_bytes(raw.get(0..32)?.try_into().ok()?);
        let sender = Address::from_bytes(raw.get(32..64)?.try_into().ok()?);
        let scheme = SignatureScheme::from_u8(*raw.get(64)?)?;
        let merkle_root = Hash32::from_bytes(raw.get(65..97)?.try_into().ok()?);
        let sig_len = u32::from_le_bytes(raw.get(97..101)?.try_into().ok()?) as usize;
        if sig_len > xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES || 101 + sig_len != raw.len() {
            return None;
        }
        Some(Self {
            send_id,
            sender,
            sender_pubkey: PublicKey {
                scheme,
                merkle_root,
            },
            sig: raw[101..].to_vec(),
        })
    }
}
