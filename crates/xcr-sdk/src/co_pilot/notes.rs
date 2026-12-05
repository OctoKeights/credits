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

//! The co-pilot, the people a co-pilot watches over, and the notes the two wallets exchange.

use super::*;

/// The person the owner trusts to watch shielded sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoPilot {
    pub name: String,
    /// The co-pilot's private address (`address/private:…`): where the notes go.
    pub stealth_uri: String,
    pub since_unix: u64,
}

/// Someone this wallet is the co-pilot of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ward {
    pub name: String,
    /// Their public address: what their shielded sends are sent from.
    pub address: Address,
    /// Their private address (`address/private:…`): where a request to undo goes.
    pub stealth_uri: String,
}

/// The token a co-pilot hands back with a request to undo `send_id`: only the owner's wallet
/// can make it, and only someone who read the owner's note has it.
pub fn undo_token(owner_seed: &[u8; 32], send_id: &Hash32) -> [u8; UNDO_TOKEN_BYTES] {
    let secret = domain_hash("XCR.COPILOT.UNDO_SECRET.V1", &[owner_seed]).0;
    let h = domain_hash("XCR.COPILOT.UNDO_TOKEN.V1", &[&secret, send_id.as_bytes()]).0;
    let mut out = [0u8; UNDO_TOKEN_BYTES];
    out.copy_from_slice(&h[..UNDO_TOKEN_BYTES]);
    out
}

/// What the owner's wallet tells the co-pilot about one shielded send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShieldedSendNote {
    pub send_id: Hash32,
    pub recipient: Address,
    pub amount: Amount,
    /// Until when the send can be undone.
    pub cancel_until_unix: u64,
    pub undo_token: [u8; UNDO_TOKEN_BYTES],
}

/// One encrypted memo of the co-pilot protocol. An encrypted memo holds 64 bytes, so a note
/// travels as two: [`Self::NoteSend`] and [`Self::NoteRecipient`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoPilotMemo {
    /// First half of a note: which send, how much, until when.
    NoteSend {
        send_id: Hash32,
        amount: Amount,
        cancel_until_unix: u64,
    },
    /// Second half of a note: who is being paid, and the token for a request to undo.
    /// `send_prefix` is the first four bytes of the send's id.
    NoteRecipient {
        recipient: Address,
        send_prefix: [u8; 4],
        undo_token: [u8; UNDO_TOKEN_BYTES],
    },
    /// The co-pilot asks the owner's wallet to undo `send_id`.
    UndoRequest {
        send_id: Hash32,
        undo_token: [u8; UNDO_TOKEN_BYTES],
    },
}

pub(super) const MEMO_MARK: char = '~';

impl CoPilotMemo {
    /// The memo's text: at most 64 bytes, so it fits an encrypted memo.
    pub fn to_text(&self) -> String {
        let (kind, raw) = match self {
            Self::NoteSend {
                send_id,
                amount,
                cancel_until_unix,
            } => {
                let mut raw = send_id.as_bytes().to_vec();
                raw.extend_from_slice(&amount.bits().to_le_bytes());
                // Seconds since 1970 fit 32 bits until the year 2106; later is clipped to that.
                let until = u32::try_from(*cancel_until_unix).unwrap_or(u32::MAX);
                raw.extend_from_slice(&until.to_le_bytes());
                ('A', raw)
            }
            Self::NoteRecipient {
                recipient,
                send_prefix,
                undo_token,
            } => {
                let mut raw = recipient.as_bytes().to_vec();
                raw.extend_from_slice(send_prefix);
                raw.extend_from_slice(undo_token);
                ('B', raw)
            }
            Self::UndoRequest {
                send_id,
                undo_token,
            } => {
                let mut raw = send_id.as_bytes().to_vec();
                raw.extend_from_slice(undo_token);
                ('U', raw)
            }
        };
        let mut out = String::with_capacity(64);
        out.push(MEMO_MARK);
        out.push(kind);
        out.push_str(&b64url_encode(&raw));
        out
    }

    /// Reads a memo. `None` for anything that isn't exactly one of ours.
    pub fn parse(text: &str) -> Option<Self> {
        let mut chars = text.chars();
        if chars.next()? != MEMO_MARK {
            return None;
        }
        let kind = chars.next()?;
        let body = chars.as_str();
        if body.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        let raw = b64url_decode(body)?;
        match (kind, raw.len()) {
            ('A', 44) => Some(Self::NoteSend {
                send_id: Hash32::from_bytes(raw[..32].try_into().ok()?),
                amount: Amount::from_bits(u64::from_le_bytes(raw[32..40].try_into().ok()?)),
                cancel_until_unix: u64::from(u32::from_le_bytes(raw[40..44].try_into().ok()?)),
            }),
            ('B', 46) => Some(Self::NoteRecipient {
                recipient: Address::from_bytes(raw[..32].try_into().ok()?),
                send_prefix: raw[32..36].try_into().ok()?,
                undo_token: raw[36..46].try_into().ok()?,
            }),
            ('U', 42) => Some(Self::UndoRequest {
                send_id: Hash32::from_bytes(raw[..32].try_into().ok()?),
                undo_token: raw[32..42].try_into().ok()?,
            }),
            _ => None,
        }
    }
}

impl ShieldedSendNote {
    /// The two memos that carry this note.
    pub fn to_memos(&self) -> [CoPilotMemo; 2] {
        let mut send_prefix = [0u8; 4];
        send_prefix.copy_from_slice(&self.send_id.as_bytes()[..4]);
        [
            CoPilotMemo::NoteSend {
                send_id: self.send_id,
                amount: self.amount,
                cancel_until_unix: self.cancel_until_unix,
            },
            CoPilotMemo::NoteRecipient {
                recipient: self.recipient,
                send_prefix,
                undo_token: self.undo_token,
            },
        ]
    }
}

/// A note as the co-pilot's wallet holds it. The recipient and token arrive in the second memo,
/// so they are `None` until it does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedNote {
    pub send_id: Hash32,
    pub amount: Amount,
    pub cancel_until_unix: u64,
    pub recipient: Option<Address>,
    pub undo_token: Option<[u8; UNDO_TOKEN_BYTES]>,
    pub received_unix: u64,
    /// The person watched over whose pending send on the network matches this note. `None`
    /// until a node confirms it: anyone can send a memo, so an unconfirmed note proves nothing.
    pub ward: Option<Address>,
    /// When this wallet asked the owner to undo it.
    pub undo_requested_unix: Option<u64>,
}
