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

//! The SOS message itself: why it was raised, and how it hides in a payment memo.

use super::*;

/// Why an SOS was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SosReason {
    /// A Safety Vault withdrawal was queued under the duress PIN.
    VaultWithdrawal = 1,
    /// A payment was sent under the duress PIN. Nothing can be cancelled; the guardian is told.
    Transfer = 2,
    /// The owner is testing that the guardian's wallet hears them. Nothing is cancelled.
    Drill = 3,
}

impl SosReason {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::VaultWithdrawal),
            2 => Some(Self::Transfer),
            3 => Some(Self::Drill),
            _ => None,
        }
    }

    /// A few words for the guardian's screen.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::VaultWithdrawal => "forced Safety Vault withdrawal",
            Self::Transfer => "forced payment",
            Self::Drill => "drill",
        }
    }
}

/// The seed of the courier account that pays for a decoy wallet's SOS payments, so that the
/// decoy's own balance never shows them. Anyone with the decoy's seed can work it out; nothing
/// on the network connects the two accounts.
pub fn sos_courier_seed(decoy_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.SOS.COURIER_SEED.V1", &[decoy_seed]).0
}

/// The six bytes that name a vault inside a message.
pub fn sos_vault_tag(owner: &Address) -> [u8; 6] {
    let h = domain_hash("XCR.SOS.VAULT_TAG.V1", &[owner.as_bytes()]).0;
    h[..6].try_into().expect("6 bytes")
}

/// One SOS: which vault, which withdrawal, when and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SosMessage {
    pub reason: SosReason,
    /// [`sos_vault_tag`] of the vault's owner.
    pub vault_tag: [u8; 6],
    /// The queued withdrawal to cancel. `0`: the sender couldn't tell which, or there is none.
    pub withdrawal_id: u64,
    /// When it was sent (unix seconds, by the sender's clock).
    pub time_unix: u64,
    /// Random, so that the same message is never accepted twice.
    pub nonce: [u8; 8],
}

impl SosMessage {
    pub fn new(
        reason: SosReason,
        owner: &Address,
        withdrawal_id: u64,
        time_unix: u64,
        nonce: [u8; 8],
    ) -> Self {
        Self {
            reason,
            vault_tag: sos_vault_tag(owner),
            withdrawal_id,
            time_unix,
            nonce,
        }
    }

    pub(super) fn body(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = MESSAGE_VERSION;
        b[1] = self.reason as u8;
        b[2..8].copy_from_slice(&self.vault_tag);
        b[8..16].copy_from_slice(&self.withdrawal_id.to_le_bytes());
        b[16..24].copy_from_slice(&self.time_unix.to_le_bytes());
        b[24..32].copy_from_slice(&self.nonce);
        b
    }

    pub(super) fn mac(key: &[u8; 32], body: &[u8]) -> [u8; 16] {
        let h = domain_hash("XCR.SOS.MESSAGE_MAC.V1", &[key, body]).0;
        h[..16].try_into().expect("16 bytes")
    }

    /// The message as a payment note: always [`SOS_MEMO_CHARS`] characters, authenticated with
    /// the secret `key` the owner shares with this one guardian.
    pub fn to_memo(&self, key: &[u8; 32]) -> String {
        let mut raw = [0u8; SOS_MESSAGE_BYTES];
        let body = self.body();
        raw[..32].copy_from_slice(&body);
        raw[32..].copy_from_slice(&Self::mac(key, &body));
        let memo = b64url_encode(&raw);
        debug_assert_eq!(memo.len(), SOS_MEMO_CHARS);
        memo
    }

    /// Reads a note as an SOS authenticated with `key`. `None` if it isn't one, was changed, or
    /// was made with another key.
    pub fn from_memo(memo: &str, key: &[u8; 32]) -> Option<Self> {
        let raw = sos_memo_bytes(memo)?;
        let (body, mac) = raw.split_at(32);
        if !ct_eq_slice(mac, &Self::mac(key, body)) {
            return None;
        }
        Some(Self {
            reason: SosReason::from_u8(body[1])?,
            vault_tag: body[2..8].try_into().ok()?,
            withdrawal_id: u64::from_le_bytes(body[8..16].try_into().ok()?),
            time_unix: u64::from_le_bytes(body[16..24].try_into().ok()?),
            nonce: body[24..32].try_into().ok()?,
        })
    }
}

/// The 48 bytes of a note that has an SOS message's shape, whoever made it.
pub(super) fn sos_memo_bytes(memo: &str) -> Option<[u8; SOS_MESSAGE_BYTES]> {
    if memo.len() != SOS_MEMO_CHARS {
        return None;
    }
    let raw: [u8; SOS_MESSAGE_BYTES] = b64url_decode(memo)?.try_into().ok()?;
    (raw[0] == MESSAGE_VERSION && SosReason::from_u8(raw[1]).is_some()).then_some(raw)
}

/// `true` if a note has the shape of an SOS message. Says nothing about who made it.
pub fn looks_like_sos_memo(memo: &str) -> bool {
    sos_memo_bytes(memo).is_some()
}
