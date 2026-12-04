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

//! **Silent guardian SOS**: what a wallet opened with its duress PIN sends, unseen, to people
//! the owner chose beforehand, and what those people's wallets do with it.
//!
//! Someone forced to move money types their duress PIN ([`crate::duress`]). The decoy wallet
//! opens and does what it is told: a Safety Vault withdrawal is really queued, a payment is
//! really sent. Beside it one small private payment goes to each guardian, with a note. The
//! note is an [`SosMessage`]. A guardian's wallet that finds one cancels the named withdrawal
//! while it is still cooling.
//!
//! Those payments are not made from the decoy's own balance, which the person standing over
//! the owner can see, but from a **courier**: a separate account whose key comes from the
//! decoy's seed ([`sos_courier_seed`]) and which the owner filled beforehand from the real
//! wallet. The decoy's balance, its payment counter and its history move exactly as they would
//! with no guardians at all.
//!
//! # Who may cancel
//!
//! The network cancels a queued withdrawal for a signature by the vault's own account key, or
//! by the account's guardian key (`VaultEmergencyCancel`). Both are the owner's keys: the
//! guardian key is made from the owner's seed on the owner's device, and nothing on the network
//! names another person. So a guardian here holds no key. At enrolment the owner signs, with the
//! decoy's account key, one cancellation for each of the vault's next withdrawal numbers (a
//! [`CancelTicket`]), and hands them over in a [`GuardianPack`]. A ticket cancels exactly one
//! withdrawal number of one vault and can do nothing else. Cancelling is free and anyone may
//! submit it, so the guardian needs no balance. Account-key signatures are not one-time, so
//! nothing is used up however many messages arrive.
//!
//! # The message
//!
//! ```text
//! [version 1][reason 1][vault tag 6][withdrawal id 8][time 8][nonce 8][mac 16]   = 48 bytes
//! ```
//!
//! as 64 url-safe base64 characters: the longest note a private payment carries
//! ([`xcr_crypto::MAX_STEALTH_MEMO_BYTES`]), sealed by the ordinary note encryption. The MAC is
//! keyed by a secret the owner and that one guardian share, so a stranger who knows a guardian's
//! address can't make one, and one guardian can't make one for another.
//!
//! What it does **not** hide: notes are not padded on this network, so the sealed note's length
//! (80 bytes) is visible, and most payments carry a shorter note or none. An SOS payment looks
//! like a small private payment with a long note, which is an ordinary thing to send but not
//! the most common one.
//!
//! # What is kept where
//!
//! - **Owner's device**: the [`SosKit`], a file of a fixed size sealed with the *decoy's* seed,
//!   beside the wallet file. A wallet with no guardians has a file of the same size holding
//!   random bytes ([`sos_cover_bytes`]). Sending an SOS writes nothing at all.
//! - **Guardian's device**: the [`GuardianBook`], sealed with the guardian's seed: who they
//!   guard, the tickets, and every SOS received.

use core::fmt;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{
    Keypair, MAX_STEALTH_MEMO_BYTES, PublicKey, STEALTH_KEM_CT_BYTES, STEALTH_META_ADDRESS_BYTES,
    SignatureScheme, StealthKeypair, StealthMetaAddress, StealthOutput, ct_eq_slice,
    derive_stealth_output_with_memo_key, domain_hash, os_random_fill,
};
use xcr_types::{Address, Amount, Hash32};

use crate::legacy_and_vault::{
    sign_vault_or_legacy_owner, vault_emergency_cancel_digest, verify_owner_or_guardian_sig,
};
use crate::text_parts::{b64url_decode, b64url_encode};

/// Bytes of an SOS message before base64.
pub const SOS_MESSAGE_BYTES: usize = 48;
/// Characters of an SOS message as a payment note: the longest note there is.
pub const SOS_MEMO_CHARS: usize = MAX_STEALTH_MEMO_BYTES;
/// Most guardians one wallet can enrol.
pub const MAX_SOS_GUARDIANS: usize = 5;
/// Size of the owner's kit file, whether it holds guardians or random bytes.
pub const SOS_KIT_FILE_LEN: usize = 8_192;
/// Cancellations signed for a guardian unless the owner asks for another number.
pub const DEFAULT_SOS_TICKETS: u16 = 8;
/// Most cancellations one pack carries (each is a signature of about 5 KB).
pub const MAX_SOS_TICKETS: u16 = 32;
/// Most owners one guardian's book holds.
pub const MAX_SOS_WARDS: usize = 32;
/// Longest name of a guardian or an owner, in bytes.
pub const MAX_SOS_LABEL_BYTES: usize = 32;
/// How old an SOS may be and still be acted on: a week, longer than any sensible cooling time.
pub const SOS_FRESHNESS_SECS: u64 = 7 * 86_400;
/// How far ahead of the guardian's clock an SOS may be dated.
pub const SOS_CLOCK_SLACK_SECS: u64 = 600;
/// What a guardian pack's text starts with.
pub const SOS_PACK_PREFIX: &str = "xcrsos1_";

const MESSAGE_VERSION: u8 = 1;
const PACK_VERSION: u8 = 1;
const KIT_VERSION: u8 = 1;
const BOOK_VERSION: u8 = 1;
const KIT_AAD: &[u8] = b"XCR.SOS.KIT.V1";
const PACK_AAD: &[u8] = b"XCR.SOS.PACK.V1";
const BOOK_AAD: &[u8] = b"XCR.SOS.GUARD_BOOK.V1";
/// Sealed kit: nonce (12), body, tag (16).
const KIT_BODY_LEN: usize = SOS_KIT_FILE_LEN - 28;
/// Most alerts a book keeps once they are too old to matter.
const MAX_OLD_ALERTS: usize = 64;
/// Most refused notes a guardian's book remembers, so as not to report them again.
pub const MAX_JUDGED_NOTES: usize = 512;

/// Why something here was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SosError {
    /// The text or file isn't what it should be, or isn't for this wallet.
    Malformed,
    /// A name is empty or too long.
    BadLabel,
    /// The wallet already has [`MAX_SOS_GUARDIANS`] guardians.
    TooManyGuardians,
    /// A guardian with this name or address is enrolled already.
    AlreadyEnrolled,
    /// No guardian or owner has this name.
    NotFound,
    /// The number of cancellations asked for is zero or more than [`MAX_SOS_TICKETS`].
    BadTicketCount,
    /// The guardian's private address has a key that can't be used.
    BadAddress,
    /// The pack's cancellations aren't signed by the vault's own key.
    BadSignature,
    /// The book already holds [`MAX_SOS_WARDS`] owners.
    TooManyWards,
}

impl fmt::Display for SosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "That isn't a guardian pack for this wallet.",
            Self::BadLabel => "Give a name of 1 to 32 characters.",
            Self::TooManyGuardians => "This wallet already has 5 guardians. Remove one first.",
            Self::AlreadyEnrolled => "That guardian is enrolled already.",
            Self::NotFound => "No guardian has that name.",
            Self::BadTicketCount => "Ask for 1 to 32 cancellations.",
            Self::BadAddress => "That private address has an invalid key.",
            Self::BadSignature => "The pack's cancellations aren't signed by the vault's owner.",
            Self::TooManyWards => "This wallet already guards 32 vaults. Remove one first.",
        })
    }
}

impl std::error::Error for SosError {}

mod encoding;
mod guardian_book;
mod kit;
mod message;
mod pack;

// In reading order, one group each: the developer site lists the module's items in this order,
// and rustfmt sorts `use` lines that touch.
pub use message::*;

pub use pack::*;

pub use kit::*;

pub use guardian_book::*;

use encoding::*;

#[cfg(test)]
mod tests;
