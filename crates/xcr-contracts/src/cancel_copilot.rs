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

//! **A co-pilot for cancellable sends.**
//!
//! The owner of a Pocket may register one other key as their *co-pilot*: someone they trust
//! (a relative, a second device) who may cancel the owner's cancellable sends while their
//! cancel window is open. That is all a co-pilot can do. A cancelled send goes back to the
//! sender, never anywhere else, so a co-pilot can stop a payment but can never direct money.
//!
//! Three rules keep it that way.
//!
//! 1. **The co-pilot of a send is fixed when the send is made.** The ledger stores on each send
//!    the co-pilot in force at the seal that created it ([`effective_copilot`]; the field is
//!    `copilot_at_creation`). Only that key can cancel it. A co-pilot registered later has no
//!    say over it, and removing the co-pilot later does not take the say away.
//! 2. **Removing or replacing a co-pilot waits.** It takes effect only `change_delay_secs`
//!    after the seal that accepts it (the network's longest cancel window). Someone who talks
//!    the owner into removing their co-pilot cannot then have them send money unprotected
//!    straight away. Adding a co-pilot where there is none takes effect at once, and so does
//!    taking back a removal that has not happened yet.
//! 3. **A co-pilot's signature is good for nothing else.** It signs
//!    `XCR.CANCELLABLE_SEND.COPILOT_CANCEL.V2` over the send, its sender and the co-pilot's own
//!    address. No other operation accepts a signature over that domain, and every other
//!    operation on the owner's Pocket needs the owner's own key.
//!
//! What a co-pilot *can* do against the owner's wishes is cancel sends the owner meant. The
//! owner then pays without a cancel window, which no co-pilot can touch, and removes them.

use xcr_codec::hex::{hex_decode_array, hex_encode};
use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use crate::keys::ACCOUNT_SCHEME;

/// What a registration asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopilotChange {
    /// Make this key the co-pilot (adding one, or replacing the one there is).
    Set(PublicKey),
    /// Have no co-pilot.
    Remove,
}

impl CopilotChange {
    /// The co-pilot there is once the change has taken effect.
    pub const fn target(&self) -> Option<PublicKey> {
        match self {
            Self::Set(pk) => Some(*pk),
            Self::Remove => None,
        }
    }

    /// 34 bytes: a flag (1 for `Set`, 0 for `Remove`), the key's scheme and its 32-byte root;
    /// all zero for `Remove`.
    pub fn encode(&self) -> [u8; 34] {
        let mut out = [0u8; 34];
        if let Self::Set(pk) = self {
            out[0] = 1;
            out[1] = pk.scheme as u8;
            out[2..34].copy_from_slice(pk.merkle_root.as_bytes());
        }
        out
    }

    /// Reads [`Self::encode`]; `None` for anything else, so every change has one encoding.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let raw: &[u8; 34] = bytes.try_into().ok()?;
        match raw[0] {
            0 if raw[1..].iter().all(|b| *b == 0) => Some(Self::Remove),
            1 => Some(Self::Set(PublicKey {
                scheme: SignatureScheme::from_u8(raw[1])?,
                merkle_root: Hash32::from_bytes(raw[2..34].try_into().ok()?),
            })),
            _ => None,
        }
    }
}

/// What the ledger keeps for one owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopilotRecord {
    /// The co-pilot in force until `pending` takes over.
    pub current: Option<PublicKey>,
    /// A change that has been accepted and is waiting for its time.
    pub pending: Option<CopilotChange>,
    /// When `pending` takes effect: at the first seal dated at or after it. Zero when there is
    /// no pending change.
    pub pending_effective_unix: u64,
}

/// The co-pilot in force for an owner at a seal dated `seal_time_unix`: the pending change's
/// if its time has come, otherwise the current one. This is what the ledger stores on a
/// cancellable send created in that seal (`copilot_at_creation`).
pub fn effective_copilot(record: Option<&CopilotRecord>, seal_time_unix: u64) -> Option<PublicKey> {
    let record = record?;
    match &record.pending {
        Some(change) if seal_time_unix >= record.pending_effective_unix => change.target(),
        _ => record.current,
    }
}

/// What the owner signs to register, replace or remove their co-pilot. Also the operation's id.
pub fn copilot_register_digest(
    chain: &ChainDomain,
    owner: &Address,
    change: &CopilotChange,
    effective_from_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.CANCELLABLE_SEND.COPILOT_REGISTER.V2",
        chain,
        &[
            owner.as_bytes(),
            &change.encode(),
            &effective_from_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// A registration, signed by the owner and ready to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCopilotRegistration {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub change: CopilotChange,
    pub effective_from_unix: u64,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Signs a co-pilot registration with the owner's key. `effective_from_unix` is the earliest
/// time the owner wants the change to take effect; 0 means as soon as the rules allow.
pub fn sign_copilot_register(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    change: CopilotChange,
    effective_from_unix: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedCopilotRegistration, CopilotRegisterError> {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let owner = kp.address();
    check_copilot_key(&owner, &change)?;
    let tx_id = copilot_register_digest(chain, &owner, &change, effective_from_unix, fee, &salt);
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok(SignedCopilotRegistration {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        change,
        effective_from_unix,
        fee,
        salt,
        sig,
    })
}

impl SignedCopilotRegistration {
    /// Whether the id is the digest of these fields and the signature is the owner's over it.
    ///
    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn verify(&self, chain: &ChainDomain) -> bool {
        self.verify_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        self.tx_id
            == copilot_register_digest(
                chain,
                &self.owner,
                &self.change,
                self.effective_from_unix,
                self.fee,
                &self.salt,
            )
            && crate::keys::verify_pocket_sig_in(
                keys,
                &self.owner_pubkey,
                &self.owner,
                &self.tx_id,
                &self.sig,
            )
    }
}

/// Why a registration is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopilotRegisterError {
    /// The co-pilot key is the owner's own key.
    OwnKey,
    /// The co-pilot key is not a hybrid account key.
    UnsupportedKey,
    /// The owner already has exactly this co-pilot (or none) and nothing is pending.
    NoChange,
    /// The time the change would take effect does not fit in 64 bits.
    TimeOutOfRange,
}

impl core::fmt::Display for CopilotRegisterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::OwnKey => "your co-pilot must be someone else's key, not your own",
            Self::UnsupportedKey => "a co-pilot key must be an ordinary account key",
            Self::NoChange => "that is already your co-pilot setting",
            Self::TimeOutOfRange => "the time for the co-pilot change is out of range",
        })
    }
}

fn check_copilot_key(owner: &Address, change: &CopilotChange) -> Result<(), CopilotRegisterError> {
    if let CopilotChange::Set(pk) = change {
        if pk.scheme != ACCOUNT_SCHEME {
            return Err(CopilotRegisterError::UnsupportedKey);
        }
        if pk.to_address() == *owner {
            return Err(CopilotRegisterError::OwnKey);
        }
    }
    Ok(())
}

/// The record to store when `owner`'s signed registration runs in a seal dated
/// `seal_time_unix`. The handler has already checked the owner's signature over
/// [`copilot_register_digest`] and that the id was not used before.
///
/// - Adding a co-pilot where none is in force takes effect at `effective_from_unix`, or at
///   once if that time has passed.
/// - Removing or replacing the co-pilot in force takes effect at `effective_from_unix` or
///   `seal_time_unix + change_delay_secs`, whichever is later. Until then the co-pilot in
///   force stays in force. `change_delay_secs` is the network's longest cancel window
///   (`CancelWindowRules::max_secs`).
/// - Asking for the co-pilot already in force while another change is pending drops the
///   pending change at once. This is how an owner takes back a removal.
/// - A new registration replaces a pending one, and its wait starts again.
pub fn check_copilot_registration(
    owner: &Address,
    record: Option<&CopilotRecord>,
    change: &CopilotChange,
    effective_from_unix: u64,
    seal_time_unix: u64,
    change_delay_secs: u64,
) -> Result<CopilotRecord, CopilotRegisterError> {
    check_copilot_key(owner, change)?;
    let in_force = effective_copilot(record, seal_time_unix);
    let pending_ahead =
        record.is_some_and(|r| r.pending.is_some() && seal_time_unix < r.pending_effective_unix);
    let settled = CopilotRecord {
        current: in_force,
        pending: None,
        pending_effective_unix: 0,
    };
    if change.target() == in_force {
        return if pending_ahead {
            Ok(settled)
        } else {
            Err(CopilotRegisterError::NoChange)
        };
    }
    let earliest = if in_force.is_none() {
        seal_time_unix
    } else {
        seal_time_unix
            .checked_add(change_delay_secs)
            .ok_or(CopilotRegisterError::TimeOutOfRange)?
    };
    let effective = effective_from_unix.max(earliest);
    if effective <= seal_time_unix {
        return Ok(CopilotRecord {
            current: change.target(),
            pending: None,
            pending_effective_unix: 0,
        });
    }
    Ok(CopilotRecord {
        current: in_force,
        pending: Some(*change),
        pending_effective_unix: effective,
    })
}

/// What a co-pilot signs to cancel `send_id`, a send made by `sender`. It is also the id the
/// cancel is recorded under.
///
/// It names the co-pilot's own address, and its domain is not the sender's cancel domain
/// (`XCR.CANCELLABLE_SEND.CANCEL.V2`), so it is never equal to the sender's cancel id for any
/// send, even if the same key were both.
pub fn copilot_cancel_digest(
    chain: &ChainDomain,
    send_id: &Hash32,
    sender: &Address,
    copilot: &Address,
) -> Hash32 {
    chain_domain_hash(
        "XCR.CANCELLABLE_SEND.COPILOT_CANCEL.V2",
        chain,
        &[send_id.as_bytes(), sender.as_bytes(), copilot.as_bytes()],
    )
}

/// Signs the cancel of `sender`'s send `send_id` with the co-pilot's key:
/// `(copilot_pubkey, cancel_id, signature)`.
pub fn sign_copilot_cancel(
    chain: &ChainDomain,
    copilot_seed: &[u8; 32],
    send_id: &Hash32,
    sender: &Address,
) -> (PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(copilot_seed);
    let cancel_id = copilot_cancel_digest(chain, send_id, sender, &kp.address());
    let sig = crate::keys::sign_self_contained(&mut kp, cancel_id.as_bytes());
    (kp.public_key(), cancel_id, sig)
}

/// Where a cancellable send stands in the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendState {
    Pending,
    Settled,
    Cancelled,
}

/// What the ledger holds about the send a co-pilot wants to cancel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopilotCancelSend<'a> {
    pub send_id: &'a Hash32,
    pub sender: &'a Address,
    /// The send can be cancelled in seals dated before this time.
    pub cancel_until_unix: u64,
    pub state: SendState,
    /// The sender's co-pilot in force at the seal that created the send, stored on the send.
    pub copilot_at_creation: Option<&'a PublicKey>,
}

/// An accepted co-pilot cancel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopilotCancel {
    /// The only Pocket the send's amount may be paid back to: the sender's.
    pub refund_to: Address,
    /// The id to record the cancel under.
    pub cancel_id: Hash32,
}

/// Why a co-pilot's cancel is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopilotCancelError {
    /// The sender had no co-pilot when the send was made.
    NoCopilot,
    /// The key is not the one that was the sender's co-pilot when the send was made.
    NotTheCopilot,
    /// The signature is not that key's over this send's co-pilot cancel digest.
    BadSignature,
    AlreadySettled,
    AlreadyCancelled,
    /// The seal is dated at or after the send's cancel deadline.
    WindowEnded,
}

impl core::fmt::Display for CopilotCancelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoCopilot => "this payment had no co-pilot when it was sent",
            Self::NotTheCopilot => {
                "only the sender, or their co-pilot at the time the payment was sent, can cancel it"
            }
            Self::BadSignature => "invalid cancel signature",
            Self::AlreadySettled => "already settled: the payment is final",
            Self::AlreadyCancelled => "already cancelled",
            Self::WindowEnded => "the cancel window has ended: the payment is final",
        })
    }
}

/// Whether `copilot_pubkey`'s signature `sig` cancels `send` in a seal dated `seal_time_unix`.
///
/// The key must be the one stored on the send as the sender's co-pilot when it was made; the
/// signature must be that key's over [`copilot_cancel_digest`] of this send, this sender and
/// the key's own address; the send must still be pending; and the seal must be dated before
/// the send's deadline. On `Ok` the handler marks the send cancelled and pays its amount to
/// `refund_to`, which is always the sender.
pub fn check_copilot_cancel(
    chain: &ChainDomain,
    send: &CopilotCancelSend<'_>,
    copilot_pubkey: &PublicKey,
    sig: &[u8],
    seal_time_unix: u64,
) -> Result<CopilotCancel, CopilotCancelError> {
    let Some(registered) = send.copilot_at_creation else {
        return Err(CopilotCancelError::NoCopilot);
    };
    if registered != copilot_pubkey {
        return Err(CopilotCancelError::NotTheCopilot);
    }
    let cancel_id = copilot_cancel_digest(
        chain,
        send.send_id,
        send.sender,
        &copilot_pubkey.to_address(),
    );
    if !Signature::from_bytes(sig).is_some_and(|s| copilot_pubkey.verify(cancel_id.as_bytes(), &s))
    {
        return Err(CopilotCancelError::BadSignature);
    }
    match send.state {
        SendState::Settled => return Err(CopilotCancelError::AlreadySettled),
        SendState::Cancelled => return Err(CopilotCancelError::AlreadyCancelled),
        SendState::Pending => {}
    }
    if seal_time_unix >= send.cancel_until_unix {
        return Err(CopilotCancelError::WindowEnded);
    }
    Ok(CopilotCancel {
        refund_to: *send.sender,
        cancel_id,
    })
}

/// Prefix of the code a co-pilot gives the owner: their public key.
pub const COPILOT_KEY_PREFIX: &str = "xcrcopilot1_";

/// The code a co-pilot shows or sends to the owner (`xcrcopilot1_<66 hex>`): the key's scheme
/// byte and 32-byte root.
pub fn copilot_key_code(copilot_pubkey: &PublicKey) -> String {
    let mut raw = [0u8; 33];
    raw[0] = copilot_pubkey.scheme as u8;
    raw[1..].copy_from_slice(copilot_pubkey.merkle_root.as_bytes());
    format!("{COPILOT_KEY_PREFIX}{}", hex_encode(&raw))
}

/// Reads a [`copilot_key_code`]. `None` if it is malformed or not a hybrid account key.
pub fn parse_copilot_key_code(code: &str) -> Option<PublicKey> {
    let raw = hex_decode_array::<33>(code.trim().strip_prefix(COPILOT_KEY_PREFIX)?)?;
    let scheme = SignatureScheme::from_u8(raw[0])?;
    (scheme == ACCOUNT_SCHEME).then_some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(raw[1..].try_into().ok()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellable_sends::{
        cancellable_send_cancel_id, cancellable_send_id, cancellable_send_settle_id,
        sign_cancellable_send_cancel,
    };
    use crate::held_payments_and_drops::verify_gift_or_burn_sig;

    const OWNER_SEED: [u8; 32] = [0x5c; 32];
    const A_SEED: [u8; 32] = [0xA1; 32];
    const B_SEED: [u8; 32] = [0xB2; 32];
    const DELAY: u64 = 86_400;
    const T: u64 = 1_900_000_000;

    fn owner() -> Address {
        crate::keys::pocket_keypair(&OWNER_SEED).address()
    }

    fn key(seed: &[u8; 32]) -> PublicKey {
        crate::keys::pocket_keypair(seed).public_key()
    }

    fn register(
        record: Option<&CopilotRecord>,
        change: CopilotChange,
        from: u64,
        seal: u64,
    ) -> Result<CopilotRecord, CopilotRegisterError> {
        check_copilot_registration(&owner(), record, &change, from, seal, DELAY)
    }

    fn with(current: PublicKey) -> CopilotRecord {
        CopilotRecord {
            current: Some(current),
            pending: None,
            pending_effective_unix: 0,
        }
    }

    #[test]
    fn adding_is_immediate_removing_and_replacing_wait() {
        let (a, b) = (key(&A_SEED), key(&B_SEED));
        // No record, add A: in force in the same seal.
        let r = register(None, CopilotChange::Set(a), 0, T).unwrap();
        assert_eq!(r, with(a));
        assert_eq!(effective_copilot(Some(&r), T), Some(a));
        // The same from an empty record.
        assert_eq!(
            register(Some(&CopilotRecord::default()), CopilotChange::Set(a), T, T),
            Ok(with(a))
        );

        // Remove: A stays for the whole delay, to the second.
        let removing = register(Some(&r), CopilotChange::Remove, 0, T).unwrap();
        assert_eq!(removing.current, Some(a));
        assert_eq!(removing.pending, Some(CopilotChange::Remove));
        assert_eq!(removing.pending_effective_unix, T + DELAY);
        assert_eq!(effective_copilot(Some(&removing), T), Some(a));
        assert_eq!(effective_copilot(Some(&removing), T + DELAY - 1), Some(a));
        assert_eq!(effective_copilot(Some(&removing), T + DELAY), None);
        assert_eq!(effective_copilot(Some(&removing), u64::MAX), None);

        // Replace: A stays for the delay, then B.
        let replacing = register(Some(&r), CopilotChange::Set(b), 0, T).unwrap();
        assert_eq!(effective_copilot(Some(&replacing), T + DELAY - 1), Some(a));
        assert_eq!(effective_copilot(Some(&replacing), T + DELAY), Some(b));

        // The owner cannot shorten the wait by signing an early time...
        for from in [0, 1, T, T + DELAY - 1] {
            let r2 = register(Some(&r), CopilotChange::Remove, from, T).unwrap();
            assert_eq!(r2.pending_effective_unix, T + DELAY);
        }
        // ...but can ask for a later one.
        let later = register(Some(&r), CopilotChange::Remove, T + 3 * DELAY, T).unwrap();
        assert_eq!(later.pending_effective_unix, T + 3 * DELAY);
        assert_eq!(effective_copilot(Some(&later), T + 3 * DELAY - 1), Some(a));

        // The wait counts from the seal that accepts the change, not from the signed time: a
        // registration signed long ago and sent now still waits the whole delay.
        let old = register(Some(&r), CopilotChange::Remove, T - 10 * DELAY, T).unwrap();
        assert_eq!(old.pending_effective_unix, T + DELAY);
    }

    #[test]
    fn a_future_add_waits_for_its_own_time_only() {
        let a = key(&A_SEED);
        let r = register(None, CopilotChange::Set(a), T + 500, T).unwrap();
        assert_eq!(r.current, None);
        assert_eq!(r.pending_effective_unix, T + 500);
        assert_eq!(effective_copilot(Some(&r), T + 499), None);
        assert_eq!(effective_copilot(Some(&r), T + 500), Some(a));
        // Once in force, removing it waits the full delay from then.
        let removing = register(Some(&r), CopilotChange::Remove, 0, T + 500).unwrap();
        assert_eq!(removing.current, Some(a));
        assert_eq!(removing.pending_effective_unix, T + 500 + DELAY);
        // Before it is in force there is nothing to protect: dropping it is immediate.
        assert_eq!(
            register(Some(&r), CopilotChange::Remove, 0, T + 499),
            Ok(CopilotRecord::default())
        );
    }

    #[test]
    fn taking_back_a_removal_is_immediate_and_a_new_change_restarts_the_wait() {
        let (a, b) = (key(&A_SEED), key(&B_SEED));
        let removing = register(Some(&with(a)), CopilotChange::Remove, 0, T).unwrap();
        // One second before the removal: ask for A again. A stays, nothing pending.
        let back = register(Some(&removing), CopilotChange::Set(a), 0, T + DELAY - 1).unwrap();
        assert_eq!(back, with(a));
        assert_eq!(effective_copilot(Some(&back), u64::MAX), Some(a));
        // After the removal took effect, A again is a fresh add.
        let again = register(Some(&removing), CopilotChange::Set(a), 0, T + DELAY).unwrap();
        assert_eq!(again, with(a));

        // A pending removal overtaken by a replacement half-way: the wait starts again, and A
        // stays in force until the new time. The first removal no longer happens.
        let half = T + DELAY / 2;
        let swapped = register(Some(&removing), CopilotChange::Set(b), 0, half).unwrap();
        assert_eq!(swapped.current, Some(a));
        assert_eq!(swapped.pending_effective_unix, half + DELAY);
        assert_eq!(effective_copilot(Some(&swapped), T + DELAY), Some(a));
        assert_eq!(effective_copilot(Some(&swapped), half + DELAY), Some(b));

        // A matured replacement is the new starting point: removing B waits from now.
        let later = half + DELAY + 5;
        let removing_b = register(Some(&swapped), CopilotChange::Remove, 0, later).unwrap();
        assert_eq!(removing_b.current, Some(b));
        assert_eq!(removing_b.pending_effective_unix, later + DELAY);
    }

    #[test]
    fn registrations_that_change_nothing_or_name_a_bad_key_are_refused() {
        let a = key(&A_SEED);
        assert_eq!(
            register(None, CopilotChange::Remove, 0, T),
            Err(CopilotRegisterError::NoChange)
        );
        assert_eq!(
            register(Some(&with(a)), CopilotChange::Set(a), 0, T),
            Err(CopilotRegisterError::NoChange)
        );
        // A removal that already happened cannot be "removed" again.
        let removing = register(Some(&with(a)), CopilotChange::Remove, 0, T).unwrap();
        assert_eq!(
            register(Some(&removing), CopilotChange::Remove, 0, T + DELAY),
            Err(CopilotRegisterError::NoChange)
        );
        // The owner's own key.
        assert_eq!(
            register(None, CopilotChange::Set(key(&OWNER_SEED)), 0, T),
            Err(CopilotRegisterError::OwnKey)
        );
        assert!(
            sign_copilot_register(
                &crate::TEST_CHAIN,
                &OWNER_SEED,
                CopilotChange::Set(key(&OWNER_SEED)),
                0,
                Amount::from_bits(500),
                [0; 16]
            )
            .is_err()
        );
        // A Schnorr-only key with the same root.
        let weak = PublicKey {
            scheme: SignatureScheme::PocketSchnorr25519,
            merkle_root: a.merkle_root,
        };
        assert_eq!(
            register(None, CopilotChange::Set(weak), 0, T),
            Err(CopilotRegisterError::UnsupportedKey)
        );
        // Times at the end of the range fail instead of wrapping to "long ago".
        assert_eq!(
            register(Some(&with(a)), CopilotChange::Remove, 0, u64::MAX),
            Err(CopilotRegisterError::TimeOutOfRange)
        );
        assert_eq!(
            register(
                Some(&with(a)),
                CopilotChange::Remove,
                0,
                u64::MAX - DELAY + 1
            ),
            Err(CopilotRegisterError::TimeOutOfRange)
        );
        let edge = register(Some(&with(a)), CopilotChange::Remove, 0, u64::MAX - DELAY).unwrap();
        assert_eq!(edge.pending_effective_unix, u64::MAX);
        // A change set for the end of time never takes effect early.
        let never = register(Some(&with(a)), CopilotChange::Remove, u64::MAX, T).unwrap();
        assert_eq!(effective_copilot(Some(&never), u64::MAX - 1), Some(a));
        assert!(
            CopilotRegisterError::OwnKey
                .to_string()
                .contains("not your own")
        );
    }

    #[test]
    fn registration_digest_and_signature_bind_every_field() {
        let (a, b) = (key(&A_SEED), key(&B_SEED));
        let fee = Amount::from_bits(500);
        let s = sign_copilot_register(
            &crate::TEST_CHAIN,
            &OWNER_SEED,
            CopilotChange::Set(a),
            T,
            fee,
            [1; 16],
        )
        .unwrap();
        assert!(s.verify(&crate::TEST_CHAIN));
        assert_eq!(s.owner, owner());
        let o = owner();
        let base = s.tx_id;
        for other in [
            copilot_register_digest(
                &crate::TEST_CHAIN,
                &o,
                &CopilotChange::Set(b),
                T,
                fee,
                &[1; 16],
            ),
            copilot_register_digest(
                &crate::TEST_CHAIN,
                &o,
                &CopilotChange::Remove,
                T,
                fee,
                &[1; 16],
            ),
            copilot_register_digest(
                &crate::TEST_CHAIN,
                &o,
                &CopilotChange::Set(a),
                T + 1,
                fee,
                &[1; 16],
            ),
            copilot_register_digest(
                &crate::TEST_CHAIN,
                &o,
                &CopilotChange::Set(a),
                0,
                fee,
                &[1; 16],
            ),
            copilot_register_digest(
                &crate::TEST_CHAIN,
                &o,
                &CopilotChange::Set(a),
                T,
                Amount::from_bits(501),
                &[1; 16],
            ),
            copilot_register_digest(
                &crate::TEST_CHAIN,
                &o,
                &CopilotChange::Set(a),
                T,
                fee,
                &[2; 16],
            ),
            copilot_register_digest(
                &crate::TEST_CHAIN,
                &a.to_address(),
                &CopilotChange::Set(a),
                T,
                fee,
                &[1; 16],
            ),
        ] {
            assert_ne!(other, base);
        }
        // A "set" turned into a "remove" (or another key) under the same signature.
        for change in [CopilotChange::Remove, CopilotChange::Set(b)] {
            let mut t = s.clone();
            t.change = change;
            assert!(!t.verify(&crate::TEST_CHAIN));
            t.tx_id = copilot_register_digest(&crate::TEST_CHAIN, &o, &change, T, fee, &[1; 16]);
            assert!(!t.verify(&crate::TEST_CHAIN));
        }
        // The co-pilot cannot register itself on the owner's Pocket.
        let mut kp = crate::keys::pocket_keypair(&A_SEED);
        let mut forged = s.clone();
        forged.sig = crate::keys::sign_self_contained(&mut kp, base.as_bytes());
        assert!(!forged.verify(&crate::TEST_CHAIN));
        forged.owner_pubkey = a;
        assert!(!forged.verify(&crate::TEST_CHAIN));
        // Encoding of the change is canonical.
        for change in [CopilotChange::Set(a), CopilotChange::Remove] {
            assert_eq!(CopilotChange::decode(&change.encode()), Some(change));
        }
        let mut junk = CopilotChange::Remove.encode();
        junk[5] = 1;
        assert!(CopilotChange::decode(&junk).is_none());
        let mut flag = CopilotChange::Set(a).encode();
        flag[0] = 2;
        assert!(CopilotChange::decode(&flag).is_none());
        assert!(CopilotChange::decode(&[0u8; 33]).is_none());
    }

    struct Send {
        id: Hash32,
        sender: Address,
        until: u64,
    }

    fn a_send() -> Send {
        let sender = owner();
        let until = T + 3_600;
        Send {
            id: cancellable_send_id(
                &crate::TEST_CHAIN,
                &sender,
                &Address::from_bytes([9; 32]),
                Amount::from_bits(5_000_000),
                until,
                Amount::from_bits(500),
                &[3; 16],
            ),
            sender,
            until,
        }
    }

    fn view<'a>(
        s: &'a Send,
        state: SendState,
        copilot: Option<&'a PublicKey>,
    ) -> CopilotCancelSend<'a> {
        CopilotCancelSend {
            send_id: &s.id,
            sender: &s.sender,
            cancel_until_unix: s.until,
            state,
            copilot_at_creation: copilot,
        }
    }

    #[test]
    fn the_copilot_of_the_time_cancels_and_the_money_goes_to_the_sender() {
        let s = a_send();
        let a = key(&A_SEED);
        let (pk, cancel_id, sig) =
            sign_copilot_cancel(&crate::TEST_CHAIN, &A_SEED, &s.id, &s.sender);
        assert_eq!(pk, a);
        let ok = check_copilot_cancel(
            &crate::TEST_CHAIN,
            &view(&s, SendState::Pending, Some(&a)),
            &pk,
            &sig,
            T,
        )
        .unwrap();
        assert_eq!(ok.refund_to, s.sender);
        assert_ne!(ok.refund_to, a.to_address());
        assert_eq!(ok.cancel_id, cancel_id);
        // The last second of the window is in; the deadline itself is out.
        assert!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, Some(&a)),
                &pk,
                &sig,
                s.until - 1
            )
            .is_ok()
        );
        for late in [s.until, s.until + 1, u64::MAX] {
            assert_eq!(
                check_copilot_cancel(
                    &crate::TEST_CHAIN,
                    &view(&s, SendState::Pending, Some(&a)),
                    &pk,
                    &sig,
                    late
                ),
                Err(CopilotCancelError::WindowEnded)
            );
        }
        // A send that already ended never changes again.
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Settled, Some(&a)),
                &pk,
                &sig,
                T
            ),
            Err(CopilotCancelError::AlreadySettled)
        );
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Cancelled, Some(&a)),
                &pk,
                &sig,
                T
            ),
            Err(CopilotCancelError::AlreadyCancelled)
        );
    }

    #[test]
    fn only_the_copilot_snapshotted_on_the_send_can_cancel_it() {
        let s = a_send();
        let (a, b) = (key(&A_SEED), key(&B_SEED));
        let (_, _, sig_a) = sign_copilot_cancel(&crate::TEST_CHAIN, &A_SEED, &s.id, &s.sender);
        let (_, _, sig_b) = sign_copilot_cancel(&crate::TEST_CHAIN, &B_SEED, &s.id, &s.sender);
        // The send was made with no co-pilot: nobody registered later can cancel it.
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, None),
                &a,
                &sig_a,
                T
            ),
            Err(CopilotCancelError::NoCopilot)
        );
        // The send was made under A. B became co-pilot afterwards: B cannot cancel it.
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, Some(&a)),
                &b,
                &sig_b,
                T
            ),
            Err(CopilotCancelError::NotTheCopilot)
        );
        // B's signature offered under A's name, and A's under B's.
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, Some(&a)),
                &a,
                &sig_b,
                T
            ),
            Err(CopilotCancelError::BadSignature)
        );
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, Some(&b)),
                &b,
                &sig_a,
                T
            ),
            Err(CopilotCancelError::BadSignature)
        );
        // A was removed after the send was made: the send still names A, so A still can.
        assert!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, Some(&a)),
                &a,
                &sig_a,
                T
            )
            .is_ok()
        );

        // The whole story through the record: A is co-pilot, the owner removes A at T, a send
        // made during the wait is snapshotted with A, one made after it with nobody.
        let removing = register(Some(&with(a)), CopilotChange::Remove, 0, T).unwrap();
        let during = effective_copilot(Some(&removing), T + 10);
        let after = effective_copilot(Some(&removing), T + DELAY);
        assert!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, during.as_ref()),
                &a,
                &sig_a,
                T + 20
            )
            .is_ok()
        );
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, after.as_ref()),
                &a,
                &sig_a,
                T + 20
            ),
            Err(CopilotCancelError::NoCopilot)
        );

        // A key with the same root under another scheme is not the co-pilot.
        let twin = PublicKey {
            scheme: SignatureScheme::PocketSchnorr25519,
            merkle_root: a.merkle_root,
        };
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, Some(&a)),
                &twin,
                &sig_a,
                T
            ),
            Err(CopilotCancelError::NotTheCopilot)
        );
    }

    #[test]
    fn a_cancel_signature_is_for_one_send_of_one_sender() {
        let s = a_send();
        let a = key(&A_SEED);
        let pending = |s: &Send, sig: &[u8]| {
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(s, SendState::Pending, Some(&a)),
                &a,
                sig,
                T,
            )
        };
        let (_, _, sig) = sign_copilot_cancel(&crate::TEST_CHAIN, &A_SEED, &s.id, &s.sender);
        // Another send of the same sender.
        let other = Send {
            id: Hash32::from_bytes([0x44; 32]),
            sender: s.sender,
            until: s.until,
        };
        assert_eq!(pending(&other, &sig), Err(CopilotCancelError::BadSignature));
        // The same send id claimed for another sender.
        let moved = Send {
            id: s.id,
            sender: Address::from_bytes([0x45; 32]),
            until: s.until,
        };
        assert_eq!(pending(&moved, &sig), Err(CopilotCancelError::BadSignature));
        // Garbage, empty and truncated signatures.
        assert_eq!(pending(&s, &[]), Err(CopilotCancelError::BadSignature));
        assert_eq!(
            pending(&s, &[0u8; 65]),
            Err(CopilotCancelError::BadSignature)
        );
        assert_eq!(
            pending(&s, &sig[..sig.len() - 1]),
            Err(CopilotCancelError::BadSignature)
        );
        // The sender's own cancel signature is not a co-pilot cancel, even if the sender's key
        // were stored as the co-pilot.
        let (_, sender_pk, _, sender_sig) =
            sign_cancellable_send_cancel(&crate::TEST_CHAIN, &OWNER_SEED, &s.id);
        assert_eq!(
            check_copilot_cancel(
                &crate::TEST_CHAIN,
                &view(&s, SendState::Pending, Some(&sender_pk)),
                &sender_pk,
                &sender_sig,
                T
            ),
            Err(CopilotCancelError::BadSignature)
        );
    }

    #[test]
    fn a_copilot_signature_is_useless_for_anything_else() {
        let s = a_send();
        let a = key(&A_SEED);
        let (_, cancel_id, sig) =
            sign_copilot_cancel(&crate::TEST_CHAIN, &A_SEED, &s.id, &s.sender);
        // It is not the sender's cancel: wrong id, and the key does not hash to the sender.
        let sender_cancel = cancellable_send_cancel_id(&crate::TEST_CHAIN, &s.id, &s.sender);
        assert_ne!(cancel_id, sender_cancel);
        assert!(!verify_gift_or_burn_sig(
            &a,
            &s.sender,
            &sender_cancel,
            &sig
        ));
        assert!(!verify_gift_or_burn_sig(&a, &s.sender, &cancel_id, &sig));
        // Not even the co-pilot's own account can use it as a sender cancel of that send.
        assert!(!verify_gift_or_burn_sig(
            &a,
            &a.to_address(),
            &cancellable_send_cancel_id(&crate::TEST_CHAIN, &s.id, &a.to_address()),
            &sig
        ));
        // The co-pilot digest is none of the send's other ids, for any choice of who is who.
        let ca = a.to_address();
        for d in [
            sender_cancel,
            cancellable_send_cancel_id(&crate::TEST_CHAIN, &s.id, &ca),
            cancellable_send_settle_id(&s.id),
            s.id,
            copilot_cancel_digest(&crate::TEST_CHAIN, &s.id, &ca, &s.sender),
            copilot_cancel_digest(&crate::TEST_CHAIN, &s.id, &s.sender, &s.sender),
            copilot_cancel_digest(&crate::TEST_CHAIN, &s.id, &ca, &ca),
            copilot_register_digest(
                &crate::TEST_CHAIN,
                &s.sender,
                &CopilotChange::Set(a),
                0,
                Amount::ZERO,
                &[0; 16],
            ),
        ] {
            assert_ne!(d, cancel_id);
        }
    }

    #[test]
    fn copilot_key_code_round_trips() {
        let a = key(&A_SEED);
        let code = copilot_key_code(&a);
        assert_eq!(code.len(), COPILOT_KEY_PREFIX.len() + 66);
        assert_eq!(parse_copilot_key_code(&code), Some(a));
        assert_eq!(parse_copilot_key_code(&format!("  {code}\n")), Some(a));
        assert!(parse_copilot_key_code(&code[..code.len() - 2]).is_none());
        assert!(parse_copilot_key_code(&format!("{code}00")).is_none());
        assert!(parse_copilot_key_code(&code.replace("xcrcopilot1_", "xcrcopilot2_")).is_none());
        // A Schnorr-only key is refused.
        let weak = PublicKey {
            scheme: SignatureScheme::PocketSchnorr25519,
            merkle_root: a.merkle_root,
        };
        assert!(parse_copilot_key_code(&copilot_key_code(&weak)).is_none());
        // An unknown scheme byte is refused.
        let unknown = format!(
            "{COPILOT_KEY_PREFIX}ff{}",
            &code[COPILOT_KEY_PREFIX.len() + 2..]
        );
        assert!(parse_copilot_key_code(&unknown).is_none());
    }
}
