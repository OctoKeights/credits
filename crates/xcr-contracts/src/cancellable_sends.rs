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

//! **Cancellable sends.**
//!
//! A sender may put a short cancel window (10 minutes to 24 hours on public networks) on a
//! payment. Until the window ends, the money has left the sender but is not yet the
//! recipient's: the sender can cancel and get it back. A few minutes after the window ends the
//! payment settles by itself and is final. Nobody else can cancel, hold or reverse it: not the
//! recipient, not a node, not anyone holding any other key.
//!
//! Ordinary payments are unchanged: instant and final in one round trip. A wallet offers a
//! cancel window on its review screen, and turns it on by default for the first payment to a
//! new recipient above a threshold the user sets ([`offer_window_by_default`]).
//!
//! This module holds the ids and signatures the node checks, and the wallet-side choices the
//! apps share. The node side is `xcr_node::cancellable_sends`; the window limits per network are
//! `xcr_consensus::CancelWindowRules`.

use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

/// Window choices the apps offer, in seconds, shortest first.
pub const WINDOW_CHOICES_SECS: [u64; 5] = [600, 1_800, 3_600, 6 * 3_600, 86_400];

/// The window a wallet picks when it turns cancelling on by itself: 1 hour.
pub const DEFAULT_WINDOW_SECS: u64 = 3_600;

/// The default amount above which a first payment to a new recipient gets a cancel window:
/// 100 XCR. Users can change it in Settings.
pub const DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS: u64 = 100_000_000;

/// The id of a cancellable send: what the sender signs, and the key it's stored under.
pub fn cancellable_send_id(
    chain: &ChainDomain,
    sender: &Address,
    recipient: &Address,
    amount: Amount,
    cancel_until_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.CANCELLABLE_SEND.CREATE.V2",
        chain,
        &[
            sender.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &cancel_until_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// What the sender signs to cancel `send_id`. It is also the id the cancel is recorded under, so
/// any wallet can ask a node whether a send was cancelled.
pub fn cancellable_send_cancel_id(
    chain: &ChainDomain,
    send_id: &Hash32,
    sender: &Address,
) -> Hash32 {
    chain_domain_hash(
        "XCR.CANCELLABLE_SEND.CANCEL.V2",
        chain,
        &[send_id.as_bytes(), sender.as_bytes()],
    )
}

/// The id a node records a send's settlement under. Nobody signs it: every node settles the
/// send by itself once the window and the grace after it have passed.
pub fn cancellable_send_settle_id(send_id: &Hash32) -> Hash32 {
    domain_hash("XCR.CANCELLABLE_SEND.SETTLE.V1", &[send_id.as_bytes()])
}

/// A signed cancellable send, ready to submit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCancellableSend {
    pub send_id: Hash32,
    pub sender: Address,
    pub sender_pubkey: PublicKey,
    pub recipient: Address,
    pub amount: Amount,
    pub cancel_until_unix: u64,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Signs a send of `amount` to `recipient` that the sender may cancel until `cancel_until_unix`.
pub fn sign_cancellable_send(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    amount: Amount,
    cancel_until_unix: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedCancellableSend, &'static str> {
    if amount.is_zero() {
        return Err("a cancellable send must move more than 0 XCR");
    }
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    if sender == *recipient {
        return Err("you can't send to yourself");
    }
    let send_id = cancellable_send_id(
        chain,
        &sender,
        recipient,
        amount,
        cancel_until_unix,
        fee,
        &salt,
    );
    let sig = crate::keys::sign_self_contained(&mut kp, send_id.as_bytes());
    Ok(SignedCancellableSend {
        send_id,
        sender,
        sender_pubkey: kp.public_key(),
        recipient: *recipient,
        amount,
        cancel_until_unix,
        fee,
        salt,
        sig,
    })
}

/// Signs the cancel of `send_id` with the wallet's own key: `(sender, pubkey, cancel_id, sig)`.
/// Only the sender's signature is accepted.
pub fn sign_cancellable_send_cancel(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    send_id: &Hash32,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let sender = kp.address();
    let cancel_id = cancellable_send_cancel_id(chain, send_id, &sender);
    let sig = crate::keys::sign_self_contained(&mut kp, cancel_id.as_bytes());
    (sender, kp.public_key(), cancel_id, sig)
}

/// Whether the review screen turns a cancel window on by itself: for a payment to someone this
/// wallet has never paid, above `threshold`. The user can always turn it on or off.
pub fn offer_window_by_default(amount: Amount, threshold: Amount, new_recipient: bool) -> bool {
    new_recipient && amount > threshold
}

/// A window length as people say it: "10 minutes", "1 hour", "6 hours", "24 hours".
pub fn window_label(secs: u64) -> String {
    match secs {
        s if s % 3_600 == 0 => {
            let h = s / 3_600;
            if h == 1 {
                "1 hour".to_owned()
            } else {
                format!("{h} hours")
            }
        }
        s if s % 60 == 0 => {
            let m = s / 60;
            if m == 1 {
                "1 minute".to_owned()
            } else {
                format!("{m} minutes")
            }
        }
        s => format!("{s} seconds"),
    }
}

/// Time left as a short countdown: "4 h 12 min", "35 min", "50 s", or "now".
pub fn time_left_label(secs: u64) -> String {
    if secs == 0 {
        "now".to_owned()
    } else if secs < 60 {
        format!("{secs} s")
    } else if secs < 3_600 {
        format!("{} min", secs.div_ceil(60))
    } else {
        let mins = secs.div_ceil(60);
        format!("{} h {} min", mins / 60, mins % 60)
    }
}

/// Where a cancellable send stands, as a wallet shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancellableStatus {
    /// Inside the window: the sender can still cancel.
    Cancellable,
    /// The window has ended; the payment settles within the grace period.
    Settling,
    /// Final: the recipient has it.
    Settled,
    /// The sender cancelled; the money went back to them.
    Cancelled,
}

impl CancellableStatus {
    /// The status at `now_unix` of a send the node still lists as pending.
    pub fn of_pending(cancel_until_unix: u64, now_unix: u64) -> Self {
        if now_unix < cancel_until_unix {
            Self::Cancellable
        } else {
            Self::Settling
        }
    }

    /// What the sender sees.
    pub fn sender_label(self) -> &'static str {
        match self {
            Self::Cancellable => "Sent, you can still cancel",
            Self::Settling => "Settling, can no longer be cancelled",
            Self::Settled => "Final: delivered",
            Self::Cancelled => "Cancelled: the money came back to you",
        }
    }

    /// What the recipient sees.
    pub fn recipient_label(self) -> &'static str {
        match self {
            Self::Cancellable => "Not yet yours: the sender can still cancel",
            Self::Settling => "Arriving: no longer cancellable, final in a few minutes",
            Self::Settled => "Final: yours",
            Self::Cancelled => "Cancelled by the sender",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_bind_every_field_and_cancel_is_tied_to_the_sender() {
        let seed = [0x5c; 32];
        let to = Address::from_bytes([9; 32]);
        let a = Amount::from_credits(250).unwrap();
        let fee = Amount::from_bits(10);
        let s = sign_cancellable_send(
            &crate::TEST_CHAIN,
            &seed,
            &to,
            a,
            1_900_000_000,
            fee,
            [1; 16],
        )
        .unwrap();
        assert_eq!(
            s.send_id,
            cancellable_send_id(
                &crate::TEST_CHAIN,
                &s.sender,
                &to,
                a,
                1_900_000_000,
                fee,
                &[1; 16]
            )
        );
        for other in [
            cancellable_send_id(
                &crate::TEST_CHAIN,
                &s.sender,
                &to,
                a,
                1_900_000_001,
                fee,
                &[1; 16],
            ),
            cancellable_send_id(
                &crate::TEST_CHAIN,
                &s.sender,
                &to,
                Amount::from_bits(1),
                1_900_000_000,
                fee,
                &[1; 16],
            ),
            cancellable_send_id(
                &crate::TEST_CHAIN,
                &s.sender,
                &to,
                a,
                1_900_000_000,
                fee,
                &[2; 16],
            ),
            cancellable_send_id(
                &crate::TEST_CHAIN,
                &to,
                &s.sender,
                a,
                1_900_000_000,
                fee,
                &[1; 16],
            ),
        ] {
            assert_ne!(other, s.send_id);
        }
        let sig = xcr_crypto::Signature::from_bytes(&s.sig).unwrap();
        assert!(s.sender_pubkey.verify(s.send_id.as_bytes(), &sig));

        let (canceller, pk, cancel_id, csig) =
            sign_cancellable_send_cancel(&crate::TEST_CHAIN, &seed, &s.send_id);
        assert_eq!(canceller, s.sender);
        assert_eq!(
            cancel_id,
            cancellable_send_cancel_id(&crate::TEST_CHAIN, &s.send_id, &s.sender)
        );
        let csig = xcr_crypto::Signature::from_bytes(&csig).unwrap();
        assert!(pk.verify(cancel_id.as_bytes(), &csig));
        // Someone else's cancel is a different id, which the node never accepts for this send.
        assert_ne!(
            cancel_id,
            cancellable_send_cancel_id(&crate::TEST_CHAIN, &s.send_id, &to)
        );
        assert_ne!(cancellable_send_settle_id(&s.send_id), cancel_id);
    }

    #[test]
    fn refuses_empty_and_self_sends() {
        let seed = [0x5c; 32];
        let me = crate::keys::pocket_keypair(&seed).address();
        let fee = Amount::from_bits(10);
        assert!(
            sign_cancellable_send(
                &crate::TEST_CHAIN,
                &seed,
                &Address::from_bytes([9; 32]),
                Amount::ZERO,
                1,
                fee,
                [0; 16]
            )
            .is_err()
        );
        assert!(
            sign_cancellable_send(
                &crate::TEST_CHAIN,
                &seed,
                &me,
                Amount::from_bits(5),
                1,
                fee,
                [0; 16]
            )
            .is_err()
        );
    }

    #[test]
    fn default_offer_and_labels() {
        let t = Amount::from_bits(DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS);
        let big = Amount::from_credits(101).unwrap();
        assert!(offer_window_by_default(big, t, true));
        assert!(!offer_window_by_default(big, t, false));
        assert!(!offer_window_by_default(t, t, true));
        assert_eq!(window_label(600), "10 minutes");
        assert_eq!(window_label(3_600), "1 hour");
        assert_eq!(window_label(86_400), "24 hours");
        assert_eq!(time_left_label(0), "now");
        assert_eq!(time_left_label(42), "42 s");
        assert_eq!(time_left_label(61), "2 min");
        assert_eq!(time_left_label(3_600 * 4 + 12 * 60), "4 h 12 min");
        assert_eq!(
            CancellableStatus::of_pending(100, 99),
            CancellableStatus::Cancellable
        );
        assert_eq!(
            CancellableStatus::of_pending(100, 100),
            CancellableStatus::Settling
        );
        assert!(
            CancellableStatus::Cancellable
                .recipient_label()
                .starts_with("Not yet yours")
        );
    }
}
