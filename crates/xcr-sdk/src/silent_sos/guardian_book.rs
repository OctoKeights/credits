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

//! The guardian's book: the people they watch over, the alerts received and what was done.

use super::*;

/// An owner this wallet guards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ward {
    pub label: String,
    pub owner_pubkey: PublicKey,
    pub key: [u8; 32],
    pub tickets: Vec<CancelTicket>,
    pub added_unix: u64,
}

impl Ward {
    /// The guarded vault's owner.
    pub fn owner(&self) -> Address {
        self.owner_pubkey.to_address()
    }

    /// The signed cancellation of `withdrawal_id`, if this guardian holds one.
    pub fn ticket_for(&self, withdrawal_id: u64) -> Option<&CancelTicket> {
        self.tickets
            .iter()
            .find(|t| t.withdrawal_id == withdrawal_id)
    }
}

/// What became of an SOS on the guardian's side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlertState {
    /// A withdrawal is to be cancelled and hasn't been yet.
    Waiting,
    /// Cancelled: this much went back into the vault.
    Cancelled { restored: Amount },
    /// Nothing to cancel: the withdrawal isn't queued (cancelled already, paid out, or never
    /// there).
    NotQueued,
    /// The withdrawal is queued but this guardian holds no cancellation for its number.
    NoTicket,
    /// Nothing to cancel by its nature (a payment, or a drill). The guardian was told.
    Noted,
}

impl AlertState {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Waiting => out.push(0),
            Self::Cancelled { restored } => {
                out.push(1);
                out.extend_from_slice(&restored.bits().to_le_bytes());
            }
            Self::NotQueued => out.push(2),
            Self::NoTicket => out.push(3),
            Self::Noted => out.push(4),
        }
    }

    pub(super) fn decode(r: &mut Reader<'_>) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Waiting,
            1 => Self::Cancelled {
                restored: Amount::from_bits(r.u64()?),
            },
            2 => Self::NotQueued,
            3 => Self::NoTicket,
            4 => Self::Noted,
            _ => return None,
        })
    }
}

/// One SOS a guardian received and accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SosAlert {
    /// The vault's owner.
    pub owner: Address,
    pub message: SosMessage,
    /// When this wallet first saw it.
    pub received_unix: u64,
    pub state: AlertState,
}

/// What a guardian's wallet makes of one payment note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SosVerdict {
    /// An ordinary note.
    NotSos,
    /// Shaped like an SOS but not from anyone this wallet guards. Ignored.
    Forged,
    /// From an owner this wallet guards, but dated more than [`SOS_FRESHNESS_SECS`] ago. Ignored.
    Stale,
    /// From an owner this wallet guards, but dated in the future. Ignored.
    FromTheFuture,
    /// This very message was accepted before. Ignored.
    Replayed,
    /// This very note was refused before (forged or stale) and reported then. Ignored, silently.
    JudgedBefore,
    /// New and genuine: now `alerts[index]`.
    Accepted { index: usize },
}

/// Everything a guardian's wallet keeps: the owners it guards and the alarms it has heard.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardianBook {
    pub wards: Vec<Ward>,
    pub alerts: Vec<SosAlert>,
    /// Fingerprints of the notes refused as forged or stale, oldest first, at most
    /// [`MAX_JUDGED_NOTES`]: a payment stays on the network's list until it is claimed, and
    /// its note should be reported once, not on every look.
    pub judged: Vec<[u8; 16]>,
}

/// What a guardian's book remembers of a refused note.
pub(super) fn note_fingerprint(memo: &str) -> [u8; 16] {
    let h = domain_hash("XCR.SOS.JUDGED_NOTE.V1", &[memo.as_bytes()]).0;
    h[..16].try_into().expect("16 bytes")
}

pub(super) fn book_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.SOS.GUARD_BOOK_KEY.V1", &[seed]).0
}

impl GuardianBook {
    /// Starts guarding the vault a pack names, under `label` (the pack's own name for its owner
    /// when `None`). A newer pack for a vault already guarded replaces the older one.
    pub fn add_ward(
        &mut self,
        pack: GuardianPack,
        label: Option<&str>,
        now_unix: u64,
    ) -> Result<&Ward, SosError> {
        let label = label
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .unwrap_or(&pack.owner_label)
            .to_owned();
        check_label(&label)?;
        let owner = pack.owner();
        if self
            .wards
            .iter()
            .any(|w| w.owner() != owner && w.label.eq_ignore_ascii_case(&label))
        {
            return Err(SosError::AlreadyEnrolled);
        }
        // A note refused as a stranger's may be this owner's: judge them afresh.
        self.judged.clear();
        let ward = Ward {
            label,
            owner_pubkey: pack.owner_pubkey,
            key: pack.key,
            tickets: pack.tickets,
            added_unix: now_unix,
        };
        let pos = match self.wards.iter().position(|w| w.owner() == owner) {
            Some(pos) => {
                self.wards[pos] = ward;
                pos
            }
            None => {
                if self.wards.len() >= MAX_SOS_WARDS {
                    return Err(SosError::TooManyWards);
                }
                self.wards.push(ward);
                self.wards.len() - 1
            }
        };
        Ok(&self.wards[pos])
    }

    /// Stops guarding the owner called `label`.
    pub fn remove_ward(&mut self, label: &str) -> Result<Ward, SosError> {
        let pos = self
            .wards
            .iter()
            .position(|w| w.label.eq_ignore_ascii_case(label.trim()))
            .ok_or(SosError::NotFound)?;
        Ok(self.wards.remove(pos))
    }

    /// The ward that owns `owner`'s vault.
    pub fn ward(&self, owner: &Address) -> Option<&Ward> {
        self.wards.iter().find(|w| &w.owner() == owner)
    }

    /// Judges one decrypted payment note at `now_unix`, and records it if it is a new, genuine,
    /// fresh SOS from an owner this wallet guards.
    pub fn receive(&mut self, memo: &str, now_unix: u64) -> SosVerdict {
        if !looks_like_sos_memo(memo) {
            return SosVerdict::NotSos;
        }
        let print = note_fingerprint(memo);
        if self.judged.contains(&print) {
            return SosVerdict::JudgedBefore;
        }
        let Some((owner, message)) = self.wards.iter().find_map(|w| {
            let m = SosMessage::from_memo(memo, &w.key)?;
            (m.vault_tag == sos_vault_tag(&w.owner())).then(|| (w.owner(), m))
        }) else {
            self.remember_judged(print);
            return SosVerdict::Forged;
        };
        // Replays first: a message already acted on is the same message however old it gets.
        if self
            .alerts
            .iter()
            .any(|a| a.owner == owner && a.message.nonce == message.nonce)
        {
            return SosVerdict::Replayed;
        }
        if message.time_unix > now_unix.saturating_add(SOS_CLOCK_SLACK_SECS) {
            return SosVerdict::FromTheFuture;
        }
        // A note dated ahead may only be early by this clock, so it is not remembered; a
        // stale one can only get staler.
        if now_unix.saturating_sub(message.time_unix) > SOS_FRESHNESS_SECS {
            self.remember_judged(print);
            return SosVerdict::Stale;
        }
        let state = match message.reason {
            SosReason::VaultWithdrawal => AlertState::Waiting,
            SosReason::Transfer | SosReason::Drill => AlertState::Noted,
        };
        self.alerts.push(SosAlert {
            owner,
            message,
            received_unix: now_unix,
            state,
        });
        self.forget_old(now_unix);
        // `forget_old` only drops alerts too old to be this one.
        let index = self
            .alerts
            .iter()
            .position(|a| a.owner == owner && a.message.nonce == message.nonce)
            .expect("just added");
        SosVerdict::Accepted { index }
    }

    pub(super) fn remember_judged(&mut self, print: [u8; 16]) {
        if self.judged.len() >= MAX_JUDGED_NOTES {
            let extra = self.judged.len() + 1 - MAX_JUDGED_NOTES;
            self.judged.drain(..extra);
        }
        self.judged.push(print);
    }

    /// Drops the oldest alerts beyond [`MAX_OLD_ALERTS`], but never one still fresh: a fresh
    /// alert is what stops its own replay, and a stale one is refused for its date anyway.
    pub(super) fn forget_old(&mut self, now_unix: u64) {
        let is_old = |a: &SosAlert| {
            now_unix.saturating_sub(a.message.time_unix) > SOS_FRESHNESS_SECS
                && a.state != AlertState::Waiting
        };
        let mut old = self.alerts.iter().filter(|a| is_old(a)).count();
        if old <= MAX_OLD_ALERTS {
            return;
        }
        self.alerts.retain(|a| {
            if old > MAX_OLD_ALERTS && is_old(a) {
                old -= 1;
                false
            } else {
                true
            }
        });
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(BOOK_VERSION);
        out.extend_from_slice(&(self.wards.len() as u16).to_le_bytes());
        for w in &self.wards {
            put_str8(&mut out, &w.label);
            put_pubkey(&mut out, &w.owner_pubkey);
            out.extend_from_slice(&w.key);
            out.extend_from_slice(&w.added_unix.to_le_bytes());
            out.extend_from_slice(&(w.tickets.len() as u16).to_le_bytes());
            for t in &w.tickets {
                t.encode(&mut out);
            }
        }
        out.extend_from_slice(&(self.alerts.len() as u32).to_le_bytes());
        for a in &self.alerts {
            out.extend_from_slice(a.owner.as_bytes());
            out.push(a.message.reason as u8);
            out.extend_from_slice(&a.message.vault_tag);
            out.extend_from_slice(&a.message.withdrawal_id.to_le_bytes());
            out.extend_from_slice(&a.message.time_unix.to_le_bytes());
            out.extend_from_slice(&a.message.nonce);
            out.extend_from_slice(&a.received_unix.to_le_bytes());
            a.state.encode(&mut out);
        }
        out.extend_from_slice(&(self.judged.len() as u16).to_le_bytes());
        for j in &self.judged {
            out.extend_from_slice(j);
        }
        out
    }

    pub(super) fn decode(raw: &[u8]) -> Option<Self> {
        let mut r = Reader::new(raw);
        if r.u8()? != BOOK_VERSION {
            return None;
        }
        let n = usize::from(r.u16()?);
        if n > MAX_SOS_WARDS {
            return None;
        }
        let mut wards = Vec::with_capacity(n);
        for _ in 0..n {
            let label = r.str8()?;
            let owner_pubkey = r.pubkey()?;
            let key = r.arr()?;
            let added_unix = r.u64()?;
            let t = r.u16()?;
            if t > MAX_SOS_TICKETS {
                return None;
            }
            let tickets = (0..t)
                .map(|_| CancelTicket::decode(&mut r))
                .collect::<Option<Vec<_>>>()?;
            wards.push(Ward {
                label,
                owner_pubkey,
                key,
                tickets,
                added_unix,
            });
        }
        let n = r.u32()? as usize;
        let mut alerts = Vec::with_capacity(n.min(1_024));
        for _ in 0..n {
            alerts.push(SosAlert {
                owner: Address(r.arr()?),
                message: SosMessage {
                    reason: SosReason::from_u8(r.u8()?)?,
                    vault_tag: r.arr()?,
                    withdrawal_id: r.u64()?,
                    time_unix: r.u64()?,
                    nonce: r.arr()?,
                },
                received_unix: r.u64()?,
                state: AlertState::decode(&mut r)?,
            });
        }
        let n = usize::from(r.u16()?);
        if n > MAX_JUDGED_NOTES {
            return None;
        }
        let judged = (0..n).map(|_| r.arr()).collect::<Option<Vec<_>>>()?;
        r.done().then_some(Self {
            wards,
            alerts,
            judged,
        })
    }

    /// Seals the book with the guardian's `seed`. `entropy` must be fresh random bytes.
    pub fn seal(&self, seed: &[u8; 32], entropy: [u8; 32]) -> Vec<u8> {
        let nonce: [u8; 12] = entropy[..12].try_into().expect("12 bytes");
        let mut body = self.encode();
        let tag = seal_in_place(&book_key(seed), &nonce, BOOK_AAD, &mut body);
        let mut out = Vec::with_capacity(28 + body.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag);
        out
    }

    /// Opens a sealed book. `None` if it isn't this wallet's or was changed.
    pub fn open(sealed: &[u8], seed: &[u8; 32]) -> Option<Self> {
        if sealed.len() < 28 {
            return None;
        }
        let nonce: [u8; 12] = sealed[..12].try_into().ok()?;
        let tag: [u8; 16] = sealed[sealed.len() - 16..].try_into().ok()?;
        let mut body = sealed[12..sealed.len() - 16].to_vec();
        if !open_in_place(&book_key(seed), &nonce, BOOK_AAD, &mut body, &tag) {
            return None;
        }
        Self::decode(&body)
    }
}
