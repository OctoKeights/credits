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

//! The wallet's co-pilot book: who it has paid and trusts, the sends it is holding, and changes
//! to the settings that take effect only after a wait.

use super::*;

/// A send the shield turned into a cancellable send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedSend {
    pub send_id: Hash32,
    pub recipient: Address,
    /// The recipient as the owner typed it.
    pub to_text: String,
    pub amount: Amount,
    pub created_unix: u64,
    pub cancel_until_unix: u64,
    /// How many of the note's two memos reached the co-pilot.
    pub note_parts_sent: u8,
    /// When the co-pilot asked for it to be undone.
    pub undo_requested_unix: Option<u64>,
    /// When this wallet cancelled it.
    pub cancelled_unix: Option<u64>,
}

/// A settings change waiting for its delay to pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingPolicy {
    pub policy: ShieldPolicy,
    pub effective_unix: u64,
}

/// A co-pilot change waiting for its delay to pass. `next` is `None` for a removal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingCoPilot {
    pub next: Option<CoPilot>,
    pub effective_unix: u64,
}

/// What became of a request to change the settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeOutcome {
    /// Nothing to change.
    Unchanged,
    /// In force now.
    Immediate,
    /// Looser than what is in force: it takes effect at `effective_unix`. Anything in the
    /// request that was stricter is in force now.
    Delayed { effective_unix: u64 },
}

/// Everything a wallet keeps for the shield and the co-pilot, sealed with the wallet's seed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoPilotBook {
    /// The policy in force until [`Self::pending`] takes over.
    pub active: ShieldPolicy,
    pub pending: Option<PendingPolicy>,
    pub co_pilot: Option<CoPilot>,
    pub pending_co_pilot: Option<PendingCoPilot>,
    /// Recipients the owner marked as trusted.
    pub trusted: Vec<KnownParty>,
    /// Recipients this wallet has paid, with when it first did.
    pub paid: Vec<KnownParty>,
    /// Sends the shield made cancellable, oldest first.
    pub shielded: Vec<ShieldedSend>,
    /// People this wallet is the co-pilot of.
    pub wards: Vec<Ward>,
    /// Notes this wallet received as a co-pilot, oldest first.
    pub notes: Vec<ReceivedNote>,
    /// Second halves of notes whose first half hasn't arrived yet.
    pub loose_parts: Vec<(Address, [u8; 4], [u8; UNDO_TOKEN_BYTES])>,
}

pub(super) fn clip(name: &str) -> String {
    crate::family_pockets::clip_name(name, MAX_CO_PILOT_NAME_BYTES)
}

impl CoPilotBook {
    /// Moves a pending change into force once its time has come.
    pub fn settle(&mut self, now_unix: u64) {
        if let Some(p) = self.pending
            && now_unix >= p.effective_unix
        {
            self.active = p.policy;
            self.pending = None;
        }
        if let Some(p) = &self.pending_co_pilot
            && now_unix >= p.effective_unix
        {
            self.co_pilot = p.next.clone();
            self.pending_co_pilot = None;
        }
    }

    /// The policy in force at `now_unix`.
    pub fn policy_at(&self, now_unix: u64) -> ShieldPolicy {
        match self.pending {
            Some(p) if now_unix >= p.effective_unix => p.policy,
            _ => self.active,
        }
    }

    /// The co-pilot at `now_unix`.
    pub fn co_pilot_at(&self, now_unix: u64) -> Option<&CoPilot> {
        match &self.pending_co_pilot {
            Some(p) if now_unix >= p.effective_unix => p.next.as_ref(),
            _ => self.co_pilot.as_ref(),
        }
    }

    /// The owner asks for `wanted`. Whatever in it is stricter than the policy in force applies
    /// at once; whatever is looser waits one window (the longer of the two). Asking again
    /// replaces an earlier request that is still waiting, and starts its wait again.
    pub fn request_policy(&mut self, wanted: ShieldPolicy, now_unix: u64) -> ChangeOutcome {
        self.settle(now_unix);
        if wanted == self.active {
            // Asking for what is already in force withdraws a looser request still waiting.
            return if self.pending.take().is_some() {
                ChangeOutcome::Immediate
            } else {
                ChangeOutcome::Unchanged
            };
        }
        if wanted.at_least_as_strict_as(&self.active) {
            // Stricter (or the shield is off, where the amount and window are only the
            // owner's preference for later): in force now, and nothing looser keeps waiting.
            self.pending = None;
            self.active = wanted;
            return ChangeOutcome::Immediate;
        }
        let delay = self.active.window_secs;
        self.active = self.active.strictest(&wanted);
        let effective_unix = now_unix.saturating_add(delay.max(self.active.window_secs));
        self.pending = Some(PendingPolicy {
            policy: wanted,
            effective_unix,
        });
        ChangeOutcome::Delayed { effective_unix }
    }

    /// The owner withdraws a change that is still waiting.
    pub fn withdraw_pending_policy(&mut self) -> bool {
        self.pending.take().is_some()
    }

    /// The owner names, replaces or removes (`None`) the co-pilot. Naming a first co-pilot is
    /// immediate, and so is any change while the shield is off. Replacing or removing one while
    /// the shield is on waits one window: until then the co-pilot in force keeps getting notes.
    pub fn request_co_pilot(&mut self, wanted: Option<CoPilot>, now_unix: u64) -> ChangeOutcome {
        self.settle(now_unix);
        let same = |a: &Option<CoPilot>, b: &Option<CoPilot>| match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => a.stealth_uri == b.stealth_uri && a.name == b.name,
            _ => false,
        };
        if same(&self.co_pilot, &wanted) {
            // Asking for what is already in force withdraws a waiting change.
            return if self.pending_co_pilot.take().is_some() {
                ChangeOutcome::Immediate
            } else {
                ChangeOutcome::Unchanged
            };
        }
        if self.co_pilot.is_none() || !self.active.enabled {
            self.co_pilot = wanted;
            self.pending_co_pilot = None;
            return ChangeOutcome::Immediate;
        }
        let effective_unix = now_unix.saturating_add(self.active.window_secs);
        self.pending_co_pilot = Some(PendingCoPilot {
            next: wanted,
            effective_unix,
        });
        ChangeOutcome::Delayed { effective_unix }
    }

    /// Everyone the wallet knows: trusted recipients, then the ones it has paid.
    pub fn known(&self) -> Vec<KnownParty> {
        self.trusted.iter().chain(&self.paid).cloned().collect()
    }

    /// The shield's decision for a payment of `amount` to `to` at `now_unix`.
    pub fn decide<S: AsRef<str>>(&self, to: &[S], amount: Amount, now_unix: u64) -> ShieldDecision {
        decide(
            &self.policy_at(now_unix),
            to,
            amount,
            &self.known(),
            now_unix,
        )
    }

    /// The owner marks `address` as trusted. It counts once a whole window has passed.
    pub fn trust(&mut self, name: &str, address: &str, now_unix: u64) -> Result<(), String> {
        let name = clip(name);
        let key = canonical_address(address);
        if name.is_empty() {
            return Err("Give the recipient a name.".into());
        }
        if key.is_empty() {
            return Err("Enter the recipient's address or @handle.".into());
        }
        if self.trusted.iter().any(|k| k.address == key) {
            return Err("That recipient is already trusted.".into());
        }
        if self.trusted.len() >= MAX_BOOK_TRUSTED {
            return Err("The list of trusted recipients is full.".into());
        }
        self.trusted.push(KnownParty {
            address: key,
            name: Some(name),
            since_unix: now_unix,
        });
        Ok(())
    }

    /// The owner stops trusting `address`. Immediate.
    pub fn untrust(&mut self, address: &str) -> bool {
        let key = canonical_address(address);
        let before = self.trusted.len();
        self.trusted.retain(|k| k.address != key);
        self.trusted.len() != before
    }

    /// Remembers that the wallet paid `to` at `now_unix`, keeping the first time for each.
    /// Returns true if anything was new.
    pub fn remember_paid<S: AsRef<str>>(&mut self, to: &[S], now_unix: u64) -> bool {
        let mut changed = false;
        for text in to {
            let key = canonical_address(text.as_ref());
            if key.is_empty() || self.paid.iter().any(|k| k.address == key) {
                continue;
            }
            self.paid.push(KnownParty {
                address: key,
                name: None,
                since_unix: now_unix,
            });
            changed = true;
        }
        if self.paid.len() > MAX_BOOK_PAID {
            let drop = self.paid.len() - MAX_BOOK_PAID;
            self.paid.drain(..drop);
        }
        changed
    }

    /// Records a send the shield made cancellable. The recipient is remembered as paid from
    /// now, so they count as known exactly when the send can no longer be undone.
    pub fn record_shielded(&mut self, send: ShieldedSend) {
        let hex = hex_encode(send.recipient.as_bytes());
        self.remember_paid(&[send.to_text.as_str(), hex.as_str()], send.created_unix);
        self.shielded.retain(|s| s.send_id != send.send_id);
        self.shielded.push(send);
        if self.shielded.len() > MAX_BOOK_RECORDS {
            let drop = self.shielded.len() - MAX_BOOK_RECORDS;
            self.shielded.drain(..drop);
        }
    }

    /// Marks `send_id` cancelled at `now_unix` and forgets its recipient if that send was the
    /// only reason the wallet knew them: an undone payment makes nobody a known recipient.
    pub fn record_cancelled(&mut self, send_id: &Hash32, now_unix: u64) -> bool {
        let Some(s) = self.shielded.iter_mut().find(|s| s.send_id == *send_id) else {
            return false;
        };
        s.cancelled_unix = Some(now_unix);
        let created = s.created_unix;
        let keys = [
            canonical_address(&s.to_text),
            canonical_address(&hex_encode(s.recipient.as_bytes())),
        ];
        self.paid
            .retain(|k| !(k.since_unix == created && keys.contains(&k.address)));
        true
    }

    /// The note for one of this wallet's shielded sends.
    pub fn note_for(&self, owner_seed: &[u8; 32], send_id: &Hash32) -> Option<ShieldedSendNote> {
        let s = self.shielded.iter().find(|s| s.send_id == *send_id)?;
        Some(ShieldedSendNote {
            send_id: s.send_id,
            recipient: s.recipient,
            amount: s.amount,
            cancel_until_unix: s.cancel_until_unix,
            undo_token: undo_token(owner_seed, send_id),
        })
    }

    /// Owner side: takes a request to undo. True if it names one of this wallet's shielded
    /// sends, carries the right token and the send hasn't been cancelled; the request is then
    /// remembered.
    pub fn take_undo_request(
        &mut self,
        owner_seed: &[u8; 32],
        send_id: &Hash32,
        token: &[u8; UNDO_TOKEN_BYTES],
        now_unix: u64,
    ) -> bool {
        if !ct_eq_slice(&undo_token(owner_seed, send_id), token) {
            return false;
        }
        let Some(s) = self
            .shielded
            .iter_mut()
            .find(|s| s.send_id == *send_id && s.cancelled_unix.is_none())
        else {
            return false;
        };
        s.undo_requested_unix.get_or_insert(now_unix);
        true
    }

    /// Owner side: shielded sends the co-pilot asked to undo that can still be undone.
    pub fn open_undo_requests(&self, now_unix: u64) -> Vec<&ShieldedSend> {
        self.shielded
            .iter()
            .filter(|s| {
                s.undo_requested_unix.is_some()
                    && s.cancelled_unix.is_none()
                    && now_unix < s.cancel_until_unix
            })
            .collect()
    }

    /// Co-pilot side: starts watching over `address`.
    pub fn add_ward(
        &mut self,
        name: &str,
        address: Address,
        stealth_uri: &str,
    ) -> Result<(), String> {
        let name = clip(name);
        if name.is_empty() {
            return Err("Give the person a name.".into());
        }
        self.wards.retain(|w| w.address != address);
        if self.wards.len() >= MAX_BOOK_TRUSTED {
            return Err("The list of people you watch over is full.".into());
        }
        self.wards.push(Ward {
            name,
            address,
            stealth_uri: stealth_uri.trim().to_owned(),
        });
        Ok(())
    }

    /// Co-pilot side: takes one decrypted memo. Returns true if it was a note (or half of one)
    /// and changed the book. A memo seen before changes nothing.
    pub fn take_note_memo(&mut self, memo: &CoPilotMemo, now_unix: u64) -> bool {
        match *memo {
            CoPilotMemo::NoteSend {
                send_id,
                amount,
                cancel_until_unix,
            } => {
                if self.notes.iter().any(|n| n.send_id == send_id) {
                    return false;
                }
                let mut note = ReceivedNote {
                    send_id,
                    amount,
                    cancel_until_unix,
                    recipient: None,
                    undo_token: None,
                    received_unix: now_unix,
                    ward: None,
                    undo_requested_unix: None,
                };
                if let Some(i) = self
                    .loose_parts
                    .iter()
                    .position(|(_, p, _)| send_id.as_bytes()[..4] == p[..])
                {
                    let (recipient, _, token) = self.loose_parts.remove(i);
                    note.recipient = Some(recipient);
                    note.undo_token = Some(token);
                }
                self.notes.push(note);
                if self.notes.len() > MAX_BOOK_RECORDS {
                    let drop = self.notes.len() - MAX_BOOK_RECORDS;
                    self.notes.drain(..drop);
                }
                true
            }
            CoPilotMemo::NoteRecipient {
                recipient,
                send_prefix,
                undo_token,
            } => {
                if let Some(n) = self
                    .notes
                    .iter_mut()
                    .find(|n| n.send_id.as_bytes()[..4] == send_prefix[..])
                {
                    if n.recipient.is_some() {
                        return false;
                    }
                    n.recipient = Some(recipient);
                    n.undo_token = Some(undo_token);
                    return true;
                }
                let part = (recipient, send_prefix, undo_token);
                if self.loose_parts.contains(&part) {
                    return false;
                }
                self.loose_parts.push(part);
                if self.loose_parts.len() > MAX_BOOK_RECORDS {
                    self.loose_parts.remove(0);
                }
                true
            }
            CoPilotMemo::UndoRequest { .. } => false,
        }
    }

    // -- the sealed file ----------------------------------------------------------------------
}
