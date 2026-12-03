// SPDX-License-Identifier: Apache-2.0

//! **The new-recipient shield and the co-pilot**: scam protection that never gives up custody.
//!
//! Most theft from ordinary people is a phone call: someone talks the owner into paying a
//! stranger, now. Two things blunt it, and neither takes the owner's keys away.
//!
//! 1. **The new-recipient shield** ([`ShieldPolicy`], [`decide`]). The owner turns it on once.
//!    From then on a payment at or above a chosen amount to someone the wallet doesn't know yet
//!    leaves as a *cancellable send* ([`crate::cancellable_sends`]) with a chosen window
//!    (4 hours unless changed) instead of an instant payment. So does any payment, of any size,
//!    to a look-alike of someone the wallet knows ([`crate::address_check`]). People the wallet
//!    knows and small amounts stay instant.
//!
//!    *Knowing* someone takes time: a recipient counts as known once the wallet first paid
//!    them, or the owner added them as trusted, at least one window ago. Paying a stranger one
//!    coin and then everything, or adding them as a contact while still on the call, changes
//!    nothing until the window has passed.
//!
//!    Turning the shield off or loosening it (a higher amount, a shorter window) only takes
//!    effect one window after it was asked for ([`CoPilotBook::request_policy`]); tightening is
//!    immediate. A caller can't talk the owner into switching it off and paying at once.
//!
//! 2. **The co-pilot** ([`CoPilot`]). The owner names one trusted person. Each shielded send is
//!    told to that person's wallet in an encrypted note ([`ShieldedSendNote`]) that says who is
//!    being paid, how much, until when it can be undone, and the send's id. The co-pilot can
//!    ask the owner's wallet to undo it ([`CoPilotMemo::UndoRequest`]); the owner's wallet shows
//!    the request and undoes the send with one confirmation. Changing or removing the co-pilot
//!    waits one window too.
//!
//! **What the network allows.** A cancellable send can be cancelled by the sender's own key
//! and by the co-pilot key the sender had registered on chain when the send was made
//! ([`crate::cancel_copilot`]; `xcr_wallet::copilot_chain` registers one and cancels with
//! it). That is separate from this module: the co-pilot named here is told and can ask, and
//! needs no registration. Without a registered co-pilot, the one cancel-only power is a cancel
//! the owner signed in advance: what the owner signs to cancel a send never changes, and anyone may hand that
//! signature to a node. [`UndoCode`] (`xcrundo1_…`) is that signature for one send. Whoever
//! holds it can undo that one send while its window is open, sending the money back to the
//! owner, and can do nothing else. It is too large for an encrypted note, so the owner's wallet
//! hands it over some other way.
//!
//! The co-pilot never gets a key, a limit or a signature that moves money anywhere but back
//! to its owner.
//!
//! This module is the pure part: decisions, the notes' wire form, and the sealed book a wallet
//! keeps. Reading files aside, it touches nothing outside its arguments; sending, scanning and
//! cancelling live in `xcr_wallet::co_pilot`.

use std::fs;
use std::io;
use std::path::Path;

use xcr_consensus::{CancelWindowRules, NetworkProfile};
use xcr_crypto::{PublicKey, SignatureScheme, ct_eq_slice, domain_hash, os_random_fill};
use xcr_types::{Address, Amount, Hash32};

use crate::address_check::{KnownRecipient, RecipientCheck, canonical_address, check_recipient};
use crate::cancellable_sends::{
    DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS, cancellable_send_cancel_id, sign_cancellable_send_cancel,
};
use crate::hex::{hex_decode, hex_decode_array, hex_encode};
use crate::text_parts::{b64url_decode, b64url_encode};

/// The cancel window a shielded send gets unless the owner chooses another: 4 hours.
pub const DEFAULT_SHIELD_WINDOW_SECS: u64 = 4 * 3_600;

/// The amount at or above which a payment to a new recipient is shielded unless the owner
/// chooses another: 100 XCR.
pub const DEFAULT_SHIELD_THRESHOLD_BITS: u64 = DEFAULT_NEW_RECIPIENT_THRESHOLD_BITS;

/// Most recipients the book remembers paying; the oldest go first.
pub const MAX_BOOK_PAID: usize = 2_000;
/// Most trusted recipients.
pub const MAX_BOOK_TRUSTED: usize = 500;
/// Most shielded sends, notes and requests the book keeps; the oldest go first.
pub const MAX_BOOK_RECORDS: usize = 500;
/// Longest name of a co-pilot, a trusted recipient or a person watched over, in bytes.
pub const MAX_CO_PILOT_NAME_BYTES: usize = 48;

/// Bytes of the token that proves an undo request comes from whoever read the note.
pub const UNDO_TOKEN_BYTES: usize = 10;

/// The owner's shield settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShieldPolicy {
    pub enabled: bool,
    /// Payments of this much or more to a new recipient are shielded.
    pub threshold: Amount,
    /// How long a shielded send can be undone, in seconds.
    pub window_secs: u64,
}

impl Default for ShieldPolicy {
    /// Off, with the default amount and window ready for when it is turned on.
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: Amount::from_bits(DEFAULT_SHIELD_THRESHOLD_BITS),
            window_secs: DEFAULT_SHIELD_WINDOW_SECS,
        }
    }
}

impl ShieldPolicy {
    /// True if this policy shields everything `other` shields, for at least as long.
    pub fn at_least_as_strict_as(&self, other: &Self) -> bool {
        if !other.enabled {
            return true;
        }
        self.enabled && self.threshold <= other.threshold && self.window_secs >= other.window_secs
    }

    /// The policy that shields whatever either of the two shields.
    pub fn strictest(&self, other: &Self) -> Self {
        match (self.enabled, other.enabled) {
            (_, false) => *self,
            (false, true) => *other,
            (true, true) => Self {
                enabled: true,
                threshold: self.threshold.min(other.threshold),
                window_secs: self.window_secs.max(other.window_secs),
            },
        }
    }
}

/// The shortest and longest cancel window `network` accepts, in seconds.
pub fn network_window_limits(network: NetworkProfile) -> (u64, u64) {
    let rules = if network == NetworkProfile::LocalDevnet {
        CancelWindowRules::LOCAL
    } else {
        CancelWindowRules::PUBLIC
    };
    (rules.min_secs, rules.max_secs)
}

/// `window_secs` brought inside what `network` accepts.
pub fn clamp_window(window_secs: u64, network: NetworkProfile) -> u64 {
    let (min, max) = network_window_limits(network);
    window_secs.clamp(min, max)
}

/// Someone the wallet knows, and since when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownParty {
    /// The recipient in the form [`canonical_address`] gives.
    pub address: String,
    /// The name the owner gave, for a trusted recipient.
    pub name: Option<String>,
    /// When the wallet first paid them, or the owner added them.
    pub since_unix: u64,
}

impl KnownParty {
    /// True once they have been known for a whole window.
    pub fn seasoned(&self, window_secs: u64, now_unix: u64) -> bool {
        self.since_unix.saturating_add(window_secs) <= now_unix
    }
}

/// Why a payment may go out instantly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstantReason {
    ShieldOff,
    KnownRecipient,
    BelowThreshold,
}

/// Why a payment must go out as a cancellable send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldReason {
    /// The wallet has never paid this recipient and the owner hasn't marked them trusted.
    NewRecipient,
    /// The wallet first paid or trusted this recipient less than one window ago.
    RecentRecipient { since_unix: u64 },
    /// The recipient looks like `like`, someone the wallet knows, but isn't them.
    LookAlike { like: String, how: String },
    /// The payment names nobody: a link or code anyone holding it can collect.
    NoNamedRecipient,
}

impl ShieldReason {
    /// One sentence for the owner.
    pub fn explain(&self) -> String {
        match self {
            Self::NewRecipient => "you have never paid this recipient before".to_owned(),
            Self::RecentRecipient { .. } => {
                "you only started paying or trusting this recipient a short while ago".to_owned()
            }
            Self::LookAlike { like, how } => {
                format!("this recipient looks like {like} but isn't them ({how})")
            }
            Self::NoNamedRecipient => {
                "it names no recipient: anyone holding the link or code could collect it".to_owned()
            }
        }
    }
}

/// What the shield says about one payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldDecision {
    Instant(InstantReason),
    Shielded {
        window_secs: u64,
        reason: ShieldReason,
    },
}

impl ShieldDecision {
    pub fn is_shielded(&self) -> bool {
        matches!(self, Self::Shielded { .. })
    }
}

/// Decides how a payment of `amount` leaves the wallet under `policy`.
///
/// `to` holds every form the wallet has of the recipient (what the owner typed, the address it
/// resolved to); empty for a payment that names nobody. `known` is everyone the wallet has paid
/// or the owner trusts.
///
/// - A look-alike of anyone in `known` is shielded whatever the amount.
/// - Someone known for a whole window is paid instantly.
/// - Anyone else is shielded from `policy.threshold` up.
pub fn decide<S: AsRef<str>>(
    policy: &ShieldPolicy,
    to: &[S],
    amount: Amount,
    known: &[KnownParty],
    now_unix: u64,
) -> ShieldDecision {
    if !policy.enabled {
        return ShieldDecision::Instant(InstantReason::ShieldOff);
    }
    let shielded = |reason| ShieldDecision::Shielded {
        window_secs: policy.window_secs,
        reason,
    };
    let as_known: Vec<KnownRecipient> = known
        .iter()
        .map(|k| KnownRecipient {
            address: k.address.clone(),
            name: k.name.clone(),
            confirmed: false,
        })
        .collect();
    let mut recent: Option<u64> = None;
    let mut seasoned = false;
    for text in to {
        match check_recipient(text.as_ref(), &as_known) {
            RecipientCheck::LookAlike { like, how } => {
                return shielded(ShieldReason::LookAlike {
                    like: like.name.unwrap_or(like.address),
                    how,
                });
            }
            RecipientCheck::Known(_) => {
                let target = canonical_address(text.as_ref());
                for k in known
                    .iter()
                    .filter(|k| canonical_address(&k.address) == target)
                {
                    if k.seasoned(policy.window_secs, now_unix) {
                        seasoned = true;
                    } else {
                        recent = Some(recent.map_or(k.since_unix, |r| r.min(k.since_unix)));
                    }
                }
            }
            RecipientCheck::New => {}
        }
    }
    if seasoned {
        return ShieldDecision::Instant(InstantReason::KnownRecipient);
    }
    if amount < policy.threshold {
        return ShieldDecision::Instant(InstantReason::BelowThreshold);
    }
    shielded(match recent {
        Some(since_unix) => ShieldReason::RecentRecipient { since_unix },
        None if to.is_empty() => ShieldReason::NoNamedRecipient,
        None => ShieldReason::NewRecipient,
    })
}

// ---------------------------------------------------------------------------------------------
// The co-pilot and the notes
// ---------------------------------------------------------------------------------------------

/// The person the owner trusts to watch shielded sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoPilot {
    pub name: String,
    /// The co-pilot's private address (`xcrstealth2_…`): where the notes go.
    pub stealth_uri: String,
    pub since_unix: u64,
}

/// Someone this wallet is the co-pilot of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ward {
    pub name: String,
    /// Their public address: what their shielded sends are sent from.
    pub address: Address,
    /// Their private address (`xcrstealth2_…`): where a request to undo goes.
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

const MEMO_MARK: char = '~';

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

fn clip(name: &str) -> String {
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

    fn encode(&self) -> String {
        let pol = |p: &ShieldPolicy| {
            format!(
                "{}\t{}\t{}",
                u8::from(p.enabled),
                p.threshold.bits(),
                p.window_secs
            )
        };
        let cp = |c: &Option<CoPilot>| match c {
            Some(c) => format!(
                "{}\t{}\t{}",
                esc(&c.name),
                esc(&c.stealth_uri),
                c.since_unix
            ),
            None => "-\t-\t0".to_owned(),
        };
        let opt = |v: Option<u64>| v.map_or("-".to_owned(), |v| v.to_string());
        let mut out = String::new();
        out.push_str(&format!("policy\t{}\n", pol(&self.active)));
        if let Some(p) = &self.pending {
            out.push_str(&format!(
                "pending\t{}\t{}\n",
                pol(&p.policy),
                p.effective_unix
            ));
        }
        if self.co_pilot.is_some() {
            out.push_str(&format!("copilot\t{}\n", cp(&self.co_pilot)));
        }
        if let Some(p) = &self.pending_co_pilot {
            out.push_str(&format!(
                "copilot_next\t{}\t{}\n",
                cp(&p.next),
                p.effective_unix
            ));
        }
        for k in &self.trusted {
            out.push_str(&format!(
                "trusted\t{}\t{}\t{}\n",
                esc(&k.address),
                esc(k.name.as_deref().unwrap_or("")),
                k.since_unix
            ));
        }
        for k in &self.paid {
            out.push_str(&format!("paid\t{}\t{}\n", esc(&k.address), k.since_unix));
        }
        for s in &self.shielded {
            out.push_str(&format!(
                "shielded\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                s.send_id.to_hex(),
                hex_encode(s.recipient.as_bytes()),
                esc(&s.to_text),
                s.amount.bits(),
                s.created_unix,
                s.cancel_until_unix,
                s.note_parts_sent,
                opt(s.undo_requested_unix),
                opt(s.cancelled_unix)
            ));
        }
        for w in &self.wards {
            out.push_str(&format!(
                "ward\t{}\t{}\t{}\n",
                esc(&w.name),
                hex_encode(w.address.as_bytes()),
                esc(&w.stealth_uri)
            ));
        }
        for n in &self.notes {
            out.push_str(&format!(
                "note\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                n.send_id.to_hex(),
                n.amount.bits(),
                n.cancel_until_unix,
                n.recipient
                    .map_or("-".to_owned(), |r| hex_encode(r.as_bytes())),
                n.undo_token.map_or("-".to_owned(), |t| hex_encode(&t)),
                n.received_unix,
                n.ward.map_or("-".to_owned(), |r| hex_encode(r.as_bytes())),
                opt(n.undo_requested_unix)
            ));
        }
        for (recipient, prefix, token) in &self.loose_parts {
            out.push_str(&format!(
                "part\t{}\t{}\t{}\n",
                hex_encode(recipient.as_bytes()),
                hex_encode(prefix),
                hex_encode(token)
            ));
        }
        out
    }

    fn decode(text: &str) -> Option<Self> {
        let num = |s: &str| s.parse::<u64>().ok();
        let opt = |s: &str| -> Option<Option<u64>> {
            if s == "-" {
                Some(None)
            } else {
                s.parse().ok().map(Some)
            }
        };
        let addr = |s: &str| hex_decode_array::<32>(s).map(Address::from_bytes);
        let opt_addr = |s: &str| -> Option<Option<Address>> {
            if s == "-" {
                Some(None)
            } else {
                addr(s).map(Some)
            }
        };
        let id = |s: &str| hex_decode_array::<32>(s).map(Hash32::from_bytes);
        let pol = |on: &str, bits: &str, window: &str| {
            Some(ShieldPolicy {
                enabled: match on {
                    "1" => true,
                    "0" => false,
                    _ => return None,
                },
                threshold: Amount::from_bits(num(bits)?),
                window_secs: num(window)?,
            })
        };
        let cp = |name: &str, uri: &str, since: &str| -> Option<Option<CoPilot>> {
            if name == "-" && uri == "-" {
                return Some(None);
            }
            Some(Some(CoPilot {
                name: unesc(name)?,
                stealth_uri: unesc(uri)?,
                since_unix: num(since)?,
            }))
        };
        let mut book = Self::default();
        let mut saw_policy = false;
        // Every line must parse: a book that reads only in part could read as "shield off".
        for line in text.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["policy", on, bits, window] => {
                    book.active = pol(on, bits, window)?;
                    saw_policy = true;
                }
                ["pending", on, bits, window, at] => {
                    book.pending = Some(PendingPolicy {
                        policy: pol(on, bits, window)?,
                        effective_unix: num(at)?,
                    });
                }
                ["copilot", name, uri, since] => book.co_pilot = cp(name, uri, since)?,
                ["copilot_next", name, uri, since, at] => {
                    book.pending_co_pilot = Some(PendingCoPilot {
                        next: cp(name, uri, since)?,
                        effective_unix: num(at)?,
                    });
                }
                ["trusted", address, name, since] => book.trusted.push(KnownParty {
                    address: unesc(address)?,
                    name: Some(unesc(name)?),
                    since_unix: num(since)?,
                }),
                ["paid", address, since] => book.paid.push(KnownParty {
                    address: unesc(address)?,
                    name: None,
                    since_unix: num(since)?,
                }),
                [
                    "shielded",
                    send,
                    to,
                    text,
                    bits,
                    created,
                    until,
                    sent,
                    asked,
                    cancelled,
                ] => book.shielded.push(ShieldedSend {
                    send_id: id(send)?,
                    recipient: addr(to)?,
                    to_text: unesc(text)?,
                    amount: Amount::from_bits(num(bits)?),
                    created_unix: num(created)?,
                    cancel_until_unix: num(until)?,
                    note_parts_sent: sent.parse().ok()?,
                    undo_requested_unix: opt(asked)?,
                    cancelled_unix: opt(cancelled)?,
                }),
                ["ward", name, address, uri] => book.wards.push(Ward {
                    name: unesc(name)?,
                    address: addr(address)?,
                    stealth_uri: unesc(uri)?,
                }),
                ["note", send, bits, until, to, token, received, ward, asked] => {
                    book.notes.push(ReceivedNote {
                        send_id: id(send)?,
                        amount: Amount::from_bits(num(bits)?),
                        cancel_until_unix: num(until)?,
                        recipient: opt_addr(to)?,
                        undo_token: if *token == "-" {
                            None
                        } else {
                            Some(hex_decode_array::<UNDO_TOKEN_BYTES>(token)?)
                        },
                        received_unix: num(received)?,
                        ward: opt_addr(ward)?,
                        undo_requested_unix: opt(asked)?,
                    })
                }
                ["part", to, prefix, token] => book.loose_parts.push((
                    addr(to)?,
                    hex_decode_array::<4>(prefix)?,
                    hex_decode_array::<UNDO_TOKEN_BYTES>(token)?,
                )),
                _ => return None,
            }
        }
        saw_policy.then_some(book)
    }

    /// Seals the book with a key from `seed`.
    pub fn seal(&self, seed: &[u8; 32]) -> Vec<u8> {
        let pt = self.encode().into_bytes();
        let key = book_key(seed);
        let mut nonce = [0u8; 16];
        os_random_fill(&mut nonce);
        let ct = xor_stream(&key, &nonce, &pt);
        let mac = domain_hash("XCR.COPILOT.BOOK_MAC.V1", &[&key, &BOOK_MAGIC, &nonce, &ct]).0;
        let mut out = Vec::with_capacity(8 + 16 + ct.len() + 16);
        out.extend_from_slice(&BOOK_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mac[..16]);
        out
    }

    /// Opens a sealed book. `None` if it isn't one, was changed, or `seed` is another wallet's.
    pub fn open(raw: &[u8], seed: &[u8; 32]) -> Option<Self> {
        if raw.len() < 40 || raw[..8] != BOOK_MAGIC {
            return None;
        }
        let key = book_key(seed);
        let nonce = &raw[8..24];
        let ct = &raw[24..raw.len() - 16];
        let tag = &raw[raw.len() - 16..];
        let mac = domain_hash("XCR.COPILOT.BOOK_MAC.V1", &[&key, &BOOK_MAGIC, nonce, ct]).0;
        if !ct_eq_slice(tag, &mac[..16]) {
            return None;
        }
        Self::decode(&String::from_utf8(xor_stream(&key, nonce, ct)).ok()?)
    }

    /// Reads the book at `path`. No file is an empty book (shield off). A file that is there
    /// but can't be opened with `seed` is an error, never "shield off": the caller must not
    /// send on the strength of settings it couldn't read.
    pub fn load(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        match fs::read(path) {
            Ok(raw) => Self::open(&raw, seed).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the shield settings at {} can't be read with this wallet",
                        path.display()
                    ),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Seals and saves the book through a temp file.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("copilot-tmp");
        fs::write(&tmp, self.seal(seed))?;
        fs::rename(&tmp, path)
    }
}

const BOOK_MAGIC: [u8; 8] = *b"XCRCOPL1";

fn book_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.COPILOT.BOOK_KEY.V1", &[seed]).0
}

fn xor_stream(key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks(32).enumerate() {
        let ks = domain_hash(
            "XCR.COPILOT.BOOK_STREAM.V1",
            &[key, nonce, &(i as u64).to_le_bytes()],
        )
        .0;
        out.extend(chunk.iter().zip(ks).map(|(b, k)| b ^ k));
    }
    out
}

/// Text as one tab-free, newline-free field: hex of its bytes, `=` for empty.
fn esc(s: &str) -> String {
    if s.is_empty() {
        "=".to_owned()
    } else {
        hex_encode(s.as_bytes())
    }
}

fn unesc(s: &str) -> Option<String> {
    if s == "=" {
        return Some(String::new());
    }
    String::from_utf8(hex_decode(s)?).ok()
}

// ---------------------------------------------------------------------------------------------
// The undo code
// ---------------------------------------------------------------------------------------------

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
    pub fn sign(owner_seed: &[u8; 32], send_id: &Hash32) -> Self {
        let (sender, sender_pubkey, _, sig) = sign_cancellable_send_cancel(owner_seed, send_id);
        Self {
            send_id: *send_id,
            sender,
            sender_pubkey,
            sig,
        }
    }

    /// True if the code is the sender's own signature over the cancel of `send_id`: what a node
    /// checks before it cancels.
    pub fn verify(&self) -> bool {
        crate::verify_gift_or_burn_sig(
            &self.sender_pubkey,
            &self.sender,
            &cancellable_send_cancel_id(&self.send_id, &self.sender),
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

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3_600;
    const NOW: u64 = 1_800_000_000;

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn on(threshold: u64, window_secs: u64) -> ShieldPolicy {
        ShieldPolicy {
            enabled: true,
            threshold: xcr(threshold),
            window_secs,
        }
    }

    fn known(address: &str, name: Option<&str>, since_unix: u64) -> KnownParty {
        KnownParty {
            address: canonical_address(address),
            name: name.map(str::to_owned),
            since_unix,
        }
    }

    fn pocket(byte: u8) -> String {
        format!("xcr1_{}", hex_encode(&[byte; 32]))
    }

    #[test]
    fn off_means_every_payment_is_instant() {
        let d = decide(
            &ShieldPolicy::default(),
            &[pocket(1)],
            xcr(1_000_000),
            &[],
            NOW,
        );
        assert_eq!(d, ShieldDecision::Instant(InstantReason::ShieldOff));
    }

    #[test]
    fn thresholds_split_new_recipients_at_the_chosen_amount() {
        let p = on(100, 4 * HOUR);
        let to = [pocket(1)];
        assert_eq!(
            decide(&p, &to, Amount::from_bits(xcr(100).bits() - 1), &[], NOW),
            ShieldDecision::Instant(InstantReason::BelowThreshold)
        );
        // "At or above": the threshold itself is shielded.
        for amount in [xcr(100), xcr(101), xcr(50_000)] {
            assert_eq!(
                decide(&p, &to, amount, &[], NOW),
                ShieldDecision::Shielded {
                    window_secs: 4 * HOUR,
                    reason: ShieldReason::NewRecipient
                }
            );
        }
        // A threshold of zero shields every payment to a stranger.
        assert!(decide(&on(0, HOUR), &to, Amount::from_bits(1), &[], NOW).is_shielded());
    }

    #[test]
    fn first_time_recipients_are_shielded_and_known_ones_are_not() {
        let p = on(100, 4 * HOUR);
        let bob = pocket(2);
        let paid_long_ago = [known(&bob, None, NOW - 30 * 24 * HOUR)];
        assert_eq!(
            decide(&p, &[bob.as_str()], xcr(5_000), &paid_long_ago, NOW),
            ShieldDecision::Instant(InstantReason::KnownRecipient)
        );
        assert!(decide(&p, &[pocket(3)], xcr(5_000), &paid_long_ago, NOW).is_shielded());
        // The wallet may know a recipient by what was typed or by the address it resolved to:
        // either is enough.
        let by_handle = [known("@bob", Some("Bob"), NOW - 30 * 24 * HOUR)];
        assert_eq!(
            decide(
                &p,
                &["@Bob".to_owned(), pocket(9)],
                xcr(5_000),
                &by_handle,
                NOW
            ),
            ShieldDecision::Instant(InstantReason::KnownRecipient)
        );
    }

    #[test]
    fn knowing_someone_takes_a_whole_window() {
        let p = on(100, 4 * HOUR);
        let eve = pocket(4);
        // Paid one coin ten minutes ago, or added as a contact while on the call: still new.
        for k in [
            known(&eve, None, NOW - 600),
            known(&eve, Some("Bank safe account"), NOW - 600),
        ] {
            assert_eq!(
                decide(&p, &[eve.as_str()], xcr(5_000), &[k], NOW),
                ShieldDecision::Shielded {
                    window_secs: 4 * HOUR,
                    reason: ShieldReason::RecentRecipient {
                        since_unix: NOW - 600
                    }
                }
            );
        }
        // Small amounts to them stay instant meanwhile.
        assert_eq!(
            decide(
                &p,
                &[eve.as_str()],
                xcr(5),
                &[known(&eve, None, NOW - 600)],
                NOW
            ),
            ShieldDecision::Instant(InstantReason::BelowThreshold)
        );
        // Exactly one window later they are known.
        assert_eq!(
            decide(
                &p,
                &[eve.as_str()],
                xcr(5_000),
                &[known(&eve, None, NOW - 4 * HOUR)],
                NOW
            ),
            ShieldDecision::Instant(InstantReason::KnownRecipient)
        );
    }

    #[test]
    fn look_alikes_are_shielded_whatever_the_amount() {
        let p = on(100, 4 * HOUR);
        let old = NOW - 90 * 24 * HOUR;
        let contacts = [
            known("@paypal", Some("PayPal"), old),
            known("xcr1_9f2aaaaaa1aa", Some("Mum"), old),
        ];
        // One bit to a look-alike handle.
        let d = decide(&p, &["@paypa1"], Amount::from_bits(1), &contacts, NOW);
        match d {
            ShieldDecision::Shielded {
                reason: ShieldReason::LookAlike { like, .. },
                ..
            } => assert_eq!(like, "PayPal"),
            other => panic!("expected a look-alike, got {other:?}"),
        }
        // Same start and end as Mum's address, different middle.
        assert!(matches!(
            decide(&p, &["xcr1_9f2bbbbbb1aa"], xcr(1), &contacts, NOW),
            ShieldDecision::Shielded {
                reason: ShieldReason::LookAlike { .. },
                ..
            }
        ));
        // The real ones still pay instantly.
        assert_eq!(
            decide(&p, &["@paypal"], xcr(9_000), &contacts, NOW),
            ShieldDecision::Instant(InstantReason::KnownRecipient)
        );
    }

    #[test]
    fn a_payment_that_names_nobody_counts_as_a_new_recipient() {
        let p = on(100, HOUR);
        let nobody: [&str; 0] = [];
        assert_eq!(
            decide(&p, &nobody, xcr(100), &[], NOW),
            ShieldDecision::Shielded {
                window_secs: HOUR,
                reason: ShieldReason::NoNamedRecipient
            }
        );
        assert!(!decide(&p, &nobody, xcr(99), &[], NOW).is_shielded());
    }

    #[test]
    fn tightening_is_immediate() {
        let mut b = CoPilotBook::default();
        assert_eq!(
            b.request_policy(on(100, 4 * HOUR), NOW),
            ChangeOutcome::Immediate
        );
        assert_eq!(b.policy_at(NOW), on(100, 4 * HOUR));
        // Lower amount and longer window: stricter both ways.
        assert_eq!(
            b.request_policy(on(20, 8 * HOUR), NOW + 1),
            ChangeOutcome::Immediate
        );
        assert_eq!(b.policy_at(NOW + 1), on(20, 8 * HOUR));
        assert_eq!(b.pending, None);
        assert_eq!(
            b.request_policy(on(20, 8 * HOUR), NOW + 2),
            ChangeOutcome::Unchanged
        );
    }

    #[test]
    fn turning_it_off_waits_one_window() {
        let mut b = CoPilotBook::default();
        b.request_policy(on(100, 4 * HOUR), NOW);
        let off = ShieldPolicy {
            enabled: false,
            ..on(100, 4 * HOUR)
        };
        assert_eq!(
            b.request_policy(off, NOW + 10),
            ChangeOutcome::Delayed {
                effective_unix: NOW + 10 + 4 * HOUR
            }
        );
        // Still on, and still shielding, right up to the last second.
        assert!(b.policy_at(NOW + 11).enabled);
        assert!(
            b.decide(&[pocket(1)], xcr(500), NOW + 10 + 4 * HOUR - 1)
                .is_shielded()
        );
        // Then off.
        assert!(!b.policy_at(NOW + 10 + 4 * HOUR).enabled);
        assert!(
            !b.decide(&[pocket(1)], xcr(500), NOW + 10 + 4 * HOUR)
                .is_shielded()
        );
        b.settle(NOW + 10 + 4 * HOUR);
        assert_eq!((b.active, b.pending), (off, None));
    }

    #[test]
    fn loosening_waits_and_the_stricter_half_of_a_mixed_change_applies_at_once() {
        let mut b = CoPilotBook::default();
        b.request_policy(on(100, 4 * HOUR), NOW);
        // Higher amount: looser. Waits the window.
        assert_eq!(
            b.request_policy(on(10_000, 4 * HOUR), NOW),
            ChangeOutcome::Delayed {
                effective_unix: NOW + 4 * HOUR
            }
        );
        assert_eq!(b.policy_at(NOW + HOUR).threshold, xcr(100));
        assert_eq!(b.policy_at(NOW + 4 * HOUR).threshold, xcr(10_000));

        // Shorter window: looser too, and it waits the *old*, longer window.
        let mut b = CoPilotBook::default();
        b.request_policy(on(100, 4 * HOUR), NOW);
        assert_eq!(
            b.request_policy(on(100, 600), NOW),
            ChangeOutcome::Delayed {
                effective_unix: NOW + 4 * HOUR
            }
        );
        assert_eq!(b.policy_at(NOW + 601).window_secs, 4 * HOUR);

        // Lower amount (stricter) with a shorter window (looser): the amount drops now, the
        // window shortens later.
        let mut b = CoPilotBook::default();
        b.request_policy(on(100, 4 * HOUR), NOW);
        assert!(matches!(
            b.request_policy(on(10, HOUR), NOW),
            ChangeOutcome::Delayed { .. }
        ));
        assert_eq!(b.policy_at(NOW + 1), on(10, 4 * HOUR));
        assert_eq!(b.policy_at(NOW + 4 * HOUR), on(10, HOUR));
    }

    #[test]
    fn asking_again_restarts_the_wait_and_tightening_drops_a_waiting_change() {
        let mut b = CoPilotBook::default();
        b.request_policy(on(100, 4 * HOUR), NOW);
        let off = ShieldPolicy::default();
        b.request_policy(off, NOW);
        // Asking again an hour later doesn't shorten anything: the wait starts over.
        assert_eq!(
            b.request_policy(off, NOW + HOUR),
            ChangeOutcome::Delayed {
                effective_unix: NOW + 5 * HOUR
            }
        );
        assert!(b.policy_at(NOW + 4 * HOUR).enabled);
        // The owner thinks better of it: asking for the policy in force drops the request.
        assert_eq!(
            b.request_policy(on(100, 4 * HOUR), NOW + 2 * HOUR),
            ChangeOutcome::Immediate
        );
        assert_eq!(b.pending, None);
        assert!(b.policy_at(NOW + 9 * HOUR).enabled);
    }

    #[test]
    fn the_co_pilot_cannot_be_swapped_out_in_a_hurry() {
        let mut b = CoPilotBook::default();
        b.request_policy(on(100, 4 * HOUR), NOW);
        let ann = CoPilot {
            name: "Ann".into(),
            stealth_uri: "xcrstealth2_ann".into(),
            since_unix: NOW,
        };
        let eve = CoPilot {
            name: "Eve".into(),
            stealth_uri: "xcrstealth2_eve".into(),
            since_unix: NOW + 5,
        };
        // The first co-pilot is named at once.
        assert_eq!(
            b.request_co_pilot(Some(ann.clone()), NOW),
            ChangeOutcome::Immediate
        );
        // Replacing or removing waits a window; Ann keeps getting the notes meanwhile.
        assert_eq!(
            b.request_co_pilot(Some(eve.clone()), NOW + 5),
            ChangeOutcome::Delayed {
                effective_unix: NOW + 5 + 4 * HOUR
            }
        );
        assert_eq!(b.co_pilot_at(NOW + HOUR), Some(&ann));
        assert_eq!(b.co_pilot_at(NOW + 5 + 4 * HOUR), Some(&eve));
        assert!(matches!(
            b.request_co_pilot(None, NOW + 6),
            ChangeOutcome::Delayed { .. }
        ));
        assert_eq!(b.co_pilot_at(NOW + HOUR), Some(&ann));
        assert_eq!(b.co_pilot_at(NOW + 6 + 4 * HOUR), None);
        // Asking for Ann again withdraws the removal.
        assert_eq!(
            b.request_co_pilot(Some(ann.clone()), NOW + 7),
            ChangeOutcome::Immediate
        );
        assert_eq!(b.co_pilot_at(NOW + 99 * HOUR), Some(&ann));
    }

    #[test]
    fn windows_are_clamped_to_what_each_network_accepts() {
        assert_eq!(
            network_window_limits(NetworkProfile::Mainnet),
            (600, 86_400)
        );
        assert_eq!(
            network_window_limits(NetworkProfile::TestnetBeta),
            (600, 86_400)
        );
        assert_eq!(
            network_window_limits(NetworkProfile::LocalDevnet),
            (3, 86_400)
        );
        assert_eq!(
            clamp_window(DEFAULT_SHIELD_WINDOW_SECS, NetworkProfile::Mainnet),
            14_400
        );
        assert_eq!(clamp_window(60, NetworkProfile::Mainnet), 600);
        assert_eq!(clamp_window(7 * 86_400, NetworkProfile::Mainnet), 86_400);
        assert_eq!(clamp_window(5, NetworkProfile::LocalDevnet), 5);
    }

    #[test]
    fn a_cancelled_send_makes_nobody_a_known_recipient() {
        let mut b = CoPilotBook::default();
        b.request_policy(on(100, HOUR), NOW);
        let to = Address::from_bytes([7; 32]);
        let to_text = pocket(7);
        let send = ShieldedSend {
            send_id: Hash32::from_bytes([1; 32]),
            recipient: to,
            to_text: to_text.clone(),
            amount: xcr(500),
            created_unix: NOW,
            cancel_until_unix: NOW + HOUR,
            note_parts_sent: 0,
            undo_requested_unix: None,
            cancelled_unix: None,
        };
        b.record_shielded(send.clone());
        // Known from the moment the window closes, not before.
        assert!(
            b.decide(&[to_text.as_str()], xcr(500), NOW + HOUR - 1)
                .is_shielded()
        );
        assert!(
            !b.decide(&[to_text.as_str()], xcr(500), NOW + HOUR)
                .is_shielded()
        );
        // Cancelled: a stranger again, for good.
        assert!(b.record_cancelled(&send.send_id, NOW + 60));
        assert!(
            b.decide(&[to_text.as_str()], xcr(500), NOW + 30 * HOUR)
                .is_shielded()
        );
        // An earlier, settled payment to the same person isn't forgotten by a later cancel.
        let mut b = CoPilotBook::default();
        b.request_policy(on(100, HOUR), NOW);
        b.remember_paid(&[to_text.as_str()], NOW - 50 * HOUR);
        b.record_shielded(send.clone());
        b.record_cancelled(&send.send_id, NOW + 60);
        assert!(!b.decide(&[to_text], xcr(500), NOW + 61).is_shielded());
    }

    #[test]
    fn notes_fit_an_encrypted_memo_and_round_trip() {
        let note = ShieldedSendNote {
            send_id: Hash32::from_bytes([0xAB; 32]),
            recipient: Address::from_bytes([0xCD; 32]),
            amount: Amount::from_bits(u64::MAX),
            cancel_until_unix: NOW + 4 * HOUR,
            undo_token: [9; UNDO_TOKEN_BYTES],
        };
        let memos = note.to_memos();
        let undo = CoPilotMemo::UndoRequest {
            send_id: note.send_id,
            undo_token: note.undo_token,
        };
        for m in memos.iter().chain([&undo]) {
            let text = m.to_text();
            assert!(
                text.len() <= xcr_crypto::MAX_STEALTH_MEMO_BYTES,
                "{}",
                text.len()
            );
            assert_eq!(text.trim(), text);
            assert_eq!(CoPilotMemo::parse(&text), Some(*m));
        }
        for junk in [
            "",
            "~",
            "~A",
            "thanks for lunch",
            "~Zabc",
            "~A!!!!",
            "~Aabc def",
        ] {
            assert_eq!(CoPilotMemo::parse(junk), None, "{junk}");
        }
        // The right mark with the wrong length is not a memo of ours.
        let mut short = memos[0].to_text();
        short.pop();
        assert_eq!(CoPilotMemo::parse(&short), None);

        // The co-pilot's book joins the halves in either order, once.
        for order in [[0, 1], [1, 0]] {
            let mut b = CoPilotBook::default();
            assert!(b.take_note_memo(&memos[order[0]], NOW));
            assert!(b.take_note_memo(&memos[order[1]], NOW));
            assert!(!b.take_note_memo(&memos[0], NOW + 1));
            assert!(!b.take_note_memo(&memos[1], NOW + 1));
            assert_eq!(b.notes.len(), 1);
            assert!(b.loose_parts.is_empty());
            let n = &b.notes[0];
            assert_eq!(
                (
                    n.send_id,
                    n.amount,
                    n.cancel_until_unix,
                    n.recipient,
                    n.undo_token
                ),
                (
                    note.send_id,
                    note.amount,
                    note.cancel_until_unix,
                    Some(note.recipient),
                    Some(note.undo_token)
                )
            );
            assert_eq!(n.ward, None, "nothing is confirmed until a node says so");
        }
    }

    #[test]
    fn only_the_right_token_makes_an_undo_request() {
        let seed = [0x11; 32];
        let mut b = CoPilotBook::default();
        let send_id = Hash32::from_bytes([3; 32]);
        b.record_shielded(ShieldedSend {
            send_id,
            recipient: Address::from_bytes([7; 32]),
            to_text: pocket(7),
            amount: xcr(500),
            created_unix: NOW,
            cancel_until_unix: NOW + HOUR,
            note_parts_sent: 2,
            undo_requested_unix: None,
            cancelled_unix: None,
        });
        let token = undo_token(&seed, &send_id);
        assert_ne!(token, undo_token(&[0x12; 32], &send_id));
        assert_ne!(token, undo_token(&seed, &Hash32::from_bytes([4; 32])));
        assert!(!b.take_undo_request(&seed, &send_id, &[0; UNDO_TOKEN_BYTES], NOW + 5));
        assert!(b.open_undo_requests(NOW + 5).is_empty());
        // A send this wallet never made.
        let other = Hash32::from_bytes([5; 32]);
        assert!(!b.take_undo_request(&seed, &other, &undo_token(&seed, &other), NOW + 5));
        assert!(b.take_undo_request(&seed, &send_id, &token, NOW + 5));
        assert_eq!(b.open_undo_requests(NOW + 6).len(), 1);
        // Once the window has closed there is nothing left to undo.
        assert!(b.open_undo_requests(NOW + HOUR).is_empty());
        b.record_cancelled(&send_id, NOW + 7);
        assert!(b.open_undo_requests(NOW + 8).is_empty());
        assert!(!b.take_undo_request(&seed, &send_id, &token, NOW + 9));
    }

    #[test]
    fn the_book_seals_opens_and_refuses_another_wallet() {
        let seed = [0x42; 32];
        let mut b = CoPilotBook::default();
        b.request_policy(on(250, 2 * HOUR), NOW);
        b.request_policy(ShieldPolicy::default(), NOW + 1);
        b.request_co_pilot(
            Some(CoPilot {
                name: "Ann\tSmith\n".into(),
                stealth_uri: "xcrstealth2_ann".into(),
                since_unix: NOW,
            }),
            NOW,
        );
        b.request_co_pilot(None, NOW + 2);
        b.trust("Mum", "@mum", NOW).unwrap();
        assert!(b.trust("Mum again", "@MUM", NOW).is_err());
        assert!(b.trust("", "@x", NOW).is_err());
        b.remember_paid(&["@shop", &pocket(8)], NOW - 5);
        b.record_shielded(ShieldedSend {
            send_id: Hash32::from_bytes([1; 32]),
            recipient: Address::from_bytes([7; 32]),
            to_text: "@new".into(),
            amount: xcr(500),
            created_unix: NOW,
            cancel_until_unix: NOW + HOUR,
            note_parts_sent: 1,
            undo_requested_unix: Some(NOW + 3),
            cancelled_unix: None,
        });
        b.add_ward("Dad", Address::from_bytes([5; 32]), " xcrstealth2_dad ")
            .unwrap();
        let note = ShieldedSendNote {
            send_id: Hash32::from_bytes([0xAB; 32]),
            recipient: Address::from_bytes([0xCD; 32]),
            amount: xcr(3),
            cancel_until_unix: NOW + HOUR,
            undo_token: [9; UNDO_TOKEN_BYTES],
        };
        b.take_note_memo(&note.to_memos()[0], NOW);
        b.take_note_memo(
            &CoPilotMemo::NoteRecipient {
                recipient: Address::from_bytes([1; 32]),
                send_prefix: [0xEE; 4],
                undo_token: [2; UNDO_TOKEN_BYTES],
            },
            NOW,
        );

        let sealed = b.seal(&seed);
        assert_eq!(CoPilotBook::open(&sealed, &seed), Some(b.clone()));
        assert_eq!(CoPilotBook::open(&sealed, &[0x43; 32]), None);
        let mut bent = sealed.clone();
        bent[30] ^= 1;
        assert_eq!(CoPilotBook::open(&bent, &seed), None);

        let dir = std::env::temp_dir().join(format!("xcr_copilot_book_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("w.copilot");
        // No file: an empty book. A file that can't be read: an error, never "shield off".
        assert_eq!(
            CoPilotBook::load(&path, &seed).unwrap(),
            CoPilotBook::default()
        );
        b.save(&path, &seed).unwrap();
        assert_eq!(CoPilotBook::load(&path, &seed).unwrap(), b);
        assert!(CoPilotBook::load(&path, &[0x43; 32]).is_err());
        fs::write(&path, b"garbage").unwrap();
        assert!(CoPilotBook::load(&path, &seed).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_undo_code_is_the_owners_cancel_and_nothing_else() {
        let seed = [0x33; 32];
        let send_id = Hash32::from_bytes([6; 32]);
        let code = UndoCode::sign(&seed, &send_id);
        assert!(code.verify());
        assert_eq!(code.sender, crate::pocket_keypair(&seed).address());
        let text = code.to_code();
        assert!(text.starts_with("xcrundo1_"));
        assert_eq!(UndoCode::parse(&text), Some(code.clone()));
        // It is the very signature a node checks for a cancel by the sender.
        let (sender, pubkey, cancel_id, _) = sign_cancellable_send_cancel(&seed, &send_id);
        assert!(crate::verify_gift_or_burn_sig(
            &pubkey, &sender, &cancel_id, &code.sig
        ));
        // It cancels that send only: pointed at another send, or claimed for another sender,
        // it no longer verifies.
        let mut other = code.clone();
        other.send_id = Hash32::from_bytes([7; 32]);
        assert!(!other.verify());
        let mut stolen = code.clone();
        stolen.sender = Address::from_bytes([9; 32]);
        assert!(!stolen.verify());
        // And it is not a signature over the send itself, a payment, or any other id.
        assert!(!crate::verify_gift_or_burn_sig(
            &pubkey, &sender, &send_id, &code.sig
        ));
        assert_eq!(UndoCode::parse("xcrundo1_00"), None);
        assert_eq!(UndoCode::parse(&text[..text.len() - 2]), None);
    }
}
