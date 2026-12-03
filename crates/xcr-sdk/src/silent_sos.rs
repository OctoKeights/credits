// SPDX-License-Identifier: Apache-2.0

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

// ---------------------------------------------------------------------------------------------
// The message
// ---------------------------------------------------------------------------------------------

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

    fn body(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = MESSAGE_VERSION;
        b[1] = self.reason as u8;
        b[2..8].copy_from_slice(&self.vault_tag);
        b[8..16].copy_from_slice(&self.withdrawal_id.to_le_bytes());
        b[16..24].copy_from_slice(&self.time_unix.to_le_bytes());
        b[24..32].copy_from_slice(&self.nonce);
        b
    }

    fn mac(key: &[u8; 32], body: &[u8]) -> [u8; 16] {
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
fn sos_memo_bytes(memo: &str) -> Option<[u8; SOS_MESSAGE_BYTES]> {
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

// ---------------------------------------------------------------------------------------------
// Cancellations signed ahead of time
// ---------------------------------------------------------------------------------------------

/// The vault owner's signed cancellation of one withdrawal number, made before that withdrawal
/// exists. Whoever holds it can cancel that one withdrawal while it is queued, and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelTicket {
    pub withdrawal_id: u64,
    pub salt: [u8; 16],
    /// The owner's account-key signature over [`Self::tx_id`].
    pub signature: Vec<u8>,
}

impl CancelTicket {
    /// Signs the cancellation of `withdrawal_id` with the vault owner's account key.
    pub fn sign(owner: &mut Keypair, withdrawal_id: u64, salt: [u8; 16]) -> Self {
        let digest = vault_emergency_cancel_digest(&owner.address(), withdrawal_id, false, &salt);
        Self {
            withdrawal_id,
            salt,
            signature: sign_vault_or_legacy_owner(owner, &digest),
        }
    }

    /// The cancellation's transaction id: what the network checks the signature against.
    pub fn tx_id(&self, owner: &Address) -> Hash32 {
        vault_emergency_cancel_digest(owner, self.withdrawal_id, false, &self.salt)
    }

    /// `true` if the network would accept this as `owner_pubkey`'s own cancellation.
    pub fn verify(&self, owner_pubkey: &PublicKey) -> bool {
        let owner = owner_pubkey.to_address();
        verify_owner_or_guardian_sig(
            &owner,
            owner_pubkey,
            false,
            None,
            &self.tx_id(&owner),
            &self.signature,
        )
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.withdrawal_id.to_le_bytes());
        out.extend_from_slice(&self.salt);
        put_bytes16(out, &self.signature);
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            withdrawal_id: r.u64()?,
            salt: r.arr()?,
            signature: r.bytes16()?.to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The pack an owner hands a guardian
// ---------------------------------------------------------------------------------------------

/// What an owner gives one guardian at enrolment: which vault, the secret their messages are
/// authenticated with, and the signed cancellations. Sealed to the guardian's private address,
/// so it can travel by any means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianPack {
    /// What the owner calls themself, for the guardian's list.
    pub owner_label: String,
    /// The account key of the vault to guard. Its address is the vault's owner.
    pub owner_pubkey: PublicKey,
    /// Authenticates this owner's messages to this guardian.
    pub key: [u8; 32],
    pub tickets: Vec<CancelTicket>,
    pub created_unix: u64,
}

impl GuardianPack {
    /// Makes a pack: signs `count` cancellations, for withdrawal numbers `first_id` onward, with
    /// the vault owner's account key. `salts` gives each cancellation's salt.
    pub fn create(
        owner: &mut Keypair,
        owner_label: &str,
        key: [u8; 32],
        first_id: u64,
        count: u16,
        mut salts: impl FnMut() -> [u8; 16],
        created_unix: u64,
    ) -> Result<Self, SosError> {
        check_label(owner_label)?;
        if count == 0 || count > MAX_SOS_TICKETS || first_id == 0 {
            return Err(SosError::BadTicketCount);
        }
        let tickets = (0..u64::from(count))
            .map(|i| CancelTicket::sign(owner, first_id.saturating_add(i), salts()))
            .collect();
        Ok(Self {
            owner_label: owner_label.trim().to_owned(),
            owner_pubkey: owner.public_key(),
            key,
            tickets,
            created_unix,
        })
    }

    /// The vault's owner.
    pub fn owner(&self) -> Address {
        self.owner_pubkey.to_address()
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.tickets.len() * 5_500);
        out.push(PACK_VERSION);
        put_str8(&mut out, &self.owner_label);
        put_pubkey(&mut out, &self.owner_pubkey);
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.created_unix.to_le_bytes());
        out.extend_from_slice(&(self.tickets.len() as u16).to_le_bytes());
        for t in &self.tickets {
            t.encode(&mut out);
        }
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let mut r = Reader::new(raw);
        if r.u8()? != PACK_VERSION {
            return None;
        }
        let owner_label = r.str8()?;
        let owner_pubkey = r.pubkey()?;
        let key = r.arr()?;
        let created_unix = r.u64()?;
        let n = r.u16()?;
        if n == 0 || n > MAX_SOS_TICKETS {
            return None;
        }
        let tickets = (0..n)
            .map(|_| CancelTicket::decode(&mut r))
            .collect::<Option<Vec<_>>>()?;
        r.done().then_some(Self {
            owner_label,
            owner_pubkey,
            key,
            tickets,
            created_unix,
        })
    }

    /// Seals the pack to the guardian's private address and returns it as text
    /// ([`SOS_PACK_PREFIX`] and url-safe base64). `entropy` must be fresh random bytes.
    pub fn seal(&self, to: &StealthMetaAddress, entropy: [u8; 32]) -> Result<String, SosError> {
        let eph = domain_hash("XCR.SOS.PACK_EPHEMERAL.V1", &[&entropy]).0;
        let (output, _, memo_key) =
            derive_stealth_output_with_memo_key(to, &eph).ok_or(SosError::BadAddress)?;
        let key = domain_hash("XCR.SOS.PACK_KEY.V1", &[&memo_key]).0;
        let nonce_src = domain_hash("XCR.SOS.PACK_NONCE.V1", &[&entropy]).0;
        let nonce: [u8; 12] = nonce_src[..12].try_into().expect("12 bytes");
        let mut body = self.encode();
        let tag = seal_in_place(&key, &nonce, PACK_AAD, &mut body);

        let mut raw = Vec::with_capacity(32 + 1 + 32 + STEALTH_KEM_CT_BYTES + 28 + body.len());
        raw.extend_from_slice(&output.ephemeral_pub);
        raw.push(output.view_tag);
        raw.extend_from_slice(output.one_time_address.as_bytes());
        raw.extend_from_slice(&output.kem_ciphertext);
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&body);
        raw.extend_from_slice(&tag);
        Ok(format!("{SOS_PACK_PREFIX}{}", b64url_encode(&raw)))
    }

    /// Opens a pack sealed to `guardian`'s private address and checks every cancellation in it
    /// is signed by the vault's own key.
    pub fn open(code: &str, guardian: &StealthKeypair) -> Result<Self, SosError> {
        let text = code
            .trim()
            .strip_prefix(SOS_PACK_PREFIX)
            .ok_or(SosError::Malformed)?;
        let raw = b64url_decode(text).ok_or(SosError::Malformed)?;
        let mut r = Reader::new(&raw);
        let head = (|| {
            Some(StealthOutput {
                ephemeral_pub: r.arr()?,
                view_tag: r.u8()?,
                one_time_address: Address(r.arr()?),
                kem_ciphertext: r.take(STEALTH_KEM_CT_BYTES)?.to_vec(),
            })
        })()
        .ok_or(SosError::Malformed)?;
        let nonce: [u8; 12] = r.arr().ok_or(SosError::Malformed)?;
        let rest = r.rest();
        if rest.len() < 16 {
            return Err(SosError::Malformed);
        }
        let (ct, tag) = rest.split_at(rest.len() - 16);
        let tag: [u8; 16] = tag.try_into().expect("16 bytes");
        let (_, memo_key) = guardian
            .scan_and_open_with_memo_key(&head)
            .ok_or(SosError::Malformed)?;
        let key = domain_hash("XCR.SOS.PACK_KEY.V1", &[&memo_key]).0;
        let mut body = ct.to_vec();
        if !open_in_place(&key, &nonce, PACK_AAD, &mut body, &tag) {
            return Err(SosError::Malformed);
        }
        let pack = Self::decode(&body).ok_or(SosError::Malformed)?;
        check_label(&pack.owner_label).map_err(|_| SosError::Malformed)?;
        if pack.owner_pubkey.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
            || !pack.tickets.iter().all(|t| t.verify(&pack.owner_pubkey))
        {
            return Err(SosError::BadSignature);
        }
        Ok(pack)
    }
}

// ---------------------------------------------------------------------------------------------
// The owner's kit
// ---------------------------------------------------------------------------------------------

/// One enrolled guardian, as the owner's kit remembers them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SosGuardian {
    pub label: String,
    /// Where their SOS is sent.
    pub meta: StealthMetaAddress,
    /// Authenticates messages to this guardian.
    pub key: [u8; 32],
    /// The first withdrawal number they can cancel, and how many from there.
    pub first_ticket: u64,
    pub tickets: u16,
    pub enrolled_unix: u64,
}

impl SosGuardian {
    /// `true` if this guardian holds a cancellation for `withdrawal_id`.
    pub fn covers(&self, withdrawal_id: u64) -> bool {
        withdrawal_id >= self.first_ticket
            && withdrawal_id - self.first_ticket < u64::from(self.tickets)
    }
}

/// Everything a wallet opened with the duress PIN needs to raise the alarm.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SosKit {
    pub guardians: Vec<SosGuardian>,
    /// A payment of at least this much, made under the duress PIN, raises the alarm too.
    /// Zero: every payment does.
    pub min_transfer: Amount,
}

fn kit_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.SOS.KIT_KEY.V1", &[seed]).0
}

/// A kit file's worth of random bytes: what a wallet with no guardians keeps in its place.
pub fn sos_cover_bytes() -> Vec<u8> {
    let mut out = vec![0u8; SOS_KIT_FILE_LEN];
    os_random_fill(&mut out);
    out
}

impl SosKit {
    /// Adds a guardian. Names and addresses must be new.
    pub fn enrol(&mut self, guardian: SosGuardian) -> Result<(), SosError> {
        check_label(&guardian.label)?;
        if guardian.tickets == 0 || guardian.tickets > MAX_SOS_TICKETS {
            return Err(SosError::BadTicketCount);
        }
        if self.guardians.len() >= MAX_SOS_GUARDIANS {
            return Err(SosError::TooManyGuardians);
        }
        if self
            .guardians
            .iter()
            .any(|g| g.label.eq_ignore_ascii_case(&guardian.label) || g.meta == guardian.meta)
        {
            return Err(SosError::AlreadyEnrolled);
        }
        self.guardians.push(guardian);
        Ok(())
    }

    /// Forgets the guardian called `label`. The cancellations they hold stay valid: see
    /// `docs/GETTING_STARTED.md` ("Silent SOS").
    pub fn remove(&mut self, label: &str) -> Result<SosGuardian, SosError> {
        let pos = self
            .guardians
            .iter()
            .position(|g| g.label.eq_ignore_ascii_case(label.trim()))
            .ok_or(SosError::NotFound)?;
        Ok(self.guardians.remove(pos))
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.guardians.len() * 1_340);
        out.push(KIT_VERSION);
        out.extend_from_slice(&self.min_transfer.bits().to_le_bytes());
        out.push(self.guardians.len() as u8);
        for g in &self.guardians {
            put_str8(&mut out, &g.label);
            out.extend_from_slice(&g.meta.to_bytes());
            out.extend_from_slice(&g.key);
            out.extend_from_slice(&g.first_ticket.to_le_bytes());
            out.extend_from_slice(&g.tickets.to_le_bytes());
            out.extend_from_slice(&g.enrolled_unix.to_le_bytes());
        }
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let mut r = Reader::new(raw);
        if r.u8()? != KIT_VERSION {
            return None;
        }
        let min_transfer = Amount::from_bits(r.u64()?);
        let n = usize::from(r.u8()?);
        if n > MAX_SOS_GUARDIANS {
            return None;
        }
        let guardians = (0..n)
            .map(|_| {
                Some(SosGuardian {
                    label: r.str8()?,
                    meta: StealthMetaAddress::from_bytes(r.take(STEALTH_META_ADDRESS_BYTES)?)?,
                    key: r.arr()?,
                    first_ticket: r.u64()?,
                    tickets: r.u16()?,
                    enrolled_unix: r.u64()?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        r.done().then_some(Self {
            guardians,
            min_transfer,
        })
    }

    /// Seals the kit with `seed` (the decoy wallet's) as exactly [`SOS_KIT_FILE_LEN`] bytes,
    /// whatever it holds. `entropy` must be fresh random bytes.
    pub fn seal(&self, seed: &[u8; 32], entropy: [u8; 32]) -> Vec<u8> {
        let plain = self.encode();
        debug_assert!(plain.len() + 4 <= KIT_BODY_LEN);
        // The unused tail is filled from the entropy rather than zeros; it is encrypted either
        // way, this just leaves nothing predictable under the cipher.
        let mut body = Vec::with_capacity(KIT_BODY_LEN);
        body.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        body.extend_from_slice(&plain);
        let mut block = 0u32;
        while body.len() < KIT_BODY_LEN {
            let fill = domain_hash("XCR.SOS.KIT_FILL.V1", &[&entropy, &block.to_le_bytes()]).0;
            let need = (KIT_BODY_LEN - body.len()).min(fill.len());
            body.extend_from_slice(&fill[..need]);
            block += 1;
        }
        let nonce_src = domain_hash("XCR.SOS.KIT_NONCE.V1", &[&entropy]).0;
        let nonce: [u8; 12] = nonce_src[..12].try_into().expect("12 bytes");
        let tag = seal_in_place(&kit_key(seed), &nonce, KIT_AAD, &mut body);
        let mut out = Vec::with_capacity(SOS_KIT_FILE_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        out.extend_from_slice(&tag);
        debug_assert_eq!(out.len(), SOS_KIT_FILE_LEN);
        out
    }

    /// Opens a kit file with `seed`. `None` for random bytes, another wallet's kit, or a file
    /// that was changed: the three can't be told apart.
    pub fn open(raw: &[u8], seed: &[u8; 32]) -> Option<Self> {
        if raw.len() != SOS_KIT_FILE_LEN {
            return None;
        }
        let nonce: [u8; 12] = raw[..12].try_into().ok()?;
        let tag: [u8; 16] = raw[SOS_KIT_FILE_LEN - 16..].try_into().ok()?;
        let mut body = raw[12..SOS_KIT_FILE_LEN - 16].to_vec();
        if !open_in_place(&kit_key(seed), &nonce, KIT_AAD, &mut body, &tag) {
            return None;
        }
        let len = u32::from_le_bytes(body[..4].try_into().ok()?) as usize;
        Self::decode(body.get(4..4usize.checked_add(len)?)?)
    }
}

// ---------------------------------------------------------------------------------------------
// The guardian's book
// ---------------------------------------------------------------------------------------------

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
    fn encode(&self, out: &mut Vec<u8>) {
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

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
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
fn note_fingerprint(memo: &str) -> [u8; 16] {
    let h = domain_hash("XCR.SOS.JUDGED_NOTE.V1", &[memo.as_bytes()]).0;
    h[..16].try_into().expect("16 bytes")
}

fn book_key(seed: &[u8; 32]) -> [u8; 32] {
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

    fn remember_judged(&mut self, print: [u8; 16]) {
        if self.judged.len() >= MAX_JUDGED_NOTES {
            let extra = self.judged.len() + 1 - MAX_JUDGED_NOTES;
            self.judged.drain(..extra);
        }
        self.judged.push(print);
    }

    /// Drops the oldest alerts beyond [`MAX_OLD_ALERTS`], but never one still fresh: a fresh
    /// alert is what stops its own replay, and a stale one is refused for its date anyway.
    fn forget_old(&mut self, now_unix: u64) {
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

    fn encode(&self) -> Vec<u8> {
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

    fn decode(raw: &[u8]) -> Option<Self> {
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

// ---------------------------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------------------------

fn check_label(label: &str) -> Result<(), SosError> {
    let l = label.trim();
    if l.is_empty() || l.len() > MAX_SOS_LABEL_BYTES || l.chars().any(char::is_control) {
        return Err(SosError::BadLabel);
    }
    Ok(())
}

fn put_str8(out: &mut Vec<u8>, s: &str) {
    let s = s.trim();
    debug_assert!(s.len() <= usize::from(u8::MAX));
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

fn put_bytes16(out: &mut Vec<u8>, b: &[u8]) {
    debug_assert!(b.len() <= usize::from(u16::MAX));
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
}

fn put_pubkey(out: &mut Vec<u8>, pk: &PublicKey) {
    out.push(pk.scheme as u8);
    out.extend_from_slice(pk.merkle_root.as_bytes());
}

struct Reader<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.raw.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn rest(&mut self) -> &'a [u8] {
        let out = &self.raw[self.pos..];
        self.pos = self.raw.len();
        out
    }

    fn done(&self) -> bool {
        self.pos == self.raw.len()
    }

    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.arr()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.arr()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.arr()?))
    }

    fn str8(&mut self) -> Option<String> {
        let n = usize::from(self.u8()?);
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }

    fn bytes16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    fn pubkey(&mut self) -> Option<PublicKey> {
        Some(PublicKey {
            scheme: SignatureScheme::from_u8(self.u8()?)?,
            merkle_root: Hash32(self.arr()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_keys::{pocket_keypair, stealth_keypair};
    use xcr_crypto::{decrypt_stealth_memo, encrypt_stealth_memo};

    const NOW: u64 = 1_800_000_000;

    fn pack_for(owner_seed: &[u8; 32], key: [u8; 32], first: u64, count: u16) -> GuardianPack {
        let mut kp = pocket_keypair(owner_seed);
        let mut n = 0u8;
        GuardianPack::create(
            &mut kp,
            "Sam",
            key,
            first,
            count,
            || {
                n += 1;
                [n; 16]
            },
            NOW,
        )
        .unwrap()
    }

    fn msg(owner_seed: &[u8; 32], reason: SosReason, id: u64, time: u64, nonce: u8) -> SosMessage {
        let owner = pocket_keypair(owner_seed).address();
        SosMessage::new(reason, &owner, id, time, [nonce; 8])
    }

    #[test]
    fn message_round_trips_and_is_always_the_longest_note() {
        let key = [7u8; 32];
        for (reason, id, time) in [
            (SosReason::VaultWithdrawal, 1, NOW),
            (SosReason::VaultWithdrawal, u64::MAX, u64::MAX),
            (SosReason::Transfer, 0, 0),
            (SosReason::Drill, 0, NOW),
        ] {
            let m = msg(&[1; 32], reason, id, time, 9);
            let memo = m.to_memo(&key);
            assert_eq!(memo.len(), SOS_MEMO_CHARS);
            assert_eq!(memo.len(), MAX_STEALTH_MEMO_BYTES);
            assert!(looks_like_sos_memo(&memo));
            assert_eq!(SosMessage::from_memo(&memo, &key), Some(m));
            // Another guardian's key doesn't open it.
            assert_eq!(SosMessage::from_memo(&memo, &[8u8; 32]), None);
        }
    }

    #[test]
    fn message_survives_the_ordinary_note_encryption_at_the_same_size_as_a_long_note() {
        let memo = msg(&[1; 32], SosReason::VaultWithdrawal, 3, NOW, 1).to_memo(&[7; 32]);
        let note_key = [0x42u8; 32];
        let sealed = encrypt_stealth_memo(&note_key, &memo);
        // Exactly what any 64-character note seals to: 64 bytes and a 16-byte tag.
        let ordinary = encrypt_stealth_memo(&note_key, &"x".repeat(64));
        let overlong = encrypt_stealth_memo(&note_key, &"rent for March, ".repeat(9));
        assert_eq!(sealed.len(), 80);
        assert_eq!(sealed.len(), ordinary.len());
        assert_eq!(sealed.len(), overlong.len());
        assert_eq!(decrypt_stealth_memo(&note_key, &sealed), Some(memo));
        // A short note is shorter on the wire: lengths are not hidden on this network.
        assert_eq!(encrypt_stealth_memo(&note_key, "thanks").len(), 22);
    }

    #[test]
    fn a_changed_or_ordinary_note_is_not_an_sos() {
        let key = [7u8; 32];
        let memo = msg(&[1; 32], SosReason::VaultWithdrawal, 3, NOW, 1).to_memo(&key);
        for i in 0..memo.len() {
            let mut bytes = memo.clone().into_bytes();
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let changed = String::from_utf8(bytes).unwrap();
            assert_eq!(SosMessage::from_memo(&changed, &key), None, "char {i}");
        }
        for ordinary in ["", "thanks", "Flat White", &"x".repeat(64), &memo[..63]] {
            assert!(!looks_like_sos_memo(ordinary), "{ordinary}");
            assert_eq!(SosMessage::from_memo(ordinary, &key), None);
        }
    }

    #[test]
    fn tickets_are_the_owners_own_cancellations_and_nothing_else() {
        let mut owner = pocket_keypair(&[1; 32]);
        let pk = owner.public_key();
        let t = CancelTicket::sign(&mut owner, 4, [5; 16]);
        assert!(t.verify(&pk));
        assert_eq!(
            t.tx_id(&pk.to_address()),
            vault_emergency_cancel_digest(&pk.to_address(), 4, false, &[5; 16])
        );
        // Not for another withdrawal, another salt, or another vault.
        let mut other_id = t.clone();
        other_id.withdrawal_id = 5;
        assert!(!other_id.verify(&pk));
        let mut other_salt = t.clone();
        other_salt.salt = [6; 16];
        assert!(!other_salt.verify(&pk));
        assert!(!t.verify(&pocket_keypair(&[2; 32]).public_key()));
    }

    #[test]
    fn pack_opens_only_for_its_guardian_and_only_if_the_owner_signed_it() {
        let guardian = stealth_keypair(&[3; 32]);
        let stranger = stealth_keypair(&[4; 32]);
        let pack = pack_for(&[1; 32], [7; 32], 1, 3);
        assert_eq!(pack.owner(), pocket_keypair(&[1; 32]).address());
        assert_eq!(
            pack.tickets
                .iter()
                .map(|t| t.withdrawal_id)
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        let code = pack.seal(&guardian.meta_address(), [9; 32]).unwrap();
        assert!(code.starts_with(SOS_PACK_PREFIX));
        assert_eq!(GuardianPack::open(&code, &guardian).unwrap(), pack);
        assert_eq!(
            GuardianPack::open(&code, &stranger),
            Err(SosError::Malformed)
        );
        assert_eq!(
            GuardianPack::open(&code[..code.len() - 4], &guardian),
            Err(SosError::Malformed)
        );
        assert_eq!(
            GuardianPack::open("xcrsos1_AAAA", &guardian),
            Err(SosError::Malformed)
        );

        // A pack that names one vault but carries another key's signatures is refused.
        let mut forged = pack_for(&[2; 32], [7; 32], 1, 3);
        forged.owner_pubkey = pocket_keypair(&[1; 32]).public_key();
        let code = forged.seal(&guardian.meta_address(), [9; 32]).unwrap();
        assert_eq!(
            GuardianPack::open(&code, &guardian),
            Err(SosError::BadSignature)
        );

        let mut kp = pocket_keypair(&[1; 32]);
        for (first, count) in [(1, 0), (1, MAX_SOS_TICKETS + 1), (0, 1)] {
            assert_eq!(
                GuardianPack::create(&mut kp, "Sam", [0; 32], first, count, || [0; 16], NOW),
                Err(SosError::BadTicketCount)
            );
        }
        assert_eq!(
            GuardianPack::create(&mut kp, " ", [0; 32], 1, 1, || [0; 16], NOW),
            Err(SosError::BadLabel)
        );
    }

    #[test]
    fn courier_is_its_own_account() {
        let decoy = [9u8; 32];
        let courier = sos_courier_seed(&decoy);
        assert_ne!(courier, decoy);
        assert_eq!(courier, sos_courier_seed(&decoy));
        assert_ne!(courier, sos_courier_seed(&[8u8; 32]));
        assert_ne!(
            pocket_keypair(&courier).address(),
            pocket_keypair(&decoy).address()
        );
    }

    fn guardian(label: &str, seed: u8) -> SosGuardian {
        SosGuardian {
            label: label.to_owned(),
            meta: stealth_keypair(&[seed; 32]).meta_address(),
            key: [seed; 32],
            first_ticket: 1,
            tickets: 8,
            enrolled_unix: NOW,
        }
    }

    #[test]
    fn kit_file_is_one_size_and_opens_only_with_its_seed() {
        let empty = SosKit::default();
        let mut full = SosKit {
            min_transfer: Amount::from_credits(5).unwrap(),
            ..SosKit::default()
        };
        for i in 0..MAX_SOS_GUARDIANS as u8 {
            // The longest names there can be.
            let label = format!("{}{i}", "n".repeat(MAX_SOS_LABEL_BYTES - 1));
            full.enrol(guardian(&label, 10 + i)).unwrap();
        }
        assert_eq!(
            full.enrol(guardian("one more", 99)),
            Err(SosError::TooManyGuardians)
        );
        let seed = [1u8; 32];
        for kit in [&empty, &full] {
            let file = kit.seal(&seed, [5; 32]);
            assert_eq!(file.len(), SOS_KIT_FILE_LEN);
            assert_eq!(SosKit::open(&file, &seed).as_ref(), Some(kit));
            assert_eq!(SosKit::open(&file, &[2u8; 32]), None);
            let mut changed = file.clone();
            changed[100] ^= 1;
            assert_eq!(SosKit::open(&changed, &seed), None);
        }
        // Random bytes are the same size and open for nobody.
        let cover = sos_cover_bytes();
        assert_eq!(cover.len(), SOS_KIT_FILE_LEN);
        assert_eq!(SosKit::open(&cover, &seed), None);
        // Fresh entropy gives a file that shares nothing with the last one.
        let a = full.seal(&seed, [5; 32]);
        let b = full.seal(&seed, [6; 32]);
        assert!(a.iter().zip(&b).filter(|(x, y)| x == y).count() < SOS_KIT_FILE_LEN / 16);
    }

    #[test]
    fn kit_enrols_and_removes_by_name() {
        let mut kit = SosKit::default();
        kit.enrol(guardian("Ana", 1)).unwrap();
        assert_eq!(
            kit.enrol(guardian("ana", 2)),
            Err(SosError::AlreadyEnrolled)
        );
        assert_eq!(
            kit.enrol(guardian("Ben", 1)),
            Err(SosError::AlreadyEnrolled)
        );
        assert_eq!(kit.enrol(guardian("", 3)), Err(SosError::BadLabel));
        let mut none = guardian("Cy", 3);
        none.tickets = 0;
        assert_eq!(kit.enrol(none), Err(SosError::BadTicketCount));
        assert!(kit.guardians[0].covers(1) && kit.guardians[0].covers(8));
        assert!(!kit.guardians[0].covers(0) && !kit.guardians[0].covers(9));
        assert_eq!(kit.remove("Zed"), Err(SosError::NotFound));
        assert_eq!(kit.remove(" ANA ").unwrap().label, "Ana");
        assert!(kit.guardians.is_empty());
    }

    fn book_guarding(owner_seed: &[u8; 32], key: [u8; 32]) -> GuardianBook {
        let mut book = GuardianBook::default();
        book.add_ward(pack_for(owner_seed, key, 1, 2), None, NOW)
            .unwrap();
        book
    }

    #[test]
    fn guardian_accepts_a_fresh_sos_once() {
        let key = [7u8; 32];
        let mut book = book_guarding(&[1; 32], key);
        let m = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 1);
        let memo = m.to_memo(&key);
        assert_eq!(
            book.receive(&memo, NOW + 5),
            SosVerdict::Accepted { index: 0 }
        );
        assert_eq!(book.alerts[0].message, m);
        assert_eq!(book.alerts[0].state, AlertState::Waiting);
        assert_eq!(book.alerts[0].received_unix, NOW + 5);
        // The same message again, now or much later, is a replay and changes nothing.
        let before = book.clone();
        assert_eq!(book.receive(&memo, NOW + 6), SosVerdict::Replayed);
        assert_eq!(
            book.receive(&memo, NOW + 2 * SOS_FRESHNESS_SECS),
            SosVerdict::Replayed
        );
        assert_eq!(book, before);
        // A second, different message is its own alert.
        let second = msg(&[1; 32], SosReason::Transfer, 0, NOW + 10, 2).to_memo(&key);
        assert_eq!(
            book.receive(&second, NOW + 11),
            SosVerdict::Accepted { index: 1 }
        );
        assert_eq!(book.alerts[1].state, AlertState::Noted);
        let drill = msg(&[1; 32], SosReason::Drill, 0, NOW + 20, 3).to_memo(&key);
        assert_eq!(
            book.receive(&drill, NOW + 21),
            SosVerdict::Accepted { index: 2 }
        );
        assert_eq!(book.alerts[2].state, AlertState::Noted);
    }

    #[test]
    fn guardian_ignores_forged_stale_and_future_messages() {
        let key = [7u8; 32];
        let mut book = book_guarding(&[1; 32], key);
        let untouched = book.clone();

        // A stranger who knows the vault and the format, but not the shared secret.
        let forged = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 1).to_memo(&[0xEE; 32]);
        assert_eq!(book.receive(&forged, NOW), SosVerdict::Forged);
        // The right secret but naming a vault this guardian doesn't hold it for.
        let wrong_vault = msg(&[2; 32], SosReason::VaultWithdrawal, 1, NOW, 1).to_memo(&key);
        assert_eq!(book.receive(&wrong_vault, NOW), SosVerdict::Forged);
        assert_eq!(book.receive("see you at 8", NOW), SosVerdict::NotSos);
        assert_eq!(book.receive(&"x".repeat(64), NOW), SosVerdict::NotSos);

        let old = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 2).to_memo(&key);
        assert_eq!(
            book.receive(&old, NOW + SOS_FRESHNESS_SECS + 1),
            SosVerdict::Stale
        );
        let early = msg(
            &[1; 32],
            SosReason::VaultWithdrawal,
            1,
            NOW + SOS_CLOCK_SLACK_SECS + 1,
            3,
        )
        .to_memo(&key);
        assert_eq!(book.receive(&early, NOW), SosVerdict::FromTheFuture);
        assert_eq!(book.alerts, untouched.alerts, "nothing refused is an alert");
        assert_eq!(book.wards, untouched.wards);
        // The early one is judged again when its time has come; nothing else is.
        assert_eq!(book.judged.len(), 3);
        assert!(matches!(
            book.receive(&early, NOW + SOS_CLOCK_SLACK_SECS + 1),
            SosVerdict::Accepted { .. }
        ));

        // On the edges it is accepted.
        let edge = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 5).to_memo(&key);
        assert!(matches!(
            book.receive(&edge, NOW + SOS_FRESHNESS_SECS),
            SosVerdict::Accepted { .. }
        ));
        let slack = msg(&[1; 32], SosReason::Drill, 0, NOW + SOS_CLOCK_SLACK_SECS, 4).to_memo(&key);
        assert!(matches!(
            book.receive(&slack, NOW),
            SosVerdict::Accepted { .. }
        ));
    }

    #[test]
    fn a_refused_note_is_reported_once_and_the_memory_of_them_is_bounded() {
        let key = [7u8; 32];
        let mut book = book_guarding(&[1; 32], key);
        let forged = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 1).to_memo(&[0xEE; 32]);
        let stale = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 2).to_memo(&key);
        let late = NOW + SOS_FRESHNESS_SECS + 1;
        assert_eq!(book.receive(&forged, late), SosVerdict::Forged);
        assert_eq!(book.receive(&stale, late), SosVerdict::Stale);
        // The same notes on the next look, and the one after, are passed over in silence.
        for _ in 0..3 {
            assert_eq!(book.receive(&forged, late + 60), SosVerdict::JudgedBefore);
            assert_eq!(book.receive(&stale, late + 60), SosVerdict::JudgedBefore);
        }
        assert_eq!(book.judged.len(), 2);
        assert!(book.alerts.is_empty());
        // It survives the book being saved.
        let seed = [5u8; 32];
        let mut reopened = GuardianBook::open(&book.seal(&seed, [1; 32]), &seed).unwrap();
        assert_eq!(reopened, book);
        assert_eq!(reopened.receive(&forged, late), SosVerdict::JudgedBefore);

        // A stranger can send as many as they like: the memory stops at its cap, dropping the
        // oldest, which would only be reported once more if it were still on the network.
        for i in 0..(MAX_JUDGED_NOTES as u64 + 10) {
            let m = SosMessage::new(
                SosReason::Drill,
                &pocket_keypair(&[1; 32]).address(),
                0,
                NOW,
                i.to_le_bytes(),
            );
            assert_eq!(
                book.receive(&m.to_memo(&[0xEE; 32]), late),
                SosVerdict::Forged
            );
        }
        assert_eq!(book.judged.len(), MAX_JUDGED_NOTES);
        assert_eq!(book.receive(&forged, late), SosVerdict::Forged, "forgotten");
        assert!(GuardianBook::open(&book.seal(&seed, [2; 32]), &seed).is_some());

        // Taking in a new owner's pack clears it: a note refused as a stranger's may be theirs.
        let from_robin = msg(&[2; 32], SosReason::VaultWithdrawal, 5, late, 9).to_memo(&[8; 32]);
        assert_eq!(book.receive(&from_robin, late), SosVerdict::Forged);
        assert_eq!(book.receive(&from_robin, late), SosVerdict::JudgedBefore);
        book.add_ward(pack_for(&[2; 32], [8; 32], 5, 1), Some("Robin"), late)
            .unwrap();
        assert!(book.judged.is_empty());
        assert!(matches!(
            book.receive(&from_robin, late),
            SosVerdict::Accepted { .. }
        ));
    }

    #[test]
    fn guardian_book_keeps_wards_apart_and_round_trips() {
        let mut book = GuardianBook::default();
        book.add_ward(pack_for(&[1; 32], [7; 32], 1, 2), None, NOW)
            .unwrap();
        book.add_ward(pack_for(&[2; 32], [8; 32], 5, 1), Some("Robin"), NOW)
            .unwrap();
        assert_eq!(book.wards[0].label, "Sam");
        assert_eq!(book.wards[1].label, "Robin");
        // A second owner can't take a name in use; the same owner's newer pack replaces theirs.
        assert_eq!(
            book.add_ward(pack_for(&[3; 32], [9; 32], 1, 1), Some("robin"), NOW)
                .err(),
            Some(SosError::AlreadyEnrolled)
        );
        book.add_ward(pack_for(&[2; 32], [8; 32], 6, 2), Some("Robin"), NOW + 1)
            .unwrap();
        assert_eq!(book.wards.len(), 2);
        let robin = pocket_keypair(&[2; 32]).address();
        assert!(book.ward(&robin).unwrap().ticket_for(5).is_none());
        assert!(book.ward(&robin).unwrap().ticket_for(7).is_some());

        // Sam's secret doesn't speak for Robin's vault.
        let cross = msg(&[2; 32], SosReason::VaultWithdrawal, 6, NOW, 1).to_memo(&[7; 32]);
        assert_eq!(book.receive(&cross, NOW), SosVerdict::Forged);
        let real = msg(&[2; 32], SosReason::VaultWithdrawal, 6, NOW, 1).to_memo(&[8; 32]);
        assert_eq!(book.receive(&real, NOW), SosVerdict::Accepted { index: 0 });
        assert_eq!(book.alerts[0].owner, robin);
        book.alerts[0].state = AlertState::Cancelled {
            restored: Amount::from_credits(3).unwrap(),
        };

        let seed = [5u8; 32];
        let sealed = book.seal(&seed, [1; 32]);
        assert_eq!(GuardianBook::open(&sealed, &seed), Some(book.clone()));
        assert_eq!(GuardianBook::open(&sealed, &[6u8; 32]), None);
        let mut changed = sealed.clone();
        changed[40] ^= 1;
        assert_eq!(GuardianBook::open(&changed, &seed), None);

        assert_eq!(book.remove_ward("nobody").err(), Some(SosError::NotFound));
        assert_eq!(book.remove_ward("sam").unwrap().label, "Sam");
        // With Sam gone, Sam's messages are a stranger's.
        let sam = msg(&[1; 32], SosReason::VaultWithdrawal, 1, NOW, 2).to_memo(&[7; 32]);
        assert_eq!(book.receive(&sam, NOW), SosVerdict::Forged);
    }

    #[test]
    fn old_alerts_are_dropped_but_never_fresh_ones() {
        let key = [7u8; 32];
        let mut book = book_guarding(&[1; 32], key);
        let owner = pocket_keypair(&[1; 32]).address();
        let total = MAX_OLD_ALERTS as u64 + 40;
        for i in 0..total {
            let m = SosMessage::new(SosReason::Drill, &owner, 0, NOW + i, i.to_le_bytes());
            assert!(matches!(
                book.receive(&m.to_memo(&key), NOW + i),
                SosVerdict::Accepted { .. }
            ));
        }
        // All fresh: all kept, so every one still stops its own replay.
        assert_eq!(book.alerts.len(), total as usize);
        let first = SosMessage::new(SosReason::Drill, &owner, 0, NOW, 0u64.to_le_bytes());
        assert_eq!(
            book.receive(&first.to_memo(&key), NOW + 50),
            SosVerdict::Replayed
        );
        // Much later one more arrives; the old ones shrink to the cap and it is kept.
        let later = NOW + 10 * SOS_FRESHNESS_SECS;
        let m = SosMessage::new(SosReason::Drill, &owner, 0, later, [0xFF; 8]);
        let SosVerdict::Accepted { index } = book.receive(&m.to_memo(&key), later) else {
            panic!("refused");
        };
        assert_eq!(book.alerts[index].message, m);
        assert_eq!(book.alerts.len(), MAX_OLD_ALERTS + 1);
        // A dropped one can't come back: it is refused for its date.
        assert_eq!(book.receive(&first.to_memo(&key), later), SosVerdict::Stale);
    }
}
