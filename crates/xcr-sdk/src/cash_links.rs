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

//! **PIN cash links (`xcrcash1_`):** send XCR by a link in a chat message to someone who has no
//! wallet yet, so that a link-preview bot or anyone who sees the message in transit cannot take
//! the money, optionally protected by a PIN told over a second channel.
//!
//! Nothing here is a new consensus rule. A cash link is built entirely from held payments
//! ([`crate::held_payments_and_drops`]), which the network already has.
//!
//! # How it works
//!
//! 1. **Create.** The sender draws a random 32-byte *link secret* and derives a one-time *claim
//!    seed* from it with Argon2id ([`derive_cash_link_seed`]): the PIN (when there is one) is the
//!    password, the secret is Argon2's secret input and salt source; a seed for an ordinary
//!    account comes out. The sender funds a held payment to that one-time account's address
//!    ([`sign_cash_link_create`]), refundable to the sender after an expiry
//!    ([`CASH_LINK_DEFAULT_EXPIRY_SECS`], 7 days).
//! 2. **Share.** The link is `https://<host>/claim#k=<code>` ([`CashLink::to_url`]) or, for
//!    channels that are not URLs, `xcrcash1_<code>` ([`CashLink::to_text`]). The code holds the
//!    secret, the held payment's id, and hints to show before claiming (sender, amount, expiry,
//!    whether a PIN is needed, the derivation's version and cost). It never holds the PIN. In
//!    the URL form everything is in the fragment, which browsers do not send to the server and
//!    preview bots do not submit anywhere, so the host never sees the secret.
//! 3. **Claim.** The claimer derives the same one-time seed from the secret and the PIN, claims
//!    the held payment into the one-time account ([`sign_cash_link_claim`]), and moves it to
//!    their real wallet with a second held payment that only their real address can claim
//!    ([`sign_cash_link_sweep`]). That second step works whether or not the real wallet is
//!    registered yet: claiming a held payment creates the recipient's Pocket.
//! 4. **Refund.** If nobody claims before the expiry, the network returns the held payment to
//!    the sender by itself at the first epoch seal after the expiry. The sender does nothing.
//!    (The sender's own reclaim transaction still exists for the moment between the expiry and
//!    that seal.) Once refunded, the link is dead.
//!
//! # Why there is no commit-reveal step
//!
//! A claim cannot be redirected by someone who sees it on its way to a node, so the claimer
//! reveals nothing that needs hiding first:
//!
//! - The node pays a held payment's claim only to the address the sender named when creating
//!   it. A claim carries no destination of its own: the claimer (`actor`) must *be* that
//!   address, and the claim is signed by the key that address is the hash of, over
//!   [`crate::held_payment_claim_digest`]`(claim_id, actor)`. An observer can copy the claim
//!   but copying it only pays the same one-time account; changing the actor needs the one-time
//!   key.
//! - The sweep is a held payment created by the one-time account. Its id is
//!   [`crate::held_payment_create_digest`] over sender, recipient, amount, expiry, fee and
//!   salt, and the one-time key signs that id, so its destination cannot be changed either.
//!   The sweep is made with [`CASH_LINK_SWEEP_EXPIRY`] (never), so the one-time key, which
//!   everyone holding the link and PIN can derive, can never take it back.
//!
//! What remains is inherent to any bearer link: whoever knows both the link and the PIN can
//! derive the one-time key and claim first. That includes the sender.
//!
//! # What a PIN does and does not protect
//!
//! The link holds no PIN verifier: nothing in it tells a right PIN from a wrong one, and a wrong
//! PIN simply derives a different, empty account. The only way to test a guess is against the
//! chain. That is weaker than it sounds, and callers must not oversell it:
//!
//! - The held payment's recipient address is public on chain. Someone who has the link can look
//!   that record up **once** and then test guesses offline: one memory-hard derivation and one
//!   key derivation per guess, compared with the address. Without that record they must ask a
//!   node about each guess (submit a claim, or look the guessed address up).
//! - A 4-digit PIN has 10,000 values. A guess is one Argon2id run over
//!   [`CASH_LINK_KDF_MEMORY_KIB`] (64 MiB) with [`CASH_LINK_DEFAULT_KDF_ROUNDS`] passes, about
//!   0.4 s on one desktop core, so every 4-digit PIN can be tried in about an hour on one core,
//!   minutes on a machine with many cores (each guess needs only 64 MiB), and well inside a
//!   7-day expiry. The link's own entropy (its 32-byte secret) cannot help here: whoever is
//!   guessing the PIN already holds the link. Making a guess much dearer would make the honest
//!   claim on a phone unbearably slow. **A short PIN does not stop a determined person who has
//!   the link.**
//! - What a short PIN does stop: link-preview bots and crawlers that open every URL they see,
//!   someone who glances at the message, and a messenger operator's routine automated handling.
//!   None of those will run a targeted search.
//! - For amounts that matter, use a passphrase. PINs may be up to
//!   [`CASH_LINK_MAX_PIN_BYTES`] characters; six random words put the search out of reach.
//! - A link with no PIN is a pure bearer link: whoever has it first has the money. It still
//!   keeps the secret out of HTTP requests, which is what defeats preview bots that only fetch.
//!
//! The hints in a link (sender, amount, expiry) are the sender's word. They cannot be checked
//! offline without also giving away a PIN verifier, so wallets show them as hints and report
//! the amount the node actually paid.

use core::fmt;
use core::hint::black_box;
use xcr_types::ChainDomain;

use xcr_codec::base64url::{b64url_decode, b64url_encode};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::keystore::ZeroizingSeed;

/// Prefix of a cash link's text form. Not to be confused with `xcrclaim1_`, an endorsement
/// proof ([`crate::ENDORSEMENT_PROOF_PREFIX`]): neither parser accepts the other's prefix.
pub const CASH_LINK_PREFIX: &str = "xcrcash1_";

/// Version of the link code and of the seed derivation it names. A link with any other version
/// is refused rather than guessed at. Version 1 (a chain of the old home-made keystore KDF) is
/// retired: its links are refused with [`CashLinkError::RetiredVersion`] and go back to their
/// senders at expiry.
pub const CASH_LINK_VERSION: u8 = 2;

/// Memory of each cash-link Argon2id run, in KiB (64 MiB), fixed by [`CASH_LINK_VERSION`].
pub const CASH_LINK_KDF_MEMORY_KIB: u32 = 64 * 1024;

/// Host used for the URL form when the caller names none.
pub const CASH_LINK_DEFAULT_HOST: &str = "xcr-credits.com";

/// Path of the claim page in the URL form.
pub const CASH_LINK_URL_PATH: &str = "/claim";

/// How long a cash link can be claimed before the sender may take it back: 7 days.
pub const CASH_LINK_DEFAULT_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60;

/// Default number of Argon2id passes (`t`) per derivation: about 0.4 s on a desktop core.
pub const CASH_LINK_DEFAULT_KDF_ROUNDS: u8 = 8;

/// Most passes a link may ask for. A link is untrusted input: without a cap, a hostile link
/// could make a wallet work for a long time before it finds out the link is worthless.
pub const CASH_LINK_MAX_KDF_ROUNDS: u8 = 32;

/// Shortest PIN, in characters.
pub const CASH_LINK_MIN_PIN_CHARS: usize = 4;

/// Longest PIN or passphrase, in bytes.
pub const CASH_LINK_MAX_PIN_BYTES: usize = 128;

/// Expiry of the sweep's held payment: never. Only its recipient (the claimer's real address)
/// can ever take it; the one-time account that made it can never reclaim it.
pub const CASH_LINK_SWEEP_EXPIRY: u64 = u64::MAX;

/// Bytes of a link code before base64url: version, flags, rounds, secret, claim id, sender,
/// amount, expiry, checksum.
const CODE_LEN: usize = 1 + 1 + 1 + 32 + 32 + 32 + 8 + 8 + 4;
const FLAG_PIN_REQUIRED: u8 = 1;

/// Why a cash link, its PIN or its parameters were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CashLinkError {
    /// The text is neither `xcrcash1_…` nor an `https://…/claim#k=…` URL.
    NotACashLink,
    /// The URL carries the code in its query (`?k=`), which is sent to the server. Such a link
    /// has already shown its secret to the host and must not be trusted or claimed as safe.
    SecretInQuery,
    /// The code is not base64url, or not the right length.
    Malformed,
    /// The code was cut short or altered in transit.
    BadChecksum,
    /// The link was made by a newer wallet.
    UnsupportedVersion(u8),
    /// The link was made by an older wallet whose derivation is no longer used.
    RetiredVersion(u8),
    /// The number of derivation rounds is 0 or above [`CASH_LINK_MAX_KDF_ROUNDS`].
    BadKdfRounds(u8),
    /// The link needs a PIN and none was given.
    PinRequired,
    /// The link has no PIN and one was given.
    PinNotExpected,
    /// The PIN is shorter than [`CASH_LINK_MIN_PIN_CHARS`].
    PinTooShort,
    /// The PIN is longer than [`CASH_LINK_MAX_PIN_BYTES`].
    PinTooLong,
    /// The PIN has a character outside printable ASCII.
    PinNotPlainText,
    /// The host for the URL form is not a plain host name.
    BadHost,
    /// The amount is zero, or too large once the sweep's fee is added.
    BadAmount,
    /// The one-time account holds no more than the fee, so there is nothing to sweep.
    NothingToSweep,
}

impl fmt::Display for CashLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotACashLink => f.write_str(
                "That isn't a cash link. Cash links start with xcrcash1_ or look like https://…/claim#k=…",
            ),
            Self::SecretInQuery => f.write_str(
                "This link carries its secret after a ? instead of a #, so the website it names has already seen it. Ask the sender for a new link.",
            ),
            Self::Malformed => f.write_str("That cash link is damaged. Copy the whole link again."),
            Self::BadChecksum => f.write_str(
                "That cash link was cut short or changed on the way. Copy the whole link again.",
            ),
            Self::UnsupportedVersion(v) => write!(
                f,
                "This cash link was made by a newer wallet (link version {v}). Update your wallet to claim it."
            ),
            Self::RetiredVersion(v) => write!(
                f,
                "This cash link was made by an older wallet (link version {v}) whose PIN protection is no longer used. Ask the sender for a new link; an unclaimed link goes back to the sender when it expires."
            ),
            Self::BadKdfRounds(r) => write!(
                f,
                "This cash link asks for {r} derivation rounds; 1 to {CASH_LINK_MAX_KDF_ROUNDS} are allowed."
            ),
            Self::PinRequired => {
                f.write_str("This cash link needs the PIN the sender told you separately.")
            }
            Self::PinNotExpected => {
                f.write_str("This cash link has no PIN. Claim it without one.")
            }
            Self::PinTooShort => write!(
                f,
                "The PIN must be at least {CASH_LINK_MIN_PIN_CHARS} characters."
            ),
            Self::PinTooLong => write!(
                f,
                "The PIN must be at most {CASH_LINK_MAX_PIN_BYTES} characters."
            ),
            Self::PinNotPlainText => f.write_str(
                "The PIN may use only the digits 0-9, unaccented letters, spaces and common punctuation, so that it types the same on every keyboard.",
            ),
            Self::BadHost => f.write_str("The link's host must be a plain host name such as example.com."),
            Self::BadAmount => f.write_str("The amount must be more than zero."),
            Self::NothingToSweep => {
                f.write_str("The link's one-time account holds nothing beyond the network fee.")
            }
        }
    }
}

impl std::error::Error for CashLinkError {}

/// The PIN as it enters the derivation: surrounding whitespace removed, then
/// [`CASH_LINK_MIN_PIN_CHARS`] to [`CASH_LINK_MAX_PIN_BYTES`] printable ASCII characters,
/// compared exactly (upper and lower case differ).
///
/// Only printable ASCII is accepted because the same accented or non-Latin text can be typed
/// as different byte sequences on different devices, and a PIN that derives a different
/// account on the claimer's phone than on the sender's would make the link unclaimable until
/// it expires.
pub fn normalize_cash_link_pin(pin: &str) -> Result<&str, CashLinkError> {
    let pin = pin.trim();
    if !pin.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(CashLinkError::PinNotPlainText);
    }
    if pin.len() < CASH_LINK_MIN_PIN_CHARS {
        return Err(CashLinkError::PinTooShort);
    }
    if pin.len() > CASH_LINK_MAX_PIN_BYTES {
        return Err(CashLinkError::PinTooLong);
    }
    Ok(pin)
}

/// Derives a cash link's one-time claim seed from its secret and optional PIN.
///
/// One Argon2id run (RFC 9106) with [`CASH_LINK_KDF_MEMORY_KIB`] of memory and `kdf_rounds`
/// passes: the password is a PIN-or-none tag and the PIN, the salt is a hash of the link version,
/// the round count and the secret, Argon2's secret input is the link secret itself, and the
/// associated data names this purpose. So the output is unrelated to a wallet keystore's key for
/// the same passphrase, to the same secret under another round count, and to any other
/// derivation in Credits. A link without a PIN and a link with one never derive the same seed.
pub fn derive_cash_link_seed(
    secret: &[u8; 32],
    pin: Option<&str>,
    kdf_rounds: u8,
) -> Result<ZeroizingSeed, CashLinkError> {
    if kdf_rounds == 0 || kdf_rounds > CASH_LINK_MAX_KDF_ROUNDS {
        return Err(CashLinkError::BadKdfRounds(kdf_rounds));
    }
    let pin = pin.map(normalize_cash_link_pin).transpose()?;
    let (pin_tag, pin_bytes) = match pin {
        Some(p) => (1u8, p.as_bytes()),
        None => (0u8, &[][..]),
    };
    let mut password = Vec::with_capacity(1 + pin_bytes.len());
    password.push(pin_tag);
    password.extend_from_slice(pin_bytes);
    let salt = domain_hash(
        "XCR.CASH_LINK.KDF_SALT.V2",
        &[&[CASH_LINK_VERSION], &[kdf_rounds], secret],
    )
    .0;
    let mut state = [0u8; 32];
    let run = xcr_crypto::argon2(
        xcr_crypto::Argon2Variant::Id,
        xcr_crypto::Argon2Params {
            m_kib: CASH_LINK_KDF_MEMORY_KIB,
            t: u32::from(kdf_rounds),
            p: 1,
        },
        &password,
        &salt,
        secret,
        b"XCR.CASH_LINK.ARGON2ID.V2",
        &mut state,
    );
    password.fill(0);
    black_box(&mut password);
    run.map_err(|_| CashLinkError::BadKdfRounds(kdf_rounds))?;
    let seed = domain_hash("XCR.CASH_LINK.CLAIM_SEED.V2", &[&state]).0;
    state.fill(0);
    black_box(&state);
    Ok(ZeroizingSeed::new(seed))
}

/// The address of the one-time account a claim seed controls.
pub fn cash_link_address(claim_seed: &ZeroizingSeed) -> Address {
    crate::pocket_keypair(claim_seed.as_bytes()).address()
}

/// Everything a cash link carries. `secret` is the only secret; the rest are the held payment's
/// id and the sender's hints.
#[derive(Clone, PartialEq, Eq)]
pub struct CashLink {
    /// The random link secret. Together with the PIN it derives the one-time account's key.
    pub secret: [u8; 32],
    /// Id of the held payment that funds the link.
    pub claim_id: Hash32,
    /// Hint: who sent it. Also lets a wallet see whether the sender has taken it back.
    pub sender: Address,
    /// Hint: the amount held. The claimer receives this less one network fee for the sweep.
    pub amount: Amount,
    /// Hint: when the sender may take it back (Unix seconds).
    pub expiry_unix: u64,
    /// Whether the seed derivation takes a PIN.
    pub pin_required: bool,
    /// Passes of the keystore function per derivation.
    pub kdf_rounds: u8,
}

impl fmt::Debug for CashLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CashLink")
            .field("secret", &"<hidden>")
            .field("claim_id", &self.claim_id)
            .field("sender", &self.sender)
            .field("amount", &self.amount)
            .field("expiry_unix", &self.expiry_unix)
            .field("pin_required", &self.pin_required)
            .field("kdf_rounds", &self.kdf_rounds)
            .finish()
    }
}

impl CashLink {
    fn code(&self) -> String {
        let mut raw = Vec::with_capacity(CODE_LEN);
        raw.push(CASH_LINK_VERSION);
        raw.push(if self.pin_required {
            FLAG_PIN_REQUIRED
        } else {
            0
        });
        raw.push(self.kdf_rounds);
        raw.extend_from_slice(&self.secret);
        raw.extend_from_slice(self.claim_id.as_bytes());
        raw.extend_from_slice(self.sender.as_bytes());
        raw.extend_from_slice(&self.amount.bits().to_le_bytes());
        raw.extend_from_slice(&self.expiry_unix.to_le_bytes());
        let sum = checksum(&raw);
        raw.extend_from_slice(&sum);
        let text = b64url_encode(&raw);
        raw.fill(0);
        black_box(&raw);
        text
    }

    /// The text form, `xcrcash1_<code>`, for channels that do not carry URLs.
    pub fn to_text(&self) -> String {
        format!("{CASH_LINK_PREFIX}{}", self.code())
    }

    /// The URL form, `https://<host>/claim#k=<code>`. The code is in the fragment, which is
    /// never part of an HTTP request. `host` is a host name with an optional port and nothing
    /// else.
    pub fn to_url(&self, host: &str) -> Result<String, CashLinkError> {
        let host = host.trim();
        let plain = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            && host
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric());
        if !plain {
            return Err(CashLinkError::BadHost);
        }
        Ok(format!(
            "https://{host}{CASH_LINK_URL_PATH}#k={}",
            self.code()
        ))
    }

    /// Reads either form of a cash link. Surrounding whitespace, and line breaks a messenger
    /// put inside the code, are ignored.
    pub fn parse(text: &str) -> Result<Self, CashLinkError> {
        let text = text.trim();
        let code = if let Some(code) = text.strip_prefix(CASH_LINK_PREFIX) {
            code
        } else if text.starts_with("https://") {
            let (before, fragment) = text.split_once('#').unwrap_or((text, ""));
            let from_fragment = fragment.split('&').find_map(|p| p.strip_prefix("k="));
            match from_fragment {
                Some(code) => code.strip_prefix(CASH_LINK_PREFIX).unwrap_or(code),
                None => {
                    let in_query = before
                        .split_once('?')
                        .is_some_and(|(_, q)| q.split('&').any(|p| p.starts_with("k=")));
                    return Err(if in_query {
                        CashLinkError::SecretInQuery
                    } else {
                        CashLinkError::NotACashLink
                    });
                }
            }
        } else {
            return Err(CashLinkError::NotACashLink);
        };
        let mut raw = b64url_decode(code).ok_or(CashLinkError::Malformed)?;
        let parsed = Self::from_code_bytes(&raw);
        raw.fill(0);
        black_box(&raw);
        parsed
    }

    fn from_code_bytes(raw: &[u8]) -> Result<Self, CashLinkError> {
        // The version comes first so that a longer, newer code is reported as newer, not damaged.
        match raw.first() {
            Some(&CASH_LINK_VERSION) => {}
            Some(&v) if v < CASH_LINK_VERSION && raw.len() == CODE_LEN => {
                return Err(CashLinkError::RetiredVersion(v));
            }
            Some(&v) if raw.len() >= CODE_LEN => return Err(CashLinkError::UnsupportedVersion(v)),
            _ => return Err(CashLinkError::Malformed),
        }
        if raw.len() != CODE_LEN {
            return Err(CashLinkError::Malformed);
        }
        let (body, sum) = raw.split_at(CODE_LEN - 4);
        if checksum(body) != sum {
            return Err(CashLinkError::BadChecksum);
        }
        let flags = body[1];
        if flags & !FLAG_PIN_REQUIRED != 0 {
            return Err(CashLinkError::Malformed);
        }
        let kdf_rounds = body[2];
        if kdf_rounds == 0 || kdf_rounds > CASH_LINK_MAX_KDF_ROUNDS {
            return Err(CashLinkError::BadKdfRounds(kdf_rounds));
        }
        let arr32 = |at: usize| -> [u8; 32] { body[at..at + 32].try_into().expect("32 bytes") };
        let u64_at = |at: usize| u64::from_le_bytes(body[at..at + 8].try_into().expect("8 bytes"));
        let amount = Amount::from_bits(u64_at(99));
        if amount.is_zero() {
            return Err(CashLinkError::Malformed);
        }
        Ok(Self {
            secret: arr32(3),
            claim_id: Hash32::from_bytes(arr32(35)),
            sender: Address::from_bytes(arr32(67)),
            amount,
            expiry_unix: u64_at(107),
            pin_required: flags & FLAG_PIN_REQUIRED != 0,
            kdf_rounds,
        })
    }

    /// The one-time claim seed for this link and `pin`. Refuses a missing PIN on a link that
    /// needs one, and a PIN on a link that has none, instead of deriving an account that can
    /// only be empty. A wrong PIN is not an error here: it cannot be told from a right one
    /// without the chain.
    pub fn claim_seed(&self, pin: Option<&str>) -> Result<ZeroizingSeed, CashLinkError> {
        match (self.pin_required, pin) {
            (true, None) => return Err(CashLinkError::PinRequired),
            (false, Some(_)) => return Err(CashLinkError::PinNotExpected),
            _ => {}
        }
        derive_cash_link_seed(&self.secret, pin, self.kdf_rounds)
    }

    /// What the claimer ends up with if the amount hint is true: the amount held less `fee`
    /// for the sweep. `None` when the hint does not cover the fee.
    pub fn net_amount(&self, fee: Amount) -> Option<Amount> {
        self.amount.checked_sub(fee).filter(|a| !a.is_zero())
    }
}

fn checksum(body: &[u8]) -> [u8; 4] {
    let h = domain_hash("XCR.CASH_LINK.CHECKSUM.V1", &[body]).0;
    [h[0], h[1], h[2], h[3]]
}

/// A cash link and the signed held payment that funds it, ready to send to a node as a
/// `CreateHeldPayment` request.
#[derive(Clone, Debug)]
pub struct SignedCashLink {
    /// The link to give to the recipient.
    pub link: CashLink,
    /// The one-time account the held payment is for.
    pub one_time_address: Address,
    pub sender_pubkey: PublicKey,
    /// Fee of the held payment itself.
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig65: Vec<u8>,
}

/// Builds a cash link worth `gift_amount` to its claimer and signs the held payment that funds
/// it from the wallet of `sender_seed`.
///
/// The held payment is for `gift_amount + fee`: the extra fee is what the claimer's sweep will
/// cost, so the claimer receives the round amount the sender chose. With the held payment's own
/// fee, the sender pays `gift_amount + 2 * fee`.
///
/// `link_secret` must be 32 fresh random bytes and `salt` 16 more, drawn independently. The salt
/// must never be put in the link or derived from the secret: with the salt, the link's own
/// fields would let anyone test a PIN guess offline against the held payment's id.
#[allow(clippy::too_many_arguments)]
pub fn sign_cash_link_create(
    chain: &ChainDomain,
    sender_seed: &[u8; 32],
    link_secret: [u8; 32],
    pin: Option<&str>,
    gift_amount: Amount,
    expiry_unix: u64,
    fee: Amount,
    salt: [u8; 16],
    kdf_rounds: u8,
) -> Result<SignedCashLink, CashLinkError> {
    if gift_amount.is_zero() {
        return Err(CashLinkError::BadAmount);
    }
    let held = gift_amount
        .checked_add(fee)
        .ok_or(CashLinkError::BadAmount)?;
    let claim_seed = derive_cash_link_seed(&link_secret, pin, kdf_rounds)?;
    let one_time_address = cash_link_address(&claim_seed);
    let (sender, sender_pubkey, claim_id, sig65) = crate::sign_held_payment_create(
        chain,
        sender_seed,
        &one_time_address,
        held,
        expiry_unix,
        fee,
        salt,
    )
    .map_err(|_| CashLinkError::BadAmount)?;
    Ok(SignedCashLink {
        link: CashLink {
            secret: link_secret,
            claim_id,
            sender,
            amount: held,
            expiry_unix,
            pin_required: pin.is_some(),
            kdf_rounds,
        },
        one_time_address,
        sender_pubkey,
        fee,
        salt,
        sig65,
    })
}

/// The one-time account's signed claim of a link's held payment: the fields of a
/// `ClaimOrReclaimHeldPayment` request.
#[derive(Clone, Debug)]
pub struct SignedCashLinkClaim {
    pub claim_id: Hash32,
    /// The one-time account: the only address the node will pay this claim to.
    pub actor: Address,
    pub actor_pubkey: PublicKey,
    pub sig65: Vec<u8>,
}

/// Signs the claim of a link's held payment with the one-time key.
pub fn sign_cash_link_claim(
    chain: &ChainDomain,
    claim_seed: &ZeroizingSeed,
    claim_id: &Hash32,
) -> SignedCashLinkClaim {
    let (actor, actor_pubkey, _, sig65) =
        crate::sign_held_payment_claim(chain, claim_seed.as_bytes(), claim_id);
    SignedCashLinkClaim {
        claim_id: *claim_id,
        actor,
        actor_pubkey,
        sig65,
    }
}

/// The one-time account's signed payment of everything it holds to the claimer's real address:
/// the fields of a `CreateHeldPayment` request, which `destination` then claims.
#[derive(Clone, Debug)]
pub struct SignedCashLinkSweep {
    /// Id of the sweep's held payment: what `destination` claims.
    pub sweep_id: Hash32,
    pub one_time_address: Address,
    pub one_time_pubkey: PublicKey,
    pub destination: Address,
    /// What `destination` receives: the one-time account's balance less `fee`.
    pub amount: Amount,
    pub expiry_unix: u64,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig65: Vec<u8>,
}

/// Signs the sweep of the one-time account's whole `balance` to `destination`.
///
/// The salt is derived from the one-time seed and the destination, so signing the same sweep
/// twice gives the same id and sending it twice moves the money once.
pub fn sign_cash_link_sweep(
    chain: &ChainDomain,
    claim_seed: &ZeroizingSeed,
    destination: &Address,
    balance: Amount,
    fee: Amount,
) -> Result<SignedCashLinkSweep, CashLinkError> {
    let amount = balance
        .checked_sub(fee)
        .filter(|a| !a.is_zero())
        .ok_or(CashLinkError::NothingToSweep)?;
    let salt_hash = domain_hash(
        "XCR.CASH_LINK.SWEEP_SALT.V1",
        &[claim_seed.as_bytes(), destination.as_bytes()],
    )
    .0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_hash[..16]);
    let (one_time_address, one_time_pubkey, sweep_id, sig65) = crate::sign_held_payment_create(
        chain,
        claim_seed.as_bytes(),
        destination,
        amount,
        CASH_LINK_SWEEP_EXPIRY,
        fee,
        salt,
    )
    .map_err(|_| CashLinkError::NothingToSweep)?;
    Ok(SignedCashLinkSweep {
        sweep_id,
        one_time_address,
        one_time_pubkey,
        destination: *destination,
        amount,
        expiry_unix: CASH_LINK_SWEEP_EXPIRY,
        fee,
        salt,
        sig65,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::hex_encode;
    use crate::{
        EndorsementProof, held_payment_claim_digest, held_payment_create_digest,
        verify_gift_or_burn_sig,
    };

    const FEE: Amount = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    /// One round keeps the tests quick; the round count's own effect is tested separately.
    const ROUNDS: u8 = 1;

    fn sample(pin: Option<&str>) -> SignedCashLink {
        sign_cash_link_create(
            &crate::TEST_CHAIN,
            &[0x11; 32],
            [0x22; 32],
            pin,
            Amount::from_credits(5).unwrap(),
            1_900_000_000,
            FEE,
            [0x33; 16],
            ROUNDS,
        )
        .unwrap()
    }

    #[test]
    fn text_and_url_forms_round_trip() {
        for pin in [None, Some("4821")] {
            let link = sample(pin).link;
            let text = link.to_text();
            assert!(text.starts_with("xcrcash1_"));
            assert_eq!(CashLink::parse(&text).unwrap(), link);
            let url = link.to_url(CASH_LINK_DEFAULT_HOST).unwrap();
            assert!(url.starts_with("https://xcr-credits.com/claim#k="));
            assert_eq!(CashLink::parse(&url).unwrap(), link);
            assert_eq!(link.pin_required, pin.is_some());
        }
        let link = sample(None).link;
        // A messenger may wrap the code or pad the message with spaces.
        let text = link.to_text();
        let (a, b) = text.split_at(40);
        assert_eq!(CashLink::parse(&format!("  {a}\n{b}\n")).unwrap(), link);
        // Other hosts, ports and extra fragment fields are fine: the host is never contacted.
        let url = link.to_url("localhost:8080").unwrap();
        assert_eq!(CashLink::parse(&url).unwrap(), link);
        let extra = url.replace("#k=", "#lang=en&k=");
        assert_eq!(CashLink::parse(&extra).unwrap(), link);
        let with_query = url.replace("/claim#", "/claim?utm=1#");
        assert_eq!(CashLink::parse(&with_query).unwrap(), link);
    }

    #[test]
    fn url_keeps_the_whole_code_in_the_fragment() {
        let link = sample(Some("4821")).link;
        let url = link.to_url("pay.example.org").unwrap();
        let (sent_to_server, fragment) = url.split_once('#').unwrap();
        assert_eq!(sent_to_server, "https://pay.example.org/claim");
        assert_eq!(fragment, format!("k={}", link.code()));
        for bad in [
            "",
            "a/b",
            "a b",
            "user@host",
            "host#x",
            "host?x",
            "-host",
            ".host",
        ] {
            assert_eq!(link.to_url(bad), Err(CashLinkError::BadHost), "{bad}");
        }
    }

    #[test]
    fn link_never_carries_the_pin_or_a_way_to_check_it() {
        // Same secret, different PINs: the links differ only where the chain record differs
        // (the claim id, which hashes the one-time address with a salt that is not in the
        // link). Nothing else in the code depends on the PIN.
        let a = sample(Some("4821")).link;
        let b = sample(Some("9999")).link;
        assert_eq!(a.secret, b.secret);
        assert_ne!(a.claim_id, b.claim_id);
        assert_eq!(
            CashLink {
                claim_id: b.claim_id,
                ..a.clone()
            },
            b
        );
        // Deriving with a wrong PIN succeeds and gives some other account: no error, no signal.
        let right = a.claim_seed(Some("4821")).unwrap();
        let wrong = a.claim_seed(Some("4822")).unwrap();
        assert_ne!(cash_link_address(&right), cash_link_address(&wrong));
        // The claim id cannot be recomputed from the link's fields plus a PIN guess without
        // the salt: with the real salt it matches, and the salt is not in the link.
        let signed = sample(Some("4821"));
        let recompute = |seed: &ZeroizingSeed, salt: &[u8; 16]| {
            held_payment_create_digest(
                &crate::TEST_CHAIN,
                &a.sender,
                &cash_link_address(seed),
                a.amount,
                a.expiry_unix,
                FEE,
                salt,
            )
        };
        assert_eq!(recompute(&right, &signed.salt), a.claim_id);
        assert_ne!(recompute(&wrong, &signed.salt), a.claim_id);
        let code = b64url_decode(&a.code()).unwrap();
        assert!(!code.windows(16).any(|w| w == signed.salt));
        assert!(!code.windows(4).any(|w| w == b"4821"));
    }

    #[test]
    fn pin_presence_is_enforced_before_deriving() {
        let with = sample(Some("4821")).link;
        let without = sample(None).link;
        assert_eq!(
            with.claim_seed(None).err(),
            Some(CashLinkError::PinRequired)
        );
        assert_eq!(
            without.claim_seed(Some("4821")).err(),
            Some(CashLinkError::PinNotExpected)
        );
        // No PIN and a PIN never share an account, even for the same secret.
        assert_ne!(
            cash_link_address(&without.claim_seed(None).unwrap()),
            cash_link_address(&with.claim_seed(Some("4821")).unwrap())
        );
    }

    #[test]
    fn pin_rules() {
        assert_eq!(normalize_cash_link_pin(" 4821\n"), Ok("4821"));
        assert_eq!(
            normalize_cash_link_pin("correct horse battery staple"),
            Ok("correct horse battery staple")
        );
        assert_eq!(
            normalize_cash_link_pin("123"),
            Err(CashLinkError::PinTooShort)
        );
        assert_eq!(
            normalize_cash_link_pin("    "),
            Err(CashLinkError::PinTooShort)
        );
        assert_eq!(
            normalize_cash_link_pin(&"x".repeat(CASH_LINK_MAX_PIN_BYTES + 1)),
            Err(CashLinkError::PinTooLong)
        );
        assert!(normalize_cash_link_pin(&"x".repeat(CASH_LINK_MAX_PIN_BYTES)).is_ok());
        for bad in ["48\u{0661}1", "caf\u{00e9}s", "12\t34", "12\u{0}34"] {
            assert_eq!(
                normalize_cash_link_pin(bad),
                Err(CashLinkError::PinNotPlainText),
                "{bad:?}"
            );
        }
        // Whitespace around a PIN is not part of it; case is.
        let s = [7u8; 32];
        let seed = |p| {
            *derive_cash_link_seed(&s, Some(p), ROUNDS)
                .unwrap()
                .as_bytes()
        };
        assert_eq!(seed("abcd"), seed("  abcd "));
        assert_ne!(seed("abcd"), seed("ABCD"));
        assert_ne!(seed("ab cd"), seed("abcd"));
    }

    #[test]
    fn derivation_is_deterministic_and_domain_separated() {
        let secret = [0x5a; 32];
        let seed =
            |s: &[u8; 32], pin, rounds| *derive_cash_link_seed(s, pin, rounds).unwrap().as_bytes();
        let base = seed(&secret, Some("4821"), 1);
        assert_eq!(base, seed(&secret, Some("4821"), 1));
        // Every input changes the seed: the secret, the PIN, PIN or none, and the round count.
        let mut other = secret;
        other[31] ^= 1;
        assert_ne!(base, seed(&other, Some("4821"), 1));
        assert_ne!(base, seed(&secret, Some("4820"), 1));
        assert_ne!(base, seed(&secret, None, 1));
        assert_ne!(base, seed(&secret, Some("4821"), 2));
        // Not the wallet keystore's key for the same passphrase, nor plain Argon2id of the PIN.
        for salt in [[0u8; 16], [0x5a; 16]] {
            let p = xcr_crypto::Argon2Params {
                m_kib: CASH_LINK_KDF_MEMORY_KIB,
                t: 1,
                p: 1,
            };
            assert_ne!(
                base,
                crate::keystore::derive_keystore_key("4821", &salt, p).unwrap()
            );
            assert_ne!(base, xcr_crypto::argon2id::<32>(p, b"4821", &salt).unwrap());
        }

        // The one-time seed is not usable as the secret's own account either.
        assert_ne!(
            cash_link_address(&ZeroizingSeed::new(base)),
            crate::pocket_keypair(&secret).address()
        );
        assert_eq!(
            derive_cash_link_seed(&secret, None, 0).err(),
            Some(CashLinkError::BadKdfRounds(0))
        );
        assert_eq!(
            derive_cash_link_seed(&secret, None, CASH_LINK_MAX_KDF_ROUNDS + 1).err(),
            Some(CashLinkError::BadKdfRounds(CASH_LINK_MAX_KDF_ROUNDS + 1))
        );
    }

    #[test]
    fn default_rounds_derive_and_differ_from_fewer() {
        let secret = [0x77; 32];
        let full =
            derive_cash_link_seed(&secret, Some("4821"), CASH_LINK_DEFAULT_KDF_ROUNDS).unwrap();
        let fewer =
            derive_cash_link_seed(&secret, Some("4821"), CASH_LINK_DEFAULT_KDF_ROUNDS - 1).unwrap();
        assert_ne!(full.as_bytes(), fewer.as_bytes());
    }

    #[test]
    fn malformed_links_are_refused() {
        let link = sample(Some("4821")).link;
        let text = link.to_text();
        let code = link.code();
        let not = Err(CashLinkError::NotACashLink);
        assert_eq!(CashLink::parse(""), not);
        assert_eq!(CashLink::parse("hello"), not);
        assert_eq!(CashLink::parse(&code), not);
        assert_eq!(CashLink::parse(&format!("xcrclaim1_{code}")), not);
        assert_eq!(CashLink::parse(&format!("xcrdrop1_{code}")), not);
        assert_eq!(CashLink::parse(&format!("XCRCLAIM2_{code}")), not);
        assert_eq!(CashLink::parse("https://xcr-credits.com/claim"), not);
        assert_eq!(CashLink::parse("https://xcr-credits.com/claim#x=1"), not);
        // Plain http, and a secret that was put where the server sees it.
        assert_eq!(
            CashLink::parse(&format!("http://xcr-credits.com/claim#k={code}")),
            not
        );
        assert_eq!(
            CashLink::parse(&format!("https://xcr-credits.com/claim?k={code}")),
            Err(CashLinkError::SecretInQuery)
        );
        let bad = Err(CashLinkError::Malformed);
        assert_eq!(CashLink::parse("xcrcash1_"), bad);
        assert_eq!(CashLink::parse("xcrcash1_!!!"), bad);
        assert_eq!(CashLink::parse(&format!("{text}AAAA")), bad);
        assert_eq!(CashLink::parse(&text[..text.len() - 4]), bad);
        assert_eq!(CashLink::parse("https://xcr-credits.com/claim#k="), bad);

        // Any single changed character is caught by the checksum (or an earlier check).
        let mut chars: Vec<char> = text.chars().collect();
        for at in [12, 40, 90, 140, chars.len() - 1] {
            let keep = chars[at];
            chars[at] = if keep == 'A' { 'B' } else { 'A' };
            let changed: String = chars.iter().collect();
            assert!(CashLink::parse(&changed).is_err(), "position {at}");
            chars[at] = keep;
        }

        // Fields a correct checksum does not excuse.
        let recode = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut raw = b64url_decode(&code).unwrap();
            raw.truncate(CODE_LEN - 4);
            edit(&mut raw);
            let sum = checksum(&raw);
            raw.extend_from_slice(&sum);
            CashLink::parse(&format!("{CASH_LINK_PREFIX}{}", b64url_encode(&raw)))
        };
        assert_eq!(recode(&|_| {}), Ok(link.clone()));
        assert_eq!(
            recode(&|r| r[0] = 3),
            Err(CashLinkError::UnsupportedVersion(3))
        );
        // A version 1 link (old home-made KDF chain) is retired, not guessed at.
        assert_eq!(recode(&|r| r[0] = 1), Err(CashLinkError::RetiredVersion(1)));
        assert_eq!(recode(&|r| r[1] = 2), bad);
        assert_eq!(recode(&|r| r[2] = 0), Err(CashLinkError::BadKdfRounds(0)));
        assert_eq!(
            recode(&|r| r[2] = CASH_LINK_MAX_KDF_ROUNDS + 1),
            Err(CashLinkError::BadKdfRounds(CASH_LINK_MAX_KDF_ROUNDS + 1))
        );
        assert_eq!(recode(&|r| r[99..107].fill(0)), bad);
        assert_eq!(recode(&|r| r.push(0)), bad);
    }

    #[test]
    fn endorsement_proofs_and_cash_links_do_not_parse_as_each_other() {
        let link = sample(None).link;
        assert!(EndorsementProof::parse(&link.to_text()).is_err());
        assert!(EndorsementProof::parse(&link.to_url("xcr-credits.com").unwrap()).is_err());
        let proof = format!(
            "{}{}{}{}",
            crate::ENDORSEMENT_PROOF_PREFIX,
            "ab".repeat(32),
            "cd".repeat(16),
            hex_encode(b"audited")
        );
        assert!(EndorsementProof::parse(&proof).is_ok());
        assert_eq!(CashLink::parse(&proof), Err(CashLinkError::NotACashLink));
        assert!(crate::decode_drop_uri(&link.to_text()).is_none());
    }

    #[test]
    fn create_funds_the_one_time_account_with_the_sweep_fee_on_top() {
        let gift = Amount::from_credits(5).unwrap();
        let signed = sample(Some("4821"));
        let link = &signed.link;
        assert_eq!(link.amount, gift.checked_add(FEE).unwrap());
        assert_eq!(link.net_amount(FEE), Some(gift));
        assert_eq!(link.sender, crate::pocket_keypair(&[0x11; 32]).address());
        let seed = link.claim_seed(Some("4821")).unwrap();
        assert_eq!(signed.one_time_address, cash_link_address(&seed));
        // Exactly what a node checks for CreateHeldPayment.
        assert_eq!(
            link.claim_id,
            held_payment_create_digest(
                &crate::TEST_CHAIN,
                &link.sender,
                &signed.one_time_address,
                link.amount,
                link.expiry_unix,
                signed.fee,
                &signed.salt
            )
        );
        assert!(verify_gift_or_burn_sig(
            &signed.sender_pubkey,
            &link.sender,
            &link.claim_id,
            &signed.sig65
        ));
        assert_eq!(
            sign_cash_link_create(
                &crate::TEST_CHAIN,
                &[0x11; 32],
                [0x22; 32],
                None,
                Amount::ZERO,
                1,
                FEE,
                [0; 16],
                ROUNDS
            )
            .err(),
            Some(CashLinkError::BadAmount)
        );
        assert_eq!(
            sign_cash_link_create(
                &crate::TEST_CHAIN,
                &[0x11; 32],
                [0x22; 32],
                Some("12"),
                gift,
                1,
                FEE,
                [0; 16],
                ROUNDS
            )
            .err(),
            Some(CashLinkError::PinTooShort)
        );
        assert!(!format!("{signed:?}").contains(&hex_encode(&[0x22; 32])));
    }

    #[test]
    fn claim_is_bound_to_the_one_time_account() {
        let signed = sample(Some("4821"));
        let seed = signed.link.claim_seed(Some("4821")).unwrap();
        let claim = sign_cash_link_claim(&crate::TEST_CHAIN, &seed, &signed.link.claim_id);
        assert_eq!(claim.actor, signed.one_time_address);
        let digest = held_payment_claim_digest(&crate::TEST_CHAIN, &claim.claim_id, &claim.actor);
        assert!(verify_gift_or_burn_sig(
            &claim.actor_pubkey,
            &claim.actor,
            &digest,
            &claim.sig65
        ));
        // Someone who copies the claim cannot name themselves: the node checks the signature
        // over a digest that includes the actor, under the key the actor address hashes.
        let thief = crate::pocket_keypair(&[0x99; 32]);
        let thief_digest =
            held_payment_claim_digest(&crate::TEST_CHAIN, &claim.claim_id, &thief.address());
        assert!(!verify_gift_or_burn_sig(
            &claim.actor_pubkey,
            &thief.address(),
            &thief_digest,
            &claim.sig65
        ));
        assert!(!verify_gift_or_burn_sig(
            &thief.public_key(),
            &thief.address(),
            &thief_digest,
            &claim.sig65
        ));
        // A wrong PIN signs as some other account, which the node will not pay.
        let wrong = signed.link.claim_seed(Some("0000")).unwrap();
        assert_ne!(
            sign_cash_link_claim(&crate::TEST_CHAIN, &wrong, &signed.link.claim_id).actor,
            signed.one_time_address
        );
    }

    #[test]
    fn sweep_pays_everything_less_the_fee_to_one_destination_forever() {
        let signed = sample(None);
        let seed = signed.link.claim_seed(None).unwrap();
        let dest = crate::pocket_keypair(&[0x44; 32]).address();
        let sweep = sign_cash_link_sweep(&crate::TEST_CHAIN, &seed, &dest, signed.link.amount, FEE)
            .unwrap();
        assert_eq!(sweep.amount, Amount::from_credits(5).unwrap());
        assert_eq!(sweep.one_time_address, signed.one_time_address);
        assert_eq!(sweep.expiry_unix, u64::MAX);
        assert_eq!(
            sweep.sweep_id,
            held_payment_create_digest(
                &crate::TEST_CHAIN,
                &sweep.one_time_address,
                &dest,
                sweep.amount,
                u64::MAX,
                FEE,
                &sweep.salt
            )
        );
        assert!(verify_gift_or_burn_sig(
            &sweep.one_time_pubkey,
            &sweep.one_time_address,
            &sweep.sweep_id,
            &sweep.sig65
        ));
        // Signing again gives the same id; another destination gives another id, so a sweep
        // cannot be re-pointed without the one-time key signing afresh.
        let again = sign_cash_link_sweep(&crate::TEST_CHAIN, &seed, &dest, signed.link.amount, FEE)
            .unwrap();
        assert_eq!(again.sweep_id, sweep.sweep_id);
        let other = crate::pocket_keypair(&[0x45; 32]).address();
        let elsewhere =
            sign_cash_link_sweep(&crate::TEST_CHAIN, &seed, &other, signed.link.amount, FEE)
                .unwrap();
        assert_ne!(elsewhere.sweep_id, sweep.sweep_id);
        assert!(!verify_gift_or_burn_sig(
            &sweep.one_time_pubkey,
            &sweep.one_time_address,
            &elsewhere.sweep_id,
            &sweep.sig65
        ));
        for too_little in [Amount::ZERO, FEE] {
            assert_eq!(
                sign_cash_link_sweep(&crate::TEST_CHAIN, &seed, &dest, too_little, FEE).err(),
                Some(CashLinkError::NothingToSweep)
            );
        }
    }
}
