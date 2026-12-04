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

//! **Estate seal: an inheritance kit split into `K-of-N` guardian cards.**
//!
//! A Legacy Split plan pays out an owner's public balances by itself once the plan finalizes on
//! chain. The owner's *shielded pool* notes need one more thing: the restricted legacy sweep key
//! (`xcrlegacy1_`), which somebody has to hold. That key cannot spend, but it contains the
//! owner's full viewing key, so whoever holds it whole can read every shielded note the owner
//! receives and see when each is spent, for as long as the owner lives.
//!
//! This module seals that key, with the owner's account address and an optional letter to the
//! heirs, into an [`EstateKit`], and splits the kit into `N` [`EstateCard`]s (`xcrestate1_`) so
//! that any `K` of them open it and fewer than `K` open nothing:
//!
//! - The kit is encrypted with ChaCha20-Poly1305 under a fresh random 256-bit key used once.
//! - That key is split with the existing Shamir implementation ([`split_secret_shamir`]).
//! - Every card carries its own share of the key and the same ciphertext.
//!
//! **What one card reveals:** that it is card `i` of `N` with threshold `K`, a format version,
//! and an estate id. The estate id is a hash of the ciphertext, so it is the same on all cards
//! of one split and unrelated to the owner's address, keys or balances. The ciphertext has a
//! fixed length (the letter is padded), so a card does not even show whether a letter is
//! enclosed. A card holds no address, no balance and no usable key.
//!
//! **Integrity without weakening the threshold.** Cards from different estates, a card repeated,
//! or too few cards are refused by comparing what the cards say about themselves. A card damaged
//! in copying fails its own checksum, which covers only the card's public bytes. Cards that pass
//! all of that and still do not hold shares of the right key (a forged card) are caught by the
//! Poly1305 tag: opening fails rather than returning a wrong key. The tag is a function of the
//! random 256-bit key, which is uniformly distributed given fewer than `K` shares, so it helps a
//! holder of fewer than `K` cards no more than the ciphertext does: testing a guess costs one
//! trial per candidate key, out of `2^256`. No hash of the kit itself is ever put on a card.
//!
//! **What the seal does not do.** It cannot make the kit unreadable to `K` guardians who combine
//! their cards while the owner is alive: they then hold the legacy sweep key and can view (never
//! spend) the owner's shielded notes. The chain refuses a sweep until the plan has finalized.

use core::fmt;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::domain_hash;
use xcr_types::Address;

use crate::hex::hex_encode;
use crate::shamir::{ShamirError, ShamirShare, combine_secret_shamir, split_secret_shamir};
use crate::text_parts::{
    PART_PREFIX, PartCollector, PartProgress, QR_PART_CHARS, b64url_decode, b64url_encode,
    parse_part, split_into_parts,
};

/// Text prefix of one estate guardian card.
pub const ESTATE_CARD_PREFIX: &str = "xcrestate1_";

/// Card format written by this build.
pub const ESTATE_CARD_VERSION: u8 = 1;

/// Longest letter to the heirs, in UTF-8 bytes. The letter is padded to a fixed block so every
/// card of every estate has the same length whether or not a letter is enclosed.
pub const MAX_ESTATE_LETTER_BYTES: usize = LETTER_BLOCK_BYTES - 2;

/// Longest legacy sweep key a kit carries, in bytes (today's key is 3,712 bytes).
pub const MAX_ESTATE_KEY_BYTES: usize = 8_192;

const LETTER_BLOCK_BYTES: usize = 512;
const KIT_VERSION: u8 = 1;
/// `version ‖ threshold ‖ total ‖ index ‖ estate id (8) ‖ share (32) ‖ nonce (12) ‖ length (2)`.
const CARD_HEADER_BYTES: usize = 4 + 8 + 32 + 12 + 2;
/// Poly1305 tag and card checksum.
const CARD_TRAILER_BYTES: usize = 16 + 4;
/// `version ‖ owner (32) ‖ key length (2)`, before the key and the letter block.
const KIT_HEADER_BYTES: usize = 1 + 32 + 2;

/// Why cards could not be made, read or combined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EstateSealError {
    /// `2 <= threshold <= total <= 16` does not hold.
    InvalidParameters,
    /// The letter to the heirs is longer than [`MAX_ESTATE_LETTER_BYTES`].
    LetterTooLong { max: usize, got: usize },
    /// The legacy sweep key is empty or longer than [`MAX_ESTATE_KEY_BYTES`].
    InvalidLegacyKey,
    /// The text does not start with [`ESTATE_CARD_PREFIX`].
    NotAnEstateCard,
    /// The text has the prefix but is not a well-formed card.
    MalformedCard,
    /// The card was written by a newer format this build cannot read.
    UnsupportedVersion(u8),
    /// The card was damaged in copying: its checksum does not match.
    ChecksumFailed,
    /// A card printed in parts is missing some of them.
    IncompleteParts { have: usize, count: usize },
    /// No card was given.
    NoCards,
    /// The cards belong to different estates (or different splits of one estate).
    MixedEstates,
    /// The same card was given twice.
    DuplicateCard(u8),
    /// Fewer cards than the threshold.
    InsufficientCards { required: usize, supplied: usize },
    /// The cards agree with each other but do not open the kit: at least one is not a genuine
    /// card of this estate.
    IntegrityFailed,
}

impl fmt::Display for EstateSealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParameters => {
                f.write_str("estate cards need `2 <= threshold <= total cards <= 16`")
            }
            Self::LetterTooLong { max, got } => write!(
                f,
                "the letter to the heirs is {got} bytes (at most {max} UTF-8 bytes)"
            ),
            Self::InvalidLegacyKey => f.write_str("the legacy sweep key is empty or too long"),
            Self::NotAnEstateCard => f.write_str("not an `xcrestate1_` estate guardian card"),
            Self::MalformedCard => f.write_str("malformed `xcrestate1_` estate guardian card"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "estate guardian card version {v} is newer than this software understands"
            ),
            Self::ChecksumFailed => {
                f.write_str("estate guardian card failed its checksum (damaged in copying)")
            }
            Self::IncompleteParts { have, count } => write!(
                f,
                "an estate guardian card is incomplete: {have} of its {count} parts were given"
            ),
            Self::NoCards => f.write_str("no estate guardian card was given"),
            Self::MixedEstates => f.write_str("the cards belong to different estates"),
            Self::DuplicateCard(i) => write!(f, "estate guardian card #{i} was given twice"),
            Self::InsufficientCards { required, supplied } => write!(
                f,
                "need at least {required} estate guardian cards, got {supplied}"
            ),
            Self::IntegrityFailed => f.write_str(
                "the cards do not open the estate: at least one is not a genuine card of it",
            ),
        }
    }
}

impl std::error::Error for EstateSealError {}

/// What the heirs need after the owner's death: the account the Legacy Split plan belongs to,
/// the restricted legacy sweep key for its shielded pool notes, and the owner's letter.
#[derive(Clone, PartialEq, Eq)]
pub struct EstateKit {
    /// The owner's account (Pocket address): the `--owner` of the claim, finalize and sweep steps.
    pub owner: Address,
    /// The legacy sweep key as raw bytes (the hex part of an `xcrlegacy1_` code).
    pub legacy_key: Vec<u8>,
    /// A letter to the heirs or executor; empty if none.
    pub letter: String,
}

impl fmt::Debug for EstateKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EstateKit")
            .field("owner", &self.owner)
            .field("legacy_key", &"<redacted>")
            .field("letter", &"<redacted>")
            .finish()
    }
}

impl Drop for EstateKit {
    fn drop(&mut self) {
        wipe(&mut self.legacy_key);
        let mut letter = std::mem::take(&mut self.letter).into_bytes();
        wipe(&mut letter);
    }
}

fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

impl EstateKit {
    /// Checks the sizes a kit must respect to fit a card.
    fn check(&self) -> Result<(), EstateSealError> {
        if self.legacy_key.is_empty() || self.legacy_key.len() > MAX_ESTATE_KEY_BYTES {
            return Err(EstateSealError::InvalidLegacyKey);
        }
        if self.letter.len() > MAX_ESTATE_LETTER_BYTES {
            return Err(EstateSealError::LetterTooLong {
                max: MAX_ESTATE_LETTER_BYTES,
                got: self.letter.len(),
            });
        }
        Ok(())
    }

    /// `version ‖ owner ‖ key length ‖ key ‖ letter length ‖ letter, zero padded to 512 bytes`.
    fn encode(&self) -> Result<Vec<u8>, EstateSealError> {
        self.check()?;
        let mut out =
            Vec::with_capacity(KIT_HEADER_BYTES + self.legacy_key.len() + LETTER_BLOCK_BYTES);
        out.push(KIT_VERSION);
        out.extend_from_slice(self.owner.as_bytes());
        out.extend_from_slice(&(self.legacy_key.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.legacy_key);
        let mut letter = [0u8; LETTER_BLOCK_BYTES];
        letter[..2].copy_from_slice(&(self.letter.len() as u16).to_le_bytes());
        letter[2..2 + self.letter.len()].copy_from_slice(self.letter.as_bytes());
        out.extend_from_slice(&letter);
        wipe(&mut letter);
        Ok(out)
    }

    fn decode(plain: &[u8]) -> Option<Self> {
        if plain.len() < KIT_HEADER_BYTES + 1 + LETTER_BLOCK_BYTES || plain[0] != KIT_VERSION {
            return None;
        }
        let owner = Address::from_bytes(plain[1..33].try_into().ok()?);
        let key_len = u16::from_le_bytes([plain[33], plain[34]]) as usize;
        if key_len == 0
            || key_len > MAX_ESTATE_KEY_BYTES
            || plain.len() != KIT_HEADER_BYTES + key_len + LETTER_BLOCK_BYTES
        {
            return None;
        }
        let (key, letter) = plain[KIT_HEADER_BYTES..].split_at(key_len);
        let letter_len = u16::from_le_bytes([letter[0], letter[1]]) as usize;
        if letter_len > MAX_ESTATE_LETTER_BYTES || letter[2 + letter_len..].iter().any(|&b| b != 0)
        {
            return None;
        }
        Some(Self {
            owner,
            legacy_key: key.to_vec(),
            letter: String::from_utf8(letter[2..2 + letter_len].to_vec()).ok()?,
        })
    }
}

/// One guardian's card: a share of the kit's key and the encrypted kit. See the module text for
/// what a single card reveals.
#[derive(Clone, PartialEq, Eq)]
pub struct EstateCard {
    version: u8,
    threshold: u8,
    total_cards: u8,
    index: u8,
    estate_id: [u8; 8],
    share: [u8; 32],
    nonce: [u8; 12],
    sealed: Vec<u8>,
    tag: [u8; 16],
}

impl fmt::Debug for EstateCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EstateCard")
            .field("version", &self.version)
            .field("estate_id", &self.estate_id_hex())
            .field("index", &self.index)
            .field("threshold", &self.threshold)
            .field("total_cards", &self.total_cards)
            .finish_non_exhaustive()
    }
}

fn aead_aad(version: u8, threshold: u8, total_cards: u8) -> Vec<u8> {
    let mut aad = b"XCR.ESTATE.SEAL.AAD.V1".to_vec();
    aad.extend_from_slice(&[version, threshold, total_cards]);
    aad
}

fn estate_id_of(
    version: u8,
    threshold: u8,
    total_cards: u8,
    nonce: &[u8; 12],
    sealed: &[u8],
    tag: &[u8; 16],
) -> [u8; 8] {
    let h = domain_hash(
        "XCR.ESTATE.SEAL.ID.V1",
        &[&[version, threshold, total_cards], nonce, sealed, tag],
    );
    let mut id = [0u8; 8];
    id.copy_from_slice(&h.0[..8]);
    id
}

fn card_checksum(body: &[u8]) -> [u8; 4] {
    let h = domain_hash("XCR.ESTATE.SEAL.CARD_CHK.V1", &[body]);
    let mut out = [0u8; 4];
    out.copy_from_slice(&h.0[..4]);
    out
}

impl EstateCard {
    /// Format version of this card.
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// How many cards open the estate.
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    /// How many cards were made.
    pub const fn total_cards(&self) -> u8 {
        self.total_cards
    }

    /// Which card this is, from 1.
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// Names the estate: the same on every card of one split, and a hash of the encrypted kit,
    /// so it says nothing about the owner.
    pub const fn estate_id(&self) -> [u8; 8] {
        self.estate_id
    }

    /// The estate id as printed on a card: sixteen hex characters in groups of four.
    pub fn estate_id_hex(&self) -> String {
        let hex = hex_encode(&self.estate_id);
        format!(
            "{}-{}-{}-{}",
            &hex[..4],
            &hex[4..8],
            &hex[8..12],
            &hex[12..]
        )
    }

    fn body_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(CARD_HEADER_BYTES + self.sealed.len() + CARD_TRAILER_BYTES);
        out.extend_from_slice(&[self.version, self.threshold, self.total_cards, self.index]);
        out.extend_from_slice(&self.estate_id);
        out.extend_from_slice(&self.share);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.sealed.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.sealed);
        out.extend_from_slice(&self.tag);
        out
    }

    /// The card as one line of text: `xcrestate1_<url-safe base64>`.
    pub fn to_text(&self) -> String {
        let mut bytes = self.body_bytes();
        let chk = card_checksum(&bytes);
        bytes.extend_from_slice(&chk);
        format!("{ESTATE_CARD_PREFIX}{}", b64url_encode(&bytes))
    }

    /// Reads a card from its text.
    pub fn from_text(text: &str) -> Result<Self, EstateSealError> {
        let body = text
            .trim()
            .strip_prefix(ESTATE_CARD_PREFIX)
            .ok_or(EstateSealError::NotAnEstateCard)?;
        let bytes = b64url_decode(body).ok_or(EstateSealError::MalformedCard)?;
        if bytes.len() < CARD_HEADER_BYTES + CARD_TRAILER_BYTES {
            return Err(EstateSealError::MalformedCard);
        }
        // The checksum comes first: a damaged card should say so whatever the damage hit.
        let (covered, chk) = bytes.split_at(bytes.len() - 4);
        if card_checksum(covered) != chk {
            return Err(EstateSealError::ChecksumFailed);
        }
        let version = bytes[0];
        if version != ESTATE_CARD_VERSION {
            return Err(if version > ESTATE_CARD_VERSION {
                EstateSealError::UnsupportedVersion(version)
            } else {
                EstateSealError::MalformedCard
            });
        }
        let (threshold, total_cards, index) = (bytes[1], bytes[2], bytes[3]);
        if threshold < 2
            || total_cards < threshold
            || total_cards > 16
            || index == 0
            || index > total_cards
        {
            return Err(EstateSealError::MalformedCard);
        }
        let sealed_len = u16::from_le_bytes([covered[56], covered[57]]) as usize;
        if covered.len() != CARD_HEADER_BYTES + sealed_len + 16 {
            return Err(EstateSealError::MalformedCard);
        }
        let mut estate_id = [0u8; 8];
        estate_id.copy_from_slice(&covered[4..12]);
        let mut share = [0u8; 32];
        share.copy_from_slice(&covered[12..44]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&covered[44..56]);
        let sealed = covered[CARD_HEADER_BYTES..CARD_HEADER_BYTES + sealed_len].to_vec();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&covered[CARD_HEADER_BYTES + sealed_len..]);
        if estate_id_of(version, threshold, total_cards, &nonce, &sealed, &tag) != estate_id {
            return Err(EstateSealError::MalformedCard);
        }
        Ok(Self {
            version,
            threshold,
            total_cards,
            index,
            estate_id,
            share,
            nonce,
            sealed,
            tag,
        })
    }

    /// The card as numbered `xcrpart1_` parts, each small enough for one QR code.
    pub fn to_qr_parts(&self) -> Vec<String> {
        // A card of the largest key is about 12,000 characters: far below the part limit.
        split_into_parts(&self.to_text(), QR_PART_CHARS).unwrap_or_else(|| vec![self.to_text()])
    }

    /// A card to print and hand to a guardian: what it is, then its parts, one per line.
    pub fn format_guardian_card(&self) -> String {
        let parts = self.to_qr_parts();
        let mut out = format!(
            "=== CREDITS ESTATE GUARDIAN CARD #{} OF {} (ANY {} TOGETHER OPEN THE ESTATE) ===\n\
             Estate ID    : {}\n\
             Card Version : {}\n\
             Alone, this card opens nothing and shows no address, balance or key.\n\
             Keep it safe and private. Hand it to the heirs only after the owner's death.\n\
             Card Code ({} part(s), each fits one QR code; all are needed):\n",
            self.index,
            self.total_cards,
            self.threshold,
            self.estate_id_hex(),
            self.version,
            parts.len(),
        );
        for part in parts {
            out.push_str(&part);
            out.push('\n');
        }
        out
    }

    fn shamir_share(&self) -> ShamirShare {
        let mut set_id = [0u8; 4];
        set_id.copy_from_slice(&self.estate_id[..4]);
        ShamirShare {
            threshold: self.threshold,
            total_shares: self.total_cards,
            index: self.index,
            set_id,
            y: self.share,
        }
    }

    fn same_estate(&self, other: &Self) -> bool {
        self.version == other.version
            && self.threshold == other.threshold
            && self.total_cards == other.total_cards
            && self.estate_id == other.estate_id
            && self.nonce == other.nonce
            && self.tag == other.tag
            && self.sealed == other.sealed
    }
}

/// Seals `kit` and splits it into `total_cards` cards, any `threshold` of which open it.
/// `entropy` must be fresh secret randomness: it picks the kit's key and the shares.
pub fn split_estate_kit(
    kit: &EstateKit,
    threshold: u8,
    total_cards: u8,
    entropy: &[u8; 32],
) -> Result<Vec<EstateCard>, EstateSealError> {
    if threshold < 2 || total_cards < threshold || total_cards > 16 {
        return Err(EstateSealError::InvalidParameters);
    }
    let mut sealed = kit.encode()?;
    // The key also depends on the kit, so that entropy repeated by mistake for another kit
    // still gives another key.
    let mut key = domain_hash("XCR.ESTATE.SEAL.KEY.V1", &[entropy, &sealed]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&domain_hash("XCR.ESTATE.SEAL.NONCE.V1", &[entropy, &sealed]).0[..12]);
    let mut share_entropy = domain_hash("XCR.ESTATE.SEAL.SHARES.V1", &[entropy, &sealed]).0;

    let version = ESTATE_CARD_VERSION;
    let tag = seal_in_place(
        &key,
        &nonce,
        &aead_aad(version, threshold, total_cards),
        &mut sealed,
    );
    let shares = split_secret_shamir(&key, threshold, total_cards, &share_entropy);
    wipe(&mut key);
    wipe(&mut share_entropy);
    let shares = shares.map_err(|_| EstateSealError::InvalidParameters)?;

    let estate_id = estate_id_of(version, threshold, total_cards, &nonce, &sealed, &tag);
    Ok(shares
        .into_iter()
        .map(|s| EstateCard {
            version,
            threshold,
            total_cards,
            index: s.index,
            estate_id,
            share: s.y,
            nonce,
            sealed: sealed.clone(),
            tag,
        })
        .collect())
}

/// Opens the kit from at least `threshold` distinct cards of one estate. Anything else is
/// refused with the reason; a wrong kit is never returned.
pub fn combine_estate_cards(cards: &[EstateCard]) -> Result<EstateKit, EstateSealError> {
    let first = cards.first().ok_or(EstateSealError::NoCards)?;
    for (i, card) in cards.iter().enumerate() {
        if !card.same_estate(first) {
            return Err(EstateSealError::MixedEstates);
        }
        if cards[..i].iter().any(|prev| prev.index == card.index) {
            return Err(EstateSealError::DuplicateCard(card.index));
        }
    }
    let required = first.threshold as usize;
    if cards.len() < required {
        return Err(EstateSealError::InsufficientCards {
            required,
            supplied: cards.len(),
        });
    }
    let shares: Vec<ShamirShare> = cards[..required]
        .iter()
        .map(EstateCard::shamir_share)
        .collect();
    let key = combine_secret_shamir(&shares).map_err(|e| match e {
        ShamirError::DuplicateShareIndex(i) => EstateSealError::DuplicateCard(i),
        ShamirError::InsufficientShares { required, supplied } => {
            EstateSealError::InsufficientCards { required, supplied }
        }
        ShamirError::MismatchedShareSet => EstateSealError::MixedEstates,
        _ => EstateSealError::MalformedCard,
    })?;
    let mut plain = first.sealed.clone();
    if !open_in_place(
        key.as_bytes(),
        &first.nonce,
        &aead_aad(first.version, first.threshold, first.total_cards),
        &mut plain,
        &first.tag,
    ) {
        return Err(EstateSealError::IntegrityFailed);
    }
    let kit = EstateKit::decode(&plain);
    wipe(&mut plain);
    kit.ok_or(EstateSealError::MalformedCard)
}

/// Reads every card found in `text`: whole `xcrestate1_` cards and cards printed as `xcrpart1_`
/// parts, in any order, separated by spaces or line breaks. Other words (the headings of a
/// printed card) are passed over. A card given twice is returned twice, for
/// [`combine_estate_cards`] to refuse.
pub fn read_estate_cards(text: &str) -> Result<Vec<EstateCard>, EstateSealError> {
    let mut cards = Vec::new();
    // One collector per part id, so the parts of several cards may arrive interleaved.
    let mut partial: Vec<(String, PartCollector)> = Vec::new();
    for word in text.split_whitespace() {
        if word.starts_with(ESTATE_CARD_PREFIX) {
            cards.push(EstateCard::from_text(word)?);
        } else if word.starts_with(PART_PREFIX) {
            let part = parse_part(word).ok_or(EstateSealError::MalformedCard)?;
            let at = match partial.iter().position(|(id, _)| *id == part.id) {
                Some(at) => at,
                None => {
                    partial.push((part.id.clone(), PartCollector::new()));
                    partial.len() - 1
                }
            };
            if let PartProgress::Complete(joined) = partial[at].1.add(word) {
                partial.remove(at);
                cards.push(EstateCard::from_text(&joined)?);
            }
        }
    }
    if let Some((_, collector)) = partial.first() {
        let (have, count) = collector.progress();
        // All parts present yet not joined: one was changed, so the code's id check failed.
        return Err(if count == 0 {
            EstateSealError::ChecksumFailed
        } else {
            EstateSealError::IncompleteParts { have, count }
        });
    }
    if cards.is_empty() {
        return Err(EstateSealError::NoCards);
    }
    Ok(cards)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kit(letter: &str) -> EstateKit {
        EstateKit {
            owner: Address::from_bytes([0x5a; 32]),
            // The size of today's legacy sweep key.
            legacy_key: (0..3_712u32).map(|i| (i * 7 + 3) as u8).collect(),
            letter: letter.to_owned(),
        }
    }

    fn cards(letter: &str, k: u8, n: u8, entropy: u8) -> Vec<EstateCard> {
        split_estate_kit(&kit(letter), k, n, &[entropy; 32]).unwrap()
    }

    /// Every way of choosing `k` of `items`.
    fn subsets<T: Clone>(items: &[T], k: usize) -> Vec<Vec<T>> {
        if k == 0 {
            return vec![Vec::new()];
        }
        let mut out = Vec::new();
        for (i, first) in items.iter().enumerate() {
            for mut rest in subsets(&items[i + 1..], k - 1) {
                rest.insert(0, first.clone());
                out.push(rest);
            }
        }
        out
    }

    #[test]
    fn any_k_cards_open_the_kit_and_fewer_do_not() {
        let letter = "The deeds are in the blue folder. — Sam";
        let all = cards(letter, 3, 5, 1);
        assert_eq!(all.len(), 5);
        for (i, c) in all.iter().enumerate() {
            assert_eq!(
                (c.index(), c.threshold(), c.total_cards(), c.version()),
                (i as u8 + 1, 3, 5, ESTATE_CARD_VERSION)
            );
            assert_eq!(c.estate_id(), all[0].estate_id());
        }
        // Every 3 of the 5, in either order, and more than 3.
        for mut pick in subsets(&all, 3) {
            assert_eq!(combine_estate_cards(&pick).unwrap(), kit(letter));
            pick.reverse();
            assert_eq!(combine_estate_cards(&pick).unwrap(), kit(letter));
        }
        assert_eq!(combine_estate_cards(&all).unwrap(), kit(letter));
        // Fewer than 3 are refused before any key is formed.
        for pick in subsets(&all, 2) {
            assert_eq!(
                combine_estate_cards(&pick),
                Err(EstateSealError::InsufficientCards {
                    required: 3,
                    supplied: 2
                })
            );
        }
        assert_eq!(combine_estate_cards(&[]), Err(EstateSealError::NoCards));
    }

    #[test]
    fn fewer_than_k_shares_do_not_form_the_key_even_when_forced() {
        // Someone holding 2 of 3-of-5 cards rewrites them to claim a threshold of 2. The
        // cards then agree with each other, and the tag still refuses the key they make.
        let all = cards("", 3, 5, 2);
        let mut forged: Vec<EstateCard> = all[..2].to_vec();
        for c in &mut forged {
            c.threshold = 2;
            c.estate_id = estate_id_of(c.version, 2, c.total_cards, &c.nonce, &c.sealed, &c.tag);
        }
        let forged: Vec<EstateCard> = forged
            .iter()
            .map(|c| EstateCard::from_text(&c.to_text()).unwrap())
            .collect();
        assert_eq!(
            combine_estate_cards(&forged),
            Err(EstateSealError::IntegrityFailed)
        );
    }

    #[test]
    fn mixed_duplicate_and_forged_cards_are_refused_with_the_reason() {
        let ours = cards("for the family", 2, 3, 3);
        let theirs = cards("for the family", 2, 3, 4);
        assert_ne!(ours[0].estate_id(), theirs[0].estate_id());
        assert_eq!(
            combine_estate_cards(&[ours[0].clone(), theirs[1].clone()]),
            Err(EstateSealError::MixedEstates)
        );
        // The same owner splitting again with other parameters makes another estate too.
        let resplit = cards("for the family", 3, 3, 3);
        assert_eq!(
            combine_estate_cards(&[ours[0].clone(), resplit[1].clone(), resplit[2].clone()]),
            Err(EstateSealError::MixedEstates)
        );
        assert_eq!(
            combine_estate_cards(&[ours[1].clone(), ours[1].clone()]),
            Err(EstateSealError::DuplicateCard(2))
        );
        assert_eq!(
            combine_estate_cards(&[ours[0].clone(), ours[1].clone(), ours[0].clone()]),
            Err(EstateSealError::DuplicateCard(1))
        );
        // A card whose share was replaced, with its checksum made right again.
        let mut forged = ours[1].clone();
        forged.share[5] ^= 0x40;
        let forged = EstateCard::from_text(&forged.to_text()).unwrap();
        assert_eq!(
            combine_estate_cards(&[ours[0].clone(), forged.clone()]),
            Err(EstateSealError::IntegrityFailed)
        );
        // A card relabelled as another index.
        let mut relabelled = ours[1].clone();
        relabelled.index = 3;
        assert_eq!(
            combine_estate_cards(&[ours[0].clone(), relabelled]),
            Err(EstateSealError::IntegrityFailed)
        );
    }

    #[test]
    fn card_text_round_trips_and_any_damage_is_caught() {
        let all = cards("note", 2, 3, 5);
        let text = all[0].to_text();
        assert!(text.starts_with(ESTATE_CARD_PREFIX) && text.is_ascii());
        assert_eq!(
            EstateCard::from_text(&format!("  {text}\n")).unwrap(),
            all[0]
        );

        // One character changed, anywhere in the code.
        let body_at = ESTATE_CARD_PREFIX.len();
        for at in [body_at, body_at + 7, text.len() / 2, text.len() - 1] {
            let mut bytes = text.clone().into_bytes();
            bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
            let damaged = String::from_utf8(bytes).unwrap();
            assert!(
                matches!(
                    EstateCard::from_text(&damaged),
                    Err(EstateSealError::ChecksumFailed | EstateSealError::MalformedCard)
                ),
                "damage at {at}"
            );
        }
        // Cut short, not base64, wrong prefix, another kind of code.
        assert!(matches!(
            EstateCard::from_text(&text[..text.len() - 8]),
            Err(EstateSealError::ChecksumFailed | EstateSealError::MalformedCard)
        ));
        assert_eq!(
            EstateCard::from_text("xcrestate1_AAAA"),
            Err(EstateSealError::MalformedCard)
        );
        assert_eq!(
            EstateCard::from_text("xcrestate1_!!!"),
            Err(EstateSealError::MalformedCard)
        );
        for other in [
            "xcrshare1_2of3_1_00_00_00",
            "xcrlegacy1_00",
            "",
            "xcrestate2_AAAA",
        ] {
            assert_eq!(
                EstateCard::from_text(other),
                Err(EstateSealError::NotAnEstateCard)
            );
        }
        // A card from a later format says so rather than being misread.
        let mut newer = all[0].clone();
        newer.version = ESTATE_CARD_VERSION + 1;
        assert_eq!(
            EstateCard::from_text(&newer.to_text()),
            Err(EstateSealError::UnsupportedVersion(ESTATE_CARD_VERSION + 1))
        );
    }

    #[test]
    fn no_existing_parser_accepts_an_estate_card() {
        let all = cards("", 2, 2, 6);
        let text = all[0].to_text();
        assert!(ShamirShare::from_uri(&text).is_err());
        assert!(parse_part(&text).is_none());
        assert!(crate::recover_century_backup(&text).is_err());
        assert!(crate::decode_mnemonic_24(&text).is_err());
    }

    #[test]
    fn a_card_shows_nothing_of_the_kit_and_has_a_fixed_length() {
        let k = kit("a private letter that must not show");
        let all = split_estate_kit(&k, 2, 3, &[7; 32]).unwrap();
        let none = split_estate_kit(&kit(""), 2, 3, &[8; 32]).unwrap();
        for card in &all {
            let bytes = b64url_decode(&card.to_text()[ESTATE_CARD_PREFIX.len()..]).unwrap();
            let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
            assert!(!has(k.owner.as_bytes()));
            assert!(!has(&k.legacy_key[..16]));
            assert!(!has(&k.legacy_key[k.legacy_key.len() - 16..]));
            assert!(!has(b"private letter"));
            // With or without a letter, cards are the same length.
            assert_eq!(card.to_text().len(), none[0].to_text().len());
        }
        // Splitting the same kit again gives unrelated cards (fresh key and estate id).
        let again = split_estate_kit(&k, 2, 3, &[9; 32]).unwrap();
        assert_ne!(all[0].estate_id(), again[0].estate_id());
        assert_ne!(all[0].sealed, again[0].sealed);
        assert_ne!(all[0].share, again[0].share);
        // Debug output never prints the kit's secrets.
        let shown = format!("{k:?} {:?}", all[0]);
        assert!(!shown.contains("private letter") && shown.contains("redacted"));
    }

    #[test]
    fn parameters_and_sizes_are_checked() {
        for (k, n) in [(0, 3), (1, 3), (4, 3), (2, 17)] {
            assert_eq!(
                split_estate_kit(&kit(""), k, n, &[1; 32]),
                Err(EstateSealError::InvalidParameters),
                "{k} of {n}"
            );
        }
        assert_eq!(cards("", 16, 16, 1).len(), 16);
        let longest = "x".repeat(MAX_ESTATE_LETTER_BYTES);
        let all = cards(&longest, 2, 2, 1);
        assert_eq!(combine_estate_cards(&all).unwrap().letter, longest);
        assert_eq!(
            split_estate_kit(&kit(&format!("{longest}x")), 2, 2, &[1; 32]),
            Err(EstateSealError::LetterTooLong {
                max: MAX_ESTATE_LETTER_BYTES,
                got: MAX_ESTATE_LETTER_BYTES + 1
            })
        );
        for key_len in [0, MAX_ESTATE_KEY_BYTES + 1] {
            let mut bad = kit("");
            bad.legacy_key = vec![1; key_len];
            assert_eq!(
                split_estate_kit(&bad, 2, 2, &[1; 32]),
                Err(EstateSealError::InvalidLegacyKey)
            );
        }
        let mut largest = kit("");
        largest.legacy_key = vec![9; MAX_ESTATE_KEY_BYTES];
        let all = split_estate_kit(&largest, 2, 2, &[1; 32]).unwrap();
        assert_eq!(combine_estate_cards(&all).unwrap(), largest);
        assert!(all[0].to_qr_parts().len() <= crate::text_parts::MAX_PARTS);
    }

    #[test]
    fn printed_cards_are_read_back_from_parts_in_any_order() {
        let all = cards("see the solicitor", 2, 3, 11);
        let parts0 = all[0].to_qr_parts();
        let parts2 = all[2].to_qr_parts();
        assert!(parts0.len() > 1, "a card needs several QR codes");
        assert!(parts0.iter().all(|p| p.len() <= QR_PART_CHARS + 30));

        // Two printed cards, as a guardian's files would be pasted one after the other.
        let pasted = format!(
            "{}\n{}",
            all[0].format_guardian_card(),
            all[2].format_guardian_card()
        );
        let read = read_estate_cards(&pasted).unwrap();
        assert_eq!(read, vec![all[0].clone(), all[2].clone()]);
        assert_eq!(
            combine_estate_cards(&read).unwrap(),
            kit("see the solicitor")
        );

        // Parts of two cards scanned interleaved and backwards, with a whole card beside them.
        let mut mixed: Vec<&str> = Vec::new();
        for (a, b) in parts0.iter().zip(&parts2).rev() {
            mixed.push(b);
            mixed.push(a);
        }
        let whole = all[1].to_text();
        mixed.push(&whole);
        let read = read_estate_cards(&mixed.join(" ")).unwrap();
        assert_eq!(read.len(), 3);
        assert_eq!(
            combine_estate_cards(&read).unwrap(),
            kit("see the solicitor")
        );

        // A missing part, a changed part, and no card at all.
        assert_eq!(
            read_estate_cards(&parts0[1..].join("\n")),
            Err(EstateSealError::IncompleteParts {
                have: parts0.len() - 1,
                count: parts0.len()
            })
        );
        let mut changed = parts0.clone();
        let last = changed[1].pop().unwrap();
        changed[1].push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(
            read_estate_cards(&changed.join("\n")),
            Err(EstateSealError::ChecksumFailed)
        );
        assert_eq!(
            read_estate_cards("just some words"),
            Err(EstateSealError::NoCards)
        );
        // The same card pasted twice reaches the combiner, which names it.
        let twice = format!("{} {}", all[1].to_text(), all[1].to_text());
        assert_eq!(
            combine_estate_cards(&read_estate_cards(&twice).unwrap()),
            Err(EstateSealError::DuplicateCard(2))
        );
    }
}
