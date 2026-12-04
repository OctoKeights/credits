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

//! **Two-slot wallet file (`XCRENC06`)** behind the duress PIN.
//!
//! Every wallet file the apps save holds two sealed slots. One holds the wallet. The other holds
//! either random bytes or a second, real wallet, the *decoy*, sealed under a different PIN. A
//! person forced to unlock their wallet can type the duress PIN instead, and the app opens the
//! decoy: a separate wallet with its own balance and recovery words.
//!
//! ```text
//! [header (20B): b"XCRENC06", m_kib, t, p][slot 0 (65B)][slot 1 (65B)]   = 150 bytes
//! slot: [salt (16B)][ChaCha20-Poly1305(seed (32B) || role (1B)) (33B)][tag (16B)]
//! ```
//!
//! Each slot's key is Argon2id of its passphrase under its own salt, at the cost the header names
//! (both slots share it, so the header says nothing about either). See [`crate::keystore`].
//!
//! Why the file gives nothing away:
//! - Salts are fresh random bytes and the rest of a slot is AEAD output, so a sealed slot reads as
//!   65 random bytes. An unused slot *is* 65 random bytes.
//! - The wallet goes in a random slot, so the slot's position says nothing.
//! - Every wallet file the apps and `xcr-cli` save has this shape, decoy or not.
//!
//! Older two-slot files (`XCRENC02` / `XCRENC04`, 152 bytes, home-made KDF) still open. One
//! without a decoy is written again as `XCRENC06` when it is unlocked ([`open_and_pair`]); one with
//! a decoy moves when its duress PIN is set again or removed, because only then are both
//! passphrases at hand.
//!
//! The slot's purpose is sealed inside it, so only the right PIN learns it: a wallet
//! on its own ([`SlotRole::Alone`]), a wallet with a decoy beside it ([`SlotRole::Guarded`]), or
//! the decoy ([`SlotRole::Decoy`]). That lets the real wallet show "duress PIN: on", lets the
//! decoy show "off", and stops the decoy from ever overwriting the real wallet.
//!
//! The limits are in `docs/GETTING_STARTED.md` ("Duress PIN"). In short: a duress PIN can be
//! guessed offline as fast as any passphrase, and a forensic copy of the device can show *when*
//! the file and the app's folders changed.

use core::fmt;

use xcr_crypto::{ct_eq_slice, domain_hash, os_random_fill};

use crate::keystore::{
    ENCRYPTED_WALLET_MAGIC, KEYSTORE_HEADER_LEN, KEYSTORE_KDF, KEYSTORE_SLOT_LEN, KeystoreError,
    PLAIN_WALLET_MAGIC, ZeroizingSeed, derive_passphrase_kek, derive_passphrase_kek_v3,
    is_encrypted_wallet_bytes, keystore_header, keystore_needs_upgrade, newer_wallet_format,
    open_keystore_slot, open_wallet_bytes, parse_keystore_header, seal_keystore_slot,
};

/// Header of the current two-slot wallet file (Argon2id per slot, cost in the header).
pub const PAIRED_ARGON2_WALLET_MAGIC: [u8; 8] = *b"XCRENC06";
/// A whole current two-slot `XCRENC06` wallet file.
pub const PAIRED_WALLET_LEN: usize = KEYSTORE_HEADER_LEN + 2 * KEYSTORE_SLOT_LEN;
/// Legacy v2 header of a two-slot wallet file (`64 KiB` home-made KDF). Read-only.
pub const PAIRED_WALLET_MAGIC: [u8; 8] = *b"XCRENC02";
/// Legacy v4 header of a two-slot wallet file (`16 MiB` home-made KDF). Read-only.
pub const PAIRED_HARDENED_WALLET_MAGIC: [u8; 8] = *b"XCRENC04";
/// One legacy `XCRENC02` / `XCRENC04` slot: salt, nonce, sealed seed and check.
pub const LEGACY_SLOT_LEN: usize = 16 + 8 + 32 + 16;
/// A whole legacy two-slot wallet file.
pub const LEGACY_PAIRED_WALLET_LEN: usize = 8 + 2 * LEGACY_SLOT_LEN;
/// Shortest duress PIN the apps accept.
pub const MIN_DURESS_PIN_LEN: usize = 4;

/// What an opened slot is for. Sealed into the slot's check value, so only its PIN learns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotRole {
    /// The wallet, with random bytes in the other slot.
    Alone,
    /// The wallet, with a decoy in the other slot.
    Guarded,
    /// The decoy that the duress PIN opens.
    Decoy,
}

impl SlotRole {
    const ALL: [Self; 3] = [Self::Alone, Self::Guarded, Self::Decoy];

    /// The role byte sealed inside an `XCRENC06` slot.
    const fn code(self) -> u8 {
        match self {
            Self::Alone => 0,
            Self::Guarded => 1,
            Self::Decoy => 2,
        }
    }

    fn from_code(b: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == b)
    }

    fn check_domain(self) -> &'static str {
        match self {
            Self::Alone => "XCR.DURESS.SLOT_CHECK.ALONE.V1",
            Self::Guarded => "XCR.DURESS.SLOT_CHECK.GUARDED.V1",
            Self::Decoy => "XCR.DURESS.SLOT_CHECK.DECOY.V1",
        }
    }

    /// `true` for the decoy.
    pub const fn is_decoy(self) -> bool {
        matches!(self, Self::Decoy)
    }
}

/// A slot opened with its passphrase.
pub struct OpenedWallet {
    pub seed: ZeroizingSeed,
    pub role: SlotRole,
    /// Which slot opened. `None` for an older one-slot (`XCRENC01`) or plain file.
    pub slot: Option<usize>,
}

impl fmt::Debug for OpenedWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedWallet")
            .field("role", &self.role)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

/// Why a duress PIN couldn't be set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DuressError {
    /// The file isn't a two-slot wallet, or the passphrase doesn't open the slot named.
    WrongPassword,
    /// The PIN is too short.
    PinTooShort,
    /// The PIN is the same as the wallet's own passphrase.
    PinIsPassword,
    /// The decoy's recovery words are this wallet's own.
    SameWallet,
    /// Only the real wallet can set or remove a duress PIN.
    NotTheWallet,
    Keystore(KeystoreError),
}

impl fmt::Display for DuressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("That isn't this wallet's password."),
            Self::PinTooShort => write!(
                f,
                "Use a duress PIN of at least {MIN_DURESS_PIN_LEN} characters."
            ),
            Self::PinIsPassword => {
                f.write_str("The duress PIN must be different from your wallet password.")
            }
            Self::SameWallet => {
                f.write_str("Those are this wallet's own recovery words. Use a different wallet.")
            }
            Self::NotTheWallet => f.write_str("That isn't this wallet's password."),
            Self::Keystore(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl From<KeystoreError> for DuressError {
    fn from(e: KeystoreError) -> Self {
        Self::Keystore(e)
    }
}

/// `true` if `raw` is a two-slot wallet file: current `XCRENC06` or legacy `XCRENC04` / `XCRENC02`.
#[inline]
pub fn is_paired_wallet_bytes(raw: &[u8]) -> bool {
    is_current_paired(raw) || is_legacy_paired(raw)
}

fn is_current_paired(raw: &[u8]) -> bool {
    raw.len() == PAIRED_WALLET_LEN && raw[..8] == PAIRED_ARGON2_WALLET_MAGIC
}

fn is_legacy_paired(raw: &[u8]) -> bool {
    raw.len() == LEGACY_PAIRED_WALLET_LEN
        && (raw[..8] == PAIRED_HARDENED_WALLET_MAGIC || raw[..8] == PAIRED_WALLET_MAGIC)
}

/// Byte range of slot `slot` in a current `XCRENC06` file.
fn slot_range(slot: usize) -> core::ops::Range<usize> {
    let start = KEYSTORE_HEADER_LEN + slot * KEYSTORE_SLOT_LEN;
    start..start + KEYSTORE_SLOT_LEN
}

/// Byte range of slot `slot` in a legacy `XCRENC02` / `XCRENC04` file.
fn legacy_slot_range(slot: usize) -> core::ops::Range<usize> {
    let start = 8 + slot * LEGACY_SLOT_LEN;
    start..start + LEGACY_SLOT_LEN
}

fn current_header(raw: &[u8]) -> Result<[u8; KEYSTORE_HEADER_LEN], KeystoreError> {
    parse_keystore_header(raw)
        .map(|(h, _)| h)
        .ok_or(KeystoreError::MalformedHeader)
}

fn new_header() -> [u8; KEYSTORE_HEADER_LEN] {
    keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, KEYSTORE_KDF)
}

fn keystream(kek: &[u8; 32], salt: &[u8], nonce: &[u8]) -> [u8; 32] {
    domain_hash("XCR.DURESS.SLOT_STREAM.V1", &[kek, salt, nonce]).0
}

fn check_value(
    magic: &[u8; 8],
    role: SlotRole,
    kek: &[u8; 32],
    salt: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> [u8; 32] {
    domain_hash(role.check_domain(), &[kek, magic, salt, nonce, ct]).0
}

fn wipe(kek: &mut [u8; 32]) {
    xcr_secrets::wipe_bytes(kek);
}

/// Seals `seed` as one 72-byte legacy slot (`XCRENC04` / `XCRENC02`). Tests only: nothing writes
/// the legacy formats any more.
#[cfg(test)]
fn seal_legacy_slot(
    magic: &[u8; 8],
    seed: &[u8; 32],
    passphrase: &str,
    role: SlotRole,
) -> Result<[u8; LEGACY_SLOT_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut salt_nonce = [0u8; 24];
    os_random_fill(&mut salt_nonce);
    let (salt, nonce) = salt_nonce.split_at(16);
    let salt16: [u8; 16] = salt.try_into().expect("16 bytes");
    let mut kek = if *magic == PAIRED_HARDENED_WALLET_MAGIC {
        derive_passphrase_kek_v3(passphrase, &salt16)
    } else {
        derive_passphrase_kek(passphrase, &salt16)
    };
    let ks = keystream(&kek, salt, nonce);
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    let check = check_value(magic, role, &kek, salt, nonce, &ct);
    wipe(&mut kek);

    let mut out = [0u8; LEGACY_SLOT_LEN];
    out[..24].copy_from_slice(&salt_nonce);
    out[24..56].copy_from_slice(&ct);
    out[56..72].copy_from_slice(&check[..16]);
    Ok(out)
}

/// Seals `seed` in one `XCRENC06` slot of the file whose header is `header`.
#[inline]
fn seal_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    seed: &[u8; 32],
    passphrase: &str,
    role: SlotRole,
) -> Result<[u8; KEYSTORE_SLOT_LEN], KeystoreError> {
    seal_keystore_slot(header, seed, role.code(), passphrase)
}

/// Tries `passphrase` on one `XCRENC06` slot. Always does the full key derivation.
fn open_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    slot: &[u8],
    passphrase: &str,
) -> Result<Option<(ZeroizingSeed, SlotRole)>, KeystoreError> {
    Ok(open_keystore_slot(header, slot, passphrase)?
        .and_then(|(seed, code)| SlotRole::from_code(code).map(|r| (seed, r))))
}

/// Tries `passphrase` on one legacy slot. Always does the full key stretch, so timing says nothing.
fn open_legacy_slot(
    magic: &[u8; 8],
    slot: &[u8],
    passphrase: &str,
) -> Option<(ZeroizingSeed, SlotRole)> {
    let salt16: [u8; 16] = slot[..16].try_into().ok()?;
    let nonce = &slot[16..24];
    let ct = &slot[24..56];
    let tag = &slot[56..72];
    let mut kek = if *magic == PAIRED_HARDENED_WALLET_MAGIC {
        derive_passphrase_kek_v3(passphrase, &salt16)
    } else {
        derive_passphrase_kek(passphrase, &salt16)
    };
    let mut found = None;
    for role in SlotRole::ALL {
        let expected = check_value(magic, role, &kek, &salt16, nonce, ct);
        if ct_eq_slice(tag, &expected[..16]) && found.is_none() {
            found = Some(role);
        }
    }
    let out = found.map(|role| {
        let ks = keystream(&kek, &salt16, nonce);
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = ct[i] ^ ks[i];
        }
        (ZeroizingSeed::new(seed), role)
    });
    wipe(&mut kek);
    out
}

fn noise_slot() -> [u8; KEYSTORE_SLOT_LEN] {
    let mut s = [0u8; KEYSTORE_SLOT_LEN];
    os_random_fill(&mut s);
    s
}

fn random_slot_index() -> usize {
    let mut b = [0u8; 1];
    os_random_fill(&mut b);
    usize::from(b[0] & 1)
}

/// Seals `seed` as a new `XCRENC06` two-slot wallet file at [`KEYSTORE_KDF`]: the wallet in a
/// random slot, random bytes in the other. Every wallet file should be written with this (or
/// [`reseal_slot`] / [`set_decoy`] / [`clear_decoy`]), so files with and without a decoy look alike.
pub fn seal_paired_wallet(
    seed: &[u8; 32],
    passphrase: &str,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    seal_alone_in_slot(seed, passphrase, random_slot_index())
}

fn seal_alone_in_slot(
    seed: &[u8; 32],
    passphrase: &str,
    mine: usize,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    let header = new_header();
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[slot_range(mine)].copy_from_slice(&seal_slot(&header, seed, passphrase, SlotRole::Alone)?);
    out[slot_range(1 - mine)].copy_from_slice(&noise_slot());
    Ok(out)
}

/// Opens a two-slot wallet file (`XCRENC06`, or legacy `XCRENC04` / `XCRENC02`). Tries both slots
/// every time. If both somehow open, the wallet wins over the decoy.
pub fn open_paired_wallet(raw: &[u8], passphrase: &str) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if !is_paired_wallet_bytes(raw) {
        return Err(KeystoreError::MalformedHeader);
    }
    if passphrase.is_empty() {
        return Err(KeystoreError::PasswordRequired);
    }
    let (a, b) = if is_current_paired(raw) {
        let header = current_header(raw)?;
        (
            open_slot(&header, &raw[slot_range(0)], passphrase)?,
            open_slot(&header, &raw[slot_range(1)], passphrase)?,
        )
    } else {
        let magic: &[u8; 8] = raw[..8].try_into().expect("8-byte magic");
        (
            open_legacy_slot(magic, &raw[legacy_slot_range(0)], passphrase),
            open_legacy_slot(magic, &raw[legacy_slot_range(1)], passphrase),
        )
    };
    let pick = match (a, b) {
        (Some((s, r)), _) if !r.is_decoy() => Some((s, r, 0)),
        (_, Some((s, r))) if !r.is_decoy() => Some((s, r, 1)),
        (Some((s, r)), _) => Some((s, r, 0)),
        (_, Some((s, r))) => Some((s, r, 1)),
        _ => None,
    };
    pick.map(|(seed, role, slot)| OpenedWallet {
        seed,
        role,
        slot: Some(slot),
    })
    .ok_or(KeystoreError::InvalidPassword)
}

/// Opens any wallet file the apps know: plain (`XCRSEED1`), one-slot (`XCRENC05` / `XCRENC03` /
/// `XCRENC01`) or two-slot (`XCRENC06` / `XCRENC04` / `XCRENC02`).
pub fn open_any_wallet(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<OpenedWallet, KeystoreError> {
    if is_paired_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_paired_wallet(raw, pass);
    }
    let seed = open_wallet_bytes(raw, passphrase)?;
    Ok(OpenedWallet {
        seed,
        role: SlotRole::Alone,
        slot: None,
    })
}

/// Opens an encrypted wallet file and, when it is not yet a current `XCRENC06` file
/// ([`keystore_needs_upgrade`]), returns the bytes to write in its place: the same wallet sealed
/// as `XCRENC06` at [`KEYSTORE_KDF`], in the same slot, random bytes in the other. The caller
/// writes them (atomically) before going on.
///
/// A legacy two-slot file with a decoy cannot be moved without the other slot's PIN, so it is
/// returned with `None` and stays as it is until [`set_decoy`] or [`clear_decoy`] rewrites it.
/// A plain `XCRSEED1` file is returned with `None`: encrypting it is the user's choice.
pub fn open_and_pair(
    raw: &[u8],
    passphrase: &str,
) -> Result<(OpenedWallet, Option<[u8; PAIRED_WALLET_LEN]>), KeystoreError> {
    let opened = open_any_wallet(raw, Some(passphrase))?;
    if !keystore_needs_upgrade(raw) || opened.role != SlotRole::Alone {
        return Ok((opened, None));
    }
    let file = seal_alone_in_slot(
        opened.seed.as_bytes(),
        passphrase,
        opened.slot.unwrap_or_else(random_slot_index),
    )?;
    let reopened = open_paired_wallet(&file, passphrase)?;
    Ok((reopened, Some(file)))
}

/// Re-seals the slot `opened` came from under `new_passphrase`, keeping its role and leaving the
/// other slot intact so any decoy in it keeps opening. On a current `XCRENC06` file the header
/// (and so the cost) is kept. A legacy two-slot file holding the wallet [`SlotRole::Alone`]
/// comes back as a new `XCRENC06` file; one with a decoy is refused with
/// [`KeystoreError::LegacyDecoyNeedsPin`], since writing the new password under the old KDF
/// would weaken it.
pub fn reseal_slot(
    raw: &[u8],
    slot: usize,
    seed: &[u8; 32],
    new_passphrase: &str,
    role: SlotRole,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    if slot > 1 {
        return Err(KeystoreError::MalformedHeader);
    }
    if is_legacy_paired(raw) {
        if role != SlotRole::Alone {
            return Err(KeystoreError::LegacyDecoyNeedsPin);
        }
        return seal_alone_in_slot(seed, new_passphrase, slot);
    }
    if !is_current_paired(raw) {
        return Err(KeystoreError::MalformedHeader);
    }
    let header = current_header(raw)?;
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out.copy_from_slice(raw);
    out[slot_range(slot)].copy_from_slice(&seal_slot(&header, seed, new_passphrase, role)?);
    Ok(out)
}

/// Puts `decoy_seed`, sealed under `pin`, in the other slot, replacing whatever was there.
/// `password` must open the wallet's own slot. Both slots are sealed again, so the result is
/// always a current `XCRENC06` file at [`KEYSTORE_KDF`], whatever format `raw` was in.
pub fn set_decoy(
    raw: &[u8],
    password: &str,
    decoy_seed: &[u8; 32],
    pin: &str,
) -> Result<[u8; PAIRED_WALLET_LEN], DuressError> {
    if pin.chars().count() < MIN_DURESS_PIN_LEN {
        return Err(DuressError::PinTooShort);
    }
    if pin == password {
        return Err(DuressError::PinIsPassword);
    }
    let opened = open_paired_wallet(raw, password).map_err(|_| DuressError::WrongPassword)?;
    if opened.role.is_decoy() {
        return Err(DuressError::NotTheWallet);
    }
    if opened.seed.as_bytes() == decoy_seed {
        return Err(DuressError::SameWallet);
    }
    let mine = opened.slot.expect("two-slot file");
    let header = new_header();
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[slot_range(mine)].copy_from_slice(&seal_slot(
        &header,
        opened.seed.as_bytes(),
        password,
        SlotRole::Guarded,
    )?);
    out[slot_range(1 - mine)].copy_from_slice(&seal_slot(
        &header,
        decoy_seed,
        pin,
        SlotRole::Decoy,
    )?);
    Ok(out)
}

/// Removes the decoy: random bytes in its slot, and the wallet re-sealed as [`SlotRole::Alone`]
/// in a current `XCRENC06` file.
pub fn clear_decoy(raw: &[u8], password: &str) -> Result<[u8; PAIRED_WALLET_LEN], DuressError> {
    let opened = open_paired_wallet(raw, password).map_err(|_| DuressError::WrongPassword)?;
    if opened.role.is_decoy() {
        return Err(DuressError::NotTheWallet);
    }
    let mine = opened.slot.expect("two-slot file");
    Ok(seal_alone_in_slot(opened.seed.as_bytes(), password, mine)?)
}

/// `true` if `raw` is any wallet file the apps read: plain, one-slot or two-slot.
pub fn is_wallet_file_bytes(raw: &[u8]) -> bool {
    is_paired_wallet_bytes(raw)
        || is_encrypted_wallet_bytes(raw)
        || (raw.len() == 40 && raw[..8] == PLAIN_WALLET_MAGIC)
}

// The legacy headers stay readable for wallets made by earlier builds.
const _: () = assert!(ENCRYPTED_WALLET_MAGIC[7] == b'1' && PAIRED_WALLET_MAGIC[7] == b'2');
const _: () = assert!(PAIRED_WALLET_LEN != LEGACY_PAIRED_WALLET_LEN);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::{
        ONE_SLOT_WALLET_LEN, ONE_SLOT_WALLET_MAGIC, is_argon2_one_slot_wallet_bytes, seal_keystore,
        seal_legacy_xcrenc03,
    };

    /// A legacy two-slot file as earlier builds wrote it.
    fn legacy_pair(
        magic: &[u8; 8],
        main: (&[u8; 32], &str),
        decoy: Option<(&[u8; 32], &str)>,
    ) -> Vec<u8> {
        let mut f = vec![0u8; LEGACY_PAIRED_WALLET_LEN];
        f[..8].copy_from_slice(magic);
        let role = if decoy.is_some() {
            SlotRole::Guarded
        } else {
            SlotRole::Alone
        };
        f[legacy_slot_range(0)]
            .copy_from_slice(&seal_legacy_slot(magic, main.0, main.1, role).unwrap());
        match decoy {
            Some((seed, pin)) => f[legacy_slot_range(1)]
                .copy_from_slice(&seal_legacy_slot(magic, seed, pin, SlotRole::Decoy).unwrap()),
            None => os_random_fill(&mut f[legacy_slot_range(1)]),
        }
        f
    }

    const MAIN: [u8; 32] = [0x11; 32];
    const DECOY: [u8; 32] = [0x22; 32];

    #[test]
    fn a_new_file_opens_with_its_password_only() {
        let f = seal_paired_wallet(&MAIN, "correct horse").unwrap();
        assert!(is_paired_wallet_bytes(&f));
        let o = open_paired_wallet(&f, "correct horse").unwrap();
        assert_eq!(o.seed.as_bytes(), &MAIN);
        assert_eq!(o.role, SlotRole::Alone);
        assert_eq!(
            open_paired_wallet(&f, "wrong").err(),
            Some(KeystoreError::InvalidPassword)
        );
        // The older reader opens it too.
        assert_eq!(
            open_wallet_bytes(&f, Some("correct horse"))
                .unwrap()
                .as_bytes(),
            &MAIN
        );
    }

    #[test]
    fn the_duress_pin_opens_the_decoy_and_the_password_the_wallet() {
        let f = seal_paired_wallet(&MAIN, "correct horse").unwrap();
        let f = set_decoy(&f, "correct horse", &DECOY, "2580").unwrap();
        let real = open_paired_wallet(&f, "correct horse").unwrap();
        assert_eq!(real.seed.as_bytes(), &MAIN);
        assert_eq!(real.role, SlotRole::Guarded);
        let decoy = open_paired_wallet(&f, "2580").unwrap();
        assert_eq!(decoy.seed.as_bytes(), &DECOY);
        assert_eq!(decoy.role, SlotRole::Decoy);
        assert_ne!(real.slot, decoy.slot);
        // The plain reader hands back whichever wallet the passphrase opens.
        assert_eq!(
            open_wallet_bytes(&f, Some("2580")).unwrap().as_bytes(),
            &DECOY
        );
    }

    #[test]
    fn files_with_and_without_a_decoy_have_the_same_shape() {
        let alone = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        let guarded = set_decoy(&alone, "pw-one", &DECOY, "9999").unwrap();
        assert_eq!(alone.len(), guarded.len());
        assert_eq!(alone[..KEYSTORE_HEADER_LEN], guarded[..KEYSTORE_HEADER_LEN]);
        assert_eq!(&alone[..8], b"XCRENC06");
        // Re-sealing uses fresh salt, so no slot survives byte for byte.
        assert_ne!(alone[slot_range(0)], guarded[slot_range(0)]);
        assert_ne!(alone[slot_range(1)], guarded[slot_range(1)]);
        // The wallet lands in either slot across many files.
        let mut seen = [false; 2];
        for _ in 0..16 {
            let f = seal_alone_in_slot(&MAIN, "pw", random_slot_index()).unwrap();
            seen[open_paired_wallet(&f, "pw").unwrap().slot.unwrap()] = true;
            if seen == [true, true] {
                break;
            }
        }
        assert_eq!(seen, [true, true]);
    }

    #[test]
    fn the_header_names_the_argon2id_cost_and_is_authenticated() {
        let f = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        let (_, p) = parse_keystore_header(&f).unwrap();
        assert_eq!(p, KEYSTORE_KDF);
        assert!(!keystore_needs_upgrade(&f));
        // Lowering the cost in the header makes the file stop opening (it is the AEAD's AD).
        let mut weak = f;
        weak[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            open_paired_wallet(&weak, "pw-one").err(),
            Some(KeystoreError::InvalidPassword)
        );
        // A header asking for absurd memory is refused before anything runs.
        let mut huge = f;
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            open_paired_wallet(&huge, "pw-one").err(),
            Some(KeystoreError::MalformedHeader)
        );
    }

    #[test]
    fn the_one_slot_argon2id_file_opens_and_is_upgraded_to_two_slots() {
        let one = seal_keystore(&MAIN, "pw-one").unwrap();
        assert_eq!(one.len(), ONE_SLOT_WALLET_LEN);
        assert!(is_argon2_one_slot_wallet_bytes(&one));
        assert!(is_encrypted_wallet_bytes(&one));
        assert_eq!(
            open_wallet_bytes(&one, Some("pw-one")).unwrap().as_bytes(),
            &MAIN
        );
        assert_eq!(
            open_wallet_bytes(&one, Some("nope")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        assert!(keystore_needs_upgrade(&one));
        let (o, new) = open_and_pair(&one, "pw-one").unwrap();
        assert_eq!(o.seed.as_bytes(), &MAIN);
        assert!(is_current_paired(&new.unwrap()));
    }

    #[test]
    fn legacy_two_slot_files_open_and_move_to_the_current_format() {
        for magic in [PAIRED_WALLET_MAGIC, PAIRED_HARDENED_WALLET_MAGIC] {
            // Without a decoy: upgraded on unlock, same slot, same wallet.
            let old = legacy_pair(&magic, (&MAIN, "pw-one"), None);
            assert!(is_paired_wallet_bytes(&old));
            assert!(keystore_needs_upgrade(&old));
            let (o, new) = open_and_pair(&old, "pw-one").unwrap();
            assert_eq!(o.seed.as_bytes(), &MAIN);
            let new = new.expect("upgraded");
            assert!(is_current_paired(&new));
            assert_eq!(open_paired_wallet(&new, "pw-one").unwrap().slot, Some(0));
            assert!(open_and_pair(&new, "pw-one").unwrap().1.is_none());

            // With a decoy: both open, neither can be moved alone, setting the PIN again moves both.
            let old = legacy_pair(&magic, (&MAIN, "pw-one"), Some((&DECOY, "2580")));
            let (real, none) = open_and_pair(&old, "pw-one").unwrap();
            assert_eq!(real.role, SlotRole::Guarded);
            assert!(none.is_none());
            assert_eq!(
                open_paired_wallet(&old, "2580").unwrap().seed.as_bytes(),
                &DECOY
            );
            assert_eq!(
                reseal_slot(&old, 0, &MAIN, "pw-two", SlotRole::Guarded).err(),
                Some(KeystoreError::LegacyDecoyNeedsPin)
            );
            let moved = set_decoy(&old, "pw-one", &DECOY, "2580").unwrap();
            assert!(is_current_paired(&moved));
            assert_eq!(
                open_paired_wallet(&moved, "2580").unwrap().role,
                SlotRole::Decoy
            );
            let cleared = clear_decoy(&old, "pw-one").unwrap();
            assert!(is_current_paired(&cleared));
            assert!(open_paired_wallet(&cleared, "2580").is_err());
        }
    }

    #[test]
    fn the_decoy_can_never_replace_the_wallet() {
        let f = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        let f = set_decoy(&f, "pw-one", &DECOY, "1357").unwrap();
        assert_eq!(
            set_decoy(&f, "1357", &[0x33; 32], "2468").err(),
            Some(DuressError::NotTheWallet)
        );
        assert_eq!(
            clear_decoy(&f, "1357").err(),
            Some(DuressError::NotTheWallet)
        );
        assert_eq!(
            open_paired_wallet(&f, "pw-one").unwrap().seed.as_bytes(),
            &MAIN
        );
    }

    #[test]
    fn setting_a_pin_refuses_mistakes() {
        let f = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        assert_eq!(
            set_decoy(&f, "pw-one", &DECOY, "123").err(),
            Some(DuressError::PinTooShort)
        );
        assert_eq!(
            set_decoy(&f, "pw-one", &DECOY, "pw-one").err(),
            Some(DuressError::PinIsPassword)
        );
        assert_eq!(
            set_decoy(&f, "nope", &DECOY, "4321").err(),
            Some(DuressError::WrongPassword)
        );
        assert_eq!(
            set_decoy(&f, "pw-one", &MAIN, "4321").err(),
            Some(DuressError::SameWallet)
        );
    }

    #[test]
    fn clearing_the_decoy_leaves_noise_and_the_wallet() {
        let f = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        let f = set_decoy(&f, "pw-one", &DECOY, "1357").unwrap();
        let f = clear_decoy(&f, "pw-one").unwrap();
        assert!(open_paired_wallet(&f, "1357").is_err());
        let o = open_paired_wallet(&f, "pw-one").unwrap();
        assert_eq!(o.role, SlotRole::Alone);
        assert_eq!(o.seed.as_bytes(), &MAIN);
    }

    #[test]
    fn a_one_slot_file_is_paired_on_open_and_reseal_keeps_the_other_slot() {
        let old = seal_legacy_xcrenc03(&MAIN, "pw-one", [7; 16], 1).unwrap();
        assert!(keystore_needs_upgrade(&old));
        let (o, new) = open_and_pair(&old, "pw-one").unwrap();
        let new = new.expect("converted");
        assert_eq!(o.seed.as_bytes(), &MAIN);
        assert!(open_and_pair(&new, "pw-one").unwrap().1.is_none());

        let guarded = set_decoy(&new, "pw-one", &DECOY, "8642").unwrap();
        let mine = open_paired_wallet(&guarded, "pw-one").unwrap();
        // A new password for the wallet keeps the decoy where it was.
        let moved = reseal_slot(&guarded, mine.slot.unwrap(), &MAIN, "pw-two", mine.role).unwrap();
        assert_eq!(
            open_paired_wallet(&moved, "pw-two").unwrap().role,
            SlotRole::Guarded
        );
        assert_eq!(
            open_paired_wallet(&moved, "8642").unwrap().seed.as_bytes(),
            &DECOY
        );
        assert!(open_paired_wallet(&moved, "pw-one").is_err());
    }

    /// The fixtures in `tests/vectors/wallet_files/`: one file of every version ever written.
    const FIXTURE_SEED: [u8; 32] = *b"credits wallet fixture seed 0001";
    const FIXTURE_DECOY: [u8; 32] = *b"credits wallet fixture decoy 001";
    const FIXTURE_PASS: &str = "correct horse battery staple";
    const FIXTURE_PIN: &str = "2580";

    const FROZEN: &str = "The current wallet file format (XCRENC06 / XCRENC05) no longer \
        serialises the fixed fixture to the same bytes. Wallet files in this format are on \
        users' disks: never change a format in place. Give the change the next version \
        (XCRENC07: raise xcr_secrets::key_file::SEALED_WALLET.newest), keep reading XCRENC06, \
        migrate it on open with a backup, and add a fixture for the new version \
        (docs/SECURITY.md, \"Wallet file versions\"). Never regenerate the existing fixtures.";

    /// Rebuilds a fixture's slot with the production sealing code and the salt it was sealed
    /// with.
    fn reseal(
        header: &[u8; KEYSTORE_HEADER_LEN],
        slot: &[u8],
        seed: &[u8; 32],
        pass: &str,
        role: u8,
    ) -> [u8; KEYSTORE_SLOT_LEN] {
        let salt: [u8; 16] = slot[..16].try_into().unwrap();
        crate::keystore::seal_keystore_slot_with_salt(header, seed, role, pass, salt).unwrap()
    }

    /// Proves CLAIM-WAL-01: the current format's serialisation of a fixed wallet never changes
    /// in place.
    #[test]
    fn the_current_wallet_file_format_has_not_changed() {
        use xcr_secrets::key_file::{PLAIN_WALLET, SEALED_WALLET};
        // The newest version each family knows is the one this build writes.
        assert_eq!(
            SEALED_WALLET.magic(SEALED_WALLET.newest).as_bytes(),
            PAIRED_ARGON2_WALLET_MAGIC,
            "{FROZEN}"
        );
        assert_eq!(
            PLAIN_WALLET.magic(PLAIN_WALLET.newest).as_bytes(),
            PLAIN_WALLET_MAGIC,
            "{FROZEN}"
        );
        assert_eq!(
            (KEYSTORE_HEADER_LEN, KEYSTORE_SLOT_LEN, PAIRED_WALLET_LEN),
            (20, 65, 150),
            "{FROZEN}"
        );

        for (fixture, decoy) in [
            (
                &include_bytes!("../tests/vectors/wallet_files/xcrenc06.wallet")[..],
                false,
            ),
            (
                &include_bytes!("../tests/vectors/wallet_files/xcrenc06-decoy.wallet")[..],
                true,
            ),
        ] {
            let (header, params) = crate::keystore::parse_keystore_header(fixture).unwrap();
            assert_eq!(
                header,
                keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, params),
                "{FROZEN}"
            );
            let mut rebuilt = [0u8; PAIRED_WALLET_LEN];
            rebuilt[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
            if decoy {
                let s0 = &fixture[slot_range(0)];
                let s1 = &fixture[slot_range(1)];
                rebuilt[slot_range(0)].copy_from_slice(&reseal(
                    &header,
                    s0,
                    &FIXTURE_SEED,
                    FIXTURE_PASS,
                    SlotRole::Guarded.code(),
                ));
                rebuilt[slot_range(1)].copy_from_slice(&reseal(
                    &header,
                    s1,
                    &FIXTURE_DECOY,
                    FIXTURE_PIN,
                    SlotRole::Decoy.code(),
                ));
            } else {
                // Slot 0 is random bytes; the wallet is in slot 1.
                rebuilt[slot_range(0)].copy_from_slice(&fixture[slot_range(0)]);
                let s1 = &fixture[slot_range(1)];
                rebuilt[slot_range(1)].copy_from_slice(&reseal(
                    &header,
                    s1,
                    &FIXTURE_SEED,
                    FIXTURE_PASS,
                    SlotRole::Alone.code(),
                ));
            }
            assert!(rebuilt[..] == fixture[..], "{FROZEN}");
            let opened = open_paired_wallet(fixture, FIXTURE_PASS).expect(FROZEN);
            assert_eq!(opened.seed.as_bytes(), &FIXTURE_SEED, "{FROZEN}");
            assert!(!keystore_needs_upgrade(fixture), "{FROZEN}");
        }

        // The one-slot form, still written by `seal_keystore`.
        let one = include_bytes!("../tests/vectors/wallet_files/xcrenc05.wallet");
        let (header, params) = crate::keystore::parse_keystore_header(one).unwrap();
        assert_eq!(
            header,
            keystore_header(&ONE_SLOT_WALLET_MAGIC, params),
            "{FROZEN}"
        );
        let mut rebuilt = header.to_vec();
        rebuilt.extend_from_slice(&reseal(
            &header,
            &one[KEYSTORE_HEADER_LEN..],
            &FIXTURE_SEED,
            FIXTURE_PASS,
            0,
        ));
        assert!(rebuilt[..] == one[..], "{FROZEN}");
        assert_eq!(
            open_wallet_bytes(one, Some(FIXTURE_PASS))
                .expect(FROZEN)
                .as_bytes(),
            &FIXTURE_SEED
        );
    }
}
