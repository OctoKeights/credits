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

//! Wallet **keystore** (passphrase-sealed master seed) and the **zeroize-on-drop** seed type.
//!
//! Every wallet file written today is the two-slot `XCRENC06` file of [`crate::duress`]: a header
//! naming the key-derivation cost, then two sealed slots, one of which may be random bytes. This
//! module holds the pieces both file shapes share and the one-slot `XCRENC05` variant:
//!
//! ```text
//! header (20B): [magic (8B)][m_kib: u32 LE][t: u32 LE][p: u32 LE]
//! slot   (65B): [salt (16B)][ChaCha20-Poly1305(seed (32B) || role (1B)) (33B)][tag (16B)]
//! XCRENC05 = header + 1 slot = 85 bytes        XCRENC06 = header + 2 slots = 150 bytes
//! ```
//!
//! - **Key derivation:** Argon2id (RFC 9106, [`xcr_crypto::argon2`]) of the passphrase under the
//!   slot's random 16-byte salt, with the cost read from the header. New files use
//!   [`KEYSTORE_KDF`]: `m = 64 MiB`, `t = 3`, `p = 1`, the second of RFC 9106's recommended
//!   settings (§4) for machines that cannot spare 2 GiB, with one lane because the lanes run on
//!   one thread here, so more lanes would add no cost for an attacker. About 0.15 s per slot on a
//!   desktop core and well under a second on a current phone; a two-slot file costs two.
//! - **Sealing:** the derived key is used once (fresh salt every seal), so the AEAD nonce is zero.
//!   The header is the associated data, so a file whose cost was lowered no longer opens.
//! - **Cost limits:** the header is untrusted input. A file asking for more than
//!   [`KEYSTORE_KDF_MAX_KIB`] of memory or [`KEYSTORE_KDF_MAX_PASSES`] passes is refused as
//!   malformed instead of being run.
//! - **Older files** (`XCRENC01`, `XCRENC03`, and two-slot `XCRENC02` / `XCRENC04`, whose home-made
//!   scratchpad KDF is not memory-hard in practice) still open, read-only: nothing writes them, and
//!   [`keystore_needs_upgrade`] tells a caller to write the file again in the current format
//!   ([`crate::duress::open_and_pair`] does that on unlock).
//! - **Versions:** the 8-byte magic is the format version (`XCRSEED` + 1 digit, `XCRENC` + 2
//!   digits; [`xcr_secrets::key_file`]). A format never changes in place: a change gets the next
//!   number. A file whose number is above the newest this build knows is refused with
//!   [`KeystoreError::NewerFormat`] and never written over. The fixtures in
//!   `tests/vectors/wallet_files/` hold one file of every version ever written.
//! - **`ZeroizingSeed`:** overwrites the 32-byte master secret in RAM on `Drop`.

use core::fmt;
use core::hint::black_box;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{Argon2Params, ct_eq_slice, domain_hash, os_random_fill};
use xcr_secrets::key_file::{PLAIN_WALLET, SEALED_WALLET};

pub use xcr_secrets::passphrase::ZeroizingPassphrase;
pub use xcr_secrets::zeroizing_seed::*;

/// Plaintext unencrypted wallet file header (`40` bytes: `XCRSEED1` + `32B` seed).
pub const PLAIN_WALLET_MAGIC: [u8; 8] = *b"XCRSEED1";

/// Legacy v1 one-slot header (`80` bytes, `64 KiB` home-made KDF). Read-only.
pub const ENCRYPTED_WALLET_MAGIC: [u8; 8] = *b"XCRENC01";

/// Legacy v3 one-slot header (`80` bytes, `16 MiB` home-made KDF). Read-only.
pub const HARDENED_WALLET_MAGIC: [u8; 8] = *b"XCRENC03";

/// Length of a legacy one-slot `XCRENC01` / `XCRENC03` file.
pub const ENCRYPTED_WALLET_LEN: usize = 80;

/// One-slot Argon2id keystore header (`XCRENC05`, [`ONE_SLOT_WALLET_LEN`] bytes).
pub const ONE_SLOT_WALLET_MAGIC: [u8; 8] = *b"XCRENC05";

/// Header of an Argon2id keystore: magic, then `m_kib`, `t` and `p` as little-endian `u32`.
pub const KEYSTORE_HEADER_LEN: usize = 8 + 4 + 4 + 4;

/// One Argon2id-sealed slot: salt, sealed `seed || role`, tag.
pub const KEYSTORE_SLOT_LEN: usize = 16 + 33 + 16;

/// A whole one-slot `XCRENC05` file.
pub const ONE_SLOT_WALLET_LEN: usize = KEYSTORE_HEADER_LEN + KEYSTORE_SLOT_LEN;

/// The Argon2id cost every new keystore is sealed with: 64 MiB, 3 passes, 1 lane (see the module
/// docs for why).
pub const KEYSTORE_KDF: Argon2Params = Argon2Params {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

/// Most memory a keystore header may ask for (1 GiB). Above this the file is refused unopened.
pub const KEYSTORE_KDF_MAX_KIB: u32 = 1024 * 1024;
/// Most passes a keystore header may ask for.
pub const KEYSTORE_KDF_MAX_PASSES: u32 = 64;
/// Most lanes a keystore header may ask for.
pub const KEYSTORE_KDF_MAX_LANES: u32 = 16;

/// Number of `u64` words in the legacy `XCRENC03` buffer (`2,097,152 * 8 = 16 MiB`).
pub const HARDENED_KDF_WORDS: usize = 2 * 1_024 * 1_024;
/// Legacy `XCRENC03` mixing steps.
pub const HARDENED_KDF_MIX_STEPS: u64 = 4_096;
/// Legacy `XCRENC03` SHA-256 stretching steps.
pub const HARDENED_KDF_HASH_ROUNDS: u32 = 4_096;

/// Errors returned when unlocking or decoding a wallet keystore file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeystoreError {
    MalformedHeader,
    PasswordRequired,
    InvalidPassword,
    EmptyPassword,
    /// An older two-slot file whose other slot holds a decoy. It can only move to the current
    /// format when both slots are sealed again, which needs the duress PIN too: set the duress
    /// PIN again ([`crate::duress::set_decoy`]) or remove it ([`crate::duress::clear_decoy`]).
    LegacyDecoyNeedsPin,
    /// A wallet file written by a newer version of Credits (its magic, such as `XCRENC07`). This
    /// build cannot read it, and must not write over it: the user upgrades instead.
    NewerFormat([u8; 8]),
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHeader => f.write_str("unrecognized wallet file header"),
            Self::PasswordRequired => f.write_str(
                "wallet is encrypted; give its passphrase (`--password-stdin`, or type it when asked)",
            ),
            Self::InvalidPassword => f.write_str("incorrect wallet passphrase (AEAD MAC mismatch)"),
            Self::EmptyPassword => f.write_str("passphrase must not be empty"),
            Self::LegacyDecoyNeedsPin => f.write_str(
                "this wallet file is in an older format and has a duress PIN; set the duress PIN again (or remove it) to move the file to the current format before changing the password",
            ),
            Self::NewerFormat(magic) => write!(
                f,
                "this wallet file was written by a newer version of Credits (format {}); upgrade Credits to open it. The file was left as it is",
                String::from_utf8_lossy(magic)
            ),
        }
    }
}

/// The magic of a wallet file written by a newer version of Credits than this one: `XCRSEED`
/// above 1 or `XCRENC` above 06 ([`xcr_secrets::key_file::PLAIN_WALLET`] and
/// [`xcr_secrets::key_file::SEALED_WALLET`]). `None` for every file this build reads, and for
/// anything that is not a wallet file.
pub fn newer_wallet_format(raw: &[u8]) -> Option<[u8; 8]> {
    let newer =
        PLAIN_WALLET.newer_version(raw).is_some() || SEALED_WALLET.newer_version(raw).is_some();
    newer.then(|| raw[..8].try_into().expect("an 8-byte magic"))
}

/// Returns `true` if `raw` is a passphrase-encrypted wallet file of any version: one-slot
/// `XCRENC05` / `XCRENC03` / `XCRENC01` or two-slot `XCRENC06` / `XCRENC04` / `XCRENC02`.
#[inline]
pub fn is_encrypted_wallet_bytes(raw: &[u8]) -> bool {
    is_one_slot_wallet_bytes(raw)
        || is_hardened_wallet_bytes(raw)
        || is_argon2_one_slot_wallet_bytes(raw)
        || crate::duress::is_paired_wallet_bytes(raw)
}

/// Returns `true` if `raw` is a legacy v1 one-slot `XCRENC01` keystore.
#[inline]
pub fn is_one_slot_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ENCRYPTED_WALLET_LEN && raw[..8] == ENCRYPTED_WALLET_MAGIC
}

/// Returns `true` if `raw` is a legacy v3 (`16 MiB` home-made KDF) `XCRENC03` keystore.
#[inline]
pub fn is_hardened_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ENCRYPTED_WALLET_LEN && raw[..8] == HARDENED_WALLET_MAGIC
}

/// Returns `true` if `raw` is a one-slot Argon2id `XCRENC05` keystore.
#[inline]
pub fn is_argon2_one_slot_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ONE_SLOT_WALLET_LEN && raw[..8] == ONE_SLOT_WALLET_MAGIC
}

/// `true` when `raw` should be written again in the current format: any encrypted file that is not
/// a two-slot `XCRENC06` file sealed with at least [`KEYSTORE_KDF`]'s memory and passes. A plain
/// (`XCRSEED1`) file is not "encrypted" and returns `false`; encrypting it is the user's choice.
pub fn keystore_needs_upgrade(raw: &[u8]) -> bool {
    if !is_encrypted_wallet_bytes(raw) {
        return false;
    }
    if raw.len() != crate::duress::PAIRED_WALLET_LEN
        || raw[..8] != crate::duress::PAIRED_ARGON2_WALLET_MAGIC
    {
        return true;
    }
    match parse_keystore_header(raw) {
        Some((_, p)) => p.m_kib < KEYSTORE_KDF.m_kib || p.t < KEYSTORE_KDF.t,
        None => true,
    }
}

/// The 20-byte header of an Argon2id keystore with `magic` and cost `params`.
pub fn keystore_header(magic: &[u8; 8], params: Argon2Params) -> [u8; KEYSTORE_HEADER_LEN] {
    let mut h = [0u8; KEYSTORE_HEADER_LEN];
    h[..8].copy_from_slice(magic);
    h[8..12].copy_from_slice(&params.m_kib.to_le_bytes());
    h[12..16].copy_from_slice(&params.t.to_le_bytes());
    h[16..20].copy_from_slice(&params.p.to_le_bytes());
    h
}

/// Reads an Argon2id keystore header: its bytes and cost. `None` if `raw` is too short or the
/// cost is outside RFC 9106's limits or above [`KEYSTORE_KDF_MAX_KIB`] /
/// [`KEYSTORE_KDF_MAX_PASSES`] / [`KEYSTORE_KDF_MAX_LANES`].
pub fn parse_keystore_header(raw: &[u8]) -> Option<([u8; KEYSTORE_HEADER_LEN], Argon2Params)> {
    let h: [u8; KEYSTORE_HEADER_LEN] = raw.get(..KEYSTORE_HEADER_LEN)?.try_into().ok()?;
    let word = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().expect("4 bytes"));
    let params = Argon2Params {
        m_kib: word(8),
        t: word(12),
        p: word(16),
    };
    if params.validate().is_err()
        || params.m_kib > KEYSTORE_KDF_MAX_KIB
        || params.t > KEYSTORE_KDF_MAX_PASSES
        || params.p > KEYSTORE_KDF_MAX_LANES
    {
        return None;
    }
    Some((h, params))
}

/// The slot key: Argon2id of `passphrase` under `salt` at `params`, bound to the keystore purpose.
pub fn derive_keystore_key(
    passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<[u8; 32], KeystoreError> {
    let mut out = [0u8; 32];
    xcr_crypto::argon2(
        xcr_crypto::Argon2Variant::Id,
        params,
        passphrase.as_bytes(),
        salt,
        &[],
        b"XCR.KEYSTORE.ARGON2ID.V1",
        &mut out,
    )
    .map_err(|_| KeystoreError::MalformedHeader)?;
    Ok(out)
}

/// Seals `seed` and its `role` byte under `passphrase` as one Argon2id slot of the file whose
/// header is `header`. A fresh random salt every time, so the key is never reused and the nonce
/// can be zero.
pub fn seal_keystore_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    seed: &[u8; 32],
    role: u8,
    passphrase: &str,
) -> Result<[u8; KEYSTORE_SLOT_LEN], KeystoreError> {
    let mut salt = [0u8; 16];
    os_random_fill(&mut salt);
    seal_keystore_slot_with_salt(header, seed, role, passphrase, salt)
}

/// [`seal_keystore_slot`] with the salt given. Only the frozen-format tests choose the salt: a
/// salt must be fresh for every seal.
pub(crate) fn seal_keystore_slot_with_salt(
    header: &[u8; KEYSTORE_HEADER_LEN],
    seed: &[u8; 32],
    role: u8,
    passphrase: &str,
    salt: [u8; 16],
) -> Result<[u8; KEYSTORE_SLOT_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let (_, params) = parse_keystore_header(header).ok_or(KeystoreError::MalformedHeader)?;
    let mut key = derive_keystore_key(passphrase, &salt, params)?;
    let mut body = [0u8; 33];
    body[..32].copy_from_slice(seed);
    body[32] = role;
    let tag = seal_in_place(&key, &[0u8; 12], header, &mut body);
    wipe32(&mut key);
    let mut out = [0u8; KEYSTORE_SLOT_LEN];
    out[..16].copy_from_slice(&salt);
    out[16..49].copy_from_slice(&body);
    out[49..].copy_from_slice(&tag);
    Ok(out)
}

/// Tries `passphrase` on one Argon2id slot. Returns the seed and role byte, or `None` if the
/// passphrase is wrong (or the slot is random bytes). Always runs the full key derivation.
pub fn open_keystore_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    slot: &[u8],
    passphrase: &str,
) -> Result<Option<(ZeroizingSeed, u8)>, KeystoreError> {
    let (_, params) = parse_keystore_header(header).ok_or(KeystoreError::MalformedHeader)?;
    if slot.len() != KEYSTORE_SLOT_LEN {
        return Err(KeystoreError::MalformedHeader);
    }
    let salt: [u8; 16] = slot[..16].try_into().expect("16 bytes");
    let tag: [u8; 16] = slot[49..].try_into().expect("16 bytes");
    let mut body = [0u8; 33];
    body.copy_from_slice(&slot[16..49]);
    let mut key = derive_keystore_key(passphrase, &salt, params)?;
    let ok = open_in_place(&key, &[0u8; 12], header, &mut body, &tag);
    wipe32(&mut key);
    if !ok {
        return Ok(None);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&body[..32]);
    let role = body[32];
    body.fill(0);
    black_box(&mut body);
    Ok(Some((ZeroizingSeed::new(seed), role)))
}

fn wipe32(k: &mut [u8; 32]) {
    k.fill(0);
    black_box(k);
}

/// Seals `seed` into a one-slot Argon2id `XCRENC05` file at [`KEYSTORE_KDF`].
///
/// Wallet files should use the two-slot [`crate::duress::seal_paired_wallet`] instead, so that a
/// file with a duress PIN looks like every other; this one-slot form is for keystores that never
/// carry a decoy (a server's hot wallet, an export).
pub fn seal_keystore(
    seed: &[u8; 32],
    passphrase: &str,
) -> Result<[u8; ONE_SLOT_WALLET_LEN], KeystoreError> {
    let header = keystore_header(&ONE_SLOT_WALLET_MAGIC, KEYSTORE_KDF);
    let slot = seal_keystore_slot(&header, seed, 0, passphrase)?;
    let mut out = [0u8; ONE_SLOT_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[KEYSTORE_HEADER_LEN..].copy_from_slice(&slot);
    Ok(out)
}

/// Legacy v1/v2 KDF: derives a 256-bit Key Encryption Key (`KEK`) from `passphrase` and `salt`
/// using a `64 KiB` (`8,192 x u64`) scratchpad (`4,096` mixing rounds) + `1,024` iterated
/// domain-separated SHA-256 rounds. Kept byte-for-byte unchanged for `XCRENC01` and `XCRENC02`
/// backward compatibility.
pub fn derive_passphrase_kek(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let seed0 = domain_hash(
        "XCR.KEYSTORE.KDF_INIT.V1",
        &[passphrase.as_bytes(), salt.as_slice()],
    )
    .0;

    // 64 KiB (`8,192` u64 words) data-dependent scratchpad mixing:
    const WORDS: usize = 8_192;
    const MASK: usize = WORDS - 1;
    let mut pad = vec![0u64; WORDS];
    let mut s0 = u64::from_le_bytes(seed0[0..8].try_into().unwrap());
    let mut s1 = u64::from_le_bytes(seed0[8..16].try_into().unwrap());
    let mut s2 = u64::from_le_bytes(seed0[16..24].try_into().unwrap());
    let mut s3 = u64::from_le_bytes(seed0[24..32].try_into().unwrap());

    for slot in &mut pad {
        s0 = s0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        s1 ^= s0.rotate_left(17);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(31);
        *slot = s0 ^ s3;
    }

    let mut acc = s0 ^ s1 ^ s2 ^ s3;
    for r in 0..4_096u64 {
        let idx = (acc as usize) & MASK;
        let val = pad[idx];
        acc = acc
            .wrapping_mul(0x517c_c1b7_2722_0a95)
            .wrapping_add(val ^ r)
            .rotate_left(23);
        pad[(idx.wrapping_add(r as usize)) & MASK] = val.wrapping_add(acc);
    }

    let mut cur = domain_hash(
        "XCR.KEYSTORE.KDF_FOLD.V1",
        &[&seed0, salt.as_slice(), &acc.to_le_bytes()],
    )
    .0;
    for round in 0..1_024u32 {
        cur = domain_hash(
            "XCR.KEYSTORE.KDF_ITER.V1",
            &[&cur, salt.as_slice(), &round.to_le_bytes()],
        )
        .0;
    }
    black_box(&mut pad).fill(0);
    cur
}

/// Legacy v3 KDF (`XCRENC03` / `XCRENC04`), kept only to open files earlier builds wrote: derives a 256-bit Key Encryption Key (`KEK`) from `passphrase`
/// and `salt` across a **`16 MiB` (`2,097,152 x u64`)** memory-hard scratchpad (`4,096`
/// data-dependent random-access mixing steps across the full buffer + `4,096` iterated
/// domain-separated SHA-256 rounds).
pub fn derive_passphrase_kek_v3(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    const MASK: usize = HARDENED_KDF_WORDS - 1;
    let seed0 = domain_hash(
        "XCR.KEYSTORE.KDF_INIT.V3",
        &[passphrase.as_bytes(), salt.as_slice()],
    )
    .0;

    let mut pad = vec![0u64; HARDENED_KDF_WORDS];
    let mut s0 = u64::from_le_bytes(seed0[0..8].try_into().unwrap());
    let mut s1 = u64::from_le_bytes(seed0[8..16].try_into().unwrap());
    let mut s2 = u64::from_le_bytes(seed0[16..24].try_into().unwrap());
    let mut s3 = u64::from_le_bytes(seed0[24..32].try_into().unwrap());

    // 8-way unrolled fill of the 16 MiB (`2,097,152 x u64`) buffer so debug builds stay fast (<15ms)
    // while populating every single cache line across 16 MiB with key-dependent state:
    for block in pad.as_chunks_mut::<8>().0 {
        s0 = s0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        s1 ^= s0.rotate_left(17);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(31);
        block[0] = s0 ^ s3;
        block[1] = s1.wrapping_add(s2);
        s0 = s0.wrapping_add(0xbf58_476d_1ce4_e5b9);
        s1 ^= s0.rotate_left(29);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(13);
        block[2] = s0 ^ s2;
        block[3] = s1 ^ s3;
        s0 = s0.wrapping_add(0x94d0_49bb_1331_11eb);
        s1 ^= s0.rotate_left(23);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(41);
        block[4] = s0.wrapping_add(s3);
        block[5] = s2 ^ s1;
        block[6] = s3.rotate_left(11) ^ s0;
        block[7] = s2.rotate_left(37) ^ s1;
    }

    // 4,096 data-dependent random-access read-modify-write steps across the full 16 MiB buffer:
    let mut acc = s0 ^ s1 ^ s2 ^ s3;
    for r in 0..HARDENED_KDF_MIX_STEPS {
        let idx_a = (acc as usize) & MASK;
        let idx_b = ((acc >> 21) as usize ^ idx_a.wrapping_mul(13)) & MASK;
        let va = pad[idx_a];
        let vb = pad[idx_b];
        acc = acc
            .wrapping_mul(0x517c_c1b7_2722_0a95)
            .wrapping_add(va ^ vb.rotate_left(19) ^ r)
            .rotate_left(23);
        pad[(idx_a.wrapping_add(r as usize)) & MASK] = va.wrapping_add(acc);
        pad[idx_b] = vb ^ acc.rotate_left(11);
    }

    // Fold 64 strided words spanning all 16 MiB into the digest state:
    let mut fold_bytes = [0u8; 512];
    let stride = HARDENED_KDF_WORDS / 64;
    for (i, dst) in fold_bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let pick = (i * stride + ((acc as usize) & (stride - 1))) & MASK;
        *dst = pad[pick].to_le_bytes();
    }

    let mut cur = domain_hash(
        "XCR.KEYSTORE.KDF_FOLD.V3",
        &[&seed0, salt.as_slice(), &acc.to_le_bytes(), &fold_bytes],
    )
    .0;
    for round in 0..HARDENED_KDF_HASH_ROUNDS {
        cur = domain_hash(
            "XCR.KEYSTORE.KDF_ITER.V3",
            &[&cur, salt.as_slice(), &round.to_le_bytes()],
        )
        .0;
    }
    black_box(&mut pad).fill(0);
    black_box(&mut fold_bytes).fill(0);
    cur
}

/// Writes a legacy 80-byte `XCRENC01` file. Nothing in Credits writes this format any more; this
/// exists so tests can build the files earlier builds left on disk and check they still open and
/// are upgraded.
pub fn seal_legacy_xcrenc01(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut kek = derive_passphrase_kek(passphrase, &salt);
    let nonce_bytes = nonce.to_le_bytes();
    let ks = domain_hash("XCR.KEYSTORE.STREAM.V1", &[&kek, &salt, &nonce_bytes]).0;
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    let mac = domain_hash(
        "XCR.KEYSTORE.MAC.V1",
        &[&kek, &ENCRYPTED_WALLET_MAGIC, &salt, &nonce_bytes, &ct],
    )
    .0;
    kek.fill(0);
    black_box(&kek);

    let mut out = [0u8; ENCRYPTED_WALLET_LEN];
    out[0..8].copy_from_slice(&ENCRYPTED_WALLET_MAGIC);
    out[8..24].copy_from_slice(&salt);
    out[24..32].copy_from_slice(&nonce_bytes);
    out[32..64].copy_from_slice(&ct);
    out[64..80].copy_from_slice(&mac[..16]);
    Ok(out)
}

/// Writes a legacy 80-byte `XCRENC03` file. Nothing in Credits writes this format any more; this
/// exists so tests can build the files earlier builds left on disk and check they still open and
/// are upgraded. New wallet files: [`crate::duress::seal_paired_wallet`].
pub fn seal_legacy_xcrenc03(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut kek = derive_passphrase_kek_v3(passphrase, &salt);
    let nonce_bytes = nonce.to_le_bytes();
    let ks = domain_hash("XCR.KEYSTORE.STREAM.V3", &[&kek, &salt, &nonce_bytes]).0;
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    let mac = domain_hash(
        "XCR.KEYSTORE.MAC.V3",
        &[&kek, &HARDENED_WALLET_MAGIC, &salt, &nonce_bytes, &ct],
    )
    .0;
    kek.fill(0);
    black_box(&kek);

    let mut out = [0u8; ENCRYPTED_WALLET_LEN];
    out[0..8].copy_from_slice(&HARDENED_WALLET_MAGIC);
    out[8..24].copy_from_slice(&salt);
    out[24..32].copy_from_slice(&nonce_bytes);
    out[32..64].copy_from_slice(&ct);
    out[64..80].copy_from_slice(&mac[..16]);
    Ok(out)
}

/// Transitional name for [`seal_legacy_xcrenc03`]. Nothing in this workspace calls it; it stays
/// only until the gateway (`live_wallet`) and the mobile app's tests, which still call it, move
/// to [`crate::duress::seal_paired_wallet`] and [`seal_legacy_xcrenc03`]. It writes the legacy
/// format: do not use it to save a wallet.
#[doc(hidden)]
#[inline]
pub fn encrypt_wallet_seed(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    seal_legacy_xcrenc03(seed, passphrase, salt, nonce)
}

/// Unseals any wallet file: see [`open_wallet_bytes`].
#[inline]
pub fn unseal_keystore(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    open_wallet_bytes(raw, passphrase)
}

/// Opens any wallet file with `passphrase`: two-slot `XCRENC06` / `XCRENC04` / `XCRENC02`, one-slot
/// `XCRENC05` / `XCRENC03` / `XCRENC01`, or plaintext `XCRSEED1`. For a two-slot file, returns
/// whichever wallet the passphrase opens. It never writes: see [`keystore_needs_upgrade`].
pub fn open_wallet_bytes(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if raw.len() == 40 && raw[..8] == PLAIN_WALLET_MAGIC {
        let mut s = [0u8; 32];
        s.copy_from_slice(&raw[8..40]);
        return Ok(ZeroizingSeed::new(s));
    }
    if crate::duress::is_paired_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return crate::duress::open_paired_wallet(raw, pass).map(|o| o.seed);
    }
    if is_argon2_one_slot_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        let (header, _) = parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
        return open_keystore_slot(&header, &raw[KEYSTORE_HEADER_LEN..], pass)?
            .map(|(seed, _)| seed)
            .ok_or(KeystoreError::InvalidPassword);
    }
    if is_hardened_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[8..24]);
        let mut nonce_bytes = [0u8; 8];
        nonce_bytes.copy_from_slice(&raw[24..32]);
        let ct = &raw[32..64];
        let tag = &raw[64..80];

        let mut kek = derive_passphrase_kek_v3(pass, &salt);
        let expected_mac = domain_hash(
            "XCR.KEYSTORE.MAC.V3",
            &[&kek, &HARDENED_WALLET_MAGIC, &salt, &nonce_bytes, ct],
        )
        .0;
        if !ct_eq_slice(tag, &expected_mac[..16]) {
            kek.fill(0);
            black_box(&kek);
            return Err(KeystoreError::InvalidPassword);
        }
        let ks = domain_hash("XCR.KEYSTORE.STREAM.V3", &[&kek, &salt, &nonce_bytes]).0;
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = ct[i] ^ ks[i];
        }
        kek.fill(0);
        black_box(&kek);
        return Ok(ZeroizingSeed::new(seed));
    }
    if is_one_slot_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[8..24]);
        let mut nonce_bytes = [0u8; 8];
        nonce_bytes.copy_from_slice(&raw[24..32]);
        let ct = &raw[32..64];
        let tag = &raw[64..80];

        let mut kek = derive_passphrase_kek(pass, &salt);
        let expected_mac = domain_hash(
            "XCR.KEYSTORE.MAC.V1",
            &[&kek, &ENCRYPTED_WALLET_MAGIC, &salt, &nonce_bytes, ct],
        )
        .0;
        if !ct_eq_slice(tag, &expected_mac[..16]) {
            kek.fill(0);
            black_box(&kek);
            return Err(KeystoreError::InvalidPassword);
        }
        let ks = domain_hash("XCR.KEYSTORE.STREAM.V1", &[&kek, &salt, &nonce_bytes]).0;
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = ct[i] ^ ks[i];
        }
        kek.fill(0);
        black_box(&kek);
        return Ok(ZeroizingSeed::new(seed));
    }
    Err(KeystoreError::MalformedHeader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_xcrenc03_files_still_open_and_ask_to_be_upgraded() {
        let orig = [0x4D; 32];
        let salt = [0x91; 16];
        let sealed = seal_legacy_xcrenc03(&orig, "correct-horse-battery", salt, 1).unwrap();
        assert_eq!(&sealed[..8], &HARDENED_WALLET_MAGIC);
        assert!(is_hardened_wallet_bytes(&sealed));
        assert!(is_encrypted_wallet_bytes(&sealed));
        assert!(keystore_needs_upgrade(&sealed));
        assert_eq!(
            unseal_keystore(&sealed, None).err(),
            Some(KeystoreError::PasswordRequired)
        );
        assert_eq!(
            unseal_keystore(&sealed, Some("wrong-pass")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        let mut tampered = sealed;
        tampered[40] ^= 0x80;
        assert_eq!(
            unseal_keystore(&tampered, Some("correct-horse-battery")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        let unlocked = unseal_keystore(&sealed, Some("correct-horse-battery")).unwrap();
        assert_eq!(unlocked.as_bytes(), &orig);
    }

    #[test]
    fn xcrenc05_seals_with_argon2id_and_refuses_tampering() {
        let orig = [0x5A; 32];
        assert_eq!(
            seal_keystore(&orig, "").err(),
            Some(KeystoreError::EmptyPassword)
        );
        let f = seal_keystore(&orig, "pw").unwrap();
        assert_eq!(&f[..8], &ONE_SLOT_WALLET_MAGIC);
        assert_eq!(parse_keystore_header(&f).unwrap().1, KEYSTORE_KDF);
        // The salt is fresh every time.
        assert_ne!(f, seal_keystore(&orig, "pw").unwrap());
        for i in [10, 20, 40, 60, ONE_SLOT_WALLET_LEN - 1] {
            let mut t = f;
            t[i] ^= 1;
            assert!(open_wallet_bytes(&t, Some("pw")).is_err(), "byte {i}");
        }
        assert_eq!(open_wallet_bytes(&f, Some("pw")).unwrap().as_bytes(), &orig);
    }

    #[test]
    fn the_slot_key_is_argon2id_of_the_passphrase() {
        // Small cost so the check runs quickly; the derivation is the RFC 9106 function bound to
        // the keystore purpose, so a different purpose (no AD) gives a different key.
        let p = Argon2Params {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        let k = derive_keystore_key("pw", &[7; 16], p).unwrap();
        let plain: [u8; 32] = xcr_crypto::argon2id(p, b"pw", &[7; 16]).unwrap();
        assert_ne!(k, plain);
        let mut with_ad = [0u8; 32];
        xcr_crypto::argon2(
            xcr_crypto::Argon2Variant::Id,
            p,
            b"pw",
            &[7; 16],
            &[],
            b"XCR.KEYSTORE.ARGON2ID.V1",
            &mut with_ad,
        )
        .unwrap();
        assert_eq!(k, with_ad);
    }

    #[test]
    fn every_older_format_still_opens() {
        let orig = [0x7A; 32];
        let salt = [0x33; 16];

        let v1 = seal_legacy_xcrenc01(&orig, "legacy-passphrase", salt, 7).unwrap();
        assert_eq!(&v1[..8], &ENCRYPTED_WALLET_MAGIC);
        assert!(is_one_slot_wallet_bytes(&v1));
        assert!(is_encrypted_wallet_bytes(&v1));
        assert!(keystore_needs_upgrade(&v1));
        assert_eq!(
            unseal_keystore(&v1, Some("wrong")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        assert_eq!(
            unseal_keystore(&v1, Some("legacy-passphrase"))
                .unwrap()
                .as_bytes(),
            &orig
        );

        let v6 = crate::duress::seal_paired_wallet(&orig, "paired-passphrase").unwrap();
        assert!(crate::duress::is_paired_wallet_bytes(&v6));
        assert!(is_encrypted_wallet_bytes(&v6));
        assert!(!keystore_needs_upgrade(&v6));
        assert_eq!(
            unseal_keystore(&v6, Some("paired-passphrase"))
                .unwrap()
                .as_bytes(),
            &orig
        );

        let mut plain = [0u8; 40];
        plain[..8].copy_from_slice(&PLAIN_WALLET_MAGIC);
        plain[8..].copy_from_slice(&orig);
        assert!(!is_encrypted_wallet_bytes(&plain));
        assert!(!keystore_needs_upgrade(&plain));
        assert_eq!(unseal_keystore(&plain, None).unwrap().as_bytes(), &orig);
    }
}
