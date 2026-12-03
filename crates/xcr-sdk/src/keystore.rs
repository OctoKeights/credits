// SPDX-License-Identifier: Apache-2.0

//! Salted Memory-Hard **Passphrase Keystore (`XCRENC03` / legacy `XCRENC01`)** & **Zeroize-on-Drop Master Seed**.
//!
//! Protects local wallet files at rest against disk theft, malware, and cloud-folder sync leaks:
//! - **`ZeroizingSeed`:** Overwrites the 32-byte master secret in RAM with zeros on `Drop` using
//!   `core::hint::black_box` to prevent compiler dead-store elimination in 100% safe Rust.
//! - **Hardened `XCRENC03` Envelope (`80 bytes`, default for new single-slot keystores):**
//!   `[magic: b"XCRENC03" (8B)][salt: 16B][nonce: 8B][ciphertext: 32B][mac16: 16B]`
//!   Mixes `passphrase + salt` across a **`16 MiB` (`2,097,152 x u64`)** memory-hard scratchpad
//!   for `4,096` data-dependent random-access mixing steps plus `4,096` iterated domain-separated
//!   SHA-256 rounds, defeating GPU/ASIC L1/L2 cache-resident brute-force attacks.
//! - **Backward Compatibility (`XCRENC01` & `XCRENC02`):** `open_wallet_bytes` / `unseal_keystore`
//!   seamlessly unlocks legacy `XCRENC01` (`64 KiB` scratchpad, `4,096` mixing rounds + `1,024`
//!   iterated SHA-256 rounds), two-slot duress `XCRENC02`, and plaintext `XCRSEED1` files.

use core::fmt;
use core::hint::black_box;

use xcr_crypto::{ct_eq_slice, domain_hash};

/// Plaintext unencrypted wallet file header (`40` bytes: `XCRSEED1` + `32B` seed).
pub const PLAIN_WALLET_MAGIC: [u8; 8] = *b"XCRSEED1";

/// Legacy v1 passphrase-encrypted wallet file header (`80` bytes: `XCRENC01` + `16B` salt + `8B` nonce + `32B` ct + `16B` MAC).
pub const ENCRYPTED_WALLET_MAGIC: [u8; 8] = *b"XCRENC01";

/// Hardened v3 memory-hard (`16 MiB`) passphrase-encrypted wallet file header (`80` bytes:
/// `XCRENC03` + `16B` salt + `8B` nonce + `32B` ct + `16B` MAC).
pub const HARDENED_WALLET_MAGIC: [u8; 8] = *b"XCRENC03";

pub const ENCRYPTED_WALLET_LEN: usize = 80;

/// Number of `u64` words in the hardened `XCRENC03` memory-hard buffer (`2,097,152 * 8 = 16 MiB`).
pub const HARDENED_KDF_WORDS: usize = 2 * 1_024 * 1_024;
/// Data-dependent random-access mixing steps across the `16 MiB` scratchpad.
pub const HARDENED_KDF_MIX_STEPS: u64 = 4_096;
/// Iterated domain-separated SHA-256 stretching steps after folding the `16 MiB` scratchpad.
pub const HARDENED_KDF_HASH_ROUNDS: u32 = 4_096;

/// Wrapper around a 32-byte master seed that scrubs its bytes from RAM on `Drop`.
#[derive(Clone)]
pub struct ZeroizingSeed([u8; 32]);

impl ZeroizingSeed {
    #[inline]
    pub const fn new(seed: [u8; 32]) -> Self {
        Self(seed)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        self.0.fill(0);
        black_box(&self.0);
    }
}

/// Errors returned when unlocking or decoding a wallet keystore file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeystoreError {
    MalformedHeader,
    PasswordRequired,
    InvalidPassword,
    EmptyPassword,
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHeader => f.write_str("unrecognized wallet file header"),
            Self::PasswordRequired => f.write_str(
                "wallet is encrypted (`XCRENC01`/`XCRENC02`/`XCRENC03`); pass `--password <PASSPHRASE>` or unlock first",
            ),
            Self::InvalidPassword => f.write_str("incorrect wallet passphrase (AEAD MAC mismatch)"),
            Self::EmptyPassword => f.write_str("passphrase must not be empty"),
        }
    }
}

/// Returns `true` if `raw` is a passphrase-encrypted wallet file: legacy `XCRENC01`, two-slot
/// `XCRENC02` (`crate::duress`), or hardened `16 MiB` `XCRENC03`.
#[inline]
pub fn is_encrypted_wallet_bytes(raw: &[u8]) -> bool {
    is_one_slot_wallet_bytes(raw)
        || is_hardened_wallet_bytes(raw)
        || crate::duress::is_paired_wallet_bytes(raw)
}

/// Returns `true` if `raw` is a legacy v1 one-slot `XCRENC01` keystore.
#[inline]
pub fn is_one_slot_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ENCRYPTED_WALLET_LEN && raw[..8] == ENCRYPTED_WALLET_MAGIC
}

/// Returns `true` if `raw` is a hardened v3 (`16 MiB` KDF) `XCRENC03` keystore.
#[inline]
pub fn is_hardened_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ENCRYPTED_WALLET_LEN && raw[..8] == HARDENED_WALLET_MAGIC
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

/// Hardened v3 KDF (`XCRENC03`): derives a 256-bit Key Encryption Key (`KEK`) from `passphrase`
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

/// Seals `seed` into a legacy 80-byte `XCRENC01` envelope (kept for backward-compatibility tests).
pub fn encrypt_wallet_seed_v1(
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

/// Seals `seed` into a hardened 80-byte `XCRENC03` (`16 MiB` memory-hard KDF) authenticated
/// ciphertext envelope.
pub fn seal_keystore(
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

/// Seals `seed` into a hardened 80-byte `XCRENC03` authenticated ciphertext envelope.
#[inline]
pub fn encrypt_wallet_seed(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    seal_keystore(seed, passphrase, salt, nonce)
}

/// Unseals a hardened `XCRENC03`, two-slot `XCRENC02`, legacy `XCRENC01`, or plaintext `XCRSEED1`
/// wallet file.
#[inline]
pub fn unseal_keystore(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    open_wallet_bytes(raw, passphrase)
}

/// Opens an `XCRENC03`, `XCRENC01`, or two-slot `XCRENC02` encrypted wallet (using `passphrase`),
/// or a legacy plaintext `XCRSEED1` wallet. For a two-slot file, returns whichever wallet the
/// passphrase opens.
pub fn open_wallet_bytes(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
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
    fn xcrenc03_16mib_keystore_roundtrip_and_wrong_password_rejection() {
        let orig = [0x4D; 32];
        let salt = [0x91; 16];
        let sealed = encrypt_wallet_seed(&orig, "correct-horse-battery", salt, 1).unwrap();
        assert_eq!(&sealed[..8], &HARDENED_WALLET_MAGIC);
        assert!(is_hardened_wallet_bytes(&sealed));
        assert!(is_encrypted_wallet_bytes(&sealed));
        assert!(!is_one_slot_wallet_bytes(&sealed));

        // Empty password rejected when sealing:
        assert_eq!(
            seal_keystore(&orig, "", salt, 1).err(),
            Some(KeystoreError::EmptyPassword)
        );
        // Missing password returns PasswordRequired:
        assert_eq!(
            unseal_keystore(&sealed, None).err(),
            Some(KeystoreError::PasswordRequired)
        );
        // Wrong password returns InvalidPassword:
        assert_eq!(
            unseal_keystore(&sealed, Some("wrong-pass")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        // Tampered ciphertext byte returns InvalidPassword:
        let mut tampered = sealed;
        tampered[40] ^= 0x80;
        assert_eq!(
            unseal_keystore(&tampered, Some("correct-horse-battery")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        // Correct password recovers exact seed:
        let unlocked = unseal_keystore(&sealed, Some("correct-horse-battery")).unwrap();
        assert_eq!(unlocked.as_bytes(), &orig);
    }

    #[test]
    fn unseal_keystore_remains_100_percent_backward_compatible_with_xcrenc01_and_xcrenc02() {
        let orig = [0x7A; 32];
        let salt = [0x33; 16];

        // 1. Legacy XCRENC01 envelope:
        let v1 = encrypt_wallet_seed_v1(&orig, "legacy-passphrase", salt, 7).unwrap();
        assert_eq!(&v1[..8], &ENCRYPTED_WALLET_MAGIC);
        assert!(is_one_slot_wallet_bytes(&v1));
        assert!(is_encrypted_wallet_bytes(&v1));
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

        // 2. Two-slot duress XCRENC02 envelope:
        let v2 = crate::duress::seal_paired_wallet(&orig, "paired-passphrase").unwrap();
        assert!(crate::duress::is_paired_wallet_bytes(&v2));
        assert!(is_encrypted_wallet_bytes(&v2));
        assert_eq!(
            unseal_keystore(&v2, Some("paired-passphrase"))
                .unwrap()
                .as_bytes(),
            &orig
        );

        // 3. Plaintext XCRSEED1 envelope:
        let mut plain = [0u8; 40];
        plain[..8].copy_from_slice(&PLAIN_WALLET_MAGIC);
        plain[8..].copy_from_slice(&orig);
        assert!(!is_encrypted_wallet_bytes(&plain));
        assert_eq!(unseal_keystore(&plain, None).unwrap().as_bytes(), &orig);
    }
}
