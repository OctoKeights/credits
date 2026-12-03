// SPDX-License-Identifier: Apache-2.0

//! Seed version marks ([`xcr_secrets::seed_version`]) and the check for a wallet file that gives
//! its seed away.

pub use xcr_secrets::seed_version::*;

/// `true` if `wallet_file` is an `XCRENC01` keystore whose clear-text salt is the first 16 bytes
/// of `seed`. Only earlier builds wrote such files, and anyone holding one can check guesses at
/// the seed offline, without the password.
#[must_use]
pub fn keystore_leaks_seed(wallet_file: &[u8], seed: &[u8; 32]) -> bool {
    crate::keystore::is_encrypted_wallet_bytes(wallet_file) && wallet_file[8..24] == seed[..16]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_mnemonic_24, encode_mnemonic_24, encrypt_wallet_seed};

    #[test]
    fn the_mark_survives_the_recovery_words() {
        let seed = new_master_seed();
        let restored = decode_mnemonic_24(&encode_mnemonic_24(&seed)).unwrap();
        assert_eq!(restored, seed);
        assert!(is_current_seed(&restored));
    }

    #[test]
    fn keystores_from_earlier_builds_are_recognised() {
        let seed = [9u8; 32];
        let mut old_salt = [0u8; 16];
        old_salt.copy_from_slice(&seed[..16]);
        let old = encrypt_wallet_seed(&seed, "pw", old_salt, 1).unwrap();
        let new = encrypt_wallet_seed(&seed, "pw", [3u8; 16], 1).unwrap();
        assert!(keystore_leaks_seed(&old, &seed));
        assert!(!keystore_leaks_seed(&new, &seed));
        assert!(!keystore_leaks_seed(b"XCRSEED1", &seed));
    }
}
