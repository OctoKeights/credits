//! How a wallet's keys are derived from its 32-byte master seed. This is the only place the
//! derivation tags appear; every wallet, signer and contract calls these functions.

use xcr_crypto::{Keypair, SignatureScheme, StealthKeypair, domain_hash};

/// Domain tag for the public pocket (spending and signing) key.
pub const POCKET_KEY_TAG: &str = "XCR.WALLET.POCKET_KEY.V1";
/// Domain tag for the private (stealth) receiving key.
pub const STEALTH_KEY_TAG: &str = "XCR.WALLET.STEALTH_KEY.V1";

/// The pocket key's 32-byte secret seed.
pub fn pocket_secret(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(POCKET_KEY_TAG, &[master_seed]).0
}

/// The wallet's pocket keypair: its public address and the key that signs its transactions.
pub fn pocket_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(
        SignatureScheme::PocketSchnorr25519,
        pocket_secret(master_seed),
    )
}

/// The wallet's stealth keypair: its private `xcrstealth1_` receiving address.
pub fn stealth_keypair(master_seed: &[u8; 32]) -> StealthKeypair {
    StealthKeypair::from_seed(&domain_hash(STEALTH_KEY_TAG, &[master_seed]).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_stable() {
        // Changing these would move every wallet's address: pin them.
        let seed = [42u8; 32];
        assert_eq!(
            pocket_keypair(&seed).address(),
            Keypair::from_seed(
                SignatureScheme::PocketSchnorr25519,
                domain_hash("XCR.WALLET.POCKET_KEY.V1", &[&seed]).0
            )
            .address()
        );
        assert_eq!(
            stealth_keypair(&seed).meta_address().to_uri(),
            StealthKeypair::from_seed(&domain_hash("XCR.WALLET.STEALTH_KEY.V1", &[&seed]).0)
                .meta_address()
                .to_uri()
        );
    }

    #[test]
    fn credit_wallet_uses_the_same_keys_as_every_other_wallet() {
        use xcr_types::Amount;
        let seed = [7u8; 32];
        let w = crate::CreditWallet::from_master_seed(
            seed,
            Amount::ZERO,
            Amount::ZERO,
            Amount::ZERO,
            86_400_000,
        );
        assert_eq!(w.pocket_address(), pocket_keypair(&seed).address());
        assert_eq!(
            w.stealth_meta_address().to_uri(),
            stealth_keypair(&seed).meta_address().to_uri()
        );
    }
}
