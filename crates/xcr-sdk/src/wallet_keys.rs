// SPDX-License-Identifier: Apache-2.0

//! How a wallet's keys are derived from its 32-byte master seed. This is the only place the
//! derivation tags appear; every wallet, signer and contract calls these functions.

use xcr_consensus::NetworkProfile;
use xcr_crypto::{Keypair, PublicKey, Signature, SignatureScheme, StealthKeypair, domain_hash};
use xcr_types::{Address, Hash32, TransactionKind};

/// Domain tag for the public pocket (spending and signing) key.
pub const POCKET_KEY_TAG: &str = "XCR.WALLET.POCKET_KEY.V1";
/// Domain tag for the private (stealth) receiving key.
pub const STEALTH_KEY_TAG: &str = "XCR.WALLET.STEALTH_KEY.V1";

/// Domain tag for a wallet's seed on one network.
pub const NETWORK_SEED_TAG: &str = "XCR.WALLET.NETWORK_SEED.V1";

/// The seed a wallet uses on `network`: every key it signs or receives with there comes from
/// this, never from the master seed directly. So one recovery phrase gives different keys and
/// addresses on mainnet, the practice network and a local devnet, and a payment signed on one
/// network can never be replayed on another (signed messages don't name the network; the keys
/// that sign them do).
///
/// Apps pass this seed to every key derivation and SDK call that takes a "master seed". Only
/// the recovery phrase, backups, wallet-file encryption and the release key use the master seed
/// itself, so the one phrase still restores the wallet on every network.
pub fn network_seed(master_seed: &[u8; 32], network: NetworkProfile) -> [u8; 32] {
    domain_hash(
        NETWORK_SEED_TAG,
        &[network.chain_id().as_bytes(), master_seed],
    )
    .0
}

/// An unlocked wallet in an app: its master seed and the seed for the network in use
/// ([`network_seed`]). [`Self::as_bytes`] is the network's seed, so code that signs, receives or
/// shows an address uses the right keys without knowing about networks; the master seed is only
/// for the recovery words and the wallet file ([`Self::master`]). Both are wiped on drop.
pub struct UnlockedSeed {
    master: crate::ZeroizingSeed,
    keys: crate::ZeroizingSeed,
    network: NetworkProfile,
}

impl UnlockedSeed {
    pub fn new(master: crate::ZeroizingSeed, network: NetworkProfile) -> Self {
        let keys = crate::ZeroizingSeed::new(network_seed(master.as_bytes(), network));
        Self {
            master,
            keys,
            network,
        }
    }

    /// The seed for the network in use: what every key comes from.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.keys.as_bytes()
    }

    /// The master seed, the same on every network: recovery words and wallet files only.
    pub fn master(&self) -> &[u8; 32] {
        self.master.as_bytes()
    }

    pub fn network(&self) -> NetworkProfile {
        self.network
    }

    /// Switches to `network`'s keys.
    pub fn set_network(&mut self, network: NetworkProfile) {
        if network != self.network {
            self.keys = crate::ZeroizingSeed::new(network_seed(self.master(), network));
            self.network = network;
        }
    }
}

/// The pocket key's 32-byte secret seed.
pub fn pocket_secret(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(POCKET_KEY_TAG, &[master_seed]).0
}

/// Signature scheme of every wallet account: hybrid Schnorr25519 + ML-DSA-65, both required
/// (`docs/QUANTUM_READINESS.md` D1, D2). Mainnet refuses to register accounts of any other scheme.
pub const ACCOUNT_SCHEME: SignatureScheme = SignatureScheme::HybridSchnorr25519MlDsa65;

/// The wallet's pocket keypair: its public address and the key that signs its transactions.
pub fn pocket_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(ACCOUNT_SCHEME, pocket_secret(master_seed))
}

/// The Schnorr-only pocket keypair that wallets used before hybrid accounts. Same seed, different
/// address: kept only so funds still held at old testnet addresses can be swept to the new one.
pub fn legacy_pocket_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(
        SignatureScheme::PocketSchnorr25519,
        pocket_secret(master_seed),
    )
}

/// Signs `message` so that anyone can check it from the signer's 33-byte public key alone, with
/// no chain state: hybrid Schnorr + ML-DSA-65 keys embed their key bundle (5,359 bytes), other
/// keys produce their normal signature. Used for contract authorizations and for offline
/// instruments (checks, swap offers, vouchers) that are verified before or without the chain.
pub fn sign_self_contained(kp: &mut Keypair, message: &[u8]) -> Vec<u8> {
    kp.sign_publishing_key_bundle(message)
        .unwrap_or_else(|| kp.sign(message))
        .to_bytes()
}

/// Checks a [`sign_self_contained`] signature `sig65` over `digest`: `pubkey` must hash to
/// `owner` and verify the signature.
pub fn verify_pocket_sig(
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    sig65: &[u8],
) -> bool {
    pubkey.to_address() == *owner
        && Signature::from_bytes(sig65).is_some_and(|s| pubkey.verify(digest.as_bytes(), &s))
}

/// Computes a transaction's id and signs it. A hybrid account publishes its key bundle with its
/// first spend (nonce 0, `docs/QUANTUM_READINESS.md` D4); later spends carry only the two signatures
/// and are checked against the bundle in chain state.
pub fn sign_fast_transfer(kp: &mut Keypair, kind: &TransactionKind) -> (Hash32, Vec<u8>) {
    let tx_id = xcr_consensus::tx_signing_digest(kind);
    let first_spend = matches!(kind, TransactionKind::FastTransfer { nonce: 0, .. });
    let sig = if first_spend {
        sign_self_contained(kp, tx_id.as_bytes())
    } else {
        kp.sign(tx_id.as_bytes()).to_bytes()
    };
    (tx_id, sig)
}

/// The wallet's stealth keypair: its private `xcrstealth2_` receiving address.
pub fn stealth_keypair(master_seed: &[u8; 32]) -> StealthKeypair {
    StealthKeypair::from_seed(&domain_hash(STEALTH_KEY_TAG, &[master_seed]).0)
}

/// Sixteen fresh random bytes for a transaction salt, domain-separated by `tag`. Salts only
/// need to be unique, so this mixes OS randomness with the process id; nothing comes from the
/// seed.
pub fn random_salt16(tag: &str) -> [u8; 16] {
    let os_ent = xcr_crypto::os_random_32();
    let h = domain_hash(tag, &[&os_ent, &std::process::id().to_le_bytes()]).0;
    let mut s = [0u8; 16];
    s.copy_from_slice(&h[..16]);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_stable() {
        // Changing these would move every wallet's address: pin them.
        let seed = [42u8; 32];
        assert_eq!(
            legacy_pocket_keypair(&seed).address(),
            Keypair::from_seed(
                SignatureScheme::PocketSchnorr25519,
                domain_hash("XCR.WALLET.POCKET_KEY.V1", &[&seed]).0
            )
            .address()
        );
        assert_eq!(pocket_keypair(&seed).public_key().scheme, ACCOUNT_SCHEME);
        assert_ne!(
            pocket_keypair(&seed).address(),
            legacy_pocket_keypair(&seed).address()
        );
        assert_eq!(
            pocket_keypair(&seed).address(),
            Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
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
    fn each_network_gets_its_own_keys_from_one_seed() {
        let master = [9u8; 32];
        let nets = [
            NetworkProfile::Mainnet,
            NetworkProfile::TestnetBeta,
            NetworkProfile::LocalDevnet,
        ];
        let addrs: Vec<_> = nets
            .iter()
            .map(|n| pocket_keypair(&network_seed(&master, *n)).address())
            .collect();
        // Different on every network, and none is the address the master seed itself gives
        // (which is what wallets used before keys were per network).
        assert_ne!(addrs[0], addrs[1]);
        assert_ne!(addrs[0], addrs[2]);
        assert_ne!(addrs[1], addrs[2]);
        assert!(!addrs.contains(&pocket_keypair(&master).address()));
        // A signature made with the practice-network key doesn't verify under the mainnet key.
        let mut test_kp = pocket_keypair(&network_seed(&master, NetworkProfile::TestnetBeta));
        let sig = test_kp.sign(b"pay 5 XCR, nonce 0");
        let main_pk = pocket_keypair(&network_seed(&master, NetworkProfile::Mainnet)).public_key();
        assert!(!main_pk.verify(b"pay 5 XCR, nonce 0", &sig));
        // Pinned: changing this would move every wallet's address.
        assert_eq!(
            network_seed(&master, NetworkProfile::Mainnet),
            domain_hash(
                "XCR.WALLET.NETWORK_SEED.V1",
                &[b"xcr-mainnet-2027", &master]
            )
            .0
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
