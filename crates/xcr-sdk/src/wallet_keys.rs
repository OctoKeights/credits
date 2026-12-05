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

//! How a wallet's keys are derived from its 32-byte master seed. This is the only place the
//! derivation tags appear; every wallet, signer and contract calls these functions.

use xcr_consensus::NetworkProfile;
use xcr_crypto::{Keypair, StealthKeypair, StealthViewKey, domain_hash};
use xcr_types::{ChainDomain, Hash32, TransactionKind};

pub use xcr_contracts::keys::*;
pub use xcr_secrets::network_seed::*;

/// Domain tag for the private (stealth) receiving key.
pub const STEALTH_KEY_TAG: &str = "XCR.WALLET.STEALTH_KEY.V1";

/// Domain tag for the Safety Vault's hash-based (WOTS+) guardian key.
pub const PQ_GUARDIAN_TAG: &str = "XCR.WALLET.PQ_GUARDIAN.V1";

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

    /// What this wallet's signatures commit to: the network in use and its genesis.
    pub fn chain_domain(&self) -> ChainDomain {
        self.network.chain_domain()
    }

    /// Switches to `network`'s keys.
    pub fn set_network(&mut self, network: NetworkProfile) {
        if network != self.network {
            self.keys = crate::ZeroizingSeed::new(network_seed(self.master(), network));
            self.network = network;
        }
    }
}

/// Computes a transaction's id on the network `chain` and signs it. A hybrid account publishes its key bundle with its
/// first spend (nonce 0, `docs/QUANTUM_READINESS.md` D4); later spends carry only the two signatures
/// and are checked against the bundle in chain state.
pub fn sign_fast_transfer(
    chain: &ChainDomain,
    kp: &mut Keypair,
    kind: &TransactionKind,
) -> (Hash32, Vec<u8>) {
    let tx_id = xcr_consensus::tx_signing_digest(chain, kind);
    let first_spend = matches!(kind, TransactionKind::FastTransfer { nonce: 0, .. });
    let sig = if first_spend {
        sign_self_contained(kp, tx_id.as_bytes())
    } else {
        kp.sign(tx_id.as_bytes()).to_bytes()
    };
    (tx_id, sig)
}

/// The wallet's stealth keypair: its private `address/private:` receiving address.
pub fn stealth_keypair(master_seed: &[u8; 32]) -> StealthKeypair {
    StealthKeypair::from_seed(&domain_hash(STEALTH_KEY_TAG, &[master_seed]).0)
}

/// The watch-only half of [`stealth_keypair`]: finds and reads the wallet's private payments but
/// can't claim them.
pub fn stealth_view_key(master_seed: &[u8; 32]) -> StealthViewKey {
    StealthViewKey::from_seed(&domain_hash(STEALTH_KEY_TAG, &[master_seed]).0)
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
    use xcr_crypto::SignatureScheme;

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
