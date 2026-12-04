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

//! Account keys and signatures of every scheme: public keys, signatures and keypairs.

use crate::ct::zeroize_bytes;
use crate::edwards::{EdwardsPoint, Scalar, schnorr_sign_hedged, schnorr_verify};
use crate::hybrid::{HYBRID_SIGNATURE_BYTES, HYBRID_SIGNATURE_WITH_KEY_BYTES, HybridKeyBundle};
use crate::multisig::MultisigPolicy;
use crate::os_random::os_random_32;
use crate::sha256::domain_hash;
use crate::wots::{
    WOTS_LEAF_TAG, WOTS_NODE_TAG, wots_chain_advance, wots_message_digits, wots_secret_seed,
};
use crate::{hybrid, multisig};
use xcr_types::{Address, Hash32};

/// Multi-scheme account abstraction tags built into Credits from Genesis.
///
/// The numeric wire IDs are stable; only the Rust names were corrected (see
/// `docs/QUANTUM_READINESS.md` §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SignatureScheme {
    /// `Spending Pocket` key: Schnorr over edwards25519 (Curve25519) with SHA-256 challenges.
    ///
    /// Formerly named `PasskeyP256`. It never used NIST P-256, so it cannot be held in a
    /// FaceID / TouchID secure enclave (those only support P-256). Not quantum-safe.
    PocketSchnorr25519 = 1,
    /// Node & validator identity: Schnorr over edwards25519 with SHA-256 challenges.
    ///
    /// This is *not* RFC 8032 EdDSA and is not interoperable with standard Ed25519 libraries.
    /// Not quantum-safe.
    Ed25519 = 2,
    /// Stateful hash-based signatures: WOTS+ (`w = 16`) one-time keys under a height-10 Merkle
    /// tree, giving [`WOTS_MAX_SIGNATURES`] signatures per key. Quantum-resistant **only while
    /// no one-time key is ever reused**, which is why signing goes through
    /// [`Keypair::sign_one_time`] and a durable [`OneTimeLeafStore`].
    ///
    /// Formerly named `HybridPqMlDsa65`. It never contained ML-DSA.
    WotsPlusMerkle = 3,
    /// Quantum-safe account key (`docs/QUANTUM_READINESS.md` D2 and D4): Schnorr over edwards25519
    /// **and** ML-DSA-65 (FIPS 204). A signature is valid only if **both** halves verify, so
    /// breaking it needs both a classical break of the curve and a break of ML-DSA (or a bug in
    /// our ML-DSA code is backstopped by today's classical security).
    ///
    /// The on-chain [`PublicKey`] holds only the 32-byte commitment
    /// [`HybridKeyBundle::commitment`]; the 1,984-byte [`HybridKeyBundle`] is published once
    /// (embedded in a signature, typically on first spend) and kept in chain state.
    HybridSchnorr25519MlDsa65 = 4,
    /// k-of-n multisig account (`docs/QUANTUM_READINESS.md` item 10, replacing FROST): the key's
    /// `merkle_root` commits to a [`MultisigPolicy`] of hybrid member keys, and a spend carries
    /// at least `k` separate member hybrid signatures ([`Signature::Multisig`]). There is no
    /// single secret key for this scheme.
    HybridMultisig = 5,
}

impl SignatureScheme {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::PocketSchnorr25519),
            2 => Some(Self::Ed25519),
            3 => Some(Self::WotsPlusMerkle),
            4 => Some(Self::HybridSchnorr25519MlDsa65),
            5 => Some(Self::HybridMultisig),
            _ => None,
        }
    }

    /// `true` for the account schemes mainnet accepts (D1): a hybrid key, or a multisig of
    /// hybrid keys.
    pub const fn is_quantum_safe_account(self) -> bool {
        matches!(self, Self::HybridSchnorr25519MlDsa65 | Self::HybridMultisig)
    }
}

pub(crate) const WOTS_CHAINS: usize = 67; // 64 message nibbles + 3 checksum nibbles (base-16)
/// Merkle tree height of a [`SignatureScheme::WotsPlusMerkle`] key.
pub const WOTS_MERKLE_HEIGHT: usize = 10;
/// One-time signatures available per [`SignatureScheme::WotsPlusMerkle`] key (`2^10 = 1,024`).
pub const WOTS_MAX_SIGNATURES: u32 = 1 << WOTS_MERKLE_HEIGHT;
/// Encoded size of a WOTS+/Merkle signature: scheme (1) + leaf index (4) + 67 chain values +
/// Merkle authentication path (`2,469` bytes).
pub const WOTS_SIGNATURE_BYTES: usize = 5 + WOTS_CHAINS * 32 + WOTS_MERKLE_HEIGHT * 32;
pub(crate) const MERKLE_HEIGHT: usize = WOTS_MERKLE_HEIGHT;
pub(crate) const MERKLE_LEAVES: usize = WOTS_MAX_SIGNATURES as usize;

/// Durable, monotonic record of which one-time keys a [`SignatureScheme::WotsPlusMerkle`] key
/// has used.
///
/// Signing two different messages with the same WOTS+ one-time key lets anyone forge new
/// signatures with an ordinary computer. Implementations **must**:
/// - never return the same leaf twice for the same `key_root`, across restarts, crashes,
///   and multiple clones of the same [`Keypair`];
/// - make the reservation durable (e.g. `fsync`) **before** returning it;
/// - fail rather than guess when their record is missing or unreadable.
pub trait OneTimeLeafStore {
    /// Durably reserves and returns the next unused leaf index for the key whose Merkle root is
    /// `key_root`. A returned value `>= WOTS_MAX_SIGNATURES` means the key is used up.
    fn reserve_next_leaf(&mut self, key_root: &Hash32) -> Result<u32, String>;
}

/// Why [`Keypair::sign_one_time`] refused to sign. No signature is ever produced on error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OneTimeSignError {
    /// The keypair uses a stateless scheme; call [`Keypair::sign`] instead.
    NotStateful,
    /// All [`WOTS_MAX_SIGNATURES`] one-time keys have been used. Register a new key.
    Exhausted,
    /// The durable store could not record the reservation.
    StoreFailed(String),
    /// The store handed out a leaf this keypair already used, meaning the store was reset,
    /// rolled back, or swapped. Signing would reuse a one-time key.
    StaleStore {
        reserved: u32,
        already_used_below: u32,
    },
}

impl core::fmt::Display for OneTimeSignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotStateful => f.write_str("key is not a stateful one-time signature key"),
            Self::Exhausted => write!(
                f,
                "all {WOTS_MAX_SIGNATURES} one-time signatures for this key are used; register a new key"
            ),
            Self::StoreFailed(e) => write!(f, "could not durably reserve a one-time key: {e}"),
            Self::StaleStore {
                reserved,
                already_used_below,
            } => write!(
                f,
                "one-time key store returned leaf {reserved}, but leaves below {already_used_below} \
                 were already used by this key; refusing to reuse a one-time key"
            ),
        }
    }
}

impl std::error::Error for OneTimeSignError {}

/// In-memory [`OneTimeLeafStore`] for tests and throwaway keys.
///
/// **Not durable.** Never use it for keys that protect funds: the record is lost on restart.
#[derive(Clone, Debug, Default)]
pub struct EphemeralLeafStore {
    pub(crate) next: Vec<(Hash32, u32)>,
}

impl OneTimeLeafStore for EphemeralLeafStore {
    fn reserve_next_leaf(&mut self, key_root: &Hash32) -> Result<u32, String> {
        let slot = match self.next.iter().position(|(root, _)| root == key_root) {
            Some(i) => i,
            None => {
                self.next.push((*key_root, 0));
                self.next.len() - 1
            }
        };
        let leaf = self.next[slot].1;
        if leaf < WOTS_MAX_SIGNATURES {
            self.next[slot].1 = leaf + 1;
        }
        Ok(leaf)
    }
}

/// Verifiable asymmetric public key bound to an unfreezable Layer-1 `Address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub scheme: SignatureScheme,
    pub merkle_root: Hash32,
}

impl PublicKey {
    pub fn to_address(&self) -> Address {
        let tag = [self.scheme as u8];
        let digest = domain_hash("XCR.ACCOUNT.ADDR.V1", &[&tag, self.merkle_root.as_bytes()]);
        Address(digest.0)
    }

    /// Verifies `signature` against `message` using ONLY public key material (zero secret state).
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        match signature {
            Signature::FastSchnorr { scheme, sig64 } => {
                if *scheme != self.scheme
                    || *scheme == SignatureScheme::WotsPlusMerkle
                    || *scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    || *scheme == SignatureScheme::HybridMultisig
                {
                    return false;
                }
                schnorr_verify(self.merkle_root.as_bytes(), message, sig64)
            }
            Signature::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                // Without an embedded bundle the full key material lives in chain state: use
                // `verify_with_key_bundle` instead.
                let Some(bundle) = key_bundle else {
                    return false;
                };
                self.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && hybrid::verify_hybrid(&self.merkle_root, bundle, message, sig64, ml_dsa_sig)
            }
            Signature::PqWots {
                scheme,
                leaf_index,
                chains,
                auth_path,
            } => {
                if *scheme != self.scheme
                    || *scheme != SignatureScheme::WotsPlusMerkle
                    || (*leaf_index as usize) >= MERKLE_LEAVES
                    || chains.len() != WOTS_CHAINS
                    || auth_path.len() != MERKLE_HEIGHT
                {
                    return false;
                }
                let digits = wots_message_digits(&self.merkle_root, *leaf_index, message);
                let mut pk_parts = [0u8; WOTS_CHAINS * 32];
                for i in 0..WOTS_CHAINS {
                    let remaining = 15u8.saturating_sub(digits[i]);
                    let end_node =
                        wots_chain_advance(&chains[i], digits[i], remaining, *leaf_index, i as u8);
                    pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&end_node);
                }
                let mut current =
                    domain_hash(WOTS_LEAF_TAG, &[&leaf_index.to_le_bytes(), &pk_parts]);
                let mut idx = *leaf_index as usize;
                for sibling in auth_path {
                    current = if idx & 1 == 0 {
                        domain_hash(WOTS_NODE_TAG, &[current.as_bytes(), sibling.as_bytes()])
                    } else {
                        domain_hash(WOTS_NODE_TAG, &[sibling.as_bytes(), current.as_bytes()])
                    };
                    idx >>= 1;
                }
                current == self.merkle_root
            }
            Signature::Multisig { policy, shares } => {
                multisig::verify_multisig(self, message, policy, shares)
            }
        }
    }

    /// Verifies a [`SignatureScheme::HybridSchnorr25519MlDsa65`] signature using a key bundle
    /// held in chain state (published earlier, D4). `bundle` must hash to this key's
    /// commitment. If the signature also embeds a bundle, it must be the same one.
    ///
    /// Non-hybrid keys and signatures fall back to [`PublicKey::verify`].
    pub fn verify_with_key_bundle(
        &self,
        message: &[u8],
        signature: &Signature,
        bundle: &HybridKeyBundle,
    ) -> bool {
        match signature {
            Signature::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                if key_bundle
                    .as_deref()
                    .is_some_and(|embedded| embedded != bundle)
                {
                    return false;
                }
                self.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && hybrid::verify_hybrid(&self.merkle_root, bundle, message, sig64, ml_dsa_sig)
            }
            _ => self.verify(message, signature),
        }
    }
}

/// Multi-tier signature supporting compact **65-byte Curve25519 Schnorr** for sub-1.2KB MTU fast
/// payments/votes (`PocketSchnorr25519`, `Ed25519`) and **2,469-byte hash-based WOTS+/Merkle**
/// ([`WOTS_SIGNATURE_BYTES`]) for `Savings Vault` guardians (`WotsPlusMerkle`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signature {
    FastSchnorr {
        scheme: SignatureScheme,
        sig64: [u8; 64],
    },
    PqWots {
        scheme: SignatureScheme,
        leaf_index: u32,
        chains: Vec<[u8; 32]>,
        auth_path: Vec<Hash32>,
    },
    /// [`SignatureScheme::HybridSchnorr25519MlDsa65`]: Schnorr **and** ML-DSA-65, both
    /// required. `key_bundle` is present when the signature publishes the account's key
    /// material (normally on first spend, [`HYBRID_SIGNATURE_WITH_KEY_BYTES`]); otherwise the
    /// bundle comes from chain state ([`HYBRID_SIGNATURE_BYTES`]).
    Hybrid {
        sig64: [u8; 64],
        ml_dsa_sig: Box<[u8]>,
        key_bundle: Option<Box<HybridKeyBundle>>,
    },
    /// [`SignatureScheme::HybridMultisig`]: the account's policy and at least `threshold`
    /// member hybrid signatures, in strictly increasing member-index order.
    Multisig {
        policy: MultisigPolicy,
        shares: Vec<(u8, Signature)>,
    },
}

impl Signature {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::FastSchnorr { scheme, sig64 } => {
                let mut out = Vec::with_capacity(65);
                out.push(*scheme as u8);
                out.extend_from_slice(sig64);
                out
            }
            Self::PqWots {
                scheme,
                leaf_index,
                chains,
                auth_path,
            } => {
                let mut out = Vec::with_capacity(WOTS_SIGNATURE_BYTES);
                out.push(*scheme as u8);
                out.extend_from_slice(&leaf_index.to_le_bytes());
                for c in chains {
                    out.extend_from_slice(c);
                }
                for node in auth_path {
                    out.extend_from_slice(node.as_bytes());
                }
                out
            }
            Self::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                // [scheme 4][schnorr 64][ml-dsa 3,309][flag 0|1][bundle 1,984 if flag = 1]
                let mut out = Vec::with_capacity(if key_bundle.is_some() {
                    HYBRID_SIGNATURE_WITH_KEY_BYTES
                } else {
                    HYBRID_SIGNATURE_BYTES
                });
                out.push(SignatureScheme::HybridSchnorr25519MlDsa65 as u8);
                out.extend_from_slice(sig64);
                out.extend_from_slice(ml_dsa_sig);
                match key_bundle {
                    Some(bundle) => {
                        out.push(1);
                        out.extend_from_slice(&bundle.to_bytes());
                    }
                    None => out.push(0),
                }
                out
            }
            Self::Multisig { policy, shares } => {
                let mut out = Vec::new();
                multisig::encode(policy, shares, &mut out);
                out
            }
        }
    }

    /// The embedded hybrid key bundle, if this signature publishes one.
    pub fn hybrid_key_bundle(&self) -> Option<&HybridKeyBundle> {
        match self {
            Self::Hybrid {
                key_bundle: Some(bundle),
                ..
            } => Some(bundle),
            _ => None,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let &first = bytes.first()?;
        let scheme = SignatureScheme::from_u8(first)?;
        if scheme == SignatureScheme::HybridMultisig {
            return multisig::decode(&bytes[1..]);
        }
        if scheme == SignatureScheme::HybridSchnorr25519MlDsa65 {
            const ML_DSA_START: usize = 65;
            const FLAG_AT: usize = ML_DSA_START + hybrid::HYBRID_ML_DSA_SIG_BYTES;
            let key_bundle = match (bytes.len(), bytes.get(FLAG_AT)) {
                (HYBRID_SIGNATURE_BYTES, Some(0)) => None,
                (HYBRID_SIGNATURE_WITH_KEY_BYTES, Some(1)) => Some(Box::new(
                    HybridKeyBundle::from_bytes(&bytes[FLAG_AT + 1..])?,
                )),
                _ => return None,
            };
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&bytes[1..ML_DSA_START]);
            return Some(Self::Hybrid {
                sig64,
                ml_dsa_sig: bytes[ML_DSA_START..FLAG_AT].into(),
                key_bundle,
            });
        }
        if scheme != SignatureScheme::WotsPlusMerkle {
            if bytes.len() != 65 {
                return None;
            }
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&bytes[1..65]);
            return Some(Self::FastSchnorr { scheme, sig64 });
        }
        if bytes.len() != WOTS_SIGNATURE_BYTES {
            return None;
        }
        let leaf_index = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let mut offset = 5;
        let mut chains = Vec::with_capacity(WOTS_CHAINS);
        for _ in 0..WOTS_CHAINS {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes[offset..offset + 32]);
            chains.push(arr);
            offset += 32;
        }
        let mut auth_path = Vec::with_capacity(MERKLE_HEIGHT);
        for _ in 0..MERKLE_HEIGHT {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes[offset..offset + 32]);
            auth_path.push(Hash32(arr));
            offset += 32;
        }
        Some(Self::PqWots {
            scheme,
            leaf_index,
            chains,
            auth_path,
        })
    }
}

#[derive(Clone)]
pub(crate) enum KeypairInner {
    FastSchnorr {
        secret: Scalar,
    },
    PqWots {
        master_seed: [u8; 32],
        tree_nodes: Vec<Vec<Hash32>>,
        next_leaf: u32,
    },
    Hybrid(Box<hybrid::HybridSecret>),
}

impl Drop for KeypairInner {
    fn drop(&mut self) {
        match self {
            Self::FastSchnorr { secret } => {
                zeroize_bytes(&mut secret.0);
            }
            Self::PqWots {
                master_seed,
                next_leaf,
                ..
            } => {
                zeroize_bytes(master_seed);
                *next_leaf = 0;
            }
            Self::Hybrid(_) => {
                // `HybridSecret` and `MlDsaSecretKey` zeroize themselves on drop.
            }
        }
    }
}

/// Sovereign signing keypair supporting deterministic key generation and signing.
///
/// [`SignatureScheme::WotsPlusMerkle`] keys are **stateful**: sign them only with
/// [`Keypair::sign_one_time`]. The leaf counter kept inside the keypair is only a second line of
/// defense; the durable [`OneTimeLeafStore`] is the source of truth, because a keypair rebuilt
/// from its seed (or cloned) starts with no memory of earlier signatures.
#[derive(Clone)]
pub struct Keypair {
    scheme: SignatureScheme,
    inner: KeypairInner,
    public: PublicKey,
}

impl Keypair {
    /// # Panics
    ///
    /// For [`SignatureScheme::HybridMultisig`], which has no single secret key: build that
    /// account from a [`MultisigPolicy`] of hybrid member keys instead.
    pub fn from_seed(scheme: SignatureScheme, master_seed: [u8; 32]) -> Self {
        match scheme {
            SignatureScheme::HybridMultisig => {
                panic!("a multisig account has no single key; use MultisigPolicy")
            }
            SignatureScheme::HybridSchnorr25519MlDsa65 => {
                let secret = hybrid::HybridSecret::from_seed(&master_seed);
                let merkle_root = secret.commitment();
                Self {
                    scheme,
                    inner: KeypairInner::Hybrid(Box::new(secret)),
                    public: PublicKey {
                        scheme,
                        merkle_root,
                    },
                }
            }
            SignatureScheme::PocketSchnorr25519 | SignatureScheme::Ed25519 => {
                let secret =
                    Scalar::hash_from_parts("XCR.FAST_SIG.SK.V2", &[&[scheme as u8], &master_seed]);
                let pk_bytes = EdwardsPoint::mul_basepoint_ct(&secret).to_bytes();
                Self {
                    scheme,
                    inner: KeypairInner::FastSchnorr { secret },
                    public: PublicKey {
                        scheme,
                        merkle_root: Hash32(pk_bytes),
                    },
                }
            }
            SignatureScheme::WotsPlusMerkle => {
                let mut leaves = Vec::with_capacity(MERKLE_LEAVES);
                for leaf_idx in 0..(MERKLE_LEAVES as u32) {
                    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
                    for chain_idx in 0..(WOTS_CHAINS as u8) {
                        let sk = wots_secret_seed(&master_seed, leaf_idx, chain_idx);
                        let pk = wots_chain_advance(&sk, 0, 15, leaf_idx, chain_idx);
                        let i = chain_idx as usize;
                        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&pk);
                    }
                    leaves.push(domain_hash(
                        WOTS_LEAF_TAG,
                        &[&leaf_idx.to_le_bytes(), &pk_parts],
                    ));
                }
                let mut tree_nodes = vec![leaves];
                for level in 0..MERKLE_HEIGHT {
                    let prev = &tree_nodes[level];
                    let mut next = Vec::with_capacity(prev.len() / 2);
                    for pair in prev.as_chunks::<2>().0 {
                        next.push(domain_hash(
                            WOTS_NODE_TAG,
                            &[pair[0].as_bytes(), pair[1].as_bytes()],
                        ));
                    }
                    tree_nodes.push(next);
                }
                let merkle_root = tree_nodes[MERKLE_HEIGHT][0];
                Self {
                    scheme,
                    inner: KeypairInner::PqWots {
                        master_seed,
                        tree_nodes,
                        next_leaf: 0,
                    },
                    public: PublicKey {
                        scheme,
                        merkle_root,
                    },
                }
            }
        }
    }

    #[inline]
    pub const fn public_key(&self) -> PublicKey {
        self.public
    }

    pub fn address(&self) -> Address {
        self.public.to_address()
    }

    /// `true` for one-time-signature keys ([`SignatureScheme::WotsPlusMerkle`]) that must be
    /// signed with [`Keypair::sign_one_time`].
    #[inline]
    pub const fn is_stateful(&self) -> bool {
        matches!(self.inner, KeypairInner::PqWots { .. })
    }

    /// Signs `message` with a stateless Schnorr key.
    ///
    /// # Panics
    ///
    /// Panics for stateful [`SignatureScheme::WotsPlusMerkle`] keys. Those must use
    /// [`Keypair::sign_one_time`] so every one-time key is durably recorded before use;
    /// silently reusing one would let anyone forge signatures.
    pub fn sign(&mut self, message: &[u8]) -> Signature {
        match &self.inner {
            KeypairInner::FastSchnorr { secret } => {
                let mut aux = os_random_32();
                let sig64 =
                    schnorr_sign_hedged(secret, self.public.merkle_root.as_bytes(), message, &aux);
                zeroize_bytes(&mut aux);
                Signature::FastSchnorr {
                    scheme: self.scheme,
                    sig64,
                }
            }
            KeypairInner::PqWots { .. } => panic!(
                "WotsPlusMerkle keys are stateful one-time-signature keys: use \
                 Keypair::sign_one_time with a durable OneTimeLeafStore"
            ),
            KeypairInner::Hybrid(secret) => {
                let (sig64, ml_dsa_sig) = secret.sign(message);
                Signature::Hybrid {
                    sig64,
                    ml_dsa_sig,
                    key_bundle: None,
                }
            }
        }
    }

    /// The full public key material of a [`SignatureScheme::HybridSchnorr25519MlDsa65`] key
    /// (`None` for other schemes).
    pub fn hybrid_key_bundle(&self) -> Option<&HybridKeyBundle> {
        match &self.inner {
            KeypairInner::Hybrid(secret) => Some(secret.bundle()),
            _ => None,
        }
    }

    /// Signs `message` with a hybrid key **and** embeds its [`HybridKeyBundle`], so verifiers
    /// that have never seen this account can check it with [`PublicKey::verify`] alone (first
    /// spend, D4). Returns `None` for non-hybrid keys.
    pub fn sign_publishing_key_bundle(&mut self, message: &[u8]) -> Option<Signature> {
        let KeypairInner::Hybrid(secret) = &self.inner else {
            return None;
        };
        let (sig64, ml_dsa_sig) = secret.sign(message);
        Some(Signature::Hybrid {
            sig64,
            ml_dsa_sig,
            key_bundle: Some(Box::new(secret.bundle().clone())),
        })
    }

    /// Signs `message` with the next unused WOTS+ one-time key.
    ///
    /// The leaf is reserved through `store` **before** any signature material is computed, so a
    /// crash at any point can only waste a leaf, never reuse one. Refuses to sign (returning an
    /// error and no signature) if the store fails, the key is used up, or the store hands out a
    /// leaf this keypair has already used.
    pub fn sign_one_time<S: OneTimeLeafStore + ?Sized>(
        &mut self,
        message: &[u8],
        store: &mut S,
    ) -> Result<Signature, OneTimeSignError> {
        let root = self.public.merkle_root;
        let KeypairInner::PqWots {
            master_seed,
            tree_nodes,
            next_leaf,
        } = &mut self.inner
        else {
            return Err(OneTimeSignError::NotStateful);
        };

        let leaf_index = store
            .reserve_next_leaf(&root)
            .map_err(OneTimeSignError::StoreFailed)?;
        if leaf_index < *next_leaf {
            return Err(OneTimeSignError::StaleStore {
                reserved: leaf_index,
                already_used_below: *next_leaf,
            });
        }
        if leaf_index >= WOTS_MAX_SIGNATURES {
            *next_leaf = WOTS_MAX_SIGNATURES;
            return Err(OneTimeSignError::Exhausted);
        }
        *next_leaf = leaf_index + 1;

        let digits = wots_message_digits(&root, leaf_index, message);
        let mut chains = Vec::with_capacity(WOTS_CHAINS);
        for chain_idx in 0..(WOTS_CHAINS as u8) {
            let sk = wots_secret_seed(master_seed, leaf_index, chain_idx);
            let steps = digits[chain_idx as usize];
            chains.push(wots_chain_advance(&sk, 0, steps, leaf_index, chain_idx));
        }

        let mut auth_path = Vec::with_capacity(MERKLE_HEIGHT);
        let mut idx = leaf_index as usize;
        for level_nodes in tree_nodes.iter().take(MERKLE_HEIGHT) {
            auth_path.push(level_nodes[idx ^ 1]);
            idx >>= 1;
        }
        Ok(Signature::PqWots {
            scheme: self.scheme,
            leaf_index,
            chains,
            auth_path,
        })
    }
}
