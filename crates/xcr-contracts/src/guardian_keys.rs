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

//! **Guardian keys: the rules of registering and using one** (`docs/QUANTUM_READINESS.md`
//! item 12). Every node must apply these the same way, so they live here, in a crate that
//! cannot reach files, sockets, clocks or randomness. Creating a key and keeping it on a
//! device is in `xcr_sdk::guardian_keys`.
//!
//! - **Only the account key can register one.** The registration is signed by the account's
//!   hybrid Schnorr + ML-DSA-65 key, so a stolen guardian key can never replace the guardian,
//!   and it can't stop or delay its own replacement either.
//! - **A replacement waits a day.** The first guardian key an account registers is in force at
//!   once. A later one takes over [`GUARDIAN_ROTATION_DELAY_SECS`] after it was registered; until
//!   then the key it replaces stays in force.
//! - **Generations only go up.** Each registration names the next generation number and is
//!   refused otherwise, so an old registration can't be replayed, and a key that was ever
//!   registered for the account can't be registered again.
//!
//! The network's record keeps the latest key and the one in force before it, which is all a
//! verifier needs: [`GuardianRecord::key_in_force`].

use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash};
use xcr_types::{Address, ChainDomain, Hash32};

/// How long a replacement guardian key waits before it takes over: one day.
pub const GUARDIAN_ROTATION_DELAY_SECS: u64 = 86_400;

/// How far the time a registration names may be from the receiving node's clock.
pub const GUARDIAN_CLOCK_SLACK_SECS: u64 = 600;

/// The network's record of an account's guardian key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardianRecord {
    /// Generation of `root`: 1 for the first key registered, then one more each time.
    pub generation: u32,
    /// Merkle root of the latest registered guardian key.
    pub root: Hash32,
    /// When `root` takes over (unix seconds).
    pub active_from_unix: u64,
    /// The key in force until then ([`Hash32::ZERO`]: none).
    pub previous_root: Hash32,
}

/// Why a guardian key registration is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardianError {
    /// The new key's root is all zeros.
    EmptyKey,
    /// The registration doesn't name the next generation number.
    WrongGeneration { expected: u32 },
    /// The key was registered for this account before.
    KeyAlreadyUsed,
    /// The registration's start time isn't later than the latest key's.
    StartsTooEarly,
    /// The start time doesn't match the receiving node's clock (now for a first key, one day
    /// from now for a replacement, give or take [`GUARDIAN_CLOCK_SLACK_SECS`]).
    WrongStartTime { expected_about: u64 },
}

impl std::fmt::Display for GuardianError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyKey => f.write_str("the guardian key is empty"),
            Self::WrongGeneration { expected } => {
                write!(f, "wrong guardian generation (expected {expected})")
            }
            Self::KeyAlreadyUsed => {
                f.write_str("this guardian key was registered for this account before")
            }
            Self::StartsTooEarly => {
                f.write_str("the new guardian key must start after the latest one")
            }
            Self::WrongStartTime { expected_about } => write!(
                f,
                "the guardian key's start time is off (expected about {expected_about}); check this device's clock"
            ),
        }
    }
}

impl GuardianRecord {
    /// The guardian key in force at `now_unix`, if any.
    pub fn key_in_force(&self, now_unix: u64) -> Option<Hash32> {
        let root = if now_unix >= self.active_from_unix {
            self.root
        } else {
            self.previous_root
        };
        (root != Hash32::ZERO).then_some(root)
    }

    /// True while the latest key is registered but hasn't taken over yet.
    pub fn is_waiting(&self, now_unix: u64) -> bool {
        now_unix < self.active_from_unix
    }

    /// The generation the next registration must name.
    pub fn next_generation(record: Option<&Self>) -> u32 {
        record.map_or(1, |r| r.generation.saturating_add(1))
    }

    /// When a registration sent at `now_unix` should take over: at once for an account's first
    /// guardian key, a day later for a replacement.
    pub fn start_time_for(record: Option<&Self>, now_unix: u64) -> u64 {
        match record {
            None => now_unix,
            Some(_) => now_unix.saturating_add(GUARDIAN_ROTATION_DELAY_SECS),
        }
    }

    /// Checks a registration's start time against the receiving node's clock. Nodes applying
    /// a registration relayed by another node skip this (their clocks differ); everything else
    /// is checked by [`Self::after_registration`], which every node computes the same way.
    pub fn check_start_time(
        record: Option<&Self>,
        active_from_unix: u64,
        now_unix: u64,
    ) -> Result<(), GuardianError> {
        let expected_about = Self::start_time_for(record, now_unix);
        if active_from_unix.abs_diff(expected_about) > GUARDIAN_CLOCK_SLACK_SECS {
            return Err(GuardianError::WrongStartTime { expected_about });
        }
        Ok(())
    }

    /// The record after registering `new_root` as `generation`, taking over at
    /// `active_from_unix`. Deterministic: it reads no clock. A replacement names its own send
    /// time implicitly (`active_from_unix - GUARDIAN_ROTATION_DELAY_SECS`): if the latest key
    /// had taken over by then it becomes the previous key; if it was still waiting, the new
    /// key replaces it and the key before it stays in force.
    pub fn after_registration(
        record: Option<&Self>,
        generation: u32,
        new_root: Hash32,
        active_from_unix: u64,
    ) -> Result<Self, GuardianError> {
        if new_root == Hash32::ZERO {
            return Err(GuardianError::EmptyKey);
        }
        let expected = Self::next_generation(record);
        if generation != expected {
            return Err(GuardianError::WrongGeneration { expected });
        }
        let previous_root = match record {
            None => Hash32::ZERO,
            Some(r) => {
                if new_root == r.root || new_root == r.previous_root {
                    return Err(GuardianError::KeyAlreadyUsed);
                }
                if active_from_unix <= r.active_from_unix {
                    return Err(GuardianError::StartsTooEarly);
                }
                let sent_at = active_from_unix.saturating_sub(GUARDIAN_ROTATION_DELAY_SECS);
                if r.active_from_unix <= sent_at {
                    r.root
                } else {
                    r.previous_root
                }
            }
        };
        Ok(Self {
            generation,
            root: new_root,
            active_from_unix,
            previous_root,
        })
    }
}

/// What the account key signs to register a guardian key. Also the registration's id.
pub fn guardian_register_digest(
    chain: &ChainDomain,
    owner: &Address,
    generation: u32,
    new_root: &Hash32,
    active_from_unix: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.GUARDIAN.REGISTER.V2",
        chain,
        &[
            owner.as_bytes(),
            &generation.to_le_bytes(),
            new_root.as_bytes(),
            &active_from_unix.to_le_bytes(),
        ],
    )
}

/// A registration, signed by the account key and ready to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedGuardianRegistration {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub generation: u32,
    pub new_root: Hash32,
    pub active_from_unix: u64,
    pub sig: Vec<u8>,
}

/// Signs a registration of `new_root` with the account key derived from `master_seed`.
pub fn sign_guardian_registration(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    generation: u32,
    new_root: Hash32,
    active_from_unix: u64,
) -> SignedGuardianRegistration {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let owner = kp.address();
    let tx_id = guardian_register_digest(chain, &owner, generation, &new_root, active_from_unix);
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    SignedGuardianRegistration {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        generation,
        new_root,
        active_from_unix,
        sig,
    }
}

/// Checks a registration's signature: it must come from the account's own hybrid key. A
/// guardian (WOTS+) key, a Schnorr-only key or a multisig policy can never register one.
///
/// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1). A node checks through the ledger with the `_in` form.
pub fn verify_guardian_registration_sig(
    owner: &Address,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    verify_guardian_registration_sig_in(
        &crate::key_rotation::NotRotated,
        owner,
        owner_pubkey,
        tx_id,
        sig,
    )
}

/// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
pub fn verify_guardian_registration_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    owner: &Address,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    owner_pubkey.scheme == crate::keys::ACCOUNT_SCHEME
        && crate::key_rotation::may_act(keys, owner, owner_pubkey)
        && Signature::from_bytes(sig).is_some_and(|s| owner_pubkey.verify(tx_id.as_bytes(), &s))
}

/// Checks a guardian authorization against the network's record at `now_unix`: it must verify
/// under the guardian key in force then (accepting either stateful `WotsPlusMerkle` or stateless
/// post-quantum `HybridSchnorr25519MlDsa65`, `docs/LONG_TERM_SUSTAINABILITY.md` #20).
pub fn verify_guardian_authorization(
    record: &GuardianRecord,
    now_unix: u64,
    message: &[u8],
    sig: &Signature,
) -> bool {
    let Some(root) = record.key_in_force(now_unix) else {
        return false;
    };
    let scheme = match sig {
        Signature::PqWots { .. } => SignatureScheme::WotsPlusMerkle,
        Signature::Hybrid { .. } => SignatureScheme::HybridSchnorr25519MlDsa65,
        _ => return false,
    };
    PublicKey {
        scheme,
        merkle_root: root,
    }
    .verify(message, sig)
}
