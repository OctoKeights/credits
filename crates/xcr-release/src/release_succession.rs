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

//! Who approves updated versions next. The keyholders use their authentication keys to name the next
//! release key and the next authentication key, and every node checks that chain from the keys
//! pinned in its build (`docs/UPGRADES.md` §11, Phase 1).
//!
//! The keyholders make the release key from their authentication keys. When a keyholder is lost or a key may be stolen,
//! the remaining keyholders approve a [`ReleasePolicyRotation`] naming the next release key and
//! the next authentication key. A keyholder who has died is replaced through the Shamir shares
//! of their authentication key (`xcr-cli split-backup`): the share holders rebuild the key only
//! to approve the replacement that names a successor, so nobody holds it whole in the meantime.
//!
//! The rules a rotation must keep. Decided by Sam Keightley on 2026-12-05: the group has no
//! fixed size, and the size sets the vote. More than half of the current group approve an
//! updated version ([`release_approval_threshold`]). Changing the group takes one more than
//! that ([`release_group_change_threshold`]), and the change adds, removes, or replaces one
//! member. A single key and a 1-of-n policy are refused, so one person never has the group.
//!
//! - it carries that larger set of authorisation keys from the **current** release key, or the
//!   single founder key before it sunsets ([`FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`]);
//! - the next group approves updated versions with more than half its members, and at most
//!   [`MAX_RELEASE_POLICY_THRESHOLD`] signatures;
//! - it names an authority that has never appeared in the chain, so an old rotation can never
//!   become valid again;
//! - the first rotation seen from an authority wins: a second, different rotation signed by the
//!   same authority is refused as a conflict, because only a stolen key or a split among the
//!   signers produces one.
//!
//! Rotations are not consensus. They travel between nodes as text, like a manifest for an updated version.

use std::collections::BTreeSet;

use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_crypto::{MAX_MULTISIG_SIGNATURE_BYTES, MultisigPolicy, Signature, domain_hash};
use xcr_types::Hash32;

use crate::desktop_update::{decode_hex_32, derive_hybrid_release_keypair};
use crate::node_update::FOUNDER_RELEASE_KEY_SUNSET_EPOCHS;
use crate::release_authority::{MAX_RELEASE_POLICY_THRESHOLD, ReleaseAuthority};

/// First line of a rotation's text form.
pub const RELEASE_POLICY_ROTATION_FORMAT: &str = "XCR_RELEASE_POLICY_ROTATION_V1";
/// Fewest signatures a replacement policy may require: one person alone may never publish.
pub const MIN_RELEASE_POLICY_THRESHOLD: u8 = 2;

/// How many of `members` approve an updated version: more than half. A group smaller than 2,
/// or one whose majority would exceed [`MAX_RELEASE_POLICY_THRESHOLD`], has no threshold.
pub fn release_approval_threshold(members: usize) -> Option<u8> {
    if !(2..=xcr_crypto::MAX_MULTISIG_MEMBERS).contains(&members) {
        return None;
    }
    let votes = members / 2 + 1;
    (votes <= MAX_RELEASE_POLICY_THRESHOLD).then_some(votes as u8)
}

/// How many of `members` must approve a change to the group: one more than
/// [`release_approval_threshold`], and never more than the group itself.
pub fn release_group_change_threshold(members: usize) -> Option<u8> {
    let approve = usize::from(release_approval_threshold(members)?);
    Some(members.min(approve + 1) as u8)
}
/// Longest rotation text accepted. A rotation travels between nodes in the same message as a
/// release manifest, so it has the same limit.
pub const MAX_RELEASE_POLICY_ROTATION_BYTES: usize = 88 * 1024;
/// Most rotations a chain holds. A rotation is rare (a lost signer or a stolen key), and each
/// release build pins the authority current when it was built, so a chain from the pinned
/// authority stays short.
pub const MAX_RELEASE_POLICY_CHAIN: usize = 64;
/// Longest reason a rotation may give.
pub const MAX_RELEASE_POLICY_ROTATION_REASON: usize = 512;

const ROTATION_DOMAIN: &str = "XCR.RELEASE.POLICY_ROTATION.V1";

/// A replacement release policy, signed by the policy it replaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasePolicyRotation {
    /// The authority handing over: the one that must sign.
    pub previous: ReleaseAuthority,
    /// The classical key releases are signed with from now on.
    pub next_classical_pubkey: [u8; 32],
    /// The `k`-of-`n` policy releases are signed with from now on.
    pub next_policy: MultisigPolicy,
    /// Why, in one line (for example "replaces the signer in Lisbon, who died in May").
    pub reason: String,
    /// The previous authority's quantum-safe signature over [`Self::signing_digest`]: its
    /// policy's combined signature, or the single founder key's hybrid signature.
    pub authority_sig: Vec<u8>,
}

/// Why a rotation was not added to a chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationRefused {
    /// The rotation is not signed by the authority it hands over from, or names a policy that
    /// isn't allowed.
    Invalid,
    /// It hands over from an authority that is not the chain's current one.
    DoesNotExtend,
    /// The current authority already signed a different rotation.
    Conflict,
    /// It names an authority that was already in the chain.
    Reused,
    /// It is signed by a single founder key after that key's sunset.
    FounderKeySunset,
    /// The chain holds [`MAX_RELEASE_POLICY_CHAIN`] rotations.
    ChainFull,
    /// After the handover to the network no key signs anything (§11 item 7).
    KeysRetired,
}

impl core::fmt::Display for RotationRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Invalid => {
                "the replacement policy is not signed by the policy it replaces, or is not a k-of-n policy with k >= 2"
            }
            Self::DoesNotExtend => {
                "the replacement policy does not hand over from the current release authority"
            }
            Self::Conflict => {
                "the current release authority already signed a different replacement policy"
            }
            Self::Reused => "the replacement policy names an authority already used",
            Self::FounderKeySunset => {
                "the single founder release key has sunset and can no longer hand over"
            }
            Self::ChainFull => "too many replacement policies",
            Self::KeysRetired => {
                "the release keys retired when releases passed to the network; no policy can replace them"
            }
        })
    }
}

impl ReleasePolicyRotation {
    /// An unsigned rotation from `previous` to (`next_classical_pubkey`, `next_policy`). `None`
    /// unless the next authority is allowed: a `k`-of-`n` policy with
    /// `MIN_RELEASE_POLICY_THRESHOLD <= k <= MAX_RELEASE_POLICY_THRESHOLD`, a valid classical
    /// key, and not the same as `previous`.
    pub fn draft(
        previous: ReleaseAuthority,
        next_classical_pubkey: [u8; 32],
        next_policy: MultisigPolicy,
        reason: &str,
    ) -> Option<Self> {
        let reason = reason.replace(['\r', '\n'], " ").trim().to_owned();
        let rotation = Self {
            previous,
            next_classical_pubkey,
            next_policy,
            reason,
            authority_sig: Vec::new(),
        };
        rotation.checked_next_authority().map(|_| rotation)
    }

    /// The authority this rotation hands over to, if it is an allowed one.
    fn checked_next_authority(&self) -> Option<ReleaseAuthority> {
        if self.next_policy.threshold()
            != release_approval_threshold(self.next_policy.members().len())?
            || self.reason.len() > MAX_RELEASE_POLICY_ROTATION_REASON
            || self.reason.contains(['\r', '\n'])
        {
            return None;
        }
        let next = ReleaseAuthority::threshold(self.next_classical_pubkey, &self.next_policy)?;
        (next != self.previous).then_some(next)
    }

    /// The authority releases are signed with after this rotation.
    pub fn next_authority(&self) -> Option<ReleaseAuthority> {
        self.checked_next_authority()
    }

    /// What the previous authority signs: both authorities in full and the reason.
    pub fn signing_digest(&self) -> Hash32 {
        let mut prev_key = [0u8; 33];
        prev_key[0] = self.previous.quantum_safe_key().scheme as u8;
        prev_key[1..].copy_from_slice(self.previous.commitment());
        let policy = self.next_policy.to_bytes();
        domain_hash(
            ROTATION_DOMAIN,
            &[
                self.previous.classical_pubkey(),
                &prev_key,
                &self.next_classical_pubkey,
                &policy,
                self.reason.as_bytes(),
            ],
        )
    }

    /// `true` when the rotation is signed by `previous` and names an allowed authority.
    /// A group signs a change of one member with [`release_group_change_threshold`] signatures.
    pub fn verify(&self) -> bool {
        if self.checked_next_authority().is_none()
            || !self
                .previous
                .verify_quantum_safe(self.signing_digest().as_bytes(), &self.authority_sig)
        {
            return false;
        }
        if !self.previous.is_threshold() {
            return true;
        }
        let Some(xcr_crypto::Signature::Multisig { policy, shares }) =
            xcr_crypto::Signature::from_bytes(&self.authority_sig)
        else {
            return false;
        };
        let Some(need) = release_group_change_threshold(policy.members().len()) else {
            return false;
        };
        shares.len() >= usize::from(need)
            && one_member_change(policy.members(), self.next_policy.members())
    }

    /// Attaches the previous policy's combined signature (`MultisigPolicy::combine` of `k`
    /// members' shares over [`Self::signing_digest`]). Returns `false` and changes nothing
    /// unless the rotation then verifies.
    pub fn attach_authority_signature(&mut self, signature: &Signature) -> bool {
        let mut signed = self.clone();
        signed.authority_sig = signature.to_bytes();
        if !signed.verify() {
            return false;
        }
        *self = signed;
        true
    }

    /// Signs as the single founder key held in `master_seed` (`previous` must be that key's
    /// authority). Returns `false` and changes nothing otherwise.
    pub fn sign_as_single_signer(&mut self, master_seed: &[u8; 32]) -> bool {
        if self.previous != ReleaseAuthority::single_signer(master_seed) {
            return false;
        }
        let (mut keypair, _) = derive_hybrid_release_keypair(master_seed);
        let Some(sig) = keypair.sign_publishing_key_bundle(self.signing_digest().as_bytes()) else {
            return false;
        };
        self.attach_authority_signature(&sig)
    }

    /// The text form passed between signers and nodes.
    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(512 + 2 * self.authority_sig.len());
        out.push_str(&format!("format={RELEASE_POLICY_ROTATION_FORMAT}\n"));
        out.push_str(&format!(
            "previous_classical={}\n",
            self.previous.classical_pubkey_hex()
        ));
        out.push_str(&format!(
            "previous_authority={}\n",
            self.previous.authority_key_hex()
        ));
        out.push_str(&format!(
            "next_classical={}\n",
            hex_encode(&self.next_classical_pubkey)
        ));
        out.push_str(&format!(
            "next_policy={}\n",
            hex_encode(&self.next_policy.to_bytes())
        ));
        out.push_str(&format!("reason={}\n", self.reason));
        if !self.authority_sig.is_empty() {
            out.push_str(&format!(
                "authority_sig={}\n",
                hex_encode(&self.authority_sig)
            ));
        }
        out
    }

    /// Parses the text form, signed or not. Each field appears once; unknown fields are
    /// refused, so a rotation never carries anything its signers did not sign.
    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_POLICY_ROTATION_BYTES {
            return None;
        }
        let mut seen = BTreeSet::new();
        let (mut format_ok, mut prev_c, mut prev_a, mut next_c, mut policy, mut reason, mut sig) =
            (false, None, None, None, None, None, Vec::new());
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, val) = line.split_once('=')?;
            let (key, val) = (key.trim(), val.trim());
            if !seen.insert(key.to_owned()) {
                return None;
            }
            match key {
                "format" => format_ok = val == RELEASE_POLICY_ROTATION_FORMAT,
                "previous_classical" => prev_c = Some(val.to_owned()),
                "previous_authority" => prev_a = Some(val.to_owned()),
                "next_classical" => next_c = Some(decode_hex_32(val)?),
                "next_policy" => {
                    let raw = hex_decode(val)?;
                    let (p, used) = MultisigPolicy::from_bytes_prefix(&raw)?;
                    if used != raw.len() {
                        return None;
                    }
                    policy = Some(p);
                }
                "reason" => reason = Some(val.to_owned()),
                "authority_sig" => {
                    sig = hex_decode(val)?;
                    if sig.is_empty() || sig.len() > MAX_MULTISIG_SIGNATURE_BYTES {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if !format_ok {
            return None;
        }
        let rotation = Self {
            previous: ReleaseAuthority::from_hex(&prev_c?, &prev_a?)?,
            next_classical_pubkey: next_c?,
            next_policy: policy?,
            reason: reason.unwrap_or_default(),
            authority_sig: sig,
        };
        rotation.checked_next_authority().map(|_| rotation)
    }
}

/// `true` when `next` adds one member, removes one member, or replaces one member.
fn one_member_change(previous: &[xcr_crypto::PublicKey], next: &[xcr_crypto::PublicKey]) -> bool {
    let removed = previous.iter().filter(|m| !next.contains(m)).count();
    let added = next.iter().filter(|m| !previous.contains(m)).count();
    matches!((removed, added), (0, 1) | (1, 0) | (1, 1))
}

/// The release authorities in order, from the one this build pinned to the one that signs now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAuthorityChain {
    root: ReleaseAuthority,
    rotations: Vec<ReleasePolicyRotation>,
    /// Authorities in order: `root`, then each rotation's next one.
    authorities: Vec<ReleaseAuthority>,
}

impl ReleaseAuthorityChain {
    /// A chain holding only the pinned authority.
    pub fn new(root: ReleaseAuthority) -> Self {
        Self {
            root,
            rotations: Vec::new(),
            authorities: vec![root],
        }
    }

    /// The authority this build pinned.
    pub const fn root(&self) -> &ReleaseAuthority {
        &self.root
    }

    /// The authority that signs releases now.
    pub fn head(&self) -> &ReleaseAuthority {
        self.authorities.last().expect("the chain holds its root")
    }

    /// The rotations from the root to the head, in order.
    pub fn rotations(&self) -> &[ReleasePolicyRotation] {
        &self.rotations
    }

    /// Adds `rotation` if it hands over from the current authority and is signed by it, at
    /// `current_epoch`. `Ok(true)` when added, `Ok(false)` when the chain already holds it.
    pub fn extend(
        &mut self,
        rotation: ReleasePolicyRotation,
        current_epoch: u64,
    ) -> Result<bool, RotationRefused> {
        if self.rotations.contains(&rotation) {
            return Ok(false);
        }
        if !rotation.verify() {
            return Err(RotationRefused::Invalid);
        }
        if rotation.previous != *self.head() {
            // A different rotation from an authority the chain already moved on from.
            return Err(if self.authorities.contains(&rotation.previous) {
                RotationRefused::Conflict
            } else {
                RotationRefused::DoesNotExtend
            });
        }
        let next = rotation.next_authority().ok_or(RotationRefused::Invalid)?;
        if self.authorities.contains(&next) {
            return Err(RotationRefused::Reused);
        }
        if !rotation.previous.is_threshold() && current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS {
            return Err(RotationRefused::FounderKeySunset);
        }
        if self.rotations.len() >= MAX_RELEASE_POLICY_CHAIN {
            return Err(RotationRefused::ChainFull);
        }
        self.rotations.push(rotation);
        self.authorities.push(next);
        Ok(true)
    }

    /// Rebuilds a chain from `root` out of rotations this node stored earlier, each checked
    /// again. Rotations that come before `root` (a newer build pins a later authority) are
    /// skipped, and the chain stops at the first one that does not extend it. The founder-key
    /// sunset was checked when each rotation was first accepted, so it is not checked again.
    pub fn rebuild(root: ReleaseAuthority, stored: Vec<ReleasePolicyRotation>) -> Self {
        let mut chain = Self::new(root);
        let start = stored
            .iter()
            .position(|r| r.previous == root)
            .unwrap_or(stored.len());
        for rotation in stored.into_iter().skip(start) {
            if chain.extend(rotation, 0).is_err() {
                break;
            }
        }
        chain
    }

    /// The text of every rotation, separated by `---` lines, as stored on disk.
    pub fn to_text(&self) -> String {
        self.rotations
            .iter()
            .map(ReleasePolicyRotation::to_text)
            .collect::<Vec<_>>()
            .join("---\n")
    }

    /// Splits text written by [`Self::to_text`] into rotations, dropping any that don't parse.
    pub fn parse_stored(text: &str) -> Vec<ReleasePolicyRotation> {
        text.split("---\n")
            .filter_map(ReleasePolicyRotation::from_text)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_update::derive_release_signing_keypair;
    use xcr_crypto::{Keypair, SignatureScheme};

    fn member(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
    }

    fn classical(seed: u8) -> [u8; 32] {
        derive_release_signing_keypair(&[seed; 32]).1
    }

    fn policy(k: u8, seeds: &[u8]) -> MultisigPolicy {
        MultisigPolicy::new(k, seeds.iter().map(|s| member(*s).public_key()).collect()).unwrap()
    }

    fn signed_by(rotation: &mut ReleasePolicyRotation, by: &MultisigPolicy, seeds: &[u8]) {
        let digest = rotation.signing_digest();
        let shares: Vec<_> = seeds
            .iter()
            .map(|s| by.sign_share(&mut member(*s), digest.as_bytes()).unwrap())
            .collect();
        let need = release_group_change_threshold(by.members().len()).unwrap();
        let sig = by.combine_at(&shares, digest.as_bytes(), need).unwrap();
        assert!(rotation.attach_authority_signature(&sig));
    }

    #[test]
    fn a_rotation_needs_k_signers_of_the_current_policy_and_round_trips_as_text() {
        let current = policy(2, &[1, 2, 3]);
        let root = ReleaseAuthority::threshold(classical(9), &current).unwrap();
        let next = policy(2, &[1, 2, 4]);
        let mut rotation =
            ReleasePolicyRotation::draft(root, classical(8), next.clone(), "signer 3 lost")
                .unwrap();

        // One signer is not enough.
        let digest = rotation.signing_digest();
        let one = current
            .sign_share(&mut member(1), digest.as_bytes())
            .unwrap();
        assert!(
            current
                .combine(std::slice::from_ref(&one), digest.as_bytes())
                .is_none()
        );
        assert!(!rotation.attach_authority_signature(&one.1));

        // Two signers can approve an updated version. Changing the group takes the third.
        let two = current
            .combine_at(
                &[
                    current
                        .sign_share(&mut member(1), digest.as_bytes())
                        .unwrap(),
                    current
                        .sign_share(&mut member(2), digest.as_bytes())
                        .unwrap(),
                ],
                digest.as_bytes(),
                2,
            )
            .unwrap();
        assert!(!rotation.attach_authority_signature(&two));
        let mut two_seats =
            ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 5, 6]), "two seats")
                .unwrap();
        let wide = two_seats.signing_digest();
        let wide_shares: Vec<_> = [1u8, 2, 3]
            .iter()
            .map(|s| {
                current
                    .sign_share(&mut member(*s), wide.as_bytes())
                    .unwrap()
            })
            .collect();
        let wide_sig = current
            .combine_at(&wide_shares, wide.as_bytes(), 3)
            .unwrap();
        assert!(!two_seats.attach_authority_signature(&wide_sig));
        signed_by(&mut rotation, &current, &[1, 2, 3]);
        let parsed = ReleasePolicyRotation::from_text(&rotation.to_text()).unwrap();
        assert_eq!(parsed, rotation);
        assert!(parsed.verify());

        let mut chain = ReleaseAuthorityChain::new(root);
        assert_eq!(chain.extend(parsed.clone(), 5), Ok(true));
        assert_eq!(chain.extend(parsed, 5), Ok(false));
        assert_eq!(
            *chain.head(),
            ReleaseAuthority::threshold(classical(8), &next).unwrap()
        );

        // A changed reason breaks the signature, and an unknown field is refused.
        let mut text = rotation.to_text().replace("signer 3 lost", "signer 2 lost");
        assert!(!ReleasePolicyRotation::from_text(&text).unwrap().verify());
        text = rotation.to_text() + "extra=1\n";
        assert!(ReleasePolicyRotation::from_text(&text).is_none());
    }

    #[test]
    fn a_rotation_never_names_a_single_key_or_a_one_of_n_policy() {
        let root = ReleaseAuthority::single_signer(&[7; 32]);
        assert!(ReleasePolicyRotation::draft(root, classical(8), policy(1, &[1, 2]), "").is_none());
        let rotation = ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 2]), "");
        assert!(rotation.is_some());
        assert!(
            ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 2, 3, 4, 5]), "")
                .is_none()
        );
        assert!(
            ReleasePolicyRotation::draft(root, classical(8), policy(3, &[1, 2, 3, 4, 5]), "")
                .is_some()
        );
    }

    #[test]
    fn the_group_size_sets_both_votes() {
        assert_eq!(release_approval_threshold(1), None);
        assert_eq!(release_approval_threshold(2), Some(2));
        assert_eq!(release_group_change_threshold(2), Some(2));
        assert_eq!(release_approval_threshold(3), Some(2));
        assert_eq!(release_group_change_threshold(3), Some(3));
        assert_eq!(release_approval_threshold(4), Some(3));
        assert_eq!(release_group_change_threshold(4), Some(4));
        assert_eq!(release_approval_threshold(5), Some(3));
        assert_eq!(release_group_change_threshold(5), Some(4));
        assert_eq!(release_approval_threshold(6), Some(4));
        assert_eq!(release_group_change_threshold(6), Some(5));
        assert_eq!(release_approval_threshold(7), Some(4));
        assert_eq!(release_group_change_threshold(7), Some(5));
        assert_eq!(release_approval_threshold(8), Some(5));
        assert_eq!(release_group_change_threshold(8), Some(6));
        assert_eq!(release_approval_threshold(9), None);
    }
}
