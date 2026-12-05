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

//! **k-of-n hybrid multisig accounts** (`docs/QUANTUM_READINESS.md` item 10, §6.6), replacing FROST.
//!
//! FROST produced one Schnorr signature from a split elliptic-curve key, which a quantum computer
//! could forge, and there is no mature quantum-safe threshold scheme yet. Instead, a multisig
//! account is a **policy**: a threshold `k` and `n` hybrid (Schnorr + ML-DSA-65) member keys.
//!
//! - The account's 33-byte [`PublicKey`] is `(HybridMultisig, policy commitment)`, so its
//!   address is a hash of the policy, like every other account.
//! - Each member signs the spend separately with their own hybrid key, over a message bound to
//!   this account's policy, so a member's signature can't be reused for another account.
//! - A spend carries the policy and at least `k` member signatures from distinct members; it is
//!   valid only if every included signature verifies.
//! - Unlike FROST, the policy (`k`, `n` and the member keys) becomes visible on-chain when the
//!   account spends.

use xcr_types::Hash32;

use crate::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, Keypair, PublicKey, Signature, SignatureScheme, domain_hash,
};

/// Most members a policy may list (keeps a spend of `k` full hybrid signatures within one
/// transport packet).
pub const MAX_MULTISIG_MEMBERS: usize = 8;

const POLICY_TAG: &str = "XCR.MULTISIG.POLICY.V1";
const SIGN_TAG: &str = "XCR.MULTISIG.SIGN.V1";

/// A k-of-n policy over hybrid member keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigPolicy {
    threshold: u8,
    members: Vec<PublicKey>,
}

impl MultisigPolicy {
    /// `1 <= threshold <= members.len() <= MAX_MULTISIG_MEMBERS`, every member a distinct
    /// hybrid key. Members are kept in canonical (sorted) order, so the same set always yields
    /// the same account.
    pub fn new(threshold: u8, mut members: Vec<PublicKey>) -> Option<Self> {
        members.sort_by(|a, b| a.merkle_root.as_bytes().cmp(b.merkle_root.as_bytes()));
        let distinct = members.windows(2).all(|w| w[0] != w[1]);
        let all_hybrid = members
            .iter()
            .all(|m| m.scheme == SignatureScheme::HybridSchnorr25519MlDsa65);
        (threshold >= 1
            && usize::from(threshold) <= members.len()
            && members.len() <= MAX_MULTISIG_MEMBERS
            && distinct
            && all_hybrid)
            .then_some(Self { threshold, members })
    }

    #[inline]
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    #[inline]
    pub fn members(&self) -> &[PublicKey] {
        &self.members
    }

    /// The 32-byte value stored as the account key's `merkle_root`.
    pub fn commitment(&self) -> Hash32 {
        domain_hash(POLICY_TAG, &[&self.to_bytes()])
    }

    /// The account's public key: `(HybridMultisig, commitment)`.
    pub fn account_public_key(&self) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::HybridMultisig,
            merkle_root: self.commitment(),
        }
    }

    /// `threshold (1) ‖ n (1) ‖ n × (scheme (1) ‖ key (32))`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 33 * self.members.len());
        out.push(self.threshold);
        out.push(self.members.len() as u8);
        for m in &self.members {
            out.push(m.scheme as u8);
            out.extend_from_slice(m.merkle_root.as_bytes());
        }
        out
    }

    /// Parses a policy, returning it and the bytes it used. Rejects non-canonical order.
    pub fn from_bytes_prefix(bytes: &[u8]) -> Option<(Self, usize)> {
        let threshold = *bytes.first()?;
        let n = usize::from(*bytes.get(1)?);
        let end = 2 + 33 * n;
        if n > MAX_MULTISIG_MEMBERS || bytes.len() < end {
            return None;
        }
        let members = bytes[2..end]
            .as_chunks::<33>()
            .0
            .iter()
            .map(|c| {
                Some(PublicKey {
                    scheme: SignatureScheme::from_u8(c[0])?,
                    merkle_root: Hash32(c[1..].try_into().ok()?),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let policy = Self::new(threshold, members.clone())?;
        (policy.members == members).then_some((policy, end))
    }

    /// The message a member signs for this account: bound to the policy commitment.
    fn member_message(&self, message: &[u8]) -> Hash32 {
        domain_hash(SIGN_TAG, &[self.commitment().as_bytes(), message])
    }

    /// A member's share of a spend: their self-contained hybrid signature (it embeds their key
    /// bundle, so anyone can check it from the 33-byte member key). `None` if `member` isn't
    /// in the policy or isn't a hybrid key.
    pub fn sign_share(&self, member: &mut Keypair, message: &[u8]) -> Option<(u8, Signature)> {
        let index = self
            .members
            .iter()
            .position(|m| *m == member.public_key())?;
        let msg = self.member_message(message);
        Some((
            index as u8,
            member.sign_publishing_key_bundle(msg.as_bytes())?,
        ))
    }

    /// Checks one share against this policy and `message`.
    pub fn verify_share(&self, index: u8, signature: &Signature, message: &[u8]) -> bool {
        self.members
            .get(usize::from(index))
            .is_some_and(|m| m.verify(self.member_message(message).as_bytes(), signature))
    }

    /// Combines shares into the account's spend signature, keeping the first valid share per
    /// member. `None` until at least `threshold` distinct members' valid shares are present.
    pub fn combine(&self, shares: &[(u8, Signature)], message: &[u8]) -> Option<Signature> {
        self.combine_at(shares, message, self.threshold)
    }

    /// Like [`Self::combine`], keeping `required` shares. `required` is at least this policy's
    /// threshold and at most the number of members. A group change asks for more signatures
    /// than an updated version does, and the extra shares stay in the signature.
    pub fn combine_at(
        &self,
        shares: &[(u8, Signature)],
        message: &[u8],
        required: u8,
    ) -> Option<Signature> {
        if required < self.threshold || usize::from(required) > self.members.len() {
            return None;
        }
        let mut kept: Vec<(u8, Signature)> = Vec::new();
        for (index, sig) in shares {
            if !kept.iter().any(|(i, _)| i == index) && self.verify_share(*index, sig, message) {
                kept.push((*index, sig.clone()));
            }
        }
        kept.sort_by_key(|(i, _)| *i);
        kept.truncate(usize::from(required));
        (kept.len() == usize::from(required)).then(|| Signature::Multisig {
            policy: self.clone(),
            shares: kept,
        })
    }
}

/// Verifies a [`Signature::Multisig`] for the account `account_key` (called by
/// `PublicKey::verify`).
pub(crate) fn verify_multisig(
    account_key: &PublicKey,
    message: &[u8],
    policy: &MultisigPolicy,
    shares: &[(u8, Signature)],
) -> bool {
    if account_key.scheme != SignatureScheme::HybridMultisig
        || policy.commitment() != account_key.merkle_root
        || shares.len() < usize::from(policy.threshold)
        || shares.len() > policy.members.len()
        || !shares.windows(2).all(|w| w[0].0 < w[1].0)
    {
        return false;
    }
    shares
        .iter()
        .all(|(index, sig)| policy.verify_share(*index, sig, message))
}

/// Largest encoded multisig signature: a full policy and one embedded-bundle hybrid signature
/// per member.
pub const MAX_MULTISIG_SIGNATURE_BYTES: usize = 1
    + (2 + 33 * MAX_MULTISIG_MEMBERS)
    + 1
    + MAX_MULTISIG_MEMBERS * (1 + 2 + HYBRID_SIGNATURE_WITH_KEY_BYTES);

/// `[scheme 5][policy][share count][(index, length u16, signature)...]`.
pub(crate) fn encode(policy: &MultisigPolicy, shares: &[(u8, Signature)], out: &mut Vec<u8>) {
    out.push(SignatureScheme::HybridMultisig as u8);
    out.extend_from_slice(&policy.to_bytes());
    out.push(shares.len() as u8);
    for (index, sig) in shares {
        let bytes = sig.to_bytes();
        out.push(*index);
        out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&bytes);
    }
}

/// Parses the body after the scheme byte.
pub(crate) fn decode(body: &[u8]) -> Option<Signature> {
    let (policy, mut pos) = MultisigPolicy::from_bytes_prefix(body)?;
    let count = usize::from(*body.get(pos)?);
    pos += 1;
    if count > policy.members.len() {
        return None;
    }
    let mut shares = Vec::with_capacity(count);
    for _ in 0..count {
        let index = *body.get(pos)?;
        let len = usize::from(u16::from_le_bytes(
            body.get(pos + 1..pos + 3)?.try_into().ok()?,
        ));
        pos += 3;
        if len > HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let sig = Signature::from_bytes(body.get(pos..pos + len)?)?;
        if !matches!(sig, Signature::Hybrid { .. }) {
            return None;
        }
        pos += len;
        shares.push((index, sig));
    }
    (pos == body.len()).then_some(Signature::Multisig { policy, shares })
}
