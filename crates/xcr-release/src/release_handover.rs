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

//! The handover of updated versions from the keyholders to the network (`docs/UPGRADES.md` §11,
//! Phase 2).
//!
//! - [`ReleaseHandoverRules`]: the window compute is measured over and the grace period before
//!   an updated version backed by the network installs.
//! - [`SealedComputeWindow`]: the compute each author was credited with in the sealed epochs of
//!   the window, built only from seals, so every node that applied the same seals measures the
//!   same thing.
//! - [`ReleaseBuildSignal`] and [`ReleaseSignalTally`]: a miner's signed signal for one
//!   reproducible build, and the share of the window's compute that signalled for it.
//!
//! **When the keys retire** is not decided here: the ledger decides it, from the seals every
//! node applies, and records the epoch in its state (`xcr_state::release_handover`). The node
//! updater takes the epoch from the ledger.

use std::collections::{BTreeMap, BTreeSet};

use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, Keypair, PublicKey, Signature, SignatureScheme, domain_hash,
};
use xcr_types::{Address, Hash32};

use crate::desktop_update::decode_hex_32;
use crate::node_update::REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS;

/// First line of a build signal's text form.
pub const RELEASE_SIGNAL_FORMAT: &str = "XCR_RELEASE_SIGNAL_V1";
/// Longest build signal text accepted.
pub const MAX_RELEASE_SIGNAL_BYTES: usize = 16 * 1024;
/// Most distinct builds a node keeps signals for at once.
pub const MAX_TRACKED_RELEASE_BUILDS: usize = 16;
/// Buckets a [`SealedComputeWindow`] is kept in.
const WINDOW_BUCKETS: u64 = 30;

const SIGNAL_DOMAIN: &str = "XCR.NODE_RELEASE.REPRO_BUILD_ATTEST.V1";

/// How long compute is measured, and how long a node waits after 85% before it installs.
/// These apply in both phases. The keys still decide when an update can be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseHandoverRules {
    /// Sealed epochs that compute is measured over: the 30-day window of §3.
    pub window_epochs: u64,
    /// Epochs an updated version waits after reaching 85% before it installs: the 30-day grace of §3.
    pub grace_epochs: u64,
}

impl ReleaseHandoverRules {
    /// The 30-day window and grace period of `UPGRADES.md` §3, on every network.
    pub const PHASE2: Self = Self {
        window_epochs: 43_200,
        grace_epochs: 43_200,
    };
}

/// Who may publish updated versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseAuthorityPhase {
    /// The keys decide when an update can be sent. A node still installs it only with 85% of
    /// compute and the grace period.
    Keyholders,
    /// The ledger has recorded that the Phase 2 thresholds were met, at this epoch. The keys
    /// still decide when an update can be sent. A node installs it only with 85% of compute
    /// and the grace period, the same as in Phase 1.
    Network { keys_retired_at_epoch: u64 },
}

/// One author above this share of the window can block an 85% vote by sitting out.
pub const COMPUTE_VOTE_MAX_AUTHOR_BPS: u64 = 1_500;
/// Below this many authors for half the window, an 85% vote is a handful of machines.
pub const COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF: u64 = 7;

/// Whether the window's compute is spread widely enough for an 85% signal to mean a network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputeVote {
    /// The largest author's share of the window, in basis points. `10_000` when the window is empty.
    pub largest_share_bps: u64,
    /// Authors, counted from the largest, needed to reach half the window's compute.
    pub authors_for_half: u64,
}

impl ComputeVote {
    /// `true` when every author holds at most 15% and it takes at least 7 authors to make half.
    pub const fn is_meaningful(&self) -> bool {
        self.largest_share_bps <= COMPUTE_VOTE_MAX_AUTHOR_BPS
            && self.authors_for_half >= COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF
    }
}

/// The compute each author was credited with in the sealed epochs of a window, kept in 30
/// buckets. A seal the node did not see adds no weight. A gap does not clear the seals it did
/// see. A node that joins from a snapshot starts empty and waits until it has seen a window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedComputeWindow {
    window_epochs: u64,
    first_epoch: Option<u64>,
    last_epoch: Option<u64>,
    buckets: BTreeMap<u64, BTreeMap<Address, u64>>,
}

impl SealedComputeWindow {
    pub fn new(window_epochs: u64) -> Self {
        Self {
            window_epochs: window_epochs.max(1),
            first_epoch: None,
            last_epoch: None,
            buckets: BTreeMap::new(),
        }
    }

    fn bucket_epochs(&self) -> u64 {
        self.window_epochs.div_ceil(WINDOW_BUCKETS).max(1)
    }

    /// Adds the shares of the seal of `epoch`: each share's author and verified weight.
    /// Returns `false` for a seal at or before one already counted. A gap leaves the other
    /// seals in place; the missed epoch simply has no weight.
    pub fn observe_seal(
        &mut self,
        epoch: u64,
        shares: impl IntoIterator<Item = (Address, u64)>,
    ) -> bool {
        if let Some(last) = self.last_epoch
            && epoch <= last
        {
            return false;
        }
        self.last_epoch = Some(epoch);
        let width = self.bucket_epochs();
        let bucket = self.buckets.entry(epoch / width).or_default();
        for (author, weight) in shares {
            if weight > 0 {
                let w = bucket.entry(author).or_default();
                *w = w.saturating_add(weight);
            }
        }
        let window_start = (epoch + 1).saturating_sub(self.window_epochs);
        self.buckets
            .retain(|idx, _| (idx + 1).saturating_mul(width) > window_start);
        self.first_epoch = self.buckets.keys().next().map(|idx| idx.saturating_mul(width));
        true
    }

    /// The spread of the seals in the window.
    pub fn compute_vote(&self) -> ComputeVote {
        let weights = self.weights();
        let total: u128 = weights.values().map(|w| u128::from(*w)).sum();
        if total == 0 {
            return ComputeVote {
                largest_share_bps: 10_000,
                authors_for_half: 0,
            };
        }
        let mut vals: Vec<u128> = weights.values().map(|w| u128::from(*w)).collect();
        vals.sort_unstable_by(|a, b| b.cmp(a));
        let largest = vals[0].saturating_mul(10_000) / total;
        let mut acc = 0u128;
        let mut authors_for_half = 0u64;
        for v in vals {
            acc = acc.saturating_add(v);
            authors_for_half = authors_for_half.saturating_add(1);
            if acc.saturating_mul(2) >= total {
                break;
            }
        }
        ComputeVote {
            largest_share_bps: u64::try_from(largest).unwrap_or(u64::MAX),
            authors_for_half,
        }
    }

    /// The 85% install rule is in force once this node has a whole window and that window's
    /// vote is wide enough that one author cannot block it.
    pub fn requires_supermajority(&self) -> bool {
        self.covers_full_window() && self.compute_vote().is_meaningful()
    }

    /// `true` once it has seen every seal of a whole window, one after another.
    pub fn covers_full_window(&self) -> bool {
        match (self.first_epoch, self.last_epoch) {
            (Some(first), Some(last)) => last - first + 1 >= self.window_epochs,
            _ => false,
        }
    }

    /// The last sealed epoch counted.
    pub const fn last_epoch(&self) -> Option<u64> {
        self.last_epoch
    }

    /// Each author's compute in the window.
    pub fn weights(&self) -> BTreeMap<Address, u64> {
        let mut out: BTreeMap<Address, u64> = BTreeMap::new();
        for bucket in self.buckets.values() {
            for (author, w) in bucket {
                let e = out.entry(*author).or_default();
                *e = e.saturating_add(*w);
            }
        }
        out
    }

    /// The window's compute, summed over every author.
    pub fn total_weight(&self) -> u128 {
        self.buckets
            .values()
            .flat_map(|b| b.values())
            .map(|w| u128::from(*w))
            .sum()
    }

    /// The text form a node keeps on disk: [`Self::closed_buckets_text`] followed by
    /// [`Self::open_bucket_text`].
    pub fn to_text(&self) -> String {
        self.closed_buckets_text() + &self.open_bucket_text()
    }

    /// The bucket the last counted seal fell in.
    pub fn open_bucket(&self) -> Option<u64> {
        self.last_epoch.map(|e| e / self.bucket_epochs())
    }

    /// The window length and every bucket before the open one. It changes only when a bucket
    /// closes, so a node writes it then, not at every seal.
    pub fn closed_buckets_text(&self) -> String {
        let open = self.open_bucket();
        let mut out = format!("window={}\n", self.window_epochs);
        for (idx, bucket) in &self.buckets {
            if Some(*idx) != open {
                Self::bucket_lines(&mut out, *idx, bucket);
            }
        }
        out
    }

    /// The first and last epoch counted and the open bucket: what changes at every seal.
    pub fn open_bucket_text(&self) -> String {
        let mut out = format!("window={}\n", self.window_epochs);
        if let (Some(first), Some(last)) = (self.first_epoch, self.last_epoch) {
            out.push_str(&format!("first={first}\nlast={last}\n"));
        }
        if let Some(open) = self.open_bucket()
            && let Some(bucket) = self.buckets.get(&open)
        {
            Self::bucket_lines(&mut out, open, bucket);
        }
        out
    }

    fn bucket_lines(out: &mut String, idx: u64, bucket: &BTreeMap<Address, u64>) {
        for (author, w) in bucket {
            out.push_str(&format!("b={idx} {} {w}\n", hex_encode(&author.0)));
        }
    }

    /// Reads [`Self::to_text`]. A file for another window length, or one that doesn't parse,
    /// gives an empty window: the node measures again from the next seal.
    pub fn from_text(text: &str, window_epochs: u64) -> Self {
        Self::parse(text, window_epochs).unwrap_or_else(|| Self::new(window_epochs))
    }

    fn parse(text: &str, window_epochs: u64) -> Option<Self> {
        let mut out = Self::new(window_epochs);
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let (key, val) = line.trim().split_once('=')?;
            match key {
                "window" => {
                    if val.parse::<u64>().ok()? != out.window_epochs {
                        return None;
                    }
                }
                "first" => out.first_epoch = Some(val.parse().ok()?),
                "last" => out.last_epoch = Some(val.parse().ok()?),
                "b" => {
                    let mut parts = val.split(' ');
                    let idx: u64 = parts.next()?.parse().ok()?;
                    let author = Address(decode_hex_32(parts.next()?)?);
                    let w: u64 = parts.next()?.parse().ok()?;
                    if out
                        .buckets
                        .entry(idx)
                        .or_default()
                        .insert(author, w)
                        .is_some()
                    {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if out.first_epoch.is_some() != out.last_epoch.is_some() || out.first_epoch > out.last_epoch
        {
            return None;
        }
        // Buckets from before the window started again (written before a gap) don't count.
        if let Some(first) = out.first_epoch {
            let width = out.bucket_epochs();
            out.buckets
                .retain(|idx, _| (idx + 1).saturating_mul(width) > first);
        }
        // A closed-buckets file newer than the open one (a crash between the two writes) has a
        // bucket after the last epoch: the files disagree, so start again.
        if out.buckets.keys().next_back().copied() > out.open_bucket() {
            return None;
        }
        Some(out)
    }
}

/// One miner's signal that it supports one reproducible build: it rebuilt the binaries from
/// `source_tree_root` with `toolchain_digest` and got the build named by `build_hash`
/// (`NodeReleaseManifest::reproducible_build_hash`). Signed with the key the miner's shares are
/// authored with, so it counts for the compute the seals credit to that author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseBuildSignal {
    pub build_hash: Hash32,
    pub source_tree_root: Hash32,
    pub toolchain_digest: Hash32,
    pub signer: PublicKey,
    pub signature: Vec<u8>,
}

impl ReleaseBuildSignal {
    /// What a miner signs.
    pub fn digest(
        build_hash: &Hash32,
        source_tree_root: &Hash32,
        toolchain_digest: &Hash32,
    ) -> Hash32 {
        domain_hash(
            SIGNAL_DOMAIN,
            &[
                build_hash.as_bytes(),
                source_tree_root.as_bytes(),
                toolchain_digest.as_bytes(),
            ],
        )
    }

    /// Signs with the miner's hybrid key. `None` for any other kind of key.
    pub fn sign(
        miner: &mut Keypair,
        build_hash: Hash32,
        source_tree_root: Hash32,
        toolchain_digest: Hash32,
    ) -> Option<Self> {
        let signer = miner.public_key();
        if signer.scheme != SignatureScheme::HybridSchnorr25519MlDsa65 {
            return None;
        }
        let digest = Self::digest(&build_hash, &source_tree_root, &toolchain_digest);
        let signature = miner
            .sign_publishing_key_bundle(digest.as_bytes())?
            .to_bytes();
        Some(Self {
            build_hash,
            source_tree_root,
            toolchain_digest,
            signer,
            signature,
        })
    }

    /// The share author this signal speaks for.
    pub fn signer_address(&self) -> Address {
        self.signer.to_address()
    }

    /// This signal's digest.
    pub fn signed_digest(&self) -> Hash32 {
        Self::digest(
            &self.build_hash,
            &self.source_tree_root,
            &self.toolchain_digest,
        )
    }

    /// `true` when the hybrid signature is valid for the signer's key.
    pub fn verify(&self) -> bool {
        self.signer.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
            && self.signature.len() == HYBRID_SIGNATURE_WITH_KEY_BYTES
            && Signature::from_bytes(&self.signature)
                .is_some_and(|sig| self.signer.verify(self.signed_digest().as_bytes(), &sig))
    }

    pub fn to_text(&self) -> String {
        format!(
            "format={RELEASE_SIGNAL_FORMAT}\nbuild_hash={}\nsource_tree_root={}\ntoolchain_digest={}\nsigner={}\nsignature={}\n",
            self.build_hash.to_hex(),
            self.source_tree_root.to_hex(),
            self.toolchain_digest.to_hex(),
            self.signer.merkle_root.to_hex(),
            hex_encode(&self.signature)
        )
    }

    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() > MAX_RELEASE_SIGNAL_BYTES {
            return None;
        }
        let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once('=')?;
            if fields.insert(k.trim(), v.trim()).is_some() {
                return None;
            }
        }
        if fields.len() != 6 || fields.get("format") != Some(&RELEASE_SIGNAL_FORMAT) {
            return None;
        }
        let hash = |k: &str| decode_hex_32(fields.get(k)?).map(Hash32);
        let signature = hex_decode(fields.get("signature")?)?;
        if signature.len() != HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        Some(Self {
            build_hash: hash("build_hash")?,
            source_tree_root: hash("source_tree_root")?,
            toolchain_digest: hash("toolchain_digest")?,
            signer: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: hash("signer")?,
            },
            signature,
        })
    }
}

/// Why a build signal was not counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalRefused {
    /// The signature is not valid.
    BadSignature,
    /// The signal names no source tree or no toolchain, so it is not a rebuild.
    NotARebuild,
    /// The signer was credited with no compute in the window.
    NotAComputeNode,
    /// The node already tracks [`MAX_TRACKED_RELEASE_BUILDS`] builds with more backing.
    TooManyBuilds,
}

/// The miners whose signals a node has checked, by signed digest. Only who signalled is kept
/// (a signature is checked once, when it arrives), so memory stays at one address per signer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseSignalTally {
    by_digest: BTreeMap<Hash32, (Hash32, BTreeSet<Address>)>,
}

impl ReleaseSignalTally {
    /// Counts `signal` if it is valid and its signer has compute in `weights`. `Ok(true)` the
    /// first time this signer's signal for this digest is counted; `Ok(false)` if it already
    /// was. A signal that makes room for itself evicts the tracked digest with the least
    /// backing, which is returned in `evicted`.
    pub fn add(
        &mut self,
        signal: &ReleaseBuildSignal,
        weights: &BTreeMap<Address, u64>,
        evicted: &mut Option<Hash32>,
    ) -> Result<bool, SignalRefused> {
        let signer = signal.signer_address();
        let signer_weight = weights.get(&signer).copied().unwrap_or(0);
        if signer_weight == 0 {
            return Err(SignalRefused::NotAComputeNode);
        }
        let digest = signal.signed_digest();
        if self
            .by_digest
            .get(&digest)
            .is_some_and(|(_, signers)| signers.contains(&signer))
        {
            return Ok(false);
        }
        if !signal.verify() {
            return Err(SignalRefused::BadSignature);
        }
        if signal.source_tree_root == Hash32::ZERO || signal.toolchain_digest == Hash32::ZERO {
            return Err(SignalRefused::NotARebuild);
        }
        if !self.by_digest.contains_key(&digest)
            && self.by_digest.len() >= MAX_TRACKED_RELEASE_BUILDS
        {
            let weakest = self
                .by_digest
                .iter()
                .map(|(d, (_, signers))| (Self::signed_weight(signers, weights), *d))
                .min();
            match weakest {
                Some((w, d)) if w < u128::from(signer_weight) => {
                    self.by_digest.remove(&d);
                    *evicted = Some(d);
                }
                _ => return Err(SignalRefused::TooManyBuilds),
            }
        }
        Ok(self
            .by_digest
            .entry(digest)
            .or_insert_with(|| (signal.build_hash, BTreeSet::new()))
            .1
            .insert(signer))
    }

    fn signed_weight(signers: &BTreeSet<Address>, weights: &BTreeMap<Address, u64>) -> u128 {
        signers
            .iter()
            .map(|a| u128::from(weights.get(a).copied().unwrap_or(0)))
            .sum()
    }

    /// The share of `total_weight`, in basis points, that signalled for `build_hash` (the best
    /// of the digests naming it), each signer counted at its weight in `weights`.
    pub fn backing_bps(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
        total_weight: u128,
    ) -> u64 {
        if total_weight == 0 {
            return 0;
        }
        self.by_digest
            .values()
            .filter(|(b, _)| b == build_hash)
            .map(|(_, signers)| {
                Self::signed_weight(signers, weights).saturating_mul(10_000) / total_weight
            })
            .max()
            .map_or(0, |bps| u64::try_from(bps).unwrap_or(u64::MAX))
    }

    /// `true` when at least 85% of `total_weight` signalled for `build_hash`.
    pub fn is_backed(
        &self,
        build_hash: &Hash32,
        weights: &BTreeMap<Address, u64>,
        total_weight: u128,
    ) -> bool {
        self.backing_bps(build_hash, weights, total_weight) >= REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS
    }

    /// The builds signals were counted for.
    pub fn build_hashes(&self) -> BTreeSet<Hash32> {
        self.by_digest.values().map(|(b, _)| *b).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn miner(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
    }

    #[test]
    fn the_window_counts_only_seals_seen_one_after_another_and_forgets_old_ones() {
        let (a, b) = (Address([1; 32]), Address([2; 32]));
        let mut w = SealedComputeWindow::new(60);
        for e in 10..70 {
            assert!(w.observe_seal(e, [(a, 1), (b, if e < 12 { 5 } else { 0 })]));
        }
        assert!(w.covers_full_window());
        assert!(!w.observe_seal(69, [(b, 100)]), "a seal is counted once");
        assert_eq!(w.weights().len(), 2);
        // Bucket granularity is two epochs: after 60 more seals `b`'s old work is gone.
        for e in 70..130 {
            w.observe_seal(e, [(a, 1)]);
        }
        assert_eq!(w.weights().len(), 1);
        assert_eq!(SealedComputeWindow::from_text(&w.to_text(), 60), w);
        assert_eq!(
            SealedComputeWindow::from_text(&(w.closed_buckets_text() + &w.open_bucket_text()), 60),
            w
        );
        // A gap longer than the window drops the old seals. Buckets kept from before it are
        // not read back. A one-epoch hole does not.
        let mut stayed = SealedComputeWindow::new(60);
        for e in 70..130 {
            stayed.observe_seal(e, [(a, 1)]);
        }
        let before_hole = stayed.total_weight();
        stayed.observe_seal(131, [(a, 1)]);
        assert!(stayed.covers_full_window());
        assert!(stayed.total_weight() > before_hole - 60);
        let closed_before_gap = w.closed_buckets_text();
        w.observe_seal(200, [(a, 1)]);
        assert_eq!(
            SealedComputeWindow::from_text(&(closed_before_gap + &w.open_bucket_text()), 60),
            w
        );
        assert!(!w.covers_full_window());
        assert_eq!(w.total_weight(), 1);
    }

    #[test]
    fn backing_counts_signers_at_their_sealed_weight_and_ignores_strangers() {
        let (mut m1, mut m2, mut stranger) = (miner(1), miner(2), miner(3));
        let weights = BTreeMap::from([(m1.address(), 80u64), (m2.address(), 20u64)]);
        let build = Hash32([9; 32]);
        let source = Hash32([4; 32]);
        let toolchain = Hash32([5; 32]);
        let s1 = ReleaseBuildSignal::sign(&mut m1, build, source, toolchain).unwrap();
        let parsed = ReleaseBuildSignal::from_text(&s1.to_text()).unwrap();
        assert_eq!(parsed, s1);
        let mut tally = ReleaseSignalTally::default();
        let ev = &mut None;
        assert_eq!(tally.add(&parsed, &weights, ev), Ok(true));
        assert_eq!(tally.add(&s1, &weights, ev), Ok(false));
        assert!(!tally.is_backed(&build, &weights, 100));
        let s3 = ReleaseBuildSignal::sign(&mut stranger, build, source, toolchain).unwrap();
        assert_eq!(
            tally.add(&s3, &weights, ev),
            Err(SignalRefused::NotAComputeNode)
        );
        let mut forged = ReleaseBuildSignal::sign(&mut m2, Hash32([8; 32]), source, toolchain).unwrap();
        forged.build_hash = build;
        assert_eq!(
            tally.add(&forged, &weights, ev),
            Err(SignalRefused::BadSignature)
        );
        let blank = ReleaseBuildSignal::sign(&mut m2, build, Hash32::ZERO, toolchain).unwrap();
        assert_eq!(
            tally.add(&blank, &weights, ev),
            Err(SignalRefused::NotARebuild)
        );
        let s2 = ReleaseBuildSignal::sign(&mut m2, build, source, toolchain).unwrap();
        assert_eq!(tally.add(&s2, &weights, ev), Ok(true));
        assert!(tally.is_backed(&build, &weights, 100));
        assert_eq!(tally.backing_bps(&build, &weights, 100), 10_000);
    }

    #[test]
    fn a_compute_vote_counts_only_when_one_author_cannot_block_it() {
        let mut wide = SealedComputeWindow::new(10);
        let shares: Vec<(Address, u64)> = (0..20u8).map(|i| (Address([i + 1; 32]), 5)).collect();
        for e in 0..10 {
            wide.observe_seal(e, shares.iter().copied());
        }
        let vote = wide.compute_vote();
        assert!(vote.is_meaningful(), "{vote:?}");
        assert!(wide.requires_supermajority());

        let mut narrow = SealedComputeWindow::new(10);
        let whale = [
            (Address([1; 32]), 50u64),
            (Address([2; 32]), 30),
            (Address([3; 32]), 10),
            (Address([4; 32]), 10),
        ];
        for e in 0..10 {
            narrow.observe_seal(e, whale);
        }
        assert!(!narrow.compute_vote().is_meaningful());
        assert!(!narrow.requires_supermajority());
        assert!(!SealedComputeWindow::new(10).requires_supermajority());
    }
}
