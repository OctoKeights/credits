//! **Adaptive batched validator votes and quorum certificates** (`QUANTUM_READINESS.md` D6,
//! §6.3, §3.3).
//!
//! - A validator signs one **batch root**: the Merkle root over the ids of every transaction it
//!   is voting for at that moment. When it's idle that batch holds one transaction, so latency is
//!   exactly that of signing a single vote; under load one signature covers many transactions.
//!   This is what makes larger (quantum-safe) validator signatures affordable later.
//! - Each transaction still gets its own [`BatchVote`]: the signature plus an [`InclusionProof`]
//!   showing the transaction is in the signed batch, so settlement stays one round trip.
//! - A [`QuorumCertificate`] is a set of such votes from distinct committee members whose weight
//!   reaches the quorum threshold. Peers verify it before treating a transaction as final.
//!
//! The Merkle tree is domain separated (leaf, node and root tags), promotes an unpaired node
//! instead of duplicating it, and commits to the leaf count in the root, so a proof can't be
//! replayed for a different tree shape (the CVE-2012-2459 class of bug).

use std::collections::{BTreeSet, VecDeque};

use xcr_crypto::{Keypair, Signature, domain_hash};
use xcr_types::{Address, EpochId, Hash32};

use crate::QuorumCommittee;

const LEAF_TAG: &str = "XCR.CONSENSUS.VOTE_LEAF.V1";
const NODE_TAG: &str = "XCR.CONSENSUS.VOTE_NODE.V1";
const ROOT_TAG: &str = "XCR.CONSENSUS.VOTE_ROOT.V1";
const VOTE_TAG: &str = "XCR.CONSENSUS.BATCH_VOTE.V1";

/// Most transactions one batch signature may cover.
pub const MAX_VOTE_BATCH: usize = 1_024;
/// Proof depth for [`MAX_VOTE_BATCH`] leaves (`ceil(log2(1024))`).
pub const MAX_PROOF_DEPTH: usize = 10;
/// Longest accepted vote signature (a hybrid validator key with its embedded key bundle).
pub const MAX_VOTE_SIGNATURE_BYTES: usize = xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

fn leaf(tx_id: &Hash32) -> Hash32 {
    domain_hash(LEAF_TAG, &[tx_id.as_bytes()])
}

fn node(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(NODE_TAG, &[left.as_bytes(), right.as_bytes()])
}

fn seal_root(leaf_count: u32, top: &Hash32) -> Hash32 {
    domain_hash(ROOT_TAG, &[&leaf_count.to_le_bytes(), top.as_bytes()])
}

/// The message a validator signs for a batch: bound to the chain, the epoch and the root.
pub fn batch_vote_message(chain_id: &str, epoch: EpochId, root: &Hash32) -> Hash32 {
    domain_hash(
        VOTE_TAG,
        &[chain_id.as_bytes(), &epoch.0.to_le_bytes(), root.as_bytes()],
    )
}

/// Shows that one transaction id is a leaf of a batch with `leaf_count` leaves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof {
    pub leaf_count: u32,
    pub index: u32,
    pub siblings: Vec<Hash32>,
}

impl InclusionProof {
    /// `leaf_count (4) ‖ index (4) ‖ sibling count (1) ‖ siblings`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.leaf_count.to_le_bytes());
        out.extend_from_slice(&self.index.to_le_bytes());
        out.push(self.siblings.len() as u8);
        for s in &self.siblings {
            out.extend_from_slice(s.as_bytes());
        }
    }

    pub fn encoded_len(&self) -> usize {
        4 + 4 + 1 + 32 * self.siblings.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let leaf_count = take_u32(bytes, pos)?;
        let index = take_u32(bytes, pos)?;
        let sib_count = *bytes.get(*pos)? as usize;
        *pos += 1;
        if sib_count > MAX_PROOF_DEPTH {
            return None;
        }
        let mut siblings = Vec::with_capacity(sib_count);
        for _ in 0..sib_count {
            siblings.push(Hash32::from_bytes(take_array::<32>(bytes, pos)?));
        }
        Some(Self {
            leaf_count,
            index,
            siblings,
        })
    }

    /// Recomputes the batch root for `tx_id`, or `None` if the proof is malformed.
    pub fn root_for(&self, tx_id: &Hash32) -> Option<Hash32> {
        let leaf_count = self.leaf_count as usize;
        if leaf_count == 0
            || leaf_count > MAX_VOTE_BATCH
            || self.index as usize >= leaf_count
            || self.siblings.len() > MAX_PROOF_DEPTH
        {
            return None;
        }
        let mut current = leaf(tx_id);
        let mut idx = self.index as usize;
        let mut level_len = leaf_count;
        let mut siblings = self.siblings.iter();
        while level_len > 1 {
            let promoted = idx == level_len - 1 && !level_len.is_multiple_of(2);
            if !promoted {
                let sibling = siblings.next()?;
                current = if idx.is_multiple_of(2) {
                    node(&current, sibling)
                } else {
                    node(sibling, &current)
                };
            }
            idx /= 2;
            level_len = level_len.div_ceil(2);
        }
        if siblings.next().is_some() {
            return None;
        }
        Some(seal_root(self.leaf_count, &current))
    }
}

/// A Merkle tree over the transaction ids one validator votes for in a single signature.
#[derive(Clone, Debug)]
pub struct VoteBatch {
    tx_ids: Vec<Hash32>,
    levels: Vec<Vec<Hash32>>,
    root: Hash32,
}

impl VoteBatch {
    /// Builds a batch over `tx_ids` (1 to [`MAX_VOTE_BATCH`] ids, duplicates removed by caller).
    pub fn new(tx_ids: Vec<Hash32>) -> Option<Self> {
        if tx_ids.is_empty() || tx_ids.len() > MAX_VOTE_BATCH {
            return None;
        }
        let mut levels = vec![tx_ids.iter().map(leaf).collect::<Vec<_>>()];
        while levels.last()?.len() > 1 {
            let prev = levels.last()?;
            let next = prev
                .chunks(2)
                .map(|pair| match pair {
                    [l, r] => node(l, r),
                    [only] => *only,
                    _ => unreachable!(),
                })
                .collect();
            levels.push(next);
        }
        let root = seal_root(tx_ids.len() as u32, &levels.last()?[0]);
        Some(Self {
            tx_ids,
            levels,
            root,
        })
    }

    #[inline]
    pub const fn root(&self) -> Hash32 {
        self.root
    }

    #[inline]
    pub fn tx_ids(&self) -> &[Hash32] {
        &self.tx_ids
    }

    /// Inclusion proof for the leaf at `index`.
    pub fn proof(&self, index: usize) -> Option<InclusionProof> {
        if index >= self.tx_ids.len() {
            return None;
        }
        let mut siblings = Vec::new();
        let mut idx = index;
        for level in &self.levels[..self.levels.len() - 1] {
            let promoted = idx == level.len() - 1 && !level.len().is_multiple_of(2);
            if !promoted {
                siblings.push(level[idx ^ 1]);
            }
            idx /= 2;
        }
        Some(InclusionProof {
            leaf_count: self.tx_ids.len() as u32,
            index: index as u32,
            siblings,
        })
    }

    /// Signs this batch's root once with `validator_kp` and returns the signature bytes.
    pub fn sign(&self, validator_kp: &mut Keypair, chain_id: &str, epoch: EpochId) -> Vec<u8> {
        let msg = batch_vote_message(chain_id, epoch, &self.root);
        validator_kp.sign(msg.as_bytes()).to_bytes()
    }

    /// The per-transaction vote for the leaf at `index`, carrying the batch signature.
    pub fn vote(&self, index: usize, validator: Address, signature: &[u8]) -> Option<BatchVote> {
        Some(BatchVote {
            validator,
            proof: self.proof(index)?,
            signature: signature.to_vec(),
        })
    }
}

/// Remembers batch signatures already verified, so one batch costs one signature check no
/// matter how many of its transactions arrive. Bounded; oldest entries are forgotten first.
#[derive(Debug, Default)]
pub struct VerifiedVoteCache {
    seen: BTreeSet<(Address, EpochId, Hash32)>,
    order: VecDeque<(Address, EpochId, Hash32)>,
}

impl VerifiedVoteCache {
    pub const CAPACITY: usize = 8_192;

    fn contains(&self, key: &(Address, EpochId, Hash32)) -> bool {
        self.seen.contains(key)
    }

    fn insert(&mut self, key: (Address, EpochId, Hash32)) {
        if self.seen.insert(key) {
            self.order.push_back(key);
            while self.order.len() > Self::CAPACITY {
                if let Some(old) = self.order.pop_front() {
                    self.seen.remove(&old);
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// One validator's vote for one transaction: the batch signature and the transaction's proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchVote {
    pub validator: Address,
    pub proof: InclusionProof,
    pub signature: Vec<u8>,
}

impl BatchVote {
    /// Verifies this vote for `tx_id` against `committee` and returns the validator's weight.
    /// Signatures already in `cache` are not checked again.
    pub fn verify(
        &self,
        chain_id: &str,
        committee: &QuorumCommittee,
        tx_id: &Hash32,
        cache: Option<&mut VerifiedVoteCache>,
    ) -> Option<u64> {
        let member = committee.get_member(&self.validator)?;
        let root = self.proof.root_for(tx_id)?;
        let key = (self.validator, committee.epoch, root);
        if cache.as_ref().is_some_and(|c| c.contains(&key)) {
            return Some(member.weight);
        }
        if self.signature.len() > MAX_VOTE_SIGNATURE_BYTES {
            return None;
        }
        let sig = Signature::from_bytes(&self.signature)?;
        let msg = batch_vote_message(chain_id, committee.epoch, &root);
        if !member.public_key.verify(msg.as_bytes(), &sig) {
            return None;
        }
        if let Some(c) = cache {
            c.insert(key);
        }
        Some(member.weight)
    }
}

/// Proof that a quorum of the `epoch` committee voted for one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub epoch: EpochId,
    pub votes: Vec<BatchVote>,
}

impl QuorumCertificate {
    /// `true` if the votes come from distinct members of `committee` (which must be the
    /// certificate's epoch), all verify for `tx_id`, and their weight reaches the quorum
    /// threshold.
    pub fn verify(
        &self,
        chain_id: &str,
        committee: &QuorumCommittee,
        tx_id: &Hash32,
        mut cache: Option<&mut VerifiedVoteCache>,
    ) -> bool {
        if committee.epoch != self.epoch || self.votes.len() > committee.members().len() {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut weight = 0u64;
        for vote in &self.votes {
            if !seen.insert(vote.validator) {
                return false;
            }
            match vote.verify(chain_id, committee, tx_id, cache.as_deref_mut()) {
                Some(w) => weight = weight.saturating_add(w),
                None => return false,
            }
        }
        weight >= committee.quorum_threshold()
    }

    /// `epoch (8) ‖ count (2) ‖ votes`, each `validator (32) ‖ leaf_count (4) ‖ index (4) ‖
    /// sibling count (1) ‖ siblings ‖ signature length (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&(self.votes.len() as u16).to_le_bytes());
        for v in &self.votes {
            out.extend_from_slice(v.validator.as_bytes());
            v.proof.encode_into(out);
            out.extend_from_slice(&(v.signature.len() as u16).to_le_bytes());
            out.extend_from_slice(&v.signature);
        }
    }

    pub fn encoded_len(&self) -> usize {
        10 + self
            .votes
            .iter()
            .map(|v| 32 + v.proof.encoded_len() + 2 + v.signature.len())
            .sum::<usize>()
    }

    /// Decodes a certificate written by [`QuorumCertificate::encode_into`], advancing `pos`.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let count = take_u16(bytes, pos)? as usize;
        if count > MAX_CERTIFICATE_VOTES {
            return None;
        }
        let mut votes = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
            let proof = InclusionProof::decode_from(bytes, pos)?;
            let sig_len = take_u16(bytes, pos)? as usize;
            if sig_len > MAX_VOTE_SIGNATURE_BYTES {
                return None;
            }
            let signature = bytes.get(*pos..*pos + sig_len)?.to_vec();
            *pos += sig_len;
            votes.push(BatchVote {
                validator,
                proof,
                signature,
            });
        }
        Some(Self { epoch, votes })
    }
}

/// Most votes a certificate may carry on the wire.
pub const MAX_CERTIFICATE_VOTES: usize = 512;

fn take_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let arr = bytes.get(*pos..*pos + N)?.try_into().ok()?;
    *pos += N;
    Some(arr)
}

fn take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    take_array::<2>(bytes, pos).map(u16::from_le_bytes)
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    take_array::<4>(bytes, pos).map(u32::from_le_bytes)
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    take_array::<8>(bytes, pos).map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QuorumMember;
    use xcr_crypto::SignatureScheme;

    const CHAIN: &str = "xcr-test-chain";

    fn ids(n: usize) -> Vec<Hash32> {
        (0..n)
            .map(|i| domain_hash("TEST.TX", &[&(i as u64).to_le_bytes()]))
            .collect()
    }

    fn committee(n: u8, epoch: u64) -> (QuorumCommittee, Vec<Keypair>) {
        let kps: Vec<Keypair> = (1..=n)
            .map(|i| Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]))
            .collect();
        let members = kps
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 150,
            })
            .collect();
        (QuorumCommittee::new(EpochId(epoch), members), kps)
    }

    #[test]
    fn every_leaf_of_every_batch_size_proves_into_its_root() {
        for n in 1..=70 {
            let all = ids(n);
            let batch = VoteBatch::new(all.clone()).unwrap();
            for (i, id) in all.iter().enumerate() {
                let proof = batch.proof(i).unwrap();
                assert!(proof.siblings.len() <= MAX_PROOF_DEPTH);
                assert_eq!(proof.root_for(id), Some(batch.root()), "n={n} i={i}");
            }
        }
        let max = VoteBatch::new(ids(MAX_VOTE_BATCH)).unwrap();
        assert_eq!(max.proof(MAX_VOTE_BATCH - 1).unwrap().siblings.len(), 10);
        assert!(VoteBatch::new(Vec::new()).is_none());
        assert!(VoteBatch::new(ids(MAX_VOTE_BATCH + 1)).is_none());
    }

    #[test]
    fn proofs_do_not_transfer_to_other_leaves_shapes_or_roots() {
        let all = ids(7);
        let batch = VoteBatch::new(all.clone()).unwrap();
        let proof = batch.proof(3).unwrap();
        // Wrong transaction.
        assert_ne!(proof.root_for(&all[4]), Some(batch.root()));
        // Same leaves claimed as a different tree size or position.
        let mut resized = proof.clone();
        resized.leaf_count = 8;
        assert_ne!(resized.root_for(&all[3]), Some(batch.root()));
        let mut moved = proof.clone();
        moved.index = 2;
        assert_ne!(moved.root_for(&all[3]), Some(batch.root()));
        // Extra or missing siblings are malformed.
        let mut extra = proof.clone();
        extra.siblings.push(Hash32::from_bytes([0; 32]));
        assert_eq!(extra.root_for(&all[3]), None);
        let mut short = proof;
        short.siblings.pop();
        assert_eq!(short.root_for(&all[3]), None);
        // A batch of 6 is not the batch of 7 with its last leaf dropped.
        let six = VoteBatch::new(all[..6].to_vec()).unwrap();
        assert_ne!(six.root(), batch.root());
    }

    #[test]
    fn a_quorum_certificate_needs_distinct_valid_members_and_threshold_weight() {
        let (comm, mut kps) = committee(4, 9);
        let txs = ids(5);
        let target = txs[2];
        // Each validator votes on its own batch containing the target.
        let mut votes = Vec::new();
        for (v, kp) in kps.iter_mut().enumerate() {
            let mine: Vec<Hash32> = txs.iter().copied().skip(v % 2).collect();
            let batch = VoteBatch::new(mine.clone()).unwrap();
            let sig = batch.sign(kp, CHAIN, EpochId(9));
            let idx = mine.iter().position(|t| *t == target).unwrap();
            votes.push(batch.vote(idx, kp.address(), &sig).unwrap());
        }

        let threshold_votes = votes[..3].to_vec(); // 300 of 400 >= 267
        let cert = QuorumCertificate {
            epoch: EpochId(9),
            votes: threshold_votes.clone(),
        };
        assert!(cert.verify(CHAIN, &comm, &target, None));
        // Not for another transaction, chain or epoch.
        assert!(!cert.verify(CHAIN, &comm, &txs[0], None));
        assert!(!cert.verify("other-chain", &comm, &target, None));
        let (later, _) = committee(4, 10);
        assert!(!cert.verify(CHAIN, &later, &target, None));

        // Too little weight.
        let two = QuorumCertificate {
            epoch: EpochId(9),
            votes: votes[..2].to_vec(),
        };
        assert!(!two.verify(CHAIN, &comm, &target, None));
        // The same validator twice doesn't count twice.
        let dup = QuorumCertificate {
            epoch: EpochId(9),
            votes: vec![votes[0].clone(), votes[0].clone(), votes[1].clone()],
        };
        assert!(!dup.verify(CHAIN, &comm, &target, None));
        // A non-member, or a corrupted signature, invalidates the certificate.
        let outsider = Keypair::from_seed(SignatureScheme::Ed25519, [0xee; 32]);
        let mut forged = threshold_votes.clone();
        forged[0].validator = outsider.address();
        assert!(
            !QuorumCertificate {
                epoch: EpochId(9),
                votes: forged
            }
            .verify(CHAIN, &comm, &target, None)
        );
        let mut corrupt = threshold_votes;
        corrupt[1].signature[10] ^= 1;
        assert!(
            !QuorumCertificate {
                epoch: EpochId(9),
                votes: corrupt
            }
            .verify(CHAIN, &comm, &target, None)
        );

        // Encoding round-trips.
        let mut buf = Vec::new();
        cert.encode_into(&mut buf);
        assert_eq!(buf.len(), cert.encoded_len());
        let mut pos = 0;
        assert_eq!(QuorumCertificate::decode_from(&buf, &mut pos), Some(cert));
        assert_eq!(pos, buf.len());
        assert!(QuorumCertificate::decode_from(&buf[..buf.len() - 1], &mut 0).is_none());
    }

    #[test]
    fn one_batch_signature_is_checked_once_for_all_its_transactions() {
        let (comm, mut kps) = committee(1, 3);
        let txs = ids(50);
        let batch = VoteBatch::new(txs.clone()).unwrap();
        let sig = batch.sign(&mut kps[0], CHAIN, EpochId(3));
        let mut cache = VerifiedVoteCache::default();
        for (i, tx) in txs.iter().enumerate() {
            let vote = batch.vote(i, kps[0].address(), &sig).unwrap();
            assert_eq!(vote.verify(CHAIN, &comm, tx, Some(&mut cache)), Some(100));
        }
        assert_eq!(cache.len(), 1);
        // A cached root still requires a valid proof for the transaction in question.
        let vote = batch.vote(0, kps[0].address(), &sig).unwrap();
        assert_eq!(vote.verify(CHAIN, &comm, &txs[1], Some(&mut cache)), None);
    }
}
