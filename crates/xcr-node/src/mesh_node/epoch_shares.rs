// SPDX-License-Identifier: Apache-2.0

//! Epoch seed and difficulty, share rewards and the share DAG, including the saved shares of the last seal.

use super::*;

pub(super) fn derive_epoch_seed(
    network: NetworkProfile,
    epoch: EpochId,
    prev_state_root: &Hash32,
) -> Hash32 {
    if epoch == EpochId(0) {
        domain_hash(
            "XCR.MESH.EPOCH0_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                b"Credits-Fair-Genesis-Epoch-0",
            ],
        )
    } else {
        domain_hash(
            "XCR.MESH.NEXT_EPOCH_SEED.V1",
            &[
                network.chain_id().as_bytes(),
                &epoch.0.to_le_bytes(),
                prev_state_root.as_bytes(),
            ],
        )
    }
}

/// Share authors that run a node and can vote: everyone except authors with only earn-only
/// work (phones), who are paid but never coordinate a seal or count toward the bootstrap quorum.
pub(super) fn voting_author_count(
    share_dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> usize {
    share_meta
        .keys()
        .filter(|a| !share_dag.is_earn_only_author(a))
        .count()
}

/// The reward address this node's own shares commit to under `rules`: its reward key's, once
/// shares are reward-bound ([`ProtocolRules::reward_bound_shares`]).
pub(super) fn own_share_reward(rules: &ProtocolRules, reward_pk: &PublicKey) -> Option<Address> {
    rules.reward_bound_shares.then(|| reward_pk.to_address())
}

/// Whether `share`'s rewards may be paid to `reward_pk` under `rules`. With reward-bound shares
/// ([`ProtocolRules::reward_bound_shares`]) only the miner chooses: a share whose work commits to
/// a reward address pays only the key with that address, and a share committing to none pays
/// only its author's own key. So no node that relays, syncs or seals a share can redirect it.
pub(super) fn share_reward_key_allowed(
    rules: &ProtocolRules,
    share: &ComputeShare,
    author_pk: &PublicKey,
    reward_pk: &PublicKey,
) -> bool {
    match (rules.reward_bound_shares, share.reward) {
        (true, Some(reward)) => reward_pk.to_address() == reward,
        (true, None) => reward_pk == author_pk,
        // Before the rule, work committing to a reward address is a kind no node takes yet.
        (false, Some(_)) => false,
        (false, None) => true,
    }
}

/// Takes a share heard from a peer (gossip or catch-up sync) into the epoch's Share-DAG, and its
/// author and reward keys into `share_meta`, when: it's for `active_epoch`; `author_pk` is its
/// author's; its reward key is one its miner chose ([`share_reward_key_allowed`]); the keys match
/// those of the author's other shares this epoch; and its work verifies and improves the author's
/// best shares. Returns whether it was taken. A copy naming another reward key is refused without
/// touching the miner's entry, so the miner is still paid.
pub(super) fn take_peer_share(
    rules: &RuleSchedule,
    active_epoch: EpochId,
    share_dag: &mut EpochShareDag,
    share_meta: &mut BTreeMap<Address, (PublicKey, PublicKey)>,
    share: &ComputeShare,
    author_pk: PublicKey,
    reward_pk: PublicKey,
) -> bool {
    if share.epoch != active_epoch
        || author_pk.to_address() != share.author
        || !share_reward_key_allowed(rules.rules_at(share.epoch), share, &author_pk, &reward_pk)
        || share_meta
            .get(&share.author)
            .is_some_and(|keys| *keys != (author_pk, reward_pk))
        || share_dag.upsert_best_cpu_share(share.clone()) != Ok(true)
    {
        return false;
    }
    share_meta.insert(share.author, (author_pk, reward_pk));
    true
}

#[cfg(test)]
pub(super) fn collect_ordered_shares(
    share_dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> Vec<(ComputeShare, PublicKey, PublicKey)> {
    // Preserve exact Share-DAG topological order and parent links (`sh.parents` is NEVER mutated,
    // so `sh.check_share_id()` always holds!), bounded by `MAX_EPOCH_SEAL_SHARES` (`512`).
    let mut out = Vec::with_capacity(share_dag.shares().len().min(MAX_EPOCH_SEAL_SHARES));
    for sh in share_dag.shares() {
        if out.len() >= MAX_EPOCH_SEAL_SHARES {
            break;
        }
        if let Some(&(val_pk, rew_pk)) = share_meta.get(&sh.author) {
            out.push((sh.clone(), val_pk, rew_pk));
        }
    }
    out
}

/// Stateless catch-up-safe `Q8.8` PoNC admission difficulty derived deterministically from
/// `rules` and the prior epoch's `prev_sealed` shares (`docs/LONG_TERM_SUSTAINABILITY.md` §3).
pub(super) fn derive_epoch_difficulty_q8(
    rules: &ProtocolRules,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> u32 {
    let floor_q8 = rules
        .min_cpu_zero_bits
        .saturating_mul(DIFFICULTY_Q8_ONE_BIT);
    if !rules.dynamic_ponc_difficulty || prev_sealed.len() <= DEFAULT_TARGET_EPOCH_SHARES {
        return floor_q8;
    }
    let mut cpu_q8s: Vec<u32> = prev_sealed
        .iter()
        .filter_map(|(sh, _, _)| match &sh.work {
            WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => {
                Some(digest_difficulty_q8(digest))
            }
            _ => None,
        })
        .collect();
    if cpu_q8s.len() <= DEFAULT_TARGET_EPOCH_SHARES {
        return floor_q8;
    }
    cpu_q8s.sort_unstable_by(|a, b| b.cmp(a));
    let cutoff_q8 = cpu_q8s[DEFAULT_TARGET_EPOCH_SHARES - 1];
    floor_q8.saturating_add(cutoff_q8.saturating_sub(floor_q8) / 2)
}

/// An empty Share-DAG for `epoch`, checking shares with the PoNC difficulty, work-class cap, and
/// VM profile in force at that epoch given the prior epoch's `prev_sealed` shares.
pub(super) fn new_share_dag_with_history(
    rules: &RuleSchedule,
    epoch: EpochId,
    seed: Hash32,
    prev_sealed: &[(ComputeShare, PublicKey, PublicKey)],
) -> EpochShareDag {
    let r = rules.rules_at(epoch);
    let min_q8 = derive_epoch_difficulty_q8(r, prev_sealed);
    EpochShareDag::new(epoch, seed, r.min_cpu_zero_bits, r.ponc_vm)
        .with_work_gates(r.earn_only_cpu_enabled, r.recursive_zk_fold_enabled)
        .with_min_difficulty_q8(min_q8)
        .with_max_zk_share_bps(r.max_zk_work_share_bps)
}

/// An empty Share-DAG for `epoch`, checking shares with the base PoNC difficulty and VM profile in
/// force at that epoch.
pub(super) fn new_share_dag(rules: &RuleSchedule, epoch: EpochId, seed: Hash32) -> EpochShareDag {
    new_share_dag_with_history(rules, epoch, seed, &[])
}

pub(super) const LAST_SEAL_SHARES_FILE: &str = "last_seal_shares.bin";
pub(super) const LAST_SEAL_SHARES_MAGIC: [u8; 8] = *b"XCRLSS02";

/// Keeps the last applied seal's time and shares across restarts: the next epoch's difficulty
/// is derived from the shares, and the next seal's time may not be earlier than this one's.
/// `magic (8) ‖ epoch (8) ‖ seal contents`, the contents in the genesis-seal wire form.
pub(super) fn save_last_seal_shares(
    data_dir: &Path,
    epoch: EpochId,
    seal_time_unix: u64,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) {
    if shares.is_empty() {
        return;
    }
    let contents = P2pMessage::GenesisSeal {
        time_unix: seal_time_unix,
        shares: shares.to_vec(),
    };
    let mut out = Vec::with_capacity(16 + contents.encoded_size_hint());
    out.extend_from_slice(&LAST_SEAL_SHARES_MAGIC);
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.extend_from_slice(&contents.encode());
    let tmp = data_dir.join("last_seal_shares.bin.tmp");
    if fs::write(&tmp, out).is_ok() {
        let _ = fs::rename(&tmp, data_dir.join(LAST_SEAL_SHARES_FILE));
    }
}

/// The last applied seal's time and shares, or nothing if none was saved by this release.
pub(super) fn load_last_seal_shares(
    data_dir: &Path,
) -> (u64, Vec<(ComputeShare, PublicKey, PublicKey)>) {
    let Ok(bytes) = fs::read(data_dir.join(LAST_SEAL_SHARES_FILE)) else {
        return (0, Vec::new());
    };
    let Some(contents) = bytes
        .strip_prefix(&LAST_SEAL_SHARES_MAGIC)
        .and_then(|rest| rest.get(8..))
    else {
        return (0, Vec::new());
    };
    match P2pMessage::decode(contents) {
        Some(P2pMessage::GenesisSeal { time_unix, shares }) => (time_unix, shares),
        _ => (0, Vec::new()),
    }
}

pub(super) fn share_pow_and_author_plausible(
    rules: &RuleSchedule,
    sh: &ComputeShare,
    vpk: &PublicKey,
    rpk: &PublicKey,
) -> bool {
    if vpk.to_address() != sh.author
        || sh.verified_weight == 0
        || !sh.has_canonical_id()
        || !share_reward_key_allowed(rules.rules_at(sh.epoch), sh, vpk, rpk)
    {
        return false;
    }
    let r_sh = rules.rules_at(sh.epoch);
    let min_z = if r_sh.dynamic_ponc_difficulty {
        r_sh.min_cpu_zero_bits
            .min(EMERGENCY_MIN_DIFFICULTY_Q8 / DIFFICULTY_Q8_ONE_BIT)
    } else {
        r_sh.min_cpu_zero_bits
    };
    match &sh.work {
        WorkProof::CpuVm { digest, .. } | WorkProof::EarnOnlyCpu { digest, .. } => {
            digest.leading_zeros() >= min_z
                && sh.verified_weight <= canonical_cpu_share_weight(digest, min_z)
        }
        WorkProof::RecursiveZkState {
            verified_tx_count,
            proof_digest,
            ..
        } => {
            proof_digest.leading_zeros() >= MIN_ZK_ZERO_BITS
                && sh.verified_weight
                    == xcr_ponc::canonical_zk_share_weight(
                        proof_digest,
                        *verified_tx_count,
                        MIN_ZK_ZERO_BITS,
                    )
        }
        WorkProof::EdgeRelay { .. } => false,
    }
}
