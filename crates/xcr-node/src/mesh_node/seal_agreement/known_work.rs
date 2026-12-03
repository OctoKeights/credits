// SPDX-License-Identifier: Apache-2.0

//! The work a validator expects a seal to credit: each author's shares as this node has seen
//! them, which shares a proposer puts in a seal, and when leaving an author out is justified.

use super::*;

/// How long a validator must have known of an author's work before it insists a seal credits
/// it: long enough for gossip to have carried that work to an honest proposer.
pub(super) fn known_work_grace(epoch_interval: Duration) -> Duration {
    (epoch_interval / 4).min(KNOWN_WORK_GRACE_MAX)
}

/// One author's shares within a seal or a Share-DAG.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AuthorShares {
    pub(super) weight: u64,
    pub(super) count: usize,
    pub(super) bytes: usize,
}

/// The work of each author as this node has seen it during the active epoch, and since when.
#[derive(Debug, Default)]
pub(crate) struct KnownWork {
    pub(super) epoch: EpochId,
    pub(super) authors: BTreeMap<Address, AuthorWork>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct AuthorWork {
    /// The weight this node has known of for at least the grace period.
    pub(super) settled: u64,
    pub(super) latest: u64,
    pub(super) latest_since: Instant,
}

impl KnownWork {
    /// Records each author's weight in `dag` at `now`. A weight counts as settled once it has
    /// been known for `grace`.
    pub(super) fn refresh(
        &mut self,
        epoch: EpochId,
        dag: &EpochShareDag,
        share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
        now: Instant,
        grace: Duration,
    ) {
        if self.epoch != epoch {
            self.epoch = epoch;
            self.authors.clear();
        }
        self.authors
            .retain(|author, _| share_meta.contains_key(author));
        for author in share_meta.keys() {
            let weight = dag.worker_weight(author);
            let entry = self.authors.entry(*author).or_insert(AuthorWork {
                settled: 0,
                latest: weight,
                latest_since: now,
            });
            let aged = now.saturating_duration_since(entry.latest_since) >= grace;
            if aged {
                entry.settled = entry.settled.max(entry.latest);
            }
            if weight != entry.latest {
                entry.latest = weight;
                entry.latest_since = now;
            }
        }
    }
}

/// Each author's shares in `shares`, with the weight `weight_of` gives the author.
pub(super) fn author_shares(
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    weight_of: impl Fn(&Address) -> u64,
) -> BTreeMap<Address, AuthorShares> {
    let mut out: BTreeMap<Address, AuthorShares> = BTreeMap::new();
    for entry in shares {
        let author = entry.0.author;
        let per = out.entry(author).or_insert_with(|| AuthorShares {
            weight: weight_of(&author),
            ..AuthorShares::default()
        });
        per.count += 1;
        per.bytes += seal_shares_wire_bytes(std::slice::from_ref(entry));
    }
    out
}

/// Every share in `dag` with the keys named for its author, in the DAG's own order.
pub(super) fn dag_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    dag.shares()
        .iter()
        .filter_map(|share| {
            let (author_pk, reward_pk) = share_meta.get(&share.author)?;
            Some((share.clone(), *author_pk, *reward_pk))
        })
        .collect()
}

/// The order a proposer considers authors in: most work first, then by address.
pub(super) fn considered_before(a: (u64, &Address), b: (u64, &Address)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 < b.1)
}

/// The authors a proposer's seal holds: all of them when their shares fit. When they don't,
/// authors are taken whole, heaviest first, and an author whose shares no longer fit is left
/// out. Every validator can check that rule against the seal ([`omission_is_justified`]).
pub(super) fn choose_authors(per_author: &BTreeMap<Address, AuthorShares>) -> BTreeSet<Address> {
    let mut order: Vec<(&Address, &AuthorShares)> = per_author.iter().collect();
    order.sort_by(|a, b| b.1.weight.cmp(&a.1.weight).then(a.0.cmp(b.0)));
    let mut chosen: BTreeSet<Address> = BTreeSet::new();
    let (mut count, mut bytes) = (0usize, 0usize);
    for (author, per) in order {
        if count + per.count <= MAX_EPOCH_SEAL_SHARES
            && bytes + per.bytes <= MAX_SEAL_SHARES_WIRE_BYTES
        {
            chosen.insert(*author);
            count += per.count;
            bytes += per.bytes;
        }
    }
    chosen
}

/// The shares a proposer puts in its seal ([`choose_authors`]), in the DAG's own order.
pub(super) fn select_seal_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    let all = dag_shares(dag, share_meta);
    let chosen = choose_authors(&author_shares(&all, |author| dag.worker_weight(author)));
    let mut out: SealShares = all
        .into_iter()
        .filter(|(share, _, _)| chosen.contains(&share.author))
        .collect();
    // A share is only verifiable with its parents in the same seal.
    loop {
        let ids: BTreeSet<Hash32> = out.iter().map(|(share, _, _)| share.id).collect();
        let before = out.len();
        out.retain(|(share, _, _)| share.parents.iter().all(|parent| ids.contains(parent)));
        if out.len() == before {
            break;
        }
    }
    out
}

/// Whether a seal holding `included` could rightly leave out an author with shares `omitted`:
/// only if those shares did not fit once every included author the proposer considered first
/// (heavier, or as heavy with a lower address) was in.
pub(super) fn omission_is_justified(
    included: &BTreeMap<Address, AuthorShares>,
    author: &Address,
    omitted: AuthorShares,
) -> bool {
    let (mut count, mut bytes) = (0usize, 0usize);
    for (other, per) in included {
        if considered_before((per.weight, other), (omitted.weight, author)) {
            count += per.count;
            bytes += per.bytes;
        }
    }
    count + omitted.count > MAX_EPOCH_SEAL_SHARES
        || bytes + omitted.bytes > MAX_SEAL_SHARES_WIRE_BYTES
}
