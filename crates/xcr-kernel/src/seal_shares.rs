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

//! Which shares a seal holds: each author's shares, which authors a proposer takes when they
//! don't all fit, and when leaving an author out is justified.

use std::collections::{BTreeMap, BTreeSet};

use xcr_crypto::PublicKey;
use xcr_ponc::{ComputeShare, EpochShareDag};
use xcr_types::{Address, Hash32};
use xcr_wire::p2p::{MAX_EPOCH_SEAL_SHARES, MAX_SEAL_SHARES_WIRE_BYTES, seal_shares_wire_bytes};

use crate::seal::SealShares;

/// One author's shares within a seal or a Share-DAG.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthorShares {
    pub weight: u64,
    pub count: usize,
    pub bytes: usize,
}

/// Each author's shares in `shares`, with the weight `weight_of` gives the author.
pub fn author_shares(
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
pub fn dag_shares(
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
pub fn considered_before(a: (u64, &Address), b: (u64, &Address)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 < b.1)
}

/// The authors a proposer's seal holds: all of them when their shares fit. When they don't,
/// authors are taken whole, heaviest first, and an author whose shares no longer fit is left
/// out. Every validator can check that rule against the seal ([`omission_is_justified`]).
pub fn choose_authors(per_author: &BTreeMap<Address, AuthorShares>) -> BTreeSet<Address> {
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
pub fn select_seal_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    let all = dag_shares(dag, share_meta);
    let chosen = choose_authors(&author_shares(&all, |author| dag.worker_weight(author)));
    let out: SealShares = all
        .into_iter()
        .filter(|(share, _, _)| chosen.contains(&share.author))
        .collect();
    // A share is only verifiable with its parents in the same seal.
    shares_with_parents_present(out)
}

/// Drops every share whose parent is not in the same set, repeating until nothing more drops.
pub(crate) fn shares_with_parents_present(mut out: SealShares) -> SealShares {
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
pub fn omission_is_justified(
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
