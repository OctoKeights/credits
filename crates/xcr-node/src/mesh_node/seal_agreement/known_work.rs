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

//! The work a validator expects a seal to credit: each author's weight as this node has seen
//! it, and since when. Which shares a seal holds is decided by `xcr_kernel::seal_shares`.

use super::*;

pub(super) use xcr_kernel::seal_shares::*;

/// How long a validator must have known of an author's work before it insists a seal credits
/// it: long enough for gossip to have carried that work to an honest proposer.
pub(super) fn known_work_grace(epoch_interval: Duration) -> Duration {
    (epoch_interval / 4).min(KNOWN_WORK_GRACE_MAX)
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
    /// Each author's weight this node has known of for the grace period.
    pub(super) fn settled(&self) -> Vec<(Address, u64)> {
        self.authors
            .iter()
            .map(|(author, work)| (*author, work.settled))
            .collect()
    }

    /// Whether this node has known of every author for the grace period: no miner is new to
    /// it.
    pub(super) fn all_settled(&self) -> bool {
        self.authors
            .values()
            .all(|work| work.settled > 0 || work.latest == 0)
    }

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
