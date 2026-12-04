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

//! The three-round BFT DAG: its vertices and the engine that commits them.

use super::*;

/// Uncertified BFT DAG vertex for multi-party `Vault` & Phase-2 Reserve state (~450 ms, 3 rounds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagVertex {
    pub id: Hash32,
    pub round: u64,
    pub author: Address,
    pub parents: Vec<Hash32>,
    pub shared_tx_ids: Vec<Hash32>,
}

impl DagVertex {
    /// Computes the collision-resistant `Hash32` vertex ID with explicit `u32` byte-length prefixes
    /// separating variable-length `parents` and `shared_tx_ids` slices.
    pub fn compute_id(
        round: u64,
        author: &Address,
        parents: &[Hash32],
        shared_tx_ids: &[Hash32],
    ) -> Hash32 {
        let parents_bytes_len = u32::try_from(parents.len().saturating_mul(32)).unwrap_or(u32::MAX);
        let txs_bytes_len =
            u32::try_from(shared_tx_ids.len().saturating_mul(32)).unwrap_or(u32::MAX);
        let total_framed = 8 + (parents.len() + shared_tx_ids.len()) * 32;
        let round_le = round.to_le_bytes();
        if total_framed <= 520 {
            let mut stack_buf = [0u8; 520];
            stack_buf[..4].copy_from_slice(&parents_bytes_len.to_le_bytes());
            let mut off = 4usize;
            for p in parents {
                stack_buf[off..off + 32].copy_from_slice(p.as_bytes());
                off += 32;
            }
            stack_buf[off..off + 4].copy_from_slice(&txs_bytes_len.to_le_bytes());
            off += 4;
            for t in shared_tx_ids {
                stack_buf[off..off + 32].copy_from_slice(t.as_bytes());
                off += 32;
            }
            domain_hash(
                "XCR.BFTDAG.VERTEX.V2",
                &[&round_le, author.as_bytes(), &stack_buf[..off]],
            )
        } else {
            let mut buf = Vec::with_capacity(total_framed);
            buf.extend_from_slice(&parents_bytes_len.to_le_bytes());
            for p in parents {
                buf.extend_from_slice(p.as_bytes());
            }
            buf.extend_from_slice(&txs_bytes_len.to_le_bytes());
            for t in shared_tx_ids {
                buf.extend_from_slice(t.as_bytes());
            }
            domain_hash(
                "XCR.BFTDAG.VERTEX.V2",
                &[&round_le, author.as_bytes(), &buf],
            )
        }
    }

    pub fn new(
        round: u64,
        author: Address,
        parents: Vec<Hash32>,
        shared_tx_ids: Vec<Hash32>,
    ) -> Self {
        let id = Self::compute_id(round, &author, &parents, &shared_tx_ids);
        Self {
            id,
            round,
            author,
            parents,
            shared_tx_ids,
        }
    }
}

/// Three-round uncertified pipelined BFT DAG ordering shared Vault transactions.
pub struct BftDagEngine {
    committee: QuorumCommittee,
    vertices: BTreeMap<Hash32, DagVertex>,
    by_round: BTreeMap<u64, Vec<Hash32>>,
}

impl BftDagEngine {
    pub fn new(committee: QuorumCommittee) -> Self {
        Self {
            committee,
            vertices: BTreeMap::new(),
            by_round: BTreeMap::new(),
        }
    }

    pub fn insert_vertex(&mut self, vertex: DagVertex) -> bool {
        if vertex.id
            != DagVertex::compute_id(
                vertex.round,
                &vertex.author,
                &vertex.parents,
                &vertex.shared_tx_ids,
            )
        {
            return false;
        }
        if vertex.round > 0 {
            for p in &vertex.parents {
                let Some(pv) = self.vertices.get(p) else {
                    return false;
                };
                if pv.round >= vertex.round {
                    return false;
                }
            }
        }
        let id = vertex.id;
        let round = vertex.round;
        if self.vertices.insert(id, vertex).is_none() {
            self.by_round.entry(round).or_default().push(id);
        }
        true
    }

    /// Checks whether `anchor_id` at round `r` has achieved `2f + 1` quorum support across
    /// distinct Round-1 (`r + 1`) and Round-2 (`r + 2`) committee authors.
    pub fn has_2f_plus_1_round2_support(&self, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let threshold = self.committee.quorum_threshold();

        // Round r+1 vertices directly referencing `anchor_id` (deduplicated by validator author).
        let Some(r1_ids) = self.by_round.get(&(anchor.round + 1)) else {
            return false;
        };
        let mut r1_supporter_ids = BTreeSet::new();
        let mut r1_authors = BTreeSet::new();
        let mut r1_weight = 0u64;
        for id in r1_ids {
            if let Some(v) = self.vertices.get(id)
                && v.parents.contains(anchor_id)
                && let Some(w) = self.member_weight(&v.author)
            {
                r1_supporter_ids.insert(v.id);
                if r1_authors.insert(v.author) {
                    r1_weight = r1_weight.saturating_add(w);
                }
            }
        }
        if r1_weight < threshold {
            return false;
        }

        // Round r+2 vertices referencing at least one round r+1 supporter (deduplicated by author).
        let Some(r2_ids) = self.by_round.get(&(anchor.round + 2)) else {
            return false;
        };
        let mut r2_authors = BTreeSet::new();
        let mut r2_weight = 0u64;
        for id in r2_ids {
            if let Some(v) = self.vertices.get(id)
                && v.parents.iter().any(|p| r1_supporter_ids.contains(p))
                && let Some(w) = self.member_weight(&v.author)
                && r2_authors.insert(v.author)
            {
                r2_weight = r2_weight.saturating_add(w);
            }
        }

        r2_weight >= threshold
    }

    /// Checks whether `anchor_id` at round `r` has achieved 3-round BFT commit finality
    /// (`round r` proposal -> `round r+1` quorum references -> `round r+2` quorum certificates).
    #[inline]
    pub fn is_committed_3round(&self, anchor_id: &Hash32) -> bool {
        self.has_2f_plus_1_round2_support(anchor_id)
    }

    #[inline]
    fn member_weight(&self, author: &Address) -> Option<u64> {
        self.committee.get_member(author).map(|m| m.weight)
    }
}
