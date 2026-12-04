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

//! **Quantum-Binding `RPO-256` STARK Proof-of-Reserves (`PqReservesReport`)**
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #8).
//!
//! Replaces Curve25519 Pedersen commitments (whose **binding** property breaks once Shor's
//! algorithm computes $\log_G(H)$, allowing an insolvent exchange to open a commitment to a
//! negative debt) with **100% hash-based `RPO-256` commitments and a Goldilocks STARK solvency AIR**:
//! 1. **Quantum-Binding Customer Merkle Tree:** Each customer entry `(customer_tag, balance_bits,
//!    leaf_salt)` commits via `RPO-256` (`PQ_RES_LEAF_DOMAIN`), folded into `customer_tree_root`.
//!    No discrete-log trapdoor exists, even against an unbounded quantum computer.
//! 2. **Zero-Knowledge STARK Solvency Circuit (`PqSolvencyAir`):** Proves via `xcr_stark::prove`
//!    (`DEEP-ALI + FRI` over Goldilocks $p = 2^{64} - 2^{32} + 1$) that the custodian knows secret
//!    `(total_liabilities, surplus, blind[3])` such that:
//!    - `total_liabilities` decomposes into 60 boolean bits (`in [0, 2^60)`),
//!    - `surplus` decomposes into 60 boolean bits (`in [0, 2^60)`),
//!    - `total_liabilities + surplus == public_assets_bits` (exact over $\mathbb{Z}$ because
//!      $2^{60} + 2^{60} = 2^{61} < p$), and
//!    - `RPO_merge([total_liabilities, blind0, blind1, blind2], [public_assets_bits, 0, 0, 0]; PQ_SOLVENCY_DOMAIN) == liability_commitment`,
//!      without revealing `total_liabilities` or `surplus`!

use crate::air::{Air, Boundary};
use crate::field::{FieldElement, Fp, P};
use crate::pool::{MAX_NOTE_VALUE, VALUE_BITS, zeroize_fp4};
use crate::proof::StarkProof;
use crate::rpo::{self, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
use crate::rpo_air::{round_constraints, round_periodic_columns};
use crate::{StarkError, StarkParams, VerifyError, prove, verify};

pub const PQ_RES_LEAF_DOMAIN: u64 = 0x5051_5231;
pub const PQ_RES_NODE_DOMAIN: u64 = 0x5051_5232;
pub const PQ_SOLVENCY_DOMAIN: u64 = 0x5051_5233;

const TRACE_ROWS: usize = 64;
const COL_ACC_L: usize = 12;
const COL_BIT_L: usize = 13;
const COL_ACC_S: usize = 14;
const COL_BIT_S: usize = 15;
const COL_L_CONST: usize = 16;
const TRACE_WIDTH: usize = 17;

/// Periodic selector indices after the 25 `rpo_air::round_periodic_columns()` (`0..25`).
const P_RPO_ACTIVE: usize = 25;
const P_BITS_ACTIVE: usize = 26;
const P_AT_ROW0: usize = 27;
const P_AT_ROW60: usize = 28;

/// Computes the RPO commitment to `(total_liabilities, blind, public_assets_bits)`.
pub fn solvency_liability_commitment(
    total_liabilities: u64,
    blind: &[Fp; 3],
    public_assets_bits: u64,
) -> Digest {
    let left = [Fp::new(total_liabilities), blind[0], blind[1], blind[2]];
    let right = [Fp::new(public_assets_bits), Fp::ZERO, Fp::ZERO, Fp::ZERO];
    rpo::merge_in_domain(&left, &right, Fp::new(PQ_SOLVENCY_DOMAIN))
}

/// Computes a single customer's quantum-binding `RPO-256` leaf commitment.
pub fn customer_leaf_commitment(
    customer_tag: &Digest,
    balance_bits: u64,
    salt: &[Fp; 3],
) -> Digest {
    let right = [Fp::new(balance_bits), salt[0], salt[1], salt[2]];
    rpo::merge_in_domain(customer_tag, &right, Fp::new(PQ_RES_LEAF_DOMAIN))
}

/// Merges two customer liability nodes in `PQ_RES_NODE_DOMAIN`.
#[inline]
pub fn merge_customer_nodes(left: &Digest, right: &Digest) -> Digest {
    rpo::merge_in_domain(left, right, Fp::new(PQ_RES_NODE_DOMAIN))
}

/// Individual customer opening inside a post-quantum `PqReservesTree`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCustomerReserveEntry {
    pub leaf_index: u32,
    pub customer_tag: Digest,
    pub balance_bits: u64,
    pub salt: [Fp; 3],
    pub siblings: Vec<Digest>,
}

impl PqCustomerReserveEntry {
    pub fn verify_against_root(&self, expected_customer_root: &Digest) -> bool {
        if self.balance_bits > MAX_NOTE_VALUE {
            return false;
        }
        let mut cur = customer_leaf_commitment(&self.customer_tag, self.balance_bits, &self.salt);
        let mut idx = self.leaf_index as usize;
        for sib in &self.siblings {
            cur = if (idx & 1) == 0 {
                merge_customer_nodes(&cur, sib)
            } else {
                merge_customer_nodes(sib, &cur)
            };
            idx >>= 1;
        }
        &cur == expected_customer_root
    }
}

/// Builds a binary `RPO-256` customer liability tree and returns `(root, checked_total_liabilities, entries)`.
pub fn build_pq_customer_tree(
    customers: &[(Digest, u64, [Fp; 3])],
) -> Result<(Digest, u64, Vec<PqCustomerReserveEntry>), &'static str> {
    if customers.is_empty() {
        return Err("at least one customer liability entry is required");
    }
    let mut total: u64 = 0;
    let mut leaves = Vec::with_capacity(customers.len().max(2).next_power_of_two());
    for &(_, bal, _) in customers {
        if bal > MAX_NOTE_VALUE {
            return Err("customer balance exceeds 60-bit bound");
        }
        total = total
            .checked_add(bal)
            .ok_or("total customer liabilities overflow u64")?;
        if total > MAX_NOTE_VALUE {
            return Err("total customer liabilities exceed 60-bit STARK bound");
        }
    }
    for &(tag, bal, salt) in customers {
        leaves.push(customer_leaf_commitment(&tag, bal, &salt));
    }
    let empty_leaf = customer_leaf_commitment(&[Fp::ZERO; 4], 0, &[Fp::ZERO; 3]);
    let padded = customers.len().max(2).next_power_of_two();
    leaves.resize(padded, empty_leaf);

    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.as_chunks::<2>().0 {
            next.push(merge_customer_nodes(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];

    let depth = levels.len() - 1;
    let mut entries = Vec::with_capacity(customers.len());
    for (i, &(customer_tag, balance_bits, salt)) in customers.iter().enumerate() {
        let mut siblings = Vec::with_capacity(depth);
        let mut idx = i;
        for lvl in levels.iter().take(depth) {
            siblings.push(lvl[idx ^ 1]);
            idx >>= 1;
        }
        entries.push(PqCustomerReserveEntry {
            leaf_index: i as u32,
            customer_tag,
            balance_bits,
            salt,
            siblings,
        });
    }
    Ok((root, total, entries))
}

/// Public statement proven by [`PqSolvencyProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSolvencyStatement {
    pub customer_tree_root: Digest,
    pub liability_commitment: Digest,
    pub public_assets_bits: u64,
}

/// Post-quantum STARK proof that `0 <= total_liabilities <= public_assets_bits`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSolvencyProof {
    pub statement: PqSolvencyStatement,
    pub stark_proof: StarkProof,
}

struct PqSolvencyAir {
    statement: PqSolvencyStatement,
}

impl Air for PqSolvencyAir {
    fn id(&self) -> &'static str {
        "XCR.STARK.PQ_SOLVENCY_RESERVES.V1"
    }

    fn width(&self) -> usize {
        TRACE_WIDTH
    }

    fn trace_rows(&self) -> usize {
        TRACE_ROWS
    }

    fn constraint_degree(&self) -> usize {
        8
    }

    fn num_constraints(&self) -> usize {
        // 12 RPO round constraints + 2 booleanity + 2 bit-accumulation + 1 constant-L + 1 row0 link + 2 row60 checks = 20
        20
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();
        let mut rpo_active = vec![Fp::ZERO; TRACE_ROWS];
        for slot in rpo_active.iter_mut().take(NUM_ROUNDS) {
            *slot = Fp::ONE;
        }
        let mut bits_active = vec![Fp::ZERO; TRACE_ROWS];
        for slot in bits_active.iter_mut().take(VALUE_BITS) {
            *slot = Fp::ONE;
        }
        let mut at_row0 = vec![Fp::ZERO; TRACE_ROWS];
        at_row0[0] = Fp::ONE;
        let mut at_row60 = vec![Fp::ZERO; TRACE_ROWS];
        at_row60[VALUE_BITS] = Fp::ONE;

        cols.push(rpo_active);
        cols.push(bits_active);
        cols.push(at_row0);
        cols.push(at_row60);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], periodic: &[E], out: &mut [E]) {
        let ark1 = &periodic[1..1 + STATE_WIDTH];
        let ark2 = &periodic[1 + STATE_WIDTH..1 + 2 * STATE_WIDTH];
        let k_rpo = periodic[P_RPO_ACTIVE];
        let k_bits = periodic[P_BITS_ACTIVE];
        let k_row0 = periodic[P_AT_ROW0];
        let k_row60 = periodic[P_AT_ROW60];

        let rpo_c = round_constraints(cur, next, ark1, ark2);
        for j in 0..STATE_WIDTH {
            out[j] = rpo_c[j] * k_rpo;
        }

        let one = E::from(Fp::ONE);
        let two = E::from(Fp::new(2));
        // Booleanity on bit columns across all steps:
        out[12] = cur[COL_BIT_L] * (cur[COL_BIT_L] - one);
        out[13] = cur[COL_BIT_S] * (cur[COL_BIT_S] - one);

        // 60-bit MSB-to-LSB accumulation on rows 0..60 (`k_bits == 1`), held constant thereafter (`k_bits == 0`):
        let hold_bits = one - k_bits;
        out[14] = k_bits * (next[COL_ACC_L] - (cur[COL_ACC_L] * two + cur[COL_BIT_L]))
            + hold_bits * (next[COL_ACC_L] - cur[COL_ACC_L]);
        out[15] = k_bits * (next[COL_ACC_S] - (cur[COL_ACC_S] * two + cur[COL_BIT_S]))
            + hold_bits * (next[COL_ACC_S] - cur[COL_ACC_S]);

        // Constant `L` column across all rows:
        out[16] = next[COL_L_CONST] - cur[COL_L_CONST];
        // Link RPO input `cur[0]` at row 0 to `COL_L_CONST`:
        out[17] = k_row0 * (cur[0] - cur[COL_L_CONST]);
        // At row 60, `COL_ACC_L == COL_L_CONST` (proving `L in [0, 2^60)`) and `L + S == public_assets`:
        let pub_assets = E::from(Fp::new(self.statement.public_assets_bits));
        out[18] = k_row60 * (cur[COL_ACC_L] - cur[COL_L_CONST]);
        out[19] = k_row60 * (cur[COL_ACC_L] + cur[COL_ACC_S] - pub_assets);
    }

    fn boundaries(&self) -> Vec<Boundary> {
        let mut b = Vec::with_capacity(14);
        // Right rate `[public_assets, 0, 0, 0]` and capacity `[0, PQ_SOLVENCY_DOMAIN, 0, 0]` at row 0:
        b.push(Boundary {
            column: 4,
            row: 0,
            value: Fp::new(self.statement.public_assets_bits),
        });
        for col in [
            5,
            6,
            7,
            CAPACITY_START,
            CAPACITY_START + 2,
            CAPACITY_START + 3,
        ] {
            b.push(Boundary {
                column: col,
                row: 0,
                value: Fp::ZERO,
            });
        }
        b.push(Boundary {
            column: CAPACITY_START + 1,
            row: 0,
            value: Fp::new(PQ_SOLVENCY_DOMAIN),
        });
        // Accumulators start at 0 at row 0:
        b.push(Boundary {
            column: COL_ACC_L,
            row: 0,
            value: Fp::ZERO,
        });
        b.push(Boundary {
            column: COL_ACC_S,
            row: 0,
            value: Fp::ZERO,
        });
        // RPO digest output at row 7 matches `liability_commitment`:
        for (j, &val) in self.statement.liability_commitment.iter().enumerate() {
            b.push(Boundary {
                column: j,
                row: NUM_ROUNDS,
                value: val,
            });
        }
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(72);
        for f in &self.statement.customer_tree_root {
            out.extend_from_slice(&f.value().to_le_bytes());
        }
        for f in &self.statement.liability_commitment {
            out.extend_from_slice(&f.value().to_le_bytes());
        }
        out.extend_from_slice(&self.statement.public_assets_bits.to_le_bytes());
        out
    }
}

/// Generates a post-quantum zero-knowledge STARK solvency proof that `total_liabilities <= public_assets_bits`.
pub fn prove_pq_solvency(
    customer_tree_root: Digest,
    total_liabilities: u64,
    public_assets_bits: u64,
    blind_seed: &[u8; 32],
) -> Result<PqSolvencyProof, StarkError> {
    if public_assets_bits > MAX_NOTE_VALUE || total_liabilities > public_assets_bits {
        return Err(StarkError::InvalidTrace(
            "insolvent (`total_liabilities > public_assets_bits`) or exceeds 60-bit bound",
        ));
    }
    let surplus = public_assets_bits - total_liabilities;
    let mut blind_fp4 = [Fp::ZERO; 4];
    for (i, slot) in blind_fp4.iter_mut().enumerate() {
        let raw = u64::from_le_bytes(blind_seed[(i * 8)..(i * 8 + 8)].try_into().unwrap());
        *slot = Fp::new(raw % P);
    }
    let blind = [blind_fp4[0], blind_fp4[1], blind_fp4[2]];
    let liability_commitment =
        solvency_liability_commitment(total_liabilities, &blind, public_assets_bits);

    let statement = PqSolvencyStatement {
        customer_tree_root,
        liability_commitment,
        public_assets_bits,
    };

    let mut cols: Vec<Vec<Fp>> = (0..TRACE_WIDTH)
        .map(|_| vec![Fp::ZERO; TRACE_ROWS])
        .collect();

    // Fill RPO state across rows 0..=7, then hold row 7 for cleanliness:
    let mut state = [Fp::ZERO; STATE_WIDTH];
    state[0] = Fp::new(total_liabilities);
    state[1] = blind[0];
    state[2] = blind[1];
    state[3] = blind[2];
    state[4] = Fp::new(public_assets_bits);
    state[CAPACITY_START + 1] = Fp::new(PQ_SOLVENCY_DOMAIN);
    let mut row_states = [[Fp::ZERO; STATE_WIDTH]; TRACE_ROWS];
    for (r, slot) in row_states.iter_mut().enumerate() {
        *slot = state;
        if r < NUM_ROUNDS {
            rpo::apply_round(&mut state, r);
        }
    }
    for (j, col) in cols[..STATE_WIDTH].iter_mut().enumerate() {
        for (cell, row) in col.iter_mut().zip(row_states.iter()) {
            *cell = row[j];
        }
    }

    // Fill 60-bit MSB-to-LSB accumulators across rows 0..60:
    let mut acc_l = 0u64;
    let mut acc_s = 0u64;
    for r in 0..TRACE_ROWS {
        cols[COL_ACC_L][r] = Fp::new(acc_l);
        cols[COL_ACC_S][r] = Fp::new(acc_s);
        cols[COL_L_CONST][r] = Fp::new(total_liabilities);
        if r < VALUE_BITS {
            let shift = VALUE_BITS - 1 - r;
            let bit_l = (total_liabilities >> shift) & 1;
            let bit_s = (surplus >> shift) & 1;
            cols[COL_BIT_L][r] = Fp::new(bit_l);
            cols[COL_BIT_S][r] = Fp::new(bit_s);
            acc_l = (acc_l << 1) | bit_l;
            acc_s = (acc_s << 1) | bit_s;
        }
    }

    zeroize_fp4(&mut blind_fp4);
    let air = PqSolvencyAir { statement };
    let stark_proof = prove(
        &air,
        &cols,
        &StarkParams::DEFAULT,
        xcr_crypto::os_random_32(),
    )?;
    Ok(PqSolvencyProof {
        statement,
        stark_proof,
    })
}

/// Verifies a post-quantum STARK solvency proof (`PqSolvencyProof`) in `< 1 ms`.
pub fn verify_pq_solvency(proof: &PqSolvencyProof) -> Result<(), VerifyError> {
    if proof.statement.public_assets_bits > MAX_NOTE_VALUE {
        return Err(VerifyError::BadStatement);
    }
    let air = PqSolvencyAir {
        statement: proof.statement,
    };
    verify(&air, &proof.stark_proof, &StarkParams::DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// XCR-21: solvency proofs have at least 100 bits of proven soundness.
    #[test]
    fn solvency_proofs_have_100_proven_bits() {
        let air = PqSolvencyAir {
            statement: PqSolvencyStatement {
                customer_tree_root: [Fp::ONE; 4],
                liability_commitment: [Fp::ONE; 4],
                public_assets_bits: 1,
            },
        };
        let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
        assert!(r.proven_bits >= 100.0, "{r:?}");
    }

    #[test]
    fn pq_stark_proof_of_reserves_proves_solvency_verifies_entries_and_rejects_shortfall() {
        let customers = vec![
            (
                [Fp::new(101), Fp::new(1), Fp::ZERO, Fp::ZERO],
                40_000_000,
                [Fp::new(7); 3],
            ),
            (
                [Fp::new(202), Fp::new(2), Fp::ZERO, Fp::ZERO],
                55_000_000,
                [Fp::new(9); 3],
            ),
            (
                [Fp::new(303), Fp::new(3), Fp::ZERO, Fp::ZERO],
                25_000_000,
                [Fp::new(11); 3],
            ),
        ];
        let (cust_root, total_owed, entries) = build_pq_customer_tree(&customers).unwrap();
        assert_eq!(total_owed, 120_000_000);
        for entry in &entries {
            assert!(entry.verify_against_root(&cust_root));
        }

        // Solvent exchange (`150 XCR` on-chain >= `120 XCR` owed) generates a valid STARK proof:
        let proof = prove_pq_solvency(cust_root, total_owed, 150_000_000, &[0x3c; 32]).unwrap();
        assert_eq!(verify_pq_solvency(&proof), Ok(()));

        // Lying about public assets (`100 XCR < 120 XCR`) is rejected both at prove and verify time:
        assert!(prove_pq_solvency(cust_root, total_owed, 100_000_000, &[0x3c; 32]).is_err());
        let mut forged = proof;
        forged.statement.public_assets_bits = 160_000_000;
        assert!(verify_pq_solvency(&forged).is_err());
    }
}
