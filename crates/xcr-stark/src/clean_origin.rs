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

//! **Post-Quantum STARK Clean-Origin Proof (`CleanOriginProof`)** — 100% hash/STARK zero-knowledge
//! Privacy Pool Proof of Innocence over Goldilocks + RPO-256 + SHA-256 FRI (zero elliptic curves).
//!
//! Proves in zero knowledge that a user holds a valid shielded note `(ask, nk, value, rcv)` whose
//! commitment `cm = H_CM(owner, [value, rcv])`, at its pool position, is the clean leaf
//! `H_LEAF(cm, pool_position)` at a secret leaf `position` in a public RPO Merkle
//! `association_root` of compliant/clean pool notes, that the **same** `cm` and `nk` open
//! the public pool `spend_nullifier` (`nf = H(cm, nk; NF_DOMAIN + pool_position)`), and
//! deterministically binds a context-scoped `exclusion_nullifier` to `(cm, nk, tx_binding)` —
//! without revealing `cm`, either position, `value`, `rcv`, `ask`, `nk`, or `owner`.
//!
//! **Binding to the spend.** The spend nullifier ties the proof to the note a pool transaction
//! actually spends: the transaction's spend proof shows its public `nf` opens a note in the pool
//! tree, and this proof shows the same `nf` opens a note in the clean set, so by RPO collision
//! resistance (over the whole permutation input, capacity and domain included) both are the same
//! `cm`. The pool domain `NF_DOMAIN + pool_position` is a private witness held in one column;
//! it needs no range check, because any other domain value that reached the same `nf` would be an
//! RPO collision. A note's nullifier is spent once, so one clean note vouches for one
//! transaction, and `tx_binding` (the pool transaction id) pins which one.
//!
//! **Leaves name a note at its pool position.** The clean leaf hashes `cm` with the same pool
//! position the nullifier domain carries (`NFD - NF_DOMAIN`), and the nullifier pins that domain
//! to the spent note's real position. So a second pool note that shares the commitment, at
//! another position, is not clean: publishers carry proofs forward to outputs by position
//! (`docs/ZK_COMPLIANCE.md` §4 item 6) without a duplicate commitment inheriting the claim.

use crate::air::{Air, Boundary};
use crate::field::{FieldElement, Fp};
use crate::pool::{
    AK_DOMAIN, CM_DOMAIN, MAX_NOTE_ERA, MAX_NOTE_VALUE, NF_DOMAIN, NKC_DOMAIN, Note, OWNER_DOMAIN,
    TREE_DEPTH, VALUE_BITS, digest_bytes, digest_from_bytes, global_position, note_commitment,
    nullifier_domain, nullifier_in_era, nullifier_key_commitment, owner_of, root_from_path,
    spend_auth_key, zeroize_fp4,
};
use crate::proof::{MAX_PROOF_BYTES, StarkProof};
use crate::rpo::{self, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
use crate::rpo_air::{CYCLE, round_constraints, round_periodic_columns};
use crate::{StarkError, StarkParams, VerifyError};

/// Domain tags separating clean-origin RPO hashes from all shielded pool spend domains.
pub const CLEAN_CM_NK_DOMAIN: u64 = 0x434C_4E31;
pub const CLEAN_BIND_DOMAIN: u64 = 0x434C_4E32;
pub const CLEAN_NF_DOMAIN: u64 = 0x434C_4E33;
pub const CLEAN_LEAF_DOMAIN: u64 = 0x434C_4E34;

/// The clean-set leaf of the pool note `cm` at `position` (in era 0):
/// `H_LEAF(cm, [position, 0, 0, 0])`. See [`clean_leaf_in_era`].
pub fn clean_leaf(cm: &Digest, position: u32) -> Digest {
    clean_leaf_in_era(cm, 0, position)
}

/// The clean-set leaf of the pool note `cm` at `index` of note-tree era `era`:
/// `H_LEAF(cm, [global_position(era, index), 0, 0, 0])`. A leaf naming a note in one era never
/// vouches for a copy of the same commitment at the same index of another era. Every global
/// position up to era `MAX_NOTE_ERA` is below the field modulus, so none wraps onto another.
pub fn clean_leaf_in_era(cm: &Digest, era: u32, index: u32) -> Digest {
    rpo::merge_in_domain(
        cm,
        &[
            Fp::new(global_position(era, index)),
            Fp::ZERO,
            Fp::ZERO,
            Fp::ZERO,
        ],
        Fp::new(CLEAN_LEAF_DOMAIN),
    )
}

/// Maximum supported RPO Merkle tree depth for a clean association set (`2^32` leaves).
pub const MAX_CLEAN_ASSOC_DEPTH: usize = TREE_DEPTH;

const NK: usize = 12;
const CMR: usize = 16;
const POS: usize = 20;
const BIT: usize = 21;
const RC: usize = 22;
const RB: usize = 23;
/// Private pool nullifier domain `NF_DOMAIN + pool_position`, held across the whole trace.
const NFD: usize = 24;
const WIDTH: usize = 25;

/// Periodic selector columns after the 25 RPO round columns (`0..25`).
const K_NKC: usize = 25;
const K_OWNER: usize = 26;
const K_CM: usize = 27;
const K_PATH: usize = 28;
const LVL: usize = 29;
const K_CM_NK: usize = 30;
const K_BIND: usize = 31;
const K_EXCL: usize = 32;
const LOAD_CMR: usize = 33;
const RC_WIN: usize = 34;
const RC_END: usize = 35;
const K_SPEND_NF: usize = 36;
const K_LEAF: usize = 37;
const NUM_SELECTORS: usize = 13;

// Holder signals only (`crate::holder_signal`): the note was unspent at the snapshot. The first
// element of its spend nullifier (the key) lies strictly inside a gap `(low, next)` of the
// snapshot's spent-key tree, shown by two 62-bit range checks.
/// The key: the spend nullifier's first element, loaded when its hash ends.
const NF0: usize = 25;
const LOWK: usize = 26;
const NEXTK: usize = 27;
/// `key - low - 1` and `next - key - 1`, shifted right one bit a row, and their bits.
const RC2: usize = 28;
const RB2: usize = 29;
const RC3: usize = 30;
const RB3: usize = 31;
const HS_WIDTH: usize = 32;
const K_GAP_LEAF: usize = 38;
const K_GAP_PATH: usize = 39;
const LOAD_NF0: usize = 40;
const GAP_WIN: usize = 41;
const GAP_END: usize = 42;
const HS_SELECTORS: usize = 5;
/// Bits of each gap range check. Every gap of an honest tree is at most `2^61`
/// ([`crate::holder_signal::GAP_SENTINEL_STEP`]), so both differences fit; a key outside its gap
/// makes one of them at least `3 * 2^62 - 2^32`.
pub(crate) const GAP_BITS: usize = 62;
/// Depth of the spent-key gap tree (`2^32` gaps).
pub const GAP_TREE_DEPTH: usize = TREE_DEPTH;

/// Bijectively encodes a 32-byte `tx_binding` into 8 canonical Goldilocks elements (`u32` limbs).
#[inline]
pub fn tx_binding_elements(tx_binding: &[u8; 32]) -> [Fp; 8] {
    let mut out = [Fp::ZERO; 8];
    for (slot, chunk) in out.iter_mut().zip(tx_binding.as_chunks::<4>().0) {
        *slot = Fp::new(u64::from(u32::from_le_bytes(*chunk)));
    }
    out
}

/// Deterministically derives the context-bound `exclusion_nullifier` from `(cm, nk, tx_binding)`.
///
/// Unlinkable to the on-chain spend nullifier `H(cm, nk; NF_DOMAIN + position)` and unique per
/// `(cm, nk, tx_binding)` tuple.
pub fn compute_exclusion_nullifier(cm: &Digest, nk: &[Fp; 4], tx_binding: &[u8; 32]) -> Digest {
    bound_nullifier(Variant::CleanOrigin, cm, nk, tx_binding)
}

/// The nullifier a proof of `variant` binds to `(cm, nk, binding)`, in that variant's domains.
pub(crate) fn bound_nullifier(
    variant: Variant,
    cm: &Digest,
    nk: &[Fp; 4],
    binding: &[u8; 32],
) -> Digest {
    let (cm_nk_domain, bind_domain, nf_domain) = variant.domains();
    let cm_nk = rpo::merge_in_domain(cm, nk, Fp::new(cm_nk_domain));
    let bind_digest =
        rpo::hash_elements_in_domain(&tx_binding_elements(binding), Fp::new(bind_domain));
    rpo::merge_in_domain(&cm_nk, &bind_digest, Fp::new(nf_domain))
}

/// What a proof of this shape is for. The holder signal (`crate::holder_signal`) proves the
/// same note opening and set membership, in its own hash domains, without the spend nullifier
/// (which would link the signal to the note's later spend) and with the note's value public.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Variant {
    /// A clean-origin proof for one pool transaction.
    CleanOrigin,
    /// A holder's signal of `choice` on a proposal, weighted by the note's `value`, from a note
    /// that was unspent at the snapshot whose spent-key gap tree has root `unspent_root`.
    HolderSignal {
        value: u64,
        choice: u8,
        unspent_root: Digest,
    },
}

impl Variant {
    fn is_holder_signal(self) -> bool {
        matches!(self, Self::HolderSignal { .. })
    }

    /// The `(cm_nk, binding, nullifier)` hash domains.
    pub(crate) fn domains(self) -> (u64, u64, u64) {
        match self {
            Self::CleanOrigin => (CLEAN_CM_NK_DOMAIN, CLEAN_BIND_DOMAIN, CLEAN_NF_DOMAIN),
            Self::HolderSignal { .. } => (
                crate::holder_signal::SIGNAL_CM_NK_DOMAIN,
                crate::holder_signal::SIGNAL_BIND_DOMAIN,
                crate::holder_signal::SIGNAL_NF_DOMAIN,
            ),
        }
    }
}

/// Public statement verified by regulated counterparties, exchanges, or edge compliance verifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanOriginStatement {
    pub association_root: Digest,
    /// The pool spend nullifier of the note this proof vouches for (public in its transaction).
    pub spend_nullifier: Digest,
    pub exclusion_nullifier: Digest,
    pub tx_binding: [u8; 32],
}

impl CleanOriginStatement {
    pub const WIRE_BYTES: usize = 128;

    pub fn to_bytes(&self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0u8; Self::WIRE_BYTES];
        out[0..32].copy_from_slice(&digest_bytes(&self.association_root));
        out[32..64].copy_from_slice(&digest_bytes(&self.spend_nullifier));
        out[64..96].copy_from_slice(&digest_bytes(&self.exclusion_nullifier));
        out[96..128].copy_from_slice(&self.tx_binding);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        let association_root = digest_from_bytes(&bytes[0..32])?;
        let spend_nullifier = digest_from_bytes(&bytes[32..64])?;
        let exclusion_nullifier = digest_from_bytes(&bytes[64..96])?;
        let tx_binding: [u8; 32] = bytes[96..128].try_into().ok()?;
        Some(Self {
            association_root,
            spend_nullifier,
            exclusion_nullifier,
            tx_binding,
        })
    }
}

/// Private prover witness `(ask, nk, value, rcv, pool_position, position, merkle_siblings)`.
/// Zeroized automatically on `Drop`.
#[derive(Clone, Debug)]
pub struct CleanOriginWitness {
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
    pub value: u64,
    pub rcv: [Fp; 3],
    /// The note's position (index) in its pool note-tree era (it scopes the spend nullifier).
    pub pool_position: u32,
    /// The note-tree era the note sits in (0 unless the pool has rolled over; see
    /// [`CleanOriginWitness::in_pool_era`]).
    pub pool_era: u32,
    /// The note's leaf position in the clean association set.
    pub position: u32,
    pub merkle_siblings: Vec<Digest>,
}

impl CleanOriginWitness {
    pub fn from_note(
        note: &Note,
        ask: [Fp; 4],
        nk: [Fp; 4],
        pool_position: u32,
        position: u32,
        merkle_siblings: Vec<Digest>,
    ) -> Self {
        Self {
            ask,
            nk,
            value: note.value,
            rcv: note.r,
            pool_position,
            pool_era: 0,
            position,
            merkle_siblings,
        }
    }

    /// The same witness for a note in note-tree era `era`.
    #[must_use]
    pub fn in_pool_era(mut self, era: u32) -> Self {
        self.pool_era = era;
        self
    }

    /// `era * 2^32 + pool_position`: what the spend nullifier and the clean leaf are scoped by.
    pub(crate) fn pool_global_position(&self) -> u64 {
        global_position(self.pool_era, self.pool_position)
    }
}

impl Drop for CleanOriginWitness {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.ask);
        zeroize_fp4(&mut self.nk);
        self.rcv.fill(Fp::ZERO);
        self.value = 0;
        self.pool_position = 0;
        self.pool_era = 0;
        self.position = 0;
        std::hint::black_box(&mut self.rcv);
        std::hint::black_box(&mut self.value);
        std::hint::black_box(&mut self.position);
    }
}

/// Post-Quantum STARK Clean-Origin Proof (`tree_depth` + hash-based Goldilocks/RPO `StarkProof`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanOriginProof {
    pub tree_depth: u8,
    pub stark_proof: StarkProof,
}

impl CleanOriginProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let proof_bytes = self.stark_proof.to_bytes();
        let mut out = Vec::with_capacity(1 + proof_bytes.len());
        out.push(self.tree_depth);
        out.extend_from_slice(&proof_bytes);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > 1 + MAX_PROOF_BYTES {
            return None;
        }
        let tree_depth = bytes[0];
        if !(1..=MAX_CLEAN_ASSOC_DEPTH as u8).contains(&tree_depth) {
            return None;
        }
        let stark_proof = StarkProof::from_bytes(&bytes[1..])?;
        Some(Self {
            tree_depth,
            stark_proof,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepKind {
    Ak,
    Nkc,
    Owner,
    Cm,
    Leaf,
    Path(usize),
    SpendNf,
    CmNk,
    BindHash,
    ExclNf,
    GapLeaf,
    GapPath(usize),
    Dummy,
}

fn schedule(tree_depth: usize, unspent_check: bool) -> Vec<StepKind> {
    let mut s = Vec::with_capacity((9 + tree_depth).max(11));
    s.push(StepKind::Ak);
    s.push(StepKind::Nkc);
    s.push(StepKind::Owner);
    let cm_idx = s.len();
    s.push(StepKind::Cm);
    s.push(StepKind::Leaf);
    for l in 0..tree_depth {
        s.push(StepKind::Path(l));
    }
    // `CMR` still holds `cm` here (it is reloaded only after `CmNk`).
    s.push(StepKind::SpendNf);
    s.push(StepKind::CmNk);
    s.push(StepKind::BindHash);
    s.push(StepKind::ExclNf);
    if unspent_check {
        // The range checks run over the first `GAP_BITS + 1` rows from `GapLeaf`.
        s.push(StepKind::GapLeaf);
        for l in 0..GAP_TREE_DEPTH {
            s.push(StepKind::GapPath(l));
        }
    }
    // Ensure at least `VALUE_BITS + 2` rows follow `StepKind::Cm` (`cm_idx == 3`) for the 60-bit range check:
    while CYCLE * s.len() < CYCLE * cm_idx + VALUE_BITS + 2 {
        s.push(StepKind::Dummy);
    }
    s
}

pub(crate) struct CleanOriginAir {
    /// For a holder signal: the snapshot root, the signal nullifier and the proposal, with the
    /// spend nullifier unused.
    statement: CleanOriginStatement,
    tree_depth: usize,
    sched: Vec<StepKind>,
    variant: Variant,
}

impl CleanOriginAir {
    fn new(statement: CleanOriginStatement, tree_depth: usize) -> Option<Self> {
        Self::for_variant(statement, tree_depth, Variant::CleanOrigin)
    }

    pub(crate) fn for_variant(
        statement: CleanOriginStatement,
        tree_depth: usize,
        variant: Variant,
    ) -> Option<Self> {
        if !(1..=MAX_CLEAN_ASSOC_DEPTH).contains(&tree_depth) {
            return None;
        }
        Some(Self {
            statement,
            tree_depth,
            sched: schedule(tree_depth, variant.is_holder_signal()),
            variant,
        })
    }

    fn rows(&self) -> usize {
        CYCLE * self.sched.len()
    }
}

#[inline]
fn konst<E: FieldElement>(v: u64) -> E {
    E::from(Fp::new(v))
}

impl Air for CleanOriginAir {
    fn id(&self) -> &'static str {
        match self.variant {
            Variant::CleanOrigin => "xcr-stark-clean-origin-v3",
            Variant::HolderSignal { .. } => "xcr-stark-holder-signal-v1",
        }
    }

    fn width(&self) -> usize {
        if self.variant.is_holder_signal() {
            HS_WIDTH
        } else {
            WIDTH
        }
    }

    fn trace_rows(&self) -> usize {
        self.rows()
    }

    fn constraint_degree(&self) -> usize {
        8
    }

    fn num_constraints(&self) -> usize {
        if self.variant.is_holder_signal() {
            33
        } else {
            26
        }
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();
        let len = self.rows().next_power_of_two();
        let extra = if self.variant.is_holder_signal() {
            HS_SELECTORS
        } else {
            0
        };
        let mut sel = vec![vec![Fp::ZERO; len]; NUM_SELECTORS + extra];
        let mut set = |col: usize, row: usize, v: Fp| sel[col - K_NKC][row] = v;

        for (c, &kind) in self.sched.iter().enumerate() {
            let t = CYCLE * c;
            if c > 0 {
                let k = match kind {
                    StepKind::Ak | StepKind::Dummy => None,
                    StepKind::Nkc => Some(K_NKC),
                    StepKind::Owner => Some(K_OWNER),
                    StepKind::Cm => Some(K_CM),
                    StepKind::Leaf => Some(K_LEAF),
                    StepKind::Path(_) => Some(K_PATH),
                    StepKind::SpendNf => Some(K_SPEND_NF),
                    StepKind::CmNk => Some(K_CM_NK),
                    StepKind::BindHash => Some(K_BIND),
                    StepKind::ExclNf => Some(K_EXCL),
                    StepKind::GapLeaf => Some(K_GAP_LEAF),
                    StepKind::GapPath(_) => Some(K_GAP_PATH),
                };
                if let Some(k_col) = k {
                    set(k_col, t - 1, Fp::ONE);
                }
                if let StepKind::Path(l) = kind {
                    set(LVL, t - 1, Fp::new(1u64 << l));
                }
            }
            if matches!(kind, StepKind::Ak | StepKind::Cm | StepKind::CmNk) {
                set(LOAD_CMR, t + CYCLE - 1, Fp::ONE);
            }
            if kind == StepKind::Cm {
                for r in t..t + VALUE_BITS {
                    set(RC_WIN, r, Fp::ONE);
                }
                set(RC_END, t + VALUE_BITS, Fp::ONE);
            }
            if extra > 0 && kind == StepKind::SpendNf {
                set(LOAD_NF0, t + CYCLE - 1, Fp::ONE);
            }
            if extra > 0 && kind == StepKind::GapLeaf {
                for r in t..t + GAP_BITS {
                    set(GAP_WIN, r, Fp::ONE);
                }
                set(GAP_END, t + GAP_BITS, Fp::ONE);
            }
        }

        cols.extend(sel);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let one = E::ONE;
        let zero = E::ZERO;
        let f = per[0];
        let round = round_constraints(cur, next, &per[1..13], &per[13..25]);

        let k_nkc = per[K_NKC];
        let k_owner = per[K_OWNER];
        let k_cm = per[K_CM];
        let k_path = per[K_PATH];
        let lvl = per[LVL];
        let k_cm_nk = per[K_CM_NK];
        let k_bind = per[K_BIND];
        let k_excl = per[K_EXCL];
        let k_spend_nf = per[K_SPEND_NF];
        let k_leaf = per[K_LEAF];
        let hs = self.variant.is_holder_signal();
        let (k_gap_leaf, k_gap_path) = if hs {
            (per[K_GAP_LEAF], per[K_GAP_PATH])
        } else {
            (zero, zero)
        };
        let b = next[BIT];
        let (cm_nk_domain, bind_domain, nf_domain) = self.variant.domains();

        for j in 0..STATE_WIDTH {
            let n = next[j];
            let cap = |len: u64, domain: E| -> E {
                match j - CAPACITY_START {
                    0 => n - konst::<E>(len),
                    1 => n - domain,
                    _ => n,
                }
            };
            let wire = |left: E, right: E, len: u64, domain: E| -> E {
                if j < 4 {
                    n - left
                } else if j < CAPACITY_START {
                    n - right
                } else {
                    cap(len, domain)
                }
            };

            let nkc = if j < 4 {
                n - cur[NK + j]
            } else if j < CAPACITY_START {
                n
            } else {
                cap(4, konst(NKC_DOMAIN))
            };
            let owner = wire(cur[CMR + j % 4], cur[j % 4], 0, konst(OWNER_DOMAIN));
            let cm = if j < 4 {
                n - cur[j]
            } else if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN))
            };
            let path = if j < 4 {
                (one - b) * (n - cur[j])
            } else if j < CAPACITY_START {
                b * (n - cur[j - 4])
            } else {
                n
            };
            let cm_nk = wire(cur[CMR + j % 4], cur[NK + j % 4], 0, konst(cm_nk_domain));
            // Rate elements `0..8` of `BindHash` are locked directly to `tx_binding_elements` via
            // public boundary constraints; capacity `8..12` is locked to `[0, bind_domain, 0, 0]`:
            let bind_hash = if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(bind_domain))
            };
            let excl_nf = wire(cur[CMR + j % 4], cur[j % 4], 0, konst(nf_domain));
            // Pool spend nullifier `H(cm, nk; NF_DOMAIN + pool_position)` from the same `cm`
            // (in `CMR`) and `nk`, in the private domain column:
            let spend_nf = wire(cur[CMR + j % 4], cur[NK + j % 4], 0, cur[NFD]);
            // Clean leaf `H_LEAF(cm, [pool_position, 0, 0, 0])` from the `cm` digest that ends the
            // `Cm` cycle and the pool position in the nullifier domain column:
            let leaf = if j < 4 {
                n - cur[j]
            } else if j == 4 {
                n - (cur[NFD] - konst::<E>(NF_DOMAIN))
            } else if j < CAPACITY_START {
                n
            } else {
                cap(0, konst(CLEAN_LEAF_DOMAIN))
            };

            // A gap of the spent-key tree: `H_GAP([low, next, 0, 0], [0; 4])`.
            let gap_leaf = if !hs {
                zero
            } else if j == 0 {
                n - cur[LOWK]
            } else if j == 1 {
                n - cur[NEXTK]
            } else if j < CAPACITY_START {
                n
            } else {
                cap(0, konst(crate::holder_signal::GAP_LEAF_DOMAIN))
            };

            out[j] = f * round[j]
                + k_gap_leaf * gap_leaf
                + k_gap_path * path
                + k_nkc * nkc
                + k_owner * owner
                + k_cm * cm
                + k_path * path
                + k_cm_nk * cm_nk
                + k_bind * bind_hash
                + k_excl * excl_nf
                + k_spend_nf * spend_nf
                + k_leaf * leaf;
        }

        let mut c = STATE_WIDTH;
        // NK: held invariant across the entire trace.
        for j in 0..4 {
            out[c] = next[NK + j] - cur[NK + j];
            c += 1;
        }
        // CMR: held, or loaded with the just-finished RPO digest (`ak`, `cm`, `cm_nk`).
        let load = per[LOAD_CMR];
        for j in 0..4 {
            out[c] =
                (one - load) * (next[CMR + j] - cur[CMR + j]) + load * (next[CMR + j] - cur[j]);
            c += 1;
        }
        // POS: starts at 0 and accumulates `b_l * 2^l` across path steps.
        out[c] =
            k_path * (next[POS] - cur[POS] - b * lvl) + (one - k_path) * (next[POS] - cur[POS]);
        c += 1;
        // BIT: binary `{0, 1}` and constant within each 8-row RPO cycle.
        out[c] = cur[BIT] * (cur[BIT] - one);
        c += 1;
        out[c] = f * (next[BIT] - cur[BIT]);
        c += 1;
        // 60-bit value range check (`0 <= value < 2^60`):
        out[c] = per[RC_WIN] * (cur[RC] - cur[RB] - konst::<E>(2) * next[RC])
            + k_cm * (next[RC] - next[4])
            + per[RC_END] * cur[RC];
        c += 1;
        out[c] = cur[RB] * (cur[RB] - one);
        c += 1;
        // NFD: the private pool nullifier domain, held across the entire trace.
        out[c] = next[NFD] - cur[NFD];
        debug_assert_eq!(c + 1, 26);
        if !hs {
            return;
        }
        c += 1;
        // NF0: held, or loaded with the spend nullifier's first element when its hash ends.
        let load = per[LOAD_NF0];
        out[c] = (one - load) * (next[NF0] - cur[NF0]) + load * (next[NF0] - cur[0]);
        c += 1;
        // The gap's ends, held across the entire trace.
        out[c] = next[LOWK] - cur[LOWK];
        c += 1;
        out[c] = next[NEXTK] - cur[NEXTK];
        c += 1;
        // `key - low - 1` and `next - key - 1` are below `2^GAP_BITS`.
        let (win, end) = (per[GAP_WIN], per[GAP_END]);
        let two = konst::<E>(2);
        out[c] = win * (cur[RC2] - cur[RB2] - two * next[RC2])
            + k_gap_leaf * (next[RC2] - (next[NF0] - next[LOWK] - one))
            + end * cur[RC2];
        c += 1;
        out[c] = cur[RB2] * (cur[RB2] - one);
        c += 1;
        out[c] = win * (cur[RC3] - cur[RB3] - two * next[RC3])
            + k_gap_leaf * (next[RC3] - (next[NEXTK] - next[NF0] - one))
            + end * cur[RC3];
        c += 1;
        out[c] = cur[RB3] * (cur[RB3] - one);
        debug_assert_eq!(c + 1, 33);
    }

    fn boundaries(&self) -> Vec<Boundary> {
        let s = &self.statement;
        let mut b = Vec::new();
        let digest_at = |b: &mut Vec<Boundary>, row: usize, d: &Digest| {
            for (column, &value) in d.iter().enumerate() {
                b.push(Boundary { column, row, value });
            }
        };

        // Cycle 0 (`StepKind::Ak`) initial state constraints: `s[4..8] == 0`, `s[8..12] == [4, AK_DOMAIN, 0, 0]`, `POS == 0`.
        for column in 4..8 {
            b.push(Boundary {
                column,
                row: 0,
                value: Fp::ZERO,
            });
        }
        b.push(Boundary {
            column: CAPACITY_START,
            row: 0,
            value: Fp::new(4),
        });
        b.push(Boundary {
            column: CAPACITY_START + 1,
            row: 0,
            value: Fp::new(AK_DOMAIN),
        });
        b.push(Boundary {
            column: CAPACITY_START + 2,
            row: 0,
            value: Fp::ZERO,
        });
        b.push(Boundary {
            column: CAPACITY_START + 3,
            row: 0,
            value: Fp::ZERO,
        });
        b.push(Boundary {
            column: POS,
            row: 0,
            value: Fp::ZERO,
        });

        let bind_limbs = tx_binding_elements(&s.tx_binding);
        for (c, &kind) in self.sched.iter().enumerate() {
            let start = CYCLE * c;
            let end = start + CYCLE - 1;
            match kind {
                StepKind::Path(l) if l == self.tree_depth - 1 => {
                    digest_at(&mut b, end, &s.association_root);
                }
                StepKind::BindHash => {
                    for (column, &value) in bind_limbs.iter().enumerate() {
                        b.push(Boundary {
                            column,
                            row: start,
                            value,
                        });
                    }
                }
                StepKind::SpendNf if !self.variant.is_holder_signal() => {
                    digest_at(&mut b, end, &s.spend_nullifier);
                }
                StepKind::GapPath(l) if l == GAP_TREE_DEPTH - 1 => {
                    if let Variant::HolderSignal { unspent_root, .. } = self.variant {
                        digest_at(&mut b, end, &unspent_root);
                    }
                }
                StepKind::ExclNf => {
                    digest_at(&mut b, end, &s.exclusion_nullifier);
                }
                // A holder signal's weight: the value the note commitment absorbs.
                StepKind::Cm => {
                    if let Variant::HolderSignal { value, .. } = self.variant {
                        b.push(Boundary {
                            column: 4,
                            row: start,
                            value: Fp::new(value),
                        });
                    }
                }
                _ => {}
            }
        }
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + CleanOriginStatement::WIRE_BYTES + 9);
        v.push(self.tree_depth as u8);
        match self.variant {
            Variant::CleanOrigin => v.extend_from_slice(&self.statement.to_bytes()),
            Variant::HolderSignal {
                value,
                choice,
                unspent_root,
            } => {
                v.extend_from_slice(&digest_bytes(&self.statement.association_root));
                v.extend_from_slice(&digest_bytes(&unspent_root));
                v.extend_from_slice(&digest_bytes(&self.statement.exclusion_nullifier));
                v.extend_from_slice(&self.statement.tx_binding);
                v.extend_from_slice(&value.to_le_bytes());
                v.push(choice);
            }
        }
        v
    }
}

/// Where the key of a holder signal's note falls in the snapshot's spent-key gap tree: the gap
/// `(low, next)` that holds it, the gap's position and its Merkle path.
pub(crate) struct GapWitness {
    pub low: u64,
    pub next: u64,
    pub position: u32,
    pub siblings: Vec<Digest>,
}

pub(crate) fn build_trace(
    air: &CleanOriginAir,
    witness: &CleanOriginWitness,
    gap: Option<&GapWitness>,
) -> Vec<Vec<Fp>> {
    let rows = air.rows();
    let mut t = vec![vec![Fp::ZERO; rows]; air.width()];
    let mut nf0 = Fp::ZERO;
    let nk = witness.nk;
    let global = witness.pool_global_position();
    let nf_domain = nullifier_domain(global).unwrap_or(Fp::new(NF_DOMAIN + global));
    let mut cmr = [Fp::ZERO; 4];
    let mut pos = Fp::ZERO;
    let mut prev = [Fp::ZERO; STATE_WIDTH];
    let bind_limbs = tx_binding_elements(&air.statement.tx_binding);
    let (cm_nk_domain, bind_domain, excl_domain) = air.variant.domains();

    for (c, &kind) in air.sched.iter().enumerate() {
        let digest = rpo::digest_of(&prev);
        let mut s = [Fp::ZERO; STATE_WIDTH];
        let mut bit = Fp::ZERO;
        let mut set = |l: &[Fp], r: &[Fp], len: u64, domain: Fp| {
            s[..4].copy_from_slice(l);
            s[4..8].copy_from_slice(r);
            s[CAPACITY_START] = Fp::new(len);
            s[CAPACITY_START + 1] = domain;
        };

        match kind {
            StepKind::Ak => set(&witness.ask, &[Fp::ZERO; 4], 4, Fp::new(AK_DOMAIN)),
            StepKind::Nkc => set(&nk, &[Fp::ZERO; 4], 4, Fp::new(NKC_DOMAIN)),
            StepKind::Owner => set(&cmr, &digest, 0, Fp::new(OWNER_DOMAIN)),
            StepKind::Cm => set(
                &digest,
                &[
                    Fp::new(witness.value),
                    witness.rcv[0],
                    witness.rcv[1],
                    witness.rcv[2],
                ],
                0,
                Fp::new(CM_DOMAIN),
            ),
            StepKind::Leaf => set(
                &digest,
                &[Fp::new(global), Fp::ZERO, Fp::ZERO, Fp::ZERO],
                0,
                Fp::new(CLEAN_LEAF_DOMAIN),
            ),
            StepKind::Path(l) => {
                let sib = witness.merkle_siblings[l];
                if (witness.position >> l) & 1 == 1 {
                    bit = Fp::ONE;
                    pos += Fp::new(1u64 << l);
                    set(&sib, &digest, 0, Fp::ZERO);
                } else {
                    set(&digest, &sib, 0, Fp::ZERO);
                }
            }
            StepKind::SpendNf => set(&cmr, &nk, 0, nf_domain),
            StepKind::CmNk => set(&cmr, &nk, 0, Fp::new(cm_nk_domain)),
            StepKind::BindHash => {
                s[..8].copy_from_slice(&bind_limbs);
                s[CAPACITY_START] = Fp::ZERO;
                s[CAPACITY_START + 1] = Fp::new(bind_domain);
            }
            StepKind::ExclNf => set(&cmr, &digest, 0, Fp::new(excl_domain)),
            StepKind::GapLeaf => {
                if let Some(g) = gap {
                    s[0] = Fp::new(g.low);
                    s[1] = Fp::new(g.next);
                    s[CAPACITY_START + 1] = Fp::new(crate::holder_signal::GAP_LEAF_DOMAIN);
                }
            }
            StepKind::GapPath(l) => {
                if let Some(g) = gap {
                    let sib = g.siblings[l];
                    if (g.position >> l) & 1 == 1 {
                        bit = Fp::ONE;
                        set(&sib, &digest, 0, Fp::ZERO);
                    } else {
                        set(&digest, &sib, 0, Fp::ZERO);
                    }
                }
            }
            StepKind::Dummy => {}
        }

        for r in 0..CYCLE {
            let row = CYCLE * c + r;
            for j in 0..STATE_WIDTH {
                t[j][row] = s[j];
            }
            for j in 0..4 {
                t[NK + j][row] = nk[j];
                t[CMR + j][row] = cmr[j];
            }
            t[POS][row] = pos;
            t[BIT][row] = bit;
            t[NFD][row] = nf_domain;
            if let Some(g) = gap {
                t[NF0][row] = nf0;
                t[LOWK][row] = Fp::new(g.low);
                t[NEXTK][row] = Fp::new(g.next);
            }
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut s, r);
            }
        }

        if matches!(kind, StepKind::Ak | StepKind::Cm | StepKind::CmNk) {
            cmr = rpo::digest_of(&s);
        }
        if kind == StepKind::SpendNf {
            nf0 = rpo::digest_of(&s)[0];
        }
        if let (StepKind::GapLeaf, Some(g)) = (kind, gap) {
            // Wrapping differences: a key outside its gap leaves one of them out of range.
            let key = nf0.value();
            let below = Fp::new(key) - Fp::new(g.low) - Fp::ONE;
            let above = Fp::new(g.next) - Fp::new(key) - Fp::ONE;
            let start = CYCLE * c;
            for (rc, rb, d) in [(RC2, RB2, below.value()), (RC3, RB3, above.value())] {
                for k in 0..=GAP_BITS {
                    t[rc][start + k] = Fp::new(d >> k);
                    if k < GAP_BITS {
                        t[rb][start + k] = Fp::new((d >> k) & 1);
                    }
                }
            }
        }
        if kind == StepKind::Cm {
            let v = witness.value;
            let start = CYCLE * c;
            for k in 0..=VALUE_BITS {
                t[RC][start + k] = Fp::new(v >> k);
                if k < VALUE_BITS {
                    t[RB][start + k] = Fp::new((v >> k) & 1);
                }
            }
        }
        prev = s;
    }
    t
}

/// Generates a 100% hash/STARK zero-knowledge `CleanOriginProof` (with `StarkParams::DEFAULT`)
/// attesting that `(ask, nk, value, rcv, position, merkle_siblings)` opens a clean note inside
/// `association_root`, that the same note's pool spend nullifier (at `pool_position`) is the
/// statement's `spend_nullifier`, and deterministically binds `exclusion_nullifier` to
/// `(cm, nk, tx_binding)`.
pub fn prove_clean_origin(
    association_root: Digest,
    witness: &CleanOriginWitness,
    tx_binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(CleanOriginStatement, CleanOriginProof), StarkError> {
    let depth = witness.merkle_siblings.len();
    if !(1..=MAX_CLEAN_ASSOC_DEPTH).contains(&depth) {
        return Err(StarkError::InvalidTrace(
            "clean-origin Merkle path depth must be between 1 and 32",
        ));
    }
    if depth < 32 && (witness.position >> depth) != 0 {
        return Err(StarkError::InvalidTrace(
            "leaf position exceeds association tree depth",
        ));
    }
    if witness.value > MAX_NOTE_VALUE {
        return Err(StarkError::InvalidTrace("note value exceeds 60-bit range"));
    }
    if witness.pool_era > MAX_NOTE_ERA {
        return Err(StarkError::InvalidTrace("note era out of range"));
    }

    let ak = spend_auth_key(&witness.ask);
    let nkc = nullifier_key_commitment(&witness.nk);
    let owner = owner_of(&ak, &nkc);
    let cm = note_commitment(&owner, witness.value, &witness.rcv);

    let leaf = clean_leaf_in_era(&cm, witness.pool_era, witness.pool_position);
    if root_from_path(&leaf, witness.position, &witness.merkle_siblings) != association_root {
        return Err(StarkError::ConstraintsNotSatisfied);
    }

    let spend_nullifier =
        nullifier_in_era(&cm, &witness.nk, witness.pool_era, witness.pool_position);
    let exclusion_nullifier = compute_exclusion_nullifier(&cm, &witness.nk, &tx_binding);
    let statement = CleanOriginStatement {
        association_root,
        spend_nullifier,
        exclusion_nullifier,
        tx_binding,
    };
    let air = CleanOriginAir::new(statement.clone(), depth)
        .ok_or(StarkError::InvalidParams("invalid clean-origin tree depth"))?;
    let trace = build_trace(&air, witness, None);
    let stark_proof = crate::prove(&air, &trace, &StarkParams::DEFAULT, seed)?;
    Ok((
        statement,
        CleanOriginProof {
            tree_depth: depth as u8,
            stark_proof,
        },
    ))
}

/// Verifies a post-quantum `CleanOriginProof` against `statement` under `StarkParams::DEFAULT`.
pub fn verify_clean_origin(
    statement: &CleanOriginStatement,
    proof: &CleanOriginProof,
) -> Result<(), VerifyError> {
    let air = CleanOriginAir::new(statement.clone(), proof.tree_depth as usize)
        .ok_or(VerifyError::BadStatement)?;
    crate::verify(&air, &proof.stark_proof, &StarkParams::DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::{NoteTree, SpendingKey, create_note, nullifier};

    /// XCR-21: clean-origin proofs of every association-tree depth have at least 100 bits of
    /// proven soundness under the consensus parameters.
    #[test]
    fn every_clean_origin_depth_has_100_proven_bits() {
        let st = CleanOriginStatement {
            association_root: [Fp::ONE; 4],
            spend_nullifier: [Fp::ONE; 4],
            exclusion_nullifier: [Fp::ONE; 4],
            tx_binding: [0; 32],
        };
        for depth in 1..=MAX_CLEAN_ASSOC_DEPTH {
            let air = CleanOriginAir::new(st.clone(), depth).unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "depth {depth}: {r:?}");
        }
    }

    /// Builds a compact RPO Merkle tree of arbitrary depth (`1..=16`) for fast unit testing.
    fn build_small_rpo_tree(
        depth: usize,
        leaves: &[(u32, Digest)],
    ) -> (Digest, impl Fn(u32) -> Vec<Digest> + use<>) {
        let cap = 1usize << depth;
        let mut level = vec![[Fp::ZERO; 4]; cap];
        for &(pos, cm) in leaves {
            level[pos as usize] = cm;
        }
        let mut layers = vec![level];
        for _ in 0..depth {
            let prev = layers.last().unwrap();
            let next: Vec<Digest> = prev
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| rpo::merge(&p[0], &p[1]))
                .collect();
            layers.push(next);
        }
        let root = layers.last().unwrap()[0];
        let path_fn = move |pos: u32| -> Vec<Digest> {
            let mut idx = pos as usize;
            let mut siblings = Vec::with_capacity(depth);
            for layer in &layers[..depth] {
                siblings.push(layer[idx ^ 1]);
                idx >>= 1;
            }
            siblings
        };
        (root, path_fn)
    }

    #[test]
    fn valid_clean_origin_proof_roundtrip_and_zero_knowledge() {
        let alice = SpendingKey::from_seed(&[0x41; 32]);
        let bob = SpendingKey::from_seed(&[0x42; 32]);

        // Test full 32-level `NoteTree` association set (matching shielded pool trees):
        let mut tree = NoteTree::new();
        let (_, decoy0) = create_note(&bob.address(), 500, b"decoy-0", &[0x10; 32]).unwrap();
        let (clean_note, clean_enc) =
            create_note(&alice.address(), 250_000, b"payroll", &[0x11; 32]).unwrap();
        let (_, decoy2) = create_note(&bob.address(), 900, b"decoy-2", &[0x12; 32]).unwrap();

        // Leaves name each pool note at its position (0, 1, 2 in the pool as in the set).
        tree.append(clean_leaf(&decoy0.cm, 0));
        let pos = tree.append(clean_leaf(&clean_enc.cm, 1));
        tree.append(clean_leaf(&decoy2.cm, 2));
        assert_eq!(pos, 1);

        let association_root = tree.root();
        // The association set here is the pool tree itself, so both positions coincide.
        let witness = CleanOriginWitness::from_note(
            &clean_note,
            alice.ask,
            alice.nk,
            pos,
            pos,
            tree.path(pos).unwrap(),
        );
        let tx_binding = [0x7a; 32];

        let (statement, proof) =
            prove_clean_origin(association_root, &witness, tx_binding, [0x99; 32])
                .expect("valid post-quantum STARK clean-origin proof");

        // `exclusion_nullifier` is deterministic in `(cm, nk, tx_binding)` and unlinkable to spend `nf`:
        let expected_excl =
            compute_exclusion_nullifier(&clean_note.commitment(), &alice.nk, &tx_binding);
        assert_eq!(statement.exclusion_nullifier, expected_excl);
        assert_ne!(
            statement.exclusion_nullifier,
            nullifier(&clean_note.commitment(), &alice.nk, pos)
        );
        // ...while `spend_nullifier` IS the note's pool spend nullifier:
        assert_eq!(
            statement.spend_nullifier,
            nullifier(&clean_note.commitment(), &alice.nk, pos)
        );

        // Full wire serialization roundtrip for both statement and proof:
        let st_wire = statement.to_bytes();
        let st_decoded = CleanOriginStatement::from_bytes(&st_wire).unwrap();
        assert_eq!(st_decoded, statement);

        let pf_wire = proof.to_bytes();
        let pf_decoded = CleanOriginProof::from_bytes(&pf_wire).unwrap();
        assert_eq!(pf_decoded, proof);
        assert_eq!(verify_clean_origin(&st_decoded, &pf_decoded), Ok(()));

        // Zero-knowledge check: no secret witness element (`ask`, `nk`, `value`, `rcv`, `cm`, `owner`)
        // appears anywhere in the serialized STARK proof bytes!
        let secret_felts: Vec<Fp> = alice
            .ask
            .iter()
            .chain(&alice.nk)
            .chain(&clean_note.r)
            .chain(&clean_note.commitment())
            .chain(&alice.owner())
            .copied()
            .chain([Fp::new(clean_note.value)])
            .collect();
        for s in secret_felts {
            let needle = s.value().to_le_bytes();
            assert!(
                !pf_wire.windows(8).any(|w| w == needle),
                "secret element {s:?} leaked in CleanOriginProof bytes"
            );
        }
    }

    /// Proves CLAIM-PRIV-02: the proof opens the pool spend nullifier of the same note it shows is clean: a statement
    /// naming another note's nullifier is refused by the verifier, and a prover that holds clean
    /// note A cannot build a trace that ends in note B's nullifier.
    #[test]
    fn the_proof_is_bound_to_the_spend_nullifier_of_the_proven_note() {
        let alice = SpendingKey::from_seed(&[0x61; 32]);
        let (note_a, _) = create_note(&alice.address(), 4_000, b"clean", &[0x31; 32]).unwrap();
        let (note_b, _) = create_note(&alice.address(), 9_000, b"dirty", &[0x32; 32]).unwrap();
        let (cm_a, cm_b) = (note_a.commitment(), note_b.commitment());
        let (root, path_of) = build_small_rpo_tree(4, &[(3, clean_leaf(&cm_a, 12))]);
        let witness =
            CleanOriginWitness::from_note(&note_a, alice.ask, alice.nk, 12, 3, path_of(3));
        let (statement, proof) = prove_clean_origin(root, &witness, [0x5a; 32], [7; 32]).unwrap();
        assert_eq!(statement.spend_nullifier, nullifier(&cm_a, &alice.nk, 12));
        assert_eq!(verify_clean_origin(&statement, &proof), Ok(()));

        // Allowed: the honest statement verifies. Refused: the same proof under B's nullifier,
        // or A's nullifier at another pool position.
        for other_nf in [
            nullifier(&cm_b, &alice.nk, 13),
            nullifier(&cm_a, &alice.nk, 13),
        ] {
            let mut st = statement.clone();
            st.spend_nullifier = other_nf;
            assert!(verify_clean_origin(&st, &proof).is_err());

            // A cheating prover with A's witness and B's nullifier fails the AIR:
            let air = CleanOriginAir::new(st, 4).unwrap();
            let trace = build_trace(&air, &witness, None);
            assert_eq!(
                crate::prove(&air, &trace, &StarkParams::DEFAULT, [8; 32]).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }

        // A cheating prover that rewrites the nullifier cycle to hash B's commitment (so the
        // cycle really does end in B's nullifier) is caught by the wiring to `cm` in `CMR`:
        let mut st = statement.clone();
        st.spend_nullifier = nullifier(&cm_b, &alice.nk, 13);
        let air = CleanOriginAir::new(st, 4).unwrap();
        let mut trace = build_trace(&air, &witness, None);
        let c = air
            .sched
            .iter()
            .position(|k| *k == StepKind::SpendNf)
            .unwrap();
        let mut s = [Fp::ZERO; STATE_WIDTH];
        s[..4].copy_from_slice(&cm_b);
        s[4..8].copy_from_slice(&alice.nk);
        s[CAPACITY_START + 1] = Fp::new(NF_DOMAIN + 13);
        for r in 0..CYCLE {
            for (j, &v) in s.iter().enumerate() {
                trace[j][CYCLE * c + r] = v;
            }
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut s, r);
            }
        }
        assert_eq!(rpo::digest_of(&s), nullifier(&cm_b, &alice.nk, 13));
        assert_eq!(
            crate::prove(&air, &trace, &StarkParams::DEFAULT, [9; 32]).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }

    /// Proves CLAIM-PRIV-03: a clean leaf names a note at its pool position. A second pool note
    /// with the same commitment at another position is not clean: the honest note proves
    /// (allowed), and the copy fails both through the prover and through a cheating trace that
    /// takes either position (refused).
    #[test]
    fn a_clean_leaf_names_a_note_at_its_pool_position() {
        let alice = SpendingKey::from_seed(&[0x62; 32]);
        let (note, _) = create_note(&alice.address(), 4_000, b"", &[0x33; 32]).unwrap();
        let cm = note.commitment();
        let (root, path_of) = build_small_rpo_tree(4, &[(5, clean_leaf(&cm, 12))]);
        let at = |pool_position| {
            CleanOriginWitness::from_note(&note, alice.ask, alice.nk, pool_position, 5, path_of(5))
        };
        let (st, pf) = prove_clean_origin(root, &at(12), [1; 32], [2; 32]).unwrap();
        assert_eq!(verify_clean_origin(&st, &pf), Ok(()));
        assert_ne!(clean_leaf(&cm, 12), clean_leaf(&cm, 13));

        // The copy at pool position 13:
        assert_eq!(
            prove_clean_origin(root, &at(13), [1; 32], [2; 32]).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
        let copy_st = CleanOriginStatement {
            association_root: root,
            spend_nullifier: nullifier(&cm, &alice.nk, 13),
            exclusion_nullifier: compute_exclusion_nullifier(&cm, &alice.nk, &[1; 32]),
            tx_binding: [1; 32],
        };
        for pool_position in [12, 13] {
            let air = CleanOriginAir::new(copy_st.clone(), 4).unwrap();
            let trace = build_trace(&air, &at(pool_position), None);
            assert_eq!(
                crate::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32]).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }

        // A cheating trace whose leaf hashes position 12 (so the path reaches the root) while its
        // nullifier uses position 13 (so it names the copy) breaks the leaf's wiring to the
        // nullifier domain column:
        let air = CleanOriginAir::new(copy_st, 4).unwrap();
        let mut trace = build_trace(&air, &at(12), None);
        for row in trace[NFD].iter_mut() {
            *row = Fp::new(NF_DOMAIN + 13);
        }
        let c = air
            .sched
            .iter()
            .position(|k| *k == StepKind::SpendNf)
            .unwrap();
        let mut st = [Fp::ZERO; STATE_WIDTH];
        st[..4].copy_from_slice(&cm);
        st[4..8].copy_from_slice(&alice.nk);
        st[CAPACITY_START + 1] = Fp::new(NF_DOMAIN + 13);
        for r in 0..CYCLE {
            for (j, &v) in st.iter().enumerate() {
                trace[j][CYCLE * c + r] = v;
            }
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut st, r);
            }
        }
        assert_eq!(
            crate::prove(&air, &trace, &StarkParams::DEFAULT, [4; 32]).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }

    #[test]
    fn rejects_wrong_association_root_tampered_binding_wrong_key_and_corrupted_bytes() {
        let alice = SpendingKey::from_seed(&[0x51; 32]);
        let mallory = SpendingKey::from_seed(&[0x52; 32]);
        let (clean_note, _) = create_note(&alice.address(), 77_777, b"clean", &[0x21; 32]).unwrap();
        let cm = clean_note.commitment();

        let (assoc_root, path_of) =
            build_small_rpo_tree(6, &[(19, clean_leaf(&cm, 7)), (4, [Fp::new(123); 4])]);
        let siblings = path_of(19);
        let witness = CleanOriginWitness::from_note(
            &clean_note,
            alice.ask,
            alice.nk,
            7,
            19,
            siblings.clone(),
        );
        let tx_binding = [0x3c; 32];

        let (statement, proof) =
            prove_clean_origin(assoc_root, &witness, tx_binding, [0x88; 32]).unwrap();
        assert_eq!(verify_clean_origin(&statement, &proof), Ok(()));

        // 1. Wrong `association_root`: rejected by both prover and verifier (and cheating trace):
        let mut wrong_root = assoc_root;
        wrong_root[0] += Fp::ONE;
        assert_eq!(
            prove_clean_origin(wrong_root, &witness, tx_binding, [0x88; 32]).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
        let mut bad_root_st = statement.clone();
        bad_root_st.association_root = wrong_root;
        assert!(verify_clean_origin(&bad_root_st, &proof).is_err());

        // Cheating prover skipping `prove_clean_origin` pre-checks with wrong root fails AIR constraints:
        let cheat_root_air = CleanOriginAir::new(bad_root_st, 6).unwrap();
        let cheat_root_trace = build_trace(&cheat_root_air, &witness, None);
        assert_eq!(
            crate::prove(
                &cheat_root_air,
                &cheat_root_trace,
                &StarkParams::DEFAULT,
                [1; 32]
            )
            .unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );

        // 2. Tampered `tx_binding`: rejected even if 1 bit changes (and cheating prover with stale
        //    `exclusion_nullifier` is rejected by in-circuit `BindHash -> ExclNf` constraints):
        let mut bad_bind_st = statement.clone();
        bad_bind_st.tx_binding[15] ^= 0x01;
        assert!(verify_clean_origin(&bad_bind_st, &proof).is_err());

        let cheat_bind_air = CleanOriginAir::new(bad_bind_st, 6).unwrap();
        let cheat_bind_trace = build_trace(&cheat_bind_air, &witness, None);
        assert_eq!(
            crate::prove(
                &cheat_bind_air,
                &cheat_bind_trace,
                &StarkParams::DEFAULT,
                [2; 32]
            )
            .unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );

        // 3. Wrong secret key (`ask` or `nk` from Mallory): rejected by both `prove_clean_origin`
        //    and raw `CleanOriginAir` constraints:
        for (bad_ask, bad_nk) in [
            (mallory.ask, alice.nk),
            (alice.ask, mallory.nk),
            (mallory.ask, mallory.nk),
        ] {
            let bad_witness = CleanOriginWitness {
                ask: bad_ask,
                nk: bad_nk,
                value: clean_note.value,
                rcv: clean_note.r,
                pool_position: 7,
                pool_era: 0,
                position: 19,
                merkle_siblings: siblings.clone(),
            };
            assert_eq!(
                prove_clean_origin(assoc_root, &bad_witness, tx_binding, [0x44; 32]).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
            let forged_st = CleanOriginStatement {
                association_root: assoc_root,
                spend_nullifier: nullifier(&cm, &bad_nk, 7),
                exclusion_nullifier: compute_exclusion_nullifier(&cm, &bad_nk, &tx_binding),
                tx_binding,
            };
            let cheat_key_air = CleanOriginAir::new(forged_st, 6).unwrap();
            let cheat_key_trace = build_trace(&cheat_key_air, &bad_witness, None);
            assert_eq!(
                crate::prove(
                    &cheat_key_air,
                    &cheat_key_trace,
                    &StarkParams::DEFAULT,
                    [3; 32]
                )
                .unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }

        // 4. Corrupted proof bytes: flipping bytes across the wire encoding is always caught:
        let wire = proof.to_bytes();
        assert!(CleanOriginProof::from_bytes(&[]).is_none());
        assert!(CleanOriginProof::from_bytes(&wire[..wire.len() - 1]).is_none());
        let mut zero_depth = wire.clone();
        zero_depth[0] = 0;
        assert!(CleanOriginProof::from_bytes(&zero_depth).is_none());

        let mut checked = 0usize;
        for idx in (1..wire.len()).step_by(131).chain([1, 33, wire.len() - 1]) {
            let mut corrupted = wire.clone();
            corrupted[idx] ^= 0x01;
            if let Some(decoded) = CleanOriginProof::from_bytes(&corrupted) {
                assert!(
                    verify_clean_origin(&statement, &decoded).is_err(),
                    "corrupted byte at {idx} was not rejected"
                );
                checked += 1;
            }
        }
        assert!(checked >= 20);
    }
}
