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

//! **The shielded pool's spend circuit** (`docs/QUANTUM_READINESS.md` §6.7, stage 4).
//!
//! One STARK proves, for up to two input notes and two output notes, in zero knowledge:
//!
//! 1. **Authority:** the spender knows `ask` and `nk` with `owner = H(H(ask), H(nk))`, the
//!    owner of each input note.
//! 2. **Membership:** each input commitment `cm = H(owner, v, r)` is a leaf of the note tree
//!    with the public `root`, at a secret position.
//! 3. **Nullifiers:** each public nullifier is `H(cm, nk; position)` for that note.
//! 4. **Outputs:** each public output commitment is `H(owner', v', r')`, with `v' < 2^60`.
//! 5. **Balance:** `sum(inputs) - sum(outputs) = value_balance` (public: positive leaves the
//!    pool as fee or withdrawal, negative enters it as a deposit).
//!
//! The statement includes a 32-byte `binding` (the hash of the rest of the transaction), which
//! the Fiat-Shamir transcript absorbs. The proof is therefore also the spend authorization: it
//! can't be moved to another transaction without knowing `ask`, and no public key is revealed.
//!
//! **Layout.** Columns 0-11 are the RPO state, one permutation per 8 rows ([`crate::rpo_air`]).
//! Between permutations, public selector columns choose how the next permutation's input is
//! wired. The extra columns are:
//! - `NK`: the current input's nullifier key, held across its permutations.
//! - `CMR`: a register that holds `ak`, then `cm`.
//! - `POS`: the leaf position, built from the path bits.
//! - `BIT`: the Merkle direction bit for each path permutation.
//! - `ACC`: the running value balance.
//! - `RC` and `RB`: a 60-row bit decomposition (range check) after each output.
//!
//! The permutation schedule per input is `H(ask)`, `H(nk)`, owner, commitment, 32 path steps
//! and the nullifier. Each output is one commitment.

use crate::air::{Air, Boundary};
use crate::field::{FieldElement, Fp};
use crate::pool::{
    AK_DOMAIN, CM_DOMAIN, LK_DOMAIN, MAX_NOTE_ERA, MAX_NOTE_VALUE, NF_DOMAIN, NKC_DOMAIN, Note,
    OWNER_DOMAIN, TREE_DEPTH, VALUE_BITS, digest_bytes, global_position, legacy_auth_key,
    nullifier_domain, nullifier_in_era, nullifier_key_commitment, owner_of, spend_auth_key,
};
use crate::rpo::{self, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
use crate::rpo_air::{CYCLE, round_constraints, round_periodic_columns};
use crate::{StarkError, StarkParams, StarkProof, VerifyError};

const NK: usize = 12;
const CMR: usize = 16;
const POS: usize = 20;
const BIT: usize = 21;
const ACC: usize = 22;
const RC: usize = 23;
const RB: usize = 24;
const WIDTH: usize = 25;

/// Selector columns (after the 25 round columns), each a full-schedule periodic column.
const K_AK: usize = 25;
const K_NKC: usize = 26;
const K_OWNER: usize = 27;
const K_CM: usize = 28;
const K_PATH: usize = 29;
const LVL: usize = 30;
const K_NF: usize = 31;
const K_OUT: usize = 32;
const LOAD_CMR: usize = 33;
const RC_WIN: usize = 34;
const RC_END: usize = 35;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Dummy,
    Out(usize),
    Ak(usize),
    Nkc(usize),
    Owner(usize),
    Cm(usize),
    Path(usize, usize),
    Nf(usize),
}

fn schedule(inputs: usize, outputs: usize) -> Vec<Kind> {
    let mut s = vec![Kind::Dummy];
    let mut last_out = 0;
    for i in 0..inputs.max(outputs) {
        if i < outputs {
            // Keep range-check windows apart (outputs are adjacent when there are no inputs).
            while i > 0 && CYCLE * (s.len() - last_out) <= VALUE_BITS + 1 {
                s.push(Kind::Dummy);
            }
            last_out = s.len();
            s.push(Kind::Out(i));
        }
        if i < inputs {
            s.extend([Kind::Ak(i), Kind::Nkc(i), Kind::Owner(i), Kind::Cm(i)]);
            s.extend((0..TREE_DEPTH).map(|l| Kind::Path(i, l)));
            s.push(Kind::Nf(i));
        }
    }
    // Every range check needs VALUE_BITS + 2 rows after its output starts.
    while CYCLE * s.len() < CYCLE * last_out + VALUE_BITS + 2 {
        s.push(Kind::Dummy);
    }
    s
}

/// The public statement of a spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendStatement {
    pub root: Digest,
    /// The note-tree era `root` belongs to. Every input sits in it, and each nullifier is scoped
    /// by the input's global position `era * 2^32 + index`. Era 0 adds nothing to the public
    /// inputs, so era-0 statements and proofs are unchanged.
    pub era: u32,
    pub nullifiers: Vec<Digest>,
    pub commitments: Vec<Digest>,
    /// `sum(inputs) - sum(outputs)`.
    pub value_balance: i64,
    /// Hash of the rest of the transaction (fee, recipients of public value, ciphertexts...).
    pub binding: [u8; 32],
}

/// One input note and the secrets to spend it.
#[derive(Clone, Debug)]
pub struct SpendInput {
    pub note: Note,
    pub position: u32,
    pub path: Vec<Digest>,
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
}

pub struct SpendAir {
    statement: SpendStatement,
    sched: Vec<Kind>,
}

impl SpendAir {
    /// `None` unless 0-2 inputs (0 for a pure deposit), 1-2 outputs and distinct nullifiers.
    pub fn new(statement: SpendStatement) -> Option<Self> {
        let (i, o) = (statement.nullifiers.len(), statement.commitments.len());
        if i > 2
            || !(1..=2).contains(&o)
            || statement.value_balance.unsigned_abs() > 4 * MAX_NOTE_VALUE
            || (i == 2 && statement.nullifiers[0] == statement.nullifiers[1])
            || statement.era > MAX_NOTE_ERA
        {
            return None;
        }
        Some(Self {
            sched: schedule(i, o),
            statement,
        })
    }

    fn rows(&self) -> usize {
        CYCLE * self.sched.len()
    }

    fn balance(&self) -> Fp {
        let b = self.statement.value_balance;
        if b >= 0 {
            Fp::new(b as u64)
        } else {
            -Fp::new(b.unsigned_abs())
        }
    }
}

fn konst<E: FieldElement>(v: u64) -> E {
    E::from(Fp::new(v))
}

/// The nullifier domain of index 0 in note-tree era `era`: `NF_DOMAIN + era * 2^32`. The `POS`
/// register adds the in-era index from the path bits. `NF_DOMAIN` itself in era 0.
fn nf_base(era: u32) -> Fp {
    nullifier_domain(global_position(era.min(MAX_NOTE_ERA), 0)).unwrap_or(Fp::new(NF_DOMAIN))
}

/// Appends the era to a statement's public inputs, only when it is not 0: era-0 public inputs
/// (and so era-0 proofs) are byte-identical to those from before eras existed. The encoding stays
/// injective because every statement's other inputs have a length fixed by its leading counts.
fn push_era(v: &mut Vec<u8>, era: u32) {
    if era != 0 {
        v.extend_from_slice(&era.to_le_bytes());
    }
}

impl Air for SpendAir {
    fn id(&self) -> &'static str {
        "xcr-pool-spend-v1"
    }
    fn width(&self) -> usize {
        WIDTH
    }
    fn trace_rows(&self) -> usize {
        self.rows()
    }
    fn constraint_degree(&self) -> usize {
        8
    }
    fn num_constraints(&self) -> usize {
        26
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();
        let len = self.rows().next_power_of_two();
        let mut sel = vec![vec![Fp::ZERO; len]; 11];
        let mut set = |col: usize, row: usize, v: Fp| sel[col - K_AK][row] = v;
        for (c, kind) in self.sched.iter().enumerate() {
            let t = CYCLE * c; // start row of this cycle
            if c > 0 {
                let k = match kind {
                    Kind::Dummy => None,
                    Kind::Out(_) => Some(K_OUT),
                    Kind::Ak(_) => Some(K_AK),
                    Kind::Nkc(_) => Some(K_NKC),
                    Kind::Owner(_) => Some(K_OWNER),
                    Kind::Cm(_) => Some(K_CM),
                    Kind::Path(_, _) => Some(K_PATH),
                    Kind::Nf(_) => Some(K_NF),
                };
                if let Some(k) = k {
                    set(k, t - 1, Fp::ONE);
                }
                if let Kind::Path(_, l) = kind {
                    set(LVL, t - 1, Fp::new(1 << l));
                }
            }
            if matches!(kind, Kind::Ak(_) | Kind::Cm(_)) {
                set(LOAD_CMR, t + CYCLE - 1, Fp::ONE);
            }
            if let Kind::Out(_) = kind {
                for r in t..t + VALUE_BITS {
                    set(RC_WIN, r, Fp::ONE);
                }
                set(RC_END, t + VALUE_BITS, Fp::ONE);
            }
        }
        cols.extend(sel);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let one = E::ONE;
        let f = per[0];
        let round = round_constraints(cur, next, &per[1..13], &per[13..25]);
        let (k_ak, k_nkc, k_owner, k_cm) = (per[K_AK], per[K_NKC], per[K_OWNER], per[K_CM]);
        let (k_path, lvl, k_nf, k_out) = (per[K_PATH], per[LVL], per[K_NF], per[K_OUT]);
        let b = next[BIT];

        // RPO state: rounds inside a permutation, the selected wiring between permutations.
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
            let zero = E::ZERO;
            // A free half is expressed by comparing `n` with itself.
            let ak = if j < CAPACITY_START {
                if j < 4 { zero } else { n }
            } else {
                cap(4, konst(AK_DOMAIN))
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
            let nf = wire(
                cur[CMR + j % 4],
                cur[NK + j % 4],
                0,
                E::from(nf_base(self.statement.era)) + cur[POS],
            );
            let out_note = if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN))
            };
            out[j] = f * round[j]
                + k_ak * ak
                + k_nkc * nkc
                + k_owner * owner
                + k_cm * cm
                + k_path * path
                + k_nf * nf
                + k_out * out_note;
        }
        let mut c = STATE_WIDTH;
        // NK: held, except when a new input starts.
        for j in 0..4 {
            out[c] = (one - k_ak) * (next[NK + j] - cur[NK + j]);
            c += 1;
        }
        // CMR: held, or loaded with the digest just computed.
        let load = per[LOAD_CMR];
        for j in 0..4 {
            out[c] =
                (one - load) * (next[CMR + j] - cur[CMR + j]) + load * (next[CMR + j] - cur[j]);
            c += 1;
        }
        // POS: reset per input, plus 2^level for each right turn on the path.
        out[c] = k_ak * next[POS]
            + k_path * (next[POS] - cur[POS] - b * lvl)
            + (one - k_ak - k_path) * (next[POS] - cur[POS]);
        c += 1;
        // BIT: binary, and constant within a permutation.
        out[c] = cur[BIT] * (cur[BIT] - one);
        c += 1;
        out[c] = f * (next[BIT] - cur[BIT]);
        c += 1;
        // ACC: + each input value, - each output value.
        out[c] = next[ACC] - cur[ACC] - k_cm * next[4] + k_out * next[4];
        c += 1;
        // Range check: RC starts at the output value and sheds one bit per row, ending at 0.
        out[c] = per[RC_WIN] * (cur[RC] - cur[RB] - konst::<E>(2) * next[RC])
            + k_out * (next[RC] - next[4])
            + per[RC_END] * cur[RC];
        c += 1;
        out[c] = cur[RB] * (cur[RB] - one);
        debug_assert_eq!(c + 1, 26);
    }

    fn boundaries(&self) -> Vec<Boundary> {
        let s = &self.statement;
        let mut b = Vec::new();
        let digest_at = |b: &mut Vec<Boundary>, row: usize, d: &Digest| {
            for (column, &value) in d.iter().enumerate() {
                b.push(Boundary { column, row, value });
            }
        };
        for (c, kind) in self.sched.iter().enumerate() {
            let end = CYCLE * c + CYCLE - 1;
            match *kind {
                Kind::Path(_, l) if l == TREE_DEPTH - 1 => digest_at(&mut b, end, &s.root),
                Kind::Nf(i) => digest_at(&mut b, end, &s.nullifiers[i]),
                Kind::Out(o) => digest_at(&mut b, end, &s.commitments[o]),
                _ => {}
            }
        }
        b.push(Boundary {
            column: ACC,
            row: 0,
            value: Fp::ZERO,
        });
        b.push(Boundary {
            column: ACC,
            row: self.rows() - 1,
            value: self.balance(),
        });
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let s = &self.statement;
        let mut v = vec![s.nullifiers.len() as u8, s.commitments.len() as u8];
        v.extend_from_slice(&digest_bytes(&s.root));
        for d in s.nullifiers.iter().chain(&s.commitments) {
            v.extend_from_slice(&digest_bytes(d));
        }
        v.extend_from_slice(&s.value_balance.to_le_bytes());
        v.extend_from_slice(&s.binding);
        push_era(&mut v, s.era);
        v
    }
}

/// Builds the statement and trace for a spend, checking the witness along the way.
pub fn spend_trace(
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
    spend_trace_in_era(0, root, inputs, outputs, binding)
}

/// [`spend_trace`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn spend_trace_in_era(
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
) -> Result<(SpendAir, Vec<Vec<Fp>>), StarkError> {
    let bad = StarkError::InvalidTrace;
    if outputs.iter().any(|o| o.value > MAX_NOTE_VALUE) {
        return Err(bad("output value too large"));
    }
    let mut nullifiers = Vec::new();
    for inp in inputs {
        let owner = owner_of(
            &spend_auth_key(&inp.ask),
            &nullifier_key_commitment(&inp.nk),
        );
        if owner != inp.note.owner || inp.path.len() != TREE_DEPTH {
            return Err(bad("input keys don't own the note"));
        }
        if era > MAX_NOTE_ERA {
            return Err(bad("note era out of range"));
        }
        nullifiers.push(nullifier_in_era(
            &inp.note.commitment(),
            &inp.nk,
            era,
            inp.position,
        ));
    }
    let sum = |v: &mut dyn Iterator<Item = u64>| v.map(i128::from).sum::<i128>();
    let balance =
        sum(&mut inputs.iter().map(|i| i.note.value)) - sum(&mut outputs.iter().map(|o| o.value));
    let statement = SpendStatement {
        root,
        era,
        nullifiers,
        commitments: outputs.iter().map(Note::commitment).collect(),
        value_balance: i64::try_from(balance).map_err(|_| bad("balance out of range"))?,
        binding,
    };
    let air = SpendAir::new(statement).ok_or(bad("unsupported shape or repeated nullifier"))?;
    Ok(build_trace(air, inputs, outputs, &mut |_, _, _| {}))
}

/// The trace for `air` from a witness, without checking it (the circuit does that).
/// `tamper` sees each permutation's input state and registers before they are written
/// (a no-op for honest proofs; soundness tests use it to play a cheating prover).
type Tamper<'a> = dyn FnMut(Kind, &mut [Fp; STATE_WIDTH], &mut Registers) + 'a;

/// The registers a permutation starts with (tamperable in soundness tests).
struct Registers {
    nk: [Fp; 4],
    cmr: [Fp; 4],
    pos: Fp,
    acc: Fp,
}

fn build_trace(
    air: SpendAir,
    inputs: &[SpendInput],
    outputs: &[Note],
    tamper: &mut Tamper<'_>,
) -> (SpendAir, Vec<Vec<Fp>>) {
    let rows = air.rows();
    let era = air.statement.era;
    let mut t = vec![vec![Fp::ZERO; rows]; WIDTH];

    let (mut nk, mut cmr, mut pos, mut acc) = ([Fp::ZERO; 4], [Fp::ZERO; 4], Fp::ZERO, Fp::ZERO);
    let mut prev = [Fp::ZERO; STATE_WIDTH];
    for (c, kind) in air.sched.iter().enumerate() {
        let digest = rpo::digest_of(&prev);
        let mut s = [Fp::ZERO; STATE_WIDTH];
        let mut bit = Fp::ZERO;
        let mut set = |l: &[Fp], r: &[Fp], len: u64, domain: Fp| {
            s[..4].copy_from_slice(l);
            s[4..8].copy_from_slice(r);
            s[CAPACITY_START] = Fp::new(len);
            s[CAPACITY_START + 1] = domain;
        };
        match *kind {
            Kind::Dummy => {}
            Kind::Out(o) => {
                let n = &outputs[o];
                set(
                    &n.owner,
                    &[Fp::new(n.value), n.r[0], n.r[1], n.r[2]],
                    0,
                    Fp::new(CM_DOMAIN),
                );
                acc -= Fp::new(n.value);
            }
            Kind::Ak(i) => {
                nk = inputs[i].nk;
                pos = Fp::ZERO;
                set(&inputs[i].ask, &[Fp::ZERO; 4], 4, Fp::new(AK_DOMAIN));
            }
            Kind::Nkc(_) => set(&nk, &[Fp::ZERO; 4], 4, Fp::new(NKC_DOMAIN)),
            Kind::Owner(_) => set(&cmr, &digest, 0, Fp::new(OWNER_DOMAIN)),
            Kind::Cm(i) => {
                let n = &inputs[i].note;
                set(
                    &digest,
                    &[Fp::new(n.value), n.r[0], n.r[1], n.r[2]],
                    0,
                    Fp::new(CM_DOMAIN),
                );
                acc += Fp::new(n.value);
            }
            Kind::Path(i, l) => {
                let sib = inputs[i].path[l];
                if (inputs[i].position >> l) & 1 == 1 {
                    bit = Fp::ONE;
                    pos += Fp::new(1 << l);
                    set(&sib, &digest, 0, Fp::ZERO);
                } else {
                    set(&digest, &sib, 0, Fp::ZERO);
                }
            }
            Kind::Nf(_) => set(&cmr, &nk, 0, nf_base(era) + pos),
        }
        let mut regs = Registers { nk, cmr, pos, acc };
        tamper(*kind, &mut s, &mut regs);
        (nk, cmr, pos, acc) = (regs.nk, regs.cmr, regs.pos, regs.acc);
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
            t[ACC][row] = acc;
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut s, r);
            }
        }
        if matches!(kind, Kind::Ak(_) | Kind::Cm(_)) {
            cmr = rpo::digest_of(&s);
        }
        if let Kind::Out(o) = *kind {
            let v = outputs[o].value;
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
    (air, t)
}

/// Proves a spend. `seed` must be fresh secret randomness.
pub fn prove_spend(
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof), StarkError> {
    prove_spend_in_era(0, root, inputs, outputs, binding, seed)
}

/// [`prove_spend`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn prove_spend_in_era(
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[Note],
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(SpendStatement, StarkProof), StarkError> {
    let (air, trace) = spend_trace_in_era(era, root, inputs, outputs, binding)?;
    let proof = crate::prove(&air, &trace, &StarkParams::DEFAULT, seed)?;
    Ok((air.statement, proof))
}

/// Verifies a spend proof against its public statement.
pub fn verify_spend(statement: &SpendStatement, proof: &StarkProof) -> Result<(), VerifyError> {
    let air = SpendAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    crate::verify(&air, proof, &StarkParams::DEFAULT)
}

// =============================================================================================
// Branch B: Estate / Legacy Sweep Circuit (`LegacySweepAir`)
// =============================================================================================

/// Public statement for a **Branch-B (`LegacySweepAir`)** shielded estate sweep.
///
/// Proves without `ask` that:
/// 1. The executor knows `lsk` such that `H_LK(lsk) == lk`.
/// 2. The executor knows `(ak, nk)` such that `H_OWNER(ak, H_NKC(nk)) == owner`.
/// 3. Each input note belongs to `owner`, sits in `root`, and produces `nullifiers[i]`.
/// 4. Every output dummy note has **exact value `0`**, forcing `100%` of `sum(inputs) - fee` out
///    into `value_balance` where consensus routes it strictly through `account`'s finalized
///    `LegacySplitPolicy` basis-point splitter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySweepStatement {
    pub root: Digest,
    /// The note-tree era `root` belongs to (as in [`SpendStatement::era`]).
    pub era: u32,
    pub owner: Digest,
    pub lk: Digest,
    pub nullifiers: Vec<Digest>,
    pub commitments: Vec<Digest>,
    pub value_balance: i64,
    pub binding: [u8; 32],
}

/// Witness for one input note in a Branch-B [`LegacySweepAir`] proof (requires no `ask`).
#[derive(Clone, Debug)]
pub struct LegacySweepInput {
    pub note: Note,
    pub position: u32,
    pub path: Vec<Digest>,
    pub ak: Digest,
    pub nk: [Fp; 4],
    pub lsk: [Fp; 4],
}

pub struct LegacySweepAir {
    statement: LegacySweepStatement,
    sched: Vec<Kind>,
}

impl LegacySweepAir {
    pub fn new(statement: LegacySweepStatement) -> Option<Self> {
        let (i, o) = (statement.nullifiers.len(), statement.commitments.len());
        if !(1..=2).contains(&i)
            || o != 1
            || statement.value_balance <= 0
            || (statement.value_balance as u64) > 2 * MAX_NOTE_VALUE
            || (i == 2 && statement.nullifiers[0] == statement.nullifiers[1])
            || statement.era > MAX_NOTE_ERA
        {
            return None;
        }
        Some(Self {
            sched: schedule(i, o),
            statement,
        })
    }

    fn rows(&self) -> usize {
        CYCLE * self.sched.len()
    }
}

impl Air for LegacySweepAir {
    fn id(&self) -> &'static str {
        "xcr-pool-legacy-sweep-v1"
    }
    fn width(&self) -> usize {
        WIDTH
    }
    fn trace_rows(&self) -> usize {
        self.rows()
    }
    fn constraint_degree(&self) -> usize {
        8
    }
    fn num_constraints(&self) -> usize {
        26
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();
        let len = self.rows().next_power_of_two();
        let mut sel = vec![vec![Fp::ZERO; len]; 11];
        let mut set = |col: usize, row: usize, v: Fp| sel[col - K_AK][row] = v;
        for (c, kind) in self.sched.iter().enumerate() {
            let t = CYCLE * c;
            if c > 0 {
                let k = match kind {
                    Kind::Dummy => None,
                    Kind::Out(_) => Some(K_OUT),
                    Kind::Ak(_) => Some(K_AK),
                    Kind::Nkc(_) => Some(K_NKC),
                    Kind::Owner(_) => Some(K_OWNER),
                    Kind::Cm(_) => Some(K_CM),
                    Kind::Path(_, _) => Some(K_PATH),
                    Kind::Nf(_) => Some(K_NF),
                };
                if let Some(k) = k {
                    set(k, t - 1, Fp::ONE);
                }
                if let Kind::Path(_, l) = kind {
                    set(LVL, t - 1, Fp::new(1 << l));
                }
            }
            if matches!(kind, Kind::Cm(_)) {
                set(LOAD_CMR, t + CYCLE - 1, Fp::ONE);
            }
            if let Kind::Out(_) = kind {
                for r in t..t + VALUE_BITS {
                    set(RC_WIN, r, Fp::ONE);
                }
                set(RC_END, t + VALUE_BITS, Fp::ONE);
            }
        }
        cols.extend(sel);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        let one = E::ONE;
        let f = per[0];
        let round = round_constraints(cur, next, &per[1..13], &per[13..25]);
        let (k_lk, k_nkc, k_owner, k_cm) = (per[K_AK], per[K_NKC], per[K_OWNER], per[K_CM]);
        let (k_path, lvl, k_nf, k_out) = (per[K_PATH], per[LVL], per[K_NF], per[K_OUT]);
        let b = next[BIT];

        for j in 0..STATE_WIDTH {
            let n = next[j];
            let cap = |len: u64, domain: E| -> E {
                match j - CAPACITY_START {
                    0 => n - konst::<E>(len),
                    1 => n - domain,
                    _ => n,
                }
            };
            let zero = E::ZERO;
            let lk_step = if j < CAPACITY_START {
                if j < 4 { zero } else { n }
            } else {
                cap(4, konst(LK_DOMAIN))
            };
            let nkc = if j < 4 {
                n - cur[NK + j]
            } else if j < CAPACITY_START {
                n
            } else {
                cap(4, konst(NKC_DOMAIN))
            };
            // `left` (`ak`) is witnessed freely and locked by the `Kind::Owner` output boundary;
            // `right` is wired to `cur[0..4]` (`H_NKC(NK)`).
            let owner = if j < 4 {
                zero
            } else if j < CAPACITY_START {
                n - cur[j % 4]
            } else {
                cap(0, konst(OWNER_DOMAIN))
            };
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
            let nf = if j < 4 {
                n - cur[CMR + j % 4]
            } else if j < CAPACITY_START {
                n - cur[NK + j % 4]
            } else {
                cap(0, E::from(nf_base(self.statement.era)) + cur[POS])
            };
            let out_note = if j < CAPACITY_START {
                zero
            } else {
                cap(0, konst(CM_DOMAIN))
            };
            out[j] = f * round[j]
                + k_lk * lk_step
                + k_nkc * nkc
                + k_owner * owner
                + k_cm * cm
                + k_path * path
                + k_nf * nf
                + k_out * out_note;
        }
        let mut c = STATE_WIDTH;
        for j in 0..4 {
            out[c] = (one - k_lk) * (next[NK + j] - cur[NK + j]);
            c += 1;
        }
        let load = per[LOAD_CMR];
        for j in 0..4 {
            out[c] =
                (one - load) * (next[CMR + j] - cur[CMR + j]) + load * (next[CMR + j] - cur[j]);
            c += 1;
        }
        out[c] = k_lk * next[POS]
            + k_path * (next[POS] - cur[POS] - b * lvl)
            + (one - k_lk - k_path) * (next[POS] - cur[POS]);
        c += 1;
        out[c] = cur[BIT] * (cur[BIT] - one);
        c += 1;
        out[c] = f * (next[BIT] - cur[BIT]);
        c += 1;
        out[c] = next[ACC] - cur[ACC] - k_cm * next[4] + k_out * next[4];
        c += 1;
        out[c] = per[RC_WIN] * (cur[RC] - cur[RB] - konst::<E>(2) * next[RC])
            + k_out * (next[RC] - next[4])
            + per[RC_END] * cur[RC];
        c += 1;
        out[c] = cur[RB] * (cur[RB] - one);
        debug_assert_eq!(c + 1, 26);
    }

    fn boundaries(&self) -> Vec<Boundary> {
        let s = &self.statement;
        let mut b = Vec::new();
        let digest_at = |b: &mut Vec<Boundary>, row: usize, d: &Digest| {
            for (column, &value) in d.iter().enumerate() {
                b.push(Boundary { column, row, value });
            }
        };
        for (c, kind) in self.sched.iter().enumerate() {
            let start = CYCLE * c;
            let end = start + CYCLE - 1;
            match *kind {
                Kind::Ak(_) => digest_at(&mut b, end, &s.lk),
                Kind::Owner(_) => digest_at(&mut b, end, &s.owner),
                Kind::Path(_, l) if l == TREE_DEPTH - 1 => digest_at(&mut b, end, &s.root),
                Kind::Nf(i) => digest_at(&mut b, end, &s.nullifiers[i]),
                Kind::Out(o) => {
                    // Enforce `output.value == 0` so 100% of value exits to the LegacySplitPolicy!
                    b.push(Boundary {
                        column: RC,
                        row: start,
                        value: Fp::ZERO,
                    });
                    digest_at(&mut b, end, &s.commitments[o]);
                }
                _ => {}
            }
        }
        b.push(Boundary {
            column: ACC,
            row: 0,
            value: Fp::ZERO,
        });
        b.push(Boundary {
            column: ACC,
            row: self.rows() - 1,
            value: Fp::new(s.value_balance as u64),
        });
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        let s = &self.statement;
        let mut v = vec![s.nullifiers.len() as u8, s.commitments.len() as u8];
        v.extend_from_slice(&digest_bytes(&s.root));
        v.extend_from_slice(&digest_bytes(&s.owner));
        v.extend_from_slice(&digest_bytes(&s.lk));
        for d in s.nullifiers.iter().chain(&s.commitments) {
            v.extend_from_slice(&digest_bytes(d));
        }
        v.extend_from_slice(&s.value_balance.to_le_bytes());
        v.extend_from_slice(&s.binding);
        push_era(&mut v, s.era);
        v
    }
}

/// Proves a Branch-B legacy estate sweep (`zero_output` must have `value == 0`).
pub fn prove_legacy_sweep(
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(LegacySweepStatement, StarkProof), StarkError> {
    prove_legacy_sweep_in_era(0, root, inputs, zero_output, binding, seed)
}

/// [`prove_legacy_sweep`] for inputs in note-tree era `era` (`root` is a root of that era).
pub fn prove_legacy_sweep_in_era(
    era: u32,
    root: Digest,
    inputs: &[LegacySweepInput],
    zero_output: &Note,
    binding: [u8; 32],
    seed: [u8; 32],
) -> Result<(LegacySweepStatement, StarkProof), StarkError> {
    let bad = StarkError::InvalidTrace;
    if era > MAX_NOTE_ERA {
        return Err(bad("note era out of range"));
    }
    if inputs.is_empty() || inputs.len() > 2 {
        return Err(bad("legacy sweep requires 1 or 2 input notes"));
    }
    if zero_output.value != 0 {
        return Err(bad("legacy sweep dummy output note must have value 0"));
    }
    let owner = inputs[0].note.owner;
    let lk = legacy_auth_key(&inputs[0].lsk);
    let mut nullifiers = Vec::with_capacity(inputs.len());
    let mut total_in: u64 = 0;
    for inp in inputs {
        let computed_owner = owner_of(&inp.ak, &nullifier_key_commitment(&inp.nk));
        if computed_owner != owner
            || inp.note.owner != owner
            || legacy_auth_key(&inp.lsk) != lk
            || inp.path.len() != TREE_DEPTH
        {
            return Err(bad("legacy sweep keys do not match note owner"));
        }
        total_in = total_in
            .checked_add(inp.note.value)
            .ok_or(bad("legacy sweep input sum overflow"))?;
        nullifiers.push(nullifier_in_era(
            &inp.note.commitment(),
            &inp.nk,
            era,
            inp.position,
        ));
    }
    let statement = LegacySweepStatement {
        root,
        era,
        owner,
        lk,
        nullifiers,
        commitments: vec![zero_output.commitment()],
        value_balance: i64::try_from(total_in)
            .map_err(|_| bad("legacy sweep balance out of range"))?,
        binding,
    };
    let air = LegacySweepAir::new(statement).ok_or(bad("invalid legacy sweep statement"))?;
    let rows = air.rows();
    let era = air.statement.era;
    let mut t = vec![vec![Fp::ZERO; rows]; WIDTH];
    let (mut nk, mut cmr, mut pos, mut acc) = ([Fp::ZERO; 4], [Fp::ZERO; 4], Fp::ZERO, Fp::ZERO);
    let mut prev = [Fp::ZERO; STATE_WIDTH];

    for (c, kind) in air.sched.iter().enumerate() {
        let digest = rpo::digest_of(&prev);
        let mut s = [Fp::ZERO; STATE_WIDTH];
        let mut bit = Fp::ZERO;
        let mut set = |l: &[Fp], r: &[Fp], len: u64, domain: Fp| {
            s[..4].copy_from_slice(l);
            s[4..8].copy_from_slice(r);
            s[CAPACITY_START] = Fp::new(len);
            s[CAPACITY_START + 1] = domain;
        };
        match *kind {
            Kind::Dummy => {}
            Kind::Out(_) => {
                set(
                    &zero_output.owner,
                    &[
                        Fp::ZERO,
                        zero_output.r[0],
                        zero_output.r[1],
                        zero_output.r[2],
                    ],
                    0,
                    Fp::new(CM_DOMAIN),
                );
            }
            Kind::Ak(i) => {
                nk = inputs[i].nk;
                pos = Fp::ZERO;
                set(&inputs[i].lsk, &[Fp::ZERO; 4], 4, Fp::new(LK_DOMAIN));
            }
            Kind::Nkc(_) => set(&nk, &[Fp::ZERO; 4], 4, Fp::new(NKC_DOMAIN)),
            Kind::Owner(i) => set(&inputs[i].ak, &digest, 0, Fp::new(OWNER_DOMAIN)),
            Kind::Cm(i) => {
                let n = &inputs[i].note;
                set(
                    &digest,
                    &[Fp::new(n.value), n.r[0], n.r[1], n.r[2]],
                    0,
                    Fp::new(CM_DOMAIN),
                );
                acc += Fp::new(n.value);
            }
            Kind::Path(i, l) => {
                let sib = inputs[i].path[l];
                if (inputs[i].position >> l) & 1 == 1 {
                    bit = Fp::ONE;
                    pos += Fp::new(1 << l);
                    set(&sib, &digest, 0, Fp::ZERO);
                } else {
                    set(&digest, &sib, 0, Fp::ZERO);
                }
            }
            Kind::Nf(_) => set(&cmr, &nk, 0, nf_base(era) + pos),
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
            t[ACC][row] = acc;
            if r < NUM_ROUNDS {
                rpo::apply_round(&mut s, r);
            }
        }
        if matches!(kind, Kind::Cm(_)) {
            cmr = rpo::digest_of(&s);
        }
        prev = s;
    }
    let proof = crate::prove(&air, &t, &StarkParams::DEFAULT, seed)?;
    Ok((air.statement, proof))
}

/// Verifies a Branch-B legacy sweep STARK proof against its public statement.
pub fn verify_legacy_sweep(
    statement: &LegacySweepStatement,
    proof: &StarkProof,
) -> Result<(), VerifyError> {
    let air = LegacySweepAir::new(statement.clone()).ok_or(VerifyError::BadStatement)?;
    crate::verify(&air, proof, &StarkParams::DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// XCR-21: every shape of spend and legacy-sweep proof the pool accepts has at least 100
    /// bits of *proven* soundness under the consensus parameters.
    #[test]
    fn every_pool_statement_shape_has_100_proven_bits() {
        let d = |t: u64| [Fp::new(t), Fp::ZERO, Fp::ZERO, Fp::ZERO];
        for (i, o) in [(0, 1), (0, 2), (1, 1), (1, 2), (2, 1), (2, 2)] {
            let air = SpendAir::new(SpendStatement {
                root: d(1),
                era: 0,
                nullifiers: (0..i).map(|k| d(10 + k as u64)).collect(),
                commitments: (0..o).map(|k| d(20 + k as u64)).collect(),
                value_balance: 0,
                binding: [0; 32],
            })
            .unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "spend {i}x{o}: {r:?}");
        }
        for i in 1..=2 {
            let air = LegacySweepAir::new(LegacySweepStatement {
                root: d(1),
                era: 0,
                owner: d(2),
                lk: d(3),
                nullifiers: (0..i).map(|k| d(10 + k as u64)).collect(),
                commitments: vec![d(20)],
                value_balance: 1,
                binding: [0; 32],
            })
            .unwrap();
            let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
            assert!(r.proven_bits >= 100.0, "legacy sweep {i}: {r:?}");
        }
    }

    #[test]
    fn schedules_leave_room_for_every_range_check() {
        for (i, o) in [(0, 1), (0, 2), (1, 1), (1, 2), (2, 1), (2, 2)] {
            let s = schedule(i, o);
            let last_out = s.iter().rposition(|k| matches!(k, Kind::Out(_))).unwrap();
            assert!(CYCLE * s.len() >= CYCLE * last_out + VALUE_BITS + 2);
            // Range windows never overlap another output.
            let outs: Vec<usize> = s
                .iter()
                .enumerate()
                .filter(|(_, k)| matches!(k, Kind::Out(_)))
                .map(|(c, _)| c)
                .collect();
            assert!(
                outs.windows(2)
                    .all(|w| CYCLE * (w[1] - w[0]) > VALUE_BITS + 1)
            );
        }
    }
}

/// A cheating prover's view: build and prove any statement from any witness, skipping every
/// check `spend_trace` makes. Only the circuit stands in the way.
#[cfg(test)]
mod cheating {
    use super::*;
    use crate::pool::{NoteTree, SpendingKey, nullifier};

    fn note(owner: Digest, value: u64, tag: u64) -> Note {
        Note {
            owner,
            value,
            r: [Fp::new(tag), Fp::new(tag + 1), Fp::new(tag + 2)],
            memo: Vec::new(),
        }
    }

    struct World {
        tree: NoteTree,
        alice: SpendingKey,
        input: SpendInput,
    }

    fn world() -> World {
        let alice = SpendingKey::from_seed(&[0xA1; 32]);
        let mut tree = NoteTree::new();
        tree.append([Fp::new(77); 4]);
        let n = note(alice.owner(), 100, 10);
        let position = tree.append(n.commitment());
        tree.append([Fp::new(78); 4]);
        let input = SpendInput {
            note: n,
            position,
            path: tree.path(position).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
        };
        World { tree, alice, input }
    }

    fn try_prove(
        statement: SpendStatement,
        inputs: &[SpendInput],
        outputs: &[Note],
    ) -> Result<StarkProof, StarkError> {
        let air = SpendAir::new(statement).expect("well-formed statement");
        let (air, trace) = build_trace(air, inputs, outputs, &mut |_, _, _| {});
        crate::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32])
    }

    fn try_tampered(
        statement: SpendStatement,
        inputs: &[SpendInput],
        outputs: &[Note],
        tamper: &mut Tamper<'_>,
    ) -> Result<StarkProof, StarkError> {
        let air = SpendAir::new(statement).expect("well-formed statement");
        let (air, trace) = build_trace(air, inputs, outputs, tamper);
        crate::prove(&air, &trace, &StarkParams::DEFAULT, [3; 32])
    }

    fn honest_statement(w: &World, outputs: &[Note], value_balance: i64) -> SpendStatement {
        SpendStatement {
            root: w.tree.root(),
            era: 0,
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position,
            )],
            commitments: outputs.iter().map(Note::commitment).collect(),
            value_balance,
            binding: [0; 32],
        }
    }

    #[test]
    fn the_honest_baseline_proves() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = honest_statement(&w, &outs, 10);
        let proof = try_prove(st.clone(), std::slice::from_ref(&w.input), &outs).unwrap();
        assert_eq!(verify_spend(&st, &proof), Ok(()));
    }

    #[test]
    fn creating_value_is_impossible() {
        let w = world();
        // 100 in, 150 out, claiming a zero balance.
        let outs = [note(w.alice.owner(), 150, 50)];
        let st = honest_statement(&w, &outs, 0);
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }

    #[test]
    fn faking_the_running_balance_is_refused() {
        // 100 in, 150 out, claiming zero: the cheater resets the accumulator before the end.
        // Stopped by the ACC constraint.
        let w = world();
        let outs = [note(w.alice.owner(), 150, 50)];
        let st = honest_statement(&w, &outs, 0);
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Nf(0) {
                    regs.acc = Fp::ZERO;
                }
            },
        ));
    }

    #[test]
    fn an_out_of_range_output_is_impossible() {
        let w = world();
        // Wrapping around the field: an output worth 2^60 + 100 "balanced" against 100 in
        // and a huge deposit claim would mint value if values weren't range checked.
        for value in [1u64 << VALUE_BITS, u64::MAX >> 1] {
            let outs = [note(w.alice.owner(), value, 50)];
            let balance = 100 - i128::from(value);
            let st = SpendStatement {
                value_balance: balance.clamp(-(4 * MAX_NOTE_VALUE as i128), 0) as i64,
                ..honest_statement(&w, &outs, 0)
            };
            assert_eq!(
                try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }
    }

    #[test]
    fn someone_elses_note_cannot_be_spent() {
        let w = world();
        let mallory = SpendingKey::from_seed(&[0xBB; 32]);
        let outs = [note(mallory.owner(), 90, 50)];
        // Mallory knows the note's contents and position (say, from a viewing key) but not
        // Alice's spend secret.
        for (ask, nk) in [
            (mallory.ask, w.alice.nk),
            (w.alice.ask, mallory.nk),
            (mallory.ask, mallory.nk),
        ] {
            let input = SpendInput {
                ask,
                nk,
                ..w.input.clone()
            };
            let st = SpendStatement {
                nullifiers: vec![nullifier(&w.input.note.commitment(), &nk, w.input.position)],
                ..honest_statement(&w, &outs, 10)
            };
            assert_eq!(
                try_prove(st, &[input], &outs).unwrap_err(),
                StarkError::ConstraintsNotSatisfied
            );
        }
    }

    #[test]
    fn a_note_outside_the_tree_or_a_wrong_nullifier_is_impossible() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        // A note that was never added to the tree.
        let fake = note(w.alice.owner(), 1_000_000, 99);
        let input = SpendInput {
            note: fake.clone(),
            ..w.input.clone()
        };
        let st = SpendStatement {
            nullifiers: vec![nullifier(&fake.commitment(), &w.alice.nk, w.input.position)],
            ..honest_statement(&w, &outs, 1_000_000 - 90)
        };
        assert_eq!(
            try_prove(st, &[input], &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
        // The real note with a nullifier for another position (a second spend of the same note).
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position + 1,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
        // A forged path position (claiming another leaf's place) breaks the root.
        let input = SpendInput {
            position: w.input.position + 1,
            ..w.input.clone()
        };
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &w.alice.nk,
                w.input.position + 1,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        assert_eq!(
            try_prove(st, &[input], &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }

    #[test]
    fn an_output_commitment_must_match_its_contents() {
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let mut st = honest_statement(&w, &outs, 10);
        st.commitments[0][0] += Fp::ONE;
        assert_eq!(
            try_prove(st, std::slice::from_ref(&w.input), &outs).unwrap_err(),
            StarkError::ConstraintsNotSatisfied
        );
    }
    // Each test below is a real attack aimed at one constraint: it builds a trace that is
    // consistent everywhere except that constraint, so removing the constraint lets it prove.

    fn refused(r: Result<StarkProof, StarkError>) {
        assert_eq!(r.unwrap_err(), StarkError::ConstraintsNotSatisfied);
    }

    #[test]
    fn double_spend_with_a_second_nullifier_key_is_refused() {
        // Alice spends her note again under a made-up nk, wiring her real H(nk) into the owner
        // so the commitment and root still match. Stopped by the owner wiring.
        let w = world();
        let fake_nk = [Fp::new(5); 4];
        let real_nkc = nullifier_key_commitment(&w.alice.nk);
        let input = SpendInput {
            nk: fake_nk,
            ..w.input.clone()
        };
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &fake_nk,
                w.input.position,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(st, &[input], &outs, &mut |k, s, _| {
            if k == Kind::Owner(0) {
                s[4..8].copy_from_slice(&real_nkc);
            }
        }));
    }

    #[test]
    fn an_arbitrary_nullifier_is_refused() {
        // Stopped by the nullifier wiring (right half must be NK).
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let junk = [Fp::new(9); 4];
        let st = SpendStatement {
            nullifiers: vec![rpo::merge_in_domain(
                &w.input.note.commitment(),
                &junk,
                Fp::new(NF_DOMAIN + u64::from(w.input.position)),
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, s, _| {
                if k == Kind::Nf(0) {
                    s[4..8].copy_from_slice(&junk);
                }
            },
        ));
    }

    #[test]
    fn switching_nullifier_key_mid_spend_is_refused() {
        // nk is right for the owner check, then swapped before the nullifier. Stopped by the
        // NK register hold.
        let w = world();
        let fake = [Fp::new(6); 4];
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(
                &w.input.note.commitment(),
                &fake,
                w.input.position,
            )],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Cm(0) {
                    regs.nk = fake;
                }
            },
        ));
    }

    #[test]
    fn switching_the_commitment_before_the_nullifier_is_refused() {
        // Stopped by the CMR register hold.
        let w = world();
        let other = [Fp::new(4); 4];
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(&other, &w.alice.nk, w.input.position)],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Path(0, 1) {
                    regs.cmr = other;
                }
            },
        ));
    }

    #[test]
    fn a_fake_position_in_the_nullifier_is_refused() {
        // Stopped by the POS register (only path bits may change it).
        let w = world();
        let outs = [note(w.alice.owner(), 90, 50)];
        let fake_pos = w.input.position + (1 << 20);
        let st = SpendStatement {
            nullifiers: vec![nullifier(&w.input.note.commitment(), &w.alice.nk, fake_pos)],
            ..honest_statement(&w, &outs, 10)
        };
        refused(try_tampered(
            st,
            std::slice::from_ref(&w.input),
            &outs,
            &mut |k, _, regs| {
                if k == Kind::Path(0, 5) {
                    regs.pos += Fp::new(1 << 20);
                }
            },
        ));
    }

    #[test]
    fn spending_a_fake_note_with_another_leafs_path_is_refused() {
        // A million-credit note that was never added, proven with leaf 0's real path. Stopped
        // by the path wiring (the path must start from the note's own commitment).
        let w = world();
        let fake = note(w.alice.owner(), 1_000_000, 99);
        let leaf0 = [Fp::new(77); 4];
        let input = SpendInput {
            note: fake.clone(),
            position: 0,
            path: w.tree.path(0).unwrap(),
            ..w.input.clone()
        };
        let outs = [note(w.alice.owner(), 90, 50)];
        let st = SpendStatement {
            nullifiers: vec![nullifier(&fake.commitment(), &w.alice.nk, 0)],
            ..honest_statement(&w, &outs, 1_000_000 - 90)
        };
        refused(try_tampered(st, &[input], &outs, &mut |k, s, _| {
            if k == Kind::Path(0, 0) {
                s[..4].copy_from_slice(&leaf0);
            }
        }));
    }
}
