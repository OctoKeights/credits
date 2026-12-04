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

//! The proof object and its byte encoding.

use xcr_types::Hash32;

use crate::field::{FieldElement, Fp, Fp3};

/// The leaves of one Merkle tree opened at the queried positions (distinct leaf indices in
/// increasing order, which the verifier re-derives from the transcript), and one batched
/// Merkle proof for all of them.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Opening<E> {
    /// Every opened leaf's values, concatenated.
    pub values: Vec<E>,
    pub proof: Vec<Hash32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkProof {
    pub trace_root: Hash32,
    pub composition_root: Hash32,
    /// Trace columns at the out-of-domain point `z`, and at `z g`.
    pub ood_trace: Vec<Fp3>,
    pub ood_trace_next: Vec<Fp3>,
    /// Composition chunks at `z`.
    pub ood_composition: Vec<Fp3>,
    pub fri_roots: Vec<Hash32>,
    /// Coefficients of the last FRI layer.
    pub fri_remainder: Vec<Fp3>,
    pub pow_nonce: u64,
    /// Trace rows at each queried position `p` and its partner `p + lde / 2`.
    pub trace: Opening<Fp>,
    /// Composition chunks and the FRI mask, at the same positions.
    pub composition: Opening<Fp3>,
    /// One opening per committed FRI layer (whole cosets).
    pub fri: Vec<Opening<Fp3>>,
}

/// Largest proof the decoder accepts.
pub const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;

struct Writer(Vec<u8>);

impl Writer {
    fn hash(&mut self, h: &Hash32) {
        self.0.extend_from_slice(h.as_bytes());
    }
    fn hashes(&mut self, hs: &[Hash32]) {
        self.0.extend_from_slice(&(hs.len() as u32).to_le_bytes());
        hs.iter().for_each(|h| self.hash(h));
    }
    fn elems<E: FieldElement>(&mut self, es: &[E]) {
        self.0.extend_from_slice(&(es.len() as u32).to_le_bytes());
        es.iter().for_each(|e| e.write_bytes(&mut self.0));
    }
    fn opening<E: FieldElement>(&mut self, o: &Opening<E>) {
        self.elems(&o.values);
        self.hashes(&o.proof);
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.bytes.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }
    fn u32(&mut self) -> Option<usize> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn hash(&mut self) -> Option<Hash32> {
        Some(Hash32(self.take(32)?.try_into().ok()?))
    }
    fn hashes(&mut self) -> Option<Vec<Hash32>> {
        let n = self.u32()?;
        let raw = self.take(n.checked_mul(32)?)?;
        Some(raw.as_chunks::<32>().0.iter().map(|c| Hash32(*c)).collect())
    }
    fn elems<E: FieldElement>(&mut self) -> Option<Vec<E>> {
        let n = self.u32()?;
        let raw = self.take(n.checked_mul(E::BYTES)?)?;
        raw.chunks_exact(E::BYTES).map(E::read_bytes).collect()
    }
    fn opening<E: FieldElement>(&mut self) -> Option<Opening<E>> {
        Some(Opening {
            values: self.elems()?,
            proof: self.hashes()?,
        })
    }
}

impl StarkProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.hash(&self.trace_root);
        w.hash(&self.composition_root);
        w.elems(&self.ood_trace);
        w.elems(&self.ood_trace_next);
        w.elems(&self.ood_composition);
        w.hashes(&self.fri_roots);
        w.elems(&self.fri_remainder);
        w.0.extend_from_slice(&self.pow_nonce.to_le_bytes());
        w.opening(&self.trace);
        w.opening(&self.composition);
        w.0.push(self.fri.len() as u8);
        self.fri.iter().for_each(|o| w.opening(o));
        w.0
    }

    /// Parses a proof. Field elements must be canonical; shapes are checked by the verifier.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PROOF_BYTES {
            return None;
        }
        let mut r = Reader { bytes, pos: 0 };
        let trace_root = r.hash()?;
        let composition_root = r.hash()?;
        let ood_trace = r.elems()?;
        let ood_trace_next = r.elems()?;
        let ood_composition = r.elems()?;
        let fri_roots = r.hashes()?;
        let fri_remainder = r.elems()?;
        let pow_nonce = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
        let trace = r.opening()?;
        let composition = r.opening()?;
        let layers = r.take(1)?[0];
        let fri = (0..layers)
            .map(|_| r.opening())
            .collect::<Option<Vec<_>>>()?;
        (r.pos == bytes.len()).then_some(Self {
            trace_root,
            composition_root,
            ood_trace,
            ood_trace_next,
            ood_composition,
            fri_roots,
            fri_remainder,
            pow_nonce,
            trace,
            composition,
            fri,
        })
    }
}

pub(crate) fn row_bytes<E: FieldElement>(lo: &[E], hi: &[E]) -> Vec<u8> {
    let mut out = Vec::with_capacity((lo.len() + hi.len()) * E::BYTES);
    lo.iter().chain(hi).for_each(|e| e.write_bytes(&mut out));
    out
}

/// Query positions per tree: the layer-0 positions, then each committed FRI layer's leaf
/// indices (given each layer's leaf count), as sorted distinct lists. Prover and verifier
/// both derive them from the transcript's query positions.
pub(crate) fn query_leaves(positions: &[usize], layer_leaves: &[usize]) -> Vec<Vec<usize>> {
    let dedup = |v: &[usize]| {
        let mut s = v.to_vec();
        s.sort_unstable();
        s.dedup();
        s
    };
    let mut out = vec![dedup(positions)];
    let mut pos = positions.to_vec();
    for &leaves in layer_leaves {
        pos.iter_mut().for_each(|p| *p %= leaves);
        out.push(dedup(&pos));
    }
    out
}
