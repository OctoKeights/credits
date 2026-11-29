//! The proof object and its byte encoding.

use xcr_types::Hash32;

use crate::field::{FieldElement, Fp, Fp3};

/// One FRI layer's opening at a query: the folding pair and its Merkle path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriOpening {
    pub pair: [Fp3; 2],
    pub path: Vec<Hash32>,
}

/// Everything opened for one query position `p` (and its partner `p + lde / 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryOpening {
    /// Trace row at `p`, then at `p + lde / 2`.
    pub trace: Vec<Fp>,
    pub trace_path: Vec<Hash32>,
    /// Composition chunks and the FRI mask at `p`, then at `p + lde / 2`.
    pub composition: Vec<Fp3>,
    pub composition_path: Vec<Hash32>,
    pub fri: Vec<FriOpening>,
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
    pub queries: Vec<QueryOpening>,
}

/// Largest proof the decoder accepts.
pub const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;

struct Writer(Vec<u8>);

impl Writer {
    fn hash(&mut self, h: &Hash32) {
        self.0.extend_from_slice(h.as_bytes());
    }
    fn hashes(&mut self, hs: &[Hash32]) {
        self.0.push(hs.len() as u8);
        hs.iter().for_each(|h| self.hash(h));
    }
    fn elems<E: FieldElement>(&mut self, es: &[E]) {
        self.0.extend_from_slice(&(es.len() as u32).to_le_bytes());
        es.iter().for_each(|e| e.write_bytes(&mut self.0));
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
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn hash(&mut self) -> Option<Hash32> {
        Some(Hash32(self.take(32)?.try_into().ok()?))
    }
    fn hashes(&mut self) -> Option<Vec<Hash32>> {
        let n = self.u8()?;
        (0..n).map(|_| self.hash()).collect()
    }
    fn elems<E: FieldElement>(&mut self) -> Option<Vec<E>> {
        let n = self.u32()? as usize;
        let raw = self.take(n.checked_mul(E::BYTES)?)?;
        raw.chunks_exact(E::BYTES).map(E::read_bytes).collect()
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
        w.0.push(self.queries.len() as u8);
        for q in &self.queries {
            w.elems(&q.trace);
            w.hashes(&q.trace_path);
            w.elems(&q.composition);
            w.hashes(&q.composition_path);
            w.0.push(q.fri.len() as u8);
            for f in &q.fri {
                w.elems(&f.pair);
                w.hashes(&f.path);
            }
        }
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
        let nq = r.u8()?;
        let mut queries = Vec::with_capacity(nq as usize);
        for _ in 0..nq {
            let trace = r.elems()?;
            let trace_path = r.hashes()?;
            let composition = r.elems()?;
            let composition_path = r.hashes()?;
            let nf = r.u8()?;
            let mut fri = Vec::with_capacity(nf as usize);
            for _ in 0..nf {
                let pair: Vec<Fp3> = r.elems()?;
                let pair: [Fp3; 2] = pair.try_into().ok()?;
                fri.push(FriOpening {
                    pair,
                    path: r.hashes()?,
                });
            }
            queries.push(QueryOpening {
                trace,
                trace_path,
                composition,
                composition_path,
                fri,
            });
        }
        (r.pos == bytes.len()).then_some(Self {
            trace_root,
            composition_root,
            ood_trace,
            ood_trace_next,
            ood_composition,
            fri_roots,
            fri_remainder,
            pow_nonce,
            queries,
        })
    }
}

pub(crate) fn row_bytes<E: FieldElement>(lo: &[E], hi: &[E]) -> Vec<u8> {
    let mut out = Vec::with_capacity((lo.len() + hi.len()) * E::BYTES);
    lo.iter().chain(hi).for_each(|e| e.write_bytes(&mut out));
    out
}
