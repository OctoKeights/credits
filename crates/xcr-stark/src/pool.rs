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

//! **Quantum-safe shielded pool: keys, notes, the note tree and viewing keys**
//! (`docs/QUANTUM_READINESS.md` §6.7, stage 4). The spend proof itself is in [`crate::pool_air`].
//!
//! Everything is built from RPO (inside proofs), SHA-256 and SHAKE256 (outside proofs) and
//! ML-KEM-768 (note encryption). There are no elliptic curves anywhere.
//!
//! **Keys** (all derived from one 32-byte wallet seed):
//! - `ask`, the *spend secret* (4 field elements). Only `ak = H(ask)` enters the address, and a
//!   spend proves knowledge of `ask` in zero knowledge: there is no public key to reveal, so
//!   spends stay unlinkable.
//! - `nk`, the *nullifier key*: marks this wallet's notes as spent.
//! - An ML-KEM-768 key pair for receiving encrypted notes.
//!
//! **Address:** `owner = H(ak, H(nk))` plus the ML-KEM encapsulation key.
//!
//! **Note:** a value `v < 2^60` sent to `owner` with secret randomness `r` (3 field elements).
//! Its commitment `cm = H(owner, v, r)` is a leaf of the pool's append-only RPO Merkle tree.
//! Spending reveals the nullifier `nf = H(cm, nk; position)` and nothing else about the note.
//!
//! **Viewing keys:**
//! - [`IncomingViewingKey`] (`owner` and the ML-KEM decryption key) finds and decrypts every
//!   note sent to the wallet.
//! - [`FullViewingKey`] adds `nk`, so it also recognises the wallet's own spends, which is
//!   enough to audit the full balance and history.
//! - Neither can spend: that needs `ask`, which no viewing key contains (it isn't even
//!   derivable from `ak`, since RPO is one way).

use xcr_crypto::{ML_KEM_768, MlKemDecapsulationKey, Shake256, domain_hash};

use crate::field::{Fp, P};
use std::cell::RefCell;
use std::hint::black_box;
use std::sync::OnceLock;

use crate::rpo::{self, Digest};

#[inline]
pub(crate) fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    black_box(acc) == 0
}

#[inline]
pub(crate) fn zeroize_fp4(arr: &mut [Fp; 4]) {
    arr.fill(Fp::ZERO);
    black_box(arr);
}

#[inline]
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    black_box(buf);
}

/// Domain tags (second capacity element) separating each use of RPO.
pub const AK_DOMAIN: u64 = 1;
pub const NKC_DOMAIN: u64 = 2;
pub const OWNER_DOMAIN: u64 = 3;
pub const CM_DOMAIN: u64 = 4;
pub const LK_DOMAIN: u64 = 5;
/// Nullifiers use `NF_DOMAIN + position`, where `position` is the note's global position
/// ([`global_position`]). Every other domain tag is below `2^32`, so none can equal a nullifier's.
pub const NF_DOMAIN: u64 = 1 << 32;
/// The last note-tree era ([`MultiEraNoteForest`]). `NF_DOMAIN + global_position` must stay below
/// the field modulus `p = 2^64 - 2^32 + 1` so that no two positions share a nullifier domain:
/// `(era + 1) * 2^32 + (2^32 - 1) < p` holds exactly while `era <= 2^32 - 3`.
pub const MAX_NOTE_ERA: u32 = u32::MAX - 2;

/// Depth of the note tree: room for 2^32 notes.
pub const TREE_DEPTH: usize = 32;
/// Note values must be below `2^VALUE_BITS` (checked in every output).
pub const VALUE_BITS: usize = 60;
pub const MAX_NOTE_VALUE: u64 = (1 << VALUE_BITS) - 1;
/// Longest memo carried in an encrypted note.
pub const MAX_MEMO_BYTES: usize = 512;

fn fp4_from(tag: &str, seed: &[u8; 32]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    let mut counter = 0u64;
    let mut i = 0;
    while i < 4 {
        let h = domain_hash(tag, &[seed, &counter.to_le_bytes()]);
        counter += 1;
        for chunk in h.0.as_chunks::<8>().0 {
            let v = u64::from_le_bytes(*chunk);
            if v < P && i < 4 {
                out[i] = Fp::new(v);
                i += 1;
            }
        }
    }
    out
}

pub fn spend_auth_key(ask: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(ask, Fp::new(AK_DOMAIN))
}

pub fn legacy_auth_key(lsk: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(lsk, Fp::new(LK_DOMAIN))
}

/// Computes the 32-byte SHA-256 commitment stored in an account's on-chain `LegacySplitPolicy`
/// binding its shielded pool `owner` digest and `lk = H_LK(lsk)` without revealing either on-chain
/// while the owner is alive.
pub fn compute_legacy_pool_commitment(owner: &Digest, lk: &Digest) -> xcr_types::Hash32 {
    domain_hash(
        "XCR.LEGACY.POOL_OWNER.V1",
        &[&digest_bytes(owner), &digest_bytes(lk)],
    )
}

pub fn nullifier_key_commitment(nk: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(nk, Fp::new(NKC_DOMAIN))
}

pub fn owner_of(ak: &Digest, nk_commitment: &Digest) -> Digest {
    rpo::merge_in_domain(ak, nk_commitment, Fp::new(OWNER_DOMAIN))
}

/// `cm = H(owner, [v, r0, r1, r2])`.
pub fn note_commitment(owner: &Digest, value: u64, r: &[Fp; 3]) -> Digest {
    rpo::merge_in_domain(
        owner,
        &[Fp::new(value), r[0], r[1], r[2]],
        Fp::new(CM_DOMAIN),
    )
}

/// A note's position across all note-tree eras: `era * 2^32 + index`. Each era holds exactly
/// `2^32` notes before the next begins, so this is also the note's index in the pool's
/// append-only note list. Era 0 positions equal their in-tree index, so nothing from before
/// eras existed changes (`docs/LONG_TERM_SUSTAINABILITY.md` #17).
pub const fn global_position(era: u32, index: u32) -> u64 {
    ((era as u64) << 32) | index as u64
}

/// The nullifier domain of the note at `global` position: `NF_DOMAIN + global`. Distinct for
/// every position up to era [`MAX_NOTE_ERA`]; `None` beyond it.
pub fn nullifier_domain(global: u64) -> Option<Fp> {
    let era = u32::try_from(global >> 32).ok()?;
    (era <= MAX_NOTE_ERA).then(|| Fp::new(NF_DOMAIN + global))
}

/// How a node keys a valid anchor (a note-tree root) of era `era`: the root's bytes in era 0, as
/// before eras existed, and the root tagged with its era in any later era. A transaction states
/// its anchor's era, and the anchor is found only under that era's key, so a transaction can't
/// spend against a root while claiming another era's nullifier domains.
pub fn anchor_key(era: u32, root: &Digest) -> xcr_types::Hash32 {
    if era == 0 {
        xcr_types::Hash32::from_bytes(digest_bytes(root))
    } else {
        domain_hash(
            "XCR.POOL.ERA_ANCHOR.V1",
            &[&era.to_le_bytes(), &digest_bytes(root)],
        )
    }
}

/// `nf = H(cm, nk)` in the domain of the note's tree position (in era 0), so equal commitments
/// at two positions are two separately spendable notes. See [`nullifier_in_era`].
pub fn nullifier(cm: &Digest, nk: &[Fp; 4], position: u32) -> Digest {
    nullifier_in_era(cm, nk, 0, position)
}

/// `nf = H(cm, nk; NF_DOMAIN + global_position(era, index))`: equal commitments at the same
/// index of two eras are two separately spendable notes with different nullifiers.
///
/// # Panics
/// If `era > MAX_NOTE_ERA` (the pool never creates such an era).
pub fn nullifier_in_era(cm: &Digest, nk: &[Fp; 4], era: u32, index: u32) -> Digest {
    let domain = nullifier_domain(global_position(era, index)).expect("note era out of range");
    rpo::merge_in_domain(cm, nk, domain)
}

/// A wallet's pool keys.
pub struct SpendingKey {
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
    pub lsk: [Fp; 4],
    kem_ek: Vec<u8>,
    kem_dk: MlKemDecapsulationKey,
}

/// Restricted Estate / Legacy Executor key (`xcrlegacy1_`): can scan the wallet's notes and build
/// **Branch-B (`LegacySweepAir`)** proofs *only*, which consensus rejects while the owner is alive
/// and forces 100% into the owner's finalized `LegacySplitPolicy` percentage router after death.
/// Contains **no `ask`**, so it can never forge an ordinary Branch-A spend.
pub struct LegacySweepKey {
    pub fvk: FullViewingKey,
    pub ak: Digest,
    pub lsk: [Fp; 4],
    pub kem_ek: Vec<u8>,
}

/// Where to send pool notes: the owner digest and an ML-KEM-768 encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedAddress {
    pub owner: Digest,
    pub kem_ek: Vec<u8>,
}

/// Finds and decrypts incoming notes; cannot see spends or spend.
pub struct IncomingViewingKey {
    pub owner: Digest,
    kem_dk: MlKemDecapsulationKey,
}

/// Incoming notes and the wallet's own spends; cannot spend.
pub struct FullViewingKey {
    pub incoming: IncomingViewingKey,
    pub nk: [Fp; 4],
}

impl Drop for SpendingKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.ask);
        zeroize_fp4(&mut self.nk);
        zeroize_fp4(&mut self.lsk);
        zeroize_bytes(&mut self.kem_ek);
    }
}

impl Drop for FullViewingKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.nk);
    }
}

impl Drop for LegacySweepKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.ak);
        zeroize_fp4(&mut self.lsk);
        zeroize_fp4(&mut self.fvk.nk);
        zeroize_bytes(&mut self.kem_ek);
    }
}

impl SpendingKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ask = fp4_from("XCR.POOL.ASK.V1", seed);
        let nk = fp4_from("XCR.POOL.NK.V1", seed);
        let lsk = fp4_from("XCR.POOL.LEGACY_SK.V1", seed);
        let mut d = domain_hash("XCR.POOL.KEM.D.V1", &[seed]).0;
        let mut z = domain_hash("XCR.POOL.KEM.Z.V1", &[seed]).0;
        let (kem_ek, kem_dk) = ML_KEM_768.keygen_internal(&d, &z);
        zeroize_bytes(&mut d);
        zeroize_bytes(&mut z);
        Self {
            ask,
            nk,
            lsk,
            kem_ek,
            kem_dk,
        }
    }

    pub fn owner(&self) -> Digest {
        owner_of(
            &spend_auth_key(&self.ask),
            &nullifier_key_commitment(&self.nk),
        )
    }

    pub fn legacy_lk(&self) -> Digest {
        legacy_auth_key(&self.lsk)
    }

    pub fn legacy_pool_commitment(&self) -> xcr_types::Hash32 {
        compute_legacy_pool_commitment(&self.owner(), &self.legacy_lk())
    }

    /// Exports the restricted [`LegacySweepKey`] (contains no `ask` spend secret).
    pub fn legacy_sweep_key(&self) -> LegacySweepKey {
        LegacySweepKey {
            fvk: self.full_viewing_key(),
            ak: spend_auth_key(&self.ask),
            lsk: self.lsk,
            kem_ek: self.kem_ek.clone(),
        }
    }

    pub fn address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner: self.owner(),
            kem_ek: self.kem_ek.clone(),
        }
    }

    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        IncomingViewingKey {
            owner: self.owner(),
            kem_dk: MlKemDecapsulationKey::from_bytes(self.kem_dk.as_bytes()),
        }
    }

    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey {
            incoming: self.incoming_viewing_key(),
            nk: self.nk,
        }
    }
}

impl IncomingViewingKey {
    /// `xcrivk1_<hex: owner (32) ‖ ML-KEM decapsulation key>`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = digest_bytes(&self.owner).to_vec();
        out.extend_from_slice(self.kem_dk.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 + ML_KEM_768.decapsulation_key_bytes {
            return None;
        }
        let owner = digest_from_bytes(&bytes[..32])?;
        let dk = &bytes[32..];
        ML_KEM_768.check_decapsulation_key(dk).then(|| Self {
            owner,
            kem_dk: MlKemDecapsulationKey::from_bytes(dk),
        })
    }

    /// Decrypts `out` if it was sent to this key (and its commitment matches the contents).
    pub fn decrypt(&self, out: &EncryptedNote) -> Option<Note> {
        let mut ss = ML_KEM_768
            .decapsulate(&self.kem_dk, &out.kem_ciphertext)
            .ok()?;
        let expected_mac = mac(&ss, &out.cm, &out.payload);
        if !ct_eq_slice(&expected_mac, &out.mac) {
            zeroize_bytes(&mut ss);
            return None;
        }
        let plain = xor_keystream(&ss, &out.payload);
        zeroize_bytes(&mut ss);
        if plain.len() < 32 {
            return None;
        }
        let value = u64::from_le_bytes(plain[..8].try_into().ok()?);
        let r = [
            Fp::from_canonical(u64::from_le_bytes(plain[8..16].try_into().ok()?))?,
            Fp::from_canonical(u64::from_le_bytes(plain[16..24].try_into().ok()?))?,
            Fp::from_canonical(u64::from_le_bytes(plain[24..32].try_into().ok()?))?,
        ];
        let note = Note {
            owner: self.owner,
            value,
            r,
            memo: plain[32..].to_vec(),
        };
        let cm_ok = ct_eq_slice(&digest_bytes(&note.commitment()), &digest_bytes(&out.cm));
        (value <= MAX_NOTE_VALUE && cm_ok).then_some(note)
    }
}

impl FullViewingKey {
    /// `true` if `nf` spends this wallet's note `note` at `position` (in era 0).
    pub fn is_own_spend(&self, note: &Note, position: u32, nf: &Digest) -> bool {
        self.is_own_spend_in_era(note, 0, position, nf)
    }

    /// `true` if `nf` spends this wallet's note `note` at `index` of note-tree era `era`.
    pub fn is_own_spend_in_era(&self, note: &Note, era: u32, index: u32, nf: &Digest) -> bool {
        if era > MAX_NOTE_ERA {
            return false;
        }
        let owner_ok = ct_eq_slice(
            &digest_bytes(&note.owner),
            &digest_bytes(&self.incoming.owner),
        );
        let expected_nf = nullifier_in_era(&note.commitment(), &self.nk, era, index);
        let nf_ok = ct_eq_slice(&digest_bytes(&expected_nf), &digest_bytes(nf));
        owner_ok && nf_ok
    }

    /// `xcrfvk1_`: the incoming viewing key followed by `nk` (32 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.incoming.to_bytes();
        out.extend_from_slice(&digest_bytes(&self.nk));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let split = bytes.len().checked_sub(32)?;
        let incoming = IncomingViewingKey::from_bytes(&bytes[..split])?;
        let nk = digest_from_bytes(&bytes[split..])?;
        Some(Self { incoming, nk })
    }
}

pub const LEGACY_SWEEP_KEY_PREFIX: &str = "xcrlegacy1_";

impl LegacySweepKey {
    pub fn lk(&self) -> Digest {
        legacy_auth_key(&self.lsk)
    }

    pub fn pool_commitment(&self) -> xcr_types::Hash32 {
        compute_legacy_pool_commitment(&self.fvk.incoming.owner, &self.lk())
    }

    pub fn dummy_address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner: self.fvk.incoming.owner,
            kem_ek: self.kem_ek.clone(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let fvk_bytes = self.fvk.to_bytes();
        let mut out = Vec::with_capacity(fvk_bytes.len() + 64 + self.kem_ek.len());
        out.extend_from_slice(&fvk_bytes);
        out.extend_from_slice(&digest_bytes(&self.ak));
        out.extend_from_slice(&digest_bytes(&self.lsk));
        out.extend_from_slice(&self.kem_ek);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let fvk_len = 32 + ML_KEM_768.decapsulation_key_bytes + 32;
        let ek_len = ML_KEM_768.encapsulation_key_bytes;
        if bytes.len() != fvk_len + 64 + ek_len {
            return None;
        }
        let fvk = FullViewingKey::from_bytes(&bytes[..fvk_len])?;
        let ak = digest_from_bytes(&bytes[fvk_len..fvk_len + 32])?;
        let lsk = digest_from_bytes(&bytes[fvk_len + 32..fvk_len + 64])?;
        let kem_ek = bytes[fvk_len + 64..].to_vec();
        if !ML_KEM_768.check_encapsulation_key(&kem_ek) {
            return None;
        }
        let derived_owner = owner_of(&ak, &nullifier_key_commitment(&fvk.nk));
        if !ct_eq_slice(
            &digest_bytes(&derived_owner),
            &digest_bytes(&fvk.incoming.owner),
        ) {
            return None;
        }
        Some(Self {
            fvk,
            ak,
            lsk,
            kem_ek,
        })
    }

    pub fn to_uri(&self) -> String {
        format!(
            "{LEGACY_SWEEP_KEY_PREFIX}{}",
            xcr_types::hex_encode(&self.to_bytes())
        )
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex = uri.trim().strip_prefix(LEGACY_SWEEP_KEY_PREFIX)?;
        let raw = xcr_types::decode_hex_vec(hex)?;
        Self::from_bytes(&raw)
    }
}

/// A note's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub owner: Digest,
    pub value: u64,
    pub r: [Fp; 3],
    pub memo: Vec<u8>,
}

impl Note {
    pub fn commitment(&self) -> Digest {
        note_commitment(&self.owner, self.value, &self.r)
    }
}

/// A note as published on chain: its commitment and its contents encrypted to the recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNote {
    pub cm: Digest,
    pub kem_ciphertext: Vec<u8>,
    pub payload: Vec<u8>,
    pub mac: [u8; 32],
}

/// Creates a note of `value` for `to` and encrypts it. `entropy` must be fresh secret
/// randomness (it picks the note randomness and the ML-KEM encapsulation).
pub fn create_note(
    to: &ShieldedAddress,
    value: u64,
    memo: &[u8],
    entropy: &[u8; 32],
) -> Option<(Note, EncryptedNote)> {
    if value > MAX_NOTE_VALUE || memo.len() > MAX_MEMO_BYTES {
        return None;
    }
    let rs = fp4_from("XCR.POOL.NOTE.R.V1", entropy);
    let note = Note {
        owner: to.owner,
        value,
        r: [rs[0], rs[1], rs[2]],
        memo: memo.to_vec(),
    };
    let mut m = domain_hash("XCR.POOL.NOTE.KEM.V1", &[entropy]).0;
    let res = ML_KEM_768.encapsulate_internal(&to.kem_ek, &m);
    zeroize_bytes(&mut m);
    let (mut ss, kem_ciphertext) = res.ok()?;
    let mut plain = Vec::with_capacity(32 + memo.len());
    plain.extend_from_slice(&value.to_le_bytes());
    for x in &note.r {
        plain.extend_from_slice(&x.value().to_le_bytes());
    }
    plain.extend_from_slice(memo);
    let cm = note.commitment();
    let payload = xor_keystream(&ss, &plain);
    zeroize_bytes(&mut plain);
    let mac = mac(&ss, &cm, &payload);
    zeroize_bytes(&mut ss);
    Some((
        note,
        EncryptedNote {
            cm,
            kem_ciphertext,
            payload,
            mac,
        },
    ))
}

fn xor_keystream(ss: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut x = Shake256::new();
    x.update(b"XCR.POOL.NOTE.ENC.V1").update(ss);
    let mut ks = vec![0u8; data.len()];
    x.finalize_xof().squeeze(&mut ks);
    data.iter().zip(ks).map(|(a, b)| a ^ b).collect()
}

fn mac(ss: &[u8; 32], cm: &Digest, payload: &[u8]) -> [u8; 32] {
    domain_hash("XCR.POOL.NOTE.MAC.V1", &[ss, &digest_bytes(cm), payload]).0
}

pub fn digest_bytes(d: &[Fp; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (c, x) in out.as_chunks_mut::<8>().0.iter_mut().zip(d) {
        c.copy_from_slice(&x.value().to_le_bytes());
    }
    out
}

pub fn digest_from_bytes(b: &[u8]) -> Option<[Fp; 4]> {
    if b.len() != 32 {
        return None;
    }
    let mut out = [Fp::ZERO; 4];
    for (o, c) in out.iter_mut().zip(b.as_chunks::<8>().0) {
        *o = Fp::from_canonical(u64::from_le_bytes(*c))?;
    }
    Some(out)
}

/// The pool's append-only note tree (RPO, depth [`TREE_DEPTH`]); empty leaves are zero.
///
/// The interior nodes are cached, and only the part above newly appended leaves is
/// recomputed: building the tree for `n` notes costs about `n` hashes once, an append costs
/// `TREE_DEPTH`, and roots and paths are free. It used to rebuild every level for each root or
/// path, 246 ms at 10,000 notes, several times per spend
/// (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.3).
#[derive(Clone, Default)]
pub struct NoteTree {
    leaves: Vec<Digest>,
    /// Levels 1..=`TREE_DEPTH` (index 0 holds level 1), valid for the first `.1` leaves.
    cache: RefCell<(Vec<Vec<Digest>>, usize)>,
}

impl NoteTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Appends a commitment and returns its position.
    /// The leaf at `position`, if there is one.
    pub fn leaf(&self, position: u32) -> Option<Digest> {
        self.leaves.get(position as usize).copied()
    }

    pub fn append(&mut self, cm: Digest) -> u32 {
        self.leaves.push(cm);
        (self.leaves.len() - 1) as u32
    }

    fn empty_roots() -> &'static [Digest] {
        static EMPTY: OnceLock<Vec<Digest>> = OnceLock::new();
        EMPTY.get_or_init(|| {
            let mut e = vec![[Fp::ZERO; 4]];
            for i in 0..TREE_DEPTH {
                e.push(rpo::merge(&e[i], &e[i]));
            }
            e
        })
    }

    /// Brings the cached levels up to date with the leaves, recomputing only the nodes above
    /// leaves appended since the last refresh.
    fn refresh(&self) {
        let mut cache = self.cache.borrow_mut();
        let (levels, upto) = &mut *cache;
        if *upto == self.leaves.len() && levels.len() == TREE_DEPTH {
            return;
        }
        levels.resize(TREE_DEPTH, Vec::new());
        let empty = Self::empty_roots();
        let mut first_changed = *upto;
        for d in 0..TREE_DEPTH {
            let (below, here) = levels.split_at_mut(d);
            let child: &[Digest] = if d == 0 { &self.leaves } else { &below[d - 1] };
            let parent = &mut here[0];
            let start = first_changed / 2;
            parent.truncate(start);
            for j in start..child.len().div_ceil(2) {
                parent.push(rpo::merge(
                    &child[2 * j],
                    child.get(2 * j + 1).unwrap_or(&empty[d]),
                ));
            }
            first_changed = start;
        }
        *upto = self.leaves.len();
    }

    pub fn root(&self) -> Digest {
        self.refresh();
        self.cache.borrow().0[TREE_DEPTH - 1]
            .first()
            .copied()
            .unwrap_or(Self::empty_roots()[TREE_DEPTH])
    }

    /// The sibling at every level for the leaf at `position`.
    pub fn path(&self, position: u32) -> Option<Vec<Digest>> {
        let p = position as usize;
        if p >= self.leaves.len() {
            return None;
        }
        self.refresh();
        let cache = self.cache.borrow();
        let empty = Self::empty_roots();
        Some(
            (0..TREE_DEPTH)
                .map(|d| {
                    let level: &[Digest] = if d == 0 {
                        &self.leaves
                    } else {
                        &cache.0[d - 1]
                    };
                    *level.get((p >> d) ^ 1).unwrap_or(&empty[d])
                })
                .collect(),
        )
    }
}

/// Recomputes the root from a leaf, its position and its path.
pub fn root_from_path(leaf: &Digest, position: u32, path: &[Digest]) -> Digest {
    path.iter().enumerate().fold(*leaf, |node, (d, sib)| {
        if (position >> d) & 1 == 0 {
            rpo::merge(&node, sib)
        } else {
            rpo::merge(sib, &node)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_reach_their_recipient_only() {
        let alice = SpendingKey::from_seed(&[1; 32]);
        let bob = SpendingKey::from_seed(&[2; 32]);
        let (note, enc) = create_note(&bob.address(), 1234, b"lunch", &[9; 32]).unwrap();
        let ivk = bob.incoming_viewing_key();
        assert_eq!(ivk.decrypt(&enc), Some(note.clone()));
        assert_eq!(alice.incoming_viewing_key().decrypt(&enc), None);

        // Viewing keys survive export, and the full key recognises the wallet's own spends.
        let ivk2 = IncomingViewingKey::from_bytes(&ivk.to_bytes()).unwrap();
        assert_eq!(ivk2.decrypt(&enc), Some(note.clone()));
        let fvk = FullViewingKey::from_bytes(&bob.full_viewing_key().to_bytes()).unwrap();
        let nf = nullifier(&note.commitment(), &bob.nk, 7);
        assert!(fvk.is_own_spend(&note, 7, &nf));
        assert!(!fvk.is_own_spend(&note, 8, &nf));
        assert!(!alice.full_viewing_key().is_own_spend(&note, 7, &nf));

        // Tampering with the ciphertext or the commitment is detected.
        let mut bad = enc.clone();
        bad.payload[0] ^= 1;
        assert_eq!(ivk.decrypt(&bad), None);
        let mut bad = enc.clone();
        bad.cm[0] += Fp::ONE;
        assert_eq!(ivk.decrypt(&bad), None);
        assert!(create_note(&bob.address(), MAX_NOTE_VALUE + 1, b"", &[1; 32]).is_none());
    }

    #[test]
    fn tree_paths_lead_to_the_root() {
        let mut tree = NoteTree::new();
        let empty_root = tree.root();
        let cms: Vec<Digest> = (0..5u64).map(|i| [Fp::new(i + 1); 4]).collect();
        for cm in &cms {
            tree.append(*cm);
        }
        assert_ne!(tree.root(), empty_root);
        for (i, cm) in cms.iter().enumerate() {
            let path = tree.path(i as u32).unwrap();
            assert_eq!(path.len(), TREE_DEPTH);
            assert_eq!(root_from_path(cm, i as u32, &path), tree.root());
            assert_ne!(root_from_path(cm, i as u32 ^ 1, &path), tree.root());
        }
        assert!(tree.path(5).is_none());
    }

    #[test]
    fn incremental_tree_matches_a_fresh_build_after_every_append() {
        let mut grown = NoteTree::new();
        for i in 0..70u64 {
            grown.append([Fp::new(i * 7 + 1), Fp::new(i), Fp::ONE, Fp::ZERO]);
            if i % 3 == 0 || i == 69 {
                let mut fresh = NoteTree::new();
                for leaf in &grown.leaves {
                    fresh.append(*leaf);
                }
                assert_eq!(grown.root(), fresh.root(), "after {} leaves", i + 1);
                for p in [0, i as u32 / 2, i as u32] {
                    assert_eq!(grown.path(p), fresh.path(p));
                    let path = grown.path(p).unwrap();
                    assert_eq!(
                        root_from_path(&grown.leaves[p as usize], p, &path),
                        grown.root()
                    );
                }
            }
        }
        // A clone keeps its own cache.
        let copy = grown.clone();
        grown.append([Fp::new(999); 4]);
        assert_ne!(copy.root(), grown.root());
    }
}

/// The note tree as a node keeps it: the leaf count and the last complete left node at each
/// level, so appending and computing the root are `O(depth)` however many notes exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteFrontier {
    len: u64,
    filled: [Digest; TREE_DEPTH],
}

impl Default for NoteFrontier {
    fn default() -> Self {
        Self {
            len: 0,
            filled: [[Fp::ZERO; 4]; TREE_DEPTH],
        }
    }
}

impl NoteFrontier {
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends a leaf and returns its position, or `None` when the tree is full.
    pub fn append(&mut self, leaf: Digest) -> Option<u32> {
        let pos = u32::try_from(self.len).ok()?;
        let mut node = leaf;
        let mut idx = self.len;
        for filled in self.filled.iter_mut() {
            if idx & 1 == 0 {
                *filled = node;
                break;
            }
            node = rpo::merge(filled, &node);
            idx >>= 1;
        }
        self.len += 1;
        Some(pos)
    }

    /// `len (8) ‖ 32 x 32-byte filled nodes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.len.to_le_bytes().to_vec();
        self.filled
            .iter()
            .for_each(|d| out.extend_from_slice(&digest_bytes(d)));
        out
    }

    /// Parses a frontier; empty input is the empty tree.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::default());
        }
        if bytes.len() != 8 + 32 * TREE_DEPTH {
            return None;
        }
        let len = u64::from_le_bytes(bytes[..8].try_into().ok()?);
        let mut filled = [[Fp::ZERO; 4]; TREE_DEPTH];
        for (f, c) in filled.iter_mut().zip(bytes[8..].as_chunks::<32>().0) {
            *f = digest_from_bytes(c)?;
        }
        (len <= 1 << TREE_DEPTH).then_some(Self { len, filled })
    }

    pub fn root(&self) -> Digest {
        let empty = NoteTree::empty_roots();
        let mut node = empty[0];
        for (d, e) in empty.iter().enumerate().take(TREE_DEPTH) {
            node = if (self.len >> d) & 1 == 1 {
                rpo::merge(&self.filled[d], &node)
            } else {
                rpo::merge(&node, e)
            };
        }
        node
    }
}

/// Derives a 1-byte encrypted view tag (`0..=255`) from the `ML-KEM-768` shared secret `ss`
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #17), letting scanning wallets skip `99.6%` (`255/256`) of
/// non-matching note AEAD decryptions and MAC checks across multi-decade histories.
#[inline]
pub fn note_view_tag(ss: &[u8; 32]) -> u8 {
    domain_hash("XCR.POOL.NOTE.VIEWTAG.V1", &[ss]).0[0]
}

/// Multi-era shielded note forest (`docs/LONG_TERM_SUSTAINABILITY.md` #17): automatically freezes
/// full `2^32`-note `NoteFrontier` eras into `frozen_era_roots` and rolls seamlessly into
/// `active_era + 1`, expanding lifetime shielded capacity from `4.29B` notes to about
/// `1.84 x 10^19` notes (eras `0..=MAX_NOTE_ERA`). A note's nullifier and clean-set leaf are
/// scoped by its [`global_position`], so the same commitment at the same index in two eras is two
/// different notes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiEraNoteForest {
    pub active_era: u32,
    pub frozen_era_roots: Vec<Digest>,
    pub active_frontier: NoteFrontier,
}

impl MultiEraNoteForest {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `leaf` into the active `NoteFrontier`, rolling into `active_era + 1` if full.
    /// Returns `(era_id, position_in_era)`.
    pub fn append(&mut self, leaf: Digest) -> Option<(u32, u32)> {
        if let Some(pos) = self.active_frontier.append(leaf) {
            return Some((self.active_era, pos));
        }
        let next_era = self
            .active_era
            .checked_add(1)
            .filter(|e| *e <= MAX_NOTE_ERA)?;
        self.frozen_era_roots.push(self.active_frontier.root());
        self.active_era = next_era;
        self.active_frontier = NoteFrontier::default();
        let pos = self.active_frontier.append(leaf)?;
        Some((self.active_era, pos))
    }

    /// Force-rolls the current era into `frozen_era_roots` (for epoch-scheduled era transitions).
    /// The node never does this: it rolls only when an era is full, which keeps a note's
    /// [`global_position`] equal to its index in the pool's note list.
    pub fn rollover_era(&mut self) -> Option<(u32, Digest)> {
        let next_era = self
            .active_era
            .checked_add(1)
            .filter(|e| *e <= MAX_NOTE_ERA)?;
        let frozen_root = self.active_frontier.root();
        self.frozen_era_roots.push(frozen_root);
        self.active_era = next_era;
        self.active_frontier = NoteFrontier::default();
        Some((next_era, frozen_root))
    }

    /// Returns `true` if `candidate_root` matches either the active era root or any frozen historical era root.
    pub fn accepts_root(&self, candidate_root: &Digest) -> bool {
        &self.active_frontier.root() == candidate_root
            || self.frozen_era_roots.iter().any(|r| r == candidate_root)
    }
}

#[cfg(test)]
mod frontier_tests {
    use super::*;

    #[test]
    fn the_frontier_matches_the_full_tree() {
        let mut tree = NoteTree::new();
        let mut frontier = NoteFrontier::default();
        assert_eq!(frontier.root(), tree.root());
        for i in 0..40u64 {
            let leaf = [Fp::new(i * 3 + 1), Fp::new(i), Fp::new(7), Fp::new(9)];
            assert_eq!(frontier.append(leaf), Some(tree.append(leaf)));
            assert_eq!(frontier.root(), tree.root(), "after {} leaves", i + 1);
            assert_eq!(
                NoteFrontier::from_bytes(&frontier.to_bytes()),
                Some(frontier.clone())
            );
        }

        // Multi-era forest (#17) preserves historical era roots across rollovers:
        let mut forest = MultiEraNoteForest::new();
        let (era0, pos0) = forest.append([Fp::new(42); 4]).unwrap();
        assert_eq!((era0, pos0), (0, 0));
        let root_era0 = forest.active_frontier.root();
        let (era1, _) = forest.rollover_era().unwrap();
        assert_eq!(era1, 1);
        let (era1_b, pos1) = forest.append([Fp::new(99); 4]).unwrap();
        assert_eq!((era1_b, pos1), (1, 0));
        assert!(forest.accepts_root(&root_era0));
        assert!(forest.accepts_root(&forest.active_frontier.root()));
    }
}
