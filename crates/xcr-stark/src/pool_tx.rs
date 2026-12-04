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

//! **Shielded pool transactions** (`docs/QUANTUM_READINESS.md` §6.7, stage 5): the wire format that
//! wallets build and nodes verify, for shielding (deposit), private transfers and unshielding
//! (withdrawal) alike.
//!
//! A transaction carries the spend proof's public statement (root, nullifiers, output
//! commitments), each output's encrypted note, a fee, and optionally a public deposit from a
//! Pocket and/or a public withdrawal to one:
//!
//! `value_balance = withdrawal + fee - deposit = sum(inputs) - sum(outputs)`.
//!
//! The proof's `binding` is a hash of the network ([`ChainDomain`]: chain id and genesis hash)
//! and everything else (fee, deposit and withdrawal details, and every ciphertext byte), so none
//! of it can be changed without a new proof, and a transaction proven for one network, or for an
//! earlier run of it, never verifies on another. A deposit is also signed by the depositing
//! Pocket's hybrid key over [`PoolTx::tx_id`], which commits to the network too.

use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash};
use xcr_types::{Address, ChainDomain, Hash32};

use crate::pool::{
    EncryptedNote, MAX_MEMO_BYTES, Note, compute_legacy_pool_commitment, digest_bytes,
    digest_from_bytes,
};
use crate::pool_air::{
    LegacySweepInput, LegacySweepStatement, SpendInput, SpendStatement, prove_legacy_sweep_in_era,
    prove_spend_in_era, verify_legacy_sweep, verify_spend,
};
use crate::proof::StarkProof;
use crate::rpo::Digest;
use crate::{StarkError, VerifyError};

/// ML-KEM-768 ciphertext size.
pub const NOTE_KEM_CT_BYTES: usize = 1088;
/// Largest encoded transaction a node accepts.
pub const MAX_POOL_TX_BYTES: usize = 100 * 1024;

/// Value entering the pool from a public Pocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub from: Address,
    pub amount: u64,
    pub public_key: PublicKey,
    /// The Pocket's signature over [`PoolTx::tx_id`] (empty until signed).
    pub signature: Vec<u8>,
}

/// Value leaving the pool to a public Pocket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    pub to: Address,
    pub amount: u64,
}

/// Branch-B Estate / Legacy Sweep withdrawal (`wire tag 2`): consensus verifies that `account` is
/// in `finalized_legacies` with matching `pool_owner_commitment = H(owner || lk)`, and distributes
/// `100%` of `amount` strictly across `account`'s `LegacySplitPolicy` basis-point recipients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyPoolSweep {
    pub account: Address,
    pub owner: Digest,
    pub lk: Digest,
    pub amount: u64,
}

impl LegacyPoolSweep {
    pub fn pool_owner_commitment(&self) -> Hash32 {
        compute_legacy_pool_commitment(&self.owner, &self.lk)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTx {
    pub root: Digest,
    /// The note-tree era of `root` (and so of every input). Era 0 is not encoded, so era-0
    /// transactions are byte-identical to those from before eras existed; a later era is a
    /// 4-byte trailer after the proof.
    pub era: u32,
    pub nullifiers: Vec<Digest>,
    pub outputs: Vec<EncryptedNote>,
    pub fee: u64,
    pub deposit: Option<Deposit>,
    pub withdrawal: Option<Withdrawal>,
    pub legacy_sweep: Option<LegacyPoolSweep>,
    pub proof: StarkProof,
}

fn encode_note(n: &EncryptedNote, out: &mut Vec<u8>) {
    out.extend_from_slice(&digest_bytes(&n.cm));
    out.extend_from_slice(&n.kem_ciphertext);
    out.extend_from_slice(&(n.payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&n.payload);
    out.extend_from_slice(&n.mac);
}

/// One encrypted note's bytes (as nodes store and serve them).
pub fn note_bytes(n: &EncryptedNote) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + NOTE_KEM_CT_BYTES + 2 + n.payload.len() + 32);
    encode_note(n, &mut out);
    out
}

struct Reader<'a>(&'a [u8], usize);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.0.get(self.1..self.1.checked_add(n)?)?;
        self.1 += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<usize> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?) as usize)
    }
    fn u32(&mut self) -> Option<usize> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn digest(&mut self) -> Option<Digest> {
        digest_from_bytes(self.take(32)?)
    }
    fn address(&mut self) -> Option<Address> {
        Some(Address::from_bytes(self.take(32)?.try_into().ok()?))
    }
    fn note(&mut self) -> Option<EncryptedNote> {
        let cm = self.digest()?;
        let kem_ciphertext = self.take(NOTE_KEM_CT_BYTES)?.to_vec();
        let len = self.u16()?;
        if !(32..=32 + MAX_MEMO_BYTES).contains(&len) {
            return None;
        }
        let payload = self.take(len)?.to_vec();
        let mac = self.take(32)?.try_into().ok()?;
        Some(EncryptedNote {
            cm,
            kem_ciphertext,
            payload,
            mac,
        })
    }
}

/// Parses one encrypted note (from a node's note listing).
pub fn note_from_bytes(bytes: &[u8]) -> Option<EncryptedNote> {
    let mut r = Reader(bytes, 0);
    let n = r.note()?;
    (r.1 == bytes.len()).then_some(n)
}

impl PoolTx {
    /// `withdrawal + legacy_sweep + fee - deposit`, if it fits.
    pub fn value_balance(&self) -> Option<i64> {
        if self.legacy_sweep.is_some() && (self.deposit.is_some() || self.withdrawal.is_some()) {
            return None;
        }
        let w = i128::from(
            self.withdrawal
                .map_or(0, |w| w.amount)
                .saturating_add(self.legacy_sweep.map_or(0, |ls| ls.amount)),
        );
        let d = i128::from(self.deposit.as_ref().map_or(0, |d| d.amount));
        i64::try_from(w + i128::from(self.fee) - d).ok()
    }

    /// The network and everything outside the proof's statement, hashed into the statement.
    pub fn binding(&self, chain: &ChainDomain) -> [u8; 32] {
        binding_of(
            chain,
            &self.outputs,
            self.fee,
            self.deposit.as_ref(),
            self.withdrawal.as_ref(),
            self.legacy_sweep.as_ref(),
        )
    }

    pub fn statement(&self, chain: &ChainDomain) -> Option<SpendStatement> {
        if self.legacy_sweep.is_some() {
            return None;
        }
        Some(SpendStatement {
            root: self.root,
            era: self.era,
            nullifiers: self.nullifiers.clone(),
            commitments: self.outputs.iter().map(|o| o.cm).collect(),
            value_balance: self.value_balance()?,
            binding: self.binding(chain),
        })
    }

    pub fn legacy_statement(&self, chain: &ChainDomain) -> Option<LegacySweepStatement> {
        let ls = self.legacy_sweep?;
        if self.deposit.is_some()
            || self.withdrawal.is_some()
            || ls.amount == 0
            || self.outputs.len() != 1
        {
            return None;
        }
        Some(LegacySweepStatement {
            root: self.root,
            era: self.era,
            owner: ls.owner,
            lk: ls.lk,
            nullifiers: self.nullifiers.clone(),
            commitments: self.outputs.iter().map(|o| o.cm).collect(),
            value_balance: self.value_balance()?,
            binding: self.binding(chain),
        })
    }

    /// The transaction's identity on the network `chain`: its statement (including the binding).
    /// Deposits sign it.
    pub fn tx_id(&self, chain: &ChainDomain) -> Hash32 {
        let mut b = Vec::new();
        b.extend_from_slice(&digest_bytes(&self.root));
        for d in self
            .nullifiers
            .iter()
            .chain(self.outputs.iter().map(|o| &o.cm))
        {
            b.extend_from_slice(&digest_bytes(d));
        }
        if self.era != 0 {
            b.extend_from_slice(&self.era.to_le_bytes());
        }
        chain_domain_hash("XCR.POOL.TX.ID.V2", chain, &[&b, &self.binding(chain)])
    }

    /// Checks the proof against the statement on the network `chain` (not ledger state: roots,
    /// nullifiers, balances and the deposit signature are the node's job).
    pub fn verify_proof(&self, chain: &ChainDomain) -> Result<(), VerifyError> {
        if self.legacy_sweep.is_some() {
            let st = self
                .legacy_statement(chain)
                .ok_or(VerifyError::BadStatement)?;
            verify_legacy_sweep(&st, &self.proof)
        } else {
            let st = self.statement(chain).ok_or(VerifyError::BadStatement)?;
            verify_spend(&st, &self.proof)
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&digest_bytes(&self.root));
        out.push(self.nullifiers.len() as u8);
        self.nullifiers
            .iter()
            .for_each(|n| out.extend_from_slice(&digest_bytes(n)));
        out.push(self.outputs.len() as u8);
        self.outputs.iter().for_each(|n| encode_note(n, &mut out));
        out.extend_from_slice(&self.fee.to_le_bytes());
        match &self.deposit {
            Some(d) => {
                out.push(1);
                out.extend_from_slice(d.from.as_bytes());
                out.extend_from_slice(&d.amount.to_le_bytes());
                out.push(d.public_key.scheme as u8);
                out.extend_from_slice(d.public_key.merkle_root.as_bytes());
                out.extend_from_slice(&(d.signature.len() as u32).to_le_bytes());
                out.extend_from_slice(&d.signature);
            }
            None => out.push(0),
        }
        match (&self.withdrawal, &self.legacy_sweep) {
            (Some(w), None) => {
                out.push(1);
                out.extend_from_slice(w.to.as_bytes());
                out.extend_from_slice(&w.amount.to_le_bytes());
            }
            (None, Some(ls)) => {
                out.push(2);
                out.extend_from_slice(ls.account.as_bytes());
                out.extend_from_slice(&digest_bytes(&ls.owner));
                out.extend_from_slice(&digest_bytes(&ls.lk));
                out.extend_from_slice(&ls.amount.to_le_bytes());
            }
            _ => out.push(0),
        }
        let proof = self.proof.to_bytes();
        out.extend_from_slice(&(proof.len() as u32).to_le_bytes());
        out.extend_from_slice(&proof);
        if self.era != 0 {
            out.extend_from_slice(&self.era.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_POOL_TX_BYTES {
            return None;
        }
        let mut r = Reader(bytes, 0);
        let root = r.digest()?;
        let nn = r.u8()?;
        if nn > 2 {
            return None;
        }
        let nullifiers = (0..nn).map(|_| r.digest()).collect::<Option<Vec<_>>>()?;
        let no = r.u8()?;
        if !(1..=2).contains(&no) {
            return None;
        }
        let outputs = (0..no).map(|_| r.note()).collect::<Option<Vec<_>>>()?;
        let fee = r.u64()?;
        let deposit = match r.u8()? {
            0 => None,
            1 => {
                let from = r.address()?;
                let amount = r.u64()?;
                let scheme = SignatureScheme::from_u8(r.u8()?)?;
                let root = Hash32(r.take(32)?.try_into().ok()?);
                let len = r.u32()?;
                if len > xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES {
                    return None;
                }
                Some(Deposit {
                    from,
                    amount,
                    public_key: PublicKey {
                        scheme,
                        merkle_root: root,
                    },
                    signature: r.take(len)?.to_vec(),
                })
            }
            _ => return None,
        };
        let (withdrawal, legacy_sweep) = match r.u8()? {
            0 => (None, None),
            1 => (
                Some(Withdrawal {
                    to: r.address()?,
                    amount: r.u64()?,
                }),
                None,
            ),
            2 => {
                let account = r.address()?;
                let owner = r.digest()?;
                let lk = r.digest()?;
                let amount = r.u64()?;
                if amount == 0 || deposit.is_some() || no != 1 || nn == 0 {
                    return None;
                }
                (
                    None,
                    Some(LegacyPoolSweep {
                        account,
                        owner,
                        lk,
                        amount,
                    }),
                )
            }
            _ => return None,
        };
        let plen = r.u32()?;
        let proof = StarkProof::from_bytes(r.take(plen)?)?;
        // The era trailer: absent for era 0, and never an encoded 0 (one encoding per tx).
        let era = if r.1 == bytes.len() {
            0
        } else {
            let e = u32::try_from(r.u32()?).ok()?;
            if e == 0 {
                return None;
            }
            e
        };
        (r.1 == bytes.len()).then_some(Self {
            root,
            era,
            nullifiers,
            outputs,
            fee,
            deposit,
            withdrawal,
            legacy_sweep,
            proof,
        })
    }

    /// The deposit signature, parsed.
    pub fn deposit_signature(&self) -> Option<Signature> {
        Signature::from_bytes(&self.deposit.as_ref()?.signature)
    }
}

fn binding_of(
    chain: &ChainDomain,
    outputs: &[EncryptedNote],
    fee: u64,
    deposit: Option<&Deposit>,
    withdrawal: Option<&Withdrawal>,
    legacy_sweep: Option<&LegacyPoolSweep>,
) -> [u8; 32] {
    let mut b = Vec::new();
    outputs.iter().for_each(|n| encode_note(n, &mut b));
    b.extend_from_slice(&fee.to_le_bytes());
    if let Some(d) = deposit {
        b.push(1);
        b.extend_from_slice(d.from.as_bytes());
        b.extend_from_slice(&d.amount.to_le_bytes());
        b.push(d.public_key.scheme as u8);
        b.extend_from_slice(d.public_key.merkle_root.as_bytes());
    } else {
        b.push(0);
    }
    if let Some(w) = withdrawal {
        b.push(1);
        b.extend_from_slice(w.to.as_bytes());
        b.extend_from_slice(&w.amount.to_le_bytes());
    } else if let Some(ls) = legacy_sweep {
        b.push(2);
        b.extend_from_slice(ls.account.as_bytes());
        b.extend_from_slice(&digest_bytes(&ls.owner));
        b.extend_from_slice(&digest_bytes(&ls.lk));
        b.extend_from_slice(&ls.amount.to_le_bytes());
    } else {
        b.push(0);
    }
    chain_domain_hash("XCR.POOL.TX.BINDING.V2", chain, &[&b]).0
}

/// Builds and proves a transaction for the network `chain`. For a deposit, sign
/// [`PoolTx::tx_id`] with the Pocket key and put the signature in `deposit.signature` afterwards.
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx(
    chain: &ChainDomain,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_pool_tx_in_era(
        chain, 0, root, inputs, outputs, fee, deposit, withdrawal, seed,
    )
}

/// [`build_pool_tx`] spending notes of note-tree era `era` (`root` is a root of that era;
/// each input's `position` is its index within the era).
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_in_era(
    chain: &ChainDomain,
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    let enc: Vec<EncryptedNote> = outputs.iter().map(|(_, e)| e.clone()).collect();
    let notes: Vec<Note> = outputs.iter().map(|(n, _)| n.clone()).collect();
    let binding = binding_of(
        chain,
        &enc,
        fee,
        deposit.as_ref(),
        withdrawal.as_ref(),
        None,
    );
    let (statement, proof) = prove_spend_in_era(era, root, inputs, &notes, binding, seed)?;
    let tx = PoolTx {
        root,
        era,
        nullifiers: statement.nullifiers.clone(),
        outputs: enc,
        fee,
        deposit,
        withdrawal,
        legacy_sweep: None,
        proof,
    };
    // The proven balance must be the one the public amounts describe.
    if tx.value_balance() != Some(statement.value_balance) {
        return Err(StarkError::InvalidTrace(
            "inputs - outputs must equal withdrawal + fee - deposit",
        ));
    }
    Ok(tx)
}

/// Builds and proves a **Branch-B Estate / Legacy Sweep** transaction (`legacy_sweep: Some(...)`)
/// using only a [`crate::pool::LegacySweepKey`] (without `ask`). `100%` of `sum(inputs) - fee` is
/// forced into `LegacyPoolSweep.amount`, with a zero-value dummy note to satisfy circuit arity.
pub fn build_legacy_sweep_pool_tx(
    chain: &ChainDomain,
    root: Digest,
    account: Address,
    inputs: &[LegacySweepInput],
    dummy_output: (Note, EncryptedNote),
    fee: u64,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_legacy_sweep_pool_tx_in_era(chain, 0, root, account, inputs, dummy_output, fee, seed)
}

/// [`build_legacy_sweep_pool_tx`] sweeping notes of note-tree era `era`.
#[allow(clippy::too_many_arguments)]
pub fn build_legacy_sweep_pool_tx_in_era(
    chain: &ChainDomain,
    era: u32,
    root: Digest,
    account: Address,
    inputs: &[LegacySweepInput],
    dummy_output: (Note, EncryptedNote),
    fee: u64,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    if inputs.is_empty() || dummy_output.0.value != 0 {
        return Err(StarkError::InvalidTrace(
            "legacy sweep requires 1-2 inputs and a 0-value dummy output",
        ));
    }
    let total_in: u64 = inputs
        .iter()
        .try_fold(0u64, |s, i| s.checked_add(i.note.value))
        .ok_or(StarkError::InvalidTrace("legacy sweep input sum overflow"))?;
    let amount = total_in
        .checked_sub(fee)
        .filter(|&a| a > 0)
        .ok_or(StarkError::InvalidTrace(
            "legacy sweep input total must exceed fee",
        ))?;
    let owner = inputs[0].note.owner;
    let lk = crate::pool::legacy_auth_key(&inputs[0].lsk);
    let ls = LegacyPoolSweep {
        account,
        owner,
        lk,
        amount,
    };
    let enc = vec![dummy_output.1];
    let binding = binding_of(chain, &enc, fee, None, None, Some(&ls));
    let (statement, proof) =
        prove_legacy_sweep_in_era(era, root, inputs, &dummy_output.0, binding, seed)?;
    let tx = PoolTx {
        root,
        era,
        nullifiers: statement.nullifiers.clone(),
        outputs: enc,
        fee,
        deposit: None,
        withdrawal: None,
        legacy_sweep: Some(ls),
        proof,
    };
    if tx.value_balance() != Some(statement.value_balance) {
        return Err(StarkError::InvalidTrace("legacy sweep balance mismatch"));
    }
    Ok(tx)
}

/// `xcrshield1_<hex: owner (32) ‖ ML-KEM-768 encapsulation key (1,184)>`.
pub const SHIELDED_ADDRESS_PREFIX: &str = "xcrshield1_";

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn address_to_uri(a: &crate::pool::ShieldedAddress) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let owner_bytes = digest_bytes(&a.owner);
    let raw_len = owner_bytes.len() + a.kem_ek.len();
    let mut out = Vec::with_capacity(SHIELDED_ADDRESS_PREFIX.len() + raw_len * 2);
    out.extend_from_slice(SHIELDED_ADDRESS_PREFIX.as_bytes());
    for &b in owner_bytes.iter().chain(&a.kem_ek) {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
    String::from_utf8(out).expect("ASCII hex URI")
}

pub fn address_from_uri(uri: &str) -> Option<crate::pool::ShieldedAddress> {
    let hex = uri.trim().strip_prefix(SHIELDED_ADDRESS_PREFIX)?.as_bytes();
    let expected_raw_len = 32 + xcr_crypto::ML_KEM_768.encapsulation_key_bytes;
    if hex.len() != 2 * expected_raw_len {
        return None;
    }
    let mut raw = Vec::with_capacity(expected_raw_len);
    for pair in hex.as_chunks::<2>().0 {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        raw.push((hi << 4) | lo);
    }
    let owner = digest_from_bytes(&raw[..32])?;
    let kem_ek = raw[32..].to_vec();
    xcr_crypto::ML_KEM_768
        .check_encapsulation_key(&kem_ek)
        .then_some(crate::pool::ShieldedAddress { owner, kem_ek })
}
