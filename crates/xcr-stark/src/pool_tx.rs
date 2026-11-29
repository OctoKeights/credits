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
//! The proof's `binding` is a hash of everything else (fee, deposit and withdrawal details, and
//! every ciphertext byte), so none of it can be changed without a new proof. A deposit is also
//! signed by the depositing Pocket's hybrid key over [`PoolTx::tx_id`].

use xcr_crypto::{PublicKey, Signature, SignatureScheme, domain_hash};
use xcr_types::{Address, Hash32};

use crate::pool::{EncryptedNote, MAX_MEMO_BYTES, Note, digest_bytes, digest_from_bytes};
use crate::pool_air::{SpendInput, SpendStatement, prove_spend, verify_spend};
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTx {
    pub root: Digest,
    pub nullifiers: Vec<Digest>,
    pub outputs: Vec<EncryptedNote>,
    pub fee: u64,
    pub deposit: Option<Deposit>,
    pub withdrawal: Option<Withdrawal>,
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
    /// `withdrawal + fee - deposit`, if it fits.
    pub fn value_balance(&self) -> Option<i64> {
        let w = i128::from(self.withdrawal.map_or(0, |w| w.amount));
        let d = i128::from(self.deposit.as_ref().map_or(0, |d| d.amount));
        i64::try_from(w + i128::from(self.fee) - d).ok()
    }

    /// Everything outside the proof's statement, hashed into the statement.
    pub fn binding(&self) -> [u8; 32] {
        binding_of(
            &self.outputs,
            self.fee,
            self.deposit.as_ref(),
            self.withdrawal.as_ref(),
        )
    }

    pub fn statement(&self) -> Option<SpendStatement> {
        Some(SpendStatement {
            root: self.root,
            nullifiers: self.nullifiers.clone(),
            commitments: self.outputs.iter().map(|o| o.cm).collect(),
            value_balance: self.value_balance()?,
            binding: self.binding(),
        })
    }

    /// The transaction's identity: its statement (including the binding). Deposits sign it.
    pub fn tx_id(&self) -> Hash32 {
        let mut b = Vec::new();
        b.extend_from_slice(&digest_bytes(&self.root));
        for d in self
            .nullifiers
            .iter()
            .chain(self.outputs.iter().map(|o| &o.cm))
        {
            b.extend_from_slice(&digest_bytes(d));
        }
        domain_hash("XCR.POOL.TX.ID.V1", &[&b, &self.binding()])
    }

    /// Checks the proof against the statement (not ledger state: roots, nullifiers, balances
    /// and the deposit signature are the node's job).
    pub fn verify_proof(&self) -> Result<(), VerifyError> {
        let st = self.statement().ok_or(VerifyError::BadStatement)?;
        verify_spend(&st, &self.proof)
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
        match &self.withdrawal {
            Some(w) => {
                out.push(1);
                out.extend_from_slice(w.to.as_bytes());
                out.extend_from_slice(&w.amount.to_le_bytes());
            }
            None => out.push(0),
        }
        let proof = self.proof.to_bytes();
        out.extend_from_slice(&(proof.len() as u32).to_le_bytes());
        out.extend_from_slice(&proof);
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
        let withdrawal = match r.u8()? {
            0 => None,
            1 => Some(Withdrawal {
                to: r.address()?,
                amount: r.u64()?,
            }),
            _ => return None,
        };
        let plen = r.u32()?;
        let proof = StarkProof::from_bytes(r.take(plen)?)?;
        (r.1 == bytes.len()).then_some(Self {
            root,
            nullifiers,
            outputs,
            fee,
            deposit,
            withdrawal,
            proof,
        })
    }

    /// The deposit signature, parsed.
    pub fn deposit_signature(&self) -> Option<Signature> {
        Signature::from_bytes(&self.deposit.as_ref()?.signature)
    }
}

fn binding_of(
    outputs: &[EncryptedNote],
    fee: u64,
    deposit: Option<&Deposit>,
    withdrawal: Option<&Withdrawal>,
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
    } else {
        b.push(0);
    }
    domain_hash("XCR.POOL.TX.BINDING.V1", &[&b]).0
}

/// Builds and proves a transaction. For a deposit, sign [`PoolTx::tx_id`] with the Pocket key
/// and put the signature in `deposit.signature` afterwards.
pub fn build_pool_tx(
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
    let binding = binding_of(&enc, fee, deposit.as_ref(), withdrawal.as_ref());
    let (statement, proof) = prove_spend(root, inputs, &notes, binding, seed)?;
    let tx = PoolTx {
        root,
        nullifiers: statement.nullifiers.clone(),
        outputs: enc,
        fee,
        deposit,
        withdrawal,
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

/// `xcrshield1_<hex: owner (32) ‖ ML-KEM-768 encapsulation key (1,184)>`.
pub const SHIELDED_ADDRESS_PREFIX: &str = "xcrshield1_";

pub fn address_to_uri(a: &crate::pool::ShieldedAddress) -> String {
    let mut raw = digest_bytes(&a.owner).to_vec();
    raw.extend_from_slice(&a.kem_ek);
    let mut s = String::with_capacity(SHIELDED_ADDRESS_PREFIX.len() + raw.len() * 2);
    s.push_str(SHIELDED_ADDRESS_PREFIX);
    for b in raw {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn address_from_uri(uri: &str) -> Option<crate::pool::ShieldedAddress> {
    let hex = uri.trim().strip_prefix(SHIELDED_ADDRESS_PREFIX)?;
    if hex.len() != 2 * (32 + xcr_crypto::ML_KEM_768.encapsulation_key_bytes) {
        return None;
    }
    let raw: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    let owner = digest_from_bytes(&raw[..32])?;
    let kem_ek = raw[32..].to_vec();
    xcr_crypto::ML_KEM_768
        .check_encapsulation_key(&kem_ek)
        .then_some(crate::pool::ShieldedAddress { owner, kem_ek })
}
