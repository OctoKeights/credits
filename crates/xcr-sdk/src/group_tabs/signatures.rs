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

//! The payer's signature on an expense and the other members' countersignatures.

use super::*;

/// One member's signature on an entry's digest. It verifies from the public key alone, with no
/// chain state, so it can be checked offline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpenseSignature {
    pub pubkey: PublicKey,
    pub sig: Vec<u8>,
}

impl ExpenseSignature {
    /// The address that signed.
    pub fn signer(&self) -> Address {
        self.pubkey.to_address()
    }

    pub(super) fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.pubkey.scheme as u8);
        out.extend_from_slice(self.pubkey.merkle_root.as_bytes());
        put_bytes16(out, &self.sig);
    }

    pub(super) fn decode_from(r: &mut Reader<'_>) -> Option<Self> {
        let scheme = SignatureScheme::from_u8(r.u8()?)?;
        let merkle_root = r.hash()?;
        let sig = r.bytes16()?;
        (!sig.is_empty() && sig.len() <= HYBRID_SIGNATURE_WITH_KEY_BYTES).then(|| Self {
            pubkey: PublicKey {
                scheme,
                merkle_root,
            },
            sig: sig.to_vec(),
        })
    }
}

/// Signs `expense` with the wallet's pocket key. The wallet must be its payer or one of its
/// debtors.
pub fn sign_expense(seed: &[u8; 32], expense: &Expense) -> Result<ExpenseSignature, TabError> {
    let mut kp = pocket_keypair(seed);
    if !expense.required_signers()?.contains(&kp.address()) {
        return Err(TabError::NotAParty);
    }
    let sig = sign_self_contained(&mut kp, expense.digest().as_bytes());
    Ok(ExpenseSignature {
        pubkey: kp.public_key(),
        sig,
    })
}

/// An entry with the signatures collected so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedExpense {
    pub expense: Expense,
    /// In ascending signer order, at most one per signer.
    pub(super) signatures: Vec<ExpenseSignature>,
}

impl SignedExpense {
    /// The entry with no signatures yet.
    pub fn new(expense: Expense) -> Self {
        Self {
            expense,
            signatures: Vec::new(),
        }
    }

    pub fn id(&self) -> Hash32 {
        self.expense.id()
    }

    pub fn signatures(&self) -> &[ExpenseSignature] {
        &self.signatures
    }

    /// Checks one signature against this entry and returns who signed.
    pub(super) fn check_signature(&self, s: &ExpenseSignature) -> Result<Address, TabError> {
        let signer = s.signer();
        if !self.expense.required_signers()?.contains(&signer) {
            return Err(TabError::WrongSigner(signer));
        }
        if s.sig.len() > HYBRID_SIGNATURE_WITH_KEY_BYTES
            || !verify_pocket_sig(&s.pubkey, &signer, &self.expense.digest(), &s.sig)
        {
            return Err(TabError::BadSignature(signer));
        }
        Ok(signer)
    }

    /// Adds a signature after checking it. `Ok(false)` if that signer had already signed.
    pub fn add_signature(&mut self, s: ExpenseSignature) -> Result<bool, TabError> {
        let signer = self.check_signature(&s)?;
        match self
            .signatures
            .binary_search_by_key(&signer, ExpenseSignature::signer)
        {
            Ok(_) => Ok(false),
            Err(at) => {
                self.signatures.insert(at, s);
                Ok(true)
            }
        }
    }

    /// Signs with the wallet's pocket key and adds the signature.
    pub fn sign(&mut self, seed: &[u8; 32]) -> Result<bool, TabError> {
        let s = sign_expense(seed, &self.expense)?;
        self.add_signature(s)
    }

    /// Takes in the signatures another copy of the same entry has, and returns how many were
    /// new.
    pub fn merge(&mut self, other: &SignedExpense) -> Result<usize, TabError> {
        if other.id() != self.id() {
            return Err(TabError::WrongGroup);
        }
        let mut merged = self.clone();
        let mut added = 0;
        for s in &other.signatures {
            if merged.add_signature(s.clone())? {
                added += 1;
            }
        }
        *self = merged;
        Ok(added)
    }

    /// Who still has to sign, in ascending address order.
    pub fn missing_signers(&self) -> Result<Vec<Address>, TabError> {
        let have: BTreeSet<Address> = self
            .signatures
            .iter()
            .map(ExpenseSignature::signer)
            .collect();
        let mut need = self.expense.required_signers()?;
        need.retain(|a| !have.contains(a));
        Ok(need)
    }

    /// Whether the payer and every debtor have signed.
    pub fn is_complete(&self) -> bool {
        self.missing_signers().is_ok_and(|m| m.is_empty())
    }

    /// Checks everything except that all signatures are present: the entry is for `group`, is
    /// well-formed, names only members, and every signature on it is from the payer or a debtor,
    /// is valid, and appears once.
    pub fn verify_partial(&self, group: &Group) -> Result<(), TabError> {
        if self.expense.group_id != group.id {
            return Err(TabError::WrongGroup);
        }
        self.expense.validate()?;
        if !group.is_member(&self.expense.payer) {
            return Err(TabError::NotAMember(self.expense.payer));
        }
        if let Some(stranger) = self
            .expense
            .split
            .addresses()
            .into_iter()
            .find(|a| !group.is_member(a))
        {
            return Err(TabError::NotAMember(stranger));
        }
        let mut seen = BTreeSet::new();
        for s in &self.signatures {
            let signer = self.check_signature(s)?;
            if !seen.insert(signer) {
                return Err(TabError::DuplicateSignature(signer));
            }
        }
        Ok(())
    }

    /// Checks the entry in full: [`verify_partial`](Self::verify_partial), and the payer and
    /// every debtor have signed.
    pub fn verify(&self, group: &Group) -> Result<(), TabError> {
        self.verify_partial(group)?;
        match self.missing_signers()?.first() {
            Some(missing) => Err(TabError::MissingSignature(*missing)),
            None => Ok(()),
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_bytes16(&mut out, &self.expense.encode());
        out.push(self.signatures.len() as u8);
        for s in &self.signatures {
            s.encode_into(&mut out);
        }
        out
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self, TabError> {
        let mut r = Reader::new(raw);
        let expense = Expense::decode(r.bytes16().ok_or(TabError::BadCode)?)?;
        let count = usize::from(r.u8().ok_or(TabError::BadCode)?);
        if count > MAX_GROUP_MEMBERS {
            return Err(TabError::BadCode);
        }
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            signatures.push(ExpenseSignature::decode_from(&mut r).ok_or(TabError::BadCode)?);
        }
        if !r.done() {
            return Err(TabError::BadCode);
        }
        signatures.sort_by_key(ExpenseSignature::signer);
        Ok(Self {
            expense,
            signatures,
        })
    }

    /// The entry and its signatures so far as one code. What it decodes to is checked with
    /// [`verify`](Self::verify) or [`verify_partial`](Self::verify_partial) before use.
    pub fn to_code(&self) -> String {
        format!("{GROUP_EXPENSE_PREFIX}{}", b64url_encode(&self.encode()))
    }

    pub fn from_code(code: &str) -> Result<Self, TabError> {
        Self::decode(&code_body(code, GROUP_EXPENSE_PREFIX)?)
    }
}

/// One member's signature on one entry, as a code short enough to send back by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Countersignature {
    pub group_id: Hash32,
    pub entry_id: Hash32,
    pub signature: ExpenseSignature,
}

impl Countersignature {
    /// Signs `expense` with the wallet's pocket key.
    pub fn sign(seed: &[u8; 32], expense: &Expense) -> Result<Self, TabError> {
        Ok(Self {
            group_id: expense.group_id,
            entry_id: expense.id(),
            signature: sign_expense(seed, expense)?,
        })
    }

    pub fn to_code(&self) -> String {
        let mut raw = Vec::with_capacity(100 + self.signature.sig.len());
        raw.push(FORMAT_VERSION);
        raw.extend_from_slice(self.group_id.as_bytes());
        raw.extend_from_slice(self.entry_id.as_bytes());
        self.signature.encode_into(&mut raw);
        format!("{GROUP_SIGNATURE_PREFIX}{}", b64url_encode(&raw))
    }

    pub fn from_code(code: &str) -> Result<Self, TabError> {
        let raw = code_body(code, GROUP_SIGNATURE_PREFIX)?;
        let read = || -> Option<Self> {
            let mut r = Reader::new(&raw);
            if r.u8()? != FORMAT_VERSION {
                return None;
            }
            let group_id = r.hash()?;
            let entry_id = r.hash()?;
            let signature = ExpenseSignature::decode_from(&mut r)?;
            r.done().then_some(Self {
                group_id,
                entry_id,
                signature,
            })
        };
        read().ok_or(TabError::BadCode)
    }
}
