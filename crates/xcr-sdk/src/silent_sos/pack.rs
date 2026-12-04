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

//! What an owner hands a guardian ahead of time: signed cancellations and the pack that carries
//! them.

use super::*;
use xcr_types::ChainDomain;

/// The vault owner's signed cancellation of one withdrawal number, made before that withdrawal
/// exists. Whoever holds it can cancel that one withdrawal while it is queued, and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelTicket {
    pub withdrawal_id: u64,
    pub salt: [u8; 16],
    /// The owner's account-key signature over [`Self::tx_id`].
    pub signature: Vec<u8>,
}

impl CancelTicket {
    /// Signs the cancellation of `withdrawal_id` with the vault owner's account key.
    pub fn sign(
        chain: &ChainDomain,
        owner: &mut Keypair,
        withdrawal_id: u64,
        salt: [u8; 16],
    ) -> Self {
        let digest =
            vault_emergency_cancel_digest(chain, &owner.address(), withdrawal_id, false, &salt);
        Self {
            withdrawal_id,
            salt,
            signature: sign_vault_or_legacy_owner(owner, &digest),
        }
    }

    /// The cancellation's transaction id: what the network checks the signature against.
    pub fn tx_id(&self, chain: &ChainDomain, owner: &Address) -> Hash32 {
        vault_emergency_cancel_digest(chain, owner, self.withdrawal_id, false, &self.salt)
    }

    /// `true` if the network would accept this as `owner_pubkey`'s own cancellation.
    pub fn verify(&self, chain: &ChainDomain, owner_pubkey: &PublicKey) -> bool {
        let owner = owner_pubkey.to_address();
        verify_owner_or_guardian_sig(
            &owner,
            owner_pubkey,
            false,
            None,
            &self.tx_id(chain, &owner),
            &self.signature,
        )
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.withdrawal_id.to_le_bytes());
        out.extend_from_slice(&self.salt);
        put_bytes16(out, &self.signature);
    }

    pub(super) fn decode(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            withdrawal_id: r.u64()?,
            salt: r.arr()?,
            signature: r.bytes16()?.to_vec(),
        })
    }
}

/// What an owner gives one guardian at enrolment: which vault, the secret their messages are
/// authenticated with, and the signed cancellations. Sealed to the guardian's private address,
/// so it can travel by any means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianPack {
    /// What the owner calls themself, for the guardian's list.
    pub owner_label: String,
    /// The account key of the vault to guard. Its address is the vault's owner.
    pub owner_pubkey: PublicKey,
    /// Authenticates this owner's messages to this guardian.
    pub key: [u8; 32],
    pub tickets: Vec<CancelTicket>,
    pub created_unix: u64,
}

impl GuardianPack {
    /// Makes a pack: signs `count` cancellations, for withdrawal numbers `first_id` onward, with
    /// the vault owner's account key. `salts` gives each cancellation's salt.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        chain: &ChainDomain,
        owner: &mut Keypair,
        owner_label: &str,
        key: [u8; 32],
        first_id: u64,
        count: u16,
        mut salts: impl FnMut() -> [u8; 16],
        created_unix: u64,
    ) -> Result<Self, SosError> {
        check_label(owner_label)?;
        if count == 0 || count > MAX_SOS_TICKETS || first_id == 0 {
            return Err(SosError::BadTicketCount);
        }
        let tickets = (0..u64::from(count))
            .map(|i| CancelTicket::sign(chain, owner, first_id.saturating_add(i), salts()))
            .collect();
        Ok(Self {
            owner_label: owner_label.trim().to_owned(),
            owner_pubkey: owner.public_key(),
            key,
            tickets,
            created_unix,
        })
    }

    /// The vault's owner.
    pub fn owner(&self) -> Address {
        self.owner_pubkey.to_address()
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.tickets.len() * 5_500);
        out.push(PACK_VERSION);
        put_str8(&mut out, &self.owner_label);
        put_pubkey(&mut out, &self.owner_pubkey);
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.created_unix.to_le_bytes());
        out.extend_from_slice(&(self.tickets.len() as u16).to_le_bytes());
        for t in &self.tickets {
            t.encode(&mut out);
        }
        out
    }

    pub(super) fn decode(raw: &[u8]) -> Option<Self> {
        let mut r = Reader::new(raw);
        if r.u8()? != PACK_VERSION {
            return None;
        }
        let owner_label = r.str8()?;
        let owner_pubkey = r.pubkey()?;
        let key = r.arr()?;
        let created_unix = r.u64()?;
        let n = r.u16()?;
        if n == 0 || n > MAX_SOS_TICKETS {
            return None;
        }
        let tickets = (0..n)
            .map(|_| CancelTicket::decode(&mut r))
            .collect::<Option<Vec<_>>>()?;
        r.done().then_some(Self {
            owner_label,
            owner_pubkey,
            key,
            tickets,
            created_unix,
        })
    }

    /// Seals the pack to the guardian's private address and returns it as text
    /// ([`SOS_PACK_PREFIX`] and url-safe base64). `entropy` must be fresh random bytes.
    pub fn seal(&self, to: &StealthMetaAddress, entropy: [u8; 32]) -> Result<String, SosError> {
        let eph = domain_hash("XCR.SOS.PACK_EPHEMERAL.V1", &[&entropy]).0;
        let (output, _, memo_key) =
            derive_stealth_output_with_memo_key(to, &eph).ok_or(SosError::BadAddress)?;
        let key = domain_hash("XCR.SOS.PACK_KEY.V1", &[&memo_key]).0;
        let nonce_src = domain_hash("XCR.SOS.PACK_NONCE.V1", &[&entropy]).0;
        let nonce: [u8; 12] = nonce_src[..12].try_into().expect("12 bytes");
        let mut body = self.encode();
        let tag = seal_in_place(&key, &nonce, PACK_AAD, &mut body);

        let mut raw = Vec::with_capacity(32 + 1 + 32 + STEALTH_KEM_CT_BYTES + 28 + body.len());
        raw.extend_from_slice(&output.ephemeral_pub);
        raw.push(output.view_tag);
        raw.extend_from_slice(output.one_time_address.as_bytes());
        raw.extend_from_slice(&output.kem_ciphertext);
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&body);
        raw.extend_from_slice(&tag);
        Ok(format!("{SOS_PACK_PREFIX}{}", b64url_encode(&raw)))
    }

    /// Opens a pack sealed to `guardian`'s private address and checks every cancellation in it
    /// is signed by the vault's own key.
    pub fn open(
        chain: &ChainDomain,
        code: &str,
        guardian: &StealthKeypair,
    ) -> Result<Self, SosError> {
        let text = code
            .trim()
            .strip_prefix(SOS_PACK_PREFIX)
            .ok_or(SosError::Malformed)?;
        let raw = b64url_decode(text).ok_or(SosError::Malformed)?;
        let mut r = Reader::new(&raw);
        let head = (|| {
            Some(StealthOutput {
                ephemeral_pub: r.arr()?,
                view_tag: r.u8()?,
                one_time_address: Address(r.arr()?),
                kem_ciphertext: r.take(STEALTH_KEM_CT_BYTES)?.to_vec(),
            })
        })()
        .ok_or(SosError::Malformed)?;
        let nonce: [u8; 12] = r.arr().ok_or(SosError::Malformed)?;
        let rest = r.rest();
        if rest.len() < 16 {
            return Err(SosError::Malformed);
        }
        let (ct, tag) = rest.split_at(rest.len() - 16);
        let tag: [u8; 16] = tag.try_into().expect("16 bytes");
        let (_, memo_key) = guardian
            .scan_and_open_with_memo_key(&head)
            .ok_or(SosError::Malformed)?;
        let key = domain_hash("XCR.SOS.PACK_KEY.V1", &[&memo_key]).0;
        let mut body = ct.to_vec();
        if !open_in_place(&key, &nonce, PACK_AAD, &mut body, &tag) {
            return Err(SosError::Malformed);
        }
        let pack = Self::decode(&body).ok_or(SosError::Malformed)?;
        check_label(&pack.owner_label).map_err(|_| SosError::Malformed)?;
        if pack.owner_pubkey.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
            || !pack
                .tickets
                .iter()
                .all(|t| t.verify(chain, &pack.owner_pubkey))
        {
            return Err(SosError::BadSignature);
        }
        Ok(pack)
    }
}
