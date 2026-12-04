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

//! The records carried by the key rotation messages (`NodeRpcRequest` tags 213-215,
//! `NodeRpcResponse` tag 126, `docs/KEY_ROTATION_PLAN.md`) and the layout of each. The
//! messages themselves are lines of `rpc/request_table.rs` and `rpc/response_table.rs`.
//!
//! Nodes refuse both operations until a signalled upgrade switches key rotation on
//! (`xcr_consensus::KeyRotationRules`).

use xcr_codec::struct_codec;
use xcr_contracts::key_rotation::KeyRecord;
use xcr_contracts::wire::{Addr, Amt, Epoch, ExactBytes, Flag, Hash, Opt, Pubkey, Sig, U32};
use xcr_crypto::{
    FORS_SIGNATURE_BYTES, ForsStatelessPublicKey, ForsStatelessSignature, KeyRotationCert,
    PublicKey, RotationAuth, Signature,
};
use xcr_types::{Address, Amount, EpochId, Hash32};

/// A key rotation certificate (`xcr_crypto::KeyRotationCert`) as it travels: exactly one of
/// `outgoing_sig` (signed by the key going out) and `escape` (the escape key's root and its
/// hash-only signature) is present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotationWire {
    pub account: Address,
    pub generation: u32,
    pub previous_pubkey: PublicKey,
    pub new_pubkey: PublicKey,
    pub effective_epoch: EpochId,
    pub outgoing_sig: Option<Vec<u8>>,
    pub escape: Option<(Hash32, Vec<u8>)>,
    pub new_key_pop_sig: Vec<u8>,
}

impl KeyRotationWire {
    /// The certificate as it travels.
    pub fn from_cert(cert: &KeyRotationCert) -> Self {
        let (outgoing_sig, escape) = match &cert.auth {
            RotationAuth::OutgoingSpendKey(sig) => (Some(sig.to_bytes()), None),
            RotationAuth::PostLatticeEscape {
                escape_pubkey,
                escape_sig,
            } => (None, Some((escape_pubkey.root, escape_sig.to_bytes()))),
        };
        Self {
            account: cert.account,
            generation: cert.generation,
            previous_pubkey: cert.previous_pubkey,
            new_pubkey: cert.new_pubkey,
            effective_epoch: cert.effective_epoch,
            outgoing_sig,
            escape,
            new_key_pop_sig: cert.new_key_pop_sig.to_bytes(),
        }
    }

    /// The certificate, or `None` if its signatures do not parse or it carries both or
    /// neither kind of authorisation.
    pub fn to_cert(&self) -> Option<KeyRotationCert> {
        let auth = match (&self.outgoing_sig, &self.escape) {
            (Some(sig), None) => RotationAuth::OutgoingSpendKey(Signature::from_bytes(sig)?),
            (None, Some((root, sig))) => RotationAuth::PostLatticeEscape {
                escape_pubkey: ForsStatelessPublicKey { root: *root },
                escape_sig: ForsStatelessSignature::from_bytes(sig)?,
            },
            _ => return None,
        };
        Some(KeyRotationCert {
            account: self.account,
            generation: self.generation,
            previous_pubkey: self.previous_pubkey,
            new_pubkey: self.new_pubkey,
            effective_epoch: self.effective_epoch,
            auth,
            new_key_pop_sig: Signature::from_bytes(&self.new_key_pop_sig)?,
        })
    }
}

/// Registers the account's hash-only escape key, signed by its active key
/// (`xcr_contracts::key_rotation::escape_root_register_digest_for`). `escape_signed_only` opts the
/// account into accepting only key changes signed by the escape key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscapeKeyRegistrationWire {
    pub tx_id: Hash32,
    pub account: Address,
    pub pubkey: PublicKey,
    pub escape_root: Hash32,
    pub fee: Amount,
    pub escape_signed_only: bool,
    pub sig: Vec<u8>,
}

struct_codec! {
    /// A key rotation certificate.
    pub(crate) KeyRotation for KeyRotationWire {
        account: Addr, generation: U32, previous_pubkey: Pubkey, new_pubkey: Pubkey,
        effective_epoch: Epoch, outgoing_sig: Opt(Sig),
        escape: Opt((Hash, ExactBytes(FORS_SIGNATURE_BYTES))), new_key_pop_sig: Sig,
    }
}

struct_codec! {
    /// An escape key registration.
    pub(crate) EscapeRegistration for EscapeKeyRegistrationWire {
        tx_id: Hash, account: Addr, pubkey: Pubkey, escape_root: Hash, fee: Amt,
        escape_signed_only: Flag, sig: Sig,
    }
}

struct_codec! {
    /// An account's key record.
    pub(crate) KeyRec for KeyRecord {
        generation: U32, active_pubkey: Pubkey, escape_root: Opt(Hash), escape_signed_only: Flag,
    }
}
