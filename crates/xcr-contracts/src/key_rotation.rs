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

//! **Changing an account's key without changing its address.**
//!
//! An account's address is the hash of the key it was first opened with. Until an account
//! rotates, "this key may act for this address" means exactly "this key hashes to this
//! address". After a rotation that is no longer true: the address stays, the key is another,
//! and the first key must stop working. So the ledger keeps a [`KeyRecord`] for each account
//! that has rotated, and every handler asks one question, [`authorised_spend_key`], instead of
//! comparing a hash.
//!
//! A rotation is a [`KeyRotationCert`] (`xcr-crypto`): it names the account, the next
//! generation number, the key going out and the key coming in, and carries two signatures over
//! one digest: the incoming key's (so nobody rotates to a key they do not hold) and either the
//! outgoing key's or a signature under the account's *escape root*, a hash-only key the owner
//! registered beforehand for the day the account's signature algorithms are broken.
//! [`check_key_rotation`] is the whole rule.
//!
//! **A certificate can be used once.** It is accepted only for the generation after the stored
//! one and only when its outgoing key is the active key, and accepting it raises the stored
//! generation, so the same certificate is refused ever after. A certificate that was signed and
//! never sent goes stale: it is accepted only in seals within a fixed number of epochs of the
//! epoch it names ([`RotationLimits`]).

use xcr_crypto::{
    ForsStatelessKeypair, ForsStatelessPublicKey, KeyRotationCert, Keypair, PublicKey,
    RotationAuth, Signature, SignatureScheme, chain_domain_hash, domain_hash,
};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32};

/// What the ledger keeps for an account whose key is no longer simply "the key that hashes to
/// the address": one that has rotated, or has registered an escape root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    /// How many rotations the account has made. 0 for an account that has only registered an
    /// escape root.
    pub generation: u32,
    /// The one key that may act for the account. 33 bytes on disk: scheme and root.
    pub active_pubkey: PublicKey,
    /// The root of the account's hash-only escape key, if it registered one.
    pub escape_root: Option<Hash32>,
    /// The owner chose, when registering the escape key, to accept only key changes signed by
    /// it: a change signed by the outgoing key is refused for this account
    /// ([`KeyRotationError::OutgoingKeyNotAccepted`]).
    pub escape_signed_only: bool,
}

/// Domain tag of [`key_record_commitment`].
pub const KEY_RECORD_COMMITMENT_TAG: &str = "XCR.ACCOUNT.KEY_RECORD.V1";

/// What an account's Pocket commits to in its reserved slot (`PocketState::aux_commitment`):
/// the hash of its key record, so the state root commits to who may act for the account. An
/// account with no record keeps the slot at zero, as every Pocket had before rotation existed.
pub fn key_record_commitment(account: &Address, record: Option<&KeyRecord>) -> Hash32 {
    let Some(r) = record else {
        return Hash32::ZERO;
    };
    let (has_escape, escape) = match r.escape_root {
        Some(root) => (1u8, root),
        None => (0u8, Hash32::ZERO),
    };
    domain_hash(
        KEY_RECORD_COMMITMENT_TAG,
        &[
            account.as_bytes(),
            &r.generation.to_le_bytes(),
            &[r.active_pubkey.scheme as u8],
            r.active_pubkey.merkle_root.as_bytes(),
            &[has_escape],
            escape.as_bytes(),
            &[u8::from(r.escape_signed_only)],
        ],
    )
}

/// Where a check learns an account's key record. A node passes its ledger; a wallet or merchant
/// without one passes [`NotRotated`].
pub trait AccountKeys {
    /// The key record of `account`, `None` if it has never rotated nor registered an escape
    /// key.
    fn key_record(&self, account: &Address) -> Option<KeyRecord>;
}

/// No ledger at hand: every account is taken never to have rotated. A check made through it
/// means "valid if the account has not rotated its key" (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1): after a rotation it refuses what the new key signs and accepts what the old key
/// signs, which the chain refuses.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotRotated;

impl AccountKeys for NotRotated {
    fn key_record(&self, _account: &Address) -> Option<KeyRecord> {
        None
    }
}

/// One fixed key record, for a verifier that was handed an account's record with a proof
/// (`xcr_sdk::light_client`).
impl AccountKeys for (Address, Option<KeyRecord>) {
    fn key_record(&self, account: &Address) -> Option<KeyRecord> {
        (self.0 == *account).then_some(self.1).flatten()
    }
}

/// [`authorised_spend_key`] with the record `keys` holds for `account`.
pub fn may_act(keys: &dyn AccountKeys, account: &Address, presented_pubkey: &PublicKey) -> bool {
    authorised_spend_key(account, keys.key_record(account).as_ref(), presented_pubkey)
}

/// [`verify_account_sig`] with the record `keys` holds for `account`. Every node-side check of
/// an account's own signature goes through this or [`may_act`].
pub fn verify_account_sig_in(
    keys: &dyn AccountKeys,
    account: &Address,
    pubkey: &PublicKey,
    digest: &Hash32,
    sig: &[u8],
) -> bool {
    verify_account_sig(
        account,
        keys.key_record(account).as_ref(),
        pubkey,
        digest,
        sig,
    )
}

/// The one test of "may this key act for this account". Every handler that today compares
/// `pubkey.to_address()` with an address must ask this instead.
///
/// - No record: the key must hash to the account's address, as today.
/// - A record: the key must be the record's active key. The key that hashes to the address no
///   longer counts, unless it is the active key again.
pub fn authorised_spend_key(
    account: &Address,
    key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
) -> bool {
    match key_record {
        None => presented_pubkey.to_address() == *account,
        Some(record) => record.active_pubkey == *presented_pubkey,
    }
}

/// Checks a signature the way handlers check an account's own signature, but through
/// [`authorised_spend_key`]: `pubkey` may act for `account` and `sig` is its signature over
/// `digest`.
pub fn verify_account_sig(
    account: &Address,
    key_record: Option<&KeyRecord>,
    pubkey: &PublicKey,
    digest: &Hash32,
    sig: &[u8],
) -> bool {
    authorised_spend_key(account, key_record, pubkey)
        && Signature::from_bytes(sig).is_some_and(|s| pubkey.verify(digest.as_bytes(), &s))
}

/// The limits a network puts on rotations. The handler takes them from its rule table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationLimits<'a> {
    /// How many epochs before the epoch a certificate names it may already run. 0 means a
    /// certificate never runs before its own epoch.
    pub max_future_epochs: u64,
    /// How many epochs after the epoch a certificate names it may still run. A certificate
    /// signed and not sent within this time can never be used.
    pub max_age_epochs: u64,
    /// The signature schemes an incoming key may have.
    pub allowed_new_schemes: &'a [SignatureScheme],
    /// The network accepts only key changes signed by an escape key
    /// (`xcr_consensus::KeyRotationRules::escape_signed_only`).
    pub escape_signed_only: bool,
}

/// Why a rotation is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRotationError {
    /// The certificate is for another account.
    WrongAccount,
    /// The account has made 2^32 - 1 rotations.
    GenerationExhausted,
    /// The certificate's generation is not the one after the stored generation. A certificate
    /// already used, or one skipping ahead, lands here.
    WrongGeneration { expected: u32, got: u32 },
    /// The certificate's outgoing key is not the account's active key.
    NotTheActiveKey,
    /// The incoming key is the outgoing key.
    SameKey,
    /// The incoming key's scheme is not one the network accepts for accounts.
    SchemeNotAllowed,
    /// The certificate names an epoch too far ahead of the seal.
    NotYetValid {
        effective_epoch: u64,
        seal_epoch: u64,
    },
    /// The certificate names an epoch too long before the seal.
    Expired {
        effective_epoch: u64,
        seal_epoch: u64,
    },
    /// The incoming key did not sign the certificate.
    NoProofOfPossession,
    /// The outgoing key did not sign the certificate.
    BadOutgoingSignature,
    /// The certificate is signed under an escape key but the account registered no escape root.
    NoEscapeRoot,
    /// The escape key is not the one whose root the account registered.
    WrongEscapeKey,
    /// The escape key did not sign the certificate.
    BadEscapeSignature,
    /// The certificate is signed by the outgoing key, and the network or the account accepts
    /// only key changes signed by the escape key.
    OutgoingKeyNotAccepted,
}

impl core::fmt::Display for KeyRotationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongAccount => f.write_str("key change is for another account"),
            Self::GenerationExhausted => f.write_str("this account can't change its key again"),
            Self::WrongGeneration { expected, got } => write!(
                f,
                "key change number {got} is not the next one for this account ({expected}); \
                 it may already have been used"
            ),
            Self::NotTheActiveKey => {
                f.write_str("key change does not start from the account's current key")
            }
            Self::SameKey => f.write_str("the new key is the same as the current key"),
            Self::SchemeNotAllowed => {
                f.write_str("the new key's signature scheme is not accepted on this network")
            }
            Self::NotYetValid {
                effective_epoch,
                seal_epoch,
            } => write!(
                f,
                "key change is not valid yet: it is for epoch {effective_epoch}, now {seal_epoch}"
            ),
            Self::Expired {
                effective_epoch,
                seal_epoch,
            } => write!(
                f,
                "key change has expired: it was for epoch {effective_epoch}, now {seal_epoch}; \
                 sign it again"
            ),
            Self::NoProofOfPossession => f.write_str("the new key did not sign the key change"),
            Self::BadOutgoingSignature => {
                f.write_str("the current key did not sign the key change")
            }
            Self::NoEscapeRoot => f.write_str("this account has no escape key registered"),
            Self::WrongEscapeKey => {
                f.write_str("that is not the escape key this account registered")
            }
            Self::BadEscapeSignature => f.write_str("the escape key did not sign the key change"),
            Self::OutgoingKeyNotAccepted => f.write_str(
                "only key changes signed by the escape key are accepted for this account",
            ),
        }
    }
}

/// The key record to store when `cert` runs for `account` in the seal of epoch `seal_epoch`.
///
/// `current_key_record` is what the ledger holds for the account, `None` if it has never
/// rotated nor registered an escape root. The rule, in order:
///
/// 1. The certificate names this account.
/// 2. Its generation is exactly the stored generation plus one (1 for an account with no
///    record).
/// 3. Its outgoing key is the account's active key: the record's, or with no record the key
///    that hashes to the address.
/// 4. The incoming key differs from the outgoing key and has a scheme the network accepts.
/// 5. `effective_epoch - max_future_epochs <= seal_epoch <= effective_epoch + max_age_epochs`.
///    The rotation takes effect in the seal that runs it; the epoch in the certificate only
///    bounds when that may be.
/// 6. The incoming key signed the certificate's digest.
/// 7. The outgoing key signed it, or the escape key whose root the account registered did. A
///    certificate signed by the outgoing key is refused while the network
///    ([`RotationLimits::escape_signed_only`]) or the account ([`KeyRecord::escape_signed_only`])
///    accepts only escape-signed changes.
///
/// The digest (`KeyRotationCert::signing_digest`) commits to the account, the generation, both
/// keys and the epoch, so no signature can be moved to another account, generation or key.
/// The new record keeps the escape root.
pub fn check_key_rotation(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    cert: &KeyRotationCert,
    seal_epoch: EpochId,
    limits: &RotationLimits<'_>,
) -> Result<KeyRecord, KeyRotationError> {
    if cert.account != *account {
        return Err(KeyRotationError::WrongAccount);
    }
    let stored_generation = current_key_record.map_or(0, |r| r.generation);
    let expected = stored_generation
        .checked_add(1)
        .ok_or(KeyRotationError::GenerationExhausted)?;
    if cert.generation != expected {
        return Err(KeyRotationError::WrongGeneration {
            expected,
            got: cert.generation,
        });
    }
    if !authorised_spend_key(account, current_key_record, &cert.previous_pubkey) {
        return Err(KeyRotationError::NotTheActiveKey);
    }
    if cert.new_pubkey == cert.previous_pubkey {
        return Err(KeyRotationError::SameKey);
    }
    if !limits.allowed_new_schemes.contains(&cert.new_pubkey.scheme) {
        return Err(KeyRotationError::SchemeNotAllowed);
    }
    let effective = cert.effective_epoch.0;
    if effective > seal_epoch.0.saturating_add(limits.max_future_epochs) {
        return Err(KeyRotationError::NotYetValid {
            effective_epoch: effective,
            seal_epoch: seal_epoch.0,
        });
    }
    if seal_epoch.0 > effective.saturating_add(limits.max_age_epochs) {
        return Err(KeyRotationError::Expired {
            effective_epoch: effective,
            seal_epoch: seal_epoch.0,
        });
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        &cert.account,
        cert.generation,
        &cert.previous_pubkey,
        &cert.new_pubkey,
        cert.effective_epoch,
    );
    if !cert
        .new_pubkey
        .verify(digest.as_bytes(), &cert.new_key_pop_sig)
    {
        return Err(KeyRotationError::NoProofOfPossession);
    }
    let escape_root = current_key_record.and_then(|r| r.escape_root);
    let escape_signed_only = current_key_record.is_some_and(|r| r.escape_signed_only);
    match &cert.auth {
        RotationAuth::OutgoingSpendKey(_) if limits.escape_signed_only || escape_signed_only => {
            return Err(KeyRotationError::OutgoingKeyNotAccepted);
        }
        RotationAuth::OutgoingSpendKey(sig) => {
            if !cert.previous_pubkey.verify(digest.as_bytes(), sig) {
                return Err(KeyRotationError::BadOutgoingSignature);
            }
        }
        RotationAuth::PostLatticeEscape {
            escape_pubkey,
            escape_sig,
        } => {
            let Some(root) = escape_root else {
                return Err(KeyRotationError::NoEscapeRoot);
            };
            if escape_pubkey.root != root {
                return Err(KeyRotationError::WrongEscapeKey);
            }
            if !escape_pubkey.verify(digest.as_bytes(), escape_sig) {
                return Err(KeyRotationError::BadEscapeSignature);
            }
        }
    }
    Ok(KeyRecord {
        generation: expected,
        active_pubkey: cert.new_pubkey,
        escape_root,
        escape_signed_only,
    })
}

/// Signs a routine rotation of `account` from the key of `outgoing_seed` to the key of
/// `incoming_seed`, as generation `generation`, for epoch `effective_epoch`. Both seeds are
/// wallet seeds ([`crate::keys::pocket_keypair`]).
pub fn sign_key_rotation(
    chain: &ChainDomain,
    account: &Address,
    generation: u32,
    outgoing_seed: &[u8; 32],
    incoming_seed: &[u8; 32],
    effective_epoch: EpochId,
) -> Result<KeyRotationCert, &'static str> {
    let mut outgoing = crate::keys::pocket_keypair(outgoing_seed);
    let mut incoming = crate::keys::pocket_keypair(incoming_seed);
    let previous_pubkey = outgoing.public_key();
    let new_pubkey = incoming.public_key();
    if previous_pubkey == new_pubkey {
        return Err("the new key is the same as the current key");
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        &previous_pubkey,
        &new_pubkey,
        effective_epoch,
    );
    Ok(KeyRotationCert {
        account: *account,
        generation,
        previous_pubkey,
        new_pubkey,
        effective_epoch,
        auth: RotationAuth::OutgoingSpendKey(sign_cert(&mut outgoing, &digest)?),
        new_key_pop_sig: sign_cert(&mut incoming, &digest)?,
    })
}

/// Signs a rotation of `account` away from `previous_pubkey` under the account's escape key,
/// for when the outgoing key can no longer be trusted to sign.
pub fn sign_key_rotation_with_escape(
    chain: &ChainDomain,
    account: &Address,
    generation: u32,
    previous_pubkey: &PublicKey,
    escape: &ForsStatelessKeypair,
    incoming_seed: &[u8; 32],
    effective_epoch: EpochId,
) -> Result<KeyRotationCert, &'static str> {
    let mut incoming = crate::keys::pocket_keypair(incoming_seed);
    let new_pubkey = incoming.public_key();
    if *previous_pubkey == new_pubkey {
        return Err("the new key is the same as the current key");
    }
    let digest = KeyRotationCert::signing_digest(
        chain,
        account,
        generation,
        previous_pubkey,
        &new_pubkey,
        effective_epoch,
    );
    Ok(KeyRotationCert {
        account: *account,
        generation,
        previous_pubkey: *previous_pubkey,
        new_pubkey,
        effective_epoch,
        auth: RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig: escape.sign(digest.as_bytes()),
        },
        new_key_pop_sig: sign_cert(&mut incoming, &digest)?,
    })
}

fn sign_cert(kp: &mut Keypair, digest: &Hash32) -> Result<Signature, &'static str> {
    kp.sign_publishing_key_bundle(digest.as_bytes())
        .ok_or("only hybrid account keys can sign a key change")
}

/// Domain tag for a wallet's escape key.
pub const ESCAPE_KEY_TAG: &str = "XCR.WALLET.ESCAPE_KEY.V1";

/// The wallet's hash-only escape keypair. It comes from the same seed as the account key, so
/// it protects against the account's signature algorithms being broken, not against the seed
/// being stolen. Building it hashes 8,192 leaves.
pub fn escape_keypair(master_seed: &[u8; 32]) -> ForsStatelessKeypair {
    ForsStatelessKeypair::from_seed(domain_hash(ESCAPE_KEY_TAG, &[master_seed]).0)
}

/// What the account's active key signs to register its escape root. Also the operation's id.
pub fn escape_root_register_digest(
    chain: &ChainDomain,
    account: &Address,
    active_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
) -> Hash32 {
    escape_root_register_digest_for(chain, account, active_pubkey, escape_root, fee, false)
}

/// [`escape_root_register_digest`], or with `escape_signed_only` the digest of a registration
/// that also opts the account into accepting only key changes signed by the escape key. The two
/// use different domains, so neither signature can be read as the other.
pub fn escape_root_register_digest_for(
    chain: &ChainDomain,
    account: &Address,
    active_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
    escape_signed_only: bool,
) -> Hash32 {
    chain_domain_hash(
        if escape_signed_only {
            "XCR.ACCOUNT.ESCAPE_ROOT_REGISTER_ESCAPE_ONLY.V1"
        } else {
            "XCR.ACCOUNT.ESCAPE_ROOT_REGISTER.V2"
        },
        chain,
        &[
            account.as_bytes(),
            &[active_pubkey.scheme as u8],
            active_pubkey.merkle_root.as_bytes(),
            escape_root.as_bytes(),
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Signs registering `escape` as the escape key of the wallet's own account, which must not
/// have rotated yet: `(account, pubkey, tx_id, signature)`. With `escape_signed_only` the
/// account accepts only key changes signed by the escape key from then on.
pub fn sign_escape_root_register(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    escape: &ForsStatelessPublicKey,
    fee: Amount,
    escape_signed_only: bool,
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let account = kp.address();
    let pubkey = kp.public_key();
    let tx_id = escape_root_register_digest_for(
        chain,
        &account,
        &pubkey,
        &escape.root,
        fee,
        escape_signed_only,
    );
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    (account, pubkey, tx_id, sig)
}

/// Why registering an escape root is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapeRootError {
    /// The key is not the account's active key.
    NotTheActiveKey,
    /// The signature is not the active key's over the registration.
    BadSignature,
    /// The account already has an escape root. It is set once.
    AlreadyRegistered,
}

impl core::fmt::Display for EscapeRootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotTheActiveKey => "that key may not act for this account",
            Self::BadSignature => "invalid escape key registration signature",
            Self::AlreadyRegistered => "this account already has an escape key; it is set once",
        })
    }
}

/// The key record to store when `account` registers `escape_root`.
///
/// The root is set once and never replaced. The reason: the escape key exists for the day the
/// account's ordinary signatures can be forged. If the ordinary key could replace the root, a
/// forger would replace it first.
#[allow(clippy::too_many_arguments)]
pub fn check_escape_root_registration(
    chain: &ChainDomain,
    account: &Address,
    current_key_record: Option<&KeyRecord>,
    presented_pubkey: &PublicKey,
    escape_root: &Hash32,
    fee: Amount,
    escape_signed_only: bool,
    sig: &[u8],
) -> Result<KeyRecord, EscapeRootError> {
    if !authorised_spend_key(account, current_key_record, presented_pubkey) {
        return Err(EscapeRootError::NotTheActiveKey);
    }
    if current_key_record.is_some_and(|r| r.escape_root.is_some()) {
        return Err(EscapeRootError::AlreadyRegistered);
    }
    let digest = escape_root_register_digest_for(
        chain,
        account,
        presented_pubkey,
        escape_root,
        fee,
        escape_signed_only,
    );
    if !Signature::from_bytes(sig).is_some_and(|s| presented_pubkey.verify(digest.as_bytes(), &s)) {
        return Err(EscapeRootError::BadSignature);
    }
    Ok(KeyRecord {
        generation: current_key_record.map_or(0, |r| r.generation),
        active_pubkey: *presented_pubkey,
        escape_root: Some(*escape_root),
        escape_signed_only,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{ACCOUNT_SCHEME, pocket_keypair};

    const S0: [u8; 32] = [0x11; 32];
    const S1: [u8; 32] = [0x22; 32];
    const S2: [u8; 32] = [0x33; 32];
    const THIEF: [u8; 32] = [0x66; 32];
    const E: EpochId = EpochId(1_000);

    const LIMITS: RotationLimits<'static> = RotationLimits {
        max_future_epochs: 2,
        max_age_epochs: 100,
        allowed_new_schemes: &[ACCOUNT_SCHEME],
        escape_signed_only: false,
    };

    fn pk(seed: &[u8; 32]) -> PublicKey {
        pocket_keypair(seed).public_key()
    }

    fn account() -> Address {
        pk(&S0).to_address()
    }

    fn rec(generation: u32, seed: &[u8; 32]) -> KeyRecord {
        KeyRecord {
            generation,
            active_pubkey: pk(seed),
            escape_root: None,
            escape_signed_only: false,
        }
    }

    fn rotate(
        record: Option<&KeyRecord>,
        cert: &KeyRotationCert,
        epoch: u64,
    ) -> Result<KeyRecord, KeyRotationError> {
        check_key_rotation(
            &crate::TEST_CHAIN,
            &account(),
            record,
            cert,
            EpochId(epoch),
            &LIMITS,
        )
    }

    #[test]
    fn the_single_predicate() {
        let a = account();
        // No record: the key that hashes to the address, and no other.
        assert!(authorised_spend_key(&a, None, &pk(&S0)));
        assert!(!authorised_spend_key(&a, None, &pk(&S1)));
        // A record: its active key, and no other. The first key no longer counts.
        let r1 = rec(1, &S1);
        assert!(authorised_spend_key(&a, Some(&r1), &pk(&S1)));
        assert!(!authorised_spend_key(&a, Some(&r1), &pk(&S0)));
        assert!(!authorised_spend_key(&a, Some(&r1), &pk(&S2)));
        // The new key hashes to another address. With no record there it controls that
        // address, as any key does; it never controls a third one.
        let b = pk(&S1).to_address();
        assert!(authorised_spend_key(&b, None, &pk(&S1)));
        assert!(!authorised_spend_key(
            &Address::from_bytes([7; 32]),
            None,
            &pk(&S1)
        ));
        // Rotated back to the first key: it counts again, through the record.
        assert!(authorised_spend_key(&a, Some(&rec(2, &S0)), &pk(&S0)));
        // A generation-0 record (escape root only) keeps the first key.
        assert!(authorised_spend_key(&a, Some(&rec(0, &S0)), &pk(&S0)));
        assert!(!authorised_spend_key(&a, Some(&rec(0, &S0)), &pk(&S1)));
        // Same root under another scheme is another key.
        let twin = PublicKey {
            scheme: SignatureScheme::PocketSchnorr25519,
            merkle_root: pk(&S1).merkle_root,
        };
        assert!(!authorised_spend_key(&a, Some(&r1), &twin));

        // The signature check built on it.
        let digest = Hash32::from_bytes([5; 32]);
        let mut old = pocket_keypair(&S0);
        let mut new = pocket_keypair(&S1);
        let old_sig = crate::keys::sign_self_contained(&mut old, digest.as_bytes());
        let new_sig = crate::keys::sign_self_contained(&mut new, digest.as_bytes());
        assert!(verify_account_sig(&a, None, &pk(&S0), &digest, &old_sig));
        // After rotation a perfectly good signature by the first key is refused...
        assert!(!verify_account_sig(
            &a,
            Some(&r1),
            &pk(&S0),
            &digest,
            &old_sig
        ));
        // ...and the new key's is accepted, for that digest only.
        assert!(verify_account_sig(
            &a,
            Some(&r1),
            &pk(&S1),
            &digest,
            &new_sig
        ));
        assert!(!verify_account_sig(
            &a,
            Some(&r1),
            &pk(&S1),
            &Hash32::from_bytes([6; 32]),
            &new_sig
        ));
        assert!(!verify_account_sig(
            &a,
            Some(&r1),
            &pk(&S1),
            &digest,
            &old_sig
        ));
        assert!(!verify_account_sig(&a, Some(&r1), &pk(&S1), &digest, &[]));
    }

    #[test]
    fn first_and_later_rotations() {
        let a = account();
        let c1 = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        // The rule agrees with the certificate's own check.
        assert!(c1.verify(&crate::TEST_CHAIN, 1, &pk(&S0), None));
        let r1 = rotate(None, &c1, 1_000).unwrap();
        assert_eq!(r1, rec(1, &S1));
        // The same from a generation-0 record.
        assert_eq!(rotate(Some(&rec(0, &S0)), &c1, 1_000), Ok(rec(1, &S1)));
        let c2 = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S1, &S2, E).unwrap();
        let r2 = rotate(Some(&r1), &c2, 1_000).unwrap();
        assert_eq!(r2, rec(2, &S2));
        // Back to the first key is allowed, as a new generation.
        let c3 = sign_key_rotation(&crate::TEST_CHAIN, &a, 3, &S2, &S0, E).unwrap();
        assert_eq!(rotate(Some(&r2), &c3, 1_000), Ok(rec(3, &S0)));
    }

    #[test]
    fn a_certificate_cannot_be_replayed_or_reordered() {
        let a = account();
        let c1 = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        let r1 = rotate(None, &c1, 1_000).unwrap();
        // The same certificate again.
        assert_eq!(
            rotate(Some(&r1), &c1, 1_000),
            Err(KeyRotationError::WrongGeneration {
                expected: 2,
                got: 1
            })
        );
        // The account went S0 -> S1 -> S0. The first certificate (S0 -> S1) starts from the
        // key that is active again, but its generation is spent.
        let c2 = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S1, &S0, E).unwrap();
        let r2 = rotate(Some(&r1), &c2, 1_000).unwrap();
        assert_eq!(r2.active_pubkey, pk(&S0));
        assert_eq!(
            rotate(Some(&r2), &c1, 1_000),
            Err(KeyRotationError::WrongGeneration {
                expected: 3,
                got: 1
            })
        );
        // Relabelled with the generation that would fit: the signatures no longer cover it.
        let mut relabelled = c1.clone();
        relabelled.generation = 3;
        assert_eq!(
            rotate(Some(&r2), &relabelled, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
        // Skipping ahead, and generation 0.
        let c5 = sign_key_rotation(&crate::TEST_CHAIN, &a, 5, &S0, &S1, E).unwrap();
        assert!(matches!(
            rotate(None, &c5, 1_000),
            Err(KeyRotationError::WrongGeneration {
                expected: 1,
                got: 5
            })
        ));
        let c0 = sign_key_rotation(&crate::TEST_CHAIN, &a, 0, &S0, &S1, E).unwrap();
        assert!(matches!(
            rotate(None, &c0, 1_000),
            Err(KeyRotationError::WrongGeneration {
                expected: 1,
                got: 0
            })
        ));
        // The last generation there is.
        let full = rec(u32::MAX, &S0);
        let c = sign_key_rotation(&crate::TEST_CHAIN, &a, u32::MAX, &S0, &S1, E).unwrap();
        assert_eq!(
            rotate(Some(&full), &c, 1_000),
            Err(KeyRotationError::GenerationExhausted)
        );
        // A certificate for another account with the same keys.
        let other = Address::from_bytes([9; 32]);
        let foreign = sign_key_rotation(&crate::TEST_CHAIN, &other, 1, &S0, &S1, E).unwrap();
        assert_eq!(
            rotate(None, &foreign, 1_000),
            Err(KeyRotationError::WrongAccount)
        );
        let mut moved = foreign.clone();
        moved.account = a;
        assert_eq!(
            rotate(None, &moved, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
    }

    #[test]
    fn the_outgoing_key_must_be_the_active_key() {
        let a = account();
        let r1 = rec(1, &S1);
        // The first key tries to rotate again after it was rotated away: a stolen old key
        // cannot take the account back.
        let stale = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S0, &THIEF, E).unwrap();
        assert_eq!(
            rotate(Some(&r1), &stale, 1_000),
            Err(KeyRotationError::NotTheActiveKey)
        );
        // A stranger's key as the outgoing key, with or without a record.
        let stranger = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &THIEF, &S2, E).unwrap();
        assert_eq!(
            rotate(None, &stranger, 1_000),
            Err(KeyRotationError::NotTheActiveKey)
        );
        let stranger2 = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &THIEF, &S2, E).unwrap();
        assert_eq!(
            rotate(Some(&r1), &stranger2, 1_000),
            Err(KeyRotationError::NotTheActiveKey)
        );
        // The thief names the real active key as outgoing but signs with their own.
        let mut forged = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S1, &THIEF, E).unwrap();
        let digest =
            KeyRotationCert::signing_digest(&crate::TEST_CHAIN, &a, 2, &pk(&S1), &pk(&THIEF), E);
        forged.auth = RotationAuth::OutgoingSpendKey(
            pocket_keypair(&THIEF)
                .sign_publishing_key_bundle(digest.as_bytes())
                .unwrap(),
        );
        assert_eq!(
            rotate(Some(&r1), &forged, 1_000),
            Err(KeyRotationError::BadOutgoingSignature)
        );
        // The incoming key's own signature offered as the outgoing key's.
        let mut doubled = sign_key_rotation(&crate::TEST_CHAIN, &a, 2, &S1, &THIEF, E).unwrap();
        doubled.auth = RotationAuth::OutgoingSpendKey(doubled.new_key_pop_sig.clone());
        assert_eq!(
            rotate(Some(&r1), &doubled, 1_000),
            Err(KeyRotationError::BadOutgoingSignature)
        );
    }

    #[test]
    fn the_incoming_key_must_prove_possession_and_be_allowed() {
        let a = account();
        // Rotating to a key the signer does not hold: the outgoing key signs, and the
        // "proof" is the outgoing key's signature again.
        let mut no_pop = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        let RotationAuth::OutgoingSpendKey(out_sig) = no_pop.auth.clone() else {
            unreachable!()
        };
        no_pop.new_key_pop_sig = out_sig;
        assert_eq!(
            rotate(None, &no_pop, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
        // The incoming key swapped after signing.
        let mut swapped = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        swapped.new_pubkey = pk(&THIEF);
        assert_eq!(
            rotate(None, &swapped, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
        // The same key in and out.
        assert!(sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S0, E).is_err());
        let mut same = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        same.new_pubkey = pk(&S0);
        assert_eq!(rotate(None, &same, 1_000), Err(KeyRotationError::SameKey));
        // An incoming key of a scheme the network does not accept for accounts.
        let mut weak = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        weak.new_pubkey.scheme = SignatureScheme::PocketSchnorr25519;
        assert_eq!(
            rotate(None, &weak, 1_000),
            Err(KeyRotationError::SchemeNotAllowed)
        );
        let none = RotationLimits {
            allowed_new_schemes: &[],
            ..LIMITS
        };
        let good = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        assert_eq!(
            check_key_rotation(&crate::TEST_CHAIN, &a, None, &good, E, &none),
            Err(KeyRotationError::SchemeNotAllowed)
        );
    }

    #[test]
    fn the_epoch_window_has_two_exact_edges() {
        let a = account();
        let c = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        // Two epochs early is in; three is not.
        assert!(rotate(None, &c, 998).is_ok());
        assert_eq!(
            rotate(None, &c, 997),
            Err(KeyRotationError::NotYetValid {
                effective_epoch: 1_000,
                seal_epoch: 997
            })
        );
        assert!(rotate(None, &c, 0).is_err());
        // A hundred epochs late is in; a hundred and one is not: a certificate signed and
        // kept in a drawer cannot be sent years later.
        assert!(rotate(None, &c, 1_100).is_ok());
        assert_eq!(
            rotate(None, &c, 1_101),
            Err(KeyRotationError::Expired {
                effective_epoch: 1_000,
                seal_epoch: 1_101
            })
        );
        assert!(rotate(None, &c, u64::MAX).is_err());
        // Moving the epoch in the certificate breaks its signatures.
        let mut moved = c.clone();
        moved.effective_epoch = EpochId(1_101);
        assert_eq!(
            rotate(None, &moved, 1_101),
            Err(KeyRotationError::NoProofOfPossession)
        );
        // Epochs at the end of the range neither wrap nor panic.
        let far =
            sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, EpochId(u64::MAX)).unwrap();
        assert!(rotate(None, &far, u64::MAX).is_ok());
        assert!(rotate(None, &far, u64::MAX - 2).is_ok());
        assert!(rotate(None, &far, u64::MAX - 3).is_err());
        let zero = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, EpochId(0)).unwrap();
        assert!(rotate(None, &zero, 0).is_ok());
        assert!(rotate(None, &zero, 101).is_err());
        // A network with no tolerance at all.
        let strict = RotationLimits {
            max_future_epochs: 0,
            max_age_epochs: 0,
            ..LIMITS
        };
        assert!(
            check_key_rotation(&crate::TEST_CHAIN, &a, None, &c, EpochId(1_000), &strict).is_ok()
        );
        assert!(
            check_key_rotation(&crate::TEST_CHAIN, &a, None, &c, EpochId(999), &strict).is_err()
        );
        assert!(
            check_key_rotation(&crate::TEST_CHAIN, &a, None, &c, EpochId(1_001), &strict).is_err()
        );
    }

    #[test]
    fn escape_rotation_needs_the_registered_root() {
        let a = account();
        let escape = escape_keypair(&S0);
        let root = escape.public_key().root;
        // Registration by the active key creates a generation-0 record.
        let fee = Amount::from_bits(500);
        let (acct, key, tx_id, sig) =
            sign_escape_root_register(&crate::TEST_CHAIN, &S0, &escape.public_key(), fee, false);
        assert_eq!(acct, a);
        assert_eq!(
            tx_id,
            escape_root_register_digest(&crate::TEST_CHAIN, &a, &key, &root, fee)
        );
        let r0 = check_escape_root_registration(
            &crate::TEST_CHAIN,
            &a,
            None,
            &key,
            &root,
            fee,
            false,
            &sig,
        )
        .unwrap();
        assert_eq!(
            r0,
            KeyRecord {
                generation: 0,
                active_pubkey: pk(&S0),
                escape_root: Some(root),
                escape_signed_only: false,
            }
        );

        // Rotate with the escape key alone: the outgoing key signs nothing.
        let c = sign_key_rotation_with_escape(&crate::TEST_CHAIN, &a, 1, &pk(&S0), &escape, &S1, E)
            .unwrap();
        assert!(c.verify(&crate::TEST_CHAIN, 1, &pk(&S0), Some(&root)));
        let r1 = rotate(Some(&r0), &c, 1_000).unwrap();
        assert_eq!(r1.generation, 1);
        assert_eq!(r1.active_pubkey, pk(&S1));
        // The root survives the rotation, and the certificate cannot be used twice.
        assert_eq!(r1.escape_root, Some(root));
        assert!(matches!(
            rotate(Some(&r1), &c, 1_000),
            Err(KeyRotationError::WrongGeneration { .. })
        ));

        // No root registered: an escape certificate is refused, whoever made the escape key.
        assert_eq!(rotate(None, &c, 1_000), Err(KeyRotationError::NoEscapeRoot));
        assert_eq!(
            rotate(Some(&rec(0, &S0)), &c, 1_000),
            Err(KeyRotationError::NoEscapeRoot)
        );
        // A thief's own escape key against an account with a root.
        let thief_escape = escape_keypair(&THIEF);
        let t = sign_key_rotation_with_escape(
            &crate::TEST_CHAIN,
            &a,
            1,
            &pk(&S0),
            &thief_escape,
            &THIEF,
            E,
        )
        .unwrap();
        assert_eq!(
            rotate(Some(&r0), &t, 1_000),
            Err(KeyRotationError::WrongEscapeKey)
        );
        // The thief's signature under the owner's escape public key.
        let mut mixed = t.clone();
        let RotationAuth::PostLatticeEscape { escape_sig, .. } = t.auth.clone() else {
            unreachable!()
        };
        mixed.auth = RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig,
        };
        assert_eq!(
            rotate(Some(&r0), &mixed, 1_000),
            Err(KeyRotationError::BadEscapeSignature)
        );
        // The owner's real escape signature moved to a certificate for the thief's key.
        let RotationAuth::PostLatticeEscape { escape_sig, .. } = c.auth.clone() else {
            unreachable!()
        };
        let mut stolen = t.clone();
        stolen.auth = RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig,
        };
        assert_eq!(
            rotate(Some(&r0), &stolen, 1_000),
            Err(KeyRotationError::BadEscapeSignature)
        );
        // The escape path still requires the outgoing key to be the active key...
        let wrong_prev =
            sign_key_rotation_with_escape(&crate::TEST_CHAIN, &a, 1, &pk(&S2), &escape, &S1, E)
                .unwrap();
        assert_eq!(
            rotate(Some(&r0), &wrong_prev, 1_000),
            Err(KeyRotationError::NotTheActiveKey)
        );
        // ...and the incoming key to prove possession.
        let mut no_pop = c.clone();
        no_pop.new_pubkey = pk(&THIEF);
        assert_eq!(
            rotate(Some(&r0), &no_pop, 1_000),
            Err(KeyRotationError::NoProofOfPossession)
        );
    }

    #[test]
    fn the_escape_root_is_set_once_by_the_active_key() {
        let a = account();
        let escape = escape_keypair(&S0);
        let root = escape.public_key().root;
        let fee = Amount::from_bits(500);
        let (_, key, _, sig) =
            sign_escape_root_register(&crate::TEST_CHAIN, &S0, &escape.public_key(), fee, false);
        let r0 = check_escape_root_registration(
            &crate::TEST_CHAIN,
            &a,
            None,
            &key,
            &root,
            fee,
            false,
            &sig,
        )
        .unwrap();
        // A second registration, by the same key, is refused: even its own root again.
        let thief_root = escape_keypair(&THIEF).public_key().root;
        let mut kp = pocket_keypair(&S0);
        let again = crate::keys::sign_self_contained(
            &mut kp,
            escape_root_register_digest(&crate::TEST_CHAIN, &a, &key, &thief_root, fee).as_bytes(),
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                Some(&r0),
                &key,
                &thief_root,
                fee,
                false,
                &again,
            ),
            Err(EscapeRootError::AlreadyRegistered)
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                Some(&r0),
                &key,
                &root,
                fee,
                false,
                &sig,
            ),
            Err(EscapeRootError::AlreadyRegistered)
        );
        // Someone else's key cannot register a root on this account.
        let (_, thief_key, _, thief_sig) = sign_escape_root_register(
            &crate::TEST_CHAIN,
            &THIEF,
            &escape_keypair(&THIEF).public_key(),
            fee,
            false,
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &thief_key,
                &thief_root,
                fee,
                false,
                &thief_sig,
            ),
            Err(EscapeRootError::NotTheActiveKey)
        );
        // After a rotation the first key cannot register one either; the active key can.
        let r1 = rec(1, &S1);
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                Some(&r1),
                &key,
                &root,
                fee,
                false,
                &sig,
            ),
            Err(EscapeRootError::NotTheActiveKey)
        );
        let mut new_kp = pocket_keypair(&S1);
        let new_sig = crate::keys::sign_self_contained(
            &mut new_kp,
            escape_root_register_digest(&crate::TEST_CHAIN, &a, &pk(&S1), &root, fee).as_bytes(),
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                Some(&r1),
                &pk(&S1),
                &root,
                fee,
                false,
                &new_sig,
            ),
            Ok(KeyRecord {
                generation: 1,
                active_pubkey: pk(&S1),
                escape_root: Some(root),
                escape_signed_only: false,
            })
        );
        // The signature covers the root and the fee.
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &key,
                &thief_root,
                fee,
                false,
                &sig,
            ),
            Err(EscapeRootError::BadSignature)
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &key,
                &root,
                Amount::from_bits(501),
                false,
                &sig,
            ),
            Err(EscapeRootError::BadSignature)
        );
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &key,
                &root,
                fee,
                false,
                &[]
            ),
            Err(EscapeRootError::BadSignature)
        );
        // The registration digest is not a rotation digest.
        assert_ne!(
            escape_root_register_digest(&crate::TEST_CHAIN, &a, &key, &root, fee),
            KeyRotationCert::signing_digest(&crate::TEST_CHAIN, &a, 1, &key, &pk(&S1), E)
        );
        // The escape key is the wallet's own and repeatable.
        assert_eq!(escape_keypair(&S0).public_key().root, root);
        assert_ne!(escape_keypair(&S1).public_key().root, root);
    }

    #[test]
    fn the_rule_never_accepts_what_the_certificate_check_refuses() {
        // Every tampering above, once more against `KeyRotationCert::verify`, which the rule
        // must never be laxer than.
        let a = account();
        let good = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        let mut cases = vec![good.clone()];
        let mut c = good.clone();
        c.generation = 2;
        cases.push(c);
        let mut c = good.clone();
        c.new_pubkey = pk(&THIEF);
        cases.push(c);
        let mut c = good.clone();
        c.previous_pubkey = pk(&THIEF);
        cases.push(c);
        let mut c = good.clone();
        c.effective_epoch = EpochId(999);
        cases.push(c);
        let mut c = good.clone();
        c.account = Address::from_bytes([9; 32]);
        cases.push(c);
        let mut c = good.clone();
        c.auth = RotationAuth::OutgoingSpendKey(good.new_key_pop_sig.clone());
        cases.push(c);
        for cert in &cases {
            let by_cert = cert.verify(&crate::TEST_CHAIN, 1, &pk(&S0), None);
            let by_rule =
                check_key_rotation(&crate::TEST_CHAIN, &cert.account, None, cert, E, &LIMITS)
                    .is_ok()
                    && cert.account == a;
            assert!(by_cert || !by_rule);
        }
        assert!(rotate(None, &good, 1_000).is_ok());
    }

    /// A ledger holding one account's record, for the `_in` twins.
    struct OneRecord(Address, KeyRecord);

    impl AccountKeys for OneRecord {
        fn key_record(&self, account: &Address) -> Option<KeyRecord> {
            (self.0 == *account).then_some(self.1)
        }
    }

    #[test]
    fn the_record_commitment_is_zero_without_a_record_and_binds_every_field() {
        let a = account();
        assert_eq!(key_record_commitment(&a, None), Hash32::ZERO);
        let r = rec(1, &S1);
        let c = key_record_commitment(&a, Some(&r));
        assert_ne!(c, Hash32::ZERO);
        let variants = [
            KeyRecord { generation: 2, ..r },
            KeyRecord {
                active_pubkey: pk(&S2),
                ..r
            },
            KeyRecord {
                escape_root: Some(Hash32::ZERO),
                ..r
            },
            KeyRecord {
                escape_signed_only: true,
                ..r
            },
        ];
        for v in variants {
            assert_ne!(key_record_commitment(&a, Some(&v)), c, "{v:?}");
        }
        assert_ne!(key_record_commitment(&pk(&S2).to_address(), Some(&r)), c);
    }

    #[test]
    fn ledger_aware_twins_follow_the_record_and_stateless_forms_do_not() {
        let a = account();
        let digest = Hash32::from_bytes([7; 32]);
        let sign = |seed: &[u8; 32]| {
            crate::keys::sign_self_contained(&mut pocket_keypair(seed), digest.as_bytes())
        };
        let (old_sig, new_sig) = (sign(&S0), sign(&S1));
        let rotated = OneRecord(a, rec(1, &S1));
        // Before any rotation the twin and the stateless form agree.
        assert!(crate::keys::verify_pocket_sig(
            &pk(&S0),
            &a,
            &digest,
            &old_sig
        ));
        assert!(crate::keys::verify_pocket_sig_in(
            &NotRotated,
            &pk(&S0),
            &a,
            &digest,
            &old_sig
        ));
        // After it, only the ledger-aware twin follows: the first key is refused and the new
        // key accepted for the same address.
        assert!(!crate::keys::verify_pocket_sig_in(
            &rotated,
            &pk(&S0),
            &a,
            &digest,
            &old_sig
        ));
        assert!(crate::keys::verify_pocket_sig_in(
            &rotated,
            &pk(&S1),
            &a,
            &digest,
            &new_sig
        ));
        assert!(!crate::keys::verify_pocket_sig(
            &pk(&S1),
            &a,
            &digest,
            &new_sig
        ));
        assert!(!crate::onchain_names::verify_handle_sig_in(
            &rotated,
            &pk(&S0),
            &a,
            &digest,
            &old_sig
        ));
        assert!(crate::onchain_names::verify_handle_sig_in(
            &rotated,
            &pk(&S1),
            &a,
            &digest,
            &new_sig
        ));
        assert!(!crate::legacy_and_vault::verify_owner_or_guardian_sig_in(
            &rotated,
            &a,
            &pk(&S0),
            false,
            None,
            &digest,
            &old_sig
        ));
        assert!(crate::legacy_and_vault::verify_owner_or_guardian_sig_in(
            &rotated,
            &a,
            &pk(&S1),
            false,
            None,
            &digest,
            &new_sig
        ));
        assert!(may_act(&(a, Some(rec(1, &S1))), &a, &pk(&S1)));
        assert!(may_act(&(a, None), &a, &pk(&S0)));
    }

    #[test]
    fn escape_signed_only_refuses_the_outgoing_key_form() {
        let a = account();
        let escape = escape_keypair(&S0);
        let root = escape.public_key().root;
        let r0 = KeyRecord {
            generation: 0,
            active_pubkey: pk(&S0),
            escape_root: Some(root),
            escape_signed_only: false,
        };
        let routine = sign_key_rotation(&crate::TEST_CHAIN, &a, 1, &S0, &S1, E).unwrap();
        let by_escape =
            sign_key_rotation_with_escape(&crate::TEST_CHAIN, &a, 1, &pk(&S0), &escape, &S1, E)
                .unwrap();
        // The network flag.
        let strict = RotationLimits {
            escape_signed_only: true,
            ..LIMITS
        };
        assert_eq!(
            check_key_rotation(&crate::TEST_CHAIN, &a, Some(&r0), &routine, E, &strict),
            Err(KeyRotationError::OutgoingKeyNotAccepted)
        );
        assert!(
            check_key_rotation(&crate::TEST_CHAIN, &a, Some(&r0), &by_escape, E, &strict).is_ok()
        );
        // The account's own choice, made when it registered the escape key, and kept by the
        // rotation.
        let (_, key, _, sig) = sign_escape_root_register(
            &crate::TEST_CHAIN,
            &S0,
            &escape.public_key(),
            Amount::from_bits(10),
            true,
        );
        let opted = check_escape_root_registration(
            &crate::TEST_CHAIN,
            &a,
            None,
            &key,
            &root,
            Amount::from_bits(10),
            true,
            &sig,
        )
        .unwrap();
        assert!(opted.escape_signed_only);
        // The opt-in signature is not a plain registration's, and the other way round.
        assert_eq!(
            check_escape_root_registration(
                &crate::TEST_CHAIN,
                &a,
                None,
                &key,
                &root,
                Amount::from_bits(10),
                false,
                &sig,
            ),
            Err(EscapeRootError::BadSignature)
        );
        assert_eq!(
            check_key_rotation(&crate::TEST_CHAIN, &a, Some(&opted), &routine, E, &LIMITS),
            Err(KeyRotationError::OutgoingKeyNotAccepted)
        );
        let after =
            check_key_rotation(&crate::TEST_CHAIN, &a, Some(&opted), &by_escape, E, &LIMITS)
                .unwrap();
        assert!(after.escape_signed_only);
        assert_eq!(after.escape_root, Some(root));
    }
}
