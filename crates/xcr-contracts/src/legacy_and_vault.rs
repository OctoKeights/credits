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

//! **On-Chain Safety Vaults** (`VaultState` + WOTS+ Guardian emergency cancel) and
//! **Protocol-Native Multi-Recipient Heartbeat Legacy Splits** (`LegacySplitPolicy` with
//! stealth-blinded destinations and fixed-size `512`-byte quantum-encrypted personal notes).

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{
    Keypair, OneTimeLeafStore, PublicKey, Signature, SignatureScheme, StealthKeypair,
    StealthMetaAddress, StealthOutput, chain_domain_hash, derive_stealth_output_with_memo_key,
    domain_hash,
};
use xcr_types::{
    Address, Amount, ChainDomain, EpochId, Hash32, LEGACY_NOTE_PLAIN_BYTES,
    LEGACY_NOTE_SEALED_BYTES, LegacyAllocation, LegacySplitPolicy,
};

/// Maximum UTF-8 bytes of personal message text inside the `512`-byte zero-padded block (`2` bytes
/// at the start store the exact UTF-8 byte length so whitespace/newlines are preserved verbatim).
pub const MAX_LEGACY_NOTE_TEXT_BYTES: usize = LEGACY_NOTE_PLAIN_BYTES - 2;

/// Default on-chain Safety Vault timelock (`24 hours` = `86,400,000 ms`).
pub const DEFAULT_SAFETY_VAULT_TIMELOCK_MS: u64 = 86_400_000;

/// Default inactivity window before a Legacy Split can begin its 30-day live-veto grace period:
/// `1 year` (`525,600` 60-second epochs).
pub const DEFAULT_LEGACY_INACTIVITY_EPOCHS: u64 = 525_600;

/// Default live-owner cancel grace window once an inactivity claim begins: `30 days` (`43,200` epochs).
pub const DEFAULT_LEGACY_GRACE_EPOCHS: u64 = 43_200;

// =============================================================================================
// Fixed-Length Padded Quantum-Safe Personal Note Encryption (`[u8; 540]`)
// =============================================================================================

fn legacy_note_key(memo_key: &[u8; 32], destination: &Address) -> [u8; 32] {
    domain_hash(
        "XCR.LEGACY.NOTE_AEAD_KEY.V2",
        &[memo_key, destination.as_bytes()],
    )
    .0
}

/// Pads `message` (empty or up to `510` UTF-8 bytes) to **exact `512` bytes** and encrypts it
/// under ChaCha20-Poly1305 keyed by the allocation output's stealth `memo_key` (from
/// `derive_stealth_output_with_memo_key`), never by its `kdf`, which claiming the output
/// publishes.
///
/// Output is always `540` bytes (`12B` nonce + `512B` ciphertext + `16B` Poly1305 tag), so nobody
/// on-chain can tell whether a message was attached or how long it is, and no recipient can read
/// another recipient's message.
pub fn seal_legacy_note_512(
    memo_key: &[u8; 32],
    destination: &Address,
    nonce_entropy: &[u8; 32],
    message: &str,
) -> [u8; LEGACY_NOTE_SEALED_BYTES] {
    let trimmed = message.trim();
    let mut end = trimmed.len().min(MAX_LEGACY_NOTE_TEXT_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let msg_bytes = &trimmed.as_bytes()[..end];

    let mut plain = [0u8; LEGACY_NOTE_PLAIN_BYTES];
    plain[..2].copy_from_slice(&(end as u16).to_le_bytes());
    plain[2..2 + end].copy_from_slice(msg_bytes);

    let nonce_hash = domain_hash(
        "XCR.LEGACY.NOTE_NONCE.V1",
        &[nonce_entropy, destination.as_bytes()],
    )
    .0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_hash[..12]);

    let key = legacy_note_key(memo_key, destination);
    let tag = seal_in_place(&key, &nonce, destination.as_bytes(), &mut plain);

    let mut out = [0u8; LEGACY_NOTE_SEALED_BYTES];
    out[..12].copy_from_slice(&nonce);
    out[12..12 + LEGACY_NOTE_PLAIN_BYTES].copy_from_slice(&plain);
    out[12 + LEGACY_NOTE_PLAIN_BYTES..].copy_from_slice(&tag);
    out
}

/// Decrypts and authenticates a `540`-byte `sealed_note` using the output's stealth `memo_key`.
/// Returns `Some("")` if the owner left no message, `Some(text)` if a message was attached, or
/// `None` if `memo_key` / `tag` does not match.
pub fn open_legacy_note_512(
    memo_key: &[u8; 32],
    destination: &Address,
    sealed_note: &[u8; LEGACY_NOTE_SEALED_BYTES],
) -> Option<String> {
    let nonce: [u8; 12] = sealed_note[..12].try_into().ok()?;
    let mut buf = [0u8; LEGACY_NOTE_PLAIN_BYTES];
    buf.copy_from_slice(&sealed_note[12..12 + LEGACY_NOTE_PLAIN_BYTES]);
    let tag: [u8; 16] = sealed_note[12 + LEGACY_NOTE_PLAIN_BYTES..]
        .try_into()
        .ok()?;

    let key = legacy_note_key(memo_key, destination);
    if !open_in_place(&key, &nonce, destination.as_bytes(), &mut buf, &tag) {
        return None;
    }
    let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if len > MAX_LEGACY_NOTE_TEXT_BYTES || buf[2 + len..].iter().any(|&b| b != 0) {
        return None;
    }
    String::from_utf8(buf[2..2 + len].to_vec()).ok()
}

/// Builds a **stealth-blinded** [`LegacyAllocation`] from a recipient's `StealthMetaAddress`
/// (`address/private:`), hiding who the recipient is on-chain while encrypting `personal_note`
/// exclusively for them via ML-KEM-768 + X25519.
pub fn build_stealth_legacy_allocation(
    recipient: &StealthMetaAddress,
    share_bps: u16,
    personal_note: &str,
    entropy: &[u8; 32],
) -> Option<LegacyAllocation> {
    if share_bps == 0 || share_bps > 10_000 {
        return None;
    }
    let (out, _kdf, memo_key) = derive_stealth_output_with_memo_key(recipient, entropy)?;
    let sealed_note =
        seal_legacy_note_512(&memo_key, &out.one_time_address, entropy, personal_note);
    Some(LegacyAllocation {
        destination: out.one_time_address,
        share_bps,
        ephemeral_pub: out.ephemeral_pub,
        view_tag: out.view_tag,
        kem_ciphertext: out.kem_ciphertext,
        sealed_note,
    })
}

/// Builds a direct Pocket / Multisig [`LegacyAllocation`] when the owner specifies a bare `Address`
/// rather than a stealth meta-address (no ML-KEM key, so `sealed_note` is blank zero bytes).
pub fn build_direct_legacy_allocation(
    destination: Address,
    share_bps: u16,
) -> Option<LegacyAllocation> {
    if share_bps == 0 || share_bps > 10_000 {
        return None;
    }
    Some(LegacyAllocation {
        destination,
        share_bps,
        ephemeral_pub: [0u8; 32],
        view_tag: 0,
        kem_ciphertext: Vec::new(),
        sealed_note: [0u8; LEGACY_NOTE_SEALED_BYTES],
    })
}

/// The held payments in which a finalized estate keeps what it pays heir `recipient_index` (an
/// allocation that is not a stealth address), when the plan has an heirs' claim window
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #19). Wave `0` holds the heir's share until they claim
/// it; claiming it is their proof of life. Each later payout tops up the first wave the heir has
/// not claimed yet, so an heir finds everything by claiming waves `0, 1, 2, …` in turn until one
/// does not exist.
pub fn heir_escrow_claim_id(owner: &Address, recipient_index: usize, wave: u32) -> Hash32 {
    domain_hash(
        "XCR.LEGACY.HEIR_ESCROW.V1",
        &[
            owner.as_bytes(),
            &(recipient_index as u32).to_le_bytes(),
            &wave.to_le_bytes(),
        ],
    )
}

/// Recipient-side scanner for a **finalized** [`LegacyAllocation`]: returns `(one_time_address,
/// share_bps, kdf, decrypted_personal_note)` if `alloc` belongs to `stealth_kp`.
pub fn scan_finalized_legacy_allocation(
    stealth_kp: &StealthKeypair,
    alloc: &LegacyAllocation,
) -> Option<(Address, u16, [u8; 32], String)> {
    if alloc.kem_ciphertext.is_empty() {
        return None;
    }
    let candidate = StealthOutput {
        one_time_address: alloc.destination,
        ephemeral_pub: alloc.ephemeral_pub,
        view_tag: alloc.view_tag,
        kem_ciphertext: alloc.kem_ciphertext.clone(),
    };
    let (kdf, memo_key) = stealth_kp.scan_and_open_with_memo_key(&candidate)?;
    let note =
        open_legacy_note_512(&memo_key, &alloc.destination, &alloc.sealed_note).unwrap_or_default();
    Some((alloc.destination, alloc.share_bps, kdf, note))
}

// =============================================================================================
// Canonical Signing Digests & Verification Helpers (On-Chain Safety Vault + Legacy Splits)
// =============================================================================================

pub fn vault_deposit_digest(
    chain: &ChainDomain,
    owner: &Address,
    amount: Amount,
    timelock_ms: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.VAULT.DEPOSIT.V2",
        chain,
        &[
            owner.as_bytes(),
            &amount.bits().to_le_bytes(),
            &timelock_ms.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn vault_queue_withdrawal_digest(
    chain: &ChainDomain,
    owner: &Address,
    destination: &Address,
    amount: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.VAULT.QUEUE_WITHDRAWAL.V2",
        chain,
        &[
            owner.as_bytes(),
            destination.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn vault_emergency_cancel_digest(
    chain: &ChainDomain,
    owner: &Address,
    withdrawal_id: u64,
    is_guardian_wots: bool,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.VAULT.EMERGENCY_CANCEL.V2",
        chain,
        &[
            owner.as_bytes(),
            &withdrawal_id.to_le_bytes(),
            &[u8::from(is_guardian_wots)],
            salt,
        ],
    )
}

pub fn policy_commitment_hash(policy: &LegacySplitPolicy) -> Hash32 {
    let mut raw = Vec::with_capacity(64 + policy.allocations.len() * 620);
    raw.extend_from_slice(policy.owner.as_bytes());
    raw.extend_from_slice(&policy.inactivity_epochs.to_le_bytes());
    raw.extend_from_slice(&policy.grace_epochs.to_le_bytes());
    raw.push(policy.deeds_recipient_index);
    raw.extend_from_slice(policy.pool_owner_commitment.as_bytes());
    raw.push(policy.allocations.len() as u8);
    for a in &policy.allocations {
        raw.extend_from_slice(a.destination.as_bytes());
        raw.extend_from_slice(&a.share_bps.to_le_bytes());
        raw.extend_from_slice(&a.ephemeral_pub);
        raw.push(a.view_tag);
        raw.extend_from_slice(&(a.kem_ciphertext.len() as u32).to_le_bytes());
        raw.extend_from_slice(&a.kem_ciphertext);
        raw.extend_from_slice(&a.sealed_note);
    }
    domain_hash("XCR.LEGACY.POLICY_HASH.V1", &[&raw])
}

pub fn legacy_set_policy_digest(
    chain: &ChainDomain,
    owner: &Address,
    clear: bool,
    policy: Option<&LegacySplitPolicy>,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    let pol_hash = policy.map_or(Hash32::ZERO, policy_commitment_hash);
    chain_domain_hash(
        "XCR.LEGACY.SET_POLICY.V2",
        chain,
        &[
            owner.as_bytes(),
            &[u8::from(clear)],
            pol_hash.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn heartbeat_ping_digest(
    chain: &ChainDomain,
    owner: &Address,
    epoch: EpochId,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.LEGACY.HEARTBEAT_PING.V2",
        chain,
        &[owner.as_bytes(), &epoch.0.to_le_bytes(), salt],
    )
}

/// How many epochs a signed Legacy status query may differ from the node's own epoch.
pub const LEGACY_STATUS_QUERY_EPOCH_SLACK: u64 = 1;

/// What an owner signs to read the status of their own Legacy Split plan: the network, an
/// epoch and the owner. A node answers only the owner, and only for an epoch within
/// [`LEGACY_STATUS_QUERY_EPOCH_SLACK`] of its own, so a query seen once can't be used to keep
/// watching the plan.
pub fn legacy_status_query_digest(chain: &ChainDomain, owner: &Address, epoch: EpochId) -> Hash32 {
    chain_domain_hash(
        "XCR.LEGACY.STATUS_QUERY.V1",
        chain,
        &[owner.as_bytes(), &epoch.0.to_le_bytes()],
    )
}

pub fn legacy_cancel_claim_digest(
    chain: &ChainDomain,
    owner: &Address,
    is_guardian_wots: bool,
    epoch: EpochId,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.LEGACY.CANCEL_CLAIM.V2",
        chain,
        &[
            owner.as_bytes(),
            &[u8::from(is_guardian_wots)],
            &epoch.0.to_le_bytes(),
            salt,
        ],
    )
}

/// Signs a Vault or Legacy operation as the account owner, embedding the 1,984-byte
/// `HybridKeyBundle` when `kp` is a hybrid post-quantum keypair so verifiers can check the
/// signature even if the account has never spent before.
pub fn sign_vault_or_legacy_owner(kp: &mut Keypair, digest: &Hash32) -> Vec<u8> {
    kp.sign_publishing_key_bundle(digest.as_bytes())
        .unwrap_or_else(|| kp.sign(digest.as_bytes()))
        .to_bytes()
}

/// Signs a Vault emergency cancel or Legacy claim cancel with a WOTS+ Guardian keypair using its
/// crash-safe `OneTimeLeafStore`.
pub fn sign_guardian_cancel<S: OneTimeLeafStore>(
    guardian_kp: &mut Keypair,
    store: &mut S,
    digest: &Hash32,
) -> Result<(PublicKey, Vec<u8>), String> {
    if guardian_kp.public_key().scheme != SignatureScheme::WotsPlusMerkle {
        return Err("guardian keypair must use WotsPlusMerkle".to_owned());
    }
    let sig = guardian_kp
        .sign_one_time(digest.as_bytes(), store)
        .map_err(|e| format!("guardian one-time sign failed: {e}"))?;
    Ok((guardian_kp.public_key(), sig.to_bytes()))
}

/// Verifies either an account self-contained hybrid signature OR a WOTS+ Guardian signature
/// matching `active_guardian_root`.
///
/// Stateless: the owner branch is valid if the account has not rotated its key. A node checks
/// through the ledger with [`verify_owner_or_guardian_sig_in`].
pub fn verify_owner_or_guardian_sig(
    owner: &Address,
    actor_pubkey: &PublicKey,
    is_guardian_wots: bool,
    active_guardian_root: Option<Hash32>,
    digest: &Hash32,
    sig_bytes: &[u8],
) -> bool {
    verify_owner_or_guardian_sig_in(
        &crate::key_rotation::NotRotated,
        owner,
        actor_pubkey,
        is_guardian_wots,
        active_guardian_root,
        digest,
        sig_bytes,
    )
}

/// [`verify_owner_or_guardian_sig`] as the ledger `keys` says: the owner branch takes the key
/// that may act for `owner` now ([`crate::key_rotation::may_act`]). The guardian branch is a
/// separate key that rotation does not touch.
pub fn verify_owner_or_guardian_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    owner: &Address,
    actor_pubkey: &PublicKey,
    is_guardian_wots: bool,
    active_guardian_root: Option<Hash32>,
    digest: &Hash32,
    sig_bytes: &[u8],
) -> bool {
    let Some(sig) = Signature::from_bytes(sig_bytes) else {
        return false;
    };
    if is_guardian_wots {
        let Some(expected_root) = active_guardian_root else {
            return false;
        };
        actor_pubkey.scheme == SignatureScheme::WotsPlusMerkle
            && expected_root != Hash32::ZERO
            && actor_pubkey.merkle_root == expected_root
            && actor_pubkey.verify(digest.as_bytes(), &sig)
    } else {
        crate::key_rotation::may_act(keys, owner, actor_pubkey)
            && actor_pubkey.verify(digest.as_bytes(), &sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stealth_legacy_allocations_isolate_messages_and_pad_to_constant_540_bytes() {
        let spouse = StealthKeypair::from_seed(&[0x21; 32]);
        let charity = StealthKeypair::from_seed(&[0x22; 32]);
        let stranger = StealthKeypair::from_seed(&[0x23; 32]);

        let a_spouse = build_stealth_legacy_allocation(
            &spouse.meta_address(),
            7_500,
            "Thank you for every year together — Sam",
            &[0x91; 32],
        )
        .unwrap();
        let a_charity = build_stealth_legacy_allocation(
            &charity.meta_address(),
            2_500,
            "", // Empty note must still produce an indistinguishable 540-byte ciphertext!
            &[0x92; 32],
        )
        .unwrap();

        assert_eq!(a_spouse.sealed_note.len(), LEGACY_NOTE_SEALED_BYTES);
        assert_eq!(a_charity.sealed_note.len(), LEGACY_NOTE_SEALED_BYTES);
        assert_ne!(a_spouse.destination, a_charity.destination);

        // Spouse sees ONLY their 75.00% allocation + personal message:
        let (_, bps1, _, msg1) = scan_finalized_legacy_allocation(&spouse, &a_spouse).unwrap();
        assert_eq!(bps1, 7_500);
        assert_eq!(msg1, "Thank you for every year together — Sam");
        assert!(scan_finalized_legacy_allocation(&spouse, &a_charity).is_none());

        // Charity sees ONLY their 25.00% allocation + empty note:
        let (_, bps2, _, msg2) = scan_finalized_legacy_allocation(&charity, &a_charity).unwrap();
        assert_eq!(bps2, 2_500);
        assert_eq!(msg2, "");
        assert!(scan_finalized_legacy_allocation(&charity, &a_spouse).is_none());

        // Stranger sees nothing at all:
        assert!(scan_finalized_legacy_allocation(&stranger, &a_spouse).is_none());
        assert!(scan_finalized_legacy_allocation(&stranger, &a_charity).is_none());
    }

    #[test]
    fn the_claim_witness_does_not_open_the_personal_note() {
        let heir = StealthKeypair::from_seed(&[0x31; 32]);
        let a = build_stealth_legacy_allocation(&heir.meta_address(), 10_000, "hi", &[0x93; 32])
            .unwrap();
        let (_, _, kdf, msg) = scan_finalized_legacy_allocation(&heir, &a).unwrap();
        assert_eq!(msg, "hi");
        // `kdf` is published when the output is claimed; it must not open the note (XCR-07).
        assert_eq!(
            open_legacy_note_512(&kdf, &a.destination, &a.sealed_note),
            None
        );
    }
}
