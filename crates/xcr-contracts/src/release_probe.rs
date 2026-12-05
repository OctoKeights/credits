//! Every contract decision, on fixed inputs, before a release is signed.
//!
//! Each public function that validates, parses, or checks a signature is called once with
//! input that must be accepted and once with input that must be refused: an empty buffer, a
//! zero amount, a flipped signature, an overflow, or a window that has already ended. Digests
//! that cannot fail are not decisions. No socket, file, clock, or random source is used.

use xcr_crypto::{
    EphemeralLeafStore, Keypair, PublicKey, Signature, SignatureScheme, StealthKeypair,
};
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32};

use crate::wire::{
    Addr, Amt, Bundle, Codec, Epoch, Hash as WireHash, Kem, Pubkey, Scheme, Sig, ZeroIsUnset,
};

const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB2; 32];
const CAROL: [u8; 32] = [0xC3; 32];
const SALT: [u8; 16] = [0x57; 16];
const NOW: u64 = 1_800_000_000;

struct Who {
    alice: Address,
    alice_pk: PublicKey,
    bob: Address,
    bob_pk: PublicKey,
}

fn chain() -> ChainDomain {
    ChainDomain::new("xcr-contracts-probe", Hash32([0x3c; 32]))
}

fn one() -> Amount {
    Amount::from_bits(1_000_000)
}

fn bits(n: u64) -> Amount {
    Amount::from_bits(n)
}

fn flipped(sig: &[u8]) -> Vec<u8> {
    let mut out = if sig.is_empty() {
        vec![0]
    } else {
        sig.to_vec()
    };
    let last = out.len() - 1;
    out[last] ^= 0xff;
    out
}

fn ensure(module: &str, decision: &str, ok: bool) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("contracts.{module} {decision}"))
    }
}

fn who() -> Who {
    let alice = crate::keys::pocket_keypair(&ALICE);
    let bob = crate::keys::pocket_keypair(&BOB);
    Who {
        alice: alice.address(),
        alice_pk: alice.public_key(),
        bob: bob.address(),
        bob_pk: bob.public_key(),
    }
}

/// The contracts pre-sign report. `Err` names the module and the decision that came out wrong.
pub fn release_probe() -> Result<Vec<String>, String> {
    let w = who();
    let c = chain();
    let mut lines = vec!["component xcr-contracts modules=28 accept=1 refuse=1".to_owned()];
    lines.push(cancel_copilot(&c, &w)?);
    lines.push(cancellable_sends(&c, &w)?);
    lines.push(checks(&c, &w)?);
    lines.push(credscript(&w)?);
    lines.push(deeds(&c, &w)?);
    lines.push(free_transfers(&c, &w)?);
    lines.push(group_pledges(&c, &w)?);
    lines.push(guardian_keys(&c, &w)?);
    lines.push(held_and_drops(&c, &w)?);
    lines.push(htlc(&c, &w)?);
    lines.push(key_rotation(&c, &w)?);
    lines.push(keys(&w)?);
    lines.push(lanes(&c, &w)?);
    lines.push(legacy_and_vault(&c, &w)?);
    lines.push(limited_keys(&c, &w)?);
    lines.push(liquidity(&c, &w)?);
    lines.push(metered(&c, &w)?);
    lines.push(milestones(&c, &w)?);
    lines.push(offline(&c, &w)?);
    lines.push(onchain_names(&c, &w)?);
    lines.push(orders(&c, &w)?);
    lines.push(paychan(&c, &w)?);
    lines.push(pocket(&c)?);
    lines.push(polls(&c, &w)?);
    lines.push(prices(&c, &w)?);
    lines.push(restricted(&c, &w)?);
    lines.push(tokens(&c)?);
    lines.push(wire_codecs(&w)?);
    Ok(lines)
}

fn cancel_copilot(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::cancel_copilot::*;
    let m = "cancel_copilot";
    let set_bob = CopilotChange::Set(w.bob_pk);
    let encoded = set_bob.encode();
    ensure(m, "change_decode_accept", CopilotChange::decode(&encoded) == Some(set_bob))?;
    ensure(m, "change_decode_refuse", CopilotChange::decode(&[]).is_none())?;

    let code = copilot_key_code(&w.bob_pk);
    ensure(m, "key_code_accept", parse_copilot_key_code(&code) == Some(w.bob_pk))?;
    ensure(m, "key_code_refuse", parse_copilot_key_code("nope").is_none())?;

    let waiting = CopilotRecord {
        current: Some(w.bob_pk),
        pending: Some(CopilotChange::Remove),
        pending_effective_unix: NOW,
    };
    ensure(m, "effective_before", effective_copilot(Some(&waiting), NOW - 1) == Some(w.bob_pk))?;
    ensure(m, "effective_after", effective_copilot(Some(&waiting), NOW).is_none())?;
    ensure(m, "effective_none", effective_copilot(None, NOW).is_none())?;

    let signed = sign_copilot_register(c, &ALICE, set_bob, 0, bits(1_000), SALT)
        .map_err(|e| format!("contracts.{m} register_accept {e:?}"))?;
    ensure(m, "register_verify", signed.verify(c))?;
    ensure(m, "register_verify_in", signed.verify_in(&crate::key_rotation::NotRotated, c))?;
    let mut bad = signed.clone();
    bad.sig = flipped(&bad.sig);
    ensure(m, "register_sig_flip", !bad.verify(c))?;
    sign_copilot_register(c, &ALICE, CopilotChange::Set(w.alice_pk), 0, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} register_own_key"))?;

    check_copilot_registration(&w.alice, None, &set_bob, NOW, NOW, 3_600)
        .map_err(|e| format!("contracts.{m} check_register_accept {e:?}"))?;
    check_copilot_registration(&w.alice, None, &CopilotChange::Remove, NOW, NOW, 3_600)
        .err()
        .ok_or_else(|| format!("contracts.{m} check_register_refuse"))?;

    let send_id = Hash32([0x11; 32]);
    let (copilot_pk, _, sig) = sign_copilot_cancel(c, &BOB, &send_id, &w.alice);
    let pending = CopilotCancelSend {
        send_id: &send_id,
        sender: &w.alice,
        cancel_until_unix: NOW + 60,
        state: SendState::Pending,
        copilot_at_creation: Some(&copilot_pk),
    };
    check_copilot_cancel(c, &pending, &copilot_pk, &sig, NOW)
        .map_err(|e| format!("contracts.{m} cancel_accept {e:?}"))?;
    check_copilot_cancel(c, &pending, &copilot_pk, &sig, NOW + 60)
        .err()
        .ok_or_else(|| format!("contracts.{m} cancel_window"))?;
    let none = CopilotCancelSend { copilot_at_creation: None, ..pending };
    check_copilot_cancel(c, &none, &copilot_pk, &sig, NOW)
        .err()
        .ok_or_else(|| format!("contracts.{m} cancel_no_copilot"))?;
    Ok(format!(
        "contracts.{m} register=accept sig_flip=refuse window=expired no_copilot=refuse"
    ))
}

fn cancellable_sends(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::cancellable_sends::*;
    let m = "cancellable_sends";
    sign_cancellable_send(c, &ALICE, &w.bob, Amount::ZERO, NOW + 60, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} zero_amount"))?;
    let sent = sign_cancellable_send(c, &ALICE, &w.bob, one(), NOW + 3_600, bits(1_000), SALT)
        .map_err(|e| format!("contracts.{m} accept {e}"))?;
    ensure(
        m,
        "verify",
        crate::keys::verify_pocket_sig(&sent.sender_pubkey, &sent.sender, &sent.send_id, &sent.sig),
    )?;
    ensure(
        m,
        "sig_flip",
        !crate::keys::verify_pocket_sig(
            &sent.sender_pubkey,
            &sent.sender,
            &sent.send_id,
            &flipped(&sent.sig),
        ),
    )?;
    ensure(m, "window_on", offer_window_by_default(bits(101), bits(100), true))?;
    ensure(m, "window_off", !offer_window_by_default(bits(100), bits(100), true))?;
    ensure(m, "window_known", !offer_window_by_default(bits(101), bits(100), false))?;
    Ok(format!("contracts.{m} amount=accept zero=refuse window=boundary sig_flip=refuse"))
}

fn checks(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::checks::*;
    let m = "checks";
    DigitalCheck::issue(c, &ALICE, w.bob, Amount::ZERO, NOW + 60, SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} zero_ceiling"))?;
    let check = DigitalCheck::issue(c, &ALICE, w.bob, one(), NOW + 86_400, SALT)
        .map_err(|e| format!("contracts.{m} issue {e}"))?;
    ensure(m, "verify", check.verify(c))?;
    ensure(m, "verify_in", check.verify_in(&crate::key_rotation::NotRotated, c))?;
    let mut bad = check.clone();
    bad.drawer_sig65 = flipped(&bad.drawer_sig65);
    ensure(m, "sig_flip", !bad.verify(c))?;
    ensure(m, "bytes_refuse", DigitalCheck::from_bytes(c, &[]).is_none())?;
    let raw = check.to_bytes();
    ensure(m, "bytes_accept", DigitalCheck::from_bytes(c, &raw).is_some())?;
    ensure(m, "uri_refuse", DigitalCheck::from_uri(c, "nope").is_none())?;
    ensure(m, "uri_accept", DigitalCheck::from_uri(c, &check.to_uri()).is_some())?;
    sign_check_cash(c, &BOB, &check, Amount::ZERO)
        .err()
        .ok_or_else(|| format!("contracts.{m} cash_zero"))?;
    let (payee_pk, cash_sig) = sign_check_cash(c, &BOB, &check, one())
        .map_err(|e| format!("contracts.{m} cash {e}"))?;
    let digest = check_cash_digest(c, &check.check_id, one());
    ensure(m, "cash_verify", crate::keys::verify_pocket_sig(&payee_pk, &w.bob, &digest, &cash_sig))?;
    ensure(
        m,
        "cash_flip",
        !crate::keys::verify_pocket_sig(&payee_pk, &w.bob, &digest, &flipped(&cash_sig)),
    )?;
    let id = check.check_id;
    ensure(m, "status_open", check_status(|_| false, &id) == CHECK_STATUS_OPEN)?;
    ensure(m, "status_cashed", check_status(|h| *h == id, &id) == CHECK_STATUS_CASHED)?;
    let marker = check_cancelled_marker(&id);
    ensure(
        m,
        "status_cancelled",
        check_status(|h| *h == id || *h == marker, &id) == CHECK_STATUS_CANCELLED,
    )?;
    Ok(format!(
        "contracts.{m} issue=accept zero=refuse sig_flip=refuse status=open,cashed,cancelled"
    ))
}

fn credscript(w: &Who) -> Result<String, String> {
    use crate::credscript::*;
    let m = "credscript";
    CredScript::new(vec![])
        .err()
        .ok_or_else(|| format!("contracts.{m} empty_script"))?;
    CredScript::new(vec![CredOp::CheckThreshold { k: 0, keys: vec![] }])
        .err()
        .ok_or_else(|| format!("contracts.{m} threshold"))?;
    let ctx = CredEvalContext {
        spend_digest: Hash32([0x22; 32]),
        now_unix: NOW,
        primary_recipient: w.alice,
    };
    let yes = CredScript::new(vec![CredOp::PushTrue]).map_err(|e| format!("contracts.{m} {e}"))?;
    ensure(m, "push_true", yes.evaluate(&[], &ctx))?;
    let pre = [0x19u8; 32];
    let locked = CredScript::new(vec![CredOp::Sha256Eq(Hash32(xcr_crypto::sha256(&pre)))])
        .map_err(|e| format!("contracts.{m} {e}"))?;
    ensure(
        m,
        "preimage_accept",
        locked.evaluate(&[CredWitnessItem::Preimage32(pre)], &ctx),
    )?;
    ensure(
        m,
        "preimage_refuse",
        !locked.evaluate(&[CredWitnessItem::Preimage32([0; 32])], &ctx),
    )?;
    let after = CredScript::new(vec![CredOp::AfterUnix(NOW)]).map_err(|e| format!("contracts.{m} {e}"))?;
    ensure(m, "after_accept", after.evaluate(&[], &ctx))?;
    let early = CredEvalContext { now_unix: NOW - 1, ..ctx };
    ensure(m, "after_refuse", !after.evaluate(&[], &early))?;
    let before = CredScript::new(vec![CredOp::BeforeUnix(NOW)]).map_err(|e| format!("contracts.{m} {e}"))?;
    ensure(m, "before_accept", before.evaluate(&[], &ctx))?;
    let late = CredEvalContext { now_unix: NOW + 1, ..ctx };
    ensure(m, "before_refuse", !before.evaluate(&[], &late))?;
    let pay = CredScript::new(vec![CredOp::RequireRecipient(w.alice)])
        .map_err(|e| format!("contracts.{m} {e}"))?;
    ensure(m, "recipient_accept", pay.evaluate(&[], &ctx))?;
    let other = CredEvalContext { primary_recipient: w.bob, ..ctx };
    ensure(m, "recipient_refuse", !pay.evaluate(&[], &other))?;
    let heir = CredScript::inheritance_vault(w.alice_pk, w.bob_pk, NOW);
    ensure(m, "inheritance_no_witness", !heir.evaluate(&[], &ctx))?;
    ensure(m, "bytes_refuse", CredScript::from_bytes(&[]).is_none())?;
    ensure(m, "bytes_accept", CredScript::from_bytes(&yes.to_bytes()).is_some())?;
    ensure(m, "uri_refuse", CredScript::from_uri("nope").is_none())?;
    ensure(m, "uri_accept", CredScript::from_uri(&yes.to_uri()).is_some())?;
    let witness = vec![CredWitnessItem::Preimage32(pre)];
    let packed = encode_witness_stack(&witness);
    ensure(m, "witness_accept", decode_witness_stack(&packed) == Some(witness))?;
    ensure(m, "witness_refuse", decode_witness_stack(&[]).is_none())?;
    Ok(format!(
        "contracts.{m} script=accept empty=refuse preimage=accept,refuse window=open,expired witness=accept,refuse"
    ))
}

fn deeds(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::deeds_and_endorsements::*;
    let m = "deeds_and_endorsements";
    sign_deed_issue(c, &ALICE, &w.bob, "", "title", Hash32([1; 32]), bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} empty_collection"))?;
    let (issuer, pk, id, sig) = sign_deed_issue(
        c,
        &ALICE,
        &w.bob,
        "land",
        "plot",
        Hash32([1; 32]),
        bits(1_000),
        SALT,
    )
    .map_err(|e| format!("contracts.{m} issue {e}"))?;
    ensure(m, "verify", verify_deed_or_endorsement_sig(&pk, &issuer, &id, &sig))?;
    ensure(
        m,
        "verify_in",
        verify_deed_or_endorsement_sig_in(&crate::key_rotation::NotRotated, &pk, &issuer, &id, &sig),
    )?;
    ensure(m, "sig_flip", !verify_deed_or_endorsement_sig(&pk, &issuer, &id, &flipped(&sig)))?;
    sign_endorsement_issue(c, &ALICE, &w.bob, "", Hash32([2; 32]), 0, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} empty_schema"))?;
    let claim = "paid in full";
    let salt = [0x19u8; 16];
    let commitment = compute_claim_commitment(claim, &salt);
    let proof = EndorsementProof {
        endorsement_id: Hash32([7; 32]),
        claim_salt: salt,
        claim: claim.to_owned(),
    };
    let parsed = EndorsementProof::parse(&proof.to_text())
        .map_err(|e| format!("contracts.{m} proof_parse {e}"))?;
    ensure(m, "proof_commitment", parsed.commitment() == commitment)?;
    EndorsementProof::parse("nope").err().ok_or_else(|| format!("contracts.{m} proof_refuse"))?;
    ensure(
        m,
        "proof_valid",
        check_endorsement_proof(&proof, &commitment, 0, false, NOW) == EndorsementVerdict::Valid,
    )?;
    ensure(
        m,
        "proof_mismatch",
        check_endorsement_proof(&proof, &Hash32([9; 32]), 0, false, NOW)
            == EndorsementVerdict::ClaimMismatch,
    )?;
    ensure(
        m,
        "proof_revoked",
        check_endorsement_proof(&proof, &commitment, 0, true, NOW) == EndorsementVerdict::Revoked,
    )?;
    ensure(
        m,
        "proof_expired",
        check_endorsement_proof(&proof, &commitment, NOW, false, NOW) == EndorsementVerdict::Expired,
    )?;
    Ok(format!(
        "contracts.{m} issue=accept empty=refuse sig_flip=refuse proof=valid,mismatch,revoked,expired"
    ))
}

fn free_transfers(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::free_transfers::*;
    let m = "free_transfers";
    sign_free_transfer(c, &ALICE, &w.bob, 20_000, 0, Amount::ZERO)
        .err()
        .ok_or_else(|| format!("contracts.{m} zero_amount"))?;
    sign_free_transfer(c, &ALICE, &w.bob, 20_000, FREE_TRANSFERS_PER_DAY, one())
        .err()
        .ok_or_else(|| format!("contracts.{m} slot"))?;
    let (sender, pk, id, sig) = sign_free_transfer(c, &ALICE, &w.bob, 20_000, 0, one())
        .map_err(|e| format!("contracts.{m} accept {e}"))?;
    ensure(m, "verify", verify_free_transfer_sig(&pk, &sender, &id, &sig))?;
    ensure(
        m,
        "verify_in",
        verify_free_transfer_sig_in(&crate::key_rotation::NotRotated, &pk, &sender, &id, &sig),
    )?;
    ensure(m, "sig_flip", !verify_free_transfer_sig(&pk, &sender, &id, &flipped(&sig)))?;
    Ok(format!("contracts.{m} transfer=accept zero=refuse slot=refuse sig_flip=refuse"))
}

fn group_pledges(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::group_pledges::*;
    let m = "group_pledges";
    ensure(m, "deadline_accept", group_pledge_deadline_ok(NOW, NOW + 86_400))?;
    ensure(m, "deadline_refuse", !group_pledge_deadline_ok(NOW, NOW))?;
    ensure(
        m,
        "total_accept",
        group_pledge_total(&[(w.alice, one()), (w.bob, one())]) == Some(bits(2_000_000)),
    )?;
    ensure(
        m,
        "total_overflow",
        group_pledge_total(&[(w.alice, bits(u64::MAX)), (w.bob, bits(1))]).is_none(),
    )?;
    sign_group_pledge_create(c, &ALICE, &w.bob, "", one(), NOW + 86_400, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} empty_title"))?;
    let (creator, pk, id, sig) = sign_group_pledge_create(
        c,
        &ALICE,
        &w.bob,
        "school",
        one(),
        NOW + 86_400,
        bits(1_000),
        SALT,
    )
    .map_err(|e| format!("contracts.{m} create {e}"))?;
    ensure(m, "verify", crate::keys::verify_pocket_sig(&pk, &creator, &id, &sig))?;
    ensure(m, "sig_flip", !crate::keys::verify_pocket_sig(&pk, &creator, &id, &flipped(&sig)))?;
    Ok(format!(
        "contracts.{m} deadline=accept,refuse total=accept overflow=refuse create=accept empty=refuse"
    ))
}

fn guardian_keys(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::guardian_keys::*;
    let m = "guardian_keys";
    let start = GuardianRecord::start_time_for(None, NOW);
    GuardianRecord::check_start_time(None, start, NOW)
        .map_err(|e| format!("contracts.{m} start_accept {e:?}"))?;
    GuardianRecord::check_start_time(None, NOW + 10_000, NOW)
        .err()
        .ok_or_else(|| format!("contracts.{m} start_refuse"))?;
    let root = w.bob_pk.merkle_root;
    GuardianRecord::after_registration(None, 1, Hash32::ZERO, NOW)
        .err()
        .ok_or_else(|| format!("contracts.{m} empty_root"))?;
    let record = GuardianRecord::after_registration(None, 1, root, NOW)
        .map_err(|e| format!("contracts.{m} register_record {e:?}"))?;
    ensure(m, "in_force", record.key_in_force(NOW) == Some(root))?;
    ensure(m, "not_yet", record.key_in_force(NOW.saturating_sub(1)).is_none())?;

    let signed = sign_guardian_registration(c, &ALICE, 1, root, NOW);
    ensure(
        m,
        "sig_accept",
        verify_guardian_registration_sig(&signed.owner, &signed.owner_pubkey, &signed.tx_id, &signed.sig),
    )?;
    ensure(
        m,
        "sig_in",
        verify_guardian_registration_sig_in(
            &crate::key_rotation::NotRotated,
            &signed.owner,
            &signed.owner_pubkey,
            &signed.tx_id,
            &signed.sig,
        ),
    )?;
    ensure(
        m,
        "sig_flip",
        !verify_guardian_registration_sig(
            &signed.owner,
            &signed.owner_pubkey,
            &signed.tx_id,
            &flipped(&signed.sig),
        ),
    )?;

    let mut kp = crate::keys::pocket_keypair(&ALICE);
    let msg = b"guardian";
    let bytes = crate::keys::sign_self_contained(&mut kp, msg);
    let parsed = Signature::from_bytes(&bytes).ok_or_else(|| format!("contracts.{m} auth_parse"))?;
    let live = GuardianRecord {
        generation: 1,
        root: kp.public_key().merkle_root,
        active_from_unix: NOW,
        previous_root: Hash32::ZERO,
    };
    ensure(m, "auth_accept", verify_guardian_authorization(&live, NOW, msg, &parsed))?;
    ensure(m, "auth_early", !verify_guardian_authorization(&live, NOW - 1, msg, &parsed))?;
    Ok(format!(
        "contracts.{m} start=accept,refuse record=accept empty=refuse sig_flip=refuse auth=accept,early"
    ))
}

fn held_and_drops(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::held_payments_and_drops::*;
    let m = "held_payments_and_drops";
    sign_held_payment_create(c, &ALICE, &w.bob, Amount::ZERO, NOW + 60, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} held_zero"))?;
    let (sender, pk, id, sig) =
        sign_held_payment_create(c, &ALICE, &w.bob, one(), NOW + 3_600, bits(1_000), SALT)
            .map_err(|e| format!("contracts.{m} held {e}"))?;
    ensure(m, "held_verify", verify_gift_or_burn_sig(&pk, &sender, &id, &sig))?;
    ensure(m, "held_flip", !verify_gift_or_burn_sig(&pk, &sender, &id, &flipped(&sig)))?;

    let drop_id = Hash32([0x0d; 32]);
    let secret = [0x5e; 32];
    let uri = encode_drop_uri(&drop_id, &secret);
    ensure(m, "drop_uri_accept", decode_drop_uri(&uri) == Some((drop_id, secret)))?;
    ensure(m, "drop_uri_refuse", decode_drop_uri("nope").is_none())?;
    sign_drop_create(c, &ALICE, Amount::ZERO, 1, secret, NOW + 60, bits(1_000))
        .err()
        .ok_or_else(|| format!("contracts.{m} drop_zero"))?;
    let created = sign_drop_create(c, &ALICE, one(), 1, secret, NOW + 3_600, bits(1_000))
        .map_err(|e| format!("contracts.{m} drop_create {e}"))?;
    let claim = sign_drop_claim(c, &secret, &created.2, &BOB);
    ensure(
        m,
        "drop_claim_accept",
        verify_drop_claim(
            c,
            &created.3,
            &created.2,
            &claim.claimant,
            &claim.claimant_pubkey,
            &claim.claimant_sig,
            &claim.claim_pubkey,
            &claim.claim_sig,
        ),
    )?;
    ensure(
        m,
        "drop_claim_flip",
        !verify_drop_claim(
            c,
            &created.3,
            &created.2,
            &claim.claimant,
            &claim.claimant_pubkey,
            &flipped(&claim.claimant_sig),
            &claim.claim_pubkey,
            &claim.claim_sig,
        ),
    )?;

    sign_burn_receipt(c, &ALICE, None, 0, "ash", SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} burn_zero"))?;
    let (burner, bpk, bid, bsig) = sign_burn_receipt(c, &ALICE, None, 5, "ash", SALT)
        .map_err(|e| format!("contracts.{m} burn {e}"))?;
    let burn_fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    let burn_msg = burn_receipt_signing_digest(c, &bid, burn_fee);
    ensure(m, "burn_verify", verify_gift_or_burn_sig(&bpk, &burner, &burn_msg, &bsig))?;
    ensure(m, "burn_flip", !verify_gift_or_burn_sig(&bpk, &burner, &burn_msg, &flipped(&bsig)))?;
    let receipt = BurnReceipt {
        burner,
        asset_id: None,
        amount: 5,
        memo: "ash".to_owned(),
        salt: SALT,
    };
    ensure(m, "burn_uri_accept", BurnReceipt::from_uri(&receipt.to_uri()).is_some())?;
    ensure(m, "burn_uri_refuse", BurnReceipt::from_uri("").is_none())?;
    Ok(format!(
        "contracts.{m} held=accept zero=refuse drop=accept,refuse burn=accept zero=refuse uri=accept,empty"
    ))
}

fn htlc(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::htlc_offers::*;
    let m = "htlc_offers";
    let (preimage, hashlock) = generate_htlc_secret(&[0x19; 32]);
    ensure(m, "preimage_accept", verify_htlc_preimage(&preimage, &hashlock))?;
    ensure(m, "preimage_refuse", !verify_htlc_preimage(&[0; 32], &hashlock))?;
    ensure(m, "btc_open", counter_asset_is_script_htlc("BTC") && swap_offer_open_on_mainnet("BTC"))?;
    ensure(
        m,
        "eth_closed",
        !counter_asset_is_script_htlc("ETH") && !swap_offer_open_on_mainnet("ETH"),
    )?;
    AtomicSwapOffer::sign_new(c, &ALICE, Amount::ZERO, "BTC", "1", hashlock, 3_600, NOW + 3_600)
        .err()
        .ok_or_else(|| format!("contracts.{m} offer_zero"))?;
    let offer = AtomicSwapOffer::sign_new(c, &ALICE, one(), "BTC", "1", hashlock, 3_600, NOW + 3_600)
        .map_err(|e| format!("contracts.{m} offer {e}"))?;
    ensure(m, "offer_verify", offer.verify(c))?;
    ensure(m, "offer_verify_in", offer.verify_in(&crate::key_rotation::NotRotated, c))?;
    let mut bad = offer.clone();
    bad.signature_65 = flipped(&bad.signature_65);
    ensure(m, "offer_flip", !bad.verify(c))?;
    ensure(m, "offer_bytes_refuse", AtomicSwapOffer::from_bytes(c, &[]).is_none())?;
    ensure(m, "offer_bytes_accept", AtomicSwapOffer::from_bytes(c, &offer.to_bytes()).is_some())?;
    ensure(m, "offer_uri_refuse", AtomicSwapOffer::from_uri(c, "nope").is_none())?;
    let (sender, pk, escrow, sig) =
        sign_htlc_lock(c, &ALICE, &w.bob, one(), bits(1_000), &hashlock, NOW + 3_600, SALT);
    ensure(m, "lock_verify", crate::keys::verify_pocket_sig(&pk, &sender, &escrow, &sig))?;
    ensure(m, "lock_flip", !crate::keys::verify_pocket_sig(&pk, &sender, &escrow, &flipped(&sig)))?;
    Ok(format!(
        "contracts.{m} preimage=accept,refuse btc=open eth=closed offer=accept zero=refuse lock_sig_flip=refuse"
    ))
}

fn key_rotation(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::key_rotation::*;
    let m = "key_rotation";
    ensure(m, "may_act", may_act(&NotRotated, &w.alice, &w.alice_pk))?;
    ensure(m, "may_not", !may_act(&NotRotated, &w.alice, &w.bob_pk))?;
    ensure(
        m,
        "authorised",
        authorised_spend_key(&w.alice, None, &w.alice_pk),
    )?;
    ensure(
        m,
        "unauthorised",
        !authorised_spend_key(&w.alice, None, &w.bob_pk),
    )?;
    let digest = Hash32([0x44; 32]);
    let mut kp = crate::keys::pocket_keypair(&ALICE);
    let sig = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    ensure(
        m,
        "account_sig",
        verify_account_sig(&w.alice, None, &w.alice_pk, &digest, &sig),
    )?;
    ensure(
        m,
        "account_sig_flip",
        !verify_account_sig(&w.alice, None, &w.alice_pk, &digest, &flipped(&sig)),
    )?;
    ensure(
        m,
        "account_sig_in",
        verify_account_sig_in(&NotRotated, &w.alice, &w.alice_pk, &digest, &sig),
    )?;

    const SCHEMES: &[SignatureScheme] = &[SignatureScheme::HybridSchnorr25519MlDsa65];
    let limits = RotationLimits {
        max_future_epochs: 2,
        max_age_epochs: 10,
        allowed_new_schemes: SCHEMES,
        escape_signed_only: false,
    };
    let epoch = EpochId(10);
    sign_key_rotation(c, &w.alice, 1, &ALICE, &ALICE, epoch)
        .err()
        .ok_or_else(|| format!("contracts.{m} same_key"))?;
    let cert = sign_key_rotation(c, &w.alice, 1, &ALICE, &BOB, epoch)
        .map_err(|e| format!("contracts.{m} rotate {e}"))?;
    check_key_rotation(c, &cert.account, None, &cert, epoch, &limits)
        .map_err(|e| format!("contracts.{m} check_accept {e:?}"))?;
    check_key_rotation(c, &Address::from_bytes([9; 32]), None, &cert, epoch, &limits)
        .err()
        .ok_or_else(|| format!("contracts.{m} wrong_account"))?;
    check_key_rotation(c, &cert.account, None, &cert, EpochId(10 + 11), &limits)
        .err()
        .ok_or_else(|| format!("contracts.{m} expired"))?;

    let escape = escape_keypair(&[0xE5; 32]);
    let (acct, apk, _tx, esig) =
        sign_escape_root_register(c, &ALICE, &escape.public_key(), bits(1_000), false);
    let record = check_escape_root_registration(
        c,
        &acct,
        None,
        &apk,
        &escape.public_key().root,
        bits(1_000),
        false,
        &esig,
    )
    .map_err(|e| format!("contracts.{m} escape_accept {e:?}"))?;
    check_escape_root_registration(
        c,
        &acct,
        None,
        &apk,
        &escape.public_key().root,
        bits(1_000),
        false,
        &[],
    )
    .err()
    .ok_or_else(|| format!("contracts.{m} escape_empty_sig"))?;
    sign_key_rotation_with_escape(c, &w.alice, 1, &w.alice_pk, &escape, &ALICE, epoch)
        .err()
        .ok_or_else(|| format!("contracts.{m} escape_same_key"))?;
    let escaped = sign_key_rotation_with_escape(c, &w.alice, 1, &w.alice_pk, &escape, &CAROL, epoch)
        .map_err(|e| format!("contracts.{m} escape_rotate {e}"))?;
    check_key_rotation(c, &w.alice, Some(&record), &escaped, epoch, &limits)
        .map_err(|e| format!("contracts.{m} escape_check {e:?}"))?;
    check_key_rotation(c, &w.alice, None, &escaped, epoch, &limits)
        .err()
        .ok_or_else(|| format!("contracts.{m} escape_missing_root"))?;
    Ok(format!(
        "contracts.{m} may_act=accept,refuse rotate=accept same_key=refuse expired=refuse escape=accept empty_sig=refuse"
    ))
}

fn keys(w: &Who) -> Result<String, String> {
    use crate::keys::*;
    let m = "keys";
    let digest = Hash32([0x4b; 32]);
    let mut kp = pocket_keypair(&ALICE);
    ensure(m, "address", kp.address() == w.alice)?;
    let sig = sign_self_contained(&mut kp, digest.as_bytes());
    ensure(m, "verify", verify_pocket_sig(&w.alice_pk, &w.alice, &digest, &sig))?;
    ensure(
        m,
        "verify_in",
        verify_pocket_sig_in(&crate::key_rotation::NotRotated, &w.alice_pk, &w.alice, &digest, &sig),
    )?;
    ensure(m, "sig_flip", !verify_pocket_sig(&w.alice_pk, &w.alice, &digest, &flipped(&sig)))?;
    ensure(m, "empty_sig", !verify_pocket_sig(&w.alice_pk, &w.alice, &digest, &[]))?;
    ensure(m, "wrong_key", !verify_pocket_sig(&w.bob_pk, &w.alice, &digest, &sig))?;
    let mut old = legacy_pocket_keypair(&ALICE);
    let old_sig = sign_self_contained(&mut old, digest.as_bytes());
    ensure(
        m,
        "legacy_verify",
        verify_pocket_sig(&old.public_key(), &old.address(), &digest, &old_sig),
    )?;
    ensure(
        m,
        "legacy_flip",
        !verify_pocket_sig(&old.public_key(), &old.address(), &digest, &flipped(&old_sig)),
    )?;
    Ok(format!("contracts.{m} verify=accept sig_flip=refuse empty=refuse wrong_key=refuse legacy=accept"))
}

fn lanes(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::lanes_and_bundles::*;
    let m = "lanes_and_bundles";
    check_lane_pay_not_before(NOW, NOW).map_err(|e| format!("contracts.{m} not_before {e:?}"))?;
    check_lane_pay_not_before(NOW, NOW - 1)
        .err()
        .ok_or_else(|| format!("contracts.{m} too_early"))?;
    ensure(m, "seq_accept", next_lane_seq(1) == Some(2))?;
    ensure(m, "seq_overflow", next_lane_seq(u64::MAX).is_none())?;
    check_lane_advance(1, 0, 1).map_err(|e| format!("contracts.{m} advance {e:?}"))?;
    check_lane_advance(0, 0, 1)
        .err()
        .ok_or_else(|| format!("contracts.{m} bad_lane"))?;
    check_lane_advance(1, 5, 5)
        .err()
        .ok_or_else(|| format!("contracts.{m} not_forward"))?;
    sign_parallel_lane_pay(c, &ALICE, &w.bob, 0, 1, one(), bits(1_000))
        .err()
        .ok_or_else(|| format!("contracts.{m} lane_zero"))?;
    let (sender, pk, id, sig) = sign_parallel_lane_pay(c, &ALICE, &w.bob, 1, 1, one(), bits(1_000))
        .map_err(|e| format!("contracts.{m} lane {e}"))?;
    ensure(m, "lane_verify", verify_bundle_or_lane_sig(&pk, &sender, &id, &sig))?;
    ensure(m, "lane_flip", !verify_bundle_or_lane_sig(&pk, &sender, &id, &flipped(&sig)))?;
    sign_parallel_lane_pay_v2(c, &ALICE, &w.bob, 1, u64::MAX, one(), bits(1_000), NOW)
        .err()
        .ok_or_else(|| format!("contracts.{m} seq_end"))?;
    sign_lane_advance(c, &ALICE, 0, 1, bits(1_000))
        .err()
        .ok_or_else(|| format!("contracts.{m} advance_lane"))?;
    let (asender, apk, aid, asig) = sign_lane_advance(c, &ALICE, 1, 2, bits(1_000))
        .map_err(|e| format!("contracts.{m} advance_sign {e}"))?;
    ensure(m, "advance_verify", verify_bundle_or_lane_sig(&apk, &asender, &aid, &asig))?;
    let op = BundleOp::TransferXcr { to: w.bob, amount: one() };
    ensure(m, "bundle_bytes_refuse", decode_bundle_ops(&[]).is_none())?;
    let packed = encode_bundle_ops(&[op.clone()]);
    ensure(m, "bundle_bytes_accept", decode_bundle_ops(&packed).as_deref() == Some(&[op.clone()][..]))?;
    sign_bundle(c, &ALICE, &[], one(), bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} bundle_empty"))?;
    let (bsender, bpk, _ops, bid, bsig) = sign_bundle(c, &ALICE, &[op], one(), bits(1_000), SALT)
        .map_err(|e| format!("contracts.{m} bundle {e}"))?;
    ensure(m, "bundle_verify", verify_bundle_or_lane_sig(&bpk, &bsender, &bid, &bsig))?;
    ensure(
        m,
        "bundle_flip",
        !verify_bundle_or_lane_sig(&bpk, &bsender, &bid, &flipped(&bsig)),
    )?;
    Ok(format!(
        "contracts.{m} window=open,early seq=accept,overflow advance=accept,refuse bundle=accept empty=refuse sig_flip=refuse"
    ))
}

fn legacy_and_vault(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::legacy_and_vault::*;
    let m = "legacy_and_vault";
    ensure(m, "direct_refuse", build_direct_legacy_allocation(w.bob, 0).is_none())?;
    ensure(m, "direct_accept", build_direct_legacy_allocation(w.bob, 5_000).is_some())?;
    let memo = [0x4d; 32];
    let entropy = [0x11; 32];
    let sealed = seal_legacy_note_512(&memo, &w.alice, &entropy, "for the heir");
    ensure(
        m,
        "note_accept",
        open_legacy_note_512(&memo, &w.alice, &sealed).as_deref() == Some("for the heir"),
    )?;
    let mut damaged = sealed;
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    ensure(m, "note_refuse", open_legacy_note_512(&memo, &w.alice, &damaged).is_none())?;
    let direct = build_direct_legacy_allocation(w.bob, 5_000).ok_or_else(|| format!("contracts.{m} direct"))?;
    let stealth = StealthKeypair::from_seed(&[0x5e; 32]);
    ensure(
        m,
        "scan_direct",
        scan_finalized_legacy_allocation(&stealth, &direct).is_none(),
    )?;
    let alloc = build_stealth_legacy_allocation(&stealth.meta_address(), 5_000, "heir", &entropy)
        .ok_or_else(|| format!("contracts.{m} stealth_accept"))?;
    ensure(m, "stealth_zero", build_stealth_legacy_allocation(&stealth.meta_address(), 0, "heir", &entropy).is_none())?;
    let scanned = scan_finalized_legacy_allocation(&stealth, &alloc)
        .ok_or_else(|| format!("contracts.{m} scan_accept"))?;
    ensure(m, "scan_share", scanned.1 == 5_000 && scanned.3 == "heir")?;

    let digest = Hash32([0x56; 32]);
    let mut owner = crate::keys::pocket_keypair(&ALICE);
    let osig = sign_vault_or_legacy_owner(&mut owner, &digest);
    ensure(
        m,
        "owner_sig",
        verify_owner_or_guardian_sig(&w.alice, &w.alice_pk, false, None, &digest, &osig),
    )?;
    ensure(
        m,
        "owner_flip",
        !verify_owner_or_guardian_sig(&w.alice, &w.alice_pk, false, None, &digest, &flipped(&osig)),
    )?;
    ensure(
        m,
        "owner_in",
        verify_owner_or_guardian_sig_in(
            &crate::key_rotation::NotRotated,
            &w.alice,
            &w.alice_pk,
            false,
            None,
            &digest,
            &osig,
        ),
    )?;
    let mut store = EphemeralLeafStore::default();
    sign_guardian_cancel(&mut owner, &mut store, &digest)
        .err()
        .ok_or_else(|| format!("contracts.{m} guardian_not_wots"))?;
    let mut guardian = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x77; 32]);
    let (gpk, gsig) = sign_guardian_cancel(&mut guardian, &mut store, &digest)
        .map_err(|e| format!("contracts.{m} guardian_sign {e}"))?;
    ensure(
        m,
        "guardian_sig",
        verify_owner_or_guardian_sig(&w.alice, &gpk, true, Some(gpk.merkle_root), &digest, &gsig),
    )?;
    ensure(
        m,
        "guardian_flip",
        !verify_owner_or_guardian_sig(
            &w.alice,
            &gpk,
            true,
            Some(gpk.merkle_root),
            &digest,
            &flipped(&gsig),
        ),
    )?;
    let _ = c;
    Ok(format!(
        "contracts.{m} note=accept,damaged share=accept,zero scan=accept,direct owner_sig_flip=refuse guardian=accept,not_wots"
    ))
}

fn limited_keys(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::limited_keys::*;
    let m = "limited_keys";
    LimitedKeyGrant::issue(c, &ALICE, Amount::ZERO, None, NOW + 60, [0x11; 32])
        .err()
        .ok_or_else(|| format!("contracts.{m} zero_cap"))?;
    let grant = LimitedKeyGrant::issue(
        c,
        &ALICE,
        one(),
        Some(w.bob),
        NOW + 86_400,
        [0x11; 32],
    )
    .map_err(|e| format!("contracts.{m} issue {e}"))?;
    ensure(m, "verify", grant.verify_grant(c))?;
    ensure(m, "verify_in", grant.verify_grant_in(&crate::key_rotation::NotRotated, c))?;
    let mut bad = grant.clone();
    bad.owner_sig65 = flipped(&bad.owner_sig65);
    ensure(m, "sig_flip", !bad.verify_grant(c))?;
    ensure(m, "bytes_refuse", LimitedKeyGrant::from_bytes(c, &[]).is_none())?;
    ensure(m, "bytes_accept", LimitedKeyGrant::from_bytes(c, &grant.to_bytes()).is_some())?;
    ensure(m, "uri_refuse", LimitedKeyGrant::from_uri(c, "nope").is_none())?;
    ensure(m, "uri_accept", LimitedKeyGrant::from_uri(c, &grant.to_uri()).is_some())?;
    grant
        .sign_session_spend(c, w.alice, bits(1), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} wrong_recipient"))?;
    let (spend_id, spend_sig) = grant
        .sign_session_spend(c, w.bob, bits(1), SALT)
        .map_err(|e| format!("contracts.{m} spend {e}"))?;
    ensure(m, "spend_sig", !spend_sig.is_empty() && spend_id != Hash32::ZERO)?;
    grant
        .public_grant()
        .sign_session_spend(c, w.bob, bits(1), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} no_secret"))?;
    let adj = sign_limited_key_adjust(c, &ALICE, &grant, 1, one(), NOW + 86_400);
    ensure(
        m,
        "adjust_verify",
        verify_limited_key_adjust_sig(&grant, &adj.owner_pubkey, &adj.tx_id, &adj.sig),
    )?;
    ensure(
        m,
        "adjust_flip",
        !verify_limited_key_adjust_sig(&grant, &adj.owner_pubkey, &adj.tx_id, &flipped(&adj.sig)),
    )?;
    Ok(format!(
        "contracts.{m} grant=accept zero=refuse sig_flip=refuse spend=accept wrong_recipient=refuse adjust_flip=refuse"
    ))
}

fn liquidity(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::liquidity_pools::*;
    let m = "liquidity_pools";
    let _ = w;
    ensure(m, "swap_refuse", pool_swap_out(0, 1_000, 1).is_none())?;
    let out = pool_swap_out(10_000_000, 1_000, 1_000_000).ok_or_else(|| format!("contracts.{m} swap_accept"))?;
    ensure(m, "swap_positive", out > 0)?;
    ensure(m, "match_refuse", pool_matching_units((0, 50), 10).is_none())?;
    ensure(m, "match_accept", pool_matching_units((100, 50), 10) == Some(5))?;
    ensure(m, "mid_refuse", reference_mid_price(None, None, None).is_none())?;
    ensure(m, "mid_accept", reference_mid_price(Some(10), Some(6), None) == Some(8))?;
    let quote = quote_best_price_swap(
        Some((10_000_000, 1_000)),
        std::iter::empty(),
        std::iter::empty(),
        true,
        1_000_000,
        50,
    );
    ensure(m, "quote_accept", quote.best_out > 0 && quote.venue != SwapVenue::NoLiquidity)?;
    let none = quote_best_price_swap(Some((10_000_000, 1_000)), std::iter::empty(), std::iter::empty(), true, 0, 50);
    ensure(m, "quote_zero", none.best_out == 0 && none.venue == SwapVenue::NoLiquidity)?;
    let asset = Hash32([0x0a; 32]);
    sign_pool_liquidity(c, &ALICE, false, &asset, one(), 0, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} pool_zero"))?;
    let (provider, pk, id, sig) =
        sign_pool_liquidity(c, &ALICE, false, &asset, one(), 10, bits(1_000), SALT)
            .map_err(|e| format!("contracts.{m} pool {e}"))?;
    ensure(m, "pool_verify", verify_pool_sig(&pk, &provider, &id, &sig))?;
    ensure(m, "pool_flip", !verify_pool_sig(&pk, &provider, &id, &flipped(&sig)))?;
    sign_best_price_swap(c, &ALICE, &asset, true, 0, 1, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} swap_sign_zero"))?;
    let (trader, tpk, tid, tsig) =
        sign_best_price_swap(c, &ALICE, &asset, true, 1_000, 1, bits(1_000), SALT)
            .map_err(|e| format!("contracts.{m} swap_sign {e}"))?;
    ensure(m, "swap_verify", verify_pool_sig(&tpk, &trader, &tid, &tsig))?;
    ensure(m, "swap_flip", !verify_pool_sig(&tpk, &trader, &tid, &flipped(&tsig)))?;
    Ok(format!(
        "contracts.{m} swap=accept,zero quote=accept,zero pool_sig=accept,flip"
    ))
}

fn metered(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::metered_checks::*;
    let m = "metered_checks";
    let meter_secret = [0x4d; 32];
    let meter_pk = meter_keypair(&meter_secret).public_key();
    MeteredCheck::issue(c, &ALICE, w.bob, Amount::ZERO, NOW + 60, meter_pk, SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} zero_ceiling"))?;
    let check = MeteredCheck::issue(c, &ALICE, w.bob, one(), NOW + 86_400, meter_pk, SALT)
        .map_err(|e| format!("contracts.{m} issue {e:?}"))?;
    ensure(m, "verify", check.verify(c).is_ok())?;
    ensure(m, "bytes_refuse", MeteredCheck::from_bytes(c, &[]).is_none())?;
    ensure(m, "bytes_accept", MeteredCheck::from_bytes(c, &check.to_bytes()).is_some())?;
    ensure(m, "uri_refuse", MeteredCheck::from_uri(c, "nope").is_none())?;
    MeterReading::sign(c, &meter_secret, &check, Amount::ZERO, None)
        .err()
        .ok_or_else(|| format!("contracts.{m} reading_zero"))?;
    let reading = MeterReading::sign(c, &meter_secret, &check, one(), None)
        .map_err(|e| format!("contracts.{m} reading {e:?}"))?;
    ensure(m, "reading_bytes_refuse", MeterReading::from_bytes(&[]).is_none())?;
    ensure(m, "reading_bytes_accept", MeterReading::from_bytes(&reading.to_bytes()).is_some())?;
    let (payee_pk, payee_sig) = sign_metered_cash(c, &BOB, &check, &reading, one())
        .map_err(|e| format!("contracts.{m} cash {e:?}"))?;
    let cash = MeteredCash {
        check: &check,
        reading: &reading,
        amount: one(),
        payee_pubkey: &payee_pk,
        payee_sig: &payee_sig,
    };
    check_metered_cash(c, &cash, NOW).map_err(|e| format!("contracts.{m} cash_accept {e:?}"))?;
    let zero = MeteredCash { amount: Amount::ZERO, ..cash };
    check_metered_cash(c, &zero, NOW)
        .err()
        .ok_or_else(|| format!("contracts.{m} cash_zero"))?;
    check_metered_cash(c, &cash, NOW + 86_400 + 1)
        .err()
        .ok_or_else(|| format!("contracts.{m} cash_expired"))?;
    let (drawer_pk, cancel_sig) = sign_metered_cancel(c, &ALICE, &check.check_id);
    check_metered_cancel(c, &check, &drawer_pk, &cancel_sig)
        .map_err(|e| format!("contracts.{m} cancel {e:?}"))?;
    check_metered_cancel(c, &check, &drawer_pk, &[])
        .err()
        .ok_or_else(|| format!("contracts.{m} cancel_empty"))?;
    Ok(format!(
        "contracts.{m} issue=accept zero=refuse cash=accept expired=refuse cancel=accept empty_sig=refuse"
    ))
}

fn milestones(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::milestone_pledges::*;
    let m = "milestone_pledges";
    let deadline = NOW + 86_400;
    let good = [
        Tranche { share_bps: 5_000, unlock_unix: UNLOCKS_WHEN_FUNDED },
        Tranche { share_bps: 5_000, unlock_unix: deadline + 10 },
    ];
    validate_schedule(&good, deadline).map_err(|e| format!("contracts.{m} schedule {e:?}"))?;
    validate_schedule(&[], deadline)
        .err()
        .ok_or_else(|| format!("contracts.{m} schedule_empty"))?;
    validate_deadline(deadline, NOW).map_err(|e| format!("contracts.{m} deadline {e:?}"))?;
    validate_deadline(NOW, NOW)
        .err()
        .ok_or_else(|| format!("contracts.{m} deadline_passed"))?;
    ensure(m, "due_early", tranches_due(&good, deadline) == 1)?;
    ensure(m, "due_later", tranches_due(&good, deadline + 10) == 2)?;
    ensure(m, "pledged_one", total_pledged(&[(w.alice, one())]) == Some(one()))?;
    ensure(
        m,
        "pledged_overflow",
        total_pledged(&[(w.alice, bits(u64::MAX)), (w.bob, bits(1))]).is_none(),
    )?;
    let mut book = Vec::new();
    add_pledge(&mut book, w.alice, Amount::ZERO)
        .err()
        .ok_or_else(|| format!("contracts.{m} pledge_zero"))?;
    add_pledge(&mut book, w.alice, one()).map_err(|e| format!("contracts.{m} pledge {e:?}"))?;
    add_pledge(&mut book, w.bob, one()).map_err(|e| format!("contracts.{m} pledge_bob {e:?}"))?;
    ensure(m, "pledged_by", pledged_by(&book, &w.bob) == Some(one()))?;
    ensure(m, "pledged_missing", pledged_by(&book, &Address::from_bytes([9; 32])).is_none())?;
    ensure(m, "veto_pass", veto_passes(3, 4))?;
    ensure(m, "veto_half", !veto_passes(2, 4))?;
    let refund = pro_rata_refund(bits(2_000_000), &book)
        .map_err(|e| format!("contracts.{m} refund {e:?}"))?;
    ensure(m, "refund_sum", refund.iter().map(|(_, a)| a.bits()).sum::<u64>() == 2_000_000)?;
    let (hi, lo) = if w.alice.as_bytes() > w.bob.as_bytes() {
        (w.alice, w.bob)
    } else {
        (w.bob, w.alice)
    };
    pro_rata_refund(one(), &[(hi, one()), (lo, one())])
        .err()
        .ok_or_else(|| format!("contracts.{m} refund_unsorted"))?;
    sign_milestone_pledge_create(c, &ALICE, &w.bob, "", one(), deadline, &good, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} empty_title"))?;
    let (creator, pk, id, sig) = sign_milestone_pledge_create(
        c,
        &ALICE,
        &w.bob,
        "roof",
        one(),
        deadline,
        &good,
        bits(1_000),
        SALT,
    )
    .map_err(|e| format!("contracts.{m} create {e}"))?;
    ensure(m, "verify", crate::keys::verify_pocket_sig(&pk, &creator, &id, &sig))?;
    ensure(m, "sig_flip", !crate::keys::verify_pocket_sig(&pk, &creator, &id, &flipped(&sig)))?;
    Ok(format!(
        "contracts.{m} schedule=accept,empty deadline=accept,passed veto=pass,half refund=accept,unsorted create=accept empty=refuse"
    ))
}

fn offline(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::offline_allowance::*;
    let m = "offline_allowance";
    ensure(m, "conflict", slices_conflict((1, bits(0), one()), (1, bits(5), one())))?;
    ensure(m, "no_conflict", !slices_conflict((1, bits(0), one()), (2, bits(2_000_000), one())))?;
    let (terms, sig) = sign_allowance_open(c, &ALICE, bits(10_000_000), NOW + 86_400, bits(1_000), SALT);
    ensure(m, "open_verify", verify_allowance_open(c, &terms, &sig))?;
    ensure(
        m,
        "open_in",
        verify_allowance_open_in(&crate::key_rotation::NotRotated, c, &terms, &sig),
    )?;
    ensure(m, "open_flip", !verify_allowance_open(c, &terms, &flipped(&sig)))?;
    let mut buf = Vec::new();
    terms.encode_into(&mut buf);
    let mut pos = 0usize;
    ensure(m, "terms_accept", OfflineAllowanceTerms::decode_at(&buf, &mut pos).is_some())?;
    pos = 0;
    ensure(m, "terms_refuse", OfflineAllowanceTerms::decode_at(&[], &mut pos).is_none())?;
    sign_offline_payment(c, &BOB, &terms, 1, Amount::ZERO, one(), &w.bob, NOW)
        .err()
        .ok_or_else(|| format!("contracts.{m} wrong_owner"))?;
    let pay = sign_offline_payment(c, &ALICE, &terms, 1, Amount::ZERO, one(), &w.bob, NOW)
        .map_err(|e| format!("contracts.{m} pay {e}"))?;
    ensure(m, "pay_sig", pay.verify_signature(c))?;
    check_offline_payment(c, &pay, &w.bob, NOW, terms.amount, None, &[])
        .map_err(|e| format!("contracts.{m} check {e:?}"))?;
    check_offline_payment(c, &pay, &w.alice, NOW, terms.amount, None, &[])
        .err()
        .ok_or_else(|| format!("contracts.{m} not_for_you"))?;
    let closed = NOW + 86_400 + OFFLINE_CLOCK_SLACK_SECS + 1;
    check_offline_payment(c, &pay, &w.bob, closed, terms.amount, None, &[])
        .err()
        .ok_or_else(|| format!("contracts.{m} window_closed"))?;
    ensure(m, "pay_bytes_refuse", OfflinePayment::decode(&[]).is_none())?;
    ensure(m, "pay_bytes_accept", OfflinePayment::decode(&pay.encode()).is_some())?;
    ensure(m, "pay_text_refuse", OfflinePayment::from_text("nope").is_none())?;
    ensure(m, "pay_text_accept", OfflinePayment::from_text(&pay.to_text()).is_some())?;
    Ok(format!(
        "contracts.{m} open=accept sig_flip=refuse pay=accept wrong_owner=refuse window=closed text=accept,refuse"
    ))
}

fn onchain_names(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::onchain_names::*;
    let m = "onchain_names";
    ensure(m, "normalize_alice", normalize_xcr_handle("@Alice.xcr").as_deref() == Some("alice"))?;
    ensure(m, "normalize_short", normalize_xcr_handle("ab").is_none())?;
    ensure(m, "normalize_address", normalize_xcr_handle("address1").is_none())?;
    ensure(m, "normalize_node", normalize_xcr_handle("node9").is_none())?;
    ensure(m, "fee_short", registration_fee_for_handle("ali") == bits(1_000_000))?;
    ensure(m, "fee_long", registration_fee_for_handle("alice") == bits(100_000))?;
    sign_handle_register(c, &ALICE, "ab", "")
        .err()
        .ok_or_else(|| format!("contracts.{m} register_short"))?;
    let (name, owner, pk, _fee, id, sig) = sign_handle_register(c, &ALICE, "@Alice.xcr", "")
        .map_err(|e| format!("contracts.{m} register {e}"))?;
    ensure(m, "name", name == "alice" && owner == w.alice)?;
    ensure(m, "register_verify", verify_handle_sig(&pk, &owner, &id, &sig))?;
    ensure(
        m,
        "register_in",
        verify_handle_sig_in(&crate::key_rotation::NotRotated, &pk, &owner, &id, &sig),
    )?;
    ensure(m, "register_flip", !verify_handle_sig(&pk, &owner, &id, &flipped(&sig)))?;
    sign_handle_transfer(c, &ALICE, "ab", &w.bob, "", bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} transfer_short"))?;
    let (_n, towner, tpk, tid, tsig) =
        sign_handle_transfer(c, &ALICE, "@Alice.xcr", &w.bob, "", bits(1_000), SALT)
            .map_err(|e| format!("contracts.{m} transfer {e}"))?;
    ensure(m, "transfer_verify", verify_handle_sig(&tpk, &towner, &tid, &tsig))?;
    ensure(m, "transfer_flip", !verify_handle_sig(&tpk, &towner, &tid, &flipped(&tsig)))?;
    sign_handle_release(c, &ALICE, "node1", bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} release_reserved"))?;
    let (_rn, rowner, rpk, rid, rsig) = sign_handle_release(c, &ALICE, "@Alice.xcr", bits(1_000), SALT)
        .map_err(|e| format!("contracts.{m} release {e}"))?;
    ensure(m, "release_verify", verify_handle_sig(&rpk, &rowner, &rid, &rsig))?;
    ensure(m, "release_flip", !verify_handle_sig(&rpk, &rowner, &rid, &flipped(&rsig)))?;
    Ok(format!(
        "contracts.{m} normalize=alice short=refuse reserved=refuse register=accept sig_flip=refuse transfer=accept release=accept"
    ))
}

fn orders(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::order_book::*;
    let m = "order_book";
    ensure(m, "quote_accept", LimitOrder::checked_quote_bits(2, 3) == Some(6))?;
    ensure(m, "quote_overflow", LimitOrder::checked_quote_bits(u64::MAX, 2).is_none())?;
    LimitOrder::sign_new(c, &ALICE, Hash32([1; 32]), true, 0, 1, false, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} zero_units"))?;
    LimitOrder::sign_new(c, &ALICE, Hash32([1; 32]), true, u64::MAX, 2, false, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} overflow"))?;
    let order = LimitOrder::sign_new(c, &ALICE, Hash32([1; 32]), true, 2, 3, false, bits(1_000), SALT)
        .map_err(|e| format!("contracts.{m} sign {e}"))?;
    ensure(m, "verify", order.verify(c))?;
    ensure(m, "verify_in", order.verify_in(&crate::key_rotation::NotRotated, c))?;
    let mut bad = order.clone();
    bad.sig65 = flipped(&bad.sig65);
    ensure(m, "sig_flip", !bad.verify(c))?;
    sign_converting_payment(c, &ALICE, &w.bob, &Hash32([1; 32]), 0, None, 1, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} convert_zero"))?;
    let (payer, pk, id, sig) = sign_converting_payment(
        c,
        &ALICE,
        &w.bob,
        &Hash32([1; 32]),
        2,
        None,
        1,
        bits(1_000),
        SALT,
    )
    .map_err(|e| format!("contracts.{m} convert {e}"))?;
    ensure(m, "convert_verify", crate::keys::verify_pocket_sig(&pk, &payer, &id, &sig))?;
    sign_token_fee_transfer(c, &ALICE, &Hash32([1; 32]), &w.bob, u64::MAX, 1, SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} fee_overflow"))?;
    let (sender, spk, sid, ssig) =
        sign_token_fee_transfer(c, &ALICE, &Hash32([1; 32]), &w.bob, 2, 1, SALT)
            .map_err(|e| format!("contracts.{m} fee_transfer {e}"))?;
    ensure(m, "fee_verify", crate::keys::verify_pocket_sig(&spk, &sender, &sid, &ssig))?;
    ensure(m, "fee_flip", !crate::keys::verify_pocket_sig(&spk, &sender, &sid, &flipped(&ssig)))?;
    Ok(format!(
        "contracts.{m} quote=accept,overflow order=accept zero=refuse sig_flip=refuse fee_transfer=accept,overflow"
    ))
}

fn paychan(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::paychan::*;
    let m = "paychan";
    let channel = Hash32([0x70; 32]);
    let tick = PayChanVoucher::sign_tick(c, &ALICE, channel, bits(500_000));
    ensure(
        m,
        "tick_accept",
        tick.verify_offchain(c, &channel, &w.alice_pk, one(), Amount::ZERO),
    )?;
    ensure(
        m,
        "tick_over_deposit",
        !tick.verify_offchain(c, &channel, &w.alice_pk, bits(1), Amount::ZERO),
    )?;
    ensure(m, "tick_uri_refuse", PayChanVoucher::from_uri("nope").is_none())?;
    ensure(m, "tick_uri_accept", PayChanVoucher::from_uri(&tick.to_uri()).is_some())?;
    let proof = ChannelCloseProof::WholeBit(tick);
    proof
        .settle_amount_bits(c, &channel, &w.alice_pk, one(), Amount::ZERO)
        .map_err(|e| format!("contracts.{m} settle {e:?}"))?;
    proof
        .settle_amount_bits(c, &Hash32([1; 32]), &w.alice_pk, one(), Amount::ZERO)
        .err()
        .ok_or_else(|| format!("contracts.{m} settle_wrong_channel"))?;
    ensure(m, "close_uri_refuse", ChannelCloseProof::from_uri("").is_none())?;
    let sub = SubBitPayChanVoucher::sign_subbit_tick(c, &ALICE, channel, 2_000_000);
    ensure(
        m,
        "subbit_accept",
        sub.verify_offchain(c, &channel, &w.alice_pk, bits(10), 0),
    )?;
    ensure(
        m,
        "subbit_stale",
        !sub.verify_offchain(c, &channel, &w.alice_pk, bits(10), 2_000_000),
    )?;
    let reclaim = sign_paychan_reclaim(c, &ALICE, &channel);
    ensure(m, "reclaim_accept", verify_paychan_reclaim(c, &channel, &w.alice_pk, &reclaim))?;
    ensure(m, "reclaim_flip", !verify_paychan_reclaim(c, &channel, &w.alice_pk, &flipped(&reclaim)))?;
    ensure(m, "reclaim_empty", !verify_paychan_reclaim(c, &channel, &w.alice_pk, &[]))?;
    Ok(format!(
        "contracts.{m} tick=accept over_deposit=refuse settle=accept,wrong_channel subbit=accept,stale reclaim_flip=refuse"
    ))
}

fn pocket(c: &ChainDomain) -> Result<String, String> {
    use crate::pocket_registration::*;
    let m = "pocket_registration";
    let limit = bits(40_000_000);
    let (address, pk, sig) = sign_pocket_registration(c, &ALICE, limit, Amount::ZERO);
    ensure(
        m,
        "verify",
        verify_pocket_registration(c, &address, &pk, limit, Amount::ZERO, &sig),
    )?;
    ensure(
        m,
        "sig_flip",
        !verify_pocket_registration(c, &address, &pk, limit, Amount::ZERO, &flipped(&sig)),
    )?;
    ensure(
        m,
        "empty_sig",
        !verify_pocket_registration(c, &address, &pk, limit, Amount::ZERO, &[]),
    )?;
    ensure(
        m,
        "other_limit",
        !verify_pocket_registration(c, &address, &pk, Amount::ZERO, Amount::ZERO, &sig),
    )?;
    let mut kp = crate::keys::pocket_keypair(&BOB);
    let (addr2, pk2, sig2) = sign_pocket_registration_with_key(c, &mut kp, limit, Amount::ZERO);
    ensure(
        m,
        "with_key",
        verify_pocket_registration(c, &addr2, &pk2, limit, Amount::ZERO, &sig2),
    )?;
    ensure(
        m,
        "with_key_flip",
        !verify_pocket_registration(c, &addr2, &pk2, limit, Amount::ZERO, &flipped(&sig2)),
    )?;
    Ok(format!(
        "contracts.{m} register=accept sig_flip=refuse empty=refuse other_limit=refuse"
    ))
}

fn polls(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::polls_and_deposit_filter::*;
    let m = "polls_and_deposit_filter";
    check_poll_parameter("min_relay_fee_bits", 1_000)
        .map_err(|e| format!("contracts.{m} param {e}"))?;
    check_poll_parameter("min_relay_fee_bits", 99)
        .err()
        .ok_or_else(|| format!("contracts.{m} param_low"))?;
    check_poll_parameter("max_supply", 1)
        .err()
        .ok_or_else(|| format!("contracts.{m} unconstitutional"))?;
    check_poll_parameter("nope", 1)
        .err()
        .ok_or_else(|| format!("contracts.{m} unknown_param"))?;
    sign_poll_create(c, &ALICE, "", "min_relay_fee_bits", 1_000, NOW + 60, SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} empty_title"))?;
    sign_poll_create(c, &ALICE, "cap", "max_supply", 1, NOW + 60, SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} forbidden_poll"))?;
    let (owner, pk, id, sig) =
        sign_poll_create(c, &ALICE, "fee", "min_relay_fee_bits", 1_000, NOW + 86_400, SALT)
            .map_err(|e| format!("contracts.{m} create {e}"))?;
    ensure(m, "verify", verify_gov_or_shield_sig(&pk, &owner, &id, &sig))?;
    ensure(
        m,
        "verify_in",
        verify_gov_or_shield_sig_in(&crate::key_rotation::NotRotated, &pk, &owner, &id, &sig),
    )?;
    ensure(m, "sig_flip", !verify_gov_or_shield_sig(&pk, &owner, &id, &flipped(&sig)))?;
    sign_poll_vote(c, &ALICE, &id, 9)
        .err()
        .ok_or_else(|| format!("contracts.{m} bad_choice"))?;
    let (voter, vpk, vid, vsig) = sign_poll_vote(c, &ALICE, &id, 1)
        .map_err(|e| format!("contracts.{m} vote {e}"))?;
    ensure(m, "vote_verify", verify_gov_or_shield_sig(&vpk, &voter, &vid, &vsig))?;
    let mut crowd = vec![w.bob; 17];
    crowd[0] = w.alice;
    sign_deposit_filter(c, &ALICE, one(), false, &crowd, SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} allowlist"))?;
    let (downer, dpk, did, dsig) = sign_deposit_filter(c, &ALICE, one(), false, &[], SALT)
        .map_err(|e| format!("contracts.{m} filter {e}"))?;
    ensure(m, "filter_verify", verify_gov_or_shield_sig(&dpk, &downer, &did, &dsig))?;
    ensure(m, "filter_flip", !verify_gov_or_shield_sig(&dpk, &downer, &did, &flipped(&dsig)))?;
    Ok(format!(
        "contracts.{m} param=accept,low,unconstitutional poll=accept empty=refuse vote=accept,bad_choice filter=accept,too_long sig_flip=refuse"
    ))
}

fn prices(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::price_feeds::*;
    let m = "price_feeds";
    ensure(m, "feed_accept", is_valid_feed_id("USD/XCR"))?;
    ensure(m, "feed_refuse", !is_valid_feed_id("usd") && !is_valid_feed_id(""))?;
    ensure(m, "median_empty", compute_trimmed_median_micros(&[]).is_none())?;
    ensure(m, "median_one", compute_trimmed_median_micros(&[5]) == Some(5))?;
    ensure(m, "median_trim", compute_trimmed_median_micros(&[1, 100, 5]) == Some(5))?;
    ensure(m, "fiat_zero", fiat_cents_to_xcr(0, 1).is_none())?;
    ensure(m, "fiat_overflow", fiat_cents_to_xcr(u64::MAX, 1).is_none())?;
    let xcr = fiat_cents_to_xcr(1_500, 2_500_000).ok_or_else(|| format!("contracts.{m} fiat_accept"))?;
    ensure(m, "fiat_positive", !xcr.is_zero())?;
    sign_price_report(c, &ALICE, "no", 1, NOW)
        .err()
        .ok_or_else(|| format!("contracts.{m} bad_feed"))?;
    let (reporter, pk, id, sig) = sign_price_report(c, &ALICE, "USD/XCR", 2_500_000, NOW)
        .map_err(|e| format!("contracts.{m} report {e}"))?;
    ensure(m, "verify", verify_price_sig(&pk, &reporter, &id, &sig))?;
    ensure(m, "sig_flip", !verify_price_sig(&pk, &reporter, &id, &flipped(&sig)))?;
    sign_local_currency_payment(c, &ALICE, &w.bob, "USD/XCR", 0, one(), bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} local_zero"))?;
    let (payer, ppk, pid, psig) =
        sign_local_currency_payment(c, &ALICE, &w.bob, "USD/XCR", 1_500, one(), bits(1_000), SALT)
            .map_err(|e| format!("contracts.{m} local {e}"))?;
    ensure(m, "local_verify", verify_price_sig(&ppk, &payer, &pid, &psig))?;
    ensure(m, "local_flip", !verify_price_sig(&ppk, &payer, &pid, &flipped(&psig)))?;
    Ok(format!(
        "contracts.{m} feed=accept,refuse median=accept,empty fiat=accept,zero,overflow report=accept sig_flip=refuse local=accept,zero"
    ))
}

fn restricted(c: &ChainDomain, w: &Who) -> Result<String, String> {
    use crate::restricted_keys::*;
    let m = "restricted_keys";
    let mut band = TradeKeyBand {
        asset_id: Hash32([0x0a; 32]),
        min_sell_price_bits: 100,
        max_buy_price_bits: 80,
        max_units_per_order: Some(10),
        max_units_per_day: 100,
        max_fee_bits_per_order: 1_000,
        max_fee_bits_per_day: 5_000,
    };
    band.validate().map_err(|e| format!("contracts.{m} band {e:?}"))?;
    let encoded = band.encode();
    ensure(m, "band_decode", TradeKeyBand::decode(&encoded) == Some(band))?;
    ensure(m, "band_bytes_refuse", TradeKeyBand::decode(&[]).is_none())?;
    band.min_sell_price_bits = 0;
    band.validate().err().ok_or_else(|| format!("contracts.{m} no_floor"))?;
    band.min_sell_price_bits = 100;
    let broken = TradeKeyBand { min_sell_price_bits: 0, ..band };
    sign_trade_key_bind(c, &ALICE, &w.bob_pk, &broken, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} bind_floor"))?;
    let (owner, pk, id, sig) = sign_trade_key_bind(c, &ALICE, &w.bob_pk, &band, bits(1_000), SALT)
        .map_err(|e| format!("contracts.{m} bind_again {e:?}"))?;
    verify_trade_key_bind(c, &owner, &pk, &w.bob_pk, &band, bits(1_000), &SALT, &id, &sig)
        .map_err(|e| format!("contracts.{m} bind_verify {e:?}"))?;
    verify_trade_key_bind(c, &owner, &pk, &w.bob_pk, &band, bits(1_000), &SALT, &id, &flipped(&sig))
        .err()
        .ok_or_else(|| format!("contracts.{m} bind_flip"))?;
    check_trade_key_order(&band, &band.asset_id, true, 2, 100)
        .map_err(|e| format!("contracts.{m} order {e:?}"))?;
    check_trade_key_order(&band, &band.asset_id, true, 0, 100)
        .err()
        .ok_or_else(|| format!("contracts.{m} empty_order"))?;
    check_trade_key_order(&band, &Hash32([1; 32]), true, 2, 100)
        .err()
        .ok_or_else(|| format!("contracts.{m} wrong_asset"))?;
    check_trade_key_order(&band, &band.asset_id, true, u64::MAX, u64::MAX)
        .err()
        .ok_or_else(|| format!("contracts.{m} quote_overflow"))?;
    check_trade_key_order_with_caps(
        &band,
        &TradeKeyUsage::NONE,
        &band.asset_id,
        true,
        2,
        100,
        bits(1_000),
        0,
    )
    .map_err(|e| format!("contracts.{m} caps {e:?}"))?;
    check_trade_key_order_with_caps(
        &band,
        &TradeKeyUsage::NONE,
        &band.asset_id,
        true,
        2,
        100,
        bits(1_001),
        0,
    )
    .err()
    .ok_or_else(|| format!("contracts.{m} fee_cap"))?;
    Ok(format!(
        "contracts.{m} band=accept,no_floor bind=accept,flip order=accept empty=refuse overflow=refuse fee_cap=refuse"
    ))
}

fn tokens(c: &ChainDomain) -> Result<String, String> {
    use crate::tokens::*;
    let m = "tokens";
    ensure(m, "ticker_accept", TokenIssue::is_valid_ticker("XCR"))?;
    ensure(m, "ticker_refuse", !TokenIssue::is_valid_ticker("xcr") && !TokenIssue::is_valid_ticker(""))?;
    TokenIssue::sign_new(c, &ALICE, "XCR", 0, 6, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} zero_supply"))?;
    TokenIssue::sign_new(c, &ALICE, "XCR", 100, 10, bits(1_000), SALT)
        .err()
        .ok_or_else(|| format!("contracts.{m} decimals"))?;
    let issued = TokenIssue::sign_new(c, &ALICE, "xcr", 1_000, 6, bits(1_000), SALT)
        .map_err(|e| format!("contracts.{m} issue {e}"))?;
    ensure(m, "ticker_norm", issued.ticker == "XCR")?;
    ensure(m, "verify", issued.verify(c))?;
    ensure(m, "verify_in", issued.verify_in(&crate::key_rotation::NotRotated, c))?;
    let mut bad = issued.clone();
    bad.sig65 = flipped(&bad.sig65);
    ensure(m, "sig_flip", !bad.verify(c))?;
    Ok(format!(
        "contracts.{m} ticker=accept,refuse issue=accept zero_supply=refuse decimals=refuse sig_flip=refuse"
    ))
}

fn wire_codecs(w: &Who) -> Result<String, String> {
    let m = "wire";
    let mut buf = Vec::new();
    Addr.put(&w.alice, &mut buf);
    let mut pos = 0usize;
    ensure(m, "addr_accept", Addr.take(&buf, &mut pos) == Some(w.alice))?;
    pos = 0;
    ensure(m, "addr_refuse", Addr.take(&[], &mut pos).is_none())?;
    buf.clear();
    Amt.put(&one(), &mut buf);
    pos = 0;
    ensure(m, "amt_accept", Amt.take(&buf, &mut pos) == Some(one()))?;
    pos = 0;
    ensure(m, "amt_refuse", Amt.take(&[0, 1, 2], &mut pos).is_none())?;
    buf.clear();
    Epoch.put(&EpochId(7), &mut buf);
    pos = 0;
    ensure(m, "epoch_accept", Epoch.take(&buf, &mut pos) == Some(EpochId(7)))?;
    pos = 0;
    ensure(m, "epoch_refuse", Epoch.take(&[], &mut pos).is_none())?;
    buf.clear();
    Scheme.put(&SignatureScheme::HybridSchnorr25519MlDsa65, &mut buf);
    pos = 0;
    ensure(
        m,
        "scheme_accept",
        Scheme.take(&buf, &mut pos) == Some(SignatureScheme::HybridSchnorr25519MlDsa65),
    )?;
    pos = 0;
    ensure(m, "scheme_refuse", Scheme.take(&[0xff], &mut pos).is_none())?;
    buf.clear();
    WireHash.put(&Hash32([4; 32]), &mut buf);
    pos = 0;
    ensure(m, "hash_accept", WireHash.take(&buf, &mut pos) == Some(Hash32([4; 32])))?;
    pos = 0;
    ensure(m, "hash_refuse", WireHash.take(&[1, 2], &mut pos).is_none())?;
    buf.clear();
    Pubkey.put(&w.alice_pk, &mut buf);
    pos = 0;
    ensure(m, "pubkey_accept", Pubkey.take(&buf, &mut pos) == Some(w.alice_pk))?;
    pos = 0;
    ensure(m, "pubkey_refuse", Pubkey.take(&[1], &mut pos).is_none())?;
    buf.clear();
    ZeroIsUnset.put(&Hash32::ZERO, &mut buf);
    pos = 0;
    ensure(m, "unset_accept", ZeroIsUnset.take(&buf, &mut pos) == Some(Hash32::ZERO))?;
    pos = 0;
    ensure(m, "unset_tag", ZeroIsUnset.take(&[2], &mut pos).is_none())?;
    let mut zeros = vec![1u8];
    zeros.extend_from_slice(&[0u8; 32]);
    pos = 0;
    ensure(m, "unset_zero_payload", ZeroIsUnset.take(&zeros, &mut pos).is_none())?;
    buf.clear();
    let sample = vec![9u8, 8, 7];
    Sig.put(&sample, &mut buf);
    pos = 0;
    ensure(m, "sig_accept", Sig.take(&buf, &mut pos).as_deref() == Some(sample.as_slice()))?;
    pos = 0;
    ensure(m, "sig_refuse", Sig.take(&[], &mut pos).is_none())?;
    pos = 0;
    ensure(
        m,
        "kem_refuse",
        Kem.take(&[], &mut pos).is_none(),
    )?;
    let kem = vec![0u8; xcr_crypto::STEALTH_KEM_CT_BYTES];
    buf.clear();
    Kem.put(&kem, &mut buf);
    pos = 0;
    ensure(m, "kem_accept", Kem.take(&buf, &mut pos).as_deref() == Some(kem.as_slice()))?;
    let kp = crate::keys::pocket_keypair(&ALICE);
    let bundle = kp
        .hybrid_key_bundle()
        .cloned()
        .ok_or_else(|| format!("contracts.{m} bundle_missing"))?;
    buf.clear();
    Bundle.put(&bundle, &mut buf);
    pos = 0;
    ensure(m, "bundle_accept", Bundle.take(&buf, &mut pos).is_some())?;
    let garbage = vec![0u8; xcr_crypto::HYBRID_KEY_BUNDLE_BYTES];
    pos = 0;
    ensure(m, "bundle_refuse", Bundle.take(&garbage, &mut pos).is_none())?;
    Ok(format!(
        "contracts.{m} addr=accept,short amt=accept,short scheme=accept,unknown zero_slot=accept,refuse bundle=accept,bad_point sig=accept,empty"
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
