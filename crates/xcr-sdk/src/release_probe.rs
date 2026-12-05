//! One accept and one refuse for every public module decision.
//! No mining, no STARK prove, no network, no WOTS+ key generation, no production Argon2.

use std::path::Path;

use xcr_consensus::QuorumCommittee;
use xcr_crypto::Scalar;
use xcr_types::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_zk::{EpochStateHeader, SuccinctEpochProof};

use crate::guardian_keys::DeviceGuardianKey;
use crate::{
    Bolt11Invoice, CredOp, CredScript, DigitalCheck, EndorsementProof, EstateKit, FileLeafStore,
    Keypair, LimitOrder, MeteredCheck, PublicKey, QrCode, ShamirShare, SignatureScheme,
    SosMessage, SosReason, SubscriptionBook, TokenIssue, VaultState,
};

/// Mnemonic test vector already used by `mnemonic` tests. Not an invented phrase.
const SEED: [u8; 32] = [0x7A; 32];
const OTHER: [u8; 32] = [0x11; 32];

struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fail<T>(module: &str, decision: &str) -> Result<T, String> {
    Err(format!("{module} {decision}"))
}

fn row(module: &str, accept: &str, refuse: &str) -> String {
    format!("{module} accept={accept} refuse={refuse}")
}

fn chain() -> ChainDomain {
    ChainDomain::new("xcr-sdk-release-probe", Hash32::from_bytes([0x5d; 32]))
}

fn pocket(seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(SignatureScheme::PocketSchnorr25519, *seed)
}

fn hybrid_pk(tag: u8) -> PublicKey {
    PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32::from_bytes([tag; 32]),
    }
}

fn flip_last_hex(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    if let Some(last) = chars.last_mut() {
        *last = if *last == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

fn plain_wallet(seed: &[u8; 32]) -> [u8; 40] {
    let mut raw = [0u8; 40];
    raw[..8].copy_from_slice(b"XCRSEED1");
    raw[8..].copy_from_slice(seed);
    raw
}

/// Runs every module decision and returns one stable line per module.
pub fn release_probe() -> Result<Vec<String>, String> {
    let path = std::env::temp_dir().join(format!("xcr-sdk-release-probe-{}", std::process::id()));
    std::fs::create_dir_all(&path).map_err(|e| format!("release_probe temp_dir {e}"))?;
    let _scratch = Scratch(path.clone());
    let mut lines = Vec::new();
    lines.push(address_check()?);
    lines.push(admin_cookie(&path)?);
    lines.push(bolt11_swap()?);
    lines.push(bundle_plans()?);
    lines.push(cancel_copilot()?);
    lines.push(cancellable_sends()?);
    lines.push(cash_links()?);
    lines.push(century_backup()?);
    lines.push(checkout()?);
    lines.push(checks()?);
    lines.push(co_pilot()?);
    lines.push(cold_sign()?);
    lines.push(credscript()?);
    lines.push(deeds_and_endorsements()?);
    lines.push(desktop_update()?);
    lines.push(duress()?);
    lines.push(estate_seal()?);
    lines.push(family_pockets()?);
    lines.push(free_transfers()?);
    lines.push(group_pledges()?);
    lines.push(group_tabs()?);
    lines.push(guardian_keys(&path)?);
    lines.push(handles()?);
    lines.push(held_payments_and_drops()?);
    lines.push(hex()?);
    lines.push(history()?);
    lines.push(htlc_offers()?);
    lines.push(key_rotation()?);
    lines.push(keystore()?);
    lines.push(lanes_and_bundles()?);
    lines.push(legacy_and_vault()?);
    lines.push(light_client()?);
    lines.push(limited_keys()?);
    lines.push(liquidity_pools()?);
    lines.push(metered_checks()?);
    lines.push(milestone_pledges()?);
    lines.push(mnemonic()?);
    lines.push(multisig()?);
    lines.push(node_update()?);
    lines.push(offline_allowance()?);
    lines.push(onchain_names()?);
    lines.push(order_book()?);
    lines.push(ownership()?);
    lines.push(paychan()?);
    lines.push(payment_plans()?);
    lines.push(payment_receipts()?);
    lines.push(payment_uri()?);
    lines.push(pocket_registration()?);
    lines.push(polls_and_deposit_filter()?);
    lines.push(presigned_and_restricted_keys()?);
    lines.push(price_feeds()?);
    lines.push(qr()?);
    lines.push(recipient()?);
    lines.push(release_authority()?);
    lines.push(reserves()?);
    lines.push(seed_version()?);
    lines.push(shamir()?);
    lines.push(silent_sos()?);
    lines.push(subscriptions()?);
    lines.push(text_parts()?);
    lines.push(tokens()?);
    lines.push(vault_ledger()?);
    lines.push(wallet_keys()?);
    lines.push(wallet_notebook()?);
    lines.push(wots_leaf_store(&path)?);
    lines.push(credit_wallet()?);
    let n = lines.len();
    lines.insert(
        0,
        format!("component xcr-sdk boundary=accept_refuse modules={n}"),
    );
    Ok(lines)
}

fn address_check() -> Result<String, String> {
    let good = crate::format_payable_address(&pocket(&SEED).address());
    let bad = flip_last_hex(&good);
    if crate::parse_payable_address(&good) != Some(pocket(&SEED).address()) {
        return fail("address_check", "accept_well_formed");
    }
    if crate::parse_payable_address(&bad).is_some() {
        return fail("address_check", "refuse_bad_checksum");
    }
    let known = [crate::KnownRecipient {
        address: good.clone(),
        name: Some("Ada".into()),
        confirmed: true,
    }];
    if !matches!(
        crate::check_recipient(&good, &known),
        crate::RecipientCheck::Known(_)
    ) {
        return fail("address_check", "accept_known_recipient");
    }
    Ok(row(
        "address_check",
        "well_formed_address",
        "bad_checksum",
    ))
}

fn admin_cookie(dir: &Path) -> Result<String, String> {
    let cookie_dir = dir.join("admin");
    let made = crate::load_or_create_admin_token(&cookie_dir)
        .map_err(|e| format!("admin_cookie accept_create {e}"))?;
    let read = crate::read_admin_token(&cookie_dir);
    if read != Some(made) {
        return fail("admin_cookie", "accept_roundtrip");
    }
    let missing = dir.join("admin-missing");
    std::fs::create_dir_all(&missing).map_err(|e| format!("admin_cookie refuse_missing {e}"))?;
    if crate::read_admin_token(&missing).is_some() {
        return fail("admin_cookie", "refuse_missing");
    }
    Ok(row("admin_cookie", "temp_cookie_roundtrip", "missing_dir"))
}

fn bolt11_swap() -> Result<String, String> {
    let hash = Hash32::from_bytes([3; 32]);
    if Bolt11Invoice::encode_with_sig("nope", None, 1, &hash, "hi", 60, &[1; 65]).is_ok() {
        return fail("bolt11_swap", "refuse_bad_prefix");
    }
    let encoded = Bolt11Invoice::encode_with_sig("lnbc", Some(1_000), 1, &hash, "hi", 60, &[1; 65])
        .map_err(|_| "bolt11_swap accept_encode".to_string())?;
    if Bolt11Invoice::parse(&encoded).is_err() {
        return fail("bolt11_swap", "accept_parse_encoded");
    }
    if Bolt11Invoice::parse("not-an-invoice").is_ok() {
        return fail("bolt11_swap", "refuse_parse");
    }
    Ok(row("bolt11_swap", "lnbc_invoice", "bad_prefix"))
}

fn bundle_plans() -> Result<String, String> {
    let fee = Amount::ZERO;
    let have = Amount::from_bits(10_000);
    if !matches!(
        crate::check_bundle(&[], fee, have, &[]),
        Err(crate::BundleProblem::NoSteps)
    ) {
        return fail("bundle_plans", "refuse_empty");
    }
    let step = crate::BundleStep::PayXcr {
        to: "ada".into(),
        amount: Amount::from_bits(100),
    };
    if crate::check_bundle(&[step], fee, have, &[]).is_err() {
        return fail("bundle_plans", "accept_pay");
    }
    Ok(row("bundle_plans", "pay_within_balance", "no_steps"))
}

fn cancel_copilot() -> Result<String, String> {
    let key = hybrid_pk(4);
    let code = crate::cancel_copilot::copilot_key_code(&key);
    if crate::cancel_copilot::parse_copilot_key_code(&code) != Some(key) {
        return fail("cancel_copilot", "accept_code");
    }
    if crate::cancel_copilot::parse_copilot_key_code("nope").is_some() {
        return fail("cancel_copilot", "refuse_code");
    }
    Ok(row("cancel_copilot", "hybrid_code", "malformed_code"))
}

fn cancellable_sends() -> Result<String, String> {
    let threshold = Amount::from_bits(100);
    if !crate::cancellable_sends::offer_window_by_default(Amount::from_bits(101), threshold, true) {
        return fail("cancellable_sends", "accept_window");
    }
    if crate::cancellable_sends::offer_window_by_default(Amount::from_bits(100), threshold, true) {
        return fail("cancellable_sends", "refuse_at_threshold");
    }
    Ok(row(
        "cancellable_sends",
        "new_recipient_above_threshold",
        "at_threshold",
    ))
}

fn cash_links() -> Result<String, String> {
    if crate::normalize_cash_link_pin("2580").is_err() {
        return fail("cash_links", "accept_pin");
    }
    if !matches!(
        crate::normalize_cash_link_pin("12"),
        Err(crate::CashLinkError::PinTooShort)
    ) {
        return fail("cash_links", "refuse_short_pin");
    }
    Ok(row("cash_links", "pin_2580", "pin_too_short"))
}

fn century_backup() -> Result<String, String> {
    let uri = crate::encode_century_backup_uri(&SEED);
    let opened = crate::recover_century_backup(&uri)
        .map_err(|_| "century_backup accept_recover".to_string())?;
    if opened.as_bytes() != &SEED {
        return fail("century_backup", "accept_seed");
    }
    if crate::recover_century_backup("nope").is_ok() {
        return fail("century_backup", "refuse_garbage");
    }
    Ok(row("century_backup", "uri_roundtrip", "garbage"))
}

fn checkout() -> Result<String, String> {
    if crate::checkout::parse_cents("15.50") != Some(1_550) {
        return fail("checkout", "accept_cents");
    }
    if crate::checkout::parse_cents("nope").is_some() || crate::checkout::parse_cents("15.555").is_some()
    {
        return fail("checkout", "refuse_cents");
    }
    Ok(row("checkout", "15.50", "bad_cents"))
}

fn checks() -> Result<String, String> {
    let chain = chain();
    let payee = pocket(&OTHER).address();
    match DigitalCheck::issue(&chain, &SEED, payee, Amount::ZERO, 0, [1; 16]) {
        Err("check max_amount must be > 0") => {}
        _ => return fail("checks", "refuse_zero"),
    }
    if DigitalCheck::issue(&chain, &SEED, payee, Amount::from_bits(1), 0, [1; 16]).is_err() {
        return fail("checks", "accept_issue");
    }
    Ok(row("checks", "positive_max", "zero_max"))
}

fn co_pilot() -> Result<String, String> {
    let policy = crate::ShieldPolicy {
        enabled: true,
        threshold: Amount::from_bits(100),
        window_secs: 60,
    };
    let small = crate::co_pilot::decide(&policy, &["ada"], Amount::from_bits(99), &[], 0);
    let large = crate::co_pilot::decide(&policy, &["ada"], Amount::from_bits(100), &[], 0);
    if !matches!(small, crate::ShieldDecision::Instant(_)) {
        return fail("co_pilot", "accept_below_threshold");
    }
    if !matches!(large, crate::ShieldDecision::Shielded { .. }) {
        return fail("co_pilot", "refuse_at_threshold");
    }
    Ok(row("co_pilot", "below_threshold", "new_recipient_at_threshold"))
}

fn cold_sign() -> Result<String, String> {
    if crate::require_quantum_safe_account(&hybrid_pk(4)).is_err() {
        return fail("cold_sign", "accept_hybrid");
    }
    if crate::require_quantum_safe_account(&pocket(&SEED).public_key()).is_ok() {
        return fail("cold_sign", "refuse_pocket");
    }
    Ok(row(
        "cold_sign",
        "hybrid_account",
        "pocket_not_quantum_safe",
    ))
}

fn credscript() -> Result<String, String> {
    if CredScript::new(vec![]).is_ok() {
        return fail("credscript", "refuse_empty");
    }
    if CredScript::new(vec![CredOp::AfterUnix(0)]).is_err() {
        return fail("credscript", "accept_after_unix");
    }
    Ok(row("credscript", "after_unix", "empty_script"))
}

fn deeds_and_endorsements() -> Result<String, String> {
    let proof = EndorsementProof {
        endorsement_id: Hash32::from_bytes([7; 32]),
        claim_salt: [9; 16],
        claim: "seat".into(),
    };
    let commitment = proof.commitment();
    if !matches!(
        crate::check_endorsement_proof(&proof, &commitment, 0, false, 1),
        crate::EndorsementVerdict::Valid
    ) {
        return fail("deeds_and_endorsements", "accept_claim");
    }
    if !matches!(
        crate::check_endorsement_proof(&proof, &Hash32::from_bytes([0; 32]), 0, false, 1),
        crate::EndorsementVerdict::ClaimMismatch
    ) {
        return fail("deeds_and_endorsements", "refuse_claim");
    }
    Ok(row(
        "deeds_and_endorsements",
        "matching_claim",
        "claim_mismatch",
    ))
}

fn desktop_update() -> Result<String, String> {
    let hex = "11".repeat(32);
    if crate::decode_hex_32(&hex).is_none() {
        return fail("desktop_update", "accept_hex32");
    }
    if crate::decode_hex_32("zz").is_some() {
        return fail("desktop_update", "refuse_hex32");
    }
    Ok(row("desktop_update", "64_hex", "bad_hex"))
}

fn duress() -> Result<String, String> {
    let plain = plain_wallet(&SEED);
    if !crate::is_wallet_file_bytes(&plain) {
        return fail("duress", "accept_plain_wallet");
    }
    if crate::is_wallet_file_bytes(&[]) {
        return fail("duress", "refuse_empty");
    }
    if !matches!(
        crate::set_decoy(&plain, "passphrase", &OTHER, "12"),
        Err(crate::DuressError::PinTooShort)
    ) {
        return fail("duress", "refuse_short_pin");
    }
    if !matches!(
        crate::set_decoy(b"not-a-wallet", "passphrase", &OTHER, "2580"),
        Err(crate::DuressError::WrongPassword)
    ) {
        return fail("duress", "accept_pin_length");
    }
    Ok(row("duress", "pin_length_and_plain_file", "short_pin"))
}

fn estate_seal() -> Result<String, String> {
    let kit = EstateKit {
        owner: pocket(&SEED).address(),
        legacy_key: vec![1, 2, 3, 4],
        letter: "for the heirs".into(),
    };
    if crate::split_estate_kit(&kit, 1, 2, &SEED).is_ok() {
        return fail("estate_seal", "refuse_threshold");
    }
    let cards = crate::split_estate_kit(&kit, 2, 2, &SEED)
        .map_err(|_| "estate_seal accept_split".to_string())?;
    let opened = crate::combine_estate_cards(&cards)
        .map_err(|_| "estate_seal accept_combine".to_string())?;
    if opened.owner != kit.owner || opened.letter != kit.letter {
        return fail("estate_seal", "accept_kit");
    }
    let mut text = cards[0].to_text();
    text = flip_last_hex(&text);
    if crate::read_estate_cards(&text).is_ok() {
        return fail("estate_seal", "refuse_tampered_card");
    }
    Ok(row("estate_seal", "2_of_2", "tampered_card"))
}

fn family_pockets() -> Result<String, String> {
    if crate::family_pockets::clip_name("Ada", 40) != "Ada" {
        return fail("family_pockets", "accept_name");
    }
    if !crate::family_pockets::clip_name("  ", 40).is_empty() {
        return fail("family_pockets", "refuse_blank_name");
    }
    let child = pocket(&OTHER).public_key();
    if crate::family_pockets::issue_family_grant(&chain(), &SEED, &child, Amount::ZERO, 1, SEED)
        .is_ok()
    {
        return fail("family_pockets", "refuse_zero_cap");
    }
    if crate::family_pockets::issue_family_grant(
        &chain(),
        &SEED,
        &child,
        Amount::from_bits(1),
        1,
        SEED,
    )
    .is_err()
    {
        return fail("family_pockets", "accept_grant");
    }
    Ok(row("family_pockets", "named_grant", "zero_cap"))
}

fn free_transfers() -> Result<String, String> {
    let to = pocket(&OTHER).address();
    if crate::sign_free_transfer(&chain(), &SEED, &to, 1, 0, Amount::from_bits(1)).is_err() {
        return fail("free_transfers", "accept_slot");
    }
    if crate::sign_free_transfer(&chain(), &SEED, &to, 1, 0, Amount::ZERO).is_ok() {
        return fail("free_transfers", "refuse_zero");
    }
    Ok(row("free_transfers", "slot_0", "zero_amount"))
}

fn group_pledges() -> Result<String, String> {
    let a = pocket(&SEED).address();
    let b = pocket(&OTHER).address();
    let ok = crate::group_pledges::group_pledge_total(&[
        (a, Amount::from_bits(1)),
        (b, Amount::from_bits(2)),
    ]);
    let overflow = crate::group_pledges::group_pledge_total(&[
        (a, Amount::from_bits(u64::MAX)),
        (b, Amount::from_bits(1)),
    ]);
    if ok != Some(Amount::from_bits(3)) {
        return fail("group_pledges", "accept_total");
    }
    if overflow.is_some() {
        return fail("group_pledges", "refuse_overflow");
    }
    Ok(row("group_pledges", "sum_3", "overflow"))
}

fn group_tabs() -> Result<String, String> {
    let me = pocket(&SEED).address();
    let them = pocket(&OTHER).address();
    if crate::Group::create("friends", me, "me", 1, [1; 16]).is_err() {
        return fail("group_tabs", "accept_create");
    }
    if crate::Group::create("", me, "me", 1, [1; 16]).is_ok() {
        return fail("group_tabs", "refuse_blank_name");
    }
    let balanced = [
        crate::Balance {
            member: me,
            net_bits: 5,
        },
        crate::Balance {
            member: them,
            net_bits: -5,
        },
    ];
    if crate::settle_balances(&balanced).is_err() {
        return fail("group_tabs", "accept_settle");
    }
    if crate::settle_balances(&[crate::Balance {
        member: me,
        net_bits: 5,
    }])
    .is_ok()
    {
        return fail("group_tabs", "refuse_unbalanced");
    }
    Ok(row("group_tabs", "named_group_settles", "blank_name"))
}

fn guardian_keys(dir: &Path) -> Result<String, String> {
    let folder = dir.join("guardian");
    let key = DeviceGuardianKey {
        generation: 1,
        device_entropy: [3; 32],
        root: Hash32::from_bytes([4; 32]),
    };
    key.save(&folder)
        .map_err(|e| format!("guardian_keys accept_save {e}"))?;
    match DeviceGuardianKey::load(&folder) {
        Ok(Some(loaded)) if loaded == key => {}
        _ => return fail("guardian_keys", "accept_load"),
    }
    let garbage = dir.join("guardian-bad");
    std::fs::create_dir_all(&garbage).map_err(|e| format!("guardian_keys refuse_dir {e}"))?;
    std::fs::write(garbage.join("guardian-key.txt"), "not a guardian key")
        .map_err(|e| format!("guardian_keys refuse_write {e}"))?;
    if DeviceGuardianKey::load(&garbage).is_ok() {
        return fail("guardian_keys", "refuse_malformed");
    }
    Ok(row("guardian_keys", "file_roundtrip", "malformed_file"))
}

fn handles() -> Result<String, String> {
    let uri = crate::stealth_keypair(&SEED).meta_address().to_uri();
    let mut book = crate::LocalHandleBook::default();
    if !book.upsert("ada", &uri) {
        return fail("handles", "accept_stealth_uri");
    }
    if book.upsert("ada", "not-a-stealth-uri") {
        return fail("handles", "refuse_stealth_uri");
    }
    if book.resolve("ada").is_none() {
        return fail("handles", "accept_resolve");
    }
    Ok(row("handles", "stealth_uri", "bad_uri"))
}

fn held_payments_and_drops() -> Result<String, String> {
    let id = Hash32::from_bytes([8; 32]);
    let uri = crate::encode_drop_uri(&id, &SEED);
    match crate::decode_drop_uri(&uri) {
        Some((got, secret)) if got == id && secret == SEED => {}
        _ => return fail("held_payments_and_drops", "accept_uri"),
    }
    if crate::decode_drop_uri("nope").is_some() {
        return fail("held_payments_and_drops", "refuse_uri");
    }
    Ok(row("held_payments_and_drops", "drop_uri", "bad_prefix"))
}

fn hex() -> Result<String, String> {
    if crate::hex_decode("aa") != Some(vec![0xaa]) {
        return fail("hex", "accept_decode");
    }
    if crate::hex_decode("zz").is_some() || crate::hex_nibble(b'z').is_some() {
        return fail("hex", "refuse_decode");
    }
    Ok(row("hex", "aa", "zz"))
}

fn history() -> Result<String, String> {
    if crate::kind_for_private_payment(Some(crate::MOVE_TO_NEW_WALLET_MEMO)) != crate::KIND_MOVED_IN
    {
        return fail("history", "accept_moved");
    }
    if crate::kind_for_private_payment(None) != crate::KIND_RECEIVED {
        return fail("history", "refuse_plain");
    }
    Ok(row("history", "move_memo", "plain_received"))
}

fn htlc_offers() -> Result<String, String> {
    let (preimage, hashlock) = crate::generate_htlc_secret(&SEED);
    if !crate::verify_htlc_preimage(&preimage, &hashlock) {
        return fail("htlc_offers", "accept_preimage");
    }
    let mut wrong = preimage;
    wrong[0] ^= 1;
    if crate::verify_htlc_preimage(&wrong, &hashlock) {
        return fail("htlc_offers", "refuse_preimage");
    }
    Ok(row("htlc_offers", "preimage", "tampered_preimage"))
}

fn key_rotation() -> Result<String, String> {
    let account = crate::pocket_keypair(&SEED).address();
    crate::key_rotation::plan_key_change(&chain(), &account, None, &SEED, &OTHER, EpochId(1))
        .map_err(|e| format!("key_rotation accept_change {e}"))?;
    let wrong = crate::pocket_keypair(&OTHER).address();
    if crate::key_rotation::plan_key_change(&chain(), &wrong, None, &SEED, &OTHER, EpochId(1))
        .is_ok()
    {
        return fail("key_rotation", "refuse_wrong_account");
    }
    Ok(row("key_rotation", "new_pocket_key", "wrong_account"))
}

fn keystore() -> Result<String, String> {
    if !matches!(
        crate::seal_legacy_xcrenc01(&SEED, "", [1; 16], 1),
        Err(crate::KeystoreError::EmptyPassword)
    ) {
        return fail("keystore", "refuse_empty_passphrase");
    }
    let sealed = crate::seal_legacy_xcrenc01(&SEED, "release-probe", [9; 16], 1)
        .map_err(|_| "keystore accept_seal".to_string())?;
    let opened = crate::open_wallet_bytes(&sealed, Some("release-probe"))
        .map_err(|_| "keystore accept_open".to_string())?;
    if opened.as_bytes() != &SEED {
        return fail("keystore", "accept_roundtrip");
    }
    if !matches!(
        crate::open_wallet_bytes(&sealed, Some("wrong-passphrase")),
        Err(crate::KeystoreError::InvalidPassword)
    ) {
        return fail("keystore", "refuse_wrong_passphrase");
    }
    Ok(row(
        "keystore",
        "xcrenc01_roundtrip",
        "wrong_passphrase",
    ))
}

fn lanes_and_bundles() -> Result<String, String> {
    if crate::check_lane_advance(1, 0, 1).is_err() {
        return fail("lanes_and_bundles", "accept_advance");
    }
    if crate::check_lane_advance(0, 0, 1).is_ok() {
        return fail("lanes_and_bundles", "refuse_lane_0");
    }
    Ok(row("lanes_and_bundles", "lane_1_to_1", "lane_0"))
}

fn legacy_and_vault() -> Result<String, String> {
    let dest = pocket(&OTHER).address();
    let sealed = crate::seal_legacy_note_512(&SEED, &dest, &OTHER, "a letter");
    match crate::open_legacy_note_512(&SEED, &dest, &sealed) {
        Some(text) if text == "a letter" => {}
        _ => return fail("legacy_and_vault", "accept_open"),
    }
    if crate::open_legacy_note_512(&OTHER, &dest, &sealed).is_some() {
        return fail("legacy_and_vault", "refuse_wrong_key");
    }
    Ok(row("legacy_and_vault", "note_roundtrip", "wrong_key"))
}

fn light_client() -> Result<String, String> {
    let client = crate::MobileLightClient::from_genesis();
    if client.latest_epoch != EpochId(0) || !client.circulating_supply.is_zero() {
        return fail("light_client", "accept_genesis");
    }
    let header = EpochStateHeader {
        epoch: EpochId(5),
        prev_header_hash: Hash32::ZERO,
        prev_state_root: Hash32::ZERO,
        new_state_root: Hash32::ZERO,
        shard_roots_merkle: Hash32::ZERO,
        circulating_supply: Amount::ZERO,
        total_burned: Amount::ZERO,
        verified_tx_count: 0,
        next_committee_root: Hash32::ZERO,
    };
    let proof = SuccinctEpochProof {
        inductive_chain_seal: Hash32::ZERO,
        minted_delta: Amount::ZERO,
        burned_delta: Amount::ZERO,
        prev_supply_commit: [0; 32],
        new_supply_commit: [0; 32],
        schnorr_nonce_pt: [0; 32],
        schnorr_s: Scalar::ZERO,
        quorum_signatures: Vec::new(),
    };
    let committee = QuorumCommittee::new(EpochId(0), Vec::new());
    let mut client = client;
    match client.verify_and_advance(&header, &proof, &committee) {
        Err(crate::LightClientError::NonSequentialEpoch { .. }) => {}
        _ => return fail("light_client", "refuse_non_sequential"),
    }
    Ok(row(
        "light_client",
        "genesis_epoch_0",
        "non_sequential_epoch",
    ))
}

fn limited_keys() -> Result<String, String> {
    if crate::LimitedKeyGrant::issue(&chain(), &SEED, Amount::from_bits(1), None, 1, SEED).is_err()
    {
        return fail("limited_keys", "accept_issue");
    }
    if crate::LimitedKeyGrant::issue(&chain(), &SEED, Amount::ZERO, None, 1, SEED).is_ok() {
        return fail("limited_keys", "refuse_zero");
    }
    Ok(row("limited_keys", "positive_cap", "zero_cap"))
}

fn liquidity_pools() -> Result<String, String> {
    if crate::pool_swap_out(1_000, 1_000, 10).is_none() {
        return fail("liquidity_pools", "accept_swap");
    }
    if crate::pool_swap_out(0, 1_000, 10).is_some() {
        return fail("liquidity_pools", "refuse_empty_reserve");
    }
    Ok(row("liquidity_pools", "swap_out", "empty_reserve"))
}

fn metered_checks() -> Result<String, String> {
    let payee = pocket(&OTHER).address();
    let meter = hybrid_pk(6);
    if meter.to_address() == payee {
        return fail("metered_checks", "meter_collided");
    }
    match MeteredCheck::issue(
        &chain(),
        &SEED,
        payee,
        Amount::ZERO,
        0,
        meter,
        [1; 16],
    ) {
        Err(crate::MeteredCheckError::ZeroCeiling) => {}
        _ => return fail("metered_checks", "refuse_zero"),
    }
    if MeteredCheck::issue(
        &chain(),
        &SEED,
        payee,
        Amount::from_bits(1),
        0,
        meter,
        [1; 16],
    )
    .is_err()
    {
        return fail("metered_checks", "accept_issue");
    }
    Ok(row("metered_checks", "positive_ceiling", "zero_ceiling"))
}

fn milestone_pledges() -> Result<String, String> {
    let deadline = 1_000_000;
    let ok = [
        crate::Tranche {
            share_bps: 5_000,
            unlock_unix: crate::milestone_pledges::UNLOCKS_WHEN_FUNDED,
        },
        crate::Tranche {
            share_bps: 5_000,
            unlock_unix: deadline + 1,
        },
    ];
    if crate::validate_schedule(&ok, deadline).is_err() {
        return fail("milestone_pledges", "accept_schedule");
    }
    if crate::validate_schedule(&ok[..1], deadline).is_ok() {
        return fail("milestone_pledges", "refuse_one_tranche");
    }
    Ok(row("milestone_pledges", "two_tranches", "one_tranche"))
}

fn mnemonic() -> Result<String, String> {
    let phrase = crate::encode_mnemonic_24(&SEED);
    match crate::decode_mnemonic_24(&phrase) {
        Ok(got) if got == SEED => {}
        _ => return fail("mnemonic", "accept_vector"),
    }
    let mut words: Vec<&str> = phrase.split_whitespace().collect();
    if words.is_empty() {
        return fail("mnemonic", "accept_vector");
    }
    words[0] = "notaword";
    let bad = words.join(" ");
    if !matches!(
        crate::decode_mnemonic_24(&bad),
        Err(crate::MnemonicError::UnknownWord { .. })
    ) {
        return fail("mnemonic", "refuse_unknown_word");
    }
    Ok(row("mnemonic", "seed_7a_vector", "unknown_word"))
}

fn multisig() -> Result<String, String> {
    let policy = xcr_crypto::MultisigPolicy::new(1, vec![hybrid_pk(1), hybrid_pk(2)]);
    let Some(policy) = policy else {
        return fail("multisig", "accept_policy");
    };
    let uri = crate::policy_to_uri(&policy);
    if crate::policy_from_uri(&uri).is_none() {
        return fail("multisig", "accept_uri");
    }
    if crate::policy_from_uri("xcrmsig1_00").is_some() {
        return fail("multisig", "refuse_uri");
    }
    if xcr_crypto::MultisigPolicy::new(1, vec![pocket(&SEED).public_key()]).is_some() {
        return fail("multisig", "refuse_pocket_member");
    }
    Ok(row("multisig", "hybrid_1_of_2", "pocket_member"))
}

fn node_update() -> Result<String, String> {
    let chunk = b"release-probe-chunk";
    let root = crate::chunk_leaf_hash(0, chunk);
    if !crate::verify_binary_chunk(0, 1, chunk, &[], &root) {
        return fail("node_update", "accept_chunk");
    }
    if crate::verify_binary_chunk(0, 1, &[], &[], &root) {
        return fail("node_update", "refuse_empty_chunk");
    }
    if crate::PlatformTarget::parse("linux-x86_64").is_none()
        || crate::PlatformTarget::parse("nope").is_some()
    {
        return fail("node_update", "platform");
    }
    Ok(row("node_update", "single_chunk", "empty_chunk"))
}

fn offline_allowance() -> Result<String, String> {
    let bit = Amount::from_bits;
    let clear = crate::offline_allowance::slices_conflict((1, bit(0), bit(5)), (2, bit(5), bit(5)));
    let clash = crate::offline_allowance::slices_conflict((1, bit(0), bit(5)), (1, bit(10), bit(5)));
    if clear || !clash {
        return fail("offline_allowance", "slice_decision");
    }
    Ok(row(
        "offline_allowance",
        "disjoint_counters",
        "same_counter",
    ))
}

fn onchain_names() -> Result<String, String> {
    if crate::normalize_xcr_handle("@alice") != Some("alice".into()) {
        return fail("onchain_names", "accept_handle");
    }
    if crate::normalize_xcr_handle("ab").is_some() {
        return fail("onchain_names", "refuse_short");
    }
    if crate::sign_handle_register(&chain(), &SEED, "ab", "uri").is_ok() {
        return fail("onchain_names", "refuse_sign");
    }
    if crate::sign_handle_register(&chain(), &SEED, "@alice", "uri").is_err() {
        return fail("onchain_names", "accept_sign");
    }
    Ok(row("onchain_names", "alice", "short_handle"))
}

fn order_book() -> Result<String, String> {
    let asset = Hash32::from_bytes([2; 32]);
    if LimitOrder::sign_new(
        &chain(),
        &SEED,
        asset,
        true,
        1,
        2,
        false,
        Amount::from_bits(1),
        [1; 16],
    )
    .is_err()
    {
        return fail("order_book", "accept_order");
    }
    if LimitOrder::sign_new(
        &chain(),
        &SEED,
        asset,
        true,
        0,
        2,
        false,
        Amount::from_bits(1),
        [1; 16],
    )
    .is_ok()
    {
        return fail("order_book", "refuse_zero_units");
    }
    Ok(row("order_book", "one_unit", "zero_units"))
}

fn ownership() -> Result<String, String> {
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, SEED);
    if crate::prove_ownership(&chain(), &mut kp, "").is_ok() {
        return fail("ownership", "refuse_empty_challenge");
    }
    let proof = crate::prove_ownership(&chain(), &mut kp, "release-probe")
        .map_err(|_| "ownership accept_prove".to_string())?;
    if crate::read_ownership_proof(&chain(), &proof).is_err() {
        return fail("ownership", "accept_read");
    }
    if crate::read_ownership_proof(&chain(), "nope").is_ok() {
        return fail("ownership", "refuse_malformed");
    }
    Ok(row("ownership", "hybrid_challenge", "empty_challenge"))
}

fn paychan() -> Result<String, String> {
    let id = Hash32::from_bytes([5; 32]);
    let payer = crate::pocket_keypair(&SEED);
    let sig = crate::sign_paychan_reclaim(&chain(), &SEED, &id);
    if !crate::verify_paychan_reclaim(&chain(), &id, &payer.public_key(), &sig) {
        return fail("paychan", "accept_reclaim");
    }
    if crate::verify_paychan_reclaim(&chain(), &id, &payer.public_key(), &[]) {
        return fail("paychan", "refuse_empty_sig");
    }
    Ok(row("paychan", "reclaim_sig", "empty_sig"))
}

fn payment_plans() -> Result<String, String> {
    if crate::ask_cost(&[], 1).is_some() {
        return fail("payment_plans", "refuse_empty_book");
    }
    let level = crate::BookLevel {
        price_bits_per_unit: 10,
        remaining_units: 5,
        escrowed_xcr_bits: u64::MAX,
    };
    if crate::ask_cost(&[level], 1).is_none() {
        return fail("payment_plans", "accept_ask");
    }
    Ok(row("payment_plans", "one_ask", "empty_book"))
}

fn payment_receipts() -> Result<String, String> {
    let party = crate::payment_receipts::TravelRuleParty {
        primary_name: "Ada".into(),
        ..crate::payment_receipts::TravelRuleParty::default()
    };
    let raw = crate::payment_receipts::party_to_bytes(&party);
    if crate::payment_receipts::party_from_bytes(&raw) != Some(party) {
        return fail("payment_receipts", "accept_party");
    }
    if crate::payment_receipts::party_from_bytes(&[]).is_some() {
        return fail("payment_receipts", "refuse_empty");
    }
    Ok(row("payment_receipts", "party_roundtrip", "empty_bytes"))
}

fn payment_uri() -> Result<String, String> {
    if crate::PaymentRequestUri::parse("xcr:alice?chips=1").is_none() {
        return fail("payment_uri", "accept_uri");
    }
    if crate::PaymentRequestUri::parse("not a uri").is_some()
        || crate::PaymentRequestUri::parse("xcr://claim#").is_some()
    {
        return fail("payment_uri", "refuse_uri");
    }
    if crate::parse_decimal_xcr("4.95").is_none() || crate::parse_decimal_xcr("nope").is_some() {
        return fail("payment_uri", "amount");
    }
    Ok(row("payment_uri", "xcr_alice", "not_a_uri"))
}

fn pocket_registration() -> Result<String, String> {
    let limit = Amount::from_bits(10);
    let grant = Amount::ZERO;
    let (address, key, sig) = crate::sign_pocket_registration(&chain(), &SEED, limit, grant);
    if !crate::verify_pocket_registration(&chain(), &address, &key, limit, grant, &sig) {
        return fail("pocket_registration", "accept_sig");
    }
    if crate::verify_pocket_registration(
        &chain(),
        &address,
        &key,
        Amount::from_bits(11),
        grant,
        &sig,
    ) {
        return fail("pocket_registration", "refuse_other_limit");
    }
    Ok(row(
        "pocket_registration",
        "signed_limit",
        "different_limit",
    ))
}

fn polls_and_deposit_filter() -> Result<String, String> {
    if crate::check_poll_parameter("min_relay_fee_bits", 100).is_err() {
        return fail("polls_and_deposit_filter", "accept_fee");
    }
    if crate::check_poll_parameter("min_relay_fee_bits", 1).is_ok()
        || crate::check_poll_parameter("max_supply", 1).is_ok()
    {
        return fail("polls_and_deposit_filter", "refuse_param");
    }
    Ok(row(
        "polls_and_deposit_filter",
        "min_relay_fee_100",
        "fee_1",
    ))
}

fn presigned_and_restricted_keys() -> Result<String, String> {
    let asset = Hash32::from_bytes([2; 32]);
    let band = crate::TradeKeyBand {
        asset_id: asset,
        min_sell_price_bits: 10,
        max_buy_price_bits: 10,
        max_units_per_order: Some(5),
        max_units_per_day: 10,
        max_fee_bits_per_order: 100,
        max_fee_bits_per_day: 100,
    };
    if crate::check_trade_key_order(&band, &asset, true, 1, 10).is_err() {
        return fail("presigned_and_restricted_keys", "accept_order");
    }
    if crate::check_trade_key_order(&band, &asset, true, 0, 10).is_ok() {
        return fail("presigned_and_restricted_keys", "refuse_empty");
    }
    Ok(row(
        "presigned_and_restricted_keys",
        "in_band",
        "empty_order",
    ))
}

fn price_feeds() -> Result<String, String> {
    if !crate::is_valid_feed_id("USD/XCR") {
        return fail("price_feeds", "accept_id");
    }
    if crate::is_valid_feed_id("usd") || crate::is_valid_feed_id("") {
        return fail("price_feeds", "refuse_id");
    }
    if crate::fiat_cents_to_xcr(0, 1_000_000).is_some() {
        return fail("price_feeds", "refuse_zero_cents");
    }
    Ok(row("price_feeds", "USD/XCR", "usd"))
}

fn qr() -> Result<String, String> {
    if QrCode::encode_str("xcr").is_err() {
        return fail("qr", "accept_short");
    }
    let too_big = vec![0u8; crate::MAX_QR_PAYLOAD_BYTES + 1];
    if !matches!(
        QrCode::encode_bytes(&too_big),
        Err(crate::QrError::PayloadTooLarge { .. })
    ) {
        return fail("qr", "refuse_too_large");
    }
    Ok(row("qr", "short_text", "payload_too_large"))
}

fn recipient() -> Result<String, String> {
    let good = crate::format_payable_address(&pocket(&SEED).address());
    if crate::parse_recipient(&good).is_err() {
        return fail("recipient", "accept_address");
    }
    if crate::parse_recipient("").is_ok() {
        return fail("recipient", "refuse_empty");
    }
    let bad = flip_last_hex(&good);
    if crate::parse_recipient(&bad).is_ok() {
        return fail("recipient", "refuse_bad_checksum");
    }
    if crate::parse_recipient("node:abcd").is_ok() {
        return fail("recipient", "refuse_node");
    }
    Ok(row("recipient", "payable_address", "bad_checksum"))
}

fn release_authority() -> Result<String, String> {
    if crate::release_approval_threshold(2) != Some(2) {
        return fail("release_authority", "accept_threshold");
    }
    if crate::release_approval_threshold(1).is_some() || crate::release_approval_threshold(0).is_some()
    {
        return fail("release_authority", "refuse_threshold");
    }
    Ok(row("release_authority", "two_members", "one_member"))
}

fn reserves() -> Result<String, String> {
    if crate::reserves::parse_liabilities_csv("ada,1.5").is_err() {
        return fail("reserves", "accept_csv");
    }
    if crate::reserves::parse_liabilities_csv("nope").is_ok() {
        return fail("reserves", "refuse_csv");
    }
    Ok(row("reserves", "ada_1.5", "no_comma"))
}

fn seed_version() -> Result<String, String> {
    let fresh = crate::new_master_seed();
    if !crate::is_current_seed(&fresh) {
        return fail("seed_version", "accept_current");
    }
    let mut stale = [0x11u8; 32];
    if crate::is_current_seed(&stale) {
        stale = [0x22; 32];
    }
    if crate::is_current_seed(&stale) {
        stale = [0x33; 32];
    }
    if crate::is_current_seed(&stale) {
        return fail("seed_version", "refuse_unmarked");
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&SEED[..16]);
    let leaking = crate::seal_legacy_xcrenc01(&SEED, "release-probe", salt, 1)
        .map_err(|_| "seed_version seal".to_string())?;
    if !crate::keystore_leaks_seed(&leaking, &SEED) {
        return fail("seed_version", "accept_leak");
    }
    let safe = crate::seal_legacy_xcrenc01(&SEED, "release-probe", [1; 16], 1)
        .map_err(|_| "seed_version seal_safe".to_string())?;
    if crate::keystore_leaks_seed(&safe, &SEED) {
        return fail("seed_version", "refuse_safe_salt");
    }
    Ok(row("seed_version", "marked_seed", "unmarked_seed"))
}

fn shamir() -> Result<String, String> {
    if crate::split_secret_shamir(&SEED, 1, 2, &OTHER).is_ok() {
        return fail("shamir", "refuse_threshold");
    }
    let shares = crate::split_secret_shamir(&SEED, 2, 2, &OTHER)
        .map_err(|_| "shamir accept_split".to_string())?;
    let opened = crate::combine_secret_shamir(&shares)
        .map_err(|_| "shamir accept_combine".to_string())?;
    if opened.as_bytes() != &SEED {
        return fail("shamir", "accept_secret");
    }
    let mut tampered = shares[0].to_uri();
    tampered = flip_last_hex(&tampered);
    if !matches!(
        ShamirShare::from_uri(&tampered),
        Err(crate::ShamirError::ChecksumFailed)
    ) {
        return fail("shamir", "refuse_tampered_share");
    }
    Ok(row("shamir", "2_of_2", "tampered_share"))
}

fn silent_sos() -> Result<String, String> {
    let msg = SosMessage::new(
        SosReason::Drill,
        &pocket(&SEED).address(),
        1,
        1,
        [2; 8],
    );
    let memo = msg.to_memo(&SEED);
    if !crate::looks_like_sos_memo(&memo) {
        return fail("silent_sos", "accept_memo");
    }
    if crate::looks_like_sos_memo("hello") {
        return fail("silent_sos", "refuse_short");
    }
    if SosMessage::from_memo(&memo, &OTHER).is_some() {
        return fail("silent_sos", "refuse_wrong_key");
    }
    Ok(row("silent_sos", "drill_memo", "short_text"))
}

fn subscriptions() -> Result<String, String> {
    let mut book = SubscriptionBook::default();
    let id = book.add_mandate("rent", "ada", Amount::from_bits(1), 86_400, 1);
    if !book.cancel(id) {
        return fail("subscriptions", "accept_cancel");
    }
    if book.cancel(id.wrapping_add(9)) {
        return fail("subscriptions", "refuse_unknown");
    }
    Ok(row("subscriptions", "cancel_known", "cancel_unknown"))
}

fn text_parts() -> Result<String, String> {
    if crate::text_parts::split_into_parts("hello", 8).is_none() {
        return fail("text_parts", "accept_short");
    }
    if crate::text_parts::split_into_parts("hello", 0).is_some()
        || crate::text_parts::split_into_parts("héllo", 8).is_some()
    {
        return fail("text_parts", "refuse_parts");
    }
    Ok(row("text_parts", "ascii_fits", "zero_width"))
}

fn tokens() -> Result<String, String> {
    if TokenIssue::sign_new(&chain(), &SEED, "ABC", 1, 0, Amount::from_bits(1), [1; 16]).is_err() {
        return fail("tokens", "accept_ticker");
    }
    if TokenIssue::sign_new(&chain(), &SEED, "!!!", 1, 0, Amount::from_bits(1), [1; 16]).is_ok() {
        return fail("tokens", "refuse_ticker");
    }
    Ok(row("tokens", "ABC", "bad_ticker"))
}

fn vault_ledger() -> Result<String, String> {
    let vault = VaultState::new(
        Amount::from_bits(1_000),
        1,
        1,
        Hash32::from_bytes([1; 32]),
    );
    let sealed = crate::seal_vault_ledger(&SEED, &vault);
    let mut opened = VaultState::new(Amount::ZERO, 1, 1, Hash32::ZERO);
    if !matches!(
        crate::open_vault_ledger(&SEED, &sealed, &mut opened),
        crate::VaultLedgerRead::Sealed
    ) || opened.balance != vault.balance
    {
        return fail("vault_ledger", "accept_open");
    }
    if !matches!(
        crate::open_vault_ledger(&OTHER, &sealed, &mut opened),
        crate::VaultLedgerRead::NotThisWallet
    ) {
        return fail("vault_ledger", "refuse_other_seed");
    }
    Ok(row("vault_ledger", "sealed_roundtrip", "other_seed"))
}

fn wallet_keys() -> Result<String, String> {
    let mut kp = pocket(&SEED);
    let digest = Hash32::from_bytes([9; 32]);
    let sig = crate::sign_self_contained(&mut kp, digest.as_bytes());
    if !crate::verify_pocket_sig(&kp.public_key(), &kp.address(), &digest, &sig) {
        return fail("wallet_keys", "accept_sig");
    }
    if crate::verify_pocket_sig(&kp.public_key(), &kp.address(), &digest, &[]) {
        return fail("wallet_keys", "refuse_empty_sig");
    }
    Ok(row("wallet_keys", "pocket_sig", "empty_sig"))
}

fn wallet_notebook() -> Result<String, String> {
    let mut book = crate::WalletNotebook::default();
    book.add_envelope("rent", Some(Amount::from_bits(1_000)))
        .map_err(|_| "wallet_notebook accept_envelope".to_string())?;
    let now = 1_700_000_000;
    if book
        .spend_warning("rent", Amount::from_bits(100), now, false)
        .is_some()
    {
        return fail("wallet_notebook", "accept_under_limit");
    }
    if book
        .spend_warning("rent", Amount::from_bits(1_001), now, false)
        .is_none()
    {
        return fail("wallet_notebook", "refuse_over_limit");
    }
    let good = crate::format_payable_address(&pocket(&SEED).address());
    if book.add_contact("Ada", &good, now).is_err() {
        return fail("wallet_notebook", "accept_contact");
    }
    if book.add_contact("", &good, now).is_ok() {
        return fail("wallet_notebook", "refuse_blank_name");
    }
    Ok(row(
        "wallet_notebook",
        "under_limit",
        "over_limit",
    ))
}

fn wots_leaf_store(dir: &Path) -> Result<String, String> {
    let store = FileLeafStore::open(dir.join("wots")).map_err(|e| format!("wots_leaf_store open {e}"))?;
    let root = Hash32::from_bytes([7; 32]);
    store
        .register_new_key(&root)
        .map_err(|e| format!("wots_leaf_store accept_register {e}"))?;
    match store.register_new_key(&root) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        _ => return fail("wots_leaf_store", "refuse_already_exists"),
    }
    Ok(row("wots_leaf_store", "register_new", "already_exists"))
}

fn credit_wallet() -> Result<String, String> {
    let mut wallet = crate::CreditWallet::from_master_seed_with_pq_root(
        SEED,
        Amount::from_bits(1_000),
        Amount::from_bits(1_000),
        Amount::from_bits(1_000),
        1,
        Hash32::from_bytes([1; 32]),
    );
    let dest = Address::from_bytes([2; 32]);
    if wallet
        .queue_vault_withdrawal(dest, Amount::from_bits(100), 1)
        .is_err()
    {
        return fail("credit_wallet", "accept_queue");
    }
    if wallet
        .queue_vault_withdrawal(dest, Amount::from_bits(100_000), 1)
        .is_ok()
    {
        return fail("credit_wallet", "refuse_over_vault");
    }
    Ok(row("credit_wallet", "queue_within_vault", "over_vault"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
