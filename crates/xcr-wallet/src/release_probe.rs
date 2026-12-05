//! One accept and one refuse for every wallet module that can decide without a node socket.
//! No mining, no STARK prove, no network, no home-directory wallet, no production Argon2.

use std::net::SocketAddr;
use std::path::Path;

use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_sdk::Recipient;
use xcr_types::{Address, Amount, Hash32};

const SEED: [u8; 32] = [0x7A; 32];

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

fn skipped(module: &str, pure: &str) -> String {
    format!("{module} socket_not_started pure={pure}")
}

fn nowhere() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9))
}

fn pocket_address() -> Address {
    xcr_sdk::pocket_keypair(&SEED).address()
}

fn payable() -> String {
    xcr_sdk::format_payable_address(&pocket_address())
}

fn hybrid_hex(tag: u8) -> String {
    let key = PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32::from_bytes([tag; 32]),
    };
    crate::cold_signing::account_key_hex(&key)
}

/// Runs every module decision and returns one stable line per module.
pub fn release_probe() -> Result<Vec<String>, String> {
    let path = std::env::temp_dir().join(format!(
        "xcr-wallet-release-probe-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).map_err(|e| format!("release_probe temp_dir {e}"))?;
    let _scratch = Scratch(path.clone());
    let wallet_path = path.join("probe.xcr");
    let wallet = crate::wallet_file::WalletFile::new(&wallet_path);
    crate::wallet_file::save_wallet_seed(&wallet, &SEED)
        .map_err(|e| format!("wallet_file accept_save {e}"))?;

    let mut lines = Vec::new();
    lines.push(backup(&path)?);
    lines.push(bitcoin_swaps()?);
    lines.push(cancellable()?);
    lines.push(cash_links()?);
    lines.push(co_pilot(&path)?);
    lines.push(cold_signing()?);
    lines.push(community()?);
    lines.push(copilot_chain()?);
    lines.push(deeds_and_endorsements()?);
    lines.push(deeds_and_polls());
    lines.push(deposit_filter()?);
    lines.push(duress_pin(&path)?);
    lines.push(escrow(&wallet)?);
    lines.push(estate_seal()?);
    lines.push(family(&path)?);
    lines.push(group_tabs()?);
    lines.push(guardian(&path)?);
    lines.push(held_payments());
    lines.push(helpers()?);
    lines.push(invoices_and_vouchers(&path)?);
    lines.push(key_change());
    lines.push(lanes_and_bundles(&wallet)?);
    lines.push(merchant()?);
    lines.push(metered_checks()?);
    lines.push(milestone_pledges()?);
    lines.push(multisig_accounts()?);
    lines.push(names()?);
    lines.push(node_rpc(&wallet)?);
    lines.push(offline()?);
    lines.push(ownership_panel()?);
    lines.push(payments()?);
    lines.push(payouts(&wallet)?);
    lines.push(pools_and_prices());
    lines.push(pq_wallet()?);
    lines.push(presigned_and_restricted()?);
    lines.push(private_default()?);
    lines.push(safe_send()?);
    lines.push(script_vaults(&wallet)?);
    lines.push(silent_sos()?);
    lines.push(stealth(&path)?);
    lines.push(swaps()?);
    lines.push(trading()?);
    lines.push(transfers()?);
    lines.push(vault_and_legacy()?);
    lines.push(wallet_file_roundtrip(&path)?);
    lines.push(wallet_safety()?);
    let n = lines.len();
    lines.insert(
        0,
        format!("component xcr-wallet boundary=accept_refuse modules={n}"),
    );
    Ok(lines)
}

fn backup(dir: &Path) -> Result<String, String> {
    let src = crate::wallet_file::WalletFile::new(dir.join("backup-src.xcr"));
    crate::wallet_file::save_wallet_seed(&src, &SEED)
        .map_err(|e| format!("backup save {e}"))?;
    let shares = crate::backup::cli_split_shamir_backup(&src, 2, 2, [3; 32])
        .map_err(|e| format!("backup accept_split {e}"))?;
    if shares.len() != 2 {
        return fail("backup", "accept_split");
    }
    let out = crate::wallet_file::WalletFile::new(dir.join("backup-out.xcr"));
    if crate::backup::cli_combine_shamir_backup(&out, &["not-a-share"]).is_ok() {
        return fail("backup", "refuse_bad_share");
    }
    Ok(row("backup", "shamir_2_of_2", "bad_share"))
}

fn bitcoin_swaps() -> Result<String, String> {
    if crate::bitcoin_swaps::cli_decode_bolt11("not-an-invoice").is_ok() {
        return fail("bitcoin_swaps", "refuse_invoice");
    }
    let hash = Hash32::from_bytes([3; 32]);
    let encoded = xcr_sdk::Bolt11Invoice::encode_with_sig(
        "lnbc",
        Some(1_000),
        1,
        &hash,
        "hi",
        60,
        &[1; 65],
    )
    .map_err(|_| "bitcoin_swaps accept_encode".to_string())?;
    if crate::bitcoin_swaps::cli_decode_bolt11(&encoded).is_err() {
        return fail("bitcoin_swaps", "accept_invoice");
    }
    Ok(row("bitcoin_swaps", "lnbc_invoice", "not_an_invoice"))
}

fn cancellable() -> Result<String, String> {
    if crate::cancellable::parse_window("10m") != Some(600) {
        return fail("cancellable", "accept_10m");
    }
    if crate::cancellable::parse_window("nope").is_some() {
        return fail("cancellable", "refuse_nope");
    }
    Ok(row("cancellable", "10m", "nope"))
}

fn cash_links() -> Result<String, String> {
    if crate::cash_links::read_cash_link("not a cash link").is_ok() {
        return fail("cash_links", "refuse_text");
    }
    let record = crate::community::HeldPaymentRecord {
        claim_id: Hash32::from_bytes([1; 32]),
        recipient: pocket_address(),
        amount: Amount::from_bits(1),
        expiry_unix: 10,
    };
    let waiting = crate::community::HeldPaymentView {
        record: record.clone(),
        status: crate::community::HeldStatus::Waiting,
    };
    let claimed = crate::community::HeldPaymentView {
        record,
        status: crate::community::HeldStatus::Claimed,
    };
    if !crate::cash_links::cash_link_needs_take_back(&waiting, 10) {
        return fail("cash_links", "accept_expired");
    }
    if crate::cash_links::cash_link_needs_take_back(&claimed, 10) {
        return fail("cash_links", "refuse_claimed");
    }
    Ok(row("cash_links", "expired_waiting", "bad_text"))
}

fn co_pilot(dir: &Path) -> Result<String, String> {
    let off = crate::co_pilot::shield_decision(&SEED, &crate::co_pilot::ShieldTo::text("ada"), Amount::from_bits(1))
        .map_err(|e| format!("co_pilot accept_off {e}"))?;
    if !matches!(off, xcr_sdk::ShieldDecision::Instant(_)) {
        return fail("co_pilot", "accept_shield_off");
    }
    let book = dir.join("shield.dat");
    crate::co_pilot::register_shield_store(&SEED, book.clone());
    crate::co_pilot::set_shield(
        &book,
        &SEED,
        xcr_sdk::ShieldPolicy {
            enabled: true,
            threshold: Amount::from_bits(1),
            window_secs: 60,
        },
    )
    .map_err(|e| format!("co_pilot set_shield {e}"))?;
    let stopped = crate::co_pilot::gate(
        &SEED,
        &crate::co_pilot::ShieldTo::text("ada"),
        Amount::from_bits(10),
    );
    if stopped.is_ok() {
        return fail("co_pilot", "refuse_shielded");
    }
    Ok(row("co_pilot", "shield_off", "shield_stops_new_recipient"))
}

fn cold_signing() -> Result<String, String> {
    let hex = hybrid_hex(4);
    if crate::cold_signing::parse_watch_pubkey_hex(&hex).is_none() {
        return fail("cold_signing", "accept_pubkey");
    }
    if crate::cold_signing::parse_watch_pubkey_hex("zz").is_some() {
        return fail("cold_signing", "refuse_pubkey");
    }
    if crate::cold_signing::read_cold_request("nope").is_ok() {
        return fail("cold_signing", "refuse_request");
    }
    Ok(row("cold_signing", "66_hex_pubkey", "bad_hex"))
}

fn community() -> Result<String, String> {
    let hex = "ab".repeat(32);
    if crate::community::parse_id(&hex, "id").is_err() {
        return fail("community", "accept_id");
    }
    if crate::community::parse_id("zz", "id").is_ok() {
        return fail("community", "refuse_id");
    }
    Ok(row("community", "64_hex", "zz"))
}

fn copilot_chain() -> Result<String, String> {
    match crate::copilot_chain::register_copilot(&SEED, "nope", nowhere()) {
        Err(msg) if msg.contains("isn't a co-pilot code") => {
            Ok(skipped("copilot_chain", "bad_copilot_code_refused"))
        }
        Ok(_) => fail("copilot_chain", "refuse_bad_code"),
        Err(msg) => fail("copilot_chain", &format!("refuse_bad_code {}", slug(&msg))),
    }
}

fn deeds_and_endorsements() -> Result<String, String> {
    if crate::deeds_and_endorsements::check_deed_fields("EXPO", "Seat", "a ticket").is_err() {
        return fail("deeds_and_endorsements", "accept_fields");
    }
    if crate::deeds_and_endorsements::check_deed_fields("EXPO", "Seat", "").is_ok() {
        return fail("deeds_and_endorsements", "refuse_empty");
    }
    Ok(row("deeds_and_endorsements", "named_deed", "empty_content"))
}

fn deeds_and_polls() -> String {
    skipped("deeds_and_polls", "none_every_call_opens_a_socket")
}

fn deposit_filter() -> Result<String, String> {
    let marker = xcr_types::DEPOSIT_FILTER_REFUSAL;
    let explained = crate::deposit_filter::explain_refusal(
        &format!("stopped {marker}"),
        "ada",
        None,
    );
    if explained.is_none() {
        return fail("deposit_filter", "accept_explain");
    }
    if crate::deposit_filter::explain_refusal("ordinary failure", "ada", None).is_some() {
        return fail("deposit_filter", "refuse_unrelated");
    }
    Ok(row("deposit_filter", "filter_refusal", "unrelated_message"))
}

fn duress_pin(dir: &Path) -> Result<String, String> {
    let missing = dir.join("no-such-wallet.xcr");
    if crate::duress_pin::read_wallet_file(&missing).is_ok() {
        return fail("duress_pin", "refuse_missing");
    }
    if !matches!(
        xcr_sdk::set_decoy(b"not-a-wallet", "passphrase", &[0x22; 32], "12"),
        Err(xcr_sdk::DuressError::PinTooShort)
    ) {
        return fail("duress_pin", "refuse_short_pin");
    }
    if !matches!(
        xcr_sdk::set_decoy(b"not-a-wallet", "passphrase", &[0x22; 32], "2580"),
        Err(xcr_sdk::DuressError::WrongPassword)
    ) {
        return fail("duress_pin", "accept_pin_length");
    }
    Ok(row("duress_pin", "pin_length", "missing_file"))
}

fn escrow(wallet: &crate::wallet_file::WalletFile) -> Result<String, String> {
    if crate::escrow::cli_paychan_tick_offline(wallet, "zz", Amount::from_bits(1)).is_ok() {
        return fail("escrow", "refuse_channel");
    }
    let secret = crate::escrow::cli_generate_htlc_secret([9; 32]);
    if secret.0.is_empty() || secret.1.is_empty() {
        return fail("escrow", "accept_secret");
    }
    let channel = "ab".repeat(32);
    let uri = crate::escrow::cli_paychan_tick_offline(wallet, &channel, Amount::from_bits(1))
        .map_err(|e| format!("escrow accept_tick {e}"))?;
    if uri.is_empty() {
        return fail("escrow", "accept_tick");
    }
    Ok(row("escrow", "offline_tick", "bad_channel_hex"))
}

fn estate_seal() -> Result<String, String> {
    if crate::estate_seal::read_estate_cards_argument("not a card").is_ok() {
        return fail("estate_seal", "refuse_card");
    }
    let kit = xcr_sdk::EstateKit {
        owner: pocket_address(),
        legacy_key: vec![1, 2, 3, 4],
        letter: "heirs".into(),
    };
    let cards = xcr_sdk::split_estate_kit(&kit, 2, 2, &[5; 32])
        .map_err(|_| "estate_seal split".to_string())?;
    let text = cards.iter().map(|c| c.to_text()).collect::<Vec<_>>().join(",");
    if crate::estate_seal::read_estate_cards_argument(&text).is_err() {
        return fail("estate_seal", "accept_cards");
    }
    Ok(row("estate_seal", "two_cards", "not_a_card"))
}

fn family(dir: &Path) -> Result<String, String> {
    let ctx = crate::payments::PaymentsCtx {
        seed: Some(SEED),
        node: nowhere(),
        dir,
        network: "practice",
        now_unix: 1,
    };
    let mut view = crate::family::FamilyView::default();
    if crate::family::run(
        crate::family::FamilyAction::OpenJoinCode {
            code: "nope".into(),
        },
        &ctx,
        &mut view,
    )
    .is_ok()
    {
        return fail("family", "refuse_code");
    }
    let join = xcr_sdk::family_pockets::FamilyJoinCode {
        name: "Ada".into(),
        child_key: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([4; 32]),
        },
        child_address: pocket_address(),
    };
    if crate::family::run(
        crate::family::FamilyAction::OpenJoinCode {
            code: join.to_code(),
        },
        &ctx,
        &mut view,
    )
    .is_err()
    {
        return fail("family", "accept_code");
    }
    Ok(row("family", "join_code", "bad_code"))
}

fn group_tabs() -> Result<String, String> {
    let group = xcr_sdk::Group::create("friends", pocket_address(), "me", 1, [1; 16])
        .map_err(|_| "group_tabs create".to_string())?;
    if crate::group_tabs::parse_split(&group, "all").is_err() {
        return fail("group_tabs", "accept_split");
    }
    if crate::group_tabs::parse_split(&group, "not-a-member").is_ok() {
        return fail("group_tabs", "refuse_split");
    }
    if crate::group_tabs::read_code_argument("plain-code").is_err() {
        return fail("group_tabs", "accept_code_text");
    }
    if crate::group_tabs::read_code_argument("@missing-group-code").is_ok() {
        return fail("group_tabs", "refuse_missing_file");
    }
    Ok(row("group_tabs", "split_all", "unknown_member"))
}

fn guardian(dir: &Path) -> Result<String, String> {
    let ctx = crate::payments::PaymentsCtx {
        seed: None,
        node: nowhere(),
        dir,
        network: "practice",
        now_unix: 1,
    };
    match crate::guardian::authorize_vault_recovery_with_pubkey(&ctx, b"probe") {
        Err(msg) if msg.contains("Unlock your wallet") => {
            Ok(skipped("guardian", "locked_wallet_refused"))
        }
        Ok(_) => fail("guardian", "signed_while_locked"),
        Err(msg) => fail("guardian", &format!("refuse_locked {}", slug(&msg))),
    }
}

fn held_payments() -> String {
    skipped(
        "held_payments_and_drops",
        "none_a_positive_drop_opens_a_socket",
    )
}

fn helpers() -> Result<String, String> {
    let hex = "cd".repeat(32);
    if crate::helpers::decode_hex32_cli(&hex).is_none() {
        return fail("helpers", "accept_hex");
    }
    if crate::helpers::decode_hex32_cli("zz").is_some() {
        return fail("helpers", "refuse_hex");
    }
    Ok(row("helpers", "64_hex", "zz"))
}

fn invoices_and_vouchers(dir: &Path) -> Result<String, String> {
    let wallet = crate::wallet_file::WalletFile::new(dir.join("voucher-unused.xcr"));
    if crate::invoices_and_vouchers::cli_claim_bearer_voucher(
        &wallet,
        "not-a-voucher",
        SEED,
        nowhere(),
    )
    .is_ok()
    {
        return fail("invoices_and_vouchers", "refuse_voucher");
    }
    if wallet.path().exists() {
        return fail("invoices_and_vouchers", "refuse_wrote_wallet");
    }
    Ok(skipped(
        "invoices_and_vouchers",
        "bad_voucher_refused",
    ))
}

fn key_change() -> String {
    skipped("key_change", "none_key_record_is_read_from_the_node_first")
}

fn lanes_and_bundles(wallet: &crate::wallet_file::WalletFile) -> Result<String, String> {
    if crate::lanes_and_bundles::cli_execute_bundle(
        wallet,
        "nope",
        Amount::from_bits(1),
        [1; 16],
        nowhere(),
    )
    .is_ok()
    {
        return fail("lanes_and_bundles", "refuse_op");
    }
    if crate::lanes_and_bundles::cli_lane_advance(wallet, 0, 1, nowhere()).is_ok() {
        return fail("lanes_and_bundles", "refuse_lane");
    }
    Ok(skipped(
        "lanes_and_bundles",
        "unrecognized_op_refused",
    ))
}

fn merchant() -> Result<String, String> {
    if crate::merchant::read_receipt_link(&payable()).is_err() {
        return fail("merchant", "accept_address");
    }
    if crate::merchant::read_receipt_link("").is_ok() {
        return fail("merchant", "refuse_empty");
    }
    let id = "ef".repeat(32);
    if crate::merchant::parse_receipt_id(&id).is_none() || crate::merchant::parse_receipt_id("no").is_some()
    {
        return fail("merchant", "receipt_id");
    }
    Ok(row("merchant", "payable_address", "empty"))
}

fn metered_checks() -> Result<String, String> {
    let id = "11".repeat(32);
    if crate::metered_checks::metered_check_id_of(&id).is_none() {
        return fail("metered_checks", "accept_id");
    }
    if crate::metered_checks::metered_check_id_of("nope").is_some() {
        return fail("metered_checks", "refuse_id");
    }
    Ok(row("metered_checks", "64_hex", "nope"))
}

fn milestone_pledges() -> Result<String, String> {
    if crate::milestone_pledges::parse_tranche("2500@funded", 1_000_000).is_err() {
        return fail("milestone_pledges", "accept_tranche");
    }
    if crate::milestone_pledges::parse_tranche("nope", 1_000_000).is_ok() {
        return fail("milestone_pledges", "refuse_tranche");
    }
    Ok(row("milestone_pledges", "2500_funded", "nope"))
}

fn multisig_accounts() -> Result<String, String> {
    let csv = format!("{},{}", hybrid_hex(1), hybrid_hex(2));
    if crate::multisig_accounts::cli_multisig_create(1, &csv).is_err() {
        return fail("multisig_accounts", "accept_policy");
    }
    if crate::multisig_accounts::cli_multisig_create(1, "zz").is_ok() {
        return fail("multisig_accounts", "refuse_key");
    }
    Ok(row("multisig_accounts", "hybrid_1_of_2", "bad_key"))
}

fn names() -> Result<String, String> {
    match crate::names::cli_register_handle_with_seed(&SEED, "ab", nowhere()) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            Ok(skipped("names", "short_handle_refused"))
        }
        Ok(_) => fail("names", "refuse_short_handle"),
        Err(e) => fail("names", &format!("refuse_short_handle {e}")),
    }
}

fn node_rpc(wallet: &crate::wallet_file::WalletFile) -> Result<String, String> {
    let missing = crate::wallet_file::WalletFile::new(wallet.path().with_file_name("missing-history.xcr"));
    if crate::node_rpc::cli_tax_export(&missing, None).is_ok() {
        return fail("node_rpc", "refuse_missing_wallet");
    }
    if crate::node_rpc::cli_tax_export(wallet, Some(2026)).is_err() {
        return fail("node_rpc", "accept_empty_history");
    }
    Ok(row("node_rpc", "local_tax_csv", "missing_wallet"))
}

fn offline() -> Result<String, String> {
    if crate::offline::parse_offline_recipient(&payable()).is_err() {
        return fail("offline", "accept_address");
    }
    if crate::offline::parse_offline_recipient("@alice").is_ok() {
        return fail("offline", "refuse_handle");
    }
    Ok(row("offline", "full_address", "handle"))
}

fn ownership_panel() -> Result<String, String> {
    let name = crate::ownership_panel::journal_file_name(&pocket_address(), "practice");
    if !name.contains("practice") {
        return fail("ownership_panel", "journal_name");
    }
    Ok(skipped("ownership_panel", "journal_file_name"))
}

fn payments() -> Result<String, String> {
    if crate::payments::read_presigned_unsigned("already:signed").is_ok() {
        return fail("payments", "refuse_signed");
    }
    if crate::payments::read_presigned_unsigned("nope").is_ok() {
        return fail("payments", "refuse_text");
    }
    Ok(skipped("payments", "bad_presigned_refused"))
}

fn payouts(wallet: &crate::wallet_file::WalletFile) -> Result<String, String> {
    let id = crate::payouts_and_subscriptions::cli_add_subscription(
        wallet,
        "rent",
        "ada",
        Amount::from_bits(1),
        86_400,
        1,
    )
    .map_err(|e| format!("payouts_and_subscriptions accept_add {e}"))?;
    if !crate::payouts_and_subscriptions::cli_cancel_subscription(wallet, id)
        .map_err(|e| format!("payouts_and_subscriptions accept_cancel {e}"))?
    {
        return fail("payouts_and_subscriptions", "accept_cancel");
    }
    if crate::payouts_and_subscriptions::cli_cancel_subscription(wallet, id.wrapping_add(9))
        .map_err(|e| format!("payouts_and_subscriptions refuse_cancel {e}"))?
    {
        return fail("payouts_and_subscriptions", "refuse_unknown");
    }
    Ok(row(
        "payouts_and_subscriptions",
        "cancel_known",
        "cancel_unknown",
    ))
}

fn pools_and_prices() -> String {
    skipped(
        "pools_and_prices",
        "node_address_is_refused_by_transfers",
    )
}

fn pq_wallet() -> Result<String, String> {
    let id = "22".repeat(32);
    if crate::pq_wallet::parse_pool_tx_id(&id).is_none() {
        return fail("pq_wallet", "accept_tx_id");
    }
    if crate::pq_wallet::parse_pool_tx_id("zz").is_some() {
        return fail("pq_wallet", "refuse_tx_id");
    }
    if crate::pq_wallet::parse_viewing_key("nope").is_some() {
        return fail("pq_wallet", "refuse_viewing_key");
    }
    Ok(row("pq_wallet", "pool_tx_id", "bad_hex"))
}

fn presigned_and_restricted() -> Result<String, String> {
    if crate::presigned_and_restricted::parse_restricted_key_role("poll").is_err() {
        return fail("presigned_and_restricted", "accept_role");
    }
    if crate::presigned_and_restricted::parse_restricted_key_role("nope").is_ok() {
        return fail("presigned_and_restricted", "refuse_role");
    }
    Ok(row("presigned_and_restricted", "poll", "nope"))
}

fn private_default() -> Result<String, String> {
    let private = "address/shielded:probe";
    if crate::private_default::route_payment(private, crate::private_default::PayChoice::Default, true)
        .is_err()
    {
        return fail("private_default", "accept_private");
    }
    if crate::private_default::route_payment(private, crate::private_default::PayChoice::Public, true)
        .is_ok()
    {
        return fail("private_default", "refuse_public_choice");
    }
    Ok(row(
        "private_default",
        "private_default",
        "public_choice_on_private_address",
    ))
}

fn safe_send() -> Result<String, String> {
    match crate::safe_send::cli_send_to_recipient_with_seed(
        &SEED,
        &Recipient::Pocket(payable()),
        Amount::ZERO,
        Amount::ZERO,
        "",
        1,
        nowhere(),
    ) {
        Err(crate::safe_send::SafeSendError::Rejected(msg)) if msg.contains("Enter an amount") => {}
        _ => return fail("safe_send", "refuse_empty"),
    }
    Ok(skipped("safe_send", "empty_amount_refused"))
}

fn script_vaults(wallet: &crate::wallet_file::WalletFile) -> Result<String, String> {
    if crate::script_vaults_and_tokens::cli_build_inheritance_script(wallet, "zz", 1).is_ok() {
        return fail("script_vaults_and_tokens", "refuse_heir");
    }
    let heir = hybrid_hex(7);
    if crate::script_vaults_and_tokens::cli_build_inheritance_script(wallet, &heir, 1).is_err() {
        return fail("script_vaults_and_tokens", "accept_script");
    }
    if crate::script_vaults_and_tokens::cli_issue_token_with_seed(
        &SEED,
        "!!!",
        1,
        [1; 16],
        nowhere(),
    )
    .is_ok()
    {
        return fail("script_vaults_and_tokens", "refuse_ticker");
    }
    Ok(row(
        "script_vaults_and_tokens",
        "inheritance_script",
        "bad_heir",
    ))
}

fn silent_sos() -> Result<String, String> {
    let none = crate::silent_sos::sos_cost(0);
    let one = crate::silent_sos::sos_cost(1);
    if one.bits() <= none.bits() {
        return fail("silent_sos", "accept_cost");
    }
    if !none.is_zero() {
        return fail("silent_sos", "refuse_zero_guardians");
    }
    Ok(row("silent_sos", "one_guardian_cost", "zero_guardians"))
}

fn stealth(dir: &Path) -> Result<String, String> {
    let wallet = crate::wallet_file::WalletFile::new(dir.join("stealth.xcr"));
    crate::wallet_file::save_wallet_seed(&wallet, &SEED)
        .map_err(|e| format!("stealth save {e}"))?;
    let (addr, uri) = crate::stealth::cli_stealth_address(&wallet)
        .map_err(|e| format!("stealth accept {e}"))?;
    if uri.is_empty() || addr == Address::from_bytes([0; 32]) {
        return fail("stealth", "accept_address");
    }
    let missing = crate::wallet_file::WalletFile::new(dir.join("no-stealth.xcr"));
    if crate::stealth::cli_stealth_address(&missing).is_ok() {
        return fail("stealth", "refuse_missing");
    }
    Ok(row("stealth", "temp_wallet", "missing_wallet"))
}

fn swaps() -> Result<String, String> {
    let key = PublicKey {
        scheme: SignatureScheme::PocketSchnorr25519,
        merkle_root: Hash32::from_bytes([8; 32]),
    };
    let hex = crate::swaps::encode_pubkey_hex66(&key);
    if crate::swaps::decode_pubkey_hex66(&hex) != Some(key) {
        return fail("swaps", "accept_pubkey");
    }
    if crate::swaps::decode_pubkey_hex66("zz").is_some() {
        return fail("swaps", "refuse_pubkey");
    }
    if crate::swaps::trade_limit_xcr(0) == 0 {
        return fail("swaps", "accept_limit");
    }
    Ok(row("swaps", "pubkey_hex66", "zz"))
}

fn trading() -> Result<String, String> {
    match crate::trading::cli_place_order_with_seed(
        &SEED,
        "zz",
        true,
        1,
        2,
        false,
        [1; 16],
        nowhere(),
    ) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
        _ => return fail("trading", "refuse_bad_asset_hex"),
    }
    let asset = "33".repeat(32);
    match crate::trading::cli_place_order_with_seed(
        &SEED,
        &asset,
        true,
        0,
        2,
        false,
        [1; 16],
        nowhere(),
    ) {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            Ok(skipped("trading", "zero_units_refused"))
        }
        Ok(_) => fail("trading", "refuse_zero_units"),
        Err(e) => fail("trading", &format!("refuse_zero_units {e}")),
    }
}

fn transfers() -> Result<String, String> {
    match crate::transfers::cli_resolve_pocket_address(&payable(), nowhere()) {
        Ok(addr) if addr == pocket_address() => {}
        _ => return fail("transfers", "accept_address"),
    }
    if crate::transfers::cli_resolve_pocket_address("node:abcd", nowhere()).is_ok() {
        return fail("transfers", "refuse_node");
    }
    Ok(row("transfers", "payable_address", "node_address"))
}

fn vault_and_legacy() -> Result<String, String> {
    if crate::vault_and_legacy_cli::parse_percent_to_bps("50") != Ok(5_000) {
        return fail("vault_and_legacy_cli", "accept_percent");
    }
    if crate::vault_and_legacy_cli::parse_percent_to_bps("").is_ok()
        || crate::vault_and_legacy_cli::parse_percent_to_bps("12.345").is_ok()
    {
        return fail("vault_and_legacy_cli", "refuse_percent");
    }
    if crate::vault_and_legacy_cli::parse_genesis_header_chain_hex("abcd").is_ok() {
        return fail("vault_and_legacy_cli", "refuse_headers");
    }
    Ok(row("vault_and_legacy_cli", "50_percent", "empty_percent"))
}

fn wallet_file_roundtrip(dir: &Path) -> Result<String, String> {
    let path = dir.join("roundtrip.xcr");
    let wallet = crate::wallet_file::WalletFile::new(&path);
    crate::wallet_file::save_wallet_seed(&wallet, &SEED)
        .map_err(|e| format!("wallet_file accept_save {e}"))?;
    let loaded = crate::wallet_file::load_master_seed(&wallet)
        .map_err(|e| format!("wallet_file accept_load {e}"))?;
    if loaded != SEED {
        return fail("wallet_file", "accept_roundtrip");
    }
    if crate::wallet_file::save_wallet_seed(&wallet, &SEED).is_ok() {
        return fail("wallet_file", "refuse_exists");
    }
    let missing = crate::wallet_file::WalletFile::new(dir.join("absent.xcr"));
    if crate::wallet_file::open_wallet_file(&missing).is_ok() {
        return fail("wallet_file", "refuse_missing");
    }
    Ok(row("wallet_file", "plain_roundtrip", "already_exists"))
}

fn wallet_safety() -> Result<String, String> {
    let mut view = crate::wallet_safety::SafetyView::default();
    crate::wallet_safety::apply(
        crate::wallet_safety::SafetyAction::AddEnvelope {
            name: "rent".into(),
            limit: Some(Amount::from_bits(1_000)),
        },
        &mut view,
    )
    .map_err(|_| "wallet_safety accept_envelope".to_string())?;
    view.send_envelope = Some("rent".into());
    let under = crate::wallet_safety::review_notes(&view, &payable(), Amount::from_bits(100), false);
    let over = crate::wallet_safety::review_notes(&view, &payable(), Amount::from_bits(1_001), false);
    let under_over = under.warnings.iter().any(|w| w.contains("over"));
    let over_over = over.warnings.iter().any(|w| w.contains("over"));
    if under_over || !over_over {
        return fail("wallet_safety", "limit");
    }
    if crate::wallet_safety::apply(
        crate::wallet_safety::SafetyAction::AddContact {
            name: "Ada".into(),
            address: payable(),
        },
        &mut view,
    )
    .is_err()
    {
        return fail("wallet_safety", "accept_contact");
    }
    if crate::wallet_safety::apply(
        crate::wallet_safety::SafetyAction::AddContact {
            name: "Ada".into(),
            address: "not-an-address".into(),
        },
        &mut view,
    )
    .is_ok()
    {
        return fail("wallet_safety", "refuse_address");
    }
    Ok(row("wallet_safety", "under_limit", "over_limit"))
}

fn slug(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars().take(40) {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
