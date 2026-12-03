//
// ==================================================================================================
// ==================================================================================================
// ===============================================++++===============================================
// ========================================++**************++========================================
// =================================++****************************++=================================
// ==============================+***********++++++++++++++***********+==============================
// ==============================+*****+++++*++++++++++++++*+++++*****+==============================
// ==============================+****++++*@@%*++++++++++*%@@*++++****+==============================
// ==============================+****+++++*@@%*++++++++*%@@*+++++****+==============================
// ==============================++++++***%@@@@@@@@@@@@@@@@@@@***++++++==============================
// ==============================++++++*******%@@#****#@@%*******++++++==============================
// ==============================++++++*****%@@@@@@@@@@@@@@%*****++++++==============================
// ===============================++++++********%@@##@@%*********+++++===============================
// ================================++++++********%@@@@%*********+++++================================
// =================================++++++********%@@%********++++++=================================
// ==================================++++++++******%%******++++++++==================================
// ====================================+++++++++********+++++++++====================================
// =======================================++++++++++++++++++++=======================================
// ==========================================++++++++++++++==========================================
// ===============================================++++===============================================
// ==================================================================================================
// ==================================================================================================
//
//                                SPDX-License-Identifier: Apache-2.0
//

mod cancellable_cmds;
mod merchant_cli;

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::audit_bench::{run_adversarial_attack_suite, run_tps_benchmark};
use xcr_cli::{
    ReleaseDetails, cli_add_subscription, cli_best_price_swap, cli_bind_restricted_key,
    cli_build_btc_p2wsh_swap_address, cli_build_inheritance_script, cli_burn_with_receipt,
    cli_cancel_order, cli_cancel_subscription, cli_check_cancel, cli_check_cash, cli_check_issue,
    cli_claim_bearer_voucher, cli_cold_broadcast, cli_cold_prepare, cli_cold_sign_offline,
    cli_combine_shamir_backup, cli_converting_payment, cli_create_bearer_voucher,
    cli_create_group_pledge, cli_create_invoice_qr, cli_create_poll, cli_decode_bolt11,
    cli_decrypt_wallet_file, cli_drop_claim, cli_drop_create, cli_encrypt_wallet_file,
    cli_execute_bundle, cli_export_backup_words, cli_export_century_backup,
    cli_export_pocket_identity, cli_export_signed_raw_lane_hex, cli_export_watch_pubkey_hex,
    cli_finalize_group_pledge, cli_free_transfer, cli_generate_bolt11_swap_invoice,
    cli_generate_htlc_secret, cli_get_balance, cli_get_pools_and_prices, cli_get_telemetry,
    cli_held_payment_claim, cli_held_payment_create, cli_htlc_claim, cli_htlc_list, cli_htlc_lock,
    cli_htlc_refund, cli_init_wallet, cli_inspect_query, cli_issue_deed, cli_issue_endorsement,
    cli_issue_limited_key, cli_issue_token, cli_join_group_pledge, cli_list_deeds_and_endorsements,
    cli_list_polls, cli_list_subscriptions, cli_list_swap_offers, cli_list_tokens,
    cli_local_currency_pay, cli_lock_script_vault, cli_lock_xcr_to_bolt11, cli_multisig_combine,
    cli_multisig_create, cli_multisig_sign, cli_order_book, cli_parallel_lane_pay,
    cli_paychan_close, cli_paychan_list, cli_paychan_open, cli_paychan_tick_offline,
    cli_place_order, cli_poll_delegate, cli_poll_vote, cli_pool_liquidity, cli_post_swap_offer,
    cli_presigned_broadcast, cli_presigned_prepare, cli_presigned_sign_offline,
    cli_read_activity_history, cli_recover_from_century_backup, cli_recover_from_words,
    cli_register_handle, cli_release_keygen, cli_release_sign_manifest, cli_resolve_onchain_handle,
    cli_restricted_key_poll_vote, cli_revoke_endorsement, cli_run_due_subscriptions,
    cli_scan_and_claim_stealth_v2, cli_send_bulletproof_payment_with_memo, cli_send_multi_payout,
    cli_send_token, cli_session_revoke, cli_session_spend, cli_set_deposit_filter,
    cli_shutdown_daemon, cli_spend_inheritance_vault, cli_split_bill_invoices,
    cli_split_shamir_backup, cli_stealth_address, cli_submit_price_report, cli_supply_check,
    cli_token_fee_transfer, cli_transfer_deed, cli_transfer_handle, cli_unlock_mainnet_genesis,
    cli_verify_light_balance, set_cli_wallet_password,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_sdk::{LocalHandleBook, parse_decimal_xcr, resolve_remote_handle};
use xcr_types::Amount;

/// Everything `main` parses from the command line, handed to each command.
#[derive(Clone)]
struct CliOpts {
    cmd: String,
    node_addr: SocketAddr,
    node_list: Vec<SocketAddr>,
    use_testnet: bool,
    wallet_path: PathBuf,
    bundle_path: PathBuf,
    amount_override: Option<Amount>,
    chips: u64,
    recipient: String,
    memo: String,
    viewing_key: String,
    invoice_id: String,
    voucher_uri: String,
    words_phrase: String,
    handle_arg: String,
    password_arg: Option<String>,
    query_arg: String,
    challenge_arg: String,
    address_arg: String,
    out_path: Option<PathBuf>,
    new_wallet_path: Option<PathBuf>,
    tax_year: Option<i64>,
    threshold: u8,
    total_shares: u8,
    shares_list: String,
    pubkey_hex: String,
    unsigned_uri: String,
    signed_uri: String,
    batch_spec: String,
    split_ways: u64,
    sub_label: String,
    sub_interval: u64,
    sub_id: u64,
    multisig_policy_uri: String,
    multisig_members_csv: String,
    multisig_signatures_csv: String,
    hashlock_hex: String,
    preimage_hex: String,
    contract_id_hex: String,
    timelock_secs: u64,
    check_uri: String,
    counter_asset: String,
    counter_amount: String,
    script_uri: String,
    limited_key_uri: String,
    sponsor_wallet: Option<PathBuf>,
    asset_ticker: String,
    asset_supply: u64,
    is_heir_role: bool,
    dex_sell: bool,
    dex_ioc: bool,
    price_bits: u64,
    fee_token_units: u64,
    out_asset_hex: String,
    min_out_units: u64,
    lane_id: u32,
    collection_name: String,
    schema_name: String,
    param_key: String,
    param_value: u64,
    vote_choice: String,
    strict_shield: bool,
    allowlist_csv: String,
    proof_arg: String,
    feed_id: String,
    fiat_cents: u64,
    role_arg: String,
    owner_arg: String,
    use_guardian: bool,
    inactivity_epochs: u64,
    grace_epochs: u64,
    deeds_recipient_index: u8,
    legacy_recipients: Vec<String>,
    genesis_headers_hex: String,
    genesis_headers_file: Option<PathBuf>,
    executor_key_uri: String,
    manifest_path: Option<PathBuf>,
    target_arg: String,
    protocol_version_arg: u16,
    required_by_epoch_arg: Option<u64>,
    admin_cookie_path: Option<PathBuf>,
    now_unix: u64,
}

/// The network a run is for: `--testnet`, `--devnet` or `--mainnet`, mainnet when none is given.
fn network_from_args(args: &[String]) -> Result<xcr_consensus::NetworkProfile, String> {
    use xcr_consensus::NetworkProfile;
    let mut found = None;
    for a in args {
        let n = match a.as_str() {
            "--testnet" => NetworkProfile::TestnetBeta,
            "--devnet" => NetworkProfile::LocalDevnet,
            "--mainnet" => NetworkProfile::Mainnet,
            _ => continue,
        };
        if found.is_some_and(|f| f != n) {
            return Err("choose one of --testnet, --devnet and --mainnet".to_owned());
        }
        found = Some(n);
    }
    Ok(found.unwrap_or(NetworkProfile::Mainnet))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        process::exit(2);
    };
    if matches!(cmd, "--version" | "-V" | "version") {
        println!("xcr-cli {}", xcr_types::FULL_VERSION);
        return;
    }
    // One network per run, chosen before anything opens a wallet: it decides which of the
    // wallet's keys every command uses.
    match network_from_args(&args) {
        Ok(n) => xcr_cli::set_cli_network(n),
        Err(e) => {
            eprintln!("{e}");
            process::exit(2);
        }
    }
    // Proof of reserves, receipts and refunds read their own options (`merchant_cli.rs`).
    if let Some(code) = merchant_cli::main_command(&args) {
        process::exit(code);
    }
    if matches!(cmd, "release-verify" | "node-release-verify") {
        process::exit(run_release_verify_cli(cmd, &args[1..]));
    }

    let mut node_addr: SocketAddr = "127.0.0.1:9400".parse().unwrap();
    let mut node_list: Vec<SocketAddr> = Vec::new();
    let mut use_testnet = false;
    let mut node_given = false;
    let mut wallet_path = PathBuf::from("./credit.wallet");
    let mut bundle_path = PathBuf::from("./cold_tx.bundle");
    let mut amount_override: Option<Amount> = None;
    let mut chips: u64 = 100;
    let mut recipient = String::from("merchant-default");
    let mut memo = String::new();
    let mut viewing_key = String::new();
    let mut invoice_id = String::new();
    let mut voucher_uri = String::new();
    let mut words_phrase = String::new();
    let mut handle_arg = String::new();
    let mut password_arg: Option<String> = None;
    let mut query_arg = String::new();
    let mut challenge_arg = String::new();
    let mut address_arg = String::new();
    let mut out_path: Option<PathBuf> = None;
    let mut new_wallet_path: Option<PathBuf> = None;
    let mut tax_year: Option<i64> = None;
    let mut threshold: u8 = 2;
    let mut total_shares: u8 = 3;
    let mut shares_list = String::new();
    let mut pubkey_hex = String::new();
    let mut unsigned_uri = String::new();
    let mut signed_uri = String::new();
    let mut batch_spec = String::new();
    let mut split_ways: u64 = 2;
    let mut sub_label = String::from("Subscription");
    let mut sub_interval: u64 = 2_592_000;
    let mut sub_id: u64 = 1;
    let mut bench_txs: usize = 300;
    let mut bench_streams: usize = 24;
    let mut multisig_policy_uri = String::new();
    let mut multisig_members_csv = String::new();
    let mut multisig_signatures_csv = String::new();
    let mut hashlock_hex = String::new();
    let mut preimage_hex = String::new();
    let mut contract_id_hex = String::new();
    let mut timelock_secs: u64 = 3_600;
    let mut check_uri = String::new();
    let mut counter_asset = String::from("BTC-LN");
    let mut counter_amount = String::from("0.00100000");
    let mut script_uri = String::new();
    let mut limited_key_uri = String::new();
    let mut sponsor_wallet: Option<PathBuf> = None;
    let mut asset_ticker = String::from("VIP2027");
    let mut asset_supply: u64 = 1_000;
    let mut is_heir_role = false;
    let mut dex_sell = true;
    let mut dex_ioc = false;
    let mut price_bits: u64 = 10_000;
    let mut fee_token_units: u64 = 1;
    let mut out_asset_hex = String::new();
    let mut min_out_units: u64 = 1;
    let mut lane_id: u32 = 1;
    let mut collection_name = String::from("CREDITS-GENESIS");
    let mut schema_name = String::from("ISO-AUDIT-V1");
    let mut param_key = String::from("min_relay_fee_bits");
    let mut param_value: u64 = 500;
    let mut vote_choice = String::from("yes");
    let mut strict_shield = false;
    let mut allowlist_csv = String::new();
    let mut proof_arg = String::new();
    let mut feed_id = String::from("USD/XCR");
    let mut fiat_cents: u64 = 500;
    let mut role_arg = String::from("gov");
    let mut owner_arg = String::new();
    let mut use_guardian = false;
    let mut inactivity_epochs: u64 = xcr_sdk::DEFAULT_LEGACY_INACTIVITY_EPOCHS;
    let mut grace_epochs: u64 = xcr_sdk::DEFAULT_LEGACY_GRACE_EPOCHS;
    let mut deeds_recipient_index: u8 = 0;
    let mut legacy_recipients: Vec<String> = Vec::new();
    let mut genesis_headers_hex = String::new();
    let mut genesis_headers_file: Option<PathBuf> = None;
    let mut executor_key_uri = String::new();
    let mut manifest_path: Option<PathBuf> = None;
    let mut target_arg = String::new();
    let mut protocol_version_arg: u16 = 0;
    let mut required_by_epoch_arg: Option<u64> = None;
    let mut admin_cookie_path: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--testnet" => {
                use_testnet = true;
                node_addr = xcr_consensus::TESTNET_SEED_NODES[0].parse().unwrap();
                i += 1;
            }
            // The network itself was read before this loop (`network_from_args`).
            "--devnet" | "--mainnet" => {
                use_testnet = false;
                i += 1;
            }
            "--node" if i + 1 < args.len() => {
                node_given = true;
                node_addr = args[i + 1].parse().unwrap_or_else(|e| {
                    eprintln!("invalid --node socket address: {e}");
                    process::exit(2);
                });
                i += 2;
            }
            "--nodes" if i + 1 < args.len() => {
                for item in args[i + 1]
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let parsed: SocketAddr = item.parse().unwrap_or_else(|e| {
                        eprintln!("invalid address '{item}' in --nodes: {e}");
                        process::exit(2);
                    });
                    node_list.push(parsed);
                }
                i += 2;
            }
            "--wallet" if i + 1 < args.len() => {
                wallet_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--bundle" if i + 1 < args.len() => {
                bundle_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--amount" if i + 1 < args.len() => {
                amount_override = Some(parse_decimal_xcr(&args[i + 1]).unwrap_or_else(|| {
                    eprintln!("invalid decimal XCR --amount '{}'", args[i + 1]);
                    process::exit(2);
                }));
                i += 2;
            }
            "--chips" if i + 1 < args.len() => {
                chips = args[i + 1].parse().unwrap_or_else(|e| {
                    eprintln!("invalid --chips integer: {e}");
                    process::exit(2);
                });
                i += 2;
            }
            "--to" if i + 1 < args.len() => {
                recipient = args[i + 1].clone();
                legacy_recipients.push(args[i + 1].clone());
                i += 2;
            }
            "--memo" if i + 1 < args.len() => {
                memo = args[i + 1].clone();
                i += 2;
            }
            "--viewing-key" if i + 1 < args.len() => {
                viewing_key = args[i + 1].clone();
                i += 2;
            }
            "--invoice" if i + 1 < args.len() => {
                invoice_id = args[i + 1].clone();
                i += 2;
            }
            "--voucher" if i + 1 < args.len() => {
                voucher_uri = args[i + 1].clone();
                i += 2;
            }
            "--words" if i + 1 < args.len() => {
                words_phrase = args[i + 1].clone();
                i += 2;
            }
            "--handle" if i + 1 < args.len() => {
                handle_arg = args[i + 1].clone();
                i += 2;
            }
            "--password" if i + 1 < args.len() => {
                password_arg = Some(args[i + 1].clone());
                set_cli_wallet_password(Some(args[i + 1].clone()));
                i += 2;
            }
            "--challenge" if i + 1 < args.len() => {
                challenge_arg = args[i + 1].clone();
                i += 2;
            }
            "--address" if i + 1 < args.len() => {
                address_arg = args[i + 1].clone();
                i += 2;
            }
            "--new-wallet" if i + 1 < args.len() => {
                new_wallet_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--year" if i + 1 < args.len() => {
                match args[i + 1].parse::<i64>() {
                    Ok(y) => tax_year = Some(y),
                    Err(_) => fail("--year takes a year such as 2027"),
                }
                i += 2;
            }
            "--query" if i + 1 < args.len() => {
                query_arg = args[i + 1].clone();
                i += 2;
            }
            "--threshold" if i + 1 < args.len() => {
                threshold = args[i + 1].parse().unwrap_or(2);
                i += 2;
            }
            "--shares" if i + 1 < args.len() => {
                total_shares = args[i + 1].parse().unwrap_or(3);
                i += 2;
            }
            "--shares-list" if i + 1 < args.len() => {
                shares_list = args[i + 1].clone();
                i += 2;
            }
            "--pubkey" if i + 1 < args.len() => {
                pubkey_hex = args[i + 1].clone();
                i += 2;
            }
            "--unsigned" if i + 1 < args.len() => {
                unsigned_uri = args[i + 1].clone();
                i += 2;
            }
            "--signed" if i + 1 < args.len() => {
                signed_uri = args[i + 1].clone();
                i += 2;
            }
            "--batch" if i + 1 < args.len() => {
                batch_spec = args[i + 1].clone();
                i += 2;
            }
            "--ways" if i + 1 < args.len() => {
                split_ways = args[i + 1].parse().unwrap_or(2);
                i += 2;
            }
            "--label" if i + 1 < args.len() => {
                sub_label = args[i + 1].clone();
                i += 2;
            }
            "--interval-secs" if i + 1 < args.len() => {
                sub_interval = args[i + 1].parse().unwrap_or(2_592_000);
                i += 2;
            }
            "--id" if i + 1 < args.len() => {
                sub_id = args[i + 1].parse().unwrap_or(1);
                i += 2;
            }
            "--txs" if i + 1 < args.len() => {
                bench_txs = args[i + 1].parse().unwrap_or(300);
                i += 2;
            }
            "--streams" if i + 1 < args.len() => {
                bench_streams = args[i + 1].parse().unwrap_or(24);
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                multisig_policy_uri = args[i + 1].clone();
                i += 2;
            }
            "--members" if i + 1 < args.len() => {
                multisig_members_csv = args[i + 1].clone();
                i += 2;
            }
            "--signatures" if i + 1 < args.len() => {
                multisig_signatures_csv = args[i + 1].clone();
                i += 2;
            }
            "--hashlock" | "--beacon" if i + 1 < args.len() => {
                hashlock_hex = args[i + 1].clone();
                i += 2;
            }
            "--preimage" if i + 1 < args.len() => {
                preimage_hex = args[i + 1].clone();
                i += 2;
            }
            "--escrow-id" | "--channel-id" if i + 1 < args.len() => {
                contract_id_hex = args[i + 1].clone();
                i += 2;
            }
            "--vault-id" | "--asset-id" | "--group-pledge-id" | "--order-id" | "--deed-id"
            | "--endorsement-id" | "--poll-id" | "--claim-id" | "--note-id" | "--send-id"
                if i + 1 < args.len() =>
            {
                contract_id_hex = args[i + 1].clone();
                i += 2;
            }
            "--script" if i + 1 < args.len() => {
                script_uri = args[i + 1].clone();
                i += 2;
            }
            "--session-key" if i + 1 < args.len() => {
                limited_key_uri = args[i + 1].clone();
                i += 2;
            }
            "--sponsor-wallet" if i + 1 < args.len() => {
                sponsor_wallet = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--ticker" if i + 1 < args.len() => {
                asset_ticker = args[i + 1].clone();
                i += 2;
            }
            "--supply" | "--units" if i + 1 < args.len() => {
                asset_supply = args[i + 1].parse().unwrap_or(1_000);
                i += 2;
            }
            "--heir" => {
                is_heir_role = true;
                i += 1;
            }
            "--window" if i + 1 < args.len() => {
                timelock_secs =
                    xcr_cli::cancellable::parse_window(&args[i + 1]).unwrap_or_else(|| {
                        eprintln!("invalid --window '{}' (try 10m, 1h or 24h)", args[i + 1]);
                        process::exit(2);
                    });
                i += 2;
            }
            "--timelock-secs" if i + 1 < args.len() => {
                timelock_secs = args[i + 1].parse().unwrap_or(3_600);
                i += 2;
            }
            "--check" if i + 1 < args.len() => {
                check_uri = args[i + 1].clone();
                i += 2;
            }
            "--asset" if i + 1 < args.len() => {
                counter_asset = args[i + 1].clone();
                i += 2;
            }
            "--counter-amount" if i + 1 < args.len() => {
                counter_amount = args[i + 1].clone();
                i += 2;
            }
            "--sell" => {
                dex_sell = true;
                i += 1;
            }
            "--buy" => {
                dex_sell = false;
                i += 1;
            }
            "--ioc" => {
                dex_ioc = true;
                i += 1;
            }
            "--price-bits" if i + 1 < args.len() => {
                price_bits = args[i + 1].parse().unwrap_or(10_000);
                i += 2;
            }
            "--fee-token-units" if i + 1 < args.len() => {
                fee_token_units = args[i + 1].parse().unwrap_or(1);
                i += 2;
            }
            "--out-asset" if i + 1 < args.len() => {
                out_asset_hex = args[i + 1].clone();
                i += 2;
            }
            "--min-units" if i + 1 < args.len() => {
                min_out_units = args[i + 1].parse().unwrap_or(1);
                i += 2;
            }
            "--lane" if i + 1 < args.len() => {
                lane_id = args[i + 1].parse().unwrap_or(1);
                i += 2;
            }
            "--collection" if i + 1 < args.len() => {
                collection_name = args[i + 1].clone();
                i += 2;
            }
            "--schema" if i + 1 < args.len() => {
                schema_name = args[i + 1].clone();
                i += 2;
            }
            "--param" if i + 1 < args.len() => {
                param_key = args[i + 1].clone();
                i += 2;
            }
            "--value" if i + 1 < args.len() => {
                param_value = args[i + 1].parse().unwrap_or(500);
                i += 2;
            }
            "--choice" if i + 1 < args.len() => {
                vote_choice = args[i + 1].clone();
                i += 2;
            }
            "--strict" => {
                strict_shield = true;
                i += 1;
            }
            "--allowlist" if i + 1 < args.len() => {
                allowlist_csv = args[i + 1].clone();
                i += 2;
            }
            "--proof" if i + 1 < args.len() => {
                proof_arg = args[i + 1].clone();
                i += 2;
            }
            "--feed" if i + 1 < args.len() => {
                feed_id = args[i + 1].clone();
                i += 2;
            }
            "--cents" if i + 1 < args.len() => {
                fiat_cents = args[i + 1].parse().unwrap_or(500);
                i += 2;
            }
            "--role" if i + 1 < args.len() => {
                role_arg = args[i + 1].clone();
                i += 2;
            }
            "--owner" if i + 1 < args.len() => {
                owner_arg = args[i + 1].clone();
                i += 2;
            }
            "--guardian" => {
                use_guardian = true;
                i += 1;
            }
            "--inactivity-days" if i + 1 < args.len() => {
                let days: u64 = args[i + 1].parse().unwrap_or(365);
                inactivity_epochs = days.saturating_mul(1_440);
                i += 2;
            }
            "--inactivity-epochs" if i + 1 < args.len() => {
                inactivity_epochs = args[i + 1]
                    .parse()
                    .unwrap_or(xcr_sdk::DEFAULT_LEGACY_INACTIVITY_EPOCHS);
                i += 2;
            }
            "--grace-days" if i + 1 < args.len() => {
                let days: u64 = args[i + 1].parse().unwrap_or(30);
                grace_epochs = days.saturating_mul(1_440);
                i += 2;
            }
            "--grace-epochs" if i + 1 < args.len() => {
                grace_epochs = args[i + 1]
                    .parse()
                    .unwrap_or(xcr_sdk::DEFAULT_LEGACY_GRACE_EPOCHS);
                i += 2;
            }
            "--deeds-index" if i + 1 < args.len() => {
                deeds_recipient_index = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--headers" if i + 1 < args.len() => {
                genesis_headers_hex = args[i + 1].clone();
                i += 2;
            }
            "--headers-file" if i + 1 < args.len() => {
                genesis_headers_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            flag @ ("--parent-header" | "--child-header") => {
                eprintln!(
                    "{flag} was removed: two Bitcoin headers no longer unlock Mainnet. Pass the whole header chain from the block after the pinned checkpoint with --headers or --headers-file."
                );
                process::exit(2);
            }
            "--executor-key" if i + 1 < args.len() => {
                executor_key_uri = args[i + 1].clone();
                i += 2;
            }
            "--manifest" if i + 1 < args.len() => {
                manifest_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--target" if i + 1 < args.len() => {
                target_arg = args[i + 1].clone();
                i += 2;
            }
            "--protocol-version" if i + 1 < args.len() => {
                protocol_version_arg = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--required-by-epoch" if i + 1 < args.len() => {
                required_by_epoch_arg = args[i + 1].parse().ok();
                i += 2;
            }
            "--admin-cookie" if i + 1 < args.len() => {
                admin_cookie_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("unknown option: {other}");
                print_usage();
                process::exit(2);
            }
        }
    }

    // On a public network without --node, the wallet uses its own list of nodes, saved beside
    // the wallet file: the built-in seeds only introduce it to others (`xcr_net::PeerBook`).
    if !node_given && (use_testnet || args.iter().any(|a| a == "--mainnet")) {
        node_addr = xcr_cli::cli_wallet_node(&wallet_path);
    }

    if node_list.is_empty() {
        if use_testnet {
            node_list = xcr_consensus::TESTNET_SEED_NODES
                .iter()
                .map(|s| s.parse().unwrap())
                .collect();
        } else {
            node_list.push(node_addr);
        }
    }

    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let opts = CliOpts {
        cmd: cmd.to_owned(),
        node_addr,
        node_list: node_list.clone(),
        use_testnet,
        wallet_path: wallet_path.clone(),
        bundle_path: bundle_path.clone(),
        amount_override,
        chips,
        recipient: recipient.clone(),
        memo: memo.clone(),
        viewing_key: viewing_key.clone(),
        invoice_id: invoice_id.clone(),
        voucher_uri: voucher_uri.clone(),
        words_phrase: words_phrase.clone(),
        handle_arg: handle_arg.clone(),
        password_arg: password_arg.clone(),
        query_arg: query_arg.clone(),
        challenge_arg: challenge_arg.clone(),
        address_arg: address_arg.clone(),
        out_path: out_path.clone(),
        new_wallet_path: new_wallet_path.clone(),
        tax_year,
        threshold,
        total_shares,
        shares_list: shares_list.clone(),
        pubkey_hex: pubkey_hex.clone(),
        unsigned_uri: unsigned_uri.clone(),
        signed_uri: signed_uri.clone(),
        batch_spec: batch_spec.clone(),
        split_ways,
        sub_label: sub_label.clone(),
        sub_interval,
        sub_id,
        multisig_policy_uri: multisig_policy_uri.clone(),
        multisig_members_csv: multisig_members_csv.clone(),
        multisig_signatures_csv: multisig_signatures_csv.clone(),
        hashlock_hex: hashlock_hex.clone(),
        preimage_hex: preimage_hex.clone(),
        contract_id_hex: contract_id_hex.clone(),
        timelock_secs,
        check_uri: check_uri.clone(),
        counter_asset: counter_asset.clone(),
        counter_amount: counter_amount.clone(),
        script_uri: script_uri.clone(),
        limited_key_uri: limited_key_uri.clone(),
        sponsor_wallet: sponsor_wallet.clone(),
        asset_ticker: asset_ticker.clone(),
        asset_supply,
        is_heir_role,
        dex_sell,
        dex_ioc,
        price_bits,
        fee_token_units,
        out_asset_hex: out_asset_hex.clone(),
        min_out_units,
        lane_id,
        collection_name: collection_name.clone(),
        schema_name: schema_name.clone(),
        param_key: param_key.clone(),
        param_value,
        vote_choice: vote_choice.clone(),
        strict_shield,
        allowlist_csv: allowlist_csv.clone(),
        proof_arg: proof_arg.clone(),
        feed_id: feed_id.clone(),
        fiat_cents,
        role_arg: role_arg.clone(),
        owner_arg: owner_arg.clone(),
        use_guardian,
        inactivity_epochs,
        grace_epochs,
        deeds_recipient_index,
        legacy_recipients: legacy_recipients.clone(),
        genesis_headers_hex: genesis_headers_hex.clone(),
        genesis_headers_file: genesis_headers_file.clone(),
        executor_key_uri: executor_key_uri.clone(),
        manifest_path: manifest_path.clone(),
        target_arg: target_arg.clone(),
        protocol_version_arg,
        required_by_epoch_arg,
        admin_cookie_path: admin_cookie_path.clone(),
        now_unix,
    };
    xcr_sdk::set_explicit_admin_cookie_path(admin_cookie_path);
    // On Mainnet, refuse spending/signing with pre-rotation clock-seeded wallets (`!is_current_seed`),
    // while still permitting inspection, backup, and `move-wallet` migration.
    if xcr_cli::cli_network() == xcr_consensus::NetworkProfile::Mainnet
        && wallet_path.exists()
        && !matches!(
            cmd,
            "check-seed"
                | "move-wallet"
                | "backup"
                | "century-backup"
                | "split-backup"
                | "encrypt-wallet"
                | "decrypt-wallet"
                | "init-wallet"
                | "recover"
                | "century-recover"
                | "combine-backup"
                | "status"
                | "inspect"
                | "resolve"
                | "bench"
                | "attack-audit"
                | "shutdown"
                | "verify-address-proof"
                | "cold-prepare"
                | "cold-broadcast"
                | "presigned-broadcast"
                | "pool-audit"
                | "unlock-genesis"
                | "unlock-genesis-headers"
                | "legacy-begin-claim"
                | "legacy-finalize"
                | "legacy-sweep-pool"
                | "node-release-seed"
                | "node-update-status"
        )
        && let Ok(chk) = xcr_cli::cli_check_seed(&wallet_path)
        && (!chk.current || chk.file_leaks_seed)
    {
        fail(&format!(
            "{} was created by an earlier build whose seed or salt may be unsafe on Mainnet; migrate first with `xcr-cli move-wallet --wallet {} --new-wallet <NEW_PATH>`",
            wallet_path.display(),
            wallet_path.display()
        ));
    }
    match cmd {
        "status" => cmd_status(&opts),
        "init-wallet" => cmd_init_wallet(&opts),
        "split-backup" => cmd_split_backup(&opts),
        "combine-backup" => cmd_combine_backup(&opts),
        "export-pubkey" => cmd_export_pubkey(&opts),
        "cold-prepare" => cmd_cold_prepare(&opts),
        "cold-sign" => cmd_cold_sign(&opts),
        "cold-broadcast" => cmd_cold_broadcast(&opts),
        "pay-multi" => cmd_pay_multi(&opts),
        "split-bill" => cmd_split_bill(&opts),
        "sub-add" => cmd_sub_add(&opts),
        "sub-list" => cmd_sub_list(&opts),
        "sub-cancel" => cmd_sub_cancel(&opts),
        "sub-run" => cmd_sub_run(&opts),
        "encrypt-wallet" => cmd_encrypt_wallet(&opts),
        "decrypt-wallet" => cmd_decrypt_wallet(&opts),
        "check-seed" => cmd_check_seed(&opts),
        "move-wallet" => cmd_move_wallet(&opts),
        "prove-address" => cmd_prove_address(&opts),
        "verify-address-proof" => cmd_verify_address_proof(&opts),
        "tax-export" => cmd_tax_export(&opts),
        "history" => cmd_history(&opts),
        "inspect" => cmd_inspect(&opts),
        "watch" => cmd_watch(&opts),
        // Quantum-safe shielded pool (docs/QUANTUM_READINESS.md item 14).
        "pool-keys" => cmd_pool_keys(&opts),
        "pool-balance" | "pool-audit" => cmd_pool_balance(&opts),
        "pool-shield" | "pool-send" | "pool-unshield" => cmd_pool_shield(&opts),
        "balance" => cmd_balance(&opts),
        "pay" => cmd_pay(&opts),
        "invoice" => cmd_invoice(&opts),
        "voucher-create" => cmd_voucher_create(&opts),
        "voucher-claim" => cmd_voucher_claim(&opts),
        "backup" => cmd_backup(&opts),
        "century-backup" => cmd_century_backup(&opts),
        "recover" => cmd_recover(&opts),
        "century-recover" => cmd_century_recover(&opts),
        "alias-set" => cmd_alias_set(&opts),
        "resolve" => cmd_resolve(&opts),
        "light-verify" => cmd_light_verify(&opts),
        "shutdown" => cmd_shutdown(&opts),
        "bench" => {
            if let Err(e) = run_tps_benchmark(&node_list, bench_txs, bench_streams) {
                fail(&format!("bench failed: {e}"));
            }
        }
        "attack-audit" => match run_adversarial_attack_suite(&node_list) {
            Ok(true) => {}
            Ok(false) => process::exit(1),
            Err(e) => fail(&format!("attack-audit failed: {e}")),
        },
        "stealth-address" => cmd_stealth_address(&opts),
        "scan" | "claim-stealth" => cmd_scan(&opts),
        "multisig-create" => cmd_multisig_create(&opts),
        "multisig-sign" => {
            match cli_multisig_sign(&wallet_path, &multisig_policy_uri, &unsigned_uri) {
                Ok(share_uri) => println!("Member signature (send to the combiner): {share_uri}"),
                Err(e) => fail(&format!("multisig-sign failed: {e}")),
            }
        }
        "multisig-combine" => cmd_multisig_combine(&opts),
        "htlc-secret" => cmd_htlc_secret(&opts),
        "htlc-lock" => cmd_htlc_lock(&opts),
        "htlc-claim" => cmd_htlc_claim(&opts),
        "htlc-refund" => cmd_htlc_refund(&opts),
        "htlc-list" => cmd_htlc_list(&opts),
        "channel-open" => cmd_channel_open(&opts),
        "channel-tick" => {
            match cli_paychan_tick_offline(&wallet_path, &contract_id_hex, resolved_amount()) {
                Ok(uri) => println!("Off-Chain Streaming Voucher: {uri}"),
                Err(e) => fail(&format!("channel-tick failed: {e}")),
            }
        }
        "channel-close" => cmd_channel_close(&opts),
        "channel-list" => cmd_channel_list(&opts),
        "check-issue" => cmd_check_issue(&opts),
        "check-cash" => cmd_check_cash(&opts),
        "check-cancel" => cmd_check_cancel(&opts),
        "offer-post" => cmd_offer_post(&opts),
        "offer-list" => cmd_offer_list(&opts),
        "script-inheritance" => cmd_script_inheritance(&opts),
        "script-lock" => cmd_script_lock(&opts),
        "script-spend" => cmd_script_spend(&opts),
        "limited-key-issue" => cmd_limited_key_issue(&opts),
        "limited-key-pay" => cmd_limited_key_pay(&opts),
        "limited-key-revoke" => cmd_limited_key_revoke(&opts),
        "token-issue" => cmd_token_issue(&opts),
        "token-send" => cmd_token_send(&opts),
        "token-list" => cmd_token_list(&opts),
        "group-pledge-create" => cmd_group_pledge_create(&opts),
        "group-pledge-join" => cmd_group_pledge_join(&opts),
        "group-pledge-finalize" => cmd_group_pledge_finalize(&opts),
        "supply-check" => cmd_supply_check(&opts),
        "order-place" => cmd_order_place(&opts),
        "order-cancel" => cmd_order_cancel(&opts),
        "order-book" => cmd_order_book(&opts),
        "pay-converting" => cmd_pay_converting(&opts),
        "token-send-fee-in-token" => cmd_token_send_fee_in_token(&opts),
        "handle-register" => cmd_handle_register(&opts),
        "handle-transfer" => cmd_handle_transfer(&opts),
        "handle-resolve" => cmd_handle_resolve(&opts),
        "lane-pay" => cmd_lane_pay(&opts),
        "bundle" => cmd_bundle(&opts),
        "deed-issue" => cmd_deed_issue(&opts),
        "deed-send" => cmd_deed_send(&opts),
        "endorse" => cmd_endorse(&opts),
        "endorse-revoke" => cmd_endorse_revoke(&opts),
        "deed-list" => cmd_deed_list(&opts),
        "deed-show" => cmd_deed_show(&opts),
        "endorse-verify" => cmd_endorse_verify(&opts),
        "poll-create" => cmd_poll_create(&opts),
        "poll-delegate" => cmd_poll_delegate(&opts),
        "poll-vote" => cmd_poll_vote(&opts),
        "poll-list" => cmd_poll_list(&opts),
        "deposit-filter" => cmd_deposit_filter(&opts),
        "deposit-filter-show" => cmd_deposit_filter_show(&opts),
        "deposit-filter-clear" => cmd_deposit_filter_clear(&opts),
        "ln-gen-invoice" => cmd_ln_gen_invoice(&opts),
        "ln-decode" => cmd_ln_decode(&opts),
        "ln-swap-lock" => cmd_ln_swap_lock(&opts),
        "btc-htlc-script" => cmd_btc_htlc_script(&opts),
        "raw-lane-hex" => cmd_raw_lane_hex(&opts),
        "unlock-genesis" => cmd_unlock_genesis(&opts),
        "pocket-id" => cmd_pocket_id(&opts),
        "release-keygen" => match cli_release_keygen(&wallet_path)
            .and_then(|_| xcr_cli::release_cli::cli_release_authority(&wallet_path))
        {
            Ok(authority) => {
                println!(
                    "Release Signing PubKey : {}",
                    authority.classical_pubkey_hex()
                );
                println!("Quantum-Safe Key       : {}", authority.authority_key_hex());
                println!(
                    "Pin the quantum-safe key as the release authority for a single signer, or give it to `release-policy --members` as this signer's member key."
                );
            }
            Err(e) => fail(&format!("release-keygen failed: {e}")),
        },
        "release-sign" => cmd_release_sign(&opts),
        "release-authority" => {
            let authority = xcr_sdk::ReleaseAuthority::official();
            println!(
                "Release Signing PubKey : {}",
                authority.classical_pubkey_hex()
            );
            println!("Quantum-Safe Key       : {}", authority.authority_key_hex());
        }
        "release-policy" => cmd_release_policy(&opts),
        "release-cosign" => cmd_release_cosign(&opts),
        "release-combine" => cmd_release_combine(&opts),
        "liquidity-add" | "liquidity-remove" => cmd_liquidity_add(&opts),
        "swap" => cmd_swap(&opts),
        "liquidity-list" | "price-list" => cmd_liquidity_list(&opts),
        "price-report" => cmd_price_report(&opts),
        "pay-local-currency" => cmd_pay_local_currency(&opts),
        "pay-free" => cmd_pay_free(&opts),
        "held-payment-create" => cmd_held_payment_create(&opts),
        "send-cancellable" => cancellable_cmds::cmd_send_cancellable(&opts),
        "cancel-send" => cancellable_cmds::cmd_cancel_send(&opts),
        "pending-sends" => cancellable_cmds::cmd_pending_sends(&opts),
        "held-payment-claim" => cmd_held_payment_claim(&opts),
        "drop-create" => cmd_drop_create(&opts),
        "drop-claim" => cmd_drop_claim(&opts),
        "burn-xcr" | "burn-token" => cmd_burn_xcr(&opts),
        "presigned-prepare" => cmd_presigned_prepare(&opts),
        "presigned-sign" => match cli_presigned_sign_offline(&wallet_path, &unsigned_uri) {
            Ok(sig_bundle) => println!("Signed pre-signed transfer: {sig_bundle}"),
            Err(e) => fail(&format!("presigned-sign failed: {e}")),
        },
        "presigned-broadcast" => cmd_presigned_broadcast(&opts),
        "restricted-key-bind" => cmd_restricted_key_bind(&opts),
        "restricted-key-poll-vote" => cmd_restricted_key_poll_vote(&opts),
        "vault-deposit" => cmd_vault_deposit(&opts),
        "vault-withdraw" => cmd_vault_withdraw(&opts),
        "vault-cancel" => cmd_vault_cancel(&opts),
        "vault-status" => cmd_vault_status(&opts),
        "legacy-set" => cmd_legacy_set(&opts),
        "legacy-clear" => cmd_legacy_clear(&opts),
        "legacy-ping" => cmd_legacy_ping(&opts),
        "legacy-begin-claim" => cmd_legacy_begin_claim(&opts),
        "legacy-cancel-claim" => cmd_legacy_cancel_claim(&opts),
        "legacy-finalize" => cmd_legacy_finalize(&opts),
        "legacy-status" => cmd_legacy_status(&opts),
        "legacy-export-executor-card" => cmd_legacy_export_executor_card(&opts),
        "legacy-sweep-pool" => cmd_legacy_sweep_pool(&opts),
        "legacy-scan" => cmd_legacy_scan(&opts),
        "unlock-genesis-headers" => cmd_unlock_genesis_headers(&opts),
        "node-release-sign" => cmd_node_release_sign(&opts),
        "node-release-seed" => cmd_node_release_seed(&opts),
        "node-update-status" => cmd_node_update_status(&opts),
        "agent-key" => cmd_agent_key(&opts),
        _ => {
            print_usage();
            process::exit(2);
        }
    }
}

/// `xcr-cli status`.
fn cmd_status(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_get_telemetry(node_addr) {
        Ok(NodeRpcResponse::NetworkTelemetry {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            validator_address,
            connected_peers,
            active_miners,
            peers_seen_24h,
        }) => {
            println!("Node              : {node_addr} ({validator_address})");
            println!("Epoch             : {}", epoch.0);
            println!(
                "Circulating Supply: {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%): {}", total_burned.format_symbolic());
            println!("Finalized Txs     : {finalized_tx_count}");
            println!("PoNC Miners       : {active_miners}");
            println!(
                "Peers             : {connected_peers} online now, {peers_seen_24h} seen in the last 24 h"
            );
            println!("WAL State Root    : {state_root}");
        }
        Ok(NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            state_root,
            validator_address,
        }) => {
            println!("Node              : {node_addr} ({validator_address})");
            println!("Epoch             : {}", epoch.0);
            println!(
                "Circulating Supply: {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%): {}", total_burned.format_symbolic());
            println!("Finalized Txs     : {finalized_tx_count}");
            println!("WAL State Root    : {state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("status RPC failed: {e}")),
    };
}

/// `xcr-cli init-wallet`.
fn cmd_init_wallet(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        password_arg,
        ..
    } = opts.clone();
    {
        let seed = xcr_sdk::new_master_seed();
        match cli_init_wallet(&wallet_path, seed, node_addr) {
            Ok((addr, NodeRpcResponse::PocketInfo { balance, nonce, .. })) => {
                println!("Initialized wallet : {}", wallet_path.display());
                println!("Pocket Address     : {addr}");
                println!("Balance            : {}", balance.format_symbolic());
                println!("Nonce              : {nonce}");
                if let Ok((_, card)) = cli_export_backup_words(&wallet_path) {
                    println!("\n24-Word Paper Recovery Sheet (store offline):");
                    print!("{card}");
                }
                if password_arg.is_some() || xcr_cli::active_cli_password().is_some() {
                    println!(
                        "\nEncrypted wallet on disk with XCRENC03 16-MiB memory-hard KDF (plaintext seed never written)."
                    );
                }
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("init-wallet failed: {e}")),
        }
    }
}

/// `xcr-cli split-backup`.
fn cmd_split_backup(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        threshold,
        total_shares,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.SHAMIR_ENT.V1", &[&os_ent]).0;
        match cli_split_shamir_backup(&wallet_path, threshold, total_shares, ent) {
            Ok(shares) => {
                for sh in shares {
                    println!("{}\n", sh.format_guardian_card());
                }
            }
            Err(e) => fail(&format!("split-backup failed: {e}")),
        }
    }
}

/// `xcr-cli combine-backup`.
fn cmd_combine_backup(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        shares_list,
        ..
    } = opts.clone();
    {
        let uris: Vec<&str> = shares_list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if uris.is_empty() {
            fail("pass `--shares-list \"xcrshare1_...,xcrshare1_...\"`");
        }
        match cli_combine_shamir_backup(&wallet_path, &uris) {
            Ok((pocket_addr, stealth_uri)) => {
                println!(
                    "Reconstructed wallet from {} Guardian Shares -> {}",
                    uris.len(),
                    wallet_path.display()
                );
                println!("Pocket Address : {pocket_addr}");
                println!("Stealth URI    : {stealth_uri}");
            }
            Err(e) => fail(&format!("combine-backup failed: {e}")),
        }
    }
}

/// `xcr-cli export-pubkey`.
fn cmd_export_pubkey(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_watch_pubkey_hex(&wallet_path) {
        Ok((addr, hex66)) => {
            println!("Pocket Address      : {addr}");
            println!("Watch-Only Pubkey   : {hex66}");
        }
        Err(e) => fail(&format!("export-pubkey failed: {e}")),
    };
}

/// `xcr-cli cold-prepare`.
fn cmd_cold_prepare(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        bundle_path,
        amount_override,
        chips,
        recipient,
        memo,
        pubkey_hex,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        if pubkey_hex.trim().is_empty() {
            fail("pass `--pubkey <66-HEX>` from `export-pubkey`");
        }
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.COLD_ENT.V1", &[&os_ent]).0;
        match cli_cold_prepare(
            &pubkey_hex,
            &recipient,
            resolved_amount(),
            Amount::from_bits(500),
            &memo,
            ent,
            &bundle_path,
            node_addr,
        ) {
            Ok((u_uri, qr)) => {
                println!(
                    "Saved public Bulletproof bundle : {}",
                    bundle_path.display()
                );
                println!("Unsigned Air-Gap Payload        : {u_uri}\n");
                println!("{qr}");
            }
            Err(e) => fail(&format!("cold-prepare failed: {e}")),
        }
    }
}

/// `xcr-cli cold-sign`.
fn cmd_cold_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        unsigned_uri,
        ..
    } = opts.clone();
    {
        if unsigned_uri.trim().is_empty() {
            fail("pass `--unsigned \"xcrunsigned1_...\"`");
        }
        match cli_cold_sign_offline(&wallet_path, &unsigned_uri) {
            Ok(out) => {
                let u = &out.unsigned;
                println!("=== AIR-GAPPED OFFLINE SIGNER VERIFICATION (0 NETWORK SOCKETS) ===");
                println!("From Pocket  : {}", u.from);
                println!("To Stealth   : {}", u.to_stealth);
                println!("Amount       : {}", u.amount.format_symbolic());
                println!("Fee          : {}", u.fee.format_symbolic());
                println!("Nonce        : {}", u.nonce);
                println!("Signature    : hybrid Schnorr + ML-DSA-65 (quantum-safe)");
                println!("Signed Reply : {}\n", out.reply);
                let n = out.qr_parts.len();
                println!(
                    "Or show these {n} QR codes to the watch-only device, in any order (`cold-broadcast --signed` also takes the parts as text):"
                );
                for (i, (part, qr)) in out.qr_parts.iter().enumerate() {
                    println!("\n--- QR code {} of {n} ---", i + 1);
                    println!("{qr}");
                    println!("{part}");
                }
            }
            Err(e) => fail(&format!("cold-sign failed: {e}")),
        }
    }
}

/// `xcr-cli cold-broadcast`.
fn cmd_cold_broadcast(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        bundle_path,
        signed_uri,
        ..
    } = opts.clone();
    {
        if signed_uri.trim().is_empty() {
            fail("pass `--signed \"xcrsigned2_...\"` (the whole reply, or its xcrpart1_ QR parts)");
        }
        match cli_cold_broadcast(&bundle_path, &signed_uri, node_addr) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                new_state_root,
                message,
                ..
            }) => {
                println!("Air-Gapped Tx Accepted : {accepted} ({message})");
                println!("Tx ID                  : {tx_id}");
                println!("1-RTT WAN Latency      : {finality_latency_ms} ms");
                println!("New WAL State Root     : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("cold-broadcast failed: {e}")),
        }
    }
}

/// `xcr-cli pay-multi`.
fn cmd_pay_multi(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        batch_spec,
        ..
    } = opts.clone();
    {
        if batch_spec.trim().is_empty() {
            fail("pass `--batch \"dest1:4.50:Coffee,dest2:0.50:Tip\"`");
        }
        match cli_send_multi_payout(&wallet_path, &batch_spec, node_addr) {
            Ok(legs) => {
                println!("Batch Settled ({} recipients):", legs.len());
                for (idx, (dest, amt, tid, rtt)) in legs.iter().enumerate() {
                    println!(
                        "  {:>2}. {:<22} | {:<16} | {rtt:>3} ms | tx={tid}",
                        idx + 1,
                        dest,
                        amt.format_symbolic()
                    );
                }
            }
            Err(e) => fail(&format!("pay-multi failed: {e}")),
        }
    }
}

/// `xcr-cli split-bill`.
fn cmd_split_bill(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        amount_override,
        chips,
        memo,
        split_ways,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_split_bill_invoices(&wallet_path, resolved_amount(), split_ways, &memo) {
            Ok(items) => {
                println!(
                    "Split {} across {split_ways} shares:",
                    resolved_amount().format_symbolic()
                );
                for (idx, amt, uri) in items {
                    println!("  Share #{idx}: {} -> {uri}", amt.format_symbolic());
                }
            }
            Err(e) => fail(&format!("split-bill failed: {e}")),
        }
    }
}

/// `xcr-cli sub-add`.
fn cmd_sub_add(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        amount_override,
        chips,
        recipient,
        sub_label,
        sub_interval,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    match cli_add_subscription(
        &wallet_path,
        &sub_label,
        &recipient,
        resolved_amount(),
        sub_interval,
        now_unix,
    ) {
        Ok(id) => println!(
            "Created pull-free subscription #{id}: `{sub_label}` ({} every {sub_interval}s -> `{recipient}`). Cancel anytime with `sub-cancel --id {id}`.",
            resolved_amount().format_symbolic()
        ),
        Err(e) => fail(&format!("sub-add failed: {e}")),
    };
}

/// `xcr-cli sub-list`.
fn cmd_sub_list(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_list_subscriptions(&wallet_path) {
        Ok(list) => {
            println!("Pull-Free Subscriptions ({} mandates):", list.len());
            for m in list {
                let st = if m.active { "ACTIVE" } else { "CANCELLED" };
                println!(
                    "  #{:<2} [{:<9}] {:<18} | {} / {}s | paid={} cycles | to={}",
                    m.id,
                    st,
                    m.label,
                    m.amount.format_symbolic(),
                    m.interval_secs,
                    m.completed_cycles,
                    m.recipient
                );
            }
        }
        Err(e) => fail(&format!("sub-list failed: {e}")),
    };
}

/// `xcr-cli sub-cancel`.
fn cmd_sub_cancel(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        sub_id,
        ..
    } = opts.clone();
    match cli_cancel_subscription(&wallet_path, sub_id) {
        Ok(true) => {
            println!("Cancelled subscription #{sub_id} locally — merchant has zero pull authority.")
        }
        Ok(false) => fail(&format!("subscription #{sub_id} not found")),
        Err(e) => fail(&format!("sub-cancel failed: {e}")),
    };
}

/// `xcr-cli sub-run`.
fn cmd_sub_run(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        now_unix,
        ..
    } = opts.clone();
    match cli_run_due_subscriptions(&wallet_path, now_unix, node_addr) {
        Ok(paid) => {
            println!("Executed {} due subscription payment(s):", paid.len());
            for (id, lbl, amt, tid) in paid {
                println!(
                    "  [PAID SUB #{id}] {lbl} -> {} (tx={tid})",
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("sub-run failed: {e}")),
    };
}

/// `xcr-cli encrypt-wallet`.
fn cmd_encrypt_wallet(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        password_arg,
        ..
    } = opts.clone();
    {
        let Some(ref pw) = password_arg else {
            fail("pass `--password <PASSPHRASE>`");
        };
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ENC_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_encrypt_wallet_file(&wallet_path, None, pw, salt)
            .or_else(|_| cli_encrypt_wallet_file(&wallet_path, Some(pw.as_str()), pw, salt))
        {
            Ok(()) => println!(
                "Encrypted wallet {} -> 80-byte XCRENC01 memory-hard AEAD format.",
                wallet_path.display()
            ),
            Err(e) => fail(&format!("encrypt-wallet failed: {e}")),
        }
    }
}

/// `xcr-cli decrypt-wallet`.
fn cmd_decrypt_wallet(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        password_arg,
        ..
    } = opts.clone();
    {
        let Some(ref pw) = password_arg else {
            fail("pass `--password <PASSPHRASE>`");
        };
        match cli_decrypt_wallet_file(&wallet_path, pw) {
            Ok(()) => println!(
                "Decrypted wallet {} -> XCRSEED1 format.",
                wallet_path.display()
            ),
            Err(e) => fail(&format!("decrypt-wallet failed: {e}")),
        }
    }
}

/// `xcr-cli check-seed`.
fn cmd_check_seed(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match xcr_cli::cli_check_seed(&wallet_path) {
        Ok(check) => {
            println!("Wallet  : {}", wallet_path.display());
            println!("Address : {}", check.address.short_hex());
            if check.current {
                println!("Seed    : made by this version (OS randomness). Safe to keep.");
            } else {
                println!(
                    "Seed    : made by an EARLIER BUILD whose seeds can be guessed. Don't use it on mainnet."
                );
                if check.file_leaks_seed {
                    println!(
                        "          This file also stores half the seed in clear text. Keep it private until it's empty."
                    );
                }
                println!(
                    "Fix     : xcr-cli move-wallet --wallet {} --new-wallet <new file> [--password <PASSPHRASE>]",
                    wallet_path.display()
                );
                process::exit(3);
            }
        }
        Err(e) => fail(&format!("check-seed failed: {e}")),
    };
}

/// `xcr-cli move-wallet`.
fn cmd_move_wallet(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        password_arg,
        new_wallet_path,
        ..
    } = opts.clone();
    {
        let Some(ref new_path) = new_wallet_path else {
            fail("pass `--new-wallet <file>` for the new wallet");
        };
        match xcr_cli::cli_move_wallet(&wallet_path, new_path, password_arg.as_deref(), node_addr) {
            Ok(report) => {
                println!("New wallet : {}", new_path.display());
                println!("Address    : {}", report.new_address.short_hex());
                if let Some(card) = &report.new_words_card {
                    println!(
                        "\nNew 24-word recovery sheet. Write it down now and store it offline:"
                    );
                    print!("{card}");
                    println!();
                }
                if report.moved.is_zero() {
                    println!("Nothing to move: the old wallet has no spendable balance.");
                } else {
                    println!(
                        "Moved {} to the new wallet's private address. Run `claim-stealth --wallet {}` to collect it.",
                        report.moved.format_display(),
                        new_path.display()
                    );
                }
                println!(
                    "Use the new wallet from now on. Money in a Safety Vault or the private pool must be withdrawn and moved separately."
                );
            }
            Err(e) => fail(&format!(
                "move-wallet failed: {e}. Nothing was lost; run the same command again to retry."
            )),
        }
    }
}

/// `xcr-cli prove-address`.
fn cmd_prove_address(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        challenge_arg,
        out_path,
        ..
    } = opts.clone();
    match xcr_cli::cli_prove_address(&wallet_path, &challenge_arg) {
        Ok((address, proof)) => {
            println!(
                "Address  : {} ({})",
                address.short_hex(),
                xcr_sdk::hex_encode(address.as_bytes())
            );
            println!("Challenge: {}", challenge_arg.trim());
            match &out_path {
                Some(p) => match std::fs::write(p, format!("{proof}\n")) {
                    Ok(()) => println!(
                        "Proof saved to {}. Give that file to the exchange.",
                        p.display()
                    ),
                    Err(e) => fail(&format!("couldn't write {}: {e}", p.display())),
                },
                None => println!("Proof (give this to the exchange):\n{proof}"),
            }
            println!("It shows you control this address. It reveals no balance or history.");
        }
        Err(e) => fail(&format!("prove-address failed: {e}")),
    };
}

/// `xcr-cli verify-address-proof`.
fn cmd_verify_address_proof(opts: &CliOpts) {
    let CliOpts {
        challenge_arg,
        address_arg,
        proof_arg,
        ..
    } = opts.clone();
    {
        // `--proof` takes the proof itself or a file that holds it.
        let proof = if !proof_arg
            .trim()
            .starts_with(xcr_sdk::OWNERSHIP_PROOF_PREFIX)
            && std::path::Path::new(proof_arg.trim()).is_file()
        {
            std::fs::read_to_string(proof_arg.trim()).unwrap_or_default()
        } else {
            proof_arg.clone()
        };
        match xcr_sdk::verify_ownership(&proof, &challenge_arg) {
            Ok(address) => {
                let full = xcr_sdk::hex_encode(address.as_bytes());
                let want = address_arg.trim().to_ascii_lowercase();
                if !want.is_empty() && want != full && want != address.short_hex() {
                    fail(&format!(
                        "the proof is valid, but for {} ({full}), not {}",
                        address.short_hex(),
                        address_arg.trim()
                    ));
                }
                println!(
                    "Valid: the holder of this proof controls {} ({full}).",
                    address.short_hex()
                );
            }
            Err(e) => fail(&format!("not valid: {e}")),
        }
    }
}

/// `xcr-cli tax-export`.
fn cmd_tax_export(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        out_path,
        tax_year,
        ..
    } = opts.clone();
    match xcr_cli::cli_tax_export(&wallet_path, tax_year) {
        Ok((csv, rows)) => {
            let path = out_path.clone().unwrap_or_else(|| {
                PathBuf::from(match tax_year {
                    Some(y) => format!("./credits-tax-{y}.csv"),
                    None => "./credits-tax.csv".to_string(),
                })
            });
            if let Err(e) = std::fs::write(&path, csv) {
                fail(&format!("couldn't write {}: {e}", path.display()));
            }
            println!(
                "Wrote {rows} payment{} to {}. Built on this computer from your encrypted history; nothing was sent anywhere.",
                if rows == 1 { "" } else { "s" },
                path.display()
            );
            println!(
                "Money out is negative. Dates are UTC. Check your local rules for how to report it."
            );
        }
        Err(e) => fail(&format!("tax-export failed: {e}")),
    };
}

/// `xcr-cli history`.
fn cmd_history(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_read_activity_history(&wallet_path) {
        Ok(entries) => {
            println!(
                "Encrypted Activity History for {} ({} entries):",
                wallet_path.display(),
                entries.len()
            );
            for (idx, e) in entries.iter().enumerate() {
                let note = if e.memo.is_empty() {
                    String::new()
                } else {
                    format!(" | \"{}\"", e.memo)
                };
                println!(
                    "  {:>2}. [{:<11}] {:<18} | ref={}{}",
                    idx + 1,
                    e.kind,
                    e.amount.format_symbolic(),
                    e.reference,
                    note
                );
            }
        }
        Err(e) => fail(&format!("history read failed: {e}")),
    };
}

/// `xcr-cli inspect`.
fn cmd_inspect(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        query_arg,
        ..
    } = opts.clone();
    {
        if query_arg.trim().is_empty() {
            fail("pass `--query <xcr1_... | tx_id_hex>`");
        }
        match cli_inspect_query(node_addr, &query_arg) {
            Ok((
                NodeRpcResponse::InspectResult {
                    kind: 1,
                    target_hex,
                    balance,
                    nonce,
                    epoch,
                    authenticated_root,
                    inclusion_proof_bytes,
                    ..
                },
                merkle_ok,
            )) => {
                println!("Inspect Type       : Pocket Account ({target_hex})");
                println!("Balance            : {}", balance.format_symbolic());
                println!("Nonce              : {nonce} (Epoch {})", epoch.0);
                println!(
                    "Merkle Inclusion   : verified={merkle_ok} ({} bytes, root {authenticated_root})",
                    inclusion_proof_bytes.len()
                );
            }
            Ok((
                NodeRpcResponse::InspectResult {
                    kind: 2,
                    target_hex,
                    epoch,
                    authenticated_root,
                    ..
                },
                _,
            )) => {
                println!("Inspect Type       : 1-RTT Finalized Transaction");
                println!("Tx ID              : {target_hex}");
                println!("Node Epoch         : {}", epoch.0);
                println!("WAL State Root     : {authenticated_root}");
            }
            Ok(_) => fail(&format!("`{query_arg}` not found on {node_addr}")),
            Err(e) => fail(&format!("inspect RPC failed: {e}")),
        }
    }
}

/// `xcr-cli watch`.
fn cmd_watch(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    {
        println!(
            "Watching 1-byte stealth view tags on {node_addr} for {} (Ctrl+C to stop)...",
            wallet_path.display()
        );
        loop {
            if let Ok((_, matches)) = cli_scan_and_claim_stealth_v2(&wallet_path, node_addr, true) {
                for (ot_addr, amt, claimed, new_bal, dec_memo) in matches {
                    if claimed {
                        let m = dec_memo
                            .map(|s| format!(" | Memo: \"{s}\""))
                            .unwrap_or_default();
                        println!(
                            "  [AUTO-SWEPT] {ot_addr} -> +{} (Pocket: {}){m}",
                            amt.format_symbolic(),
                            new_bal.format_symbolic()
                        );
                    }
                }
            }
            thread::sleep(Duration::from_millis(2_500));
        }
    }
}

/// `xcr-cli pool-keys`.
fn cmd_pool_keys(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match xcr_cli::pq_wallet::cli_pool_keys(&wallet_path) {
        Ok((address, ivk, fvk)) => {
            println!("Shielded address (share to get paid privately):\n  {address}");
            println!("Incoming viewing key (sees payments received, cannot spend):\n  {ivk}");
            println!("Full viewing key (sees balance and history, cannot spend):\n  {fvk}");
        }
        Err(e) => fail(&format!("pool-keys failed: {e}")),
    };
}

/// `xcr-cli pool-balance`.
fn cmd_pool_balance(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        viewing_key,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    {
        let view = if cmd == "pool-audit" {
            xcr_cli::pq_wallet::cli_pool_audit(&viewing_key, node_addr)
        } else {
            xcr_cli::pq_wallet::cli_pool_scan(&wallet_path, node_addr)
        };
        match view {
            Ok(v) => {
                for (note, pos, spent) in &v.notes {
                    let state = match spent {
                        Some(true) => "spent",
                        Some(false) => "unspent",
                        None => "received",
                    };
                    println!(
                        "  note #{pos}: {} ({state}){}",
                        Amount::from_bits(note.value).format_symbolic(),
                        if note.memo.is_empty() {
                            String::new()
                        } else {
                            format!(" memo: {}", String::from_utf8_lossy(&note.memo))
                        }
                    );
                }
                if v.notes.iter().all(|(_, _, s)| s.is_some()) {
                    println!(
                        "Unspent  : {}",
                        Amount::from_bits(v.unspent_value()).format_symbolic()
                    );
                } else {
                    println!(
                        "Received : {}",
                        Amount::from_bits(v.received_value()).format_symbolic()
                    );
                }
                println!(
                    "Pool total: {} in {} notes",
                    v.pool_balance.format_symbolic(),
                    v.tree.len()
                );
            }
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// `xcr-cli pool-shield`.
fn cmd_pool_shield(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        recipient,
        memo,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    {
        let Some(amount) = amount_override else {
            fail("pass --amount <XCR>");
        };
        let fee = Amount::from_bits(500);
        let result = match cmd {
            "pool-shield" => {
                xcr_cli::pq_wallet::cli_pool_shield(&wallet_path, amount, fee, node_addr)
            }
            "pool-send" => xcr_cli::pq_wallet::cli_pool_send(
                &wallet_path,
                &recipient,
                amount,
                &memo,
                fee,
                node_addr,
            ),
            _ => xcr_cli::cli_resolve_pocket_address(&recipient, node_addr).and_then(|to| {
                xcr_cli::pq_wallet::cli_pool_unshield(&wallet_path, to, amount, fee, node_addr)
            }),
        };
        match result {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => println!("{message}"),
            Ok(other) => fail(&format!("{cmd} refused: {other:?}")),
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// `xcr-cli balance`.
fn cmd_balance(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    match cli_get_balance(&wallet_path, node_addr) {
        Ok((
            addr,
            NodeRpcResponse::PocketInfo {
                found,
                balance,
                nonce,
                daily_limit,
            },
        )) => {
            println!("Pocket Address : {addr} (registered={found})");
            println!("Balance        : {}", balance.format_symbolic());
            println!("Daily Tap Cap  : {}", daily_limit.format_symbolic());
            println!("Current Nonce  : {nonce}");
        }
        Ok((_, other)) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("balance query failed: {e}")),
    };
}

/// `xcr-cli pay`.
fn cmd_pay(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        memo,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let amount = resolved_amount();
        let fee = Amount::from_bits(500);
        match cli_send_bulletproof_payment_with_memo(
            &wallet_path,
            recipient.as_bytes(),
            amount,
            fee,
            &memo,
            node_addr,
        ) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                message,
            }) => {
                println!("Accepted          : {accepted} ({message})");
                println!("Tx ID             : {tx_id}");
                println!("1-RTT WAN Latency : {finality_latency_ms} ms (672B Bulletproof)");
                println!("Fee Split         : worker={fee_worker} | burned={fee_burned}");
                println!("New WAL State Root: {new_state_root}");
                if !accepted {
                    process::exit(1);
                }
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("pay failed: {e}")),
        }
    }
}

/// `xcr-cli invoice`.
fn cmd_invoice(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        memo,
        invoice_id,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let amount = resolved_amount();
        match cli_create_invoice_qr(&wallet_path, amount, &invoice_id, &memo, node_addr) {
            Ok((uri, qr)) => {
                println!("Payment Request URI: {uri}");
                println!("Amount             : {}", amount.format_symbolic());
                if !invoice_id.is_empty() {
                    println!("Invoice ID         : {invoice_id}");
                }
                if !memo.is_empty() {
                    println!("Memo               : {memo}");
                }
                println!("\n{qr}");
            }
            Err(e) => fail(&format!("invoice QR generation failed: {e}")),
        }
    }
}

/// `xcr-cli voucher-create`.
fn cmd_voucher_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        memo,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let amount = resolved_amount();
        let fee = Amount::from_bits(500);
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.VOUCHER_ENT.V1", &[&os_ent]).0;
        match cli_create_bearer_voucher(&wallet_path, ent, amount, fee, &memo, node_addr) {
            Ok((
                uri,
                qr,
                NodeRpcResponse::FastPayReceipt {
                    accepted: true,
                    tx_id,
                    finality_latency_ms,
                    ..
                },
            )) => {
                println!("Bearer Cash Voucher Locked ({finality_latency_ms} ms):");
                println!("Tx ID       : {tx_id}");
                println!("Amount      : {}", amount.format_symbolic());
                println!("Claim Link  : {uri}\n");
                println!("{qr}");
            }
            Ok((_, _, other)) => fail(&format!("voucher lock rejected: {other:?}")),
            Err(e) => fail(&format!("voucher-create failed: {e}")),
        }
    }
}

/// `xcr-cli voucher-claim`.
fn cmd_voucher_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        voucher_uri,
        ..
    } = opts.clone();
    {
        if voucher_uri.trim().is_empty() {
            fail("pass `--voucher \"xcr://claim#<64-hex>...\"`");
        }
        let os_ent = xcr_crypto::os_random_32();
        let fallback_seed = domain_hash(
            "XCR.CLI.VOUCHER_NEW_WALLET.V1",
            &[&os_ent, wallet_path.to_string_lossy().as_bytes()],
        )
        .0;
        match cli_claim_bearer_voucher(&wallet_path, &voucher_uri, fallback_seed, node_addr) {
            Ok((
                pocket_addr,
                v_memo,
                NodeRpcResponse::StealthClaimReceipt {
                    accepted: true,
                    claimed_amount,
                    new_pocket_balance,
                    ..
                },
            )) => {
                println!("Redeemed Bearer Cash Voucher!");
                println!("Credited Pocket : {pocket_addr}");
                println!("Swept Amount    : +{}", claimed_amount.format_symbolic());
                println!("New Balance     : {}", new_pocket_balance.format_symbolic());
                if let Some(m) = v_memo {
                    println!("Voucher Note    : {m}");
                }
            }
            Ok((_, _, NodeRpcResponse::StealthClaimReceipt { message, .. })) => {
                fail(&format!("voucher claim rejected: {message}"))
            }
            Ok((_, _, other)) => fail(&format!("unexpected reply: {other:?}")),
            Err(e) => fail(&format!("voucher-claim failed: {e}")),
        }
    }
}

/// `xcr-cli backup`.
fn cmd_backup(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_backup_words(&wallet_path) {
        Ok((phrase, card)) => {
            println!("Wallet File: {}", wallet_path.display());
            println!("24-Word Checksummed Paper Recovery Card:\n");
            print!("{card}");
            println!("\nSingle-line phrase:\n{phrase}");
        }
        Err(e) => fail(&format!("backup failed: {e}")),
    };
}

/// `xcr-cli recover`.
fn cmd_recover(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        words_phrase,
        ..
    } = opts.clone();
    {
        if words_phrase.trim().is_empty() {
            fail("pass `--words \"word1 word2 ... word24\"`");
        }
        match cli_recover_from_words(&wallet_path, &words_phrase) {
            Ok((pocket_addr, stealth_uri)) => {
                println!("Recovered wallet : {}", wallet_path.display());
                println!("Pocket Address   : {pocket_addr}");
                println!("Stealth URI      : {stealth_uri}");
            }
            Err(e) => fail(&format!("recover failed: {e}")),
        }
    }
}

/// `xcr-cli century-backup`.
fn cmd_century_backup(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_century_backup(&wallet_path) {
        Ok((uri, plate)) => {
            println!("Wallet File: {}", wallet_path.display());
            println!(
                "Language-Neutral RS(44, 36) Century Plate (heals up to 8 '???' erasures or 4 errors):\n"
            );
            println!("{plate}\n");
            println!("Single-line URI:\n{uri}");
        }
        Err(e) => fail(&format!("century-backup failed: {e}")),
    }
}

/// `xcr-cli century-recover`.
fn cmd_century_recover(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        words_phrase,
        ..
    } = opts.clone();
    if words_phrase.trim().is_empty() {
        fail(
            "pass `--words \"<44 three-digit groups or xcrcentury1_... (use ??? for unreadable groups)>\"`",
        );
    }
    match cli_recover_from_century_backup(&wallet_path, &words_phrase) {
        Ok((pocket_addr, stealth_uri)) => {
            println!("Recovered wallet : {}", wallet_path.display());
            println!("Pocket Address   : {pocket_addr}");
            println!("Stealth URI      : {stealth_uri}");
        }
        Err(e) => fail(&format!("century-recover failed: {e}")),
    }
}

/// `xcr-cli alias-set`.
fn cmd_alias_set(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        recipient,
        handle_arg,
        ..
    } = opts.clone();
    {
        if handle_arg.trim().is_empty() || recipient == "merchant-default" {
            fail("pass `--handle @name --to xcrstealth2_...`");
        }
        let book_path = xcr_cli::cli_sidecar_path(&wallet_path, "aliases");
        let mut book = LocalHandleBook::load(&book_path);
        if !book.upsert(&handle_arg, &recipient) {
            fail("`--to` must be a valid `xcrstealth2_<hex>` Stealth URI");
        }
        if let Err(e) = book.save(&book_path) {
            fail(&format!("failed saving alias book: {e}"));
        }
        println!(
            "Saved local handle {} -> {}",
            handle_arg,
            book_path.display()
        );
    }
}

/// `xcr-cli resolve`.
fn cmd_resolve(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        handle_arg,
        ..
    } = opts.clone();
    {
        if handle_arg.trim().is_empty() {
            fail("pass `--handle user@domain[:port]` or `--handle @local_alias`");
        }
        let book = LocalHandleBook::load(&xcr_cli::cli_sidecar_path(&wallet_path, "aliases"));
        if let Some(meta) = book.resolve(&handle_arg) {
            println!("Resolved Local Alias `{handle_arg}` -> {}", meta.to_uri());
        } else {
            match resolve_remote_handle(&handle_arg, Duration::from_secs(3)) {
                Ok(meta) => {
                    println!("Resolved Remote Handle `{handle_arg}` -> {}", meta.to_uri())
                }
                Err(e) => fail(&format!("resolve failed for `{handle_arg}`: {e}")),
            }
        }
    }
}

/// `xcr-cli light-verify`.
fn cmd_light_verify(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    match cli_verify_light_balance(&wallet_path, node_addr) {
        Ok((addr, balance, nonce, proof_bytes, auth_root)) => {
            println!("Light-Verified Addr: {addr}");
            println!("Verified Balance   : {}", balance.format_symbolic());
            println!("Verified Nonce     : {nonce}");
            println!("Merkle Proof Size  : {proof_bytes} bytes (<1 KB mobile-ready)");
            println!("Authenticated Root : {auth_root}");
        }
        Err(e) => fail(&format!("light-verify failed: {e}")),
    };
}

/// `xcr-cli shutdown`.
fn cmd_shutdown(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_shutdown_daemon(node_addr) {
        Ok(NodeRpcResponse::AckShutdown) => {
            println!("Daemon at {node_addr} acknowledged shutdown.")
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("shutdown failed: {e}")),
    };
}

/// `xcr-cli stealth-address`.
fn cmd_stealth_address(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_stealth_address(&wallet_path) {
        Ok((pocket_addr, stealth_uri)) => {
            println!("Wallet File    : {}", wallet_path.display());
            println!("Pocket Address : {pocket_addr}");
            println!("Stealth URI    : {stealth_uri}");
        }
        Err(e) => fail(&format!("stealth-address failed: {e}")),
    };
}

/// `xcr-cli scan`.
fn cmd_scan(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    {
        let do_claim = cmd == "claim-stealth";
        match cli_scan_and_claim_stealth_v2(&wallet_path, node_addr, do_claim) {
            Ok((scanned, matches)) => {
                println!(
                    "Scanned {scanned} unspent stealth outputs via 1-byte view tag ({} owned by wallet):",
                    matches.len()
                );
                for (ot_addr, amt, claimed, new_bal, dec_memo) in matches {
                    let memo_tag = dec_memo
                        .map(|m| format!(" | Memo: \"{m}\""))
                        .unwrap_or_default();
                    if claimed {
                        println!(
                            "  [CLAIMED] {ot_addr} -> +{} (New Pocket Balance: {}){memo_tag}",
                            amt.format_symbolic(),
                            new_bal.format_symbolic()
                        );
                    } else {
                        println!(
                            "  [UNCLAIMED] {ot_addr} : {}{memo_tag} (run `claim-stealth` to sweep into Pocket)",
                            amt.format_symbolic()
                        );
                    }
                }
            }
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// `xcr-cli multisig-create`.
fn cmd_multisig_create(opts: &CliOpts) {
    let CliOpts {
        threshold,
        multisig_members_csv,
        ..
    } = opts.clone();
    match cli_multisig_create(threshold, &multisig_members_csv) {
        Ok((policy_uri, hex66, address)) => {
            println!("Multisig policy (share with every member): {policy_uri}");
            println!("Watch-only account key                    : {hex66}");
            println!("Account address                           : {address}");
            println!(
                "Each spend carries {threshold} separate hybrid signatures; the policy becomes public on first spend."
            );
        }
        Err(e) => fail(&format!("multisig-create failed: {e}")),
    };
}

/// `xcr-cli multisig-combine`.
fn cmd_multisig_combine(opts: &CliOpts) {
    let CliOpts {
        unsigned_uri,
        multisig_policy_uri,
        multisig_signatures_csv,
        ..
    } = opts.clone();
    match cli_multisig_combine(
        &multisig_policy_uri,
        &multisig_signatures_csv,
        &unsigned_uri,
    ) {
        Ok(signed_uri) => println!("Signed cold reply: {signed_uri}"),
        Err(e) => fail(&format!("multisig-combine failed: {e}")),
    };
}

/// `xcr-cli htlc-secret`.
fn cmd_htlc_secret(_opts: &CliOpts) {
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.HTLC_ENT.V1", &[&os_ent]).0;
        let (pre, hl) = cli_generate_htlc_secret(ent);
        println!("HTLC Secret Preimage (32B): {pre}");
        println!("SHA-256 Hashlock     (32B): {hl}");
    }
}

/// `xcr-cli htlc-lock`.
fn cmd_htlc_lock(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        hashlock_hex,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.HTLC_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_htlc_lock(
            &wallet_path,
            &recipient,
            resolved_amount(),
            &hashlock_hex,
            exp,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("HTLC Accepted  : {accepted} ({message})");
                println!("Escrow ID      : {contract_id}");
                println!("Locked Amount  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("htlc-lock failed: {e}")),
        }
    }
}

/// `xcr-cli htlc-claim`.
fn cmd_htlc_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        preimage_hex,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_htlc_claim(&contract_id_hex, &preimage_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("HTLC Claimed   : {accepted} ({message})");
            println!("Escrow ID      : {contract_id}");
            println!("Credited       : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("htlc-claim failed: {e}")),
    };
}

/// `xcr-cli htlc-refund`.
fn cmd_htlc_refund(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_htlc_refund(&contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("HTLC Refunded  : {accepted} ({message})");
            println!("Escrow ID      : {contract_id}");
            println!("Refunded       : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("htlc-refund failed: {e}")),
    };
}

/// `xcr-cli htlc-list`.
fn cmd_htlc_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_htlc_list(node_addr) {
        Ok(list) => {
            println!("On-Chain HTLC Escrows ({} entries):", list.len());
            for (id, snd, rcv, amt, hl, exp, st, pre) in list {
                let st_lbl = match st {
                    0 => "OPEN",
                    1 => "CLAIMED",
                    _ => "REFUNDED",
                };
                let pre_str = pre
                    .map(|p| format!(" | preimage={}", xcr_types::Hash32(p)))
                    .unwrap_or_default();
                println!(
                    "  [{st_lbl:<8}] id={id} | {} | {snd} -> {rcv} | hashlock={hl} | exp={exp}{pre_str}",
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("htlc-list failed: {e}")),
    };
}

/// `xcr-cli channel-open`.
fn cmd_channel_open(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CHAN_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_paychan_open(
            &wallet_path,
            &recipient,
            resolved_amount(),
            exp,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("PayChan Opened : {accepted} ({message})");
                println!("Channel ID     : {contract_id}");
                println!("Deposit Cap    : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("channel-open failed: {e}")),
        }
    }
}

/// `xcr-cli channel-close`.
fn cmd_channel_close(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        voucher_uri,
        ..
    } = opts.clone();
    match cli_paychan_close(&voucher_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("PayChan Closed : {accepted} ({message})");
            println!("Channel ID     : {contract_id}");
            println!("Settled Total  : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("channel-close failed: {e}")),
    };
}

/// `xcr-cli channel-list`.
fn cmd_channel_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_paychan_list(node_addr) {
        Ok(list) => {
            println!("Streaming Payment Channels ({} entries):", list.len());
            for (cid, payer, _, payee, dep, exp, closed, settled) in list {
                let st = if closed { "CLOSED" } else { "OPEN" };
                println!(
                    "  [{st:<6}] id={cid} | deposit={} | settled={} | {payer} -> {payee} | exp={exp}",
                    dep.format_symbolic(),
                    settled.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("channel-list failed: {e}")),
    };
}

/// `xcr-cli check-issue`.
fn cmd_check_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CHK_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_check_issue(
            &wallet_path,
            &recipient,
            resolved_amount(),
            exp,
            salt,
            node_addr,
        ) {
            Ok((id, uri)) => {
                println!("Check ID       : {id}");
                println!("Authorized Max : {}", resolved_amount().format_symbolic());
                println!("Signed Check   : {uri}");
            }
            Err(e) => fail(&format!("check-issue failed: {e}")),
        }
    }
}

/// `xcr-cli check-cash`.
fn cmd_check_cash(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        check_uri,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_check_cash(&wallet_path, &check_uri, resolved_amount(), node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Check Cashed   : {accepted} ({message})");
                println!("Check ID       : {contract_id}");
                println!("Cashed Amount  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("check-cash failed: {e}")),
        }
    }
}

/// `xcr-cli check-cancel`.
fn cmd_check_cancel(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        check_uri,
        ..
    } = opts.clone();
    match cli_check_cancel(&wallet_path, &check_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Check Revoked  : {accepted} ({message})");
            println!("Check ID       : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("check-cancel failed: {e}")),
    };
}

/// `xcr-cli offer-post`.
fn cmd_offer_post(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        hashlock_hex,
        timelock_secs,
        counter_asset,
        counter_amount,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_post_swap_offer(
            &wallet_path,
            resolved_amount(),
            &counter_asset,
            &counter_amount,
            &hashlock_hex,
            timelock_secs,
            exp,
            node_addr,
        ) {
            Ok((
                uri,
                NodeRpcResponse::ContractReceipt {
                    accepted, message, ..
                },
            )) => {
                println!("Swap Offer Posted: {accepted} ({message})");
                println!("Offer URI        : {uri}");
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("offer-post failed: {e}")),
        }
    }
}

/// `xcr-cli offer-list`.
fn cmd_offer_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_list_swap_offers(node_addr) {
        Ok(offers) => {
            println!(
                "Active P2P Atomic Swap Offers ({} signed intents):",
                offers.len()
            );
            for o in offers {
                println!(
                    "  offer={} | {} <-> {} {} | maker={} | hashlock={}",
                    o.offer_id,
                    o.xcr_amount.format_symbolic(),
                    o.counter_amount,
                    o.counter_asset,
                    o.maker_address,
                    o.hashlock
                );
            }
        }
        Err(e) => fail(&format!("offer-list failed: {e}")),
    };
}

/// `xcr-cli script-inheritance`.
fn cmd_script_inheritance(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        pubkey_hex,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    {
        let unlock_at = now_unix.saturating_add(timelock_secs);
        match cli_build_inheritance_script(&wallet_path, &pubkey_hex, unlock_at) {
            Ok((sh, uri)) => {
                println!("CredScript Hash (P2SH): {sh}");
                println!("Unlock Timestamp      : {unlock_at}");
                println!("CredScript Bytecode   : {uri}");
            }
            Err(e) => fail(&format!("script-inheritance failed: {e}")),
        }
    }
}

/// `xcr-cli script-lock`.
fn cmd_script_lock(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        script_uri,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SCRIPT_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_lock_script_vault(
            &wallet_path,
            &script_uri,
            resolved_amount(),
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Vault Locked   : {accepted} ({message})");
                println!("Vault ID       : {contract_id}");
                println!("Locked Balance : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("script-lock failed: {e}")),
        }
    }
}

/// `xcr-cli script-spend`.
fn cmd_script_spend(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        contract_id_hex,
        script_uri,
        is_heir_role,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_spend_inheritance_vault(
            &wallet_path,
            &contract_id_hex,
            &script_uri,
            &recipient,
            resolved_amount(),
            is_heir_role,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Vault Spent    : {accepted} ({message})");
                println!("Vault ID       : {contract_id}");
                println!("Released       : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("script-spend failed: {e}")),
        }
    }
}

/// `xcr-cli limited-key-issue`.
fn cmd_limited_key_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.SESS_ENT.V1", &[&os_ent]).0;
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_issue_limited_key(
            &wallet_path,
            resolved_amount(),
            Some(recipient.as_str()),
            exp,
            ent,
            node_addr,
        ) {
            Ok((sid, uri)) => {
                println!("Session ID     : {sid}");
                println!("Max Allowance  : {}", resolved_amount().format_symbolic());
                println!("Limited key URI: {uri}");
            }
            Err(e) => fail(&format!("limited-key-issue failed: {e}")),
        }
    }
}

/// `xcr-cli limited-key-pay`.
fn cmd_limited_key_pay(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        amount_override,
        chips,
        recipient,
        limited_key_uri,
        sponsor_wallet,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SESS_SPEND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_session_spend(
            &limited_key_uri,
            &recipient,
            resolved_amount(),
            sponsor_wallet.as_deref(),
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Session Spend  : {accepted} ({message})");
                println!("Spend ID       : {contract_id}");
                println!("Paid Amount    : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("limited-key-pay failed: {e}")),
        }
    }
}

/// `xcr-cli limited-key-revoke`.
fn cmd_limited_key_revoke(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        limited_key_uri,
        ..
    } = opts.clone();
    match cli_session_revoke(&wallet_path, &limited_key_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Session Revoked: {accepted} ({message})");
            println!("Session ID     : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("limited-key-revoke failed: {e}")),
    };
}

/// `xcr-cli token-issue`.
fn cmd_token_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        asset_ticker,
        asset_supply,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.TOKEN_ISSUE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_issue_token(&wallet_path, &asset_ticker, asset_supply, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Asset Minted   : {accepted} ({message})");
                println!("Asset ID       : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("token-issue failed: {e}")),
        }
    }
}

/// `xcr-cli token-send`.
fn cmd_token_send(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        contract_id_hex,
        asset_supply,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.TOKEN_SEND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_send_token(
            &wallet_path,
            &contract_id_hex,
            &recipient,
            asset_supply,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Asset Sent     : {accepted} ({message})");
                println!("Transfer ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("token-send failed: {e}")),
        }
    }
}

/// `xcr-cli token-list`.
fn cmd_token_list(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    {
        let w_opt = wallet_path.exists().then_some(wallet_path.as_path());
        match cli_list_tokens(w_opt, node_addr) {
            Ok(list) => {
                println!("Native Bearer Multi-Assets ({} assets):", list.len());
                for (aid, ticker, sup, dec, bal) in list {
                    println!(
                        "  {ticker:<12} | balance={bal:<8} / supply={sup:<8} (dec={dec}) | id={aid}"
                    );
                }
            }
            Err(e) => fail(&format!("token-list failed: {e}")),
        }
    }
}

/// `xcr-cli group-pledge-create`.
fn cmd_group_pledge_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        sub_label,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CAMP_NEW.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let dl = now_unix.saturating_add(timelock_secs);
        match cli_create_group_pledge(
            &wallet_path,
            &recipient,
            &sub_label,
            resolved_amount(),
            dl,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("GroupPledge Open  : {accepted} ({message})");
                println!("GroupPledge ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("group-pledge-create failed: {e}")),
        }
    }
}

/// `xcr-cli group-pledge-join`.
fn cmd_group_pledge_join(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CAMP_PLEDGE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_join_group_pledge(
            &wallet_path,
            &contract_id_hex,
            resolved_amount(),
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Pledge Accepted: {accepted} ({message})");
                println!("GroupPledge ID    : {contract_id}");
                println!("Total Pledged  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("group-pledge-join failed: {e}")),
        }
    }
}

/// `xcr-cli group-pledge-finalize`.
fn cmd_group_pledge_finalize(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_finalize_group_pledge(&contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("GroupPledge Closed: {accepted} ({message})");
            println!("GroupPledge ID    : {contract_id}");
            println!("Settled Amount : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("group-pledge-finalize failed: {e}")),
    };
}

/// `xcr-cli supply-check`.
fn cmd_supply_check(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_supply_check(node_addr) {
        Ok(NodeRpcResponse::SupplyAndContractsSummary {
            pockets_total,
            stealth_utxos_total,
            locked_contracts_total,
            circulating_supply,
            total_burned,
            delta_conserved,
            open_script_vaults,
            group_pledges,
        }) => {
            println!("=== FORMAL CARDANO-STYLE SUPPLY & CONTRACT AUDIT ===");
            println!(
                "Pockets Balance Sum   : {}",
                pockets_total.format_symbolic()
            );
            println!(
                "Stealth UTXOs Sum     : {}",
                stealth_utxos_total.format_symbolic()
            );
            println!(
                "Locked Contracts Sum  : {}",
                locked_contracts_total.format_symbolic()
            );
            println!(
                "Circulating Supply    : {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%)    : {}", total_burned.format_symbolic());
            println!("Open Script Vaults    : {open_script_vaults}");
            println!("Active GroupPledges      : {}", group_pledges.len());
            println!("Delta Conservation OK : {delta_conserved}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("supply-check failed: {e}")),
    };
}

/// `xcr-cli order-place`.
fn cmd_order_place(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        asset_supply,
        dex_sell,
        dex_ioc,
        price_bits,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ORDER.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_place_order(
            &wallet_path,
            &contract_id_hex,
            dex_sell,
            asset_supply,
            price_bits,
            dex_ioc,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Order placed   : {accepted} ({message})");
                println!("Order ID       : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("order-place failed: {e}")),
        }
    }
}

/// `xcr-cli order-cancel`.
fn cmd_order_cancel(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_cancel_order(&wallet_path, &contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Order cancelled: {accepted} ({message})");
            println!("Order ID       : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("order-cancel failed: {e}")),
    };
}

/// `xcr-cli order-book`.
fn cmd_order_book(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_order_book(
        (!contract_id_hex.is_empty()).then_some(contract_id_hex.as_str()),
        node_addr,
    ) {
        Ok(orders) => {
            println!("Native Limit Orderbook ({} open orders):", orders.len());
            for (oid, maker, aid, is_sell, rem, pbits, esc) in orders {
                let side = if is_sell { "ASK" } else { "BID" };
                println!(
                    "  [{side}] rem={rem:<6} @ {pbits} bits/unit | esc={} | maker={} | asset={} | order={oid}",
                    esc.format_symbolic(),
                    maker.short_hex(),
                    &aid.to_hex()[..12]
                );
            }
        }
        Err(e) => fail(&format!("order-book failed: {e}")),
    };
}

/// `xcr-cli pay-converting`.
fn cmd_pay_converting(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        contract_id_hex,
        asset_supply,
        out_asset_hex,
        min_out_units,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.BRIDGE_PAY.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let min_target = if out_asset_hex.is_empty() {
            resolved_amount().bits()
        } else {
            min_out_units
        };
        match cli_converting_payment(
            &wallet_path,
            &recipient,
            &contract_id_hex,
            asset_supply,
            (!out_asset_hex.is_empty()).then_some(out_asset_hex.as_str()),
            min_target,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Bridged Pay    : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("pay-converting failed: {e}")),
        }
    }
}

/// `xcr-cli token-send-fee-in-token`.
fn cmd_token_send_fee_in_token(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        contract_id_hex,
        asset_supply,
        fee_token_units,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.FEE_IN_TOKEN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_token_fee_transfer(
            &wallet_path,
            &contract_id_hex,
            &recipient,
            asset_supply,
            fee_token_units,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Token sent (fee in token): {accepted} ({message})");
                println!("Transfer ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("token-send-fee-in-token failed: {e}")),
        }
    }
}

/// `xcr-cli handle-register`.
fn cmd_handle_register(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        handle_arg,
        ..
    } = opts.clone();
    match cli_register_handle(&wallet_path, &handle_arg, node_addr) {
        Ok((
            disp,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            },
        )) => {
            println!("Handle Bound   : {accepted} ({message})");
            println!("On-Chain Name  : {disp}");
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok((_, other)) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("handle-register failed: {e}")),
    };
}

/// `xcr-cli handle-transfer`.
fn cmd_handle_transfer(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        memo,
        handle_arg,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.HND_XFER.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_transfer_handle(
            &wallet_path,
            &handle_arg,
            &recipient,
            &memo,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Handle Moved   : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("handle-transfer failed: {e}")),
        }
    }
}

/// `xcr-cli handle-resolve`.
fn cmd_handle_resolve(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        handle_arg,
        ..
    } = opts.clone();
    match cli_resolve_onchain_handle(&handle_arg, node_addr) {
        Ok(NodeRpcResponse::HandleResolution {
            found,
            normalized_name,
            owner,
            stealth_uri,
            registered_epoch,
        }) => {
            println!("Found          : {found}");
            println!("Handle         : @{normalized_name}.xcr");
            println!("Owner Pocket   : {}", owner.short_hex());
            println!("Stealth URI    : {stealth_uri}");
            println!("Epoch Bound    : {registered_epoch}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("handle-resolve failed: {e}")),
    };
}

/// `xcr-cli lane-pay`.
fn cmd_lane_pay(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        lane_id,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_parallel_lane_pay(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Lane Settled   : {accepted} ({message})");
                explain_deposit_filter_refusal(accepted, &message, &recipient, node_addr);
                println!("Tx ID          : {contract_id}");
                println!("Paid Amount    : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("lane-pay failed: {e}")),
        }
    }
}

/// `xcr-cli bundle`.
fn cmd_bundle(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        batch_spec,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.BUNDLE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_execute_bundle(
            &wallet_path,
            &batch_spec,
            resolved_amount(),
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Atomic Batch   : {accepted} ({message})");
                println!("Batch ID       : {contract_id}");
                println!("Net XCR Debit  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("bundle failed: {e}")),
        }
    }
}

/// `xcr-cli deed-issue`.
fn cmd_deed_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        memo,
        sub_label,
        collection_name,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ART_MINT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_issue_deed(
            &wallet_path,
            &recipient,
            &collection_name,
            &sub_label,
            &memo,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Deed Minted: {accepted} ({message})");
                println!("Deed ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
                if accepted {
                    note_deed_in_journal(
                        &wallet_path,
                        xcr_sdk::DEED_ISSUED,
                        &contract_id,
                        &recipient,
                    );
                }
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("deed-issue failed: {e}")),
        }
    }
}

/// `xcr-cli deed-send`.
fn cmd_deed_send(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        contract_id_hex,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ART_SEND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_transfer_deed(&wallet_path, &contract_id_hex, &recipient, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Deed Sent  : {accepted} ({message})");
                println!("Deed ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
                if accepted {
                    note_deed_in_journal(
                        &wallet_path,
                        xcr_sdk::DEED_SENT,
                        &contract_id,
                        &recipient,
                    );
                }
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("deed-send failed: {e}")),
        }
    }
}

/// `xcr-cli endorse`.
fn cmd_endorse(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        memo,
        timelock_secs,
        schema_name,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ATT_ISSUE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_issue_endorsement(
            &wallet_path,
            &recipient,
            &schema_name,
            &memo,
            exp,
            salt,
            node_addr,
        ) {
            Ok((
                proof,
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    new_state_root,
                    message,
                    ..
                },
            )) => {
                println!("Endorsement OK : {accepted} ({message})");
                println!("Endorsement ID : {contract_id}");
                println!("Zero-PII Commit: {}", proof.commitment());
                println!("WAL State Root : {new_state_root}");
                if accepted {
                    println!();
                    println!("Give this proof to the subject. It's the only copy of the claim;");
                    println!("anyone can check it with `xcr-cli endorse-verify --proof <proof>`:");
                    println!("{}", proof.to_text());
                }
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("endorse failed: {e}")),
        }
    }
}

/// `xcr-cli endorse-revoke`.
fn cmd_endorse_revoke(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        ..
    } = opts.clone();
    {
        match cli_revoke_endorsement(&wallet_path, &contract_id_hex, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Endorsement revoked: {accepted} ({message})");
                println!("Endorsement ID : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("endorse-revoke failed: {e}")),
        }
    }
}

/// Adds a deed event to the wallet's encrypted deed journal (`<wallet>.deeds`).
fn note_deed_in_journal(
    wallet_path: &std::path::Path,
    kind: &str,
    id: &xcr_types::Hash32,
    who: &str,
) {
    if let Ok(seed) = xcr_cli::load_wallet_seed(wallet_path) {
        let note = format!("to {}", who.trim());
        xcr_sdk::journal_record(
            &xcr_cli::cli_sidecar_path(wallet_path, "deeds"),
            &seed,
            kind,
            id,
            &note,
        );
    }
}

/// `xcr-cli deed-show --deed-id <64 hex> [--memo <content text>]`: a deed's details, whether
/// `--memo` is the content it was issued for, and this wallet's own record of it.
fn cmd_deed_show(opts: &CliOpts) {
    use xcr_cli::deeds_and_endorsements::{lookup_deed_or_endorsement, parse_id};
    let id = parse_id(&opts.contract_id_hex).unwrap_or_else(|e| fail(&e));
    match lookup_deed_or_endorsement(id, opts.node_addr) {
        Ok((Some(d), _)) => {
            println!("Deed       : {} [{}]", d.title, d.collection);
            println!("Deed ID    : {}", d.id);
            println!(
                "Issued by  : {}",
                xcr_types::hex_encode(d.issuer.as_bytes())
            );
            println!(
                "Held by    : {}",
                xcr_types::hex_encode(d.holder.as_bytes())
            );
            println!("Content    : {}", d.content_hash);
            if !opts.memo.is_empty() {
                if d.content_matches(&opts.memo) {
                    println!("Content check: matches the text you gave.");
                } else {
                    println!("Content check: DOES NOT match the text you gave.");
                }
            }
            if let Ok(seed) = xcr_cli::load_wallet_seed(&opts.wallet_path) {
                let journal = xcr_cli::cli_sidecar_path(&opts.wallet_path, "deeds");
                let entries = xcr_sdk::journal_entries_for(&journal, &seed, &d.id);
                if !entries.is_empty() {
                    println!("Your record:");
                    for e in entries {
                        println!("  {} {} {}", e.timestamp_unix, e.kind, e.memo);
                    }
                }
            }
        }
        Ok((None, _)) => fail("no deed with that id on this network"),
        Err(e) => fail(&format!("deed-show failed: {e}")),
    }
}

/// `xcr-cli endorse-verify --proof <xcrclaim1_...>`: checks an endorsement proof someone shows
/// you against the chain.
fn cmd_endorse_verify(opts: &CliOpts) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match xcr_cli::deeds_and_endorsements::check_endorsement_proof_text(
        &opts.proof_arg,
        now,
        opts.node_addr,
    ) {
        Ok(Ok(c)) => {
            println!("Endorsement : [{}] {}", c.endorsement.schema, c.claim);
            println!(
                "Endorser    : {}",
                xcr_types::hex_encode(c.endorsement.endorser.as_bytes())
            );
            println!(
                "About       : {}",
                xcr_types::hex_encode(c.endorsement.subject.as_bytes())
            );
            println!("Verdict     : {}", c.verdict.describe());
            if c.verdict != xcr_sdk::EndorsementVerdict::Valid {
                process::exit(1);
            }
        }
        Ok(Err(why)) => fail(&why),
        Err(e) => fail(&format!("endorse-verify failed: {e}")),
    }
}

/// `xcr-cli deed-list`.
fn cmd_deed_list(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    {
        let w_opt = wallet_path.exists().then_some(wallet_path.as_path());
        match cli_list_deeds_and_endorsements(w_opt, node_addr) {
            Ok((arts, atts)) => {
                println!("1-of-1 Bearer Deeds ({}):", arts.len());
                for (aid, _iss, own, col, title, chash) in arts {
                    println!(
                        "  [{col}] `{title}` | owner={} | content={} | id={aid}",
                        own.short_hex(),
                        &chash.to_hex()[..16]
                    );
                }
                println!("Zero-PII Verifiable Endorsements ({}):", atts.len());
                for (id, att, sub, sch, comm, _exp, rev) in atts {
                    println!(
                        "  [{sch}] subject={} | endorser={} | revoked={rev} | commit={} | id={id}",
                        sub.short_hex(),
                        att.short_hex(),
                        &comm.to_hex()[..16]
                    );
                }
            }
            Err(e) => fail(&format!("deed-list failed: {e}")),
        }
    }
}

/// `xcr-cli poll-create`.
fn cmd_poll_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        sub_label,
        timelock_secs,
        param_key,
        param_value,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POLL_CREATE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let dl = now_unix.saturating_add(timelock_secs);
        match cli_create_poll(
            &wallet_path,
            &sub_label,
            &param_key,
            param_value,
            dl,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Proposal Open  : {accepted} ({message})");
                println!("Proposal ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-create failed: {e}")),
        }
    }
}

/// `xcr-cli poll-delegate`.
fn cmd_poll_delegate(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POLL_DELEGATE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_poll_delegate(&wallet_path, &recipient, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("delegate Delegated : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-delegate failed: {e}")),
        }
    }
}

/// `xcr-cli poll-vote`.
fn cmd_poll_vote(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        vote_choice,
        ..
    } = opts.clone();
    {
        match cli_poll_vote(&wallet_path, &contract_id_hex, &vote_choice, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Vote Recorded  : {accepted} ({message})");
                println!("Proposal ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("poll-vote failed: {e}")),
        }
    }
}

/// `xcr-cli poll-list`.
fn cmd_poll_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_list_polls(node_addr) {
        Ok((delegates, props)) => {
            println!(
                "Polls, advisory only ({delegates} active delegate(s), {} poll(s)):",
                props.len()
            );
            for (pid, title, pkey, pval, yes_b, no_b, abs_b, _dl) in props {
                println!(
                    "  `{title}` [{pkey}={pval}] | YES={} | NO={} | ABSTAIN={} | id={pid}",
                    Amount::from_bits(yes_b).format_symbolic(),
                    Amount::from_bits(no_b).format_symbolic(),
                    Amount::from_bits(abs_b).format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("poll-list failed: {e}")),
    };
}

/// `xcr-cli deposit-filter`.
fn cmd_deposit_filter(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        strict_shield,
        allowlist_csv,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SHIELD.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_set_deposit_filter(
            &wallet_path,
            resolved_amount(),
            strict_shield,
            &allowlist_csv,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Deposit filter : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("deposit-filter failed: {e}")),
        }
    }
}

/// `xcr-cli deposit-filter-show [--to <@handle or address>]`: your deposit filter, or someone
/// else's.
fn cmd_deposit_filter_show(opts: &CliOpts) {
    let owner = if opts.recipient.trim().is_empty() {
        let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
            .unwrap_or_else(|e| fail(&format!("deposit-filter-show failed: {e}")));
        xcr_sdk::pocket_keypair(&seed).address()
    } else {
        xcr_cli::cli_resolve_pocket_address(&opts.recipient, opts.node_addr)
            .unwrap_or_else(|e| fail(&format!("deposit-filter-show failed: {e}")))
    };
    match xcr_cli::deposit_filter::get_deposit_filter(owner, opts.node_addr) {
        Ok(f) => {
            println!("Deposit filter : {}", f.summary());
            if f.active && !f.only_approved {
                println!("Minimum        : {}", f.min_deposit.format_display());
            }
            for a in &f.allowlist {
                println!("Approved       : {}", xcr_types::hex_encode(a.as_bytes()));
            }
        }
        Err(e) => fail(&format!("deposit-filter-show failed: {e}")),
    }
}

/// `xcr-cli deposit-filter-clear`: turns your deposit filter off.
fn cmd_deposit_filter_clear(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("deposit-filter-clear failed: {e}")));
    let salt = xcr_sdk::random_salt16("XCR.CLI.DEPOSIT_FILTER_CLEAR.V1");
    match xcr_cli::deposit_filter::clear_deposit_filter_with_seed(&seed, salt, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
            println!("Deposit filter : off. You accept payments of any size from anyone.")
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            fail(&format!("deposit-filter-clear refused: {message}"))
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("deposit-filter-clear failed: {e}")),
    }
}

/// After a refused payment, says plainly if the recipient's deposit filter refused it.
fn explain_deposit_filter_refusal(
    accepted: bool,
    message: &str,
    recipient: &str,
    node_addr: SocketAddr,
) {
    if accepted {
        return;
    }
    let filter = xcr_cli::cli_resolve_pocket_address(recipient, node_addr)
        .ok()
        .and_then(|a| xcr_cli::deposit_filter::get_deposit_filter(a, node_addr).ok());
    if let Some(why) = xcr_cli::deposit_filter::explain_refusal(message, recipient, filter.as_ref())
    {
        println!("{why}");
    }
}

/// `xcr-cli ln-gen-invoice`.
fn cmd_ln_gen_invoice(opts: &CliOpts) {
    let CliOpts {
        memo,
        timelock_secs,
        asset_supply,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.LN_GEN.V1", &[&os_ent]).0;
        let desc = if memo.is_empty() {
            "Lightning <-> XCR Atomic Swap"
        } else {
            memo.as_str()
        };
        match cli_generate_bolt11_swap_invoice(
            "lnbc",
            asset_supply,
            desc,
            timelock_secs,
            now_unix,
            ent,
        ) {
            Ok((pre_hex, hl_hex, bolt11)) => {
                println!("Preimage (KEEP): {pre_hex}");
                println!("Payment Hash   : {hl_hex}");
                println!("BOLT-11 Invoice: {bolt11}");
            }
            Err(e) => fail(&format!("ln-gen-invoice failed: {e}")),
        }
    }
}

/// `xcr-cli ln-decode`.
fn cmd_ln_decode(opts: &CliOpts) {
    let CliOpts { invoice_id, .. } = opts.clone();
    match cli_decode_bolt11(&invoice_id) {
        Ok(inv) => {
            println!("Network HRP    : {}", inv.network);
            println!("Amount (msat)  : {:?}", inv.amount_msat);
            println!("Payment Hash   : {}", inv.payment_hash);
            println!("Description    : {}", inv.description);
            println!("Expiry (secs)  : {}", inv.expiry_secs);
        }
        Err(e) => fail(&format!("ln-decode failed: {e}")),
    };
}

/// `xcr-cli ln-swap-lock`.
fn cmd_ln_swap_lock(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        invoice_id,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.LN_LOCK.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_lock_xcr_to_bolt11(
            &wallet_path,
            &recipient,
            resolved_amount(),
            &invoice_id,
            timelock_secs,
            now_unix,
            salt,
            node_addr,
        ) {
            Ok((
                inv,
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    amount,
                    new_state_root,
                    message,
                },
            )) => {
                println!("LN Swap Locked : {accepted} ({message})");
                println!("Escrow ID      : {contract_id}");
                println!("Payment Hash   : {}", inv.payment_hash);
                println!("Locked XCR     : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("ln-swap-lock failed: {e}")),
        }
    }
}

/// `xcr-cli btc-htlc-script`.
fn cmd_btc_htlc_script(opts: &CliOpts) {
    let CliOpts {
        use_testnet,
        memo,
        pubkey_hex,
        hashlock_hex,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    {
        let locktime = now_unix.saturating_add(timelock_secs) as u32;
        match cli_build_btc_p2wsh_swap_address(
            !use_testnet,
            &hashlock_hex,
            &pubkey_hex,
            &memo,
            locktime,
        ) {
            Ok((script_hex, btc_addr)) => {
                println!("BTC P2WSH Addr : {btc_addr}");
                println!("Witness Script : {script_hex}");
                println!("CLTV Locktime  : {locktime}");
            }
            Err(e) => fail(&format!("btc-htlc-script failed: {e}")),
        }
    }
}

/// `xcr-cli raw-lane-hex`.
fn cmd_raw_lane_hex(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        lane_id,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_export_signed_raw_lane_hex(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            node_addr,
        ) {
            Ok((tx_id, raw_hex)) => {
                println!("Signed Tx ID   : {tx_id}");
                println!("Raw Tx Hex     : {raw_hex}");
            }
            Err(e) => fail(&format!("raw-lane-hex failed: {e}")),
        }
    }
}

/// `xcr-cli unlock-genesis`.
fn cmd_unlock_genesis(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts {
        node_addr,
        memo,
        hashlock_hex,
        ..
    } = opts.clone();
    match cli_unlock_mainnet_genesis(&hashlock_hex, &memo, node_addr) {
        Ok(NodeRpcResponse::GenesisUnlocked {
            unlocked,
            active_epoch,
            epoch0_seed,
            message,
        }) => {
            println!("Genesis Unlocked : {unlocked}");
            println!("Active Epoch     : {}", active_epoch.0);
            println!("Epoch 0 Seed     : {epoch0_seed}");
            println!("Status Message   : {message}");
            if !unlocked {
                process::exit(3);
            }
        }
        Ok(other) => fail(&format!("unexpected reply: {other:?}")),
        Err(e) => fail(&format!("unlock-genesis failed: {e}")),
    };
}

/// `xcr-cli pocket-id`.
fn cmd_pocket_id(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_pocket_identity(&wallet_path) {
        Ok((addr, pk_hex66)) => {
            println!("Pocket Address : {}", xcr_types::Hash32(addr.0));
            println!("Short Pocket   : {}", addr.short_hex());
            println!("PubKey (66-hex): {pk_hex66}");
        }
        Err(e) => fail(&format!("pocket-id failed: {e}")),
    };
}

/// `xcr-cli release-sign`.
fn cmd_release_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        bundle_path,
        memo,
        query_arg,
        param_key,
        param_value,
        multisig_policy_uri,
        protocol_version_arg,
        required_by_epoch_arg,
        ..
    } = opts.clone();
    {
        let ver = if param_key == "min_relay_fee_bits" {
            xcr_types::FULL_VERSION
        } else {
            param_key.as_str()
        };
        let bnum = if param_value == 500 {
            xcr_types::BUILD_NUMBER
        } else {
            param_value
        };
        match cli_release_sign_manifest(
            &wallet_path,
            &bundle_path,
            &ReleaseDetails {
                version: ver,
                build_number: bnum,
                download_url: &query_arg,
                notes: &memo,
                protocol: xcr_sdk::ReleaseProtocol {
                    protocol_version: protocol_version_arg.max(1),
                    required_by_epoch: required_by_epoch_arg,
                },
            },
            Some(&multisig_policy_uri),
        ) {
            Ok((_pk_hex, manifest_txt)) => {
                print!("{manifest_txt}");
            }
            Err(e) => fail(&format!("release-sign failed: {e}")),
        }
    }
}

/// `xcr-cli release-policy --threshold <k> --members <key,key,...> [--pubkey <64-hex>]`.
fn cmd_release_policy(opts: &CliOpts) {
    let CliOpts {
        threshold,
        multisig_members_csv,
        pubkey_hex,
        ..
    } = opts.clone();
    match xcr_cli::release_cli::cli_release_policy(
        threshold,
        &multisig_members_csv,
        Some(&pubkey_hex),
    ) {
        Ok((policy_uri, authority)) => {
            println!("Release policy (share with every member): {policy_uri}");
            println!(
                "Classical release key                   : {}",
                authority.classical_pubkey_hex()
            );
            println!(
                "Release authority key (pin this)        : {}",
                authority.authority_key_hex()
            );
            println!(
                "Every release needs {threshold} members to run `release-cosign` on its manifest."
            );
        }
        Err(e) => fail(&format!("release-policy failed: {e}")),
    }
}

/// The manifest file of `release-cosign` and `release-combine`: `--manifest`, else `--out`.
fn release_manifest_arg(opts: &CliOpts, cmd: &str) -> PathBuf {
    opts.manifest_path
        .clone()
        .or_else(|| opts.out_path.clone())
        .unwrap_or_else(|| fail(&format!("{cmd} needs --manifest <file>")))
}

/// `xcr-cli release-cosign --wallet <file> --policy <xcrmsig1_...> --manifest <file>`.
fn cmd_release_cosign(opts: &CliOpts) {
    let manifest = release_manifest_arg(opts, "release-cosign");
    match xcr_cli::release_cli::cli_release_cosign(
        &opts.wallet_path,
        &opts.multisig_policy_uri,
        &manifest,
        Some(&opts.pubkey_hex),
    ) {
        Ok((description, share_uri)) => {
            println!("Signed as a member of the release policy:");
            println!("{description}");
            println!("Member signature (send to the combiner): {share_uri}");
        }
        Err(e) => fail(&format!("release-cosign failed: {e}")),
    }
}

/// `xcr-cli release-combine --policy <xcrmsig1_...> --signatures <share,share,...> --manifest <file>`.
/// Rewrites the manifest file with the policy's signature attached.
fn cmd_release_combine(opts: &CliOpts) {
    let manifest = release_manifest_arg(opts, "release-combine");
    match xcr_cli::release_cli::cli_release_combine(
        &opts.multisig_policy_uri,
        &opts.multisig_signatures_csv,
        &manifest,
        Some(&opts.pubkey_hex),
    ) {
        Ok(text) => {
            std::fs::write(&manifest, &text)
                .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", manifest.display())));
            println!("Signed Manifest Saved : {}", manifest.display());
        }
        Err(e) => fail(&format!("release-combine failed: {e}")),
    }
}

/// `xcr-cli liquidity-add`.
fn cmd_liquidity_add(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        asset_supply,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let is_rem = cmd == "liquidity-remove";
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POOL_LIQUIDITY.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let xcr_arg = if is_rem {
            amount_override.unwrap_or(Amount::ZERO)
        } else {
            resolved_amount()
        };
        match cli_pool_liquidity(
            &wallet_path,
            is_rem,
            &contract_id_hex,
            xcr_arg,
            asset_supply,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Pool liquidity : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// `xcr-cli swap`.
fn cmd_swap(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        asset_supply,
        dex_sell,
        min_out_units,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.BEST_PRICE_SWAP.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let is_buy = !dex_sell;
        let amt_in = if is_buy {
            resolved_amount().bits()
        } else {
            asset_supply
        };
        match cli_best_price_swap(
            &wallet_path,
            &contract_id_hex,
            is_buy,
            amt_in,
            min_out_units,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Hybrid Router  : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("swap failed: {e}")),
        }
    }
}

/// `xcr-cli liquidity-list`.
fn cmd_liquidity_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    let cmd = opts.cmd.as_str();
    match cli_get_pools_and_prices(node_addr) {
        Ok((pools, feeds)) => {
            println!("Liquidity pools ({}):", pools.len());
            for (aid, ticker, rxcr, rast, lp) in pools {
                println!(
                    "  [{ticker}] reserve_xcr={} | reserve_asset={rast} | lp_shares={lp} | id={aid}",
                    rxcr.format_symbolic()
                );
            }
            println!("Reference prices ({}):", feeds.len());
            for (fid, med, cnt, ts) in feeds {
                println!(
                    "  [{fid}] median={}.{:06} | reporters={cnt} | updated={ts}",
                    med / 1_000_000,
                    med % 1_000_000
                );
            }
        }
        Err(e) => fail(&format!("{cmd} failed: {e}")),
    };
}

/// `xcr-cli price-report`.
fn cmd_price_report(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        param_value,
        feed_id,
        now_unix,
        ..
    } = opts.clone();
    {
        match cli_submit_price_report(&wallet_path, &feed_id, param_value, now_unix, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Price report   : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("price-report failed: {e}")),
        }
    }
}

/// `xcr-cli pay-local-currency`.
fn cmd_pay_local_currency(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        feed_id,
        fiat_cents,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.LOCAL_CURRENCY_PAY.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_local_currency_pay(
            &wallet_path,
            &recipient,
            &feed_id,
            fiat_cents,
            resolved_amount(),
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Fiat Invoice   : {accepted} ({message})");
                println!("Settled XCR    : {}", amount.format_symbolic());
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("pay-local-currency failed: {e}")),
        }
    }
}

/// `xcr-cli pay-free`.
fn cmd_pay_free(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    match cli_free_transfer(
        &wallet_path,
        &recipient,
        resolved_amount(),
        now_unix,
        node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("Zero-Fee Pay   : {accepted} ({message})");
            explain_deposit_filter_refusal(accepted, &message, &recipient, node_addr);
            println!("Paid Amount    : {}", amount.format_symbolic());
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("pay-free failed: {e}")),
    };
}

/// `xcr-cli held-payment-create`.
fn cmd_held_payment_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.HELD_PAYMENT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_held_payment_create(
            &wallet_path,
            &recipient,
            resolved_amount(),
            exp,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("HeldPayment Open : {accepted} ({message})");
                println!("Claim ID       : {contract_id}");
                println!("Locked Amount  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("held-payment-create failed: {e}")),
        }
    }
}

/// `xcr-cli held-payment-claim`.
fn cmd_held_payment_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_held_payment_claim(&wallet_path, &contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("HeldPayment Swept: {accepted} ({message})");
            println!("Claim ID       : {contract_id}");
            println!("Credited Amount: {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("held-payment-claim failed: {e}")),
    };
}

/// `xcr-cli drop-create`.
fn cmd_drop_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        split_ways,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let sec = domain_hash("XCR.CLI.DROP_SECRET.V1", &[&os_ent]).0;
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_drop_create(
            &wallet_path,
            resolved_amount(),
            split_ways as u16,
            sec,
            exp,
            node_addr,
        ) {
            Ok((
                uri,
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    new_state_root,
                    message,
                    ..
                },
            )) => {
                println!("Drop created  : {accepted} ({message})");
                println!("Shareable Link : {uri}");
                println!("Drop ID        : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("drop-create failed: {e}")),
        }
    }
}

/// `xcr-cli drop-claim`.
fn cmd_drop_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        voucher_uri,
        ..
    } = opts.clone();
    match cli_drop_claim(&wallet_path, &voucher_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            amount,
            new_state_root,
            message,
            ..
        }) => {
            println!("Drop claimed  : {accepted} ({message})");
            println!("Claimed Share  : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("drop-claim failed: {e}")),
    };
}

/// `xcr-cli burn-xcr`.
fn cmd_burn_xcr(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        memo,
        contract_id_hex,
        asset_supply,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let is_asset = cmd == "burn-token";
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.BURN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let amt_u64 = if is_asset {
            asset_supply
        } else {
            resolved_amount().bits()
        };
        match cli_burn_with_receipt(
            &wallet_path,
            is_asset.then_some(contract_id_hex.as_str()),
            amt_u64,
            &memo,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Burn receipt   : {accepted} ({message})");
                println!("Burn Receipt ID: {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// `xcr-cli presigned-prepare`.
fn cmd_presigned_prepare(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        lane_id,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_presigned_prepare(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            node_addr,
        ) {
            Ok(uri) => println!("Unsigned pre-signed transfer: {uri}"),
            Err(e) => fail(&format!("presigned-prepare failed: {e}")),
        }
    }
}

/// `xcr-cli presigned-broadcast`.
fn cmd_presigned_broadcast(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        unsigned_uri,
        signed_uri,
        ..
    } = opts.clone();
    match cli_presigned_broadcast(&unsigned_uri, &signed_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("Pre-signed transfer settled: {accepted} ({message})");
            println!("Paid Amount    : {}", amount.format_symbolic());
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("presigned-broadcast failed: {e}")),
    };
}

/// `xcr-cli restricted-key-bind`.
fn cmd_restricted_key_bind(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        pubkey_hex,
        role_arg,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.RESTRICTED_KEY_BIND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_bind_restricted_key(&wallet_path, &pubkey_hex, &role_arg, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("RestrictedKey Bound: {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("restricted-key-bind failed: {e}")),
        }
    }
}

/// `xcr-cli restricted-key-poll-vote`.
fn cmd_restricted_key_poll_vote(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        vote_choice,
        owner_arg,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.RESTRICTED_KEY_POLL_VOTE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_restricted_key_poll_vote(
            &wallet_path,
            &owner_arg,
            &contract_id_hex,
            &vote_choice,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("RestrictedKey Vote : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("restricted-key-poll-vote failed: {e}")),
        }
    }
}

fn cmd_vault_deposit(opts: &CliOpts) {
    let amount = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    let tl_ms = if opts.timelock_secs == 3_600 {
        xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        opts.timelock_secs.saturating_mul(1_000)
    };
    match xcr_cli::vault_and_legacy_cli::cli_vault_deposit(
        &opts.wallet_path,
        amount,
        tl_ms,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Deposit : {accepted} ({message})");
            println!("Amount               : {}", amount.format_symbolic());
            println!("Tx ID                : {contract_id}");
            println!("State Root           : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-deposit failed: {e}")),
    }
}

fn cmd_vault_withdraw(opts: &CliOpts) {
    let amount = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    match xcr_cli::vault_and_legacy_cli::cli_vault_withdraw(
        &opts.wallet_path,
        Some(&opts.recipient),
        amount,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Withdrawal Queued : {accepted} ({message})");
            println!("Tx ID                          : {contract_id}");
            println!("State Root                     : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-withdraw failed: {e}")),
    }
}

fn cmd_vault_cancel(opts: &CliOpts) {
    match xcr_cli::vault_and_legacy_cli::cli_vault_cancel(
        &opts.wallet_path,
        opts.sub_id,
        opts.use_guardian,
        opts.now_unix,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Emergency Cancel : {accepted} ({message})");
            println!("Tx ID                         : {contract_id}");
            println!("State Root                    : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-cancel failed: {e}")),
    }
}

fn cmd_vault_status(opts: &CliOpts) {
    match xcr_cli::vault_and_legacy_cli::cli_vault_status(&opts.wallet_path, opts.node_addr) {
        Ok(info) => {
            println!("Owner Pocket         : {}", info.owner);
            println!("Safety Vault Balance : {}", info.balance.format_symbolic());
            println!("Timelock             : {} s", info.timelock_ms / 1_000);
            println!("WOTS+ Guardian Ready : {}", info.has_active_guardian);
            println!("Pending Withdrawals  : {}", info.pending.len());
            for (wid, dest, amt, unlock_ms) in &info.pending {
                let rem_s = unlock_ms.saturating_sub(info.now_ms) / 1_000;
                println!(
                    "  #{wid} -> {dest}: {} (unlocks in {rem_s}s)",
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("vault-status failed: {e}")),
    }
}

fn cmd_legacy_set(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-set failed loading wallet: {e}")));
    let raw_specs = if !opts.legacy_recipients.is_empty() {
        opts.legacy_recipients.join(";")
    } else {
        opts.batch_spec.clone()
    };
    let specs = xcr_cli::vault_and_legacy_cli::parse_legacy_recipient_specs(&raw_specs)
        .unwrap_or_else(|e| fail(&format!("legacy-set invalid recipients: {e}")));
    let policy = xcr_cli::vault_and_legacy_cli::build_legacy_policy_from_specs(
        &seed,
        Some(&opts.wallet_path),
        &specs,
        opts.inactivity_epochs,
        opts.grace_epochs,
        opts.deeds_recipient_index,
        opts.node_addr,
    )
    .unwrap_or_else(|e| fail(&format!("legacy-set failed building policy: {e}")));
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    match xcr_cli::vault_and_legacy_cli::set_legacy_policy_with_seed(
        &seed,
        Some(policy),
        fee,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Heartbeat Legacy Split Saved : {accepted} ({message})");
            println!(
                "Privacy Guarantee            : Beneficiaries cannot see or detect this plan while you are alive."
            );
            println!("Tx ID                        : {contract_id}");
            println!("State Root                   : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-set failed: {e}")),
    }
}

fn cmd_legacy_clear(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-clear failed loading wallet: {e}")));
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    match xcr_cli::vault_and_legacy_cli::set_legacy_policy_with_seed(
        &seed,
        None,
        fee,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("Heartbeat Legacy Split Cleared : {accepted} ({message})");
            println!("Tx ID                          : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-clear failed: {e}")),
    }
}

fn cmd_legacy_ping(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-ping failed loading wallet: {e}")));
    match xcr_cli::vault_and_legacy_cli::heartbeat_ping_with_seed(&seed, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("Heartbeat Check-In : {accepted} ({message})");
            println!("Tx ID              : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-ping failed: {e}")),
    }
}

fn cmd_legacy_begin_claim(opts: &CliOpts) {
    let target = xcr_cli::cli_resolve_pocket_address(&opts.owner_arg, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("pass `--owner <address>`: {e}")));
    match xcr_cli::vault_and_legacy_cli::begin_legacy_claim(target, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("Begin Legacy Claim : {accepted} ({message})");
            println!("Tx ID              : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-begin-claim failed: {e}")),
    }
}

fn cmd_legacy_cancel_claim(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-cancel-claim failed loading wallet: {e}")));
    let res = if opts.use_guardian {
        let dir = opts
            .wallet_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let net_tag = match xcr_cli::cli_network() {
            xcr_consensus::NetworkProfile::Mainnet => "mainnet",
            xcr_consensus::NetworkProfile::TestnetBeta => "practice",
            xcr_consensus::NetworkProfile::LocalDevnet => "devnet",
        };
        let ctx = xcr_cli::payments::PaymentsCtx {
            seed: Some(seed),
            node: opts.node_addr,
            dir,
            network: net_tag,
            now_unix: opts.now_unix,
        };
        xcr_cli::vault_and_legacy_cli::cancel_legacy_claim_with_seed(
            &seed,
            Some(&ctx),
            opts.node_addr,
        )
    } else {
        xcr_cli::vault_and_legacy_cli::cancel_legacy_claim_with_seed(&seed, None, opts.node_addr)
    };
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("Legacy Claim Vetoed : {accepted} ({message})");
            println!("Tx ID               : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-cancel-claim failed: {e}")),
    }
}

fn cmd_legacy_finalize(opts: &CliOpts) {
    let target = xcr_cli::cli_resolve_pocket_address(&opts.owner_arg, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("pass `--owner <address>`: {e}")));
    match xcr_cli::vault_and_legacy_cli::finalize_legacy_distribution(target, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            message,
            ..
        }) => {
            println!("Finalize Legacy Distribution : {accepted} ({message})");
            println!(
                "Distributed Public XCR       : {}",
                amount.format_symbolic()
            );
            println!("Tx ID                        : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-finalize failed: {e}")),
    }
}

fn cmd_legacy_status(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-status failed loading wallet: {e}")));
    let owner = xcr_sdk::pocket_keypair(&seed).address();
    match xcr_cli::vault_and_legacy_cli::fetch_legacy_owner_status(&owner, opts.node_addr) {
        Ok(st) => {
            println!("Owner Pocket        : {}", st.owner);
            println!("Active Plan         : {}", st.has_policy);
            println!("Recipients (blinded): {}", st.recipient_count);
            println!("Inactivity Window   : {} epochs", st.inactivity_epochs);
            println!("Live-Veto Grace     : {} epochs", st.grace_epochs);
            println!("Last Active Epoch   : {}", st.last_active_epoch);
            println!("Current Chain Epoch : {}", st.active_epoch);
            if let Some(started) = st.claim_started_epoch {
                println!(
                    "ALERT: Legacy claim is in grace (started epoch {started})! Run `xcr-cli legacy-cancel-claim` to veto."
                );
            }
            if let Some(fin) = st.finalized_epoch {
                println!("Finalized Epoch     : {fin}");
            }
        }
        Err(e) => fail(&format!("legacy-status failed: {e}")),
    }
}

fn cmd_legacy_export_executor_card(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path).unwrap_or_else(|e| {
        fail(&format!(
            "legacy-export-executor-card failed loading wallet: {e}"
        ))
    });
    let (owner, key_uri) = xcr_cli::vault_and_legacy_cli::export_executor_card(&seed);
    println!("=== CREDITS 4.0 SHIELDED POOL EXECUTOR CARD (NO SPEND KEY) ===");
    println!("Owner Account     : {owner}");
    println!("Legacy Sweep Key  : {key_uri}");
    println!(
        "Note: This card CANNOT spend funds while you are alive. After your Legacy Split finalizes,"
    );
    println!(
        "anyone holding it can run `xcr-cli legacy-sweep-pool --owner {owner} --executor-key <KEY>`"
    );
    println!(
        "to sweep private shielded pool notes strictly into your on-chain beneficiary percentages."
    );
}

fn cmd_legacy_sweep_pool(opts: &CliOpts) {
    let target = xcr_cli::cli_resolve_pocket_address(&opts.owner_arg, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("pass `--owner <address>`: {e}")));
    let key_uri = if !opts.executor_key_uri.trim().is_empty() {
        opts.executor_key_uri.trim().to_owned()
    } else {
        opts.viewing_key.trim().to_owned()
    };
    if key_uri.is_empty() {
        fail("pass `--executor-key xcrlegacy1_...`");
    }
    match xcr_cli::vault_and_legacy_cli::sweep_legacy_pool(&key_uri, target, opts.node_addr) {
        Ok(batches) if batches.is_empty() => {
            println!("No unspent shielded notes remaining for {target}.");
        }
        Ok(batches) => {
            for (idx, (amt, resp)) in batches.iter().enumerate() {
                println!(
                    "Sweep Batch #{}: {} -> {resp:?}",
                    idx + 1,
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("legacy-sweep-pool failed: {e}")),
    }
}

fn cmd_legacy_scan(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-scan failed loading wallet: {e}")));
    match xcr_cli::vault_and_legacy_cli::scan_and_optionally_claim_finalized_legacies_with_seed(
        &seed,
        Some(&opts.wallet_path),
        true,
        opts.node_addr,
    ) {
        Ok(found) if found.is_empty() => {
            println!("No finalized Legacy gifts found for this wallet.");
        }
        Ok(found) => {
            for item in found {
                println!(
                    "From {} (finalized epoch {}, share {}.{:02}%):",
                    item.deceased_owner,
                    item.finalized_epoch,
                    item.share_bps / 100,
                    item.share_bps % 100
                );
                println!("  Stealth Destination : {}", item.one_time_address);
                println!(
                    "  Claimed Now         : {} ({})",
                    item.claimed,
                    item.claimed_amount.format_symbolic()
                );
                if !item.personal_note.is_empty() {
                    println!("  Personal Message    : \"{}\"", item.personal_note);
                }
            }
        }
        Err(e) => fail(&format!("legacy-scan failed: {e}")),
    }
}

/// `xcr-cli unlock-genesis-headers --headers <hex> | --headers-file <path>`.
fn cmd_unlock_genesis_headers(opts: &CliOpts) {
    use xcr_cli::vault_and_legacy_cli::{
        parse_genesis_header_chain_hex, read_genesis_header_chain_file, unlock_genesis_with_headers,
    };
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let headers = match (
        &opts.genesis_headers_file,
        opts.genesis_headers_hex.is_empty(),
    ) {
        (Some(path), true) => read_genesis_header_chain_file(path),
        (None, false) => parse_genesis_header_chain_hex(&opts.genesis_headers_hex),
        _ => fail(
            "unlock-genesis-headers needs exactly one of --headers <hex> or --headers-file <path>",
        ),
    };
    let headers = match headers {
        Ok(headers) => headers,
        Err(e) => fail(&format!("unlock-genesis-headers failed: {e}")),
    };
    match unlock_genesis_with_headers(headers, opts.node_addr) {
        Ok(NodeRpcResponse::GenesisUnlocked {
            unlocked,
            active_epoch,
            epoch0_seed,
            message,
        }) => {
            println!("Unlock Genesis With Bitcoin Headers : {unlocked} ({message})");
            println!("Active Epoch                        : {}", active_epoch.0);
            println!("Epoch 0 Seed                        : {epoch0_seed}");
            if !unlocked {
                process::exit(3);
            }
        }
        Ok(other) => fail(&format!("unexpected reply: {other:?}")),
        Err(e) => fail(&format!("unlock-genesis-headers failed: {e}")),
    }
}

fn cmd_node_release_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        bundle_path,
        target_arg,
        param_key,
        param_value,
        protocol_version_arg,
        required_by_epoch_arg,
        grace_epochs,
        query_arg,
        memo,
        out_path,
        manifest_path,
        ..
    } = opts.clone();
    let ver = if param_key == "min_relay_fee_bits" {
        xcr_types::FULL_VERSION
    } else {
        param_key.as_str()
    };
    let bnum = if param_value == 500 {
        xcr_types::BUILD_NUMBER
    } else {
        param_value
    };
    let window = if grace_epochs == xcr_sdk::DEFAULT_LEGACY_GRACE_EPOCHS {
        1_440
    } else {
        grace_epochs
    };
    match xcr_cli::node_update_cli::cli_node_release_sign(
        &wallet_path,
        &bundle_path,
        &target_arg,
        ver,
        bnum,
        protocol_version_arg,
        required_by_epoch_arg,
        window,
        &query_arg,
        &memo,
    ) {
        Ok(summary) => {
            let dest = manifest_path.or(out_path);
            if let Some(path) = dest {
                std::fs::write(&path, &summary.manifest_text)
                    .unwrap_or_else(|e| fail(&format!("failed writing {}: {e}", path.display())));
                println!("Signed Manifest Saved : {}", path.display());
                println!("Classical PubKey      : {}", summary.classical_pubkey_hex);
                println!("Quantum-Safe Key      : {}", summary.authority_key_hex);
                println!(
                    "Version / Build       : {} (build {}, protocol v{})",
                    summary.manifest.version,
                    summary.manifest.build_number,
                    summary.manifest.protocol_version
                );
                for (tgt, art) in &summary.manifest.artifacts {
                    println!(
                        "Artifact [{}] : {} bytes ({} chunks, root={})",
                        tgt.as_str(),
                        art.byte_len,
                        art.total_chunks(),
                        art.chunk_merkle_root
                    );
                }
            } else {
                print!("{}", summary.manifest_text);
            }
        }
        Err(e) => fail(&format!("node-release-sign failed: {e}")),
    }
}

fn cmd_node_release_seed(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts {
        node_addr,
        node_list,
        manifest_path,
        bundle_path,
        target_arg,
        ..
    } = opts.clone();
    let Some(mpath) = manifest_path else {
        fail("pass `--manifest <XCR_NODE_RELEASE_V1 file>` and `--bundle <xcr-node binary>`");
    };
    let targets: Vec<SocketAddr> = if node_list.is_empty() {
        vec![node_addr]
    } else {
        node_list.to_vec()
    };
    for peer in targets {
        match xcr_cli::node_update_cli::cli_node_release_seed(
            &mpath,
            &bundle_path,
            &target_arg,
            peer,
        ) {
            Ok((build, tgt, chunks, msg)) => {
                println!(
                    "Seeded Node Release -> {peer} : build {build} [{tgt}] ({chunks} x 32 KiB chunks) — {msg}"
                );
            }
            Err(e) => fail(&format!("node-release-seed to {peer} failed: {e}")),
        }
    }
}

fn cmd_node_update_status(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match xcr_cli::node_update_cli::cli_node_update_status(node_addr) {
        Ok(st) => {
            println!(
                "Running Version / Build : {} (build {}, protocol v{}, max known v{})",
                st.current_version, st.current_build, st.protocol_version, st.max_known_version
            );
            println!("Active Epoch            : {}", st.active_epoch);
            println!("Auto-Update Mode        : {}", st.auto_update_mode);
            if st.latest_seen_build > 0 {
                println!("Latest Seen Release     : build {}", st.latest_seen_build);
                println!(
                    "Canary Wave / Unlock    : {} (unlocks at epoch {})",
                    st.canary_wave, st.rollout_unlock_epoch
                );
            } else {
                println!("Latest Seen Release     : none announced on mesh");
            }
            if st.staged_ready_build > 0 {
                println!(
                    "Staged & Pre-Flight OK  : build {} (--self-check passed)",
                    st.staged_ready_build
                );
            }
            println!(
                "Peers On Newer Build    : {}/{} connected peers",
                st.peers_ahead_count, st.total_peers
            );
            if !st.signalled_summary.is_empty() {
                println!("Phase B Compute Signals : {}", st.signalled_summary);
            }
        }
        Err(e) => fail(&format!("node-update-status failed: {e}")),
    }
}

fn run_release_verify_cli(cmd: &str, rest: &[String]) -> i32 {
    let mut manifest_path: Option<PathBuf> = None;
    let mut binary_path: Option<PathBuf> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut authority_hex: Option<String> = None;
    let mut target_arg: Option<String> = None;

    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--help" | "-h" => {
                eprintln!(
                    "Usage: xcr-cli {cmd} <manifest-file> [binary-file] [--pubkey <64-hex> --authority <66-hex>] [--target <platform>]"
                );
                return 0;
            }
            "--manifest" if i + 1 < rest.len() => {
                manifest_path = Some(PathBuf::from(&rest[i + 1]));
                i += 2;
            }
            "--bundle" | "--binary" if i + 1 < rest.len() => {
                binary_path = Some(PathBuf::from(&rest[i + 1]));
                i += 2;
            }
            "--pubkey" if i + 1 < rest.len() => {
                pubkey_hex = Some(rest[i + 1].clone());
                i += 2;
            }
            "--authority" if i + 1 < rest.len() => {
                authority_hex = Some(rest[i + 1].clone());
                i += 2;
            }
            "--target" if i + 1 < rest.len() => {
                target_arg = Some(rest[i + 1].clone());
                i += 2;
            }
            "--testnet" | "--mainnet" | "--devnet" => {
                i += 1;
            }
            arg if !arg.starts_with('-') => {
                if manifest_path.is_none() {
                    manifest_path = Some(PathBuf::from(arg));
                } else if binary_path.is_none() {
                    binary_path = Some(PathBuf::from(arg));
                } else {
                    eprintln!("unexpected positional argument `{arg}`");
                    return 2;
                }
                i += 1;
            }
            other => {
                eprintln!("unknown option `{other}` for {cmd}");
                return 2;
            }
        }
    }

    let Some(mpath) = manifest_path else {
        eprintln!(
            "Usage: xcr-cli {cmd} <manifest-file> [binary-file] [--pubkey <64-hex> --authority <66-hex>] [--target <platform>]"
        );
        return 2;
    };

    let res = if cmd == "release-verify" {
        xcr_cli::cli_release_verify_manifest(
            &mpath,
            binary_path.as_deref(),
            pubkey_hex.as_deref(),
            authority_hex.as_deref(),
            target_arg.as_deref(),
        )
    } else {
        xcr_cli::cli_node_release_verify_manifest(
            &mpath,
            binary_path.as_deref(),
            target_arg.as_deref(),
            pubkey_hex.as_deref(),
            authority_hex.as_deref(),
        )
    };
    match res {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_agent_key(opts: &CliOpts) {
    let max_spend = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    let expiry = opts.now_unix.saturating_add(opts.timelock_secs.max(60));
    let allowed = if opts.recipient == "merchant-default" || opts.recipient.trim().is_empty() {
        None
    } else {
        Some(opts.recipient.as_str())
    };
    match cli_issue_limited_key(
        &opts.wallet_path,
        max_spend,
        allowed,
        expiry,
        xcr_crypto::os_random_32(),
        opts.node_addr,
    ) {
        Ok((session_id, uri)) => {
            println!("AI-Agent Scoped Pocket Key (HTTP 402 + MCP ready)");
            println!("Session ID     : {session_id}");
            println!("Max Cap        : {}", max_spend.format_symbolic());
            println!("Expires (unix) : {expiry}");
            println!("Grant URI      : {uri}");
        }
        Err(e) => fail(&format!("agent-key failed: {e}")),
    }
}

fn print_usage() {
    eprintln!(
        "Usage: xcr-cli <status|release-keygen|release-authority|release-sign|release-policy|release-cosign|release-combine|release-verify|node-release-verify|agent-key|node-update-status|node-release-sign|node-release-seed|init-wallet|encrypt-wallet|decrypt-wallet|split-backup|combine-backup|export-pubkey|cold-prepare|cold-sign|cold-broadcast|pay|pay-multi|split-bill|sub-add|sub-list|sub-cancel|sub-run|balance|history|tax-export|prove-address|check-seed|move-wallet|verify-address-proof|watch|inspect|stealth-address|invoice|scan|claim-stealth|voucher-create|voucher-claim|backup|recover|alias-set|resolve|light-verify|vault-deposit|vault-withdraw|vault-cancel|vault-status|legacy-set|legacy-clear|legacy-ping|legacy-begin-claim|legacy-cancel-claim|legacy-finalize|legacy-status|legacy-export-executor-card|legacy-sweep-pool|legacy-scan|unlock-genesis-headers|bench|attack-audit|shutdown|reserves-build|reserves-verify|pay-with-receipt|receipt-accept|receipts|refund|send-cancellable|cancel-send|pending-sends> [options]"
    );
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    process::exit(1);
}
