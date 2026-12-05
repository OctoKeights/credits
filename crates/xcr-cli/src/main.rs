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

mod cancellable_cmds;
mod cash_link_cli;
mod commands;
mod copilot_cmds;
mod group_tab_cmds;
mod innocence_cli;
mod merchant_cli;
mod passphrase_input;
mod sos_cmds;

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::audit_bench::{run_adversarial_attack_suite, run_tps_benchmark};
use xcr_cli::{
    cli_paychan_tick_offline, cli_paychan_tick_subbit_offline, cli_presigned_sign_offline,
    cli_release_keygen,
};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::Amount;

use commands::{
    bitcoin_swaps::*, cold_signing::*, deeds::*, escrow::*, held_payments_and_drops::*,
    key_change::*, lanes_and_bundles::*, multisig::*, names::*, node::*, pay::*,
    payouts_and_subscriptions::*, polls_and_deposit_filter::*, pools_and_prices::*,
    presigned_and_restricted::*, records::*, release::*, script_vaults_and_tokens::*,
    shielded_pool::*, stealth::*, trading::*, vault_and_legacy::*, wallet::*,
};

/// Everything `main` parses from the command line, handed to each command.
#[derive(Clone)]
struct CliOpts {
    cmd: String,
    node_addr: SocketAddr,
    node_list: Vec<SocketAddr>,
    use_testnet: bool,
    /// The `--wallet` file, with how to get its passphrase.
    wallet_path: xcr_cli::WalletFile,
    bundle_path: PathBuf,
    amount_override: Option<Amount>,
    chips: u64,
    recipient: String,
    memo: String,
    viewing_key: String,
    invoice_id: String,
    voucher_uri: String,
    handle_arg: String,
    /// Where passphrases come from: the terminal, or `--password-stdin`.
    passphrases: passphrase_input::PassphraseInput,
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
    /// `release-policy --replaces <classical>:<authority>`: the release authority to replace.
    replaces_authority: String,
    /// `node-release-signal --data-dir`: the data folder of the node whose key signs.
    node_data_dir: Option<PathBuf>,
    /// `node-release-signal --source-tree-root` and `--toolchain-digest` (64 hex each).
    source_tree_root_hex: String,
    toolchain_digest_hex: String,
    /// `node-release-signal --built-binary`: the binary this miner rebuilt, checked against the manifest.
    built_binary: Option<PathBuf>,
    multisig_members_csv: String,
    /// `release-key-create`, `release-key-update`, and `release-key-remove`: the key custodian
    /// authentication key to add, replace, or drop.
    custodian_key: String,
    /// `release-key-update --new-key`: the replacement key custodian authentication key.
    new_custodian_key: String,
    multisig_signatures_csv: String,
    hashlock_hex: String,
    preimage_hex: String,
    contract_id_hex: String,
    timelock_secs: u64,
    check_uri: String,
    reading_uri: String,
    tranche_specs: Vec<String>,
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
    /// `--public`: pay a public address publicly, an explicit choice (`docs/ZK_COMPLIANCE.md` §2).
    public_payment: bool,
    /// `escape-key-register --escape-only`: only the escape key may change the account's key.
    escape_only: bool,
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
    /// `release-sign --artifact <target> <url> <file>`, once per extra platform.
    release_artifacts: Vec<(String, String, PathBuf)>,
    /// `release-archives-sign --tag <tag>`: the release tag.
    release_tag: String,
    /// `release-archives-sign --channel <channel>`: the channel the release goes out on.
    release_channel: String,
    /// `release-archives-sign --archive <target> <file>`, once per archive.
    release_archives: Vec<(String, PathBuf)>,
    protocol_version_arg: u16,
    required_by_epoch_arg: Option<u64>,
    admin_cookie_path: Option<PathBuf>,
    group_name: String,
    group_arg: String,
    member_name: String,
    code_arg: String,
    split_arg: String,
    duress_pin: String,
    sos_tickets: u16,
    sos_first_id: u64,
    sos_delay_secs: u64,
    now_unix: u64,
    /// `--not-before`: the earliest seal time of a pre-signed transfer.
    not_before_unix: Option<u64>,
    /// `--units` (or `--supply`) when it was given: how many units a trade-only key's order
    /// is for. That command takes no default.
    units_arg: Option<u64>,
    /// The limits of a trade-only key, as `restricted-key-bind --role trade` takes them.
    band_args: TradeBandArgs,
}

/// The flags that set a trade-only key's limits. Each is `None` until its flag is given.
#[derive(Clone, Copy, Default)]
struct TradeBandArgs {
    min_sell_bits: Option<u64>,
    max_buy_bits: Option<u64>,
    max_units_day: Option<u64>,
    max_units_order: Option<u64>,
    max_fee_bits: Option<u64>,
    max_fee_bits_day: Option<u64>,
}

/// The number after a flag. A value that is not a whole number stops the command: these flags
/// set limits and times, and a silently replaced typo would set the wrong one.
fn number_flag(flag: &str, value: &str) -> Option<u64> {
    match value.parse() {
        Ok(n) => Some(n),
        Err(_) => fail(&format!("{flag} takes a whole number, got `{value}`")),
    }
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
    // PIN cash links read their own options too (`cash_link_cli.rs`).
    if let Some(code) = cash_link_cli::main_command(&args) {
        process::exit(code);
    }
    // Proofs of Innocence on pool payments read their own options (`innocence_cli.rs`).
    if let Some(code) = innocence_cli::main_command(&args) {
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
    let mut pico_total: Option<u128> = None;
    let mut handle_arg = String::new();
    let mut password_stdin = false;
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
    let mut replaces_authority = String::new();
    let mut node_data_dir: Option<PathBuf> = None;
    let mut source_tree_root_hex = String::new();
    let mut built_binary = None;
    let mut toolchain_digest_hex = String::new();
    let mut multisig_members_csv = String::new();
    let mut custodian_key = String::new();
    let mut new_custodian_key = String::new();
    let mut multisig_signatures_csv = String::new();
    let mut hashlock_hex = String::new();
    let mut preimage_hex = String::new();
    let mut contract_id_hex = String::new();
    let mut timelock_secs: u64 = 3_600;
    let mut check_uri = String::new();
    let mut reading_uri = String::new();
    let mut tranche_specs: Vec<String> = Vec::new();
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
    let mut public_payment = false;
    let mut escape_only = false;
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
    let mut release_artifacts: Vec<(String, String, PathBuf)> = Vec::new();
    let mut release_tag = String::new();
    let mut release_channel = String::new();
    let mut release_archives: Vec<(String, PathBuf)> = Vec::new();
    let mut protocol_version_arg: u16 = 0;
    let mut required_by_epoch_arg: Option<u64> = None;
    let mut admin_cookie_path: Option<PathBuf> = None;
    let mut group_name = String::new();
    let mut group_arg = String::new();
    let mut member_name = String::new();
    let mut code_arg = String::new();
    let mut split_arg = String::new();
    let mut duress_pin = String::new();
    let mut sos_tickets: u16 = xcr_sdk::DEFAULT_SOS_TICKETS;
    let mut sos_first_id: u64 = 0;
    let mut sos_delay_secs: u64 = 0;
    let mut not_before_unix: Option<u64> = None;
    let mut units_arg: Option<u64> = None;
    let mut band_min_sell_bits: Option<u64> = None;
    let mut band_max_buy_bits: Option<u64> = None;
    let mut band_max_units_day: Option<u64> = None;
    let mut band_max_units_order: Option<u64> = None;
    let mut band_max_fee_bits: Option<u64> = None;
    let mut band_max_fee_bits_day: Option<u64> = None;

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
            "--pico" if i + 1 < args.len() => {
                pico_total = Some(args[i + 1].replace('_', "").parse().unwrap_or_else(|_| {
                    fail("--pico must be a whole number of pico-XCR (1,000,000 to the bit)")
                }));
                i += 2;
            }
            // Recovery words rebuild the whole wallet: they are typed at a hidden prompt or
            // piped in (`--password-stdin`), never given on the command line, where every user
            // of the computer can read them in the process list.
            "--words" => fail(
                "--words is not accepted: recovery words on the command line can be read by every user of this computer. Run the command without it and type them at the prompt, or pipe them in with --password-stdin (the wallet's passphrase on the first line, the words on the second).",
            ),
            "--handle" if i + 1 < args.len() => {
                handle_arg = args[i + 1].clone();
                i += 2;
            }
            "--password-stdin" => {
                password_stdin = true;
                i += 1;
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
            "--cards" if i + 1 < args.len() => {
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
            "--replaces" if i + 1 < args.len() => {
                replaces_authority = args[i + 1].clone();
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                node_data_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--source-tree-root" if i + 1 < args.len() => {
                source_tree_root_hex = args[i + 1].clone();
                i += 2;
            }
            "--toolchain-digest" if i + 1 < args.len() => {
                toolchain_digest_hex = args[i + 1].clone();
                i += 2;
            }
            "--built-binary" if i + 1 < args.len() => {
                built_binary = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--members" if i + 1 < args.len() => {
                multisig_members_csv = args[i + 1].clone();
                i += 2;
            }
            "--key" if i + 1 < args.len() => {
                custodian_key = args[i + 1].clone();
                i += 2;
            }
            "--new-key" if i + 1 < args.len() => {
                new_custodian_key = args[i + 1].clone();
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
            "--check-id" if i + 1 < args.len() => {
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
                units_arg = args[i + 1].parse().ok();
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
            "--reading" if i + 1 < args.len() => {
                reading_uri = args[i + 1].clone();
                i += 2;
            }
            "--tranche" if i + 1 < args.len() => {
                tranche_specs.push(args[i + 1].clone());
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
            "--public" => {
                public_payment = true;
                i += 1;
            }
            "--escape-only" => {
                escape_only = true;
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
            "--name" if i + 1 < args.len() => {
                group_name = args[i + 1].clone();
                i += 2;
            }
            "--group" if i + 1 < args.len() => {
                group_arg = args[i + 1].clone();
                i += 2;
            }
            "--as" if i + 1 < args.len() => {
                member_name = args[i + 1].clone();
                i += 2;
            }
            "--code" if i + 1 < args.len() => {
                code_arg = args[i + 1].clone();
                i += 2;
            }
            "--split" if i + 1 < args.len() => {
                split_arg = args[i + 1].clone();
                i += 2;
            }
            "--duress-pin" if i + 1 < args.len() => {
                duress_pin = args[i + 1].clone();
                i += 2;
            }
            "--tickets" if i + 1 < args.len() => {
                sos_tickets = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--first-id" if i + 1 < args.len() => {
                sos_first_id = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--delay-secs" if i + 1 < args.len() => {
                sos_delay_secs = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--not-before" if i + 1 < args.len() => {
                not_before_unix = number_flag("--not-before", &args[i + 1]);
                i += 2;
            }
            "--min-sell-bits" if i + 1 < args.len() => {
                band_min_sell_bits = number_flag("--min-sell-bits", &args[i + 1]);
                i += 2;
            }
            "--max-buy-bits" if i + 1 < args.len() => {
                band_max_buy_bits = number_flag("--max-buy-bits", &args[i + 1]);
                i += 2;
            }
            "--max-units-day" if i + 1 < args.len() => {
                band_max_units_day = number_flag("--max-units-day", &args[i + 1]);
                i += 2;
            }
            "--max-units-order" if i + 1 < args.len() => {
                band_max_units_order = number_flag("--max-units-order", &args[i + 1]);
                i += 2;
            }
            "--max-fee-bits" if i + 1 < args.len() => {
                band_max_fee_bits = number_flag("--max-fee-bits", &args[i + 1]);
                i += 2;
            }
            "--max-fee-bits-day" if i + 1 < args.len() => {
                band_max_fee_bits_day = number_flag("--max-fee-bits-day", &args[i + 1]);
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
            "--artifact" if i + 3 < args.len() => {
                release_artifacts.push((
                    args[i + 1].clone(),
                    args[i + 2].clone(),
                    PathBuf::from(&args[i + 3]),
                ));
                i += 4;
            }
            "--tag" if i + 1 < args.len() => {
                release_tag = args[i + 1].clone();
                i += 2;
            }
            "--channel" if i + 1 < args.len() => {
                release_channel = args[i + 1].clone();
                i += 2;
            }
            "--archive" if i + 2 < args.len() => {
                release_archives.push((args[i + 1].clone(), PathBuf::from(&args[i + 2])));
                i += 3;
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

    // Passphrases come from standard input (`--password-stdin`) or a no-echo prompt, never from
    // the command line or the environment (`passphrase_input`).
    let passphrases = if password_stdin {
        passphrase_input::PassphraseInput::from_stdin().unwrap_or_else(|e| fail(&format!("{e}")))
    } else {
        passphrase_input::PassphraseInput::Terminal
    };
    let wallet = passphrases
        .wallet(wallet_path.clone())
        .unwrap_or_else(|e| fail(&format!("{e}")));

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
        wallet_path: wallet.clone(),
        bundle_path: bundle_path.clone(),
        amount_override,
        chips,
        recipient: recipient.clone(),
        memo: memo.clone(),
        viewing_key: viewing_key.clone(),
        invoice_id: invoice_id.clone(),
        voucher_uri: voucher_uri.clone(),
        handle_arg: handle_arg.clone(),
        passphrases: passphrases.clone(),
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
        replaces_authority: replaces_authority.clone(),
        node_data_dir: node_data_dir.clone(),
        source_tree_root_hex: source_tree_root_hex.clone(),
        toolchain_digest_hex: toolchain_digest_hex.clone(),
        built_binary: built_binary.clone(),
        multisig_members_csv: multisig_members_csv.clone(),
        custodian_key: custodian_key.clone(),
        new_custodian_key: new_custodian_key.clone(),
        multisig_signatures_csv: multisig_signatures_csv.clone(),
        hashlock_hex: hashlock_hex.clone(),
        preimage_hex: preimage_hex.clone(),
        contract_id_hex: contract_id_hex.clone(),
        timelock_secs,
        check_uri: check_uri.clone(),
        reading_uri: reading_uri.clone(),
        tranche_specs: tranche_specs.clone(),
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
        public_payment,
        escape_only,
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
        release_artifacts: release_artifacts.clone(),
        release_tag: release_tag.clone(),
        release_channel: release_channel.clone(),
        release_archives: release_archives.clone(),
        protocol_version_arg,
        required_by_epoch_arg,
        admin_cookie_path: admin_cookie_path.clone(),
        group_name: group_name.clone(),
        group_arg: group_arg.clone(),
        member_name: member_name.clone(),
        code_arg: code_arg.clone(),
        split_arg: split_arg.clone(),
        duress_pin: duress_pin.clone(),
        sos_tickets,
        sos_first_id,
        sos_delay_secs,
        now_unix,
        not_before_unix,
        units_arg,
        band_args: TradeBandArgs {
            min_sell_bits: band_min_sell_bits,
            max_buy_bits: band_max_buy_bits,
            max_units_day: band_max_units_day,
            max_units_order: band_max_units_order,
            max_fee_bits: band_max_fee_bits,
            max_fee_bits_day: band_max_fee_bits_day,
        },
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
                | "cold-claim-prepare"
                | "cold-claim-broadcast"
                | "presigned-broadcast"
                | "pool-audit"
                | "unlock-genesis"
                | "unlock-genesis-headers"
                | "legacy-sweep-pool"
                | "estate-seal-inspect"
                | "estate-seal-combine"
                | "estate-seal-claim"
                | "node-release-seed"
                | "node-release-signal"
                | "node-update-status"
        )
        && let Ok(chk) = xcr_cli::cli_check_seed(&wallet)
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
        "export-view-key" => cmd_export_view_key(&opts),
        "cold-claim-prepare" => cmd_cold_claim_prepare(&opts),
        "cold-claim-broadcast" => cmd_cold_claim_broadcast(&opts),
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
        "pool-status" => cmd_pool_status(&opts),
        "pool-target" => cmd_pool_target(&opts),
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
        "multisig-sign" => cmd_multisig_sign(&opts),
        "multisig-combine" => cmd_multisig_combine(&opts),
        "htlc-secret" => cmd_htlc_secret(&opts),
        "htlc-lock" => cmd_htlc_lock(&opts),
        "htlc-claim" => cmd_htlc_claim(&opts),
        "htlc-refund" => cmd_htlc_refund(&opts),
        "htlc-list" => cmd_htlc_list(&opts),
        "channel-open" => cmd_channel_open(&opts),
        "channel-tick" => {
            // With `--pico <N>` the voucher is a sub-bit one: its total is N pico-XCR
            // (1,000,000 to the bit). The payee closes the channel with either kind.
            let signed = match pico_total {
                Some(pico) => cli_paychan_tick_subbit_offline(&wallet, &contract_id_hex, pico),
                None => cli_paychan_tick_offline(&wallet, &contract_id_hex, resolved_amount()),
            };
            match signed {
                Ok(uri) => println!("Off-Chain Streaming Voucher: {uri}"),
                Err(e) => fail(&format!("channel-tick failed: {e}")),
            }
        }
        "channel-close" => cmd_channel_close(&opts),
        "channel-reclaim" => cmd_channel_reclaim(&opts),
        "channel-list" => cmd_channel_list(&opts),
        "check-issue" => cmd_check_issue(&opts),
        "check-cash" => cmd_check_cash(&opts),
        "check-cancel" => cmd_check_cancel(&opts),
        "check-status" => cmd_check_status(&opts),
        "metered-check-issue" => commands::metered_checks::cmd_metered_check_issue(&opts),
        "metered-check-reading" => commands::metered_checks::cmd_metered_check_reading(&opts),
        "metered-check-cash" => commands::metered_checks::cmd_metered_check_cash(&opts),
        "metered-check-cancel" => commands::metered_checks::cmd_metered_check_cancel(&opts),
        "milestone-pledge-create" => {
            commands::milestone_pledges::cmd_milestone_pledge_create(&opts)
        }
        "milestone-pledge-show" => commands::milestone_pledges::cmd_milestone_pledge_show(&opts),
        "milestone-pledge-list" => commands::milestone_pledges::cmd_milestone_pledge_list(&opts),
        "milestone-pledge-veto" => commands::milestone_pledges::cmd_milestone_pledge_veto(&opts),
        "milestone-pledge-unveto" => {
            commands::milestone_pledges::cmd_milestone_pledge_unveto(&opts)
        }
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
        "handle-release" => cmd_handle_release(&opts),
        "handle-resolve" => cmd_handle_resolve(&opts),
        "lane-pay" => cmd_lane_pay(&opts),
        "lane-advance" => cmd_lane_advance(&opts),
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
        "key-change" => cmd_key_change(&opts),
        "escape-key-register" => cmd_escape_key_register(&opts),
        "key-record" => cmd_key_record(&opts),
        "ln-gen-invoice" => cmd_ln_gen_invoice(&opts),
        "ln-decode" => cmd_ln_decode(&opts),
        "ln-swap-lock" => cmd_ln_swap_lock(&opts),
        "btc-htlc-script" => cmd_btc_htlc_script(&opts),
        "raw-lane-hex" => cmd_raw_lane_hex(&opts),
        "unlock-genesis" => cmd_unlock_genesis(&opts),
        "pocket-id" => cmd_pocket_id(&opts),
        "release-keygen" => match cli_release_keygen(&wallet)
            .and_then(|_| xcr_cli::release_cli::cli_release_authority(&wallet))
        {
            Ok(authority) => {
                println!("Authentication key : {}", authority.classical_pubkey_hex());
                println!(
                    "Key custodian authentication key : {}",
                    authority.authority_key_hex()
                );
                println!(
                    "Give the key custodian authentication key to `release-policy --members`."
                );
            }
            Err(e) => fail(&format!("release-keygen failed: {e}")),
        },
        "release-sign" => cmd_release_sign(&opts),
        "release-archives-sign" => cmd_release_archives_sign(&opts),
        "release-authority" => {
            let authority = xcr_sdk::ReleaseAuthority::official();
            println!("Authentication key : {}", authority.classical_pubkey_hex());
            println!("Release key : {}", authority.authority_key_hex());
        }
        "release-policy" => cmd_release_policy(&opts),
        "release-key-create" => {
            cmd_release_key_change(&opts, xcr_cli::release_cli::CustodianKeyAction::Create)
        }
        "release-key-update" => {
            cmd_release_key_change(&opts, xcr_cli::release_cli::CustodianKeyAction::Update)
        }
        "release-key-remove" => {
            cmd_release_key_change(&opts, xcr_cli::release_cli::CustodianKeyAction::Remove)
        }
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
        "shield-set" => copilot_cmds::cmd_shield_set(&opts),
        "shield-off" => copilot_cmds::cmd_shield_off(&opts),
        "shield-keep" => copilot_cmds::cmd_shield_keep(&opts),
        "shield-status" => copilot_cmds::cmd_shield_status(&opts),
        "shield-trust" => copilot_cmds::cmd_shield_trust(&opts),
        "shield-untrust" => copilot_cmds::cmd_shield_untrust(&opts),
        "copilot-set" => copilot_cmds::cmd_copilot_set(&opts),
        "copilot-clear" => copilot_cmds::cmd_copilot_clear(&opts),
        "copilot-watch" => copilot_cmds::cmd_copilot_watch(&opts),
        "copilot-check" => copilot_cmds::cmd_copilot_check(&opts),
        "copilot-ask-undo" => copilot_cmds::cmd_copilot_ask_undo(&opts),
        "copilot-undo-code" => copilot_cmds::cmd_copilot_undo_code(&opts),
        "copilot-undo" => copilot_cmds::cmd_copilot_undo(&opts),
        "copilot-key" => copilot_cmds::cmd_copilot_key(&opts),
        "copilot-register" => copilot_cmds::cmd_copilot_register(&opts),
        "copilot-unregister" => copilot_cmds::cmd_copilot_unregister(&opts),
        "copilot-status" => copilot_cmds::cmd_copilot_status(&opts),
        "copilot-cancel" => copilot_cmds::cmd_copilot_cancel(&opts),
        "group-tab-create" => group_tab_cmds::cmd_group_tab_create(&opts),
        "group-tab-join" => group_tab_cmds::cmd_group_tab_join(&opts),
        "group-tab-invite" => group_tab_cmds::cmd_group_tab_invite(&opts),
        "group-tab-list" => group_tab_cmds::cmd_group_tab_list(&opts),
        "group-tab-add" => group_tab_cmds::cmd_group_tab_add(&opts),
        "group-tab-sign" => group_tab_cmds::cmd_group_tab_sign(&opts),
        "group-tab-import" => group_tab_cmds::cmd_group_tab_import(&opts),
        "group-tab-export" => group_tab_cmds::cmd_group_tab_export(&opts),
        "group-tab-balances" => group_tab_cmds::cmd_group_tab_balances(&opts),
        "group-tab-settle" => group_tab_cmds::cmd_group_tab_settle(&opts),
        "sos-enrol" => sos_cmds::cmd_sos_enrol(&opts),
        "sos-fund" => sos_cmds::cmd_sos_fund(&opts),
        "sos-sweep" => sos_cmds::cmd_sos_sweep(&opts),
        "sos-status" => sos_cmds::cmd_sos_status(&opts),
        "sos-threshold" => sos_cmds::cmd_sos_threshold(&opts),
        "sos-remove" => sos_cmds::cmd_sos_remove(&opts),
        "sos-drill" => sos_cmds::cmd_sos_drill(&opts),
        "sos-guard-add" => sos_cmds::cmd_sos_guard_add(&opts),
        "sos-guard-list" => sos_cmds::cmd_sos_guard_list(&opts),
        "sos-guard-remove" => sos_cmds::cmd_sos_guard_remove(&opts),
        "sos-watch" => sos_cmds::cmd_sos_watch(&opts),
        "held-payment-claim" => cmd_held_payment_claim(&opts),
        "drop-create" => cmd_drop_create(&opts),
        "drop-claim" => cmd_drop_claim(&opts),
        "drop-reclaim" => cmd_drop_reclaim(&opts),
        "burn-xcr" | "burn-token" => cmd_burn_xcr(&opts),
        "presigned-prepare" => cmd_presigned_prepare(&opts),
        "presigned-sign" => match cli_presigned_sign_offline(&wallet, &unsigned_uri) {
            Ok(sig_bundle) => println!("Signed pre-signed transfer: {sig_bundle}"),
            Err(e) => fail(&format!("presigned-sign failed: {e}")),
        },
        "presigned-broadcast" => cmd_presigned_broadcast(&opts),
        "restricted-key-bind" => cmd_restricted_key_bind(&opts),
        "restricted-key-poll-vote" => cmd_restricted_key_poll_vote(&opts),
        "restricted-key-trade" => cmd_restricted_key_trade(&opts),
        "restricted-key-show" => cmd_restricted_key_show(&opts),
        "vault-deposit" => cmd_vault_deposit(&opts),
        "vault-withdraw" => cmd_vault_withdraw(&opts),
        "vault-cancel" => cmd_vault_cancel(&opts),
        "vault-status" => cmd_vault_status(&opts),
        "legacy-set" => cmd_legacy_set(&opts),
        "legacy-clear" => cmd_legacy_clear(&opts),
        "legacy-ping" => cmd_legacy_ping(&opts),
        "legacy-cancel-claim" => cmd_legacy_cancel_claim(&opts),
        "legacy-status" => cmd_legacy_status(&opts),
        "legacy-export-executor-card" => cmd_legacy_export_executor_card(&opts),
        "legacy-sweep-pool" => cmd_legacy_sweep_pool(&opts),
        "legacy-scan" => cmd_legacy_scan(&opts),
        "estate-seal-split" => cmd_estate_seal_split(&opts),
        "estate-seal-inspect" => cmd_estate_seal_inspect(&opts),
        "estate-seal-combine" => cmd_estate_seal_combine(&opts),
        "estate-seal-claim" => cmd_estate_seal_claim(&opts),
        "unlock-genesis-headers" => cmd_unlock_genesis_headers(&opts),
        "node-release-sign" => cmd_node_release_sign(&opts),
        "node-release-seed" => cmd_node_release_seed(&opts),
        "node-release-signal" => cmd_node_release_signal(&opts),
        "node-update-status" => cmd_node_update_status(&opts),
        "agent-key" => cmd_agent_key(&opts),
        _ => {
            print_usage();
            process::exit(2);
        }
    }
    // Lets anything still being sent in the background finish. Nothing is, for almost every
    // command.
    xcr_cli::silent_sos::finish_background();
}

fn print_usage() {
    eprintln!(
        "Usage: xcr-cli <status|release-keygen|release-authority|release-sign|release-archives-sign|release-policy|release-cosign|release-combine|release-verify|node-release-verify|agent-key|node-update-status|node-release-sign|node-release-seed|node-release-signal|init-wallet|encrypt-wallet|decrypt-wallet|split-backup|combine-backup|export-pubkey|export-view-key|cold-prepare|cold-sign|cold-broadcast|cold-claim-prepare|cold-claim-broadcast|pay|pay-multi|split-bill|sub-add|sub-list|sub-cancel|sub-run|balance|history|tax-export|prove-address|check-seed|move-wallet|verify-address-proof|watch|inspect|stealth-address|invoice|scan|claim-stealth|voucher-create|voucher-claim|backup|recover|alias-set|resolve|light-verify|vault-deposit|vault-withdraw|vault-cancel|vault-status|legacy-set|legacy-clear|legacy-ping|legacy-cancel-claim|legacy-status|legacy-export-executor-card|legacy-sweep-pool|pool-pay-clean|pool-accept-clean|pool-carry-forward|legacy-scan|estate-seal-split|estate-seal-inspect|estate-seal-combine|estate-seal-claim|unlock-genesis-headers|bench|attack-audit|shutdown|reserves-build|reserves-verify|pay-with-receipt|receipt-accept|receipts|refund|send-cancellable|cancel-send|pending-sends|cash-link-create|cash-link-show|cash-link-claim|cash-link-list|cash-link-take-back|group-tab-create|group-tab-join|group-tab-invite|group-tab-list|group-tab-add|group-tab-sign|group-tab-import|group-tab-export|group-tab-balances|group-tab-settle|shield-set|shield-off|shield-keep|shield-status|shield-trust|shield-untrust|copilot-set|copilot-clear|copilot-watch|copilot-check|copilot-ask-undo|copilot-undo-code|copilot-undo|copilot-key|copilot-register|copilot-unregister|copilot-status|copilot-cancel|sos-enrol|sos-fund|sos-sweep|sos-status|sos-threshold|sos-remove|sos-drill|sos-guard-add|sos-guard-list|sos-guard-remove|sos-watch|metered-check-issue|metered-check-reading|metered-check-cash|metered-check-cancel|milestone-pledge-create|milestone-pledge-show|milestone-pledge-list|milestone-pledge-veto|milestone-pledge-unveto|key-change|escape-key-register|key-record> [options]"
    );
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    process::exit(1);
}
