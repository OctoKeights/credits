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

//! Command-Line Wallet Client Library (`xcr-cli`) speaking `NodeRpcRequest` over UDP.
//!
//! Manages local sovereign seed files, syncs account nonces from a running `xcr-node daemon`,
//! generates compact **672-byte 64-bit Logarithmic Bulletproofs (`BulletproofRange64`)**, and
//! submits 1-RTT `FastTransfer` payments.

pub mod audit_bench;
pub mod cancellable;
pub mod community;
pub mod deeds_and_endorsements;
pub mod deposit_filter;
pub mod duress_pin;
pub mod family;
pub mod guardian;
pub mod merchant;
pub mod node_update_cli;
pub mod offline;
pub mod ownership_panel;
pub mod payments;
pub mod phone_mining;
pub mod pq_wallet;
pub mod release_cli;
pub mod swaps;
pub mod vault_and_legacy_cli;
pub mod wallet_safety;

/// Compile-time source corpus of `xcr-cli` library modules whose text is shown in Desktop and
/// Mobile UIs, allowing `xcr-ui` font-glyph tests to verify glyph coverage across repositories
/// without relative `../../` file paths. `const` emits zero bytes into release binaries.
#[doc(hidden)]
pub const CLI_UI_MESSAGE_SOURCES: &[(&str, &str)] = &[
    ("community.rs", include_str!("community.rs")),
    ("cancellable.rs", include_str!("cancellable.rs")),
    ("offline.rs", include_str!("offline.rs")),
    ("wallet_safety.rs", include_str!("wallet_safety.rs")),
    ("merchant.rs", include_str!("merchant.rs")),
];

use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_crypto::{
    Keypair, PublicKey, Scalar, SignatureScheme, StealthKeypair, StealthMetaAddress, StealthOutput,
    decrypt_stealth_memo, derive_stealth_output, derive_stealth_output_with_memo_key, domain_hash,
    encrypt_stealth_memo,
};
use xcr_net::{
    AssetWireRecord, DeedWireRecord, EndorsementWireRecord, HtlcWireRecord,
    LiquidityPoolWireRecord, NodeRpcRequest, NodeRpcResponse, OrderWireRecord, PayChanWireRecord,
    PersistentRpcChannel, PollWireRecord, PriceFeedWireRecord, StealthOutputRecordV2, rpc_call,
};
use xcr_sdk::{
    ActivityEntry, AtomicSwapOffer, BearerVoucher, Bolt11Invoice, BundleOp, ColdReplyCollector,
    ColdReplyProgress, CredScript, CredWitnessItem, DigitalCheck, EncryptedActivityLog,
    FREE_TRANSFERS_PER_DAY, HandleLookup, KEY_ROLE_POLL_ONLY, KEY_ROLE_REVOKE, KEY_ROLE_TRADE_ONLY,
    LimitOrder, LimitedKeyGrant, LocalHandleBook, MultisigShare, PayChanVoucher, PaymentRequestUri,
    PresignedTransfer, ShamirShare, SubscriptionBook, SubscriptionMandate, TokenIssue,
    UnsignedColdTransfer, ZeroizingSeed, build_bitcoin_p2wsh_htlc, combine_secret_shamir,
    decode_drop_uri, decode_mnemonic_24, encode_century_backup_uri, encode_mnemonic_24,
    encode_witness_stack, encrypt_wallet_seed, format_backup_card_24, format_century_backup_plate,
    format_xcr_handle, generate_htlc_secret, hex_decode, hex_decode_array, hex_encode,
    hex_encode_into, is_encrypted_wallet_bytes, multisig_combine_cold_transfer,
    multisig_sign_cold_transfer, open_wallet_bytes, parse_decimal_xcr, policy_from_uri,
    policy_to_uri, recover_century_backup, require_quantum_safe_account, resolve_stealth_target,
    script_vault_spend_digest, sign_best_price_swap, sign_bundle, sign_burn_receipt,
    sign_check_cancel, sign_check_cash, sign_converting_payment, sign_covered_fee,
    sign_drop_create, sign_free_transfer, sign_group_pledge_create, sign_group_pledge_join,
    sign_handle_register, sign_handle_transfer, sign_held_payment_claim, sign_held_payment_create,
    sign_htlc_lock, sign_limited_key_revoke, sign_local_currency_payment, sign_order_cancel,
    sign_parallel_lane_pay, sign_paychan_open, sign_poll_create, sign_poll_delegate,
    sign_poll_vote, sign_pool_liquidity, sign_price_report, sign_restricted_key_bind,
    sign_restricted_key_use, sign_script_vault_lock, sign_token_fee_transfer, sign_token_send,
    split_secret_shamir,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS, Transaction, TransactionKind};
use xcr_zk::{BulletproofRange64, StateInclusionProof, StateLeaf};

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Persisted 32-byte wallet master seed stored locally on disk (`XCRSEED1` + 32 bytes).
pub const WALLET_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";

fn write_plain_wallet_seed(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut buf = Vec::with_capacity(40);
    buf.extend_from_slice(&WALLET_FILE_MAGIC);
    buf.extend_from_slice(seed);
    fs::write(path, buf)
}

/// Active CLI passphrase from `--password` or `XCR_WALLET_PASSWORD`, if non-empty.
pub fn active_cli_password() -> Option<String> {
    let override_pw = CLI_PASSWORD_OVERRIDE.lock().ok().and_then(|g| g.clone());
    override_pw
        .or_else(|| std::env::var("XCR_WALLET_PASSWORD").ok())
        .filter(|p| !p.is_empty())
}

/// Saves `seed` to `path`. When a passphrase is set (`--password` or `XCR_WALLET_PASSWORD`),
/// seals immediately in memory-hard `XCRENC03` format so plaintext `XCRSEED1` never touches disk.
pub fn save_wallet_seed(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    if let Some(pw) = active_cli_password() {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let sealed = encrypt_wallet_seed(seed, &pw, xcr_crypto::os_random_16(), 1)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        return fs::write(path, sealed);
    }
    write_plain_wallet_seed(path, seed)
}

static CLI_PASSWORD_OVERRIDE: Mutex<Option<String>> = Mutex::new(None);

/// Sets the in-process wallet passphrase supplied via `--password` on `xcr-cli`.
pub fn set_cli_wallet_password(password: Option<String>) {
    if let Ok(mut guard) = CLI_PASSWORD_OVERRIDE.lock() {
        *guard = password;
    }
}

static CLI_NETWORK: Mutex<NetworkProfile> = Mutex::new(NetworkProfile::Mainnet);

/// Sets the network this `xcr-cli` run is for (`--testnet`, `--devnet`; mainnet otherwise). It
/// picks which of the wallet's keys every command uses ([`xcr_sdk::network_seed`]).
pub fn set_cli_network(network: NetworkProfile) {
    if let Ok(mut guard) = CLI_NETWORK.lock() {
        *guard = network;
    }
}

/// The network this run is for ([`set_cli_network`]); mainnet unless set.
pub fn cli_network() -> NetworkProfile {
    CLI_NETWORK
        .lock()
        .map(|g| *g)
        .unwrap_or(NetworkProfile::Mainnet)
}

/// The node a wallet at `wallet_path` talks to on this run's network, from its own list of nodes
/// saved beside the wallet (`peers-<network>.txt`, [`xcr_net::PeerBook`]). The network's
/// built-in seeds only introduce the wallet to other nodes; they answer requests only while the
/// wallet knows nothing else.
pub fn cli_wallet_node(wallet_path: &Path) -> SocketAddr {
    let network = cli_network();
    let seeds: Vec<SocketAddr> = network
        .seed_nodes()
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let dir = wallet_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file = dir.join(format!("peers-{}.txt", network_file_name(network)));
    let mut book = xcr_net::PeerBook::open(Some(file), &seeds);
    if book.needs_introductions() {
        book.introduce_over_rpc(Duration::from_secs(2));
    }
    book.current(&xcr_crypto::os_random_32())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9400)))
}

fn network_file_name(network: NetworkProfile) -> &'static str {
    match network {
        NetworkProfile::Mainnet => "mainnet",
        NetworkProfile::TestnetBeta => "testnet",
        NetworkProfile::LocalDevnet => "devnet",
    }
}

/// Returns the network-scoped sidecar path beside `wallet_path`:
/// `<stem>.<ext>` on `Mainnet`, `<stem>.testnet.<ext>` on `TestnetBeta`, and
/// `<stem>.devnet.<ext>` on `LocalDevnet`, so Testnet/Devnet history, subscriptions, pool caches,
/// receipts, deeds, and cancellable journals never collide with Mainnet state.
pub fn sidecar_path_for_network(wallet_path: &Path, network: NetworkProfile, ext: &str) -> PathBuf {
    match network {
        NetworkProfile::Mainnet => wallet_path.with_extension(ext),
        NetworkProfile::TestnetBeta => wallet_path.with_extension(format!("testnet.{ext}")),
        NetworkProfile::LocalDevnet => wallet_path.with_extension(format!("devnet.{ext}")),
    }
}

/// Network-scoped sidecar path for the active [`cli_network`].
pub fn cli_sidecar_path(wallet_path: &Path, ext: &str) -> PathBuf {
    sidecar_path_for_network(wallet_path, cli_network(), ext)
}

/// The seed `master_seed` gives on this run's network: what every key comes from.
pub fn cli_keys_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    xcr_sdk::network_seed(master_seed, cli_network())
}

/// The wallet's seed on this run's network ([`cli_network`]). Every command that signs, receives
/// or shows an address uses this; only the recovery words, backups and the release key use the
/// master seed itself ([`load_master_seed`]).
pub fn load_wallet_seed(path: &Path) -> io::Result<[u8; 32]> {
    Ok(cli_keys_seed(&load_master_seed(path)?))
}

/// The wallet file's master seed, the same on every network. For the recovery words, backups and
/// the release key only; keys come from [`load_wallet_seed`].
pub fn load_master_seed(path: &Path) -> io::Result<[u8; 32]> {
    let override_pw = CLI_PASSWORD_OVERRIDE.lock().ok().and_then(|g| g.clone());
    let env_pass = override_pw.or_else(|| std::env::var("XCR_WALLET_PASSWORD").ok());
    let z = load_wallet_seed_with_password(path, env_pass.as_deref())?;
    Ok(*z.as_bytes())
}

/// Loads either a plaintext `XCRSEED1` wallet or an `XCRENC01` passphrase-encrypted wallet,
/// returning a `ZeroizingSeed` that scrubs RAM on `Drop`.
pub fn load_wallet_seed_with_password(
    path: &Path,
    password: Option<&str>,
) -> io::Result<ZeroizingSeed> {
    let raw = fs::read(path)?;
    open_wallet_bytes(&raw, password)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))
}

/// Upgrades a wallet file on disk to the 80-byte memory-hard `XCRENC01` passphrase-encrypted format.
pub fn cli_encrypt_wallet_file(
    path: &Path,
    current_password: Option<&str>,
    new_password: &str,
    salt_entropy: [u8; 16],
) -> io::Result<()> {
    let z = load_wallet_seed_with_password(path, current_password)?;
    let sealed = encrypt_wallet_seed(z.as_bytes(), new_password, salt_entropy, 1)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    fs::write(path, sealed)
}

/// Decrypts an `XCRENC01` / `XCRENC03` wallet file back to plaintext `XCRSEED1` after verifying `password`.
pub fn cli_decrypt_wallet_file(path: &Path, password: &str) -> io::Result<()> {
    let raw = fs::read(path)?;
    if !is_encrypted_wallet_bytes(&raw) {
        return Ok(());
    }
    let z = open_wallet_bytes(&raw, Some(password))
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    write_plain_wallet_seed(path, z.as_bytes())
}

/// Reads and decrypts the local AEAD-encrypted `<wallet>.history` receipt log.
pub fn cli_read_activity_history(wallet_path: &Path) -> io::Result<Vec<ActivityEntry>> {
    let master = load_wallet_seed(wallet_path)?;
    let log = EncryptedActivityLog::load(&cli_sidecar_path(wallet_path, "history"), &master);
    Ok(log.entries().to_vec())
}

/// Signs an `xcrown1_` proof that this wallet controls its pocket address, for an exchange that
/// must check a self-hosted wallet (`docs/FINANCIAL_REGULATION.md` 2.2).
pub fn cli_prove_address(wallet_path: &Path, challenge: &str) -> io::Result<(Address, String)> {
    let master = load_wallet_seed(wallet_path)?;
    let proof = xcr_sdk::prove_pocket_ownership(&master, challenge)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok((
        xcr_sdk::wallet_keys::pocket_keypair(&master).address(),
        proof,
    ))
}

/// Whether a wallet file's seed is safe to keep (see `xcr_sdk::is_current_seed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedCheck {
    /// The wallet's pocket address.
    pub address: Address,
    /// `true` if the seed carries this version's mark. `false` means an earlier build made it and
    /// it may be guessable: move the money to a new wallet.
    pub current: bool,
    /// `true` if the file is an old keystore whose clear-text salt is half the seed.
    pub file_leaks_seed: bool,
}

/// Checks whether the wallet at `wallet_path` was made by this version or by an earlier build
/// whose seeds can be guessed.
pub fn cli_check_seed(wallet_path: &Path) -> io::Result<SeedCheck> {
    let raw = fs::read(wallet_path)?;
    let seed = load_master_seed(wallet_path)?;
    Ok(SeedCheck {
        address: xcr_sdk::pocket_keypair(&cli_keys_seed(&seed)).address(),
        current: xcr_sdk::is_current_seed(&seed),
        file_leaks_seed: xcr_sdk::keystore_leaks_seed(&raw, &seed),
    })
}

/// What [`cli_move_wallet`] did.
#[derive(Clone, Debug)]
pub struct MoveWalletReport {
    /// The new wallet's pocket address.
    pub new_address: Address,
    /// The new wallet's printable 24-word card, when this call created it. `None` when an earlier,
    /// interrupted move had already created it: its words were shown then.
    pub new_words_card: Option<String>,
    /// How much was moved; zero if the old wallet held nothing spendable.
    pub moved: Amount,
}

/// Replaces the wallet at `old_path` with a new one at `new_path` and moves its money across
/// ([`cli_move_to_new_wallet_with_seeds`]). The new wallet gets a fresh seed with this version's
/// mark, encrypted with `new_password` when one is given.
///
/// Safe to run again after a failure: an existing `new_path` holding a current seed is reused, so
/// the money never goes to a wallet whose words weren't shown.
pub fn cli_move_wallet(
    old_path: &Path,
    new_path: &Path,
    new_password: Option<&str>,
    node_addr: SocketAddr,
) -> io::Result<MoveWalletReport> {
    let old_seed = load_wallet_seed(old_path)?;
    let (new_seed, created) = if new_path.exists() {
        let raw = fs::read(new_path)?;
        let seed = *open_wallet_bytes(&raw, new_password)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?
            .as_bytes();
        if !xcr_sdk::is_current_seed(&seed) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} was also made by an earlier build; choose a new file name",
                    new_path.display()
                ),
            ));
        }
        (seed, false)
    } else {
        let seed = xcr_sdk::new_master_seed();
        // Written encrypted from the start: the seed never touches the disk in the clear.
        if let Some(pw) = new_password.filter(|p| !p.is_empty()) {
            let sealed = encrypt_wallet_seed(&seed, pw, xcr_crypto::os_random_16(), 1)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            if let Some(parent) = new_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(new_path, sealed)?;
        } else {
            save_wallet_seed(new_path, &seed)?;
        }
        (seed, true)
    };
    let new_master = new_seed;
    let new_seed = cli_keys_seed(&new_master);
    if old_seed == new_seed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the old and new wallet files hold the same seed",
        ));
    }
    let spendable = match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket {
            address: xcr_sdk::pocket_keypair(&old_seed).address(),
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        _ => Amount::ZERO,
    };
    let moved = cli_move_to_new_wallet_with_seeds(&old_seed, &new_seed, spendable, node_addr)
        .map_err(|e| match e {
            SafeSendError::Network(e) => e,
            SafeSendError::Rejected(m) => io::Error::other(m),
        })?;
    Ok(MoveWalletReport {
        new_address: xcr_sdk::pocket_keypair(&new_seed).address(),
        new_words_card: created.then(|| xcr_sdk::format_backup_card_24(&new_master)),
        moved,
    })
}

/// Builds a tax CSV from the wallet's encrypted local history, optionally for one UTC year.
/// Returns the CSV and how many payments it lists. Reads only local files.
pub fn cli_tax_export(wallet_path: &Path, year: Option<i64>) -> io::Result<(String, usize)> {
    let entries = cli_read_activity_history(wallet_path)?;
    let csv = xcr_sdk::tax_csv(&entries, year);
    let rows = csv.lines().count().saturating_sub(1);
    Ok((csv, rows))
}

/// Queries live node status (`epoch`, `circulating_supply`, `state_root`, etc.) over UDP.
pub fn cli_get_status(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(node_addr, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT)
}

/// Queries extended live node telemetry (`connected_peers`, `active_miners`, etc.) over UDP,
/// falling back to `GetStatus` on older nodes.
pub fn cli_get_telemetry(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    if let Ok(resp @ NodeRpcResponse::NetworkTelemetry { .. }) = rpc_call(
        node_addr,
        &NodeRpcRequest::GetNetworkTelemetry,
        Duration::from_millis(2_000),
    ) {
        return Ok(resp);
    }
    cli_get_status(node_addr)
}

/// Initializes a new local wallet seed file and registers its `Spending Pocket` key
/// on `node_addr` with an initial devnet worker grant (`20.000000 XCR`, `25.000000 XCR` daily cap).
pub fn cli_init_wallet(
    wallet_path: &Path,
    seed_entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Address, NodeRpcResponse)> {
    save_wallet_seed(wallet_path, &seed_entropy)?;
    let kp = xcr_sdk::pocket_keypair(&cli_keys_seed(&seed_entropy));
    let address = kp.address();
    let req = NodeRpcRequest::RegisterPocket {
        address,
        public_key: kp.public_key(),
        grant_from_miner: Amount::from_credits(20).unwrap(),
        daily_limit: Amount::from_credits(25).unwrap(),
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    Ok((address, resp))
}

/// Queries the live `Pocket` balance and `nonce` for `wallet_path` from `node_addr`.
pub fn cli_get_balance(
    wallet_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<(Address, NodeRpcResponse)> {
    let master = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::pocket_keypair(&master);
    let address = kp.address();
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((address, resp))
}

/// Builds a signed 1-RTT `FastTransfer` + **672-byte 64-bit Logarithmic Bulletproof**,
/// sends it over UDP to `node_addr`, and returns the finalized WAL receipt.
pub fn cli_send_bulletproof_payment(
    wallet_path: &Path,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_send_bulletproof_payment_with_memo(wallet_path, recipient_tag, amount, fee, "", node_addr)
}

/// Resolves a recipient to a stealth address via [`xcr_sdk::resolve_stealth_target`], the one
/// resolver every wallet shares, supplying the wallet's saved contacts and an on-chain
/// `@handle` lookup against `node_addr`.
///
/// Unrecognised text is an error (`InvalidInput`); it is never hashed into an address. Public
/// `xcr1_` pockets are paid with `pay-free` ([`cli_free_transfer_with_seed`]).
pub fn resolve_recipient_destination(
    wallet_path: Option<&Path>,
    recipient_str: &str,
    node_addr: SocketAddr,
) -> io::Result<(StealthMetaAddress, Option<Amount>, Option<String>)> {
    let contacts = wallet_path.map(|wp| LocalHandleBook::load(&cli_sidecar_path(wp, "aliases")));
    let mut lookup = |name: &str| lookup_onchain_handle(name, node_addr);
    let t = resolve_stealth_target(recipient_str, contacts.as_ref(), &mut lookup)?;
    Ok((t.meta, t.amount, t.memo))
}

/// Asks a node for an on-chain `@handle`'s stealth address, or for the published address a
/// short code (`xcrsid1_`) names. The caller checks a short code's result against its hash.
pub fn lookup_onchain_handle(name: &str, node_addr: SocketAddr) -> io::Result<HandleLookup> {
    if let Some(id) = xcr_crypto::parse_stealth_short_code(name) {
        return lookup_stealth_short_code(id, node_addr);
    }
    match rpc_call(
        node_addr,
        &NodeRpcRequest::ResolveHandle {
            name: name.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::HandleResolution {
            found: true,
            stealth_uri,
            ..
        } => Ok(HandleLookup::Found { stealth_uri }),
        NodeRpcResponse::HandleResolution { .. } => Ok(HandleLookup::NotFound),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// Fetches a published stealth address by id. On a miss the node asks its peers, so this waits
/// briefly and asks once more before reporting it missing.
fn lookup_stealth_short_code(id: Hash32, node_addr: SocketAddr) -> io::Result<HandleLookup> {
    for attempt in 0..2 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(700));
        }
        if let NodeRpcResponse::StealthAddressLookup { meta_bytes, .. } = rpc_call(
            node_addr,
            &NodeRpcRequest::LookupStealthAddress { id },
            DEFAULT_RPC_TIMEOUT,
        )? && let Some(meta) = StealthMetaAddress::from_bytes(&meta_bytes)
        {
            return Ok(HandleLookup::Found {
                stealth_uri: meta.to_uri(),
            });
        }
    }
    Ok(HandleLookup::NotFound)
}

/// Builds a signed 1-RTT `FastTransfer` + `672B` Bulletproof with an optional end-to-end encrypted
/// stealth memo (`<= 64` UTF-8 bytes), supporting `xcr:` URIs and `@handle` resolution.
pub fn cli_send_bulletproof_payment_with_memo(
    wallet_path: &Path,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let master = load_wallet_seed(wallet_path)?;
    send_bulletproof_payment_with_memo_inner(
        &master,
        Some(wallet_path),
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
    )
}

/// In-memory seed variant of [`cli_send_bulletproof_payment_with_memo`] (`0` temporary key files).
pub fn cli_send_bulletproof_payment_with_memo_with_seed(
    seed: &[u8; 32],
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    send_bulletproof_payment_with_memo_inner(
        seed,
        None,
        recipient_tag,
        amount,
        fee,
        memo,
        node_addr,
    )
}

fn send_bulletproof_payment_with_memo_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut kp = xcr_sdk::pocket_keypair(master);
    let from = kp.address();

    let NodeRpcResponse::PocketInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket is not registered on target node",
        ));
    };

    let recipient = std::str::from_utf8(recipient_tag).map_err(|_| {
        io::Error::from(xcr_sdk::ResolveError::Unrecognized(
            "<non-UTF-8 bytes>".into(),
        ))
    })?;
    let (target_meta, uri_amount, uri_memo) =
        resolve_recipient_destination(wallet_path_opt, recipient, node_addr)?;
    let final_amount = uri_amount.filter(|a| !a.is_zero()).unwrap_or(amount);
    let final_memo = if !memo.trim().is_empty() {
        memo.trim().to_owned()
    } else {
        uri_memo.unwrap_or_default()
    };

    let eph_seed = domain_hash(
        "XCR.CLI.EPH.V1",
        &[master, &nonce.to_le_bytes(), recipient_tag],
    )
    .0;
    let (stealth_out, shared_secret, memo_key) =
        derive_stealth_output_with_memo_key(&target_meta, &eph_seed).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "recipient stealth address has an invalid ML-KEM or X25519 key",
            )
        })?;

    let gamma = Scalar::hash_from_parts(
        "XCR.CLI.BP_GAMMA.V1",
        &[&shared_secret, &nonce.to_le_bytes()],
    );
    let bp_seed = domain_hash(
        "XCR.CLI.BP_SEED.V1",
        &[&shared_secret, &nonce.to_le_bytes()],
    )
    .0;
    let (v_commit, bp_proof) = BulletproofRange64::prove(final_amount, gamma, 64, &bp_seed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Bulletproof prove failed"))?;
    let bp_bytes = bp_proof.to_bytes();
    debug_assert_eq!(bp_bytes.len(), BulletproofRange64::SERIALIZED_SIZE_64BIT);

    let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount: final_amount,
        fee,
        nonce,
        commitment: commitment_hash,
        innocence_nullifier: None,
    };
    let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&mut kp, &kind);

    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx: Transaction {
            id: tx_id,
            kind,
            signature_bytes: sig_bytes,
        },
        value_commitment: v_commit.to_bytes(),
        bulletproof_672: bp_bytes,
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    if let NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id,
        ..
    } = &resp
    {
        let encrypted_memo = encrypt_stealth_memo(&memo_key, &final_memo);
        let _ = rpc_call(
            node_addr,
            &NodeRpcRequest::AnnounceStealthOutputV2 {
                one_time_address: stealth_out.one_time_address,
                ephemeral_pub: stealth_out.ephemeral_pub,
                view_tag: stealth_out.view_tag,
                encrypted_memo,
                kem_ciphertext: stealth_out.kem_ciphertext.clone(),
            },
            Duration::from_millis(2_500),
        );
        if let Some(wp) = wallet_path_opt {
            EncryptedActivityLog::append_and_persist(
                &cli_sidecar_path(wp, "history"),
                master,
                "sent",
                final_amount,
                tx_id.to_hex(),
                &final_memo,
            );
        }
    }
    Ok(resp)
}

/// Exports the wallet's `Pocket` address and shareable `xcrstealth2_...` Stealth Meta-Address URI.
pub fn cli_stealth_address(wallet_path: &Path) -> io::Result<(Address, String)> {
    let master = load_wallet_seed(wallet_path)?;
    let pocket_seed = xcr_sdk::pocket_secret(&master);
    let pocket_addr = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, pocket_seed).address();
    let stealth_kp = xcr_sdk::stealth_keypair(&master);
    Ok((pocket_addr, stealth_kp.meta_address().to_uri()))
}

/// Tuple `(one_time_address, amount, was_claimed, updated_pocket_balance, decrypted_memo)` returned by `cli_scan_and_claim_stealth_v2`.
pub type StealthScanMatchV2 = (Address, Amount, bool, Amount, Option<String>);

///Tuple `(one_time_address, amount, was_claimed, updated_pocket_balance)` returned by `cli_scan_and_claim_stealth`.
pub type StealthScanMatch = (Address, Amount, bool, Amount);

/// Scans unspent network stealth outputs using the wallet's `1-byte` view tag (`99.6%` fast reject),
/// decrypts any attached X25519 memo, and optionally sweeps matching outputs into `Pocket`.
pub fn cli_scan_and_claim_stealth_v2(
    wallet_path: &Path,
    node_addr: SocketAddr,
    claim_matches: bool,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    let master = load_wallet_seed(wallet_path)?;
    scan_and_claim_stealth_v2_inner(&master, Some(wallet_path), node_addr, claim_matches, None)
}

/// In-memory seed variant of [`cli_scan_and_claim_stealth_v2`] with optional `O(1)` negative-cache
/// skipping of previously rejected `one_time_address` outputs and multi-core `std::thread::scope`
/// parallel ECDH scanning for cold batches (`>= 128` unscanned outputs).
pub fn cli_scan_and_claim_stealth_v2_with_seed(
    seed: &[u8; 32],
    node_addr: SocketAddr,
    claim_matches: bool,
    skip_non_mine: Option<&mut HashSet<Address>>,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    scan_and_claim_stealth_v2_inner(seed, None, node_addr, claim_matches, skip_non_mine)
}

type MatchedStealthCandidate = (Address, Amount, [u8; 32], Option<String>);

fn scan_stealth_slice(
    stealth_kp: &StealthKeypair,
    slice: &[StealthOutputRecordV2],
    record_non_mine: bool,
) -> (Vec<MatchedStealthCandidate>, Vec<Address>) {
    let mut hits = Vec::new();
    let mut rejected = if record_non_mine {
        Vec::with_capacity(slice.len())
    } else {
        Vec::new()
    };
    for (one_time_address, utxo_amt, ephemeral_pub, view_tag, enc_memo, kem_ct) in slice {
        let candidate = StealthOutput {
            ephemeral_pub: *ephemeral_pub,
            kem_ciphertext: kem_ct.clone(),
            view_tag: *view_tag,
            one_time_address: *one_time_address,
        };
        if let Some((kdf, memo_key)) = stealth_kp.scan_and_open_with_memo_key(&candidate) {
            let dec_memo = decrypt_stealth_memo(&memo_key, enc_memo)
                .or_else(|| decrypt_stealth_memo(&kdf, enc_memo));
            hits.push((*one_time_address, *utxo_amt, kdf, dec_memo));
        } else if record_non_mine {
            rejected.push(*one_time_address);
        }
    }
    (hits, rejected)
}

fn scan_and_claim_stealth_v2_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    node_addr: SocketAddr,
    claim_matches: bool,
    mut skip_non_mine: Option<&mut HashSet<Address>>,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    let pocket_kp = xcr_sdk::pocket_keypair(master);
    let pocket_addr = pocket_kp.address();

    let stealth_kp = xcr_sdk::stealth_keypair(master);

    let outputs: Vec<StealthOutputRecordV2> =
        match xcr_net::fetch_all_stealth_outputs(node_addr, Duration::from_millis(2_500)) {
            Ok(outputs) => outputs,
            Err(_) => {
                let NodeRpcResponse::StealthOutputs { outputs } = rpc_call(
                    node_addr,
                    &NodeRpcRequest::GetStealthOutputs,
                    DEFAULT_RPC_TIMEOUT,
                )?
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected GetStealthOutputs reply",
                    ));
                };
                outputs
                    .into_iter()
                    .map(|(a, amt, eph, vt, ct)| (a, amt, eph, vt, Vec::new(), ct))
                    .collect()
            }
        };

    let total_scanned = outputs.len();
    let record_non_mine = skip_non_mine.is_some();
    let unscanned: Vec<StealthOutputRecordV2> = match skip_non_mine.as_deref() {
        Some(seen) => outputs
            .into_iter()
            .filter(|(addr, ..)| !seen.contains(addr))
            .collect(),
        None => outputs,
    };

    let (hits, newly_rejected) = if unscanned.len() >= 128 {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16);
        let chunk_len = unscanned.len().div_ceil(threads);
        std::thread::scope(|s| {
            let kp_ref = &stealth_kp;
            let mut handles = Vec::with_capacity(threads);
            for chunk in unscanned.chunks(chunk_len) {
                handles.push(s.spawn(move || scan_stealth_slice(kp_ref, chunk, record_non_mine)));
            }
            let mut all_hits = Vec::new();
            let mut all_rej = if record_non_mine {
                Vec::with_capacity(unscanned.len())
            } else {
                Vec::new()
            };
            for h in handles {
                let (part_hits, part_rej) = h.join().unwrap();
                all_hits.extend(part_hits);
                all_rej.extend(part_rej);
            }
            (all_hits, all_rej)
        })
    } else {
        scan_stealth_slice(&stealth_kp, &unscanned, record_non_mine)
    };

    if let Some(ref mut seen) = skip_non_mine {
        if seen.len() > 100_000 {
            seen.clear();
        }
        seen.extend(newly_rejected);
    }

    let mut matched = Vec::with_capacity(hits.len());
    for (one_time_address, utxo_amt, kdf, dec_memo) in hits {
        if !claim_matches {
            matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo));
            continue;
        }
        let sig64 = stealth_kp.sign_claim(&one_time_address, &pocket_addr);
        let claim_resp = rpc_call(
            node_addr,
            &NodeRpcRequest::ClaimStealthUtxo {
                one_time_address,
                claimant_pocket: pocket_addr,
                claimant_pubkey: pocket_kp.public_key(),
                spend_pub: stealth_kp.meta_address().spend_pub,
                kdf,
                claim_signature: sig64,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        match claim_resp {
            NodeRpcResponse::StealthClaimReceipt {
                accepted: true,
                claimed_amount,
                new_pocket_balance,
                ..
            } => {
                if let Some(wp) = wallet_path_opt {
                    EncryptedActivityLog::append_and_persist(
                        &cli_sidecar_path(wp, "history"),
                        master,
                        "received",
                        claimed_amount,
                        one_time_address.short_hex(),
                        dec_memo.as_deref().unwrap_or(""),
                    );
                }
                matched.push((
                    one_time_address,
                    claimed_amount,
                    true,
                    new_pocket_balance,
                    dec_memo,
                ));
            }
            _ => matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo)),
        }
    }
    Ok((total_scanned, matched))
}

/// Scans unspent network stealth outputs using the wallet's `1-byte` view tag (`99.6%` fast reject)
/// and optionally sweeps/claims matching outputs into the wallet's spendable `Pocket`.
pub fn cli_scan_and_claim_stealth(
    wallet_path: &Path,
    node_addr: SocketAddr,
    claim_matches: bool,
) -> io::Result<(usize, Vec<StealthScanMatch>)> {
    let (scanned, v2) = cli_scan_and_claim_stealth_v2(wallet_path, node_addr, claim_matches)?;
    let v1 = v2
        .into_iter()
        .map(|(a, amt, ok, bal, _)| (a, amt, ok, bal))
        .collect();
    Ok((scanned, v1))
}

/// Queries and cryptographically verifies a `<256-byte` Merkle `StateInclusionProof`
/// so a lightweight wallet never blindly trusts an RPC node's reported balance.
pub fn cli_verify_light_balance(
    wallet_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<(Address, Amount, u64, usize, Hash32)> {
    let master = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::pocket_keypair(&master);
    let address = kp.address();

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetLightAccountProof { address },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let NodeRpcResponse::LightAccountProof {
        found: true,
        authenticated_root,
        balance,
        nonce,
        inclusion_proof_bytes,
    } = resp
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "account not present in node's AuthenticatedStateTree",
        ));
    };

    let branch = StateInclusionProof::from_bytes(&inclusion_proof_bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed StateInclusionProof bytes",
        )
    })?;
    let leaf = StateLeaf {
        address,
        balance,
        nonce,
    };
    if !branch.verify(&leaf, &authenticated_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: untrusted RPC returned forged balance failing Merkle verification!",
        ));
    }
    Ok((
        address,
        balance,
        nonce,
        inclusion_proof_bytes.len(),
        authenticated_root,
    ))
}

/// Wraps an operator RPC request in `NodeRpcRequest::WithAdminToken` using the node's
/// `<data_dir>/admin.cookie` secret.
pub fn wrap_admin_rpc(node_addr: SocketAddr, inner: NodeRpcRequest) -> io::Result<NodeRpcRequest> {
    let token = xcr_sdk::resolve_admin_token_for_node(node_addr).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing admin.cookie for local node (set --admin-cookie <path> or XCR_ADMIN_COOKIE)",
        )
    })?;
    Ok(NodeRpcRequest::WithAdminToken {
        token,
        inner: Box::new(inner),
    })
}

/// Sends a graceful `ShutdownDaemon` RPC command to `node_addr`.
pub fn cli_shutdown_daemon(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let req = wrap_admin_rpc(node_addr, NodeRpcRequest::ShutdownDaemon)?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Publishes the wallet's stealth address to `node_addr`'s directory and returns its short code
/// (`xcrsid1_...`), which payers resolve and check against the address's hash.
pub fn cli_publish_stealth_address_with_seed(
    master_seed: &[u8; 32],
    node_addr: SocketAddr,
) -> io::Result<String> {
    let meta = xcr_sdk::stealth_keypair(master_seed).meta_address();
    match rpc_call(
        node_addr,
        &NodeRpcRequest::PublishStealthAddress {
            meta_bytes: meta.to_bytes(),
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::StealthAddressPublished { id } if id == meta.id() => Ok(meta.short_code()),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// [`cli_publish_stealth_address_with_seed`] for the wallet at `wallet_path`.
pub fn cli_publish_stealth_address(
    wallet_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<String> {
    cli_publish_stealth_address_with_seed(&load_wallet_seed(wallet_path)?, node_addr)
}

/// Builds a scannable `xcr:` merchant/peer Payment Request URI and terminal QR code for `wallet_path`.
///
/// The wallet's stealth address is published to `node_addr` and the request names its short
/// code (`xcrsid1_`), giving a small QR code any phone reads instantly. If no node can be
/// reached, the request carries the full address instead (a much denser code).
pub fn cli_create_invoice_qr(
    wallet_path: &Path,
    amount: Amount,
    invoice: &str,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, String)> {
    let target = match cli_publish_stealth_address(wallet_path, node_addr) {
        Ok(short_code) => short_code,
        Err(_) => cli_stealth_address(wallet_path)?.1,
    };
    let req = PaymentRequestUri::new(target)
        .with_amount(amount)
        .with_invoice(invoice)
        .with_memo(memo);
    let uri = req.to_uri();
    let qr = req
        .to_qr_code()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok((uri, qr.to_terminal_unicode()))
}

/// Locks `amount` from `wallet_path` into a shareable `xcr://claim#<64-hex>` Bearer Cash Voucher
/// and returns `(voucher_uri, terminal_qr_string, FastPayReceipt)`.
pub fn cli_create_bearer_voucher(
    wallet_path: &Path,
    voucher_entropy: [u8; 32],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, String, NodeRpcResponse)> {
    let master = load_wallet_seed(wallet_path)?;
    let mut kp = xcr_sdk::pocket_keypair(&master);
    let from = kp.address();

    let NodeRpcResponse::PocketInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket is not registered on target node",
        ));
    };

    let voucher_secret = domain_hash(
        "XCR.CLI.VOUCHER_SK.V1",
        &[&master, &nonce.to_le_bytes(), &voucher_entropy],
    )
    .0;
    let memo_opt = if memo.trim().is_empty() {
        None
    } else {
        Some(memo.trim().to_owned())
    };
    let voucher = BearerVoucher::new(voucher_secret, Some(amount), memo_opt);
    let (stealth_out, kdf, _, _) = voucher.derive_claim_material();

    let gamma = Scalar::hash_from_parts("XCR.CLI.VOUCHER_GAMMA.V1", &[&kdf, &nonce.to_le_bytes()]);
    let bp_seed = domain_hash("XCR.CLI.VOUCHER_BP.V1", &[&kdf, &nonce.to_le_bytes()]).0;
    let (v_commit, bp_proof) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Bulletproof prove failed"))?;
    let bp_bytes = bp_proof.to_bytes();

    let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount,
        fee,
        nonce,
        commitment: commitment_hash,
        innocence_nullifier: None,
    };
    let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&mut kp, &kind);

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction {
                id: tx_id,
                kind,
                signature_bytes: sig_bytes,
            },
            value_commitment: v_commit.to_bytes(),
            bulletproof_672: bp_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let uri = voucher.to_uri();
    if matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. }) {
        let encrypted_memo = encrypt_stealth_memo(&kdf, memo);
        let _ = rpc_call(
            node_addr,
            &NodeRpcRequest::AnnounceStealthOutputV2 {
                one_time_address: stealth_out.one_time_address,
                ephemeral_pub: stealth_out.ephemeral_pub,
                view_tag: stealth_out.view_tag,
                encrypted_memo,
                kem_ciphertext: stealth_out.kem_ciphertext.clone(),
            },
            Duration::from_millis(2_500),
        );
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wallet_path, "history"),
            &master,
            "voucher_out",
            amount,
            &uri,
            memo,
        );
    }
    let qr_str = xcr_sdk::qr::QrCode::encode_str(&voucher.to_uri())
        .map(|q| q.to_terminal_unicode())
        .unwrap_or_default();
    Ok((uri, qr_str, resp))
}

/// Redeems a shareable `xcr://claim#<64-hex>` Bearer Cash Voucher into `wallet_path` (auto-creating
/// `wallet_path` if the recipient doesn't even have a wallet yet!).
pub fn cli_claim_bearer_voucher(
    wallet_path: &Path,
    voucher_uri: &str,
    fallback_new_wallet_seed: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Address, Option<String>, NodeRpcResponse)> {
    let voucher = BearerVoucher::parse(voucher_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcr://claim#<64-hex>` voucher URI",
        )
    })?;
    let master = if wallet_path.exists() {
        load_wallet_seed(wallet_path)?
    } else {
        save_wallet_seed(wallet_path, &fallback_new_wallet_seed)?;
        cli_keys_seed(&fallback_new_wallet_seed)
    };
    let pocket_kp = xcr_sdk::pocket_keypair(&master);
    let pocket_addr = pocket_kp.address();

    let (one_time_address, spend_pub, kdf, claim_signature) = voucher.sign_claim_for(&pocket_addr);
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimStealthUtxo {
            one_time_address,
            claimant_pocket: pocket_addr,
            claimant_pubkey: pocket_kp.public_key(),
            spend_pub,
            kdf,
            claim_signature,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if let NodeRpcResponse::StealthClaimReceipt {
        accepted: true,
        claimed_amount,
        ..
    } = &resp
    {
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wallet_path, "history"),
            &master,
            "voucher_in",
            *claimed_amount,
            one_time_address.short_hex(),
            voucher.memo.as_deref().unwrap_or(""),
        );
    }
    Ok((pocket_addr, voucher.memo, resp))
}

/// Queries a validator via `InspectQuery` and cryptographically verifies any returned `<256B`
/// Merkle `StateInclusionProof`.
pub fn cli_inspect_query(
    node_addr: SocketAddr,
    query: &str,
) -> io::Result<(NodeRpcResponse, bool)> {
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::InspectQuery {
            query: query.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let merkle_ok = match &resp {
        NodeRpcResponse::InspectResult {
            kind: 1,
            address,
            balance,
            nonce,
            authenticated_root,
            inclusion_proof_bytes,
            ..
        } => StateInclusionProof::from_bytes(inclusion_proof_bytes).is_some_and(|branch| {
            branch.verify(
                &StateLeaf {
                    address: *address,
                    balance: *balance,
                    nonce: *nonce,
                },
                authenticated_root,
            )
        }),
        NodeRpcResponse::InspectResult { kind: 2, .. } => true,
        _ => false,
    };
    Ok((resp, merkle_ok))
}

/// Splits a wallet's master seed into `total_shares` `K-of-N` Shamir Guardian Shares.
pub fn cli_split_shamir_backup(
    wallet_path: &Path,
    threshold: u8,
    total_shares: u8,
    entropy: [u8; 32],
) -> io::Result<Vec<ShamirShare>> {
    let seed = load_master_seed(wallet_path)?;
    split_secret_shamir(&seed, threshold, total_shares, &entropy)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

/// Reconstructs a wallet file from at least `K` comma-separated `xcrshare1_...` Guardian Share URIs.
pub fn cli_combine_shamir_backup(
    wallet_path: &Path,
    share_uris: &[&str],
) -> io::Result<(Address, String)> {
    let mut parsed = Vec::with_capacity(share_uris.len());
    for u in share_uris {
        let s = ShamirShare::from_uri(u)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        parsed.push(s);
    }
    let rec = combine_secret_shamir(&parsed)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    save_wallet_seed(wallet_path, rec.as_bytes())?;
    cli_stealth_address(wallet_path)
}

/// Exports the watch-only 33-byte `PublicKey` (`66` hex chars) of `wallet_path` so an online
/// watch-only device can prepare `xcrunsigned1_` QR codes without holding the private seed.
pub fn cli_export_watch_pubkey_hex(wallet_path: &Path) -> io::Result<(Address, String)> {
    let master = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::pocket_keypair(&master);
    let pk = kp.public_key();
    let hex66 = format!("{:02x}{}", pk.scheme as u8, pk.merkle_root.to_hex());
    Ok((kp.address(), hex66))
}

fn parse_watch_pubkey_hex(hex66: &str) -> Option<xcr_crypto::PublicKey> {
    let raw = hex_decode_array::<33>(hex66.trim())?;
    let scheme = SignatureScheme::from_u8(raw[0])?;
    let root: [u8; 32] = raw[1..33].try_into().ok()?;
    Some(xcr_crypto::PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

/// Online Watch-Only Step 1: Prepares an `xcrunsigned1_` QR request + public `672B` Bulletproof
/// bundle file without needing any private key! The account must be a hybrid or hybrid multisig
/// account, on every network: a transfer from any other kind of account is never prepared.
#[allow(clippy::too_many_arguments)]
pub fn cli_cold_prepare(
    sender_pubkey_hex66: &str,
    recipient_str: &str,
    amount: Amount,
    fee: Amount,
    memo: &str,
    entropy: [u8; 32],
    bundle_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<(String, String)> {
    let sender_pk = parse_watch_pubkey_hex(sender_pubkey_hex66).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid 66-hex watch-only pubkey (run `xcr-cli export-pubkey` on cold wallet)",
        )
    })?;
    require_quantum_safe_account(&sender_pk)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let from = sender_pk.to_address();
    let NodeRpcResponse::PocketInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "sender Pocket not registered on node",
        ));
    };

    let (target_meta, uri_amt, uri_memo) =
        resolve_recipient_destination(None, recipient_str, node_addr)?;
    let final_amount = uri_amt.filter(|a| !a.is_zero()).unwrap_or(amount);
    let final_memo = if !memo.trim().is_empty() {
        memo.trim().to_owned()
    } else {
        uri_memo.unwrap_or_default()
    };

    let (stealth_out, shared_secret) =
        derive_stealth_output(&target_meta, &entropy).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "recipient stealth address has an invalid ML-KEM key",
            )
        })?;
    let gamma =
        Scalar::hash_from_parts("XCR.COLD.GAMMA.V1", &[&shared_secret, &nonce.to_le_bytes()]);
    let bp_seed = domain_hash("XCR.COLD.BP.V1", &[&shared_secret, &nonce.to_le_bytes()]).0;
    let (v_commit, bp_proof) = BulletproofRange64::prove(final_amount, gamma, 64, &bp_seed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Bulletproof prove failed"))?;
    let bp_bytes = bp_proof.to_bytes();
    let enc_memo = encrypt_stealth_memo(&shared_secret, &final_memo);

    let unsigned = UnsignedColdTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount: final_amount,
        fee,
        nonce,
        value_commitment: v_commit.to_bytes(),
    };
    let unsigned_uri = unsigned.to_uri();
    let qr_str = unsigned
        .to_qr_code()
        .map(|q| q.to_terminal_unicode())
        .unwrap_or_default();

    // Persist public-only bundle
    // (`unsigned_uri\nsender_pubkey_hex66\neph_hex\nbp_hex\nmemo_hex\nkem_ciphertext_hex`):
    let mut bundle_txt = String::with_capacity(
        unsigned_uri.len()
            + 66
            + 64
            + bp_bytes.len() * 2
            + enc_memo.len() * 2
            + stealth_out.kem_ciphertext.len() * 2
            + 8,
    );
    bundle_txt.push_str(&unsigned_uri);
    bundle_txt.push('\n');
    bundle_txt.push_str(sender_pubkey_hex66.trim());
    bundle_txt.push('\n');
    bundle_txt.push_str(&Hash32::from_bytes(stealth_out.ephemeral_pub).to_hex());
    bundle_txt.push('\n');
    hex_encode_into(&mut bundle_txt, &bp_bytes);
    bundle_txt.push('\n');
    hex_encode_into(&mut bundle_txt, &enc_memo);
    bundle_txt.push('\n');
    hex_encode_into(&mut bundle_txt, &stealth_out.kem_ciphertext);
    bundle_txt.push('\n');
    fs::write(bundle_path, bundle_txt)?;
    Ok((unsigned_uri, qr_str))
}

/// What the air-gapped device shows after signing a cold transfer.
#[derive(Clone, Debug)]
pub struct ColdSignOutput {
    /// The transfer that was signed, for review.
    pub unsigned: UnsignedColdTransfer,
    /// The whole reply as one piece of text (`xcrsigned2_...`), for a file or copy and paste.
    pub reply: String,
    /// The same reply as QR codes to show one after another: each `xcrpart1_...` part and its
    /// terminal rendering. A full hybrid signature is far too long for one QR code.
    pub qr_parts: Vec<(String, String)>,
}

/// Air-Gapped Offline Step 2: Signs `xcrunsigned1_...` completely offline (`0` sockets opened)
/// with the wallet's hybrid Schnorr + ML-DSA-65 key.
pub fn cli_cold_sign_offline(wallet_path: &Path, unsigned_uri: &str) -> io::Result<ColdSignOutput> {
    let unsigned = UnsignedColdTransfer::from_uri(unsigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrunsigned1_` URI payload",
        )
    })?;
    let master = load_wallet_seed(wallet_path)?;
    let signed = unsigned
        .sign_offline(&master)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    let qr_parts = signed
        .to_qr_parts()
        .into_iter()
        .map(|part| {
            let qr = xcr_sdk::QrCode::encode_str(&part)
                .map(|q| q.to_terminal_unicode())
                .unwrap_or_default();
            (part, qr)
        })
        .collect();
    Ok(ColdSignOutput {
        reply: signed.to_uri(),
        unsigned,
        qr_parts,
    })
}

/// Online Watch-Only Step 3: Verifies the air-gapped device's reply against the public bundle
/// and broadcasts in 1 RTT!
///
/// `signed_reply` is the whole `xcrsigned2_...` reply, or its `xcrpart1_...` QR parts in any
/// order, separated by spaces, commas or new lines. Nothing is sent unless the reply answers the
/// prepared transfer and carries a valid hybrid (or hybrid multisig) signature for its account;
/// `xcrsigned1_` replies are refused.
pub fn cli_cold_broadcast(
    bundle_path: &Path,
    signed_reply: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let raw = fs::read_to_string(bundle_path)?;
    let mut lines = raw.lines();
    let u_uri = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt bundle"))?;
    let pk_hex = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt bundle"))?;
    let eph_hex = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt bundle"))?;
    let bp_hex = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "corrupt bundle"))?;
    let memo_hex = lines.next().unwrap_or("");
    let kem_hex = lines.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "bundle has no ML-KEM ciphertext (prepared by an older version)",
        )
    })?;

    let unsigned = UnsignedColdTransfer::from_uri(u_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid unsigned in bundle"))?;
    let sender_pk = parse_watch_pubkey_hex(pk_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid pubkey in bundle"))?;
    let refused = |e: xcr_sdk::ColdSignError| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("air-gapped reply refused: {e}"),
        )
    };
    let mut collector = ColdReplyCollector::new(unsigned.clone(), sender_pk).map_err(refused)?;
    let tx = match collector
        .add(&signed_reply.replace(',', " "))
        .map_err(refused)?
    {
        ColdReplyProgress::Complete(tx) => *tx,
        ColdReplyProgress::Partial { have, count } => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the reply is incomplete: {have} of {count} QR parts given"),
            ));
        }
    };

    let ephemeral_pub = hex_decode_array::<32>(eph_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid eph in bundle"))?;
    let bulletproof_672 = hex_decode(bp_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid bp in bundle"))?;
    let encrypted_memo = hex_decode(memo_hex).unwrap_or_default();
    let kem_ciphertext = hex_decode(kem_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid kem ciphertext in bundle",
        )
    })?;

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment: unsigned.value_commitment,
            bulletproof_672,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. }) {
        let _ = rpc_call(
            node_addr,
            &NodeRpcRequest::AnnounceStealthOutputV2 {
                one_time_address: unsigned.to_stealth,
                ephemeral_pub,
                view_tag: unsigned.stealth_view_tag,
                encrypted_memo,
                kem_ciphertext,
            },
            Duration::from_millis(2_500),
        );
    }
    Ok(resp)
}

/// Multi-recipient batch payout (`"dest1:4.50:Coffee,dest2:0.50:Tip"`), pre-validating total balance
/// and proving all `672B` Bulletproofs in parallel across CPU cores before pipelining over 1 socket!
pub fn cli_send_multi_payout(
    wallet_path: &Path,
    batch_spec: &str,
    node_addr: SocketAddr,
) -> io::Result<Vec<(String, Amount, Hash32, u16)>> {
    let mut legs: Vec<(String, Amount, String)> = Vec::new();
    for item in batch_spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut parts = item.splitn(3, ':');
        let dest = parts.next().unwrap_or("").trim();
        let amt_s = parts.next().unwrap_or("").trim();
        let note = parts.next().unwrap_or("").trim();
        let amt = parse_decimal_xcr(amt_s)
            .filter(|a| !a.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid leg `{item}` (expected `dest:amount_xcr[:memo]`)"),
                )
            })?;
        if dest.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty recipient in batch",
            ));
        }
        legs.push((dest.to_owned(), amt, note.to_owned()));
    }
    if legs.is_empty() || legs.len() > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "batch must contain 1..=16 recipients",
        ));
    }

    let master = load_wallet_seed(wallet_path)?;
    let mut kp = xcr_sdk::pocket_keypair(&master);
    let from = kp.address();

    let NodeRpcResponse::PocketInfo {
        found: true,
        balance,
        nonce: base_nonce,
        ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket not registered on node",
        ));
    };

    let fee = Amount::from_bits(500);
    let mut total_needed = Amount::ZERO;
    for (_, amt, _) in &legs {
        total_needed = total_needed
            .checked_add(*amt)
            .and_then(|s| s.checked_add(fee))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "batch amount overflow"))?;
    }
    if balance < total_needed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "insufficient Pocket balance ({}) for total batch ({})",
                balance.format_symbolic(),
                total_needed.format_symbolic()
            ),
        ));
    }

    // Resolve every leg before proving anything, so one bad recipient fails the whole batch.
    let targets = legs
        .iter()
        .map(|(dest, amt, note)| {
            let (meta, _, _) = resolve_recipient_destination(Some(wallet_path), dest, node_addr)?;
            Ok((dest.clone(), meta, *amt, note.clone()))
        })
        .collect::<io::Result<Vec<_>>>()?;

    // Prove all N `672B` Bulletproofs in parallel across CPU cores!
    let proved: Vec<_> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(targets.len());
        for (idx, (dest, meta, amt, note)) in targets.into_iter().enumerate() {
            let seq_nonce = base_nonce + idx as u64;
            let m_copy = master;
            handles.push(s.spawn(move || {
                let eph_seed = domain_hash(
                    "XCR.CLI.BATCH_EPH.V1",
                    &[&m_copy, &seq_nonce.to_le_bytes(), dest.as_bytes()],
                )
                .0;
                // Recipients were parsed (and their ML-KEM keys checked) above.
                let (stealth_out, shared) = derive_stealth_output(&meta, &eph_seed)
                    .expect("validated recipient meta-address");
                let gamma = Scalar::hash_from_parts(
                    "XCR.CLI.BP_GAMMA.V1",
                    &[&shared, &seq_nonce.to_le_bytes()],
                );
                let bp_seed =
                    domain_hash("XCR.CLI.BP_SEED.V1", &[&shared, &seq_nonce.to_le_bytes()]).0;
                let (vc, bp) = BulletproofRange64::prove(amt, gamma, 64, &bp_seed).unwrap();
                let enc_memo = encrypt_stealth_memo(&shared, &note);
                (
                    dest,
                    amt,
                    note,
                    seq_nonce,
                    stealth_out,
                    vc.to_bytes(),
                    bp.to_bytes(),
                    enc_memo,
                )
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    let mut receipts = Vec::with_capacity(proved.len());
    for (dest, amt, note, seq_nonce, stealth_out, vc_bytes, bp_bytes, enc_memo) in proved {
        let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&vc_bytes]);
        let kind = TransactionKind::FastTransfer {
            from,
            to_stealth: stealth_out.one_time_address,
            stealth_view_tag: stealth_out.view_tag,
            amount: amt,
            fee,
            nonce: seq_nonce,
            commitment: commitment_hash,
            innocence_nullifier: None,
        };
        let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&mut kp, &kind);
        let resp = ch.call(
            &NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction {
                    id: tx_id,
                    kind,
                    signature_bytes: sig_bytes,
                },
                value_commitment: vc_bytes,
                bulletproof_672: bp_bytes,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        match resp {
            NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                ..
            } => {
                let _ = ch.call(
                    &NodeRpcRequest::AnnounceStealthOutputV2 {
                        one_time_address: stealth_out.one_time_address,
                        ephemeral_pub: stealth_out.ephemeral_pub,
                        view_tag: stealth_out.view_tag,
                        encrypted_memo: enc_memo,
                        kem_ciphertext: stealth_out.kem_ciphertext.clone(),
                    },
                    Duration::from_millis(2_500),
                );
                EncryptedActivityLog::append_and_persist(
                    &cli_sidecar_path(wallet_path, "history"),
                    &master,
                    "sent",
                    amt,
                    tx_id.to_hex(),
                    format!("{dest}: {note}"),
                );
                receipts.push((dest, amt, tx_id, finality_latency_ms));
            }
            NodeRpcResponse::FastPayReceipt { message, .. } => {
                return Err(io::Error::other(format!(
                    "batch leg `{dest}` rejected: {message}"
                )));
            }
            other => {
                return Err(io::Error::other(format!("unexpected reply: {other:?}")));
            }
        }
    }
    Ok(receipts)
}

/// Generates `ways` equal-share `xcr:` invoice URIs + terminal QR codes for splitting a group tab.
pub fn cli_split_bill_invoices(
    wallet_path: &Path,
    total_amount: Amount,
    ways: u64,
    memo: &str,
) -> io::Result<Vec<(u64, Amount, String)>> {
    if ways == 0 || ways > 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ways must be 1..=32",
        ));
    }
    let (_, stealth_uri) = cli_stealth_address(wallet_path)?;
    let each_bits = total_amount.bits() / ways;
    let rem_bits = total_amount.bits() % ways;
    let mut out = Vec::with_capacity(ways as usize);
    for idx in 1..=ways {
        let share_bits = if idx == 1 {
            each_bits + rem_bits
        } else {
            each_bits
        };
        let amt = Amount::from_bits(share_bits);
        let inv = format!("SPLIT-{idx}of{ways}");
        let uri = PaymentRequestUri::new(&stealth_uri)
            .with_amount(amt)
            .with_invoice(inv)
            .with_memo(memo)
            .to_uri();
        out.push((idx, amt, uri));
    }
    Ok(out)
}

/// Manages pull-free recurring subscriptions stored AEAD-encrypted in `<wallet>.subs`.
pub fn cli_list_subscriptions(wallet_path: &Path) -> io::Result<Vec<SubscriptionMandate>> {
    let seed = load_wallet_seed(wallet_path)?;
    let book = SubscriptionBook::load(&cli_sidecar_path(wallet_path, "subs"), &seed);
    Ok(book.mandates().to_vec())
}

pub fn cli_add_subscription(
    wallet_path: &Path,
    label: &str,
    recipient: &str,
    amount: Amount,
    interval_secs: u64,
    now_unix: u64,
) -> io::Result<u64> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let id = book.add_mandate(label, recipient, amount, interval_secs, now_unix);
    book.save(&sub_path, &seed)?;
    Ok(id)
}

pub fn cli_cancel_subscription(wallet_path: &Path, id: u64) -> io::Result<bool> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let ok = book.cancel(id);
    if ok {
        book.save(&sub_path, &seed)?;
    }
    Ok(ok)
}

pub fn cli_run_due_subscriptions(
    wallet_path: &Path,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<Vec<(u64, String, Amount, Hash32)>> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let due = book.due_mandates(now_unix);
    let mut paid = Vec::new();
    for m in due {
        let cycle_memo = format!(
            "SUB#{}: {} (Cycle #{})",
            m.id,
            m.label,
            m.completed_cycles + 1
        );
        if let Ok(NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            ..
        }) = cli_send_bulletproof_payment_with_memo(
            wallet_path,
            m.recipient.as_bytes(),
            m.amount,
            Amount::from_bits(500),
            &cycle_memo,
            node_addr,
        ) {
            book.mark_cycle_paid(m.id, now_unix);
            paid.push((m.id, m.label, m.amount, tx_id));
        }
    }
    if !paid.is_empty() {
        book.save(&sub_path, &seed)?;
    }
    Ok(paid)
}

/// Exports the wallet's 24-word checksummed paper backup phrase and numbered recovery card.
pub fn cli_export_backup_words(wallet_path: &Path) -> io::Result<(String, String)> {
    let seed = load_master_seed(wallet_path)?;
    Ok((encode_mnemonic_24(&seed), format_backup_card_24(&seed)))
}

/// Recovers a wallet file from a 24-word checksummed paper backup phrase.
pub fn cli_recover_from_words(
    wallet_path: &Path,
    words_phrase: &str,
) -> io::Result<(Address, String)> {
    let seed = decode_mnemonic_24(words_phrase)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    save_wallet_seed(wallet_path, &seed)?;
    cli_stealth_address(wallet_path)
}

/// Exports the wallet's language-neutral `GF(256)` Reed-Solomon `RS(44, 36)` Century Backup plate and URI.
pub fn cli_export_century_backup(wallet_path: &Path) -> io::Result<(String, String)> {
    let seed = load_master_seed(wallet_path)?;
    Ok((
        encode_century_backup_uri(&seed),
        format_century_backup_plate(&seed),
    ))
}

/// Recovers a wallet file from a language-neutral `RS(44, 36)` Century Backup plate or URI
/// (healing up to 8 `???` erasures or 4 silent group errors).
pub fn cli_recover_from_century_backup(
    wallet_path: &Path,
    century_text: &str,
) -> io::Result<(Address, String)> {
    let seed = recover_century_backup(century_text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    save_wallet_seed(wallet_path, seed.as_bytes())?;
    cli_stealth_address(wallet_path)
}

fn decode_hex32_cli(s: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(s.trim())
}

/// Resolves either a full 64-hex `Address` (`xcr1_<64-hex>` or `<64-hex>`) or a short `xcr1_<prefix>`
/// via `InspectQuery` RPC, verifying that any RPC-returned `Address` actually matches the queried prefix.
pub fn cli_resolve_pocket_address(addr_str: &str, node_addr: SocketAddr) -> io::Result<Address> {
    let trimmed = addr_str.trim();
    let hex_candidate = trimmed.strip_prefix("xcr1_").unwrap_or(trimmed);
    if let Some(raw) = decode_hex32_cli(hex_candidate) {
        return Ok(Address::from_bytes(raw));
    }
    if trimmed.starts_with('@') || trimmed.to_ascii_lowercase().ends_with(".xcr") {
        let canon = xcr_sdk::normalize_xcr_handle(trimmed).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid @handle `{trimmed}`"),
            )
        })?;
        return match rpc_call(
            node_addr,
            &NodeRpcRequest::ResolveHandle {
                name: trimmed.to_owned(),
            },
            DEFAULT_RPC_TIMEOUT,
        )? {
            NodeRpcResponse::HandleResolution {
                found: true,
                normalized_name,
                owner,
                ..
            } if normalized_name.eq_ignore_ascii_case(&canon) && owner != Address([0u8; 32]) => {
                Ok(owner)
            }
            NodeRpcResponse::HandleResolution { .. } => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("handle `{trimmed}` is not registered"),
            )),
            other => Err(io::Error::other(format!(
                "unexpected ResolveHandle reply: {other:?}"
            ))),
        };
    }
    if let Ok(NodeRpcResponse::InspectResult {
        kind: 1, address, ..
    }) = rpc_call(
        node_addr,
        &NodeRpcRequest::InspectQuery {
            query: trimmed.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    ) {
        let lower = hex_candidate.to_ascii_lowercase();
        let full_hex = Hash32(address.0).to_hex();
        let prefix_matches = (!lower.is_empty()
            && lower.bytes().all(|b| b.is_ascii_hexdigit())
            && full_hex.starts_with(&lower))
            || address.short_hex().eq_ignore_ascii_case(trimmed);
        if prefix_matches {
            return Ok(address);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "RPC returned mismatched Pocket address {} for query `{trimmed}`",
                address.short_hex()
            ),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("could not resolve registered Pocket address `{trimmed}`"),
    ))
}

// ============================================================================
// k-of-n hybrid multisig, HTLCs, payment channels, digital checks and swap offers
// ============================================================================

fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn csv_items(csv: &str) -> impl Iterator<Item = &str> {
    csv.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// Builds a k-of-n multisig account from members' 66-hex hybrid pocket keys (from
/// `export-pubkey`). Returns the `xcrmsig1_` policy, the account's 66-hex watch-only key and
/// its address.
pub fn cli_multisig_create(
    threshold: u8,
    members_csv: &str,
) -> io::Result<(String, String, xcr_types::Address)> {
    let members = csv_items(members_csv)
        .map(|hex| {
            parse_watch_pubkey_hex(hex)
                .ok_or_else(|| invalid_input(format!("invalid 66-hex member key `{hex}`")))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let policy = xcr_crypto::MultisigPolicy::new(threshold, members).ok_or_else(|| {
        invalid_input(format!(
            "need 1 <= threshold <= members <= {} distinct hybrid member keys",
            xcr_crypto::MAX_MULTISIG_MEMBERS
        ))
    })?;
    let account = policy.account_public_key();
    let mut hex66 = String::with_capacity(66);
    hex_encode_into(&mut hex66, &[account.scheme as u8]);
    hex_encode_into(&mut hex66, account.merkle_root.as_bytes());
    Ok((policy_to_uri(&policy), hex66, account.to_address()))
}

/// Signs an `xcrunsigned1_` transfer from a multisig account as one member (this wallet).
pub fn cli_multisig_sign(
    wallet_path: &Path,
    policy_uri: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let unsigned = UnsignedColdTransfer::from_uri(unsigned_uri)
        .ok_or_else(|| invalid_input("invalid xcrunsigned1_ URI"))?;
    let seed = load_wallet_seed(wallet_path)?;
    multisig_sign_cold_transfer(&policy, &seed, &unsigned)
        .map(|share| share.to_uri())
        .map_err(invalid_input)
}

/// Combines members' `xcrshare1_` signatures into the `xcrsigned2_` reply.
pub fn cli_multisig_combine(
    policy_uri: &str,
    shares_csv: &str,
    unsigned_uri: &str,
) -> io::Result<String> {
    let policy =
        policy_from_uri(policy_uri).ok_or_else(|| invalid_input("invalid xcrmsig1_ policy"))?;
    let unsigned = UnsignedColdTransfer::from_uri(unsigned_uri)
        .ok_or_else(|| invalid_input("invalid xcrunsigned1_ URI"))?;
    let shares = csv_items(shares_csv)
        .map(|uri| {
            MultisigShare::from_uri(uri)
                .ok_or_else(|| invalid_input("invalid xcrshare1_ signature"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    multisig_combine_cold_transfer(&policy, &unsigned, &shares)
        .map(|signed| signed.to_uri())
        .map_err(invalid_input)
}

pub fn cli_generate_htlc_secret(entropy: [u8; 32]) -> (String, String) {
    let (pre, hl) = generate_htlc_secret(&entropy);
    (Hash32(pre).to_hex(), hl.to_hex())
}

pub fn cli_htlc_lock(
    wallet_path: &Path,
    recipient_str: &str,
    amount: Amount,
    hashlock_hex: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_htlc_lock_with_seed(
        &seed,
        recipient_str,
        amount,
        hashlock_hex,
        expiry_unix,
        salt,
        node_addr,
    )
}

pub fn cli_htlc_lock_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    amount: Amount,
    hashlock_hex: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let hl_bytes = decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?;
    let hashlock = Hash32::from_bytes(hl_bytes);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, escrow_id, sig65) =
        sign_htlc_lock(seed, &recipient, amount, fee, &hashlock, expiry_unix, salt);
    rpc_call(
        node_addr,
        &NodeRpcRequest::LockHtlc {
            escrow_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            fee,
            hashlock,
            expiry_unix,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_htlc_claim(
    escrow_hex: &str,
    preimage_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let escrow_id = Hash32::from_bytes(decode_hex32_cli(escrow_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "escrow-id must be 64 hex chars",
        )
    })?);
    let preimage = decode_hex32_cli(preimage_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "preimage must be 64 hex chars")
    })?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_htlc_refund(escrow_hex: &str, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let escrow_id = Hash32::from_bytes(decode_hex32_cli(escrow_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "escrow-id must be 64 hex chars",
        )
    })?);
    rpc_call(
        node_addr,
        &NodeRpcRequest::RefundHtlc { escrow_id },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_htlc_list(node_addr: SocketAddr) -> io::Result<Vec<HtlcWireRecord>> {
    match rpc_call(node_addr, &NodeRpcRequest::GetHtlcs, DEFAULT_RPC_TIMEOUT)? {
        NodeRpcResponse::HtlcList { escrows } => Ok(escrows),
        other => Err(io::Error::other(format!(
            "unexpected HTLC reply: {other:?}"
        ))),
    }
}

pub fn cli_paychan_open(
    wallet_path: &Path,
    payee_str: &str,
    deposit: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let payee = cli_resolve_pocket_address(payee_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (payer, payer_pubkey, channel_id, sig65) =
        sign_paychan_open(&seed, &payee, deposit, fee, expiry_unix, salt);
    rpc_call(
        node_addr,
        &NodeRpcRequest::OpenPayChannel {
            channel_id,
            payer,
            payer_pubkey,
            payee,
            deposit,
            fee,
            expiry_unix,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_paychan_tick_offline(
    wallet_path: &Path,
    channel_hex: &str,
    cumulative_amount: Amount,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let channel_id = Hash32::from_bytes(decode_hex32_cli(channel_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "channel-id must be 64 hex chars",
        )
    })?);
    Ok(PayChanVoucher::sign_tick(&seed, channel_id, cumulative_amount).to_uri())
}

pub fn cli_paychan_close(voucher_uri: &str, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let v = PayChanVoucher::from_uri(voucher_uri).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrchan1_ voucher URI")
    })?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClosePayChannel {
            channel_id: v.channel_id,
            cumulative_amount: v.cumulative_amount,
            voucher_sig65: v.signature_65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_paychan_list(node_addr: SocketAddr) -> io::Result<Vec<PayChanWireRecord>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPayChannels,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PayChannelList { channels } => Ok(channels),
        other => Err(io::Error::other(format!(
            "unexpected PayChan reply: {other:?}"
        ))),
    }
}

pub fn cli_check_issue(
    wallet_path: &Path,
    payee_str: &str,
    max_amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let payee = cli_resolve_pocket_address(payee_str, node_addr)?;
    let chk = DigitalCheck::issue(&seed, payee, max_amount, expiry_unix, salt)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((chk.check_id, chk.to_uri()))
}

pub fn cli_check_cash(
    payee_wallet: &Path,
    check_uri: &str,
    actual_amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(payee_wallet)?;
    let chk = DigitalCheck::from_uri(check_uri).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrcheck1_ check URI")
    })?;
    let (actor_pubkey, actor_sig65) = sign_check_cash(&seed, &chk, actual_amount)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: false,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey,
            actual_amount,
            actor_sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_check_cancel(
    drawer_wallet: &Path,
    check_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(drawer_wallet)?;
    let chk = DigitalCheck::from_uri(check_uri).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrcheck1_ check URI")
    })?;
    let (_, actor_pubkey, actor_sig65) = sign_check_cancel(&seed, &chk.check_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::CashOrCancelCheck {
            is_cancel: true,
            check_bytes: chk.to_bytes().to_vec(),
            check_id: chk.check_id,
            actor_pubkey,
            actual_amount: Amount::ZERO,
            actor_sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cli_post_swap_offer(
    wallet_path: &Path,
    xcr_amount: Amount,
    counter_asset: &str,
    counter_amount: &str,
    hashlock_hex: &str,
    timelock_secs: u64,
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_post_swap_offer_with_seed(
        &seed,
        xcr_amount,
        counter_asset,
        counter_amount,
        hashlock_hex,
        timelock_secs,
        expiry_unix,
        node_addr,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cli_post_swap_offer_with_seed(
    seed: &[u8; 32],
    xcr_amount: Amount,
    counter_asset: &str,
    counter_amount: &str,
    hashlock_hex: &str,
    timelock_secs: u64,
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let hl = Hash32::from_bytes(decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?);
    let offer = AtomicSwapOffer::sign_new(
        seed,
        xcr_amount,
        counter_asset,
        counter_amount,
        hl,
        timelock_secs,
        expiry_unix,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let uri = offer.to_uri();
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::PostSwapOffer {
            offer_bytes: offer.to_bytes(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((uri, resp))
}

pub fn cli_list_swap_offers(node_addr: SocketAddr) -> io::Result<Vec<AtomicSwapOffer>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetSwapOffers,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::SwapOfferList { offers } => Ok(offers
            .into_iter()
            .filter_map(|raw| AtomicSwapOffer::from_bytes(&raw))
            .collect()),
        other => Err(io::Error::other(format!(
            "unexpected SwapOffer reply: {other:?}"
        ))),
    }
}

// ============================================================================
// CredScript vaults, limited keys, tokens and group pledges
// ============================================================================

pub fn cli_build_inheritance_script(
    owner_wallet: &Path,
    heir_pubkey_hex66: &str,
    unlock_unix: u64,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(owner_wallet)?;
    let owner_pk = xcr_sdk::pocket_keypair(&seed).public_key();
    let heir_pk = parse_watch_pubkey_hex(heir_pubkey_hex66)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex heir pubkey"))?;
    let script = CredScript::inheritance_vault(owner_pk, heir_pk, unlock_unix);
    Ok((script.script_hash(), script.to_uri()))
}

pub fn cli_lock_script_vault(
    wallet_path: &Path,
    script_uri: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let script = CredScript::from_uri(script_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrscript1_ URI"))?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (depositor, depositor_pubkey, vault_id, sig65) =
        sign_script_vault_lock(&seed, &script.script_hash(), amount, fee, salt);
    rpc_call(
        node_addr,
        &NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash: script.script_hash(),
            amount,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_spend_inheritance_vault(
    signer_wallet: &Path,
    vault_hex: &str,
    script_uri: &str,
    recipient_str: &str,
    amount: Amount,
    is_heir: bool,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(signer_wallet)?;
    let vault_id = Hash32::from_bytes(decode_hex32_cli(vault_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "vault-id must be 64 hex chars")
    })?);
    let script = CredScript::from_uri(script_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrscript1_ URI"))?;
    let dest = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let payouts = vec![(dest, amount)];
    let digest = script_vault_spend_digest(&vault_id, &payouts);
    let mut kp = xcr_sdk::pocket_keypair(&seed);
    let sig65 = xcr_sdk::sign_self_contained(&mut kp, digest.as_bytes());
    let witness = if is_heir {
        vec![
            CredWitnessItem::Signature65(vec![0u8; 65]),
            CredWitnessItem::Signature65(sig65),
        ]
    } else {
        vec![
            CredWitnessItem::Signature65(sig65),
            CredWitnessItem::Signature65(vec![0u8; 65]),
        ]
    };
    rpc_call(
        node_addr,
        &NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.to_bytes(),
            witness_bytes: encode_witness_stack(&witness),
            payouts,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_issue_limited_key(
    wallet_path: &Path,
    max_spend: Amount,
    allowed_recipient_opt: Option<&str>,
    expiry_unix: u64,
    entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let allowed = match allowed_recipient_opt {
        Some(s) if !s.trim().is_empty() && s != "merchant-default" => {
            Some(cli_resolve_pocket_address(s, node_addr)?)
        }
        _ => None,
    };
    let grant = LimitedKeyGrant::issue(&seed, max_spend, allowed, expiry_unix, entropy)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((grant.session_id, grant.to_uri()))
}

pub fn cli_session_spend(
    session_uri: &str,
    recipient_str: &str,
    amount: Amount,
    sponsor_wallet: Option<&Path>,
    spend_salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let grant = LimitedKeyGrant::from_uri(session_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid xcrlimitkey1_ limited key URI",
        )
    })?;
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let (spend_id, actor_sig65) = grant
        .sign_session_spend(recipient, amount, spend_salt)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let sponsor = if let Some(sp_path) = sponsor_wallet {
        let sp_seed = load_wallet_seed(sp_path)?;
        Some(sign_covered_fee(&sp_seed, &spend_id, fee))
    } else {
        None
    };
    rpc_call(
        node_addr,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: grant.public_grant().to_bytes(),
            session_id: grant.session_id,
            spend_id,
            recipient,
            amount,
            fee,
            spend_salt,
            actor_pubkey: grant.session_pubkey,
            actor_sig65,
            sponsor,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_session_revoke(
    owner_wallet: &Path,
    session_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(owner_wallet)?;
    let grant = LimitedKeyGrant::from_uri(session_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid xcrlimitkey1_ limited key URI",
        )
    })?;
    let (_, actor_pubkey, actor_sig65) = sign_limited_key_revoke(&seed, &grant.session_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: true,
            grant_bytes: grant.public_grant().to_bytes(),
            session_id: grant.session_id,
            spend_id: Hash32::ZERO,
            recipient: Address::default(),
            amount: Amount::ZERO,
            fee: Amount::ZERO,
            spend_salt: [0u8; 16],
            actor_pubkey,
            actor_sig65,
            sponsor: None,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_issue_token(
    wallet_path: &Path,
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_issue_token_with_seed(&seed, ticker, total_supply, salt, node_addr)
}

pub fn cli_issue_token_with_seed(
    seed: &[u8; 32],
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mint = TokenIssue::sign_new(seed, ticker, total_supply, 0, fee, salt)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::IssueToken {
            asset_id: mint.asset_id,
            issuer: mint.issuer,
            issuer_pubkey: mint.issuer_pubkey,
            ticker: mint.ticker,
            total_supply: mint.total_supply,
            decimals: mint.decimals,
            fee: mint.fee,
            salt: mint.salt,
            sig65: mint.sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_send_token(
    wallet_path: &Path,
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_send_token_with_seed(&seed, asset_hex, recipient_str, units, salt, node_addr)
}

pub fn cli_send_token_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, xfer_id, sig65) =
        sign_token_send(seed, &asset_id, &recipient, units, fee, salt);
    rpc_call(
        node_addr,
        &NodeRpcRequest::SendToken {
            xfer_id,
            asset_id,
            sender,
            sender_pubkey,
            recipient,
            units,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_list_tokens(
    wallet_opt: Option<&Path>,
    node_addr: SocketAddr,
) -> io::Result<Vec<AssetWireRecord>> {
    let owner = wallet_opt.and_then(|p| {
        load_wallet_seed(p)
            .ok()
            .map(|s| xcr_sdk::pocket_keypair(&s).address())
    });
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetTokenBalances { owner },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::AssetPortfolio { assets } => Ok(assets),
        other => Err(io::Error::other(format!(
            "unexpected Asset reply: {other:?}"
        ))),
    }
}

pub fn cli_create_group_pledge(
    wallet_path: &Path,
    beneficiary_str: &str,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let beneficiary = cli_resolve_pocket_address(beneficiary_str, node_addr)?;
    let (creator, creator_pubkey, group_pledge_id, sig65) =
        sign_group_pledge_create(&seed, &beneficiary, title, goal_amount, deadline_unix, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CreateGroupPledge {
            group_pledge_id,
            creator,
            creator_pubkey,
            beneficiary,
            title: title.trim().to_owned(),
            goal_amount,
            deadline_unix,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_join_group_pledge(
    wallet_path: &Path,
    group_pledge_hex: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let group_pledge_id =
        Hash32::from_bytes(decode_hex32_cli(group_pledge_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "group_pledge-id must be 64 hex chars",
            )
        })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (backer, backer_pubkey, pledge_id, sig65) =
        sign_group_pledge_join(&seed, &group_pledge_id, amount, fee, salt);
    rpc_call(
        node_addr,
        &NodeRpcRequest::JoinGroupPledge {
            pledge_id,
            group_pledge_id,
            backer,
            backer_pubkey,
            amount,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_finalize_group_pledge(
    group_pledge_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let group_pledge_id =
        Hash32::from_bytes(decode_hex32_cli(group_pledge_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "group_pledge-id must be 64 hex chars",
            )
        })?);
    rpc_call(
        node_addr,
        &NodeRpcRequest::FinalizeGroupPledge { group_pledge_id },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_supply_check(node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::GetSupplyAndContractsSummary,
        DEFAULT_RPC_TIMEOUT,
    )
}

// ============================================================================
// Order book, fees paid in tokens, @name.xcr handles, payment lanes and bundles,
// deeds, endorsements and polls
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub fn cli_place_order(
    wallet_path: &Path,
    asset_hex: &str,
    is_sell_asset: bool,
    asset_units: u64,
    price_bits_per_unit: u64,
    immediate_or_cancel: bool,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_place_order_with_seed(
        &seed,
        asset_hex,
        is_sell_asset,
        asset_units,
        price_bits_per_unit,
        immediate_or_cancel,
        salt,
        node_addr,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn cli_place_order_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    is_sell_asset: bool,
    asset_units: u64,
    price_bits_per_unit: u64,
    immediate_or_cancel: bool,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let ord = LimitOrder::sign_new(
        seed,
        asset_id,
        is_sell_asset,
        asset_units,
        price_bits_per_unit,
        immediate_or_cancel,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PlaceOrder {
            order_id: ord.order_id,
            maker: ord.maker,
            maker_pubkey: ord.maker_pubkey,
            asset_id: ord.asset_id,
            is_sell_asset: ord.is_sell_asset,
            asset_units: ord.asset_units,
            price_bits_per_unit: ord.price_bits_per_unit,
            immediate_or_cancel: ord.immediate_or_cancel,
            fee: ord.fee,
            salt: ord.salt,
            sig65: ord.sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_cancel_order(
    wallet_path: &Path,
    order_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_cancel_order_with_seed(&seed, order_hex, node_addr)
}

pub fn cli_cancel_order_with_seed(
    seed: &[u8; 32],
    order_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let order_id = Hash32::from_bytes(decode_hex32_cli(order_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "order-id must be 64 hex chars")
    })?);
    let (maker, maker_pubkey, sig65) = sign_order_cancel(seed, &order_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::CancelOrder {
            order_id,
            maker,
            maker_pubkey,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_order_book(
    asset_hex_opt: Option<&str>,
    node_addr: SocketAddr,
) -> io::Result<Vec<OrderWireRecord>> {
    let asset_id = match asset_hex_opt.filter(|s| !s.trim().is_empty()) {
        Some(h) => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars"),
        )?)),
        None => None,
    };
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetOrderBook { asset_id },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::OrderBookSnapshot { orders } => Ok(orders),
        other => Err(io::Error::other(format!(
            "unexpected order book reply: {other:?}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn cli_converting_payment(
    wallet_path: &Path,
    recipient_str: &str,
    in_asset_hex: &str,
    max_in_units: u64,
    out_asset_hex_opt: Option<&str>,
    min_out_amount_or_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let in_asset_id = Hash32::from_bytes(decode_hex32_cli(in_asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let out_asset_id = match out_asset_hex_opt.filter(|s| !s.trim().is_empty()) {
        Some(h) => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "out-asset must be 64 hex chars",
                )
            },
        )?)),
        None => None,
    };
    cli_converting_payment_with_seed(
        &seed,
        recipient_str,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out_amount_or_units,
        salt,
        node_addr,
    )
}

/// Pays `recipient_str` (`@handle` or `xcr1_…`) with up to `max_in_units` of `in_asset_id`,
/// converted through the order book so they get exactly `min_out_amount_or_units` XCR bits
/// (`out_asset_id` = `None`) or at least that many units of `out_asset_id`. The apps quote
/// both figures with `xcr_sdk::quote_converting_payment` before calling this.
#[allow(clippy::too_many_arguments)]
pub fn cli_converting_payment_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    in_asset_id: Hash32,
    max_in_units: u64,
    out_asset_id: Option<Hash32>,
    min_out_amount_or_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if out_asset_id == Some(in_asset_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "paying and receiving in the same token is a plain send, not a conversion",
        ));
    }
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (payer, payer_pubkey, tx_id, sig65) = sign_converting_payment(
        seed,
        &recipient,
        &in_asset_id,
        max_in_units,
        out_asset_id.as_ref(),
        min_out_amount_or_units,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ConvertingPayment {
            tx_id,
            payer,
            payer_pubkey,
            recipient,
            in_asset_id,
            max_in_units,
            out_asset_id,
            min_out_amount_or_units,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_token_fee_transfer(
    wallet_path: &Path,
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    fee_token_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_token_fee_transfer_with_seed(
        &seed,
        asset_hex,
        recipient_str,
        units,
        fee_token_units,
        salt,
        node_addr,
    )
}

pub fn cli_token_fee_transfer_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    fee_token_units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let (sender, sender_pubkey, xfer_id, sig65) =
        sign_token_fee_transfer(seed, &asset_id, &recipient, units, fee_token_units, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::TokenFeeTransfer {
            xfer_id,
            asset_id,
            sender,
            sender_pubkey,
            recipient,
            units,
            fee_token_units,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_register_handle(
    wallet_path: &Path,
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_register_handle_with_seed(&seed, raw_handle, node_addr)
}

pub fn cli_register_handle_with_seed(
    seed: &[u8; 32],
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let stealth_uri = xcr_sdk::stealth_keypair(seed).meta_address().to_uri();
    let (norm, owner, pk, fee, tx_id, sig65) = sign_handle_register(seed, raw_handle, &stealth_uri)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: false,
            tx_id,
            normalized_name: norm.clone(),
            actor: owner,
            actor_pubkey: pk,
            target_owner: owner,
            stealth_uri,
            fee,
            salt: [0u8; 16],
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((format_xcr_handle(&norm), resp))
}

pub fn cli_transfer_handle(
    wallet_path: &Path,
    raw_handle: &str,
    new_owner_str: &str,
    new_stealth_uri: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let new_owner = cli_resolve_pocket_address(new_owner_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (norm, actor, pk, tx_id, sig65) =
        sign_handle_transfer(&seed, raw_handle, &new_owner, new_stealth_uri, fee, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: true,
            tx_id,
            normalized_name: norm,
            actor,
            actor_pubkey: pk,
            target_owner: new_owner,
            stealth_uri: new_stealth_uri.to_owned(),
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_resolve_onchain_handle(
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::ResolveHandle {
            name: raw_handle.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_parallel_lane_pay(
    wallet_path: &Path,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let sk = xcr_sdk::pocket_secret(&seed);
    let owner = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, tx_id, sig65) =
        sign_parallel_lane_pay(&seed, &recipient, lane_id, next_lane_seq, amount, fee)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq: next_lane_seq,
            amount,
            fee,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Parses `--batch "xcr:<to>:<dec>;asset:<aid>:<to>:<units>;buy:<aid>:<units>:<max_price>;sell:<aid>:<units>:<min_price>"`.
pub fn cli_execute_bundle(
    wallet_path: &Path,
    spec: &str,
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let mut ops = Vec::new();
    for part in spec.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let segs: Vec<&str> = part.split(':').collect();
        match segs.first().copied() {
            Some("xcr") if segs.len() == 3 => {
                let to = cli_resolve_pocket_address(segs[1], node_addr)?;
                let amt = parse_decimal_xcr(segs[2]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid xcr batch amount")
                })?;
                ops.push(BundleOp::TransferXcr { to, amount: amt });
            }
            Some("asset") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let to = cli_resolve_pocket_address(segs[2], node_addr)?;
                let units: u64 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch units")
                })?;
                ops.push(BundleOp::TransferAsset {
                    asset_id: aid,
                    to,
                    units,
                });
            }
            Some("buy") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let units: u64 = segs[2]
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid units"))?;
                let max_p: u64 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid max_price_bits")
                })?;
                ops.push(BundleOp::BuyToken {
                    asset_id: aid,
                    units,
                    max_price_bits: max_p,
                });
            }
            Some("sell") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let units: u64 = segs[2]
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid units"))?;
                let min_p: u64 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid min_price_bits")
                })?;
                ops.push(BundleOp::SellToken {
                    asset_id: aid,
                    units,
                    min_price_bits: min_p,
                });
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unrecognized Bundle op `{part}`"),
                ));
            }
        }
    }
    cli_execute_bundle_ops_with_seed(&seed, &ops, max_xcr_debit, salt, node_addr)
}

/// Signs and submits a bundle built in an app: resolves each step's recipient (`@handle`
/// or `xcr1_…`) to its Pocket, then signs the steps in order with `max_xcr_debit`, which the
/// apps take from `xcr_sdk::check_bundle`.
pub fn cli_run_bundle_steps_with_seed(
    seed: &[u8; 32],
    steps: &[xcr_sdk::BundleStep],
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut ops = Vec::with_capacity(steps.len());
    for (i, s) in steps.iter().enumerate() {
        let to = match s.recipient() {
            Some(r) => Some(
                cli_resolve_pocket_address(r, node_addr)
                    .map_err(|e| io::Error::new(e.kind(), format!("step {}: {e}", i + 1)))?,
            ),
            None => None,
        };
        ops.push(
            s.to_op(to)
                .ok_or_else(|| invalid_input("step is missing its recipient"))?,
        );
    }
    cli_execute_bundle_ops_with_seed(seed, &ops, max_xcr_debit, salt, node_addr)
}

/// Signs `ops` as one all-or-nothing bundle and submits it.
pub fn cli_execute_bundle_ops_with_seed(
    seed: &[u8; 32],
    ops: &[BundleOp],
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, ops_bytes, batch_id, sig65) =
        sign_bundle(seed, ops, max_xcr_debit, fee, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ExecuteBundle {
            batch_id,
            sender,
            sender_pubkey,
            ops_bytes,
            max_xcr_debit,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_issue_deed(
    wallet_path: &Path,
    recipient_str: &str,
    collection: &str,
    title: &str,
    raw_content_spec: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    deeds_and_endorsements::issue_deed_with_seed(
        &seed,
        recipient_str,
        collection,
        title,
        raw_content_spec,
        salt,
        node_addr,
    )
}

pub fn cli_transfer_deed(
    wallet_path: &Path,
    deed_hex: &str,
    recipient_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let deed_id = Hash32::from_bytes(decode_hex32_cli(deed_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "deed-id must be 64 hex chars")
    })?);
    deeds_and_endorsements::send_deed_with_seed(&seed, deed_id, recipient_str, salt, node_addr)
}

pub fn cli_issue_endorsement(
    wallet_path: &Path,
    subject_str: &str,
    schema: &str,
    raw_secret_claim: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(xcr_sdk::EndorsementProof, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    deeds_and_endorsements::issue_endorsement_with_seed(
        &seed,
        subject_str,
        schema,
        raw_secret_claim,
        expiry_unix,
        salt,
        node_addr,
    )
}

pub fn cli_revoke_endorsement(
    wallet_path: &Path,
    endorsement_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let endorsement_id =
        Hash32::from_bytes(decode_hex32_cli(endorsement_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "endorsement-id must be 64 hex chars",
            )
        })?);
    deeds_and_endorsements::revoke_endorsement_with_seed(&seed, endorsement_id, node_addr)
}

pub fn cli_list_deeds_and_endorsements(
    wallet_opt: Option<&Path>,
    node_addr: SocketAddr,
) -> io::Result<(Vec<DeedWireRecord>, Vec<EndorsementWireRecord>)> {
    let owner = wallet_opt.and_then(|p| {
        load_wallet_seed(p)
            .ok()
            .map(|s| xcr_sdk::pocket_keypair(&s).address())
    });
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: owner,
            lane_id: 1,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LaneAndDeedSnapshot {
            deeds,
            endorsements,
            ..
        } => Ok((deeds, endorsements)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

pub fn cli_create_poll(
    wallet_path: &Path,
    title: &str,
    param_key: &str,
    param_value: u64,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let (actor, actor_pubkey, tx_id, sig65) =
        sign_poll_create(&seed, title, param_key, param_value, deadline_unix, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 0,
            tx_id,
            actor,
            actor_pubkey,
            target_id: Hash32::ZERO,
            title: title.trim().to_owned(),
            param_key: param_key.trim().to_owned(),
            param_value,
            deadline_unix,
            choice: 0,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_poll_delegate(
    wallet_path: &Path,
    delegate_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let delegate = cli_resolve_pocket_address(delegate_str, node_addr)?;
    let (actor, actor_pubkey, tx_id, sig65) = sign_poll_delegate(&seed, &delegate, salt);
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 1,
            tx_id,
            actor,
            actor_pubkey,
            target_id: Hash32(delegate.0),
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice: 0,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_poll_vote(
    wallet_path: &Path,
    poll_hex: &str,
    choice_str: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let poll_id = Hash32::from_bytes(decode_hex32_cli(poll_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "poll-id must be 64 hex chars")
    })?);
    let choice = match choice_str.trim().to_ascii_lowercase().as_str() {
        "yes" | "1" => 1u8,
        "no" | "0" => 0u8,
        "abstain" | "2" => 2u8,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "choice must be yes, no, or abstain",
            ));
        }
    };
    let (actor, actor_pubkey, tx_id, sig65) = sign_poll_vote(&seed, &poll_id, choice)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 2,
            tx_id,
            actor,
            actor_pubkey,
            target_id: poll_id,
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice,
            salt: [0u8; 16],
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_list_polls(node_addr: SocketAddr) -> io::Result<(u32, Vec<PollWireRecord>)> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPollSummary,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PollSnapshot {
            polls,
            total_delegates,
        } => Ok((total_delegates, polls)),
        other => Err(io::Error::other(format!(
            "unexpected polls reply: {other:?}"
        ))),
    }
}

pub fn cli_set_deposit_filter(
    wallet_path: &Path,
    min_deposit: Amount,
    strict_allowlist_only: bool,
    allowlist_csv: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let allowlist: Vec<String> = allowlist_csv.split(',').map(str::to_owned).collect();
    deposit_filter::set_deposit_filter_with_seed(
        &seed,
        min_deposit,
        strict_allowlist_only,
        &allowlist,
        salt,
        node_addr,
    )
}

// ============================================================================
// Client-side Lightning BOLT-11 (`lnbc...`), BTC P2WSH & Stateless Raw-Tx
// ============================================================================

/// Generates a fresh `(preimage_hex, payment_hash_hex, bolt11_invoice)` tuple for testing or
/// coordinating an instant Lightning <-> `XCR` atomic swap.
pub fn cli_generate_bolt11_swap_invoice(
    network_prefix: &str,
    amount_sats: u64,
    description: &str,
    expiry_secs: u64,
    now_unix: u64,
    entropy: [u8; 32],
) -> io::Result<(String, String, String)> {
    let (preimage, hashlock) = generate_htlc_secret(&entropy);
    let dummy_sig = [0x5a; 65];
    let inv = Bolt11Invoice::encode_with_sig(
        network_prefix,
        (amount_sats > 0).then_some(amount_sats),
        now_unix,
        &hashlock,
        description,
        expiry_secs,
        &dummy_sig,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((Hash32(preimage).to_hex(), hashlock.to_hex(), inv))
}

/// Decodes and verifies a `BOLT-11` Lightning invoice (`lnbc...`, `lntb...`, `lnbcrt...`).
pub fn cli_decode_bolt11(invoice_str: &str) -> io::Result<Bolt11Invoice> {
    Bolt11Invoice::parse(invoice_str).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Extracts `payment_hash` from a `BOLT-11` Lightning invoice, enforces a safe shorter Credit
/// `HTLC` timelock (`< invoice_expiry`), and locks `XCR` on-chain so paying the Lightning invoice
/// atomically reveals the `preimage` needed to claim `XCR`!
#[allow(clippy::too_many_arguments)]
pub fn cli_lock_xcr_to_bolt11(
    wallet_path: &Path,
    recipient_str: &str,
    amount: Amount,
    bolt11_str: &str,
    max_timelock_secs: u64,
    now_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Bolt11Invoice, NodeRpcResponse)> {
    let parsed = cli_decode_bolt11(bolt11_str)?;
    let ln_deadline = parsed.timestamp_unix.saturating_add(parsed.expiry_secs);
    if ln_deadline <= now_unix.saturating_add(60) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Lightning invoice expires in <= 60s; refusing unsafe HTLC timelock",
        ));
    }
    let safe_xcr_window = (ln_deadline - now_unix)
        .saturating_sub(60)
        .min(max_timelock_secs);
    let xcr_expiry = now_unix.saturating_add(safe_xcr_window.max(30));
    let resp = cli_htlc_lock(
        wallet_path,
        recipient_str,
        amount,
        &parsed.payment_hash.to_hex(),
        xcr_expiry,
        salt,
        node_addr,
    )?;
    Ok((parsed, resp))
}

/// Builds a canonical Bitcoin `OP_SHA256` `P2WSH` witness script hex and SegWit v0 `bc1q...`
/// deposit address matching a Credit `HTLC` hashlock.
pub fn cli_build_btc_p2wsh_swap_address(
    mainnet: bool,
    hashlock_hex: &str,
    claim_pub33_hex: &str,
    refund_pub33_hex: &str,
    refund_unix_locktime: u32,
) -> io::Result<(String, String)> {
    let hl = Hash32::from_bytes(decode_hex32_cli(hashlock_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "hashlock must be 64 hex chars")
    })?);
    let claim33 = decode_hex33_cli(claim_pub33_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "claim pubkey must be 66-hex compressed SEC1 key (02.../03...)",
        )
    })?;
    let refund33 = decode_hex33_cli(refund_pub33_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "refund pubkey must be 66-hex compressed SEC1 key (02.../03...)",
        )
    })?;
    let (script, addr) =
        build_bitcoin_p2wsh_htlc(mainnet, &hl, &claim33, &refund33, refund_unix_locktime)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((hex_encode(&script), addr))
}

/// Signs a parallel-lane payment packet and returns its hex encoding for stateless broadcast via
/// `POST /rpc` `xcr_sendRawTransaction`.
pub fn cli_export_signed_raw_lane_hex(
    wallet_path: &Path,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let sk = xcr_sdk::pocket_secret(&seed);
    let owner = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, tx_id, sig65) =
        sign_parallel_lane_pay(&seed, &recipient, lane_id, next_lane_seq, amount, fee)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let raw = NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee,
        sig65,
    }
    .encode();
    Ok((tx_id, hex_encode(&raw)))
}

fn decode_hex33_cli(s: &str) -> Option<[u8; 33]> {
    hex_decode_array::<33>(s.trim())
}

// ============================================================================
// Liquidity pools and best-price swaps, reference prices, free daily
// transfers, held payments, drops, burn receipts, pre-signed transfers and restricted keys
// ============================================================================

/// Adds or removes liquidity in a constant-product (`x * y = k`) liquidity pool.
pub fn cli_pool_liquidity(
    wallet_path: &Path,
    is_remove: bool,
    asset_id_hex: &str,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_pool_liquidity_with_seed(
        &seed,
        is_remove,
        asset_id_hex,
        xcr_amount,
        units_or_lp_shares,
        salt,
        node_addr,
    )
}

pub fn cli_pool_liquidity_with_seed(
    seed: &[u8; 32],
    is_remove: bool,
    asset_id_hex: &str,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (provider, provider_pubkey, tx_id, sig65) = sign_pool_liquidity(
        seed,
        is_remove,
        &asset_id,
        xcr_amount,
        units_or_lp_shares,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PoolLiquidity {
            is_remove,
            tx_id,
            provider,
            provider_pubkey,
            asset_id,
            xcr_amount,
            asset_units_or_lp_shares: units_or_lp_shares,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Executes a best-price swap, comparing the liquidity pool (`x*y=k`) with the order book.
pub fn cli_best_price_swap(
    wallet_path: &Path,
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u64,
    min_out_units_or_bits: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_best_price_swap_with_seed(
        &seed,
        asset_id_hex,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        salt,
        node_addr,
    )
}

pub fn cli_best_price_swap_with_seed(
    seed: &[u8; 32],
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u64,
    min_out_units_or_bits: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (trader, trader_pubkey, tx_id, sig65) = sign_best_price_swap(
        seed,
        &asset_id,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::BestPriceSwap {
            tx_id,
            trader,
            trader_pubkey,
            asset_id,
            is_buy_asset,
            amount_in_bits_or_units,
            min_out_units_or_bits,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Queries liquidity pools and reference prices (trimmed median of reports).
pub fn cli_get_pools_and_prices(
    node_addr: SocketAddr,
) -> io::Result<(Vec<LiquidityPoolWireRecord>, Vec<PriceFeedWireRecord>)> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPoolsAndPrices,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PoolsAndPricesSnapshot { pools, feeds } => Ok((pools, feeds)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// Publishes a signed price report (`price_micros`) for a reference price.
pub fn cli_submit_price_report(
    wallet_path: &Path,
    feed_id: &str,
    price_micros: u64,
    timestamp_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let (reporter, reporter_pubkey, tx_id, sig65) =
        sign_price_report(&seed, feed_id, price_micros, timestamp_unix)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitPriceReport {
            tx_id,
            reporter,
            reporter_pubkey,
            feed_id: feed_id.to_owned(),
            price_micros,
            timestamp_unix,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Pays a fiat-denominated invoice (`fiat_cents`, e.g. `1500` = `\$15.00`) in `XCR` at the live
/// reference price (trimmed median), bounded by `max_xcr_spend`.
pub fn cli_local_currency_pay(
    wallet_path: &Path,
    recipient_str: &str,
    feed_id: &str,
    fiat_cents: u64,
    max_xcr_spend: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (payer, payer_pubkey, tx_id, sig65) = sign_local_currency_payment(
        &seed,
        &recipient,
        feed_id,
        fiat_cents,
        max_xcr_spend,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::LocalCurrencyPayment {
            tx_id,
            payer,
            payer_pubkey,
            recipient,
            feed_id: feed_id.to_owned(),
            fiat_cents,
            max_xcr_spend,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Sends one of the Pocket's free daily transfers (`∀ 0.000000 XCR` fee).
pub fn cli_free_transfer(
    wallet_path: &Path,
    recipient_str: &str,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_free_transfer_with_seed(&seed, recipient_str, amount, now_unix, node_addr)
}

pub fn cli_free_transfer_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    amount: Amount,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let utc_day = now_unix / 86_400;
    let mut last_resp = None;
    for slot_index in 0..FREE_TRANSFERS_PER_DAY {
        let (sender, sender_pubkey, tx_id, sig65) =
            sign_free_transfer(seed, &recipient, utc_day, slot_index, amount)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::FreeDailyTransfer {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                utc_day,
                slot_index,
                amount,
                sig65,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        match &resp {
            NodeRpcResponse::ContractReceipt { accepted: true, .. } => return Ok(resp),
            // The recipient's own filter refused it; another slot won't change that, and
            // trying one would report "all free transfers used" instead of the real reason.
            NodeRpcResponse::ContractReceipt { message, .. }
                if message.contains(xcr_types::DEPOSIT_FILTER_REFUSAL) =>
            {
                return Ok(resp);
            }
            _ => {}
        }
        last_resp = Some(resp);
    }
    Ok(last_resp.unwrap())
}

/// How [`cli_send_to_recipient_with_seed`] delivered a payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafeSendOutcome {
    /// A private Bulletproof payment to the recipient's stealth address.
    Private { latency_ms: u16 },
    /// A public, fee-free daily transfer to a registered pocket.
    FreeTransfer { message: String },
}

/// Why [`cli_send_to_recipient_with_seed`] didn't send. Nothing was spent in either case.
#[derive(Debug)]
pub enum SafeSendError {
    /// The node or a handle's host couldn't be reached.
    Network(io::Error),
    /// The recipient couldn't be resolved, or the network refused the payment.
    Rejected(String),
}

impl std::fmt::Display for SafeSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(e) => write!(f, "couldn't reach the network ({e})"),
            Self::Rejected(m) => f.write_str(m),
        }
    }
}

/// Sends XCR to an already-parsed [`xcr_sdk::Recipient`] and never falls back to a hashed
/// address.
///
/// Wallets should use this instead of passing user input to
/// [`cli_send_bulletproof_payment_with_memo_with_seed`], whose recipient resolution turns any
/// unrecognised text (a typo) into a stealth address nobody can spend from:
///
/// - stealth URIs are paid privately as-is;
/// - `@handles` get the fee-free daily transfer when one is left, otherwise they're looked up
///   on chain and paid privately at their stealth address; an unregistered handle is an error;
/// - domain handles are resolved over `.well-known/xcr-pay.json` and paid privately;
/// - public pockets get the fee-free daily transfer, which the node only accepts for a
///   registered pocket. When that's refused, the error says so instead of guessing.
pub fn cli_send_to_recipient_with_seed(
    seed: &[u8; 32],
    recipient: &xcr_sdk::Recipient,
    amount: Amount,
    fee: Amount,
    memo: &str,
    now_unix: u64,
    node_addr: SocketAddr,
) -> Result<SafeSendOutcome, SafeSendError> {
    use xcr_sdk::Recipient;
    if amount.is_zero() {
        return Err(SafeSendError::Rejected("Enter an amount to send.".into()));
    }

    // A handle or public address may have a deposit filter. The network enforces it on public
    // transfers but can't see the recipient of a private payment, so check it here and stop,
    // rather than route around the recipient's own choice.
    if matches!(recipient, Recipient::Handle(_) | Recipient::Pocket(_)) {
        let me = xcr_sdk::pocket_keypair(seed).address();
        if let Some(why) =
            deposit_filter::check_before_paying(&me, recipient.as_str(), amount, node_addr)
        {
            return Err(SafeSendError::Rejected(why));
        }
    }

    // Handles get the fee-free daily transfer first, as Credits Desktop always has; the node
    // only accepts it for a registered handle, so a typo can't land anywhere.
    if let Recipient::Handle(h) = recipient
        && let Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) = cli_free_transfer_with_seed(seed, h, amount, now_unix, node_addr)
    {
        return Ok(SafeSendOutcome::FreeTransfer { message });
    }

    // Everything except a raw public pocket is paid privately at the address the shared
    // resolver returns.
    let stealth_uri = match recipient {
        Recipient::Pocket(_) => None,
        _ => {
            let mut lookup = |name: &str| lookup_onchain_handle(name, node_addr);
            match xcr_sdk::resolve_stealth_target(recipient.as_str(), None, &mut lookup) {
                Ok(t) => Some(t.meta.to_uri()),
                Err(xcr_sdk::ResolveError::Lookup(_, e)) => return Err(SafeSendError::Network(e)),
                Err(e) => return Err(SafeSendError::Rejected(e.to_string())),
            }
        }
    };

    if let Some(uri) = stealth_uri {
        return match cli_send_bulletproof_payment_with_memo_with_seed(
            seed,
            uri.as_bytes(),
            amount,
            fee,
            memo,
            node_addr,
        )
        .map_err(SafeSendError::Network)?
        {
            NodeRpcResponse::FastPayReceipt {
                accepted: true,
                finality_latency_ms,
                ..
            } => Ok(SafeSendOutcome::Private {
                latency_ms: finality_latency_ms,
            }),
            NodeRpcResponse::FastPayReceipt { message, .. } => Err(SafeSendError::Rejected(
                format!("The network rejected the payment: {message}"),
            )),
            other => Err(SafeSendError::Rejected(format!("Send rejected: {other:?}"))),
        };
    }

    match cli_free_transfer_with_seed(seed, recipient.as_str(), amount, now_unix, node_addr)
        .map_err(|e| match e.kind() {
            // The node couldn't find a registered pocket for this address.
            io::ErrorKind::InvalidInput => SafeSendError::Rejected(format!(
                "{} isn't a registered address.",
                recipient.as_str()
            )),
            _ => SafeSendError::Network(e),
        })? {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => Ok(SafeSendOutcome::FreeTransfer { message }),
        NodeRpcResponse::ContractReceipt { message, .. } => Err(SafeSendError::Rejected(
            deposit_filter::explain_refusal(&message, recipient.as_str(), None).unwrap_or_else(
                || format!(
                    "{message}. Public addresses can only receive fee-free daily transfers; for more, ask the recipient for their @handle or private xcrstealth2_ address."
                ),
            ),
        )),
        other => Err(SafeSendError::Rejected(format!("Send rejected: {other:?}"))),
    }
}

pub use xcr_sdk::MOVE_TO_NEW_WALLET_MEMO;

/// Moves `spendable` XCR (less the network fee) from the wallet with `old_seed` to a new wallet
/// with `new_seed`, for replacing a seed made by an earlier, guessable build
/// (`xcr_sdk::is_current_seed`). Returns the amount moved; zero means there was nothing to move.
///
/// The money goes to the new wallet's own private address, which the new wallet collects like any
/// incoming private payment: public pockets only accept the small fee-free daily transfer. The new
/// pocket is registered first (with no starter grant), so it can collect straight away.
///
/// Only the spendable pocket balance moves. Money in the Safety Vault or the private pool has to
/// be withdrawn to the pocket first, and then moved again.
pub fn cli_move_to_new_wallet_with_seeds(
    old_seed: &[u8; 32],
    new_seed: &[u8; 32],
    spendable: Amount,
    node_addr: SocketAddr,
) -> Result<Amount, SafeSendError> {
    if old_seed == new_seed {
        return Err(SafeSendError::Rejected(
            "The new wallet must have a different seed.".into(),
        ));
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let Some(amount) = spendable.checked_sub(fee).filter(|a| !a.is_zero()) else {
        return Ok(Amount::ZERO);
    };
    let new_kp = xcr_sdk::pocket_keypair(new_seed);
    // Registering an existing pocket changes nothing, so a retried move is safe.
    let _ = rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterPocket {
            address: new_kp.address(),
            public_key: new_kp.public_key(),
            grant_from_miner: Amount::ZERO,
            daily_limit: Amount::from_credits(250).unwrap_or(Amount::ZERO),
        },
        DEFAULT_RPC_TIMEOUT,
    );
    let uri = xcr_sdk::stealth_keypair(new_seed).meta_address().to_uri();
    match cli_send_bulletproof_payment_with_memo_with_seed(
        old_seed,
        uri.as_bytes(),
        amount,
        fee,
        MOVE_TO_NEW_WALLET_MEMO,
        node_addr,
    )
    .map_err(SafeSendError::Network)?
    {
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => Ok(amount),
        NodeRpcResponse::FastPayReceipt { message, .. } => Err(SafeSendError::Rejected(format!(
            "The network rejected the move: {message}"
        ))),
        other => Err(SafeSendError::Rejected(format!("Move rejected: {other:?}"))),
    }
}

/// Holds a payment for `recipient_address`, which may not be registered yet; refunded after expiry.
pub fn cli_held_payment_create(
    wallet_path: &Path,
    recipient_str: &str,
    amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let raw_hex = recipient_str
        .trim()
        .strip_prefix("xcr1_")
        .unwrap_or(recipient_str.trim());
    let recipient = if let Some(arr) = decode_hex32_cli(raw_hex) {
        Address::from_bytes(arr)
    } else {
        cli_resolve_pocket_address(recipient_str, node_addr)?
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, claim_id, sig65) =
        sign_held_payment_create(&seed, &recipient, amount, expiry_unix, fee, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CreateHeldPayment {
            claim_id,
            sender,
            sender_pubkey,
            recipient,
            amount,
            expiry_unix,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Claims a held payment, creating and funding the recipient's Pocket in one round trip.
pub fn cli_held_payment_claim(
    wallet_path: &Path,
    claim_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_held_payment_claim_with_seed(&seed, claim_id_hex, node_addr)
}

pub fn cli_held_payment_claim_with_seed(
    seed: &[u8; 32],
    claim_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let claim_id = Hash32::from_bytes(decode_hex32_cli(claim_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "claim-id must be 64 hex chars")
    })?);
    let (actor, actor_pubkey, _, sig65) = sign_held_payment_claim(seed, &claim_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id,
            actor,
            actor_pubkey,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Creates a drop (`xcrdrop1_...`): an amount split into equal shares, one claim per wallet.
pub fn cli_drop_create(
    wallet_path: &Path,
    each_amount: Amount,
    max_claims: u16,
    drop_secret: [u8; 32],
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_drop_create_with_seed(
        &seed,
        each_amount,
        max_claims,
        drop_secret,
        expiry_unix,
        node_addr,
    )
}

pub fn cli_drop_create_with_seed(
    seed: &[u8; 32],
    each_amount: Amount,
    max_claims: u16,
    drop_secret: [u8; 32],
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (creator, creator_pubkey, drop_id, secret_hash, uri, sig65) =
        sign_drop_create(seed, each_amount, max_claims, drop_secret, expiry_unix, fee)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::CreateDrop {
            drop_id,
            creator,
            creator_pubkey,
            each_amount,
            max_claims,
            secret_hash,
            expiry_unix,
            fee,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((uri, resp))
}

/// Claims one share of a drop (`xcrdrop1_...`).
pub fn cli_drop_claim(
    wallet_path: &Path,
    drop_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_drop_claim_with_seed(&seed, drop_uri, node_addr)
}

pub fn cli_drop_claim_with_seed(
    seed: &[u8; 32],
    drop_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (drop_id, drop_secret) = decode_drop_uri(drop_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid `xcrdrop1_...` URI"))?;
    let kp = xcr_sdk::pocket_keypair(seed);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimOrReclaimDrop {
            drop_id,
            actor: kp.address(),
            actor_pubkey: kp.public_key(),
            drop_secret,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Executes a verifiable deflationary `BurnReceipt` (`XCR` or `Token`).
pub fn cli_burn_with_receipt(
    wallet_path: &Path,
    asset_id_hex: Option<&str>,
    amount_bits_or_units: u64,
    memo: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let asset_id = match asset_id_hex {
        Some(h) if !h.is_empty() => Some(Hash32::from_bytes(decode_hex32_cli(h).ok_or_else(
            || io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars"),
        )?)),
        _ => None,
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (burner, burner_pubkey, burn_id, sig65) =
        sign_burn_receipt(&seed, asset_id.as_ref(), amount_bits_or_units, memo, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::BurnWithReceipt {
            burn_id,
            burner,
            burner_pubkey,
            asset_id,
            amount_bits_or_units,
            memo: memo.to_owned(),
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Prepares a pre-signed transfer (`xcrpresigned1_...`) on its own payment lane.
pub fn cli_presigned_prepare(
    wallet_path: &Path,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let sk = xcr_sdk::pocket_secret(&seed);
    let sender = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, sk).address();
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let req = PresignedTransfer {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee: Amount::from_bits(MIN_BASE_FEE_BITS),
    };
    Ok(req.to_uri())
}

/// Signs an `xcrpresigned1_...` transfer offline on an air-gapped machine (`0` network I/O).
pub fn cli_presigned_sign_offline(wallet_path: &Path, presigned_uri: &str) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let req = PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrpresigned1_...` URI",
        )
    })?;
    let (pk, sig65) = req
        .sign_offline(&seed)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
    let sig_hex = hex_encode(&sig65);
    Ok(format!(
        "{:02x}{}:{}",
        pk.scheme as u8, pk.merkle_root, sig_hex
    ))
}

/// Broadcasts an offline-signed `xcrpresigned1_...` transfer over `ParallelLanePay`.
pub fn cli_presigned_broadcast(
    presigned_uri: &str,
    signed_bundle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrpresigned1_...` URI",
        )
    })?;
    let (pk_hex, sig_hex) = signed_bundle.trim().split_once(':').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected `<pubkey66>:<sig130>`",
        )
    })?;
    let pk_raw = decode_hex33_cli(pk_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex public key"))?;
    let scheme = SignatureScheme::from_u8(pk_raw[0])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid key scheme"))?;
    let sender_pubkey = PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(pk_raw[1..33].try_into().unwrap()),
    };
    let sig65 = hex_decode(sig_hex)
        .filter(|b| !b.is_empty() && b.len() <= xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "sig must be valid hex"))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ParallelLanePay {
            tx_id: req.signing_digest(),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Exports a wallet's `66-hex` `PublicKey` and `64-hex` `Address` for `RestrictedKey` / unregistered `HeldPayment` setup.
pub fn cli_export_pocket_identity(wallet_path: &Path) -> io::Result<(Address, String)> {
    if !wallet_path.exists() {
        save_wallet_seed(wallet_path, &xcr_sdk::new_master_seed())?;
    }
    let seed = load_wallet_seed(wallet_path)?;
    let kp = xcr_sdk::pocket_keypair(&seed);
    let pk = kp.public_key();
    Ok((
        kp.address(),
        format!("{:02x}{}", pk.scheme as u8, pk.merkle_root),
    ))
}

/// Binds or revokes a restricted key that can never withdraw (`poll`, `trade` or `revoke`).
pub fn cli_bind_restricted_key(
    wallet_path: &Path,
    proxy_pubkey_hex66: &str,
    role_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let raw = decode_hex33_cli(proxy_pubkey_hex66).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "pass 66-hex delegate pubkey from `pocket-id`",
        )
    })?;
    let scheme = SignatureScheme::from_u8(raw[0])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid pubkey scheme"))?;
    let proxy_pubkey = PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(raw[1..33].try_into().unwrap()),
    };
    let role = match role_str.to_ascii_lowercase().as_str() {
        "revoke" | "0" => KEY_ROLE_REVOKE,
        "poll" | "1" => KEY_ROLE_POLL_ONLY,
        "trade" | "2" => KEY_ROLE_TRADE_ONLY,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "role must be `gov`, `dex`, or `revoke`",
            ));
        }
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (owner, actor_pubkey, tx_id, sig65) =
        sign_restricted_key_bind(&seed, &proxy_pubkey, role, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: false,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey,
            role,
            target_id: Hash32::ZERO,
            vote_choice_or_side: 0,
            units: 0,
            price_bits: 0,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Unlocks Mainnet `Epoch 0` on a local loopback `--mainnet` standby peer once the first
/// post-`2027-01-01T00:00:00Z` Bitcoin block hash (`64` hex chars) has been observed.
pub fn cli_unlock_mainnet_genesis(
    btc_block_hash_hex: &str,
    public_headline: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let clean_hex = btc_block_hash_hex.trim().to_ascii_lowercase();
    if clean_hex.len() != 64 || !clean_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Bitcoin block hash must be 64 hexadecimal characters",
        ));
    }
    let headline = if public_headline.trim().is_empty() {
        format!("2027-01-01 00:00 UTC — Credits (XCR) Fair Open Genesis (BTC {clean_hex})")
    } else {
        public_headline.trim().to_owned()
    };
    let req = wrap_admin_rpc(
        node_addr,
        NodeRpcRequest::UnlockMainnetGenesis {
            btc_block_hash_hex: clean_hex,
            public_headline: headline,
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Casts a poll vote with a `PollOnly` restricted key, which can never withdraw.
pub fn cli_restricted_key_poll_vote(
    proxy_wallet_path: &Path,
    owner_str: &str,
    poll_id_hex: &str,
    choice_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let proxy_seed = load_wallet_seed(proxy_wallet_path)?;
    let owner = cli_resolve_pocket_address(owner_str, node_addr)?;
    let prop_id = Hash32::from_bytes(decode_hex32_cli(poll_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "poll-id must be 64 hex chars")
    })?);
    let choice = match choice_str.to_ascii_lowercase().as_str() {
        "no" | "0" => 0u8,
        "yes" | "1" => 1u8,
        _ => 2u8,
    };
    let (actor_pubkey, tx_id, sig65) = sign_restricted_key_use(
        &proxy_seed,
        &owner,
        KEY_ROLE_POLL_ONLY,
        &prop_id,
        choice,
        0,
        0,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute: true,
            tx_id,
            owner,
            actor_pubkey,
            proxy_pubkey: actor_pubkey,
            role: KEY_ROLE_POLL_ONLY,
            target_id: prop_id,
            vote_choice_or_side: choice,
            units: 0,
            price_bits: 0,
            fee: Amount::ZERO,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Loads or creates an offline release-signing wallet and returns its `64-hex` Curve25519 public
/// key. [`release_cli::cli_release_authority`] gives the wallet's quantum-safe key as well.
pub fn cli_release_keygen(wallet_path: &Path) -> io::Result<String> {
    let seed = if wallet_path.exists() {
        // A release key from an earlier build is guessable, and whoever guesses it can sign
        // updates that every installed app would trust.
        release_cli::load_release_seed(wallet_path)?
    } else {
        let fresh = xcr_sdk::new_master_seed();
        if let Some(parent) = wallet_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        save_wallet_seed(wallet_path, &fresh)?;
        fresh
    };
    let (_, pub_bytes) = xcr_sdk::derive_release_signing_keypair(&seed);
    Ok(Hash32(pub_bytes).to_hex())
}

/// What a desktop release manifest says about the release it signs.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseDetails<'a> {
    pub version: &'a str,
    pub build_number: u64,
    pub download_url: &'a str,
    pub notes: &'a str,
    /// Goes into the manifest's signed protocol lines.
    pub protocol: xcr_sdk::ReleaseProtocol,
}

/// Signs a `DesktopUpdateManifest` (`XCR_UPDATE_V1`) describing `release` for `binary_path`
/// using `wallet_path`.
///
/// With no `policy_uri` the wallet signs as the single release signer, and the manifest is
/// complete. With the `xcrmsig1_` policy of a `k`-of-`n` release authority, the wallet adds only
/// the classical signatures: the manifest verifies once `k` members have run `release-cosign` and
/// their replies are joined with `release-combine`.
///
/// Returns the classical public key and the manifest text.
pub fn cli_release_sign_manifest(
    wallet_path: &Path,
    binary_path: &Path,
    release: &ReleaseDetails<'_>,
    policy_uri: Option<&str>,
) -> io::Result<(String, String)> {
    let ReleaseDetails {
        version,
        build_number,
        download_url,
        notes,
        protocol,
    } = *release;
    let seed = load_master_seed(wallet_path)?;
    let bin_bytes = fs::read(binary_path)?;
    if bin_bytes.len() < 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "binary file is unexpectedly small (< 4 KiB)",
        ));
    }
    if let Some(policy_uri) = policy_uri.map(str::trim).filter(|s| !s.is_empty()) {
        if xcr_sdk::policy_from_uri(policy_uri).is_none() {
            return Err(invalid_input("invalid xcrmsig1_ policy"));
        }
        let (manifest, pub_bytes) = xcr_sdk::DesktopUpdateManifest::sign_classical_for_binary(
            &seed,
            version,
            build_number,
            download_url,
            notes,
            &bin_bytes,
            protocol,
        );
        return Ok((Hash32(pub_bytes).to_hex(), manifest.to_manifest_text()));
    }
    let (manifest, authority) = xcr_sdk::DesktopUpdateManifest::sign_for_binary_with_protocol(
        &seed,
        version,
        build_number,
        download_url,
        notes,
        &bin_bytes,
        protocol,
    );
    if !manifest.verify_downloaded_binary(&authority, &bin_bytes) {
        return Err(io::Error::other(
            "internal error: manifest signature self-check failed",
        ));
    }
    Ok((
        authority.classical_pubkey_hex(),
        manifest.to_manifest_text(),
    ))
}

/// Verifies a signed `DesktopUpdateManifest` (`XCR_UPDATE_V1`) and optionally a local desktop
/// binary's SHA-256 digest. The manifest must carry valid classical signatures AND a valid
/// quantum-safe signature under the release authority: the official one, or the one named by
/// `pubkey_override_hex` and `authority_key_hex` together.
pub fn cli_release_verify_manifest(
    manifest_path: &Path,
    binary_path: Option<&Path>,
    pubkey_override_hex: Option<&str>,
    authority_key_hex: Option<&str>,
    os_arch_override: Option<&str>,
) -> io::Result<String> {
    let authority =
        release_cli::release_authority_from_args(pubkey_override_hex, authority_key_hex)?;

    let raw_text = fs::read_to_string(manifest_path)?;
    let manifest =
        xcr_sdk::DesktopUpdateManifest::from_manifest_text(&raw_text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed XCR_UPDATE_V1 desktop release manifest",
            )
        })?;

    if !manifest.verify(&authority) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SECURITY ALERT: manifest verification FAILED: it needs valid classical signatures and a valid quantum-safe signature under the release authority",
        ));
    }

    let mut report = format!(
        "OK: verified DesktopUpdateManifest v{} (build {}, protocol v{}, {})",
        manifest.display_version(),
        manifest.build_number,
        manifest.protocol_version,
        if authority.is_threshold() {
            "k-of-n quantum-safe signed"
        } else {
            "quantum-safe signed"
        }
    );

    if let Some(bin_path) = binary_path {
        let bytes = fs::read(bin_path)?;
        let actual_sha = Hash32(xcr_crypto::sha256(&bytes)).to_hex();
        let matched_target = if let Some(spec) = os_arch_override.filter(|s| !s.trim().is_empty()) {
            let (os, arch) = spec.trim().split_once('-').ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--target must be windows-x86_64, macos-aarch64, macos-x86_64, or linux-x86_64",
                )
            })?;
            manifest
                .verify_downloaded_binary_for_os_arch(os, arch, &authority, &bytes)
                .then(|| format!("{os}-{arch}"))
        } else {
            [
                ("windows", "x86_64"),
                ("macos", "aarch64"),
                ("macos", "x86_64"),
                ("linux", "x86_64"),
            ]
            .into_iter()
            .find(|&(os, arch)| {
                manifest.verify_downloaded_binary_for_os_arch(os, arch, &authority, &bytes)
            })
            .map(|(os, arch)| format!("{os}-{arch}"))
        };

        let Some(target_label) = matched_target else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: binary SHA-256 ({actual_sha}) does NOT match signed manifest!"
                ),
            ));
        };
        report.push_str(&format!(
            "\nOK: verified {} ({target_label}, SHA-256 {actual_sha})",
            bin_path.display()
        ));
    }

    Ok(report)
}

/// Verifies a signed `NodeReleaseManifest` (`XCR_NODE_RELEASE_V1`, requiring BOTH Curve25519 Schnorr
/// AND FIPS 204 ML-DSA-65 hybrid signatures) and optionally verifies a local `xcr-node` binary.
pub fn cli_node_release_verify_manifest(
    manifest_path: &Path,
    binary_path: Option<&Path>,
    target_override: Option<&str>,
    pubkey_override_hex: Option<&str>,
    authority_key_hex: Option<&str>,
) -> io::Result<String> {
    let authority =
        release_cli::release_authority_from_args(pubkey_override_hex, authority_key_hex)?;

    let raw_text = fs::read_to_string(manifest_path)?;
    let manifest =
        xcr_sdk::NodeReleaseManifest::from_manifest_text(&raw_text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed XCR_NODE_RELEASE_V1 manifest",
            )
        })?;
    if !manifest.verify_signatures(&authority) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SECURITY ALERT: node release manifest verification FAILED: it needs a valid classical signature and a valid quantum-safe signature under the release authority",
        ));
    }

    let mut report = format!(
        "OK: verified NodeReleaseManifest v{} (build {}, protocol v{}, {} platform artifacts, hybrid PQ commitment {})",
        manifest.version,
        manifest.build_number,
        manifest.protocol_version,
        manifest.artifacts.len(),
        Hash32(manifest.hybrid_commitment).to_hex()
    );

    if let Some(bin_path) = binary_path {
        let bytes = fs::read(bin_path)?;
        let actual_sha = Hash32(xcr_crypto::sha256(&bytes)).to_hex();
        let matched = if let Some(t_str) = target_override.filter(|s| !s.trim().is_empty()) {
            let tgt = xcr_sdk::PlatformTarget::parse(t_str.trim()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown platform target `{t_str}`"),
                )
            })?;
            manifest
                .artifacts
                .get(&tgt)
                .filter(|art| art.verify_complete_binary(&bytes))
                .map(|_| tgt)
        } else {
            manifest
                .artifacts
                .iter()
                .find_map(|(&tgt, art)| art.verify_complete_binary(&bytes).then_some(tgt))
        };
        let Some(tgt) = matched else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: node binary SHA-256 ({actual_sha}) / Merkle tree does NOT match signed manifest!"
                ),
            ));
        };
        report.push_str(&format!(
            "\nOK: verified {} [{}] (SHA-256 {actual_sha})",
            bin_path.display(),
            tgt.as_str()
        ));
    }

    Ok(report)
}
