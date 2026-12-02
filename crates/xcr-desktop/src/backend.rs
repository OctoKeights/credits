//! Non-blocking background node controller, `XCRENC01` keystore manager, and async RPC worker.

use std::collections::{HashSet, VecDeque};
use std::env;
use std::fs;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::atomic_swap::probe_bitcoin_p2wsh_utxo;
use crate::exchange::{
    ExchangeSnapshot, bind_or_revoke_trade_key, derive_trade_key_seed,
    fetch_exchange_network_data_pooled, random_salt16, submit_proxy_dex_quote,
};
use crate::gpu_wgpu::WgpuZkProver;
use crate::updater::{
    AutoUpdateStatus, apply_staged_update_and_relaunch, cleanup_old_binary_on_startup,
    download_and_verify_staged_binary, fetch_verified_newer_manifest,
};
use xcr_cli::swaps::{
    AtomicSwapSnapshot, P2pFiatSnapshot, SwapBoard, buyer_sign_fiat_sent, claim_htlc,
    claimable_htlcs, decode_fiat_escrow_ticket, decode_pubkey_hex66, fiat_lock_total,
    load_fiat_escrows, load_swap_secrets, lock_fiat_escrow, lock_htlc, post_cross_chain_offer,
    post_fiat_offer, refund_htlc, save_fiat_escrows, seller_bond, seller_release_fiat_escrow,
};
use xcr_cli::{
    SafeSendOutcome, cli_best_price_swap_with_seed, cli_cancel_order_with_seed,
    cli_drop_claim_with_seed, cli_drop_create_with_seed, cli_held_payment_claim_with_seed,
    cli_htlc_claim, cli_issue_token_with_seed, cli_move_to_new_wallet_with_seeds,
    cli_place_order_with_seed, cli_pool_liquidity_with_seed, cli_register_handle_with_seed,
    cli_scan_and_claim_stealth_v2_with_seed, cli_send_to_recipient_with_seed,
    cli_send_token_with_seed, cli_token_fee_transfer_with_seed,
};
use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, NetworkProfile, VerifiableGenesisBeacon,
};
use xcr_crypto::{PublicKey, SignatureScheme, domain_hash};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, PersistentRpcChannel, rpc_call};
use xcr_node::{
    MeshPeerConfig, gpu_zk_device_name, is_gpu_zk_boost_enabled, local_gpu_zk_evals_per_sec,
    local_ponc_epoch_weight, local_ponc_hashrate_hps, register_gpu_zk_prover,
    run_mesh_peer_with_reward_pubkey, set_gpu_zk_boost_enabled, set_ponc_miner_threads,
};
use xcr_sdk::{
    PLAIN_WALLET_MAGIC, ZeroizingSeed, decode_mnemonic_24, encode_mnemonic_24,
    format_backup_card_24, hex_decode_array, is_encrypted_wallet_bytes, open_wallet_bytes,
    parse_decimal_xcr, parse_recipient,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS, VaultState};

// Converting payments and bundles: their command handlers (`backend/trade_plans.rs`).
mod trade_plans;

// Seed nodes have one home: `xcr_consensus`.
use xcr_consensus::{MAINNET_SEED_NODES as MAINNET_SEEDS, TESTNET_SEED_NODES as TESTNET_SEEDS};

/// Group pledges, polls, burn receipts and held payments (the Together tab).
pub mod cancellable;
/// Deeds, endorsements and the deposit filter (`ownership::OwnershipCommand`).
pub mod ownership;
pub mod together;
/// Where wallet requests go: Desktop's own node once it has caught up, else the fallback.
mod wallet_route;
pub(crate) use wallet_route::{fallback_rpc_endpoint, wallet_rpc_endpoint};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveNetworkMode {
    PracticeTestnet,
    MainnetLiveOrStandby,
}

impl ActiveNetworkMode {
    /// The network this mode uses.
    pub fn network(self) -> NetworkProfile {
        match self {
            Self::PracticeTestnet => NetworkProfile::TestnetBeta,
            Self::MainnetLiveOrStandby => NetworkProfile::Mainnet,
        }
    }
}

/// The unlocked wallet: its master seed and the seed for the network in use. Every key that
/// signs, receives or shows an address comes from the network's seed, so a payment made on the
/// practice network can't be replayed on mainnet.
pub use xcr_sdk::UnlockedSeed;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuPowerMode {
    Eco,
    Balanced,
    Max,
}

impl CpuPowerMode {
    pub fn total_system_cores() -> usize {
        thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(1)
            .clamp(1, 32)
    }

    pub fn thread_count(self) -> usize {
        let total = Self::total_system_cores();
        match self {
            Self::Eco => 1,
            Self::Balanced => (total / 2).max(1),
            Self::Max => total,
        }
    }

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Eco => "eco",
            Self::Balanced => "balanced",
            Self::Max => "max",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s.trim() {
            "eco" => Self::Eco,
            "max" => Self::Max,
            _ => Self::Balanced,
        }
    }
}

/// Moving to a new wallet, for a wallet whose seed an earlier build made guessable
/// (`xcr_sdk::is_current_seed`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum WalletMove {
    #[default]
    Idle,
    /// The new wallet is made and saved. The user writes down its words before any money moves.
    Ready { words: String, new_short: String },
    /// The move payment is on its way.
    Moving,
    /// Done: `moved` went to the new wallet, which is now the wallet in use.
    Done { moved: Amount },
}

#[derive(Clone, Debug)]
pub struct UiSnapshot {
    pub initialized: bool,
    pub onboarding_done: bool,
    pub locked: bool,
    pub encrypted_on_disk: bool,
    pub dark_mode: bool,
    pub hide_figures: bool,
    pub earning_enabled: bool,
    pub auto_mainnet_armed: bool,
    pub cpu_power_mode: CpuPowerMode,
    pub active_threads: usize,
    pub hashrate_hps: u64,
    pub local_epoch_weight: u64,
    pub gpu_boost_enabled: bool,
    pub gpu_device_name: String,
    pub gpu_evals_per_sec: u64,
    pub auto_update_enabled: bool,
    pub update_status: AutoUpdateStatus,
    pub active_mode: ActiveNetworkMode,
    pub pocket_address: Address,
    pub pocket_pubkey: Option<PublicKey>,
    /// The wallet's earning key on the practice network and on mainnet (keys are per network).
    pub practice_pubkey: Option<PublicKey>,
    pub mainnet_pubkey: Option<PublicKey>,
    pub short_address: String,
    pub full_address_hex: String,
    pub stealth_uri: String,
    pub claimed_handle: String,
    pub practice_claimed_handle: String,
    pub mainnet_claimed_handle: String,
    pub balance: Amount,
    pub session_start_balance: Option<Amount>,
    pub session_earned: Amount,
    pub balance_history: Vec<f64>,
    pub epoch: u64,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub connected_peers: u32,
    pub active_miners: u32,
    pub node_online: bool,
    pub seconds_to_mainnet: u64,
    pub last_epoch_change: Instant,
    pub vault: VaultState,
    /// `true` once `vault` reflects live on-chain `GetVaultState` (separate from liquid `balance`).
    pub vault_onchain: bool,
    pub legacy: crate::state::LegacyUiState,
    pub shamir: crate::state::ShamirUiState,
    pub exchange: ExchangeSnapshot,
    pub atomic_swaps: AtomicSwapSnapshot,
    pub p2p_fiat: P2pFiatSnapshot,
    pub recent_events: VecDeque<String>,
    pub latest_drop: String,
    /// Where the last tax CSV was saved.
    pub last_tax_export: String,
    /// The wallet's seed was made by an earlier build and can be guessed: move to a new wallet.
    pub seed_outdated: bool,
    pub wallet_move: WalletMove,
    /// Deeds, endorsements and the deposit filter.
    pub ownership: ownership::OwnershipSnapshot,
    pub toast: Option<(String, bool, Instant)>,
    /// Limited keys, covered fees, pre-signed transfers, pay buttons and local-currency invoices.
    pub payments: xcr_cli::payments::PaymentsView,
    /// Offline allowances and payments, and relayed payments (`offline_tab`).
    pub offline: xcr_cli::offline::OfflineView,
    /// The Together tab: group pledges, polls, burn receipts and held payments.
    pub together: xcr_cli::community::CommunitySnapshot,
    /// Family Pockets, as parent and as child (`family_tab`).
    pub family: xcr_cli::family::FamilyView,
    /// The vault guardian key (`family_tab`).
    pub guardian: xcr_cli::guardian::GuardianView,
    /// Alerts, contacts, envelopes and the duress PIN (the Safeguards tab).
    pub safety: xcr_cli::wallet_safety::SafetyView,
    /// Receipts, refunds and reserves checks (`merchant_tab`).
    pub merchant: xcr_cli::merchant::MerchantView,
    /// Cancellable sends: pending payments both ways, and the new-recipient threshold.
    pub cancellable: cancellable::CancellableView,
}

impl Default for UiSnapshot {
    fn default() -> Self {
        Self {
            initialized: false,
            onboarding_done: false,
            locked: false,
            encrypted_on_disk: false,
            dark_mode: false,
            hide_figures: false,
            earning_enabled: true,
            auto_mainnet_armed: true,
            cpu_power_mode: CpuPowerMode::Balanced,
            active_threads: CpuPowerMode::Balanced.thread_count(),
            hashrate_hps: 0,
            local_epoch_weight: 0,
            gpu_boost_enabled: true,
            gpu_device_name: String::from("Detecting GPU..."),
            gpu_evals_per_sec: 0,
            auto_update_enabled: true,
            update_status: AutoUpdateStatus::UpToDate,
            active_mode: ActiveNetworkMode::PracticeTestnet,
            pocket_address: Address::default(),
            pocket_pubkey: None,
            practice_pubkey: None,
            mainnet_pubkey: None,
            short_address: String::new(),
            full_address_hex: String::new(),
            stealth_uri: String::new(),
            claimed_handle: String::new(),
            practice_claimed_handle: String::new(),
            mainnet_claimed_handle: String::new(),
            balance: Amount::ZERO,
            session_start_balance: None,
            session_earned: Amount::ZERO,
            balance_history: Vec::new(),
            epoch: 0,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            connected_peers: 0,
            active_miners: 0,
            node_online: false,
            seconds_to_mainnet: 0,
            last_epoch_change: Instant::now(),
            vault: VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO),
            vault_onchain: false,
            legacy: Default::default(),
            shamir: Default::default(),
            exchange: ExchangeSnapshot::default(),
            atomic_swaps: AtomicSwapSnapshot::default(),
            p2p_fiat: P2pFiatSnapshot::default(),
            recent_events: VecDeque::new(),
            latest_drop: String::new(),
            last_tax_export: String::new(),
            seed_outdated: false,
            wallet_move: WalletMove::Idle,
            ownership: ownership::OwnershipSnapshot::default(),
            toast: None,
            payments: Default::default(),
            offline: Default::default(),
            together: Default::default(),
            family: Default::default(),
            guardian: Default::default(),
            safety: Default::default(),
            merchant: Default::default(),
            cancellable: Default::default(),
        }
    }
}

impl UiSnapshot {
    /// Total funds currently held inside the Safety Vault (parked + pending 24h withdrawals).
    pub fn total_in_vault(&self) -> Amount {
        let pending_sum = self
            .vault
            .pending
            .iter()
            .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount));
        self.vault.balance.saturating_add(pending_sum)
    }

    /// Liquid wallet balance immediately spendable right now.
    pub fn available_wallet_balance(&self) -> Amount {
        if self.vault_onchain {
            self.balance
        } else {
            self.balance
                .checked_sub(self.total_in_vault())
                .unwrap_or(Amount::ZERO)
        }
    }

    /// Formats an `Amount` respecting the user's `hide_figures` privacy toggle.
    pub fn display_amount(&self, amt: Amount) -> String {
        if self.hide_figures {
            String::from("•••• XCR")
        } else {
            amt.format_display()
        }
    }
}

pub enum UserCommand {
    CreateOrSetupWallet {
        password: Option<String>,
        recovery_words: Option<String>,
    },
    UnlockWallet {
        password: String,
    },
    LockWallet,
    CompleteOnboarding {
        enable_earning: bool,
        arm_mainnet: bool,
    },
    SetEarningEnabled(bool),
    SetDarkMode(bool),
    SetHideFigures(bool),
    SetCpuPowerMode(CpuPowerMode),
    SetGpuBoostEnabled(bool),
    SetAutoUpdateEnabled(bool),
    CheckForUpdatesNow,
    ApplyUpdateAndRestart,
    SetActiveNetwork(ActiveNetworkMode),
    /// Adds a node the user typed (an IP address, port optional) to the active network's list.
    AddNode(String),
    SendSimplePayment {
        to: String,
        amount_str: String,
        memo: String,
    },
    ClaimHandle {
        handle: String,
    },
    CreateDrop {
        each_amount_str: String,
        claims: u16,
    },
    RedeemGiftOrHeldPayment {
        code_or_id: String,
    },
    VaultDeposit {
        amount_str: String,
    },
    VaultQueueWithdraw {
        amount_str: String,
    },
    VaultEmergencyUndo {
        id: u64,
    },
    /// Saves a tax CSV of this wallet's history on this network, for one UTC year or all.
    ExportTaxRecords {
        year: Option<i64>,
    },
    SelectExchangeAsset(Hash32),
    RefreshExchangeNow,
    ExecuteBestPriceSwap {
        asset_id: Hash32,
        ticker: String,
        is_buy_asset: bool,
        amount_in_bits_or_units: u64,
        min_out_units_or_bits: u64,
    },
    /// Pays `to` with up to `max_in_units` of one token, converted through the order book so
    /// they get exactly `min_out` XCR bits (`out_asset_id` = `None`) or at least `min_out` units
    /// of another token. Quoted with `xcr_sdk::quote_converting_payment` on the review screen.
    PayConverting {
        to: String,
        in_asset_id: Hash32,
        in_ticker: String,
        max_in_units: u64,
        out_asset_id: Option<Hash32>,
        min_out: u64,
    },
    /// Runs up to 16 steps all-or-nothing, signed with `max_xcr_debit` from
    /// `xcr_sdk::check_bundle` (see `crate::bundles`).
    RunBundle {
        steps: Vec<xcr_sdk::BundleStep>,
        max_xcr_debit: Amount,
    },
    PlaceLimitOrder {
        asset_id: Hash32,
        ticker: String,
        is_sell_asset: bool,
        units: u64,
        price_bits_per_unit: u64,
        immediate_or_cancel: bool,
    },
    CancelLimitOrder {
        order_id: Hash32,
    },
    ModifyPoolLiquidity {
        asset_id: Hash32,
        ticker: String,
        is_remove: bool,
        xcr_amount_str: String,
        units_or_lp_str: String,
    },
    ConfigureSpreadBot {
        enable: bool,
        asset_id: Hash32,
        half_spread_bps: u64,
        units_per_side: u64,
        max_xcr_str: String,
    },
    LaunchAssetAndOptionalPool {
        ticker: String,
        total_supply: u64,
        pool_xcr_str: String,
        pool_units: u64,
    },
    PostCrossChainOffer {
        counter_asset: String,
        counter_amount: String,
        xcr_amount_str: String,
        timelock_secs: u64,
    },
    LockCrossChainHtlc {
        recipient: String,
        xcr_amount_str: String,
        hashlock: Hash32,
        timelock_secs: u64,
    },
    ClaimCrossChainHtlc {
        escrow_hex: String,
        preimage_hex: String,
    },
    RefundCrossChainHtlc {
        escrow_id: Hash32,
    },
    ProbeBitcoinP2wshAddress {
        address: String,
    },
    PostP2pFiatOffer {
        fiat_rail_code: String,
        fiat_amount_str: String,
        xcr_amount_str: String,
    },
    LockP2pFiatEscrow {
        buyer_pubkey_hex66: String,
        trade_xcr_str: String,
        bond_pct: u64,
        fiat_label: String,
    },
    ImportP2pFiatTicket {
        ticket: String,
    },
    BuyerSignFiatSent {
        vault_id: Hash32,
    },
    SellerReleaseFiatEscrow {
        vault_id: Hash32,
        buyer_cosig_hex: String,
    },
    SendNativeCurrency {
        asset_id: Hash32,
        ticker: String,
        recipient: String,
        units: u64,
        fee_in_token: bool,
    },
    /// Makes (or reloads) the replacement wallet and shows its words. `password` must open the
    /// current wallet file; the new one is encrypted with it.
    PrepareWalletMove {
        password: String,
    },
    /// Moves the money to the prepared wallet and switches to it.
    ConfirmWalletMove,
    DismissWalletMove,
    /// Deeds, endorsements and the deposit filter.
    Ownership(ownership::OwnershipCommand),
    /// Group pledges, polls, burn receipts and held payments.
    Together(together::TogetherCommand),
    /// Sending with a cancel window, cancelling, and the new-recipient threshold.
    Cancellable(cancellable::CancellableCommand),
    ShutdownAll,
    /// Limited keys, covered fees, pre-signed transfers, pay buttons and local-currency invoices
    /// (`payments_tab`). Money-moving actions arrive here only after the review dialog.
    Payments(xcr_cli::payments::PaymentsAction),
    /// Offline and relayed payments (`offline_tab`). Money-moving actions arrive here only
    /// after the review dialog.
    Offline(xcr_cli::offline::OfflineAction),
    /// Family Pockets (`family_tab`). Actions that sign arrive only after the review dialog.
    Family(xcr_cli::family::FamilyAction),
    /// The vault guardian key (`family_tab`).
    Guardian(xcr_cli::guardian::GuardianAction),
    /// Alerts, contacts, check words, envelopes and the duress PIN (`safety_tab`).
    Safety(crate::safety_tab::SafetyCommand),
    /// Receipts, travel-rule details, refunds and reserves checks (`merchant_tab`).
    /// Money-moving actions arrive here only after the review dialog.
    Merchant(xcr_cli::merchant::MerchantAction),
}

pub type SharedUiState = Arc<Mutex<Arc<UiSnapshot>>>;

#[inline]
pub(crate) fn mutate_state<R>(state: &SharedUiState, f: impl FnOnce(&mut UiSnapshot) -> R) -> R {
    let mut guard = state.lock().unwrap();
    f(Arc::make_mut(&mut *guard))
}

#[inline]
pub(crate) fn read_state(state: &SharedUiState) -> Arc<UiSnapshot> {
    Arc::clone(&state.lock().unwrap())
}

/// Reusable persistent TCP RPC channels for the background poller thread, avoiding per-tick TCP handshakes.
#[derive(Default)]
pub struct PollerRpcPool {
    primary_chan: Option<(SocketAddr, PersistentRpcChannel)>,
    fallback_chan: Option<(SocketAddr, PersistentRpcChannel)>,
}

impl PollerRpcPool {
    fn call_slot(
        slot: &mut Option<(SocketAddr, PersistentRpcChannel)>,
        target: SocketAddr,
        req: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        if slot.as_ref().is_some_and(|(addr, _)| *addr != target) {
            *slot = None;
        }
        if let Some((_, ch)) = slot.as_mut() {
            if let Ok(resp) = ch.call(req, timeout) {
                return Ok(resp);
            }
            *slot = None;
        }
        if target.ip().is_loopback() {
            let mut ch = PersistentRpcChannel::connect(target)?;
            let resp = ch.call(req, timeout)?;
            *slot = Some((target, ch));
            Ok(resp)
        } else {
            // Probe/execute with bounded timeout first, or reuse persistent channel once reachable:
            match PersistentRpcChannel::connect(target) {
                Ok(mut ch) => {
                    let res = ch.call(req, timeout);
                    if res.is_ok() {
                        *slot = Some((target, ch));
                    }
                    res
                }
                Err(_) => rpc_call(target, req, timeout),
            }
        }
    }

    pub fn call_prefer_primary(
        &mut self,
        primary: SocketAddr,
        fallback: SocketAddr,
        req: &NodeRpcRequest,
    ) -> io::Result<NodeRpcResponse> {
        let p_timeout = if primary.ip().is_loopback() {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(850)
        };
        match Self::call_slot(&mut self.primary_chan, primary, req, p_timeout) {
            Ok(resp) => Ok(resp),
            Err(e) if primary == fallback => Err(e),
            Err(_) => Self::call_slot(
                &mut self.fallback_chan,
                fallback,
                req,
                Duration::from_millis(900),
            ),
        }
    }
}

/// Queries `primary` first (`200ms` timeout when loopback, `850ms` otherwise) before falling back to `fallback`.
pub fn rpc_call_prefer_primary(
    primary: SocketAddr,
    fallback: SocketAddr,
    req: &NodeRpcRequest,
) -> io::Result<NodeRpcResponse> {
    let p_timeout = if primary.ip().is_loopback() {
        Duration::from_millis(200)
    } else {
        Duration::from_millis(850)
    };
    match rpc_call(primary, req, p_timeout) {
        Ok(resp) => Ok(resp),
        Err(e) if primary == fallback => Err(e),
        Err(_) => rpc_call(fallback, req, Duration::from_millis(900)),
    }
}

pub fn rpc_call_prefer_primary_pooled(
    pool: Option<&mut PollerRpcPool>,
    primary: SocketAddr,
    fallback: SocketAddr,
    req: &NodeRpcRequest,
) -> io::Result<NodeRpcResponse> {
    match pool {
        Some(p) => p.call_prefer_primary(primary, fallback, req),
        None => rpc_call_prefer_primary(primary, fallback, req),
    }
}

pub struct DesktopController {
    pub app_dir: PathBuf,
    pub state: SharedUiState,
    pub cmd_tx: mpsc::Sender<UserCommand>,
    unlocked_seed: Arc<Mutex<Option<UnlockedSeed>>>,
}

pub fn default_app_data_dir() -> PathBuf {
    if let Ok(appdata) = env::var("APPDATA")
        && !appdata.is_empty()
    {
        return PathBuf::from(appdata).join("Credits");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Credits");
        }
        #[cfg(not(target_os = "macos"))]
        {
            return PathBuf::from(home).join(".credits-desktop");
        }
    }
    PathBuf::from("./credits-desktop-data")
}

impl DesktopController {
    pub fn start(egui_ctx: eframe::egui::Context) -> Self {
        cleanup_old_binary_on_startup();
        let app_dir = default_app_data_dir();
        let _ = fs::create_dir_all(&app_dir);

        let unlocked_seed: Arc<Mutex<Option<UnlockedSeed>>> = Arc::new(Mutex::new(None));
        let (cmd_tx, cmd_rx) = mpsc::channel::<UserCommand>();

        let wallet_file = app_dir.join("wallet.dat");
        let settings_file = app_dir.join("settings.txt");
        let pubkey_cache_file = app_dir.join("public_identity.hex");

        // Load existing settings & wallet state on startup (before publishing shared Arc):
        let mut initial_earning = false;
        let mut initial_mainnet = true;
        let mut init_st = UiSnapshot::default();
        if let Ok(cfg_txt) = fs::read_to_string(&settings_file) {
            apply_settings_text(&cfg_txt, &mut init_st);
        }
        // The app's own lists of nodes, for when its node can't take wallet requests.
        wallet_route::open_peer_books(&app_dir);
        load_vault_state_for_mode(&app_dir, init_st.active_mode, &mut init_st.vault);
        init_st.atomic_swaps.local_secrets = load_swap_secrets(&app_dir);
        init_st.p2p_fiat.escrows = load_fiat_escrows(&app_dir);
        set_ponc_miner_threads(init_st.cpu_power_mode.thread_count());
        set_gpu_zk_boost_enabled(init_st.gpu_boost_enabled);
        if wallet_file.exists()
            && let Ok(raw) = fs::read(&wallet_file)
        {
            init_st.initialized = true;
            init_st.encrypted_on_disk = is_encrypted_wallet_bytes(&raw);
            match open_wallet_bytes(&raw, None) {
                Ok(seed) => {
                    let mode = init_st.active_mode;
                    let derived = derive_identity_from_seed(seed.as_bytes(), mode);
                    let _ = fs::write(&pubkey_cache_file, &derived.pubkey_cache_hex);
                    init_st.seed_outdated = note_seed_check(
                        &app_dir,
                        seed.as_bytes(),
                        derived.mainnet_pubkey.to_address(),
                    );
                    let keys = derived.keys_seed;
                    apply_derived_identity(&mut init_st, derived);
                    crate::safety_tab::begin_session(
                        &app_dir,
                        &mut init_st,
                        &keys,
                        xcr_sdk::SlotRole::Alone,
                    );
                    *unlocked_seed.lock().unwrap() = Some(UnlockedSeed::new(seed, mode.network()));
                }
                Err(_) => {
                    init_st.locked = true;
                    // Even while locked, restore the earning keys from `public_identity.hex` so
                    // background earning still works.
                    if let Some((practice, mainnet)) = read_identity_cache(&pubkey_cache_file) {
                        apply_cached_identity(&mut init_st, practice, mainnet);
                    }
                }
            }
        }
        if init_st.initialized && init_st.onboarding_done && init_st.earning_enabled {
            initial_earning = true;
            initial_mainnet = init_st.auto_mainnet_armed
                || init_st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby;
        }
        let state: SharedUiState = Arc::new(Mutex::new(Arc::new(init_st)));

        let testnet_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
        let mainnet_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
        let bot_proxy_seed: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));

        // Probe cross-platform `wgpu` (`DX12` / `Metal` / `Vulkan`) hardware adapter asynchronously:
        {
            let state_g = Arc::clone(&state);
            let ctx_g = egui_ctx.clone();
            thread::spawn(move || {
                match WgpuZkProver::probe() {
                    Some(prover) => {
                        let name = prover.device_name().to_owned();
                        register_gpu_zk_prover(Arc::new(prover));
                        mutate_state(&state_g, |st| st.gpu_device_name = name);
                    }
                    None => {
                        mutate_state(&state_g, |st| {
                            st.gpu_device_name = String::from("CPU-only (no wgpu adapter)");
                        });
                    }
                }
                ctx_g.request_repaint();
            });
        }

        // Spawn command processor thread:
        {
            let app_dir_c = app_dir.clone();
            let state_c = Arc::clone(&state);
            let seed_c = Arc::clone(&unlocked_seed);
            let bot_c = Arc::clone(&bot_proxy_seed);
            let t_port_c = Arc::clone(&testnet_port);
            let m_port_c = Arc::clone(&mainnet_port);
            let ctx_c = egui_ctx.clone();

            thread::spawn(move || {
                if initial_earning {
                    let snap = read_state(&state_c);
                    if let (Some(practice), Some(mainnet)) =
                        (snap.practice_pubkey, snap.mainnet_pubkey)
                    {
                        ensure_node_running(&app_dir_c, false, practice, &t_port_c);
                        if initial_mainnet {
                            ensure_node_running(&app_dir_c, true, mainnet, &m_port_c);
                        }
                    }
                }

                while let Ok(cmd) = cmd_rx.recv() {
                    let keep_going = handle_command(
                        cmd, &app_dir_c, &state_c, &seed_c, &bot_c, &t_port_c, &m_port_c,
                    );
                    ctx_c.request_repaint();
                    if !keep_going {
                        break;
                    }
                }
            });
        }

        // Background cryptographically verified auto-update checker (5s after launch + every 30m):
        {
            let app_dir_u = app_dir.clone();
            let state_u = Arc::clone(&state);
            let ctx_u = egui_ctx.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(5));
                loop {
                    run_background_update_cycle(&app_dir_u, &state_u, false);
                    ctx_u.request_repaint();
                    thread::sleep(Duration::from_secs(1_800));
                }
            });
        }

        // Spawn 1.5s non-blocking telemetry & auto-stealth-sweep poller thread:
        {
            let app_dir_p = app_dir.clone();
            let state_p = Arc::clone(&state);
            let seed_p = Arc::clone(&unlocked_seed);
            let bot_p = Arc::clone(&bot_proxy_seed);
            let t_port_p = Arc::clone(&testnet_port);
            let m_port_p = Arc::clone(&mainnet_port);
            let ctx_p = egui_ctx;

            thread::spawn(move || {
                let mut tick = 0u64;
                let mut rpc_pool = PollerRpcPool::default();
                let mut sync_watch = wallet_route::SyncWatch::default();
                let mut scanned_non_mine: HashSet<Address> = HashSet::new();
                let mut last_scan_scope: Option<(Address, ActiveNetworkMode)> = None;
                loop {
                    thread::sleep(Duration::from_millis(1_500));
                    tick = tick.wrapping_add(1);
                    // About every ten minutes, a short list of nodes asks for introductions.
                    if tick % 400 == 1 {
                        wallet_route::introduce_if_short(read_state(&state_p).active_mode);
                    }
                    poll_network_and_wallet(
                        tick,
                        &app_dir_p,
                        &state_p,
                        &seed_p,
                        &bot_p,
                        &t_port_p,
                        &m_port_p,
                        &mut rpc_pool,
                        &mut sync_watch,
                        &mut scanned_non_mine,
                        &mut last_scan_scope,
                    );
                    ctx_p.request_repaint();
                }
            });
        }

        Self {
            app_dir,
            state,
            cmd_tx,
            unlocked_seed,
        }
    }

    /// Signs an `xcrown1_` address ownership proof for `challenge`, or `None` while locked.
    pub fn prove_ownership_if_unlocked(
        &self,
        challenge: &str,
    ) -> Option<Result<String, xcr_sdk::OwnershipError>> {
        let guard = self.unlocked_seed.lock().unwrap();
        Some(xcr_sdk::prove_pocket_ownership(
            guard.as_ref()?.as_bytes(),
            challenge,
        ))
    }

    pub fn export_mnemonic_if_unlocked(&self) -> Option<(String, String)> {
        let seed_bytes = {
            let guard = self.unlocked_seed.lock().unwrap();
            // The recovery words are the master seed's: they restore the wallet on every network.
            *guard.as_ref()?.master()
        };
        let addr = read_state(&self.state).short_address.clone();
        let words = encode_mnemonic_24(&seed_bytes);
        let card = format!(
            "=== CREDITS (XCR) 24-WORD RECOVERY BACKUP CARD ===\nWallet Address: {addr}\n\n{}\nKeep these 24 words strictly private and offline.\n",
            format_backup_card_24(&seed_bytes)
        );
        Some((words, card))
    }
}

struct DerivedIdentity {
    pocket_address: Address,
    pocket_pubkey: PublicKey,
    /// The earning keys on each network, whichever is in use.
    practice_pubkey: PublicKey,
    mainnet_pubkey: PublicKey,
    short_address: String,
    full_address_hex: String,
    stealth_uri: String,
    pubkey_cache_hex: String,
    /// The seed for the network in use ([`UnlockedSeed::as_bytes`]).
    keys_seed: [u8; 32],
}

/// The wallet with master seed `master` as seen on `mode`'s network.
fn derive_identity_from_seed(master: &[u8; 32], mode: ActiveNetworkMode) -> DerivedIdentity {
    let keys_seed = xcr_sdk::network_seed(master, mode.network());
    let kp = xcr_sdk::pocket_keypair(&keys_seed);
    let pk = kp.public_key();
    let addr = kp.address();
    let stealth_uri = xcr_sdk::stealth_keypair(&keys_seed).meta_address().to_uri();
    let earning_key = |m: ActiveNetworkMode| {
        xcr_sdk::pocket_keypair(&xcr_sdk::network_seed(master, m.network())).public_key()
    };
    let practice_pubkey = earning_key(ActiveNetworkMode::PracticeTestnet);
    let mainnet_pubkey = earning_key(ActiveNetworkMode::MainnetLiveOrStandby);
    let pubkey_cache_hex = format!(
        "practice={}\nmainnet={}\n",
        pubkey_hex66(&practice_pubkey),
        pubkey_hex66(&mainnet_pubkey)
    );
    DerivedIdentity {
        pocket_address: addr,
        pocket_pubkey: pk,
        practice_pubkey,
        mainnet_pubkey,
        short_address: addr.short_hex(),
        full_address_hex: Hash32(addr.0).to_hex(),
        stealth_uri,
        pubkey_cache_hex,
        keys_seed,
    }
}

fn pubkey_hex66(pk: &PublicKey) -> String {
    format!("{:02x}{}", pk.scheme as u8, pk.merkle_root)
}

/// The earning keys written down for the practice network and mainnet
/// ([`DerivedIdentity::pubkey_cache_hex`]), so earning can start while the wallet is locked.
/// A cache from before keys were per network names a key neither network uses, so it's ignored.
fn read_identity_cache(file: &Path) -> Option<(PublicKey, PublicKey)> {
    let text = fs::read_to_string(file).ok()?;
    let key = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| parse_pubkey_hex66(v.trim()))
    };
    Some((key("practice=")?, key("mainnet=")?))
}

/// Shows a locked wallet's address on `st`'s network, from its cached earning keys.
fn apply_cached_identity(st: &mut UiSnapshot, practice: PublicKey, mainnet: PublicKey) {
    st.practice_pubkey = Some(practice);
    st.mainnet_pubkey = Some(mainnet);
    let pk = match st.active_mode {
        ActiveNetworkMode::PracticeTestnet => practice,
        ActiveNetworkMode::MainnetLiveOrStandby => mainnet,
    };
    let addr = pk.to_address();
    st.pocket_address = addr;
    st.pocket_pubkey = Some(pk);
    st.short_address = addr.short_hex();
    st.full_address_hex = Hash32(addr.0).to_hex();
    st.stealth_uri.clear();
}

/// Switches the app to `mode`: isolates all per-network state (`vault`, `legacy`,
/// `claimed_handle`, `exchange` / `spread_bot`, `bot_proxy_seed`, and wallet identity/notebook)
/// so Testnet state never leaks into Mainnet UI or vice versa.
pub(crate) fn switch_network(
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<[u8; 32]>>>,
    mode: ActiveNetworkMode,
) {
    // Pause and clear any active trade-only proxy seed so Testnet bot keys never cross networks.
    *bot_proxy_seed.lock().unwrap() = None;

    // The seed's lock is released before the UI state's is taken.
    let derived = unlocked_seed.lock().unwrap().as_mut().map(|seed| {
        seed.set_network(mode.network());
        derive_identity_from_seed(seed.master(), mode)
    });
    let scoped_dir = crate::safety_tab::data_dir(app_dir);
    mutate_state(state, |st| {
        st.active_mode = mode;
        st.balance = Amount::ZERO;
        st.session_start_balance = None;
        st.session_earned = Amount::ZERO;
        st.balance_history.clear();
        st.epoch = 0;
        st.circulating_supply = Amount::ZERO;
        st.total_burned = Amount::ZERO;
        st.connected_peers = 0;
        st.active_miners = 0;
        st.node_online = false;

        // Re-scope Vault, Legacy, Guardian, Handle, and Spread Bot / Exchange state:
        st.vault = VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO);
        st.vault_onchain = false;
        load_vault_state_for_mode(&scoped_dir, mode, &mut st.vault);
        st.legacy = crate::state::LegacyUiState::default();
        st.guardian = Default::default();
        st.family = Default::default();
        st.payments = Default::default();
        st.offline = Default::default();
        st.merchant = Default::default();
        st.together = Default::default();
        st.ownership = Default::default();
        st.cancellable = Default::default();
        st.latest_drop.clear();
        st.claimed_handle = match mode {
            ActiveNetworkMode::PracticeTestnet => st.practice_claimed_handle.clone(),
            ActiveNetworkMode::MainnetLiveOrStandby => st.mainnet_claimed_handle.clone(),
        };
        st.exchange = ExchangeSnapshot::default();
        st.exchange.spread_bot.last_status =
            String::from("Paused on network switch — enable on this network if desired.");
        st.atomic_swaps.offers.clear();
        st.atomic_swaps.htlcs.clear();
        st.p2p_fiat.fiat_offers.clear();
        st.p2p_fiat.my_completed_trades = 0;
        st.p2p_fiat.network_trade_endorsements.clear();

        match derived {
            Some(d) => {
                let keys = d.keys_seed;
                apply_derived_identity(st, d);
                crate::safety_tab::reload_notebook(app_dir, st, &keys);
            }
            None => {
                if let (Some(p), Some(m)) = (st.practice_pubkey, st.mainnet_pubkey) {
                    apply_cached_identity(st, p, m);
                }
            }
        }
    });
}

fn apply_derived_identity(st: &mut UiSnapshot, id: DerivedIdentity) {
    st.practice_pubkey = Some(id.practice_pubkey);
    st.mainnet_pubkey = Some(id.mainnet_pubkey);
    st.pocket_address = id.pocket_address;
    st.pocket_pubkey = Some(id.pocket_pubkey);
    st.short_address = id.short_address;
    st.full_address_hex = id.full_address_hex;
    st.stealth_uri = id.stealth_uri;
    st.locked = false;
}

/// Forgets everything shown for the wallet that was open (vault, swaps, handle, history
/// figures...), for a decoy session that must start from nothing.
fn clear_wallet_view(st: &mut UiSnapshot) {
    let fresh = UiSnapshot::default();
    st.claimed_handle = fresh.claimed_handle;
    st.practice_claimed_handle = fresh.practice_claimed_handle;
    st.mainnet_claimed_handle = fresh.mainnet_claimed_handle;
    st.balance = fresh.balance;
    st.session_start_balance = fresh.session_start_balance;
    st.session_earned = fresh.session_earned;
    st.balance_history = fresh.balance_history;
    st.vault = fresh.vault;
    st.vault_onchain = fresh.vault_onchain;
    st.legacy = fresh.legacy;
    st.shamir = fresh.shamir;
    st.guardian = fresh.guardian;
    st.family = fresh.family;
    st.offline = fresh.offline;
    st.merchant = fresh.merchant;
    st.cancellable = fresh.cancellable;
    st.exchange = fresh.exchange;
    st.atomic_swaps = fresh.atomic_swaps;
    st.p2p_fiat = fresh.p2p_fiat;
    st.recent_events = fresh.recent_events;
    st.latest_drop = fresh.latest_drop;
    st.last_tax_export = fresh.last_tax_export;
    st.wallet_move = fresh.wallet_move;
    st.ownership = fresh.ownership;
    st.payments = fresh.payments;
    st.together = fresh.together;
    st.safety = fresh.safety;
}

/// After a decoy session: the real wallet's files and cached identity, as at startup.
fn restore_real_wallet_view(app_dir: &Path, pubkey_cache_file: &Path, st: &mut UiSnapshot) {
    clear_wallet_view(st);
    if let Ok(cfg) = fs::read_to_string(app_dir.join("settings.txt")) {
        apply_settings_text(&cfg, st);
    }
    load_vault_state_for_mode(app_dir, st.active_mode, &mut st.vault);
    st.atomic_swaps.local_secrets = load_swap_secrets(app_dir);
    st.p2p_fiat.escrows = load_fiat_escrows(app_dir);
    if let Some((practice, mainnet)) = read_identity_cache(pubkey_cache_file) {
        apply_cached_identity(st, practice, mainnet);
    }
}

fn parse_pubkey_hex66(s: &str) -> Option<PublicKey> {
    let raw = hex_decode_array::<33>(s)?;
    let scheme = SignatureScheme::from_u8(raw[0])?;
    Some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(raw[1..33].try_into().ok()?),
    })
}

fn pick_ephemeral_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .unwrap_or(19501)
}

fn ensure_node_running(
    app_dir: &Path,
    is_mainnet: bool,
    reward_pubkey: PublicKey,
    port_slot: &Arc<Mutex<Option<u16>>>,
) {
    // The node lives in the app's own folder, never a decoy session's throwaway one.
    let app_dir = &crate::safety_tab::real_dir(app_dir);
    // Never mine real money into a wallet whose key an earlier build made guessable.
    if is_mainnet && !seed_checked_current(app_dir, &reward_pubkey) {
        return;
    }
    {
        let guard = port_slot.lock().unwrap();
        if guard.is_some() {
            return;
        }
    }
    let port = pick_ephemeral_port();
    // A new node starts behind: wallet requests stay on the fallback until it has caught up.
    wallet_route::forget_port(port);
    *port_slot.lock().unwrap() = Some(port);

    let sub_dir = if is_mainnet {
        app_dir.join("mainnet-node")
    } else {
        app_dir.join("testnet-node")
    };
    let seeds_raw = if is_mainnet {
        MAINNET_SEEDS
    } else {
        TESTNET_SEEDS
    };
    let seed_peers: Vec<SocketAddr> = seeds_raw.iter().filter_map(|s| s.parse().ok()).collect();
    let network = if is_mainnet {
        NetworkProfile::Mainnet
    } else {
        NetworkProfile::TestnetBeta
    };
    // The app's own node folder: one from an earlier run of the practice network is kept beside
    // it, and the node starts fresh and catches up.
    let _ = xcr_node::set_aside_refused_data_folder(&sub_dir, network);
    let cfg = MeshPeerConfig {
        network,
        bind_addr: SocketAddr::from(([0, 0, 0, 0], port)),
        data_dir: sub_dir,
        seed_peers,
        min_quorum_peers: 3,
        epoch_interval: Duration::from_secs(60),
        rules: None,
    };
    let slot_clone = Arc::clone(port_slot);
    thread::spawn(move || {
        let _ = run_mesh_peer_with_reward_pubkey(cfg, None, Some(reward_pubkey));
        let mut slot = slot_clone.lock().unwrap();
        // A restart may already have put a new node in the slot: only clear our own.
        if *slot == Some(port) {
            *slot = None;
        }
        wallet_route::forget_port(port);
    });
}

fn stop_node_if_running(port_slot: &Arc<Mutex<Option<u16>>>) {
    let maybe_port = *port_slot.lock().unwrap();
    if let Some(port) = maybe_port {
        wallet_route::forget_port(port);
        let local_ep = SocketAddr::from(([127, 0, 0, 1], port));
        let _ = rpc_call(
            local_ep,
            &NodeRpcRequest::ShutdownDaemon,
            Duration::from_millis(600),
        );
        *port_slot.lock().unwrap() = None;
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn mode_net_tag(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    }
}

fn vault_ledger_path(app_dir: &Path, mode: ActiveNetworkMode) -> PathBuf {
    app_dir.join(format!("vault-{}.txt", mode_net_tag(mode)))
}

fn format_vault_state_body(vault: &VaultState) -> String {
    xcr_sdk::format_vault_ledger(vault)
}

fn write_vault_state_for_mode(app_dir: &Path, mode: ActiveNetworkMode, body: &str) {
    let _ = fs::write(vault_ledger_path(app_dir, mode), body);
}

fn load_vault_state_for_mode(app_dir: &Path, mode: ActiveNetworkMode, vault: &mut VaultState) {
    let scoped = vault_ledger_path(app_dir, mode);
    if let Ok(raw) = fs::read_to_string(&scoped) {
        xcr_sdk::apply_vault_ledger(vault, &raw);
    } else if mode == ActiveNetworkMode::PracticeTestnet
        && let Ok(raw) = fs::read_to_string(app_dir.join(xcr_sdk::VAULT_LEDGER_FILE))
    {
        // Legacy pre-4.0 PracticeTestnet ledger file fallback (never read into Mainnet).
        xcr_sdk::apply_vault_ledger(vault, &raw);
    }
}

fn apply_settings_text(cfg_txt: &str, st: &mut UiSnapshot) {
    let mut legacy_handle = None;
    for ln in cfg_txt.lines() {
        if let Some(v) = ln.strip_prefix("onboarding_done=") {
            st.onboarding_done = v == "1";
        } else if let Some(v) = ln.strip_prefix("earning=") {
            st.earning_enabled = v == "1";
        } else if let Some(v) = ln.strip_prefix("arm_mainnet=") {
            st.auto_mainnet_armed = v == "1";
        } else if let Some(v) = ln.strip_prefix("handle_practice=") {
            st.practice_claimed_handle = v.to_owned();
        } else if let Some(v) = ln.strip_prefix("handle_mainnet=") {
            st.mainnet_claimed_handle = v.to_owned();
        } else if let Some(v) = ln.strip_prefix("handle=") {
            legacy_handle = Some(v.to_owned());
        } else if let Some(v) = ln.strip_prefix("power_mode=") {
            st.cpu_power_mode = CpuPowerMode::from_code(v);
            st.active_threads = st.cpu_power_mode.thread_count();
        } else if let Some(v) = ln.strip_prefix("gpu_boost=") {
            st.gpu_boost_enabled = v != "0";
        } else if let Some(v) = ln.strip_prefix("dark_mode=") {
            st.dark_mode = v == "1";
        } else if let Some(v) = ln.strip_prefix("hide_figures=") {
            st.hide_figures = v == "1";
        } else if let Some(v) = ln.strip_prefix("auto_update=") {
            st.auto_update_enabled = v != "0";
        }
    }
    if st.practice_claimed_handle.is_empty()
        && let Some(h) = legacy_handle
    {
        st.practice_claimed_handle = h;
    }
    st.claimed_handle = match st.active_mode {
        ActiveNetworkMode::PracticeTestnet => st.practice_claimed_handle.clone(),
        ActiveNetworkMode::MainnetLiveOrStandby => st.mainnet_claimed_handle.clone(),
    };
}

fn format_settings_body(st: &UiSnapshot) -> String {
    format!(
        "onboarding_done={}\nearning={}\narm_mainnet={}\nhandle_practice={}\nhandle_mainnet={}\npower_mode={}\ngpu_boost={}\ndark_mode={}\nhide_figures={}\nauto_update={}\n",
        st.onboarding_done as u8,
        st.earning_enabled as u8,
        st.auto_mainnet_armed as u8,
        st.practice_claimed_handle,
        st.mainnet_claimed_handle,
        st.cpu_power_mode.as_code(),
        st.gpu_boost_enabled as u8,
        st.dark_mode as u8,
        st.hide_figures as u8,
        st.auto_update_enabled as u8
    )
}

fn write_settings_body(app_dir: &Path, body: &str) {
    let _ = fs::write(app_dir.join("settings.txt"), body);
}

fn run_background_update_cycle(app_dir: &Path, state: &SharedUiState, manual: bool) {
    let maybe_auto_dl = mutate_state(state, |st| {
        if matches!(st.update_status, AutoUpdateStatus::StagedReady { .. }) && !manual {
            return None;
        }
        st.update_status = AutoUpdateStatus::Checking;
        Some(st.auto_update_enabled)
    });
    let Some(auto_dl) = maybe_auto_dl else {
        return;
    };

    match fetch_verified_newer_manifest(app_dir) {
        Ok(Some(manifest)) => {
            if auto_dl || manual {
                let disp_ver = manifest.display_version();
                mutate_state(state, |st| {
                    st.update_status = AutoUpdateStatus::Downloading {
                        display_version: disp_ver.clone(),
                        required_by_epoch: manifest.required_by_epoch,
                    };
                });
                match download_and_verify_staged_binary(app_dir, &manifest) {
                    Ok(_) => {
                        mutate_state(state, |st| {
                            st.update_status = AutoUpdateStatus::StagedReady { manifest };
                            set_toast(
                                st,
                                format!(
                                    "✨ Verified update {disp_ver} downloaded! Click 'Update Ready' in top bar to restart."
                                ),
                                true,
                            );
                        });
                    }
                    Err(e) => {
                        mutate_state(state, |st| {
                            st.update_status = AutoUpdateStatus::Error(e.clone());
                            if manual {
                                set_toast(st, format!("Update check: {e}"), false);
                            }
                        });
                    }
                }
            } else {
                mutate_state(state, |st| {
                    st.update_status = AutoUpdateStatus::Available { manifest };
                });
            }
        }
        Ok(None) => {
            mutate_state(state, |st| {
                st.update_status = AutoUpdateStatus::UpToDate;
                if manual {
                    set_toast(
                        st,
                        "✔ Credits Desktop is up to date (signature verified).",
                        true,
                    );
                }
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                if manual {
                    st.update_status = AutoUpdateStatus::Error(e.clone());
                    set_toast(st, format!("Update check: {e}"), false);
                } else {
                    st.update_status = AutoUpdateStatus::UpToDate;
                }
            });
        }
    }
}

pub(crate) fn set_toast(st: &mut UiSnapshot, msg: impl Into<String>, ok: bool) {
    let s = msg.into();
    if ok {
        st.recent_events.push_front(s.clone());
        while st.recent_events.len() > 25 {
            st.recent_events.pop_back();
        }
    }
    st.toast = Some((s, ok, Instant::now()));
}

// ---------------------------------------------------------------------------------------------
// Tax records: the wallet's encrypted history, kept in step with its balance (xcr_sdk::PocketBook)
// ---------------------------------------------------------------------------------------------

static POCKET_BOOK: Mutex<Option<xcr_sdk::PocketBook>> = Mutex::new(None);

/// Records whether the wallet's seed is current, for code that runs while the wallet is locked.
const SEED_CHECK_FILE: &str = "seed_check.txt";
/// The replacement wallet, saved before any money moves to it.
const PENDING_MOVE_FILE: &str = "wallet-move-pending.dat";
/// The replacement wallet's seed while a move is in progress.
static PENDING_MOVE: Mutex<Option<ZeroizingSeed>> = Mutex::new(None);

/// Writes down whether `seed` (the wallet at `addr`) is current, and returns `true` if it was
/// made by an earlier build and can be guessed.
fn note_seed_check(app_dir: &Path, seed: &[u8; 32], addr: Address) -> bool {
    let current = xcr_sdk::is_current_seed(seed);
    let verdict = if current { "current" } else { "outdated" };
    let _ = fs::write(
        app_dir.join(SEED_CHECK_FILE),
        format!("{verdict} {}\n", Hash32(addr.0).to_hex()),
    );
    !current
}

/// `true` only if the wallet that owns `pk` has been checked and its seed is current. The mainnet
/// node can start while the wallet is locked, so it relies on this note.
fn seed_checked_current(app_dir: &Path, pk: &PublicKey) -> bool {
    fs::read_to_string(app_dir.join(SEED_CHECK_FILE))
        .is_ok_and(|s| s.trim() == format!("current {}", Hash32(pk.to_address().0).to_hex()))
}

/// Why the money can't be moved yet, if there's a reason.
pub fn wallet_move_blocker(snap: &UiSnapshot) -> Option<&'static str> {
    if !snap.total_in_vault().is_zero() {
        Some(
            "Withdraw everything from your Safety Vault first. Withdrawals take 24 hours; then come back here.",
        )
    } else {
        None
    }
}

/// One history per wallet and network, so practice coins never mix with real ones.
fn history_file(app_dir: &Path, addr: Address, mode: ActiveNetworkMode) -> PathBuf {
    let net = match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    };
    app_dir.join(format!("history-{}-{net}.dat", addr.short_hex()))
}

/// Runs `f` with the history book of this wallet on this network.
fn with_book<R>(
    app_dir: &Path,
    addr: Address,
    mode: ActiveNetworkMode,
    f: impl FnOnce(&mut xcr_sdk::PocketBook) -> R,
) -> R {
    let path = history_file(app_dir, addr, mode);
    let mut guard = POCKET_BOOK.lock().unwrap();
    if guard
        .as_ref()
        .is_none_or(|b| b.history_path() != path.as_path())
    {
        *guard = Some(xcr_sdk::PocketBook::open(path));
    }
    f(guard.as_mut().expect("just opened"))
}

/// Writes down something the wallet did, in the current wallet's history.
pub(crate) fn record_in_book(
    app_dir: &Path,
    state: &SharedUiState,
    seed: &[u8; 32],
    kind: &str,
    amount: Amount,
    reference: &str,
    memo: &str,
) {
    let snap = read_state(state);
    with_book(app_dir, snap.pocket_address, snap.active_mode, |b| {
        b.record(seed, kind, amount, reference, memo);
    });
}

/// The user's Downloads folder, if there is one.
fn downloads_dir() -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"))?;
    let d = PathBuf::from(home).join("Downloads");
    d.is_dir().then_some(d)
}

/// What every command handler may use.
#[derive(Clone, Copy)]
struct CommandCtx<'a> {
    app_dir: &'a Path,
    state: &'a SharedUiState,
    unlocked_seed: &'a Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &'a Arc<Mutex<Option<[u8; 32]>>>,
    t_port: &'a Arc<Mutex<Option<u16>>>,
    m_port: &'a Arc<Mutex<Option<u16>>>,
    wallet_file: &'a Path,
    pubkey_cache_file: &'a Path,
}

impl CommandCtx<'_> {
    /// Where this command's wallet requests go ([`wallet_route`]).
    fn wallet_rpc_endpoint(&self, mode: ActiveNetworkMode) -> SocketAddr {
        wallet_rpc_endpoint(mode, self.t_port, self.m_port)
    }
}

fn handle_command(
    cmd: UserCommand,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<[u8; 32]>>>,
    t_port: &Arc<Mutex<Option<u16>>>,
    m_port: &Arc<Mutex<Option<u16>>>,
) -> bool {
    let wallet_file = app_dir.join("wallet.dat");
    let pubkey_cache_file = app_dir.join("public_identity.hex");
    // While the duress PIN's decoy is open, wallet data goes to its throwaway folder.
    let real_app_dir = app_dir;
    let data_dir = crate::safety_tab::data_dir(app_dir);
    let app_dir = data_dir.as_path();

    let ctx = CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        bot_proxy_seed,
        t_port,
        m_port,
        wallet_file: &wallet_file,
        pubkey_cache_file: &pubkey_cache_file,
    };
    match cmd {
        cmd @ UserCommand::CreateOrSetupWallet { .. } => {
            if !handle_create_or_setup_wallet(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::UnlockWallet { .. } => {
            if !handle_unlock_wallet(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::LockWallet => {
            *unlocked_seed.lock().unwrap() = None;
            *bot_proxy_seed.lock().unwrap() = None;
            mutate_state(state, |st| {
                st.shamir = Default::default();
                st.legacy.executor_card = None;
                st.exchange.spread_bot.enabled = false;
                if crate::safety_tab::end_session(st) {
                    // The decoy closed: show the real wallet's locked screen and data again.
                    restore_real_wallet_view(real_app_dir, &pubkey_cache_file, st);
                }
                st.locked = true;
                set_toast(
                    st,
                    "Wallet locked (background earning continues safely!).",
                    true,
                );
            });
        }

        cmd @ UserCommand::CompleteOnboarding { .. } => {
            if !handle_complete_onboarding(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::SetEarningEnabled(..) => {
            if !handle_set_earning_enabled(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::SetDarkMode(dark) => {
            let settings_body = mutate_state(state, |st| {
                st.dark_mode = dark;
                format_settings_body(st)
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::SetHideFigures(hide) => {
            let settings_body = mutate_state(state, |st| {
                st.hide_figures = hide;
                format_settings_body(st)
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::SetCpuPowerMode(mode) => {
            let threads = mode.thread_count();
            set_ponc_miner_threads(threads);
            let settings_body = mutate_state(state, |st| {
                st.cpu_power_mode = mode;
                st.active_threads = threads;
                let body = format_settings_body(st);
                set_toast(
                    st,
                    format!(
                        "⚡ CPU Power set to {threads} thread(s) — rewards scale with compute!"
                    ),
                    true,
                );
                body
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::SetGpuBoostEnabled(enabled) => {
            set_gpu_zk_boost_enabled(enabled);
            let settings_body = mutate_state(state, |st| {
                st.gpu_boost_enabled = enabled;
                let body = format_settings_body(st);
                let msg = if enabled {
                    "🎮 GPU ZK Boost ON (0W idle until transactions flow)."
                } else {
                    "⏸ GPU ZK Boost paused (CPU-only earning active)."
                };
                set_toast(st, msg, true);
                body
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::SetAutoUpdateEnabled(enabled) => {
            let settings_body = mutate_state(state, |st| {
                st.auto_update_enabled = enabled;
                let body = format_settings_body(st);
                set_toast(
                    st,
                    if enabled {
                        "🔄 Automatic signed updates enabled."
                    } else {
                        "Manual update mode set."
                    },
                    true,
                );
                body
            });
            write_settings_body(app_dir, &settings_body);
        }

        UserCommand::CheckForUpdatesNow => {
            let dir_c = real_app_dir.to_path_buf();
            let state_c = Arc::clone(state);
            thread::spawn(move || {
                run_background_update_cycle(&dir_c, &state_c, true);
            });
        }

        UserCommand::ApplyUpdateAndRestart => {
            let maybe_manifest = match &read_state(state).update_status {
                AutoUpdateStatus::StagedReady { manifest } => Some(manifest.clone()),
                AutoUpdateStatus::Available { manifest } => Some(manifest.clone()),
                _ => None,
            };
            if let Some(manifest) = maybe_manifest {
                let app_dir = real_app_dir;
                let staged_file = app_dir.join("staged-xcr-desktop.exe");
                if !staged_file.exists()
                    && let Err(e) = download_and_verify_staged_binary(app_dir, &manifest)
                {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Update error: {e}"), false)
                    });
                    return true;
                }
                stop_node_if_running(t_port);
                stop_node_if_running(m_port);
                if let Err(e) = apply_staged_update_and_relaunch(app_dir, &manifest) {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Update error: {e}"), false)
                    });
                }
            }
        }

        UserCommand::AddNode(text) => {
            let mode = read_state(state).active_mode;
            let port = match mode {
                ActiveNetworkMode::PracticeTestnet => 9501,
                ActiveNetworkMode::MainnetLiveOrStandby => 9500,
            };
            let text = text.trim();
            let parsed = text.parse::<SocketAddr>().ok().or_else(|| {
                text.parse::<std::net::IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, port))
            });
            mutate_state(state, |st| match parsed {
                Some(addr) => {
                    wallet_route::add_node_by_hand(mode, addr);
                    set_toast(st, format!("Added {addr} to your nodes."), true);
                }
                None => set_toast(
                    st,
                    "That isn't a node address. Use an IP address, with :port if it isn't the usual one.",
                    false,
                ),
            });
        }

        UserCommand::SetActiveNetwork(mode) => {
            if mode == ActiveNetworkMode::MainnetLiveOrStandby && read_state(state).seed_outdated {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "Move to a new wallet before using mainnet: this wallet's key can be guessed.",
                        false,
                    );
                });
                return true;
            }
            switch_network(real_app_dir, state, unlocked_seed, bot_proxy_seed, mode);
            let snap = read_state(state);
            if mode == ActiveNetworkMode::MainnetLiveOrStandby
                && snap.onboarding_done
                && snap.earning_enabled
                && !snap.seed_outdated
                && let Some(mainnet_pk) = snap.mainnet_pubkey
            {
                ensure_node_running(real_app_dir, true, mainnet_pk, m_port);
            }
        }

        cmd @ UserCommand::SendSimplePayment { .. } => {
            if !handle_send_simple_payment(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ClaimHandle { .. } => {
            if !handle_claim_handle(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::CreateDrop { .. } => {
            if !handle_create_drop(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::RedeemGiftOrHeldPayment { .. } => {
            if !handle_redeem_gift_or_held_payment(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::Together(cmd) => together::handle(cmd, &ctx),

        UserCommand::Cancellable(cmd) => cancellable::handle(cmd, &ctx),

        cmd @ UserCommand::VaultDeposit { .. } => {
            if !handle_vault_deposit(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::VaultQueueWithdraw { .. } => {
            if !handle_vault_queue_withdraw(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::VaultEmergencyUndo { id } => {
            handle_vault_emergency_undo(id, &ctx);
        }

        cmd @ UserCommand::ExportTaxRecords { .. } => {
            if !handle_export_tax_records(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::SelectExchangeAsset(asset_id) => {
            mutate_state(state, |st| st.exchange.selected_asset = Some(asset_id));
        }

        UserCommand::RefreshExchangeNow => {
            let snap = read_state(state);
            let primary = ctx.wallet_rpc_endpoint(snap.active_mode);
            let fallback = fallback_rpc_endpoint(snap.active_mode);
            refresh_exchange_snapshot(snap.pocket_address, primary, fallback, state, None);
        }

        cmd @ UserCommand::ExecuteBestPriceSwap { .. } => {
            if !handle_execute_best_price_swap(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::PayConverting { .. } => trade_plans::handle_pay_converting(cmd, &ctx),
        cmd @ UserCommand::RunBundle { .. } => trade_plans::handle_run_bundle(cmd, &ctx),

        cmd @ UserCommand::PlaceLimitOrder { .. } => {
            if !handle_place_limit_order(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::CancelLimitOrder { .. } => {
            if !handle_cancel_limit_order(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ModifyPoolLiquidity { .. } => {
            if !handle_modify_pool_liquidity(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ConfigureSpreadBot { .. } => {
            if !handle_configure_spread_bot(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::LaunchAssetAndOptionalPool { .. } => {
            if !handle_launch_asset_and_optional_pool(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::PostCrossChainOffer { .. } => {
            if !handle_post_cross_chain_offer(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::LockCrossChainHtlc { .. } => {
            if !handle_lock_cross_chain_htlc(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::ClaimCrossChainHtlc {
            escrow_hex,
            preimage_hex,
        } => {
            let snap = read_state(state);
            let addr = snap.pocket_address;
            let mode = snap.active_mode;
            let ep = ctx.wallet_rpc_endpoint(mode);
            match cli_htlc_claim(escrow_hex.trim(), preimage_hex.trim(), ep) {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    mutate_state(state, |st| set_toast(st, format!("🔓 {message}"), true));
                    refresh_swaps_and_fiat_snapshot(
                        addr,
                        ep,
                        fallback_rpc_endpoint(mode),
                        state,
                        None,
                    );
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                    mutate_state(state, |st| set_toast(st, message, false));
                }
                Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
                _ => {}
            }
        }

        UserCommand::RefundCrossChainHtlc { escrow_id } => {
            let snap = read_state(state);
            let addr = snap.pocket_address;
            let mode = snap.active_mode;
            let ep = ctx.wallet_rpc_endpoint(mode);
            match refund_htlc(escrow_id, ep) {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    mutate_state(state, |st| set_toast(st, format!("↩ {message}"), true));
                    refresh_swaps_and_fiat_snapshot(
                        addr,
                        ep,
                        fallback_rpc_endpoint(mode),
                        state,
                        None,
                    );
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                    mutate_state(state, |st| set_toast(st, message, false));
                }
                Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
                _ => {}
            }
        }

        UserCommand::ProbeBitcoinP2wshAddress { address } => {
            let state_c = Arc::clone(state);
            thread::spawn(move || {
                let msg = match probe_bitcoin_p2wsh_utxo(&address) {
                    Ok(s) => s,
                    Err(e) => e,
                };
                mutate_state(&state_c, |st| {
                    st.atomic_swaps.btc_address_probe_status = msg;
                });
            });
        }

        cmd @ UserCommand::PostP2pFiatOffer { .. } => {
            if !handle_post_p2p_fiat_offer(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::LockP2pFiatEscrow { .. } => {
            if !handle_lock_p2p_fiat_escrow(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ImportP2pFiatTicket { .. } => {
            if !handle_import_p2p_fiat_ticket(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::BuyerSignFiatSent { .. } => {
            if !handle_buyer_sign_fiat_sent(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::SellerReleaseFiatEscrow { .. } => {
            if !handle_seller_release_fiat_escrow(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::SendNativeCurrency { .. } => {
            if !handle_send_native_currency(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::PrepareWalletMove { .. } => {
            if !handle_prepare_wallet_move(cmd, &ctx) {
                return false;
            }
        }

        cmd @ UserCommand::ConfirmWalletMove => {
            if !handle_confirm_wallet_move(cmd, &ctx) {
                return false;
            }
        }

        UserCommand::DismissWalletMove => {
            mutate_state(state, |st| st.wallet_move = WalletMove::Idle);
        }

        UserCommand::Ownership(c) => {
            ownership::handle(c, &ctx);
        }

        UserCommand::ShutdownAll => {
            stop_node_if_running(t_port);
            stop_node_if_running(m_port);
            return false;
        }

        UserCommand::Payments(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::payments_tab::handle(action, app_dir, state, unlocked_seed, node);
        }
        UserCommand::Family(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::family_tab::handle(action, app_dir, state, unlocked_seed, node);
        }
        UserCommand::Guardian(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::family_tab::handle_guardian(action, app_dir, state, unlocked_seed, node);
        }

        UserCommand::Offline(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::offline_tab::handle(action, app_dir, state, unlocked_seed, node);
        }
        UserCommand::Safety(cmd) => {
            let mode = read_state(state).active_mode;
            let primary = ctx.wallet_rpc_endpoint(mode);
            let fallback = fallback_rpc_endpoint(mode);
            crate::safety_tab::handle(
                cmd,
                real_app_dir,
                &wallet_file,
                state,
                unlocked_seed,
                primary,
                fallback,
            );
        }
        UserCommand::Merchant(action) => {
            let node = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
            crate::merchant_tab::handle(action, app_dir, state, unlocked_seed, node);
        }
    }
    true
}

fn handle_create_or_setup_wallet(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        wallet_file,
        pubkey_cache_file,
        ..
    } = *ctx;
    let UserCommand::CreateOrSetupWallet {
        password,
        recovery_words,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let seed_bytes = if let Some(words) = recovery_words.filter(|w| !w.trim().is_empty()) {
            match decode_mnemonic_24(&words) {
                Ok(s) => s,
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Recovery error: {e}"), false)
                    });
                    return true;
                }
            }
        } else {
            xcr_sdk::new_master_seed()
        };

        let encrypted = if let Some(pw) = password.filter(|p| !p.is_empty()) {
            // Independent random salt: the salt is stored in clear, so it must never be seed bytes.
            // Two slots, the other one random, like every wallet file (`xcr_sdk::duress`).
            match xcr_sdk::seal_paired_wallet(&seed_bytes, &pw) {
                Ok(bytes) => {
                    let _ = fs::write(wallet_file, bytes);
                    true
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Encryption failed: {e}"), false);
                    });
                    return true;
                }
            }
        } else {
            let mut plain = Vec::with_capacity(40);
            plain.extend_from_slice(&PLAIN_WALLET_MAGIC);
            plain.extend_from_slice(&seed_bytes);
            let _ = fs::write(wallet_file, plain);
            false
        };

        let mode = read_state(state).active_mode;
        let derived = derive_identity_from_seed(&seed_bytes, mode);
        let _ = fs::write(pubkey_cache_file, &derived.pubkey_cache_hex);
        let outdated = note_seed_check(app_dir, &seed_bytes, derived.mainnet_pubkey.to_address());
        let keys = derived.keys_seed;
        *unlocked_seed.lock().unwrap() = Some(UnlockedSeed::new(
            ZeroizingSeed::new(seed_bytes),
            mode.network(),
        ));
        mutate_state(state, |st| {
            st.seed_outdated = outdated;
            st.initialized = true;
            st.encrypted_on_disk = encrypted;
            apply_derived_identity(st, derived);
            crate::safety_tab::begin_session(app_dir, st, &keys, xcr_sdk::SlotRole::Alone);
            set_toast(
                st,
                "Wallet created! Save your 24 recovery words safely.",
                true,
            );
        });
    }
    true
}

fn handle_unlock_wallet(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        m_port,
        wallet_file,
        pubkey_cache_file,
        ..
    } = *ctx;
    let UserCommand::UnlockWallet { password } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        if !wallet_file.exists() {
            return true;
        }
        // Opens whichever wallet the password opens; an older one-slot file becomes two-slot.
        match xcr_cli::duress_pin::unlock_and_pair(wallet_file, &password) {
            Ok(opened) => {
                let (seed, role) = (opened.seed, opened.role);
                let mode = read_state(state).active_mode;
                let derived = derive_identity_from_seed(seed.as_bytes(), mode);
                let pk = derived.mainnet_pubkey;
                let outdated = if role.is_decoy() {
                    // The decoy leaves the real wallet's cached identity and notes alone.
                    !xcr_sdk::is_current_seed(seed.as_bytes())
                } else {
                    let _ = fs::write(pubkey_cache_file, &derived.pubkey_cache_hex);
                    note_seed_check(app_dir, seed.as_bytes(), pk.to_address())
                };
                let keys = derived.keys_seed;
                *unlocked_seed.lock().unwrap() = Some(UnlockedSeed::new(seed, mode.network()));
                mutate_state(state, |st| {
                    if role.is_decoy() {
                        clear_wallet_view(st);
                    }
                    apply_derived_identity(st, derived);
                    st.seed_outdated = outdated;
                    crate::safety_tab::begin_session(app_dir, st, &keys, role);
                    set_toast(st, "Wallet unlocked.", true);
                });
                let snap = read_state(state);
                if !role.is_decoy()
                    && !outdated
                    && snap.onboarding_done
                    && snap.earning_enabled
                    && (snap.auto_mainnet_armed
                        || snap.active_mode == ActiveNetworkMode::MainnetLiveOrStandby)
                {
                    ensure_node_running(app_dir, true, pk, m_port);
                }
            }
            Err(e) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Incorrect password: {e}"), false);
                });
            }
        }
    }
    true
}

fn handle_complete_onboarding(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        t_port,
        m_port,
        ..
    } = *ctx;
    let UserCommand::CompleteOnboarding {
        enable_earning,
        arm_mainnet,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let (pk_opt, settings_body) = mutate_state(state, |st| {
            st.onboarding_done = true;
            st.earning_enabled = enable_earning;
            st.auto_mainnet_armed = arm_mainnet;
            (
                st.practice_pubkey.zip(st.mainnet_pubkey),
                format_settings_body(st),
            )
        });
        write_settings_body(app_dir, &settings_body);
        if let Some((practice, mainnet)) = pk_opt {
            // Register Pocket on Testnet so new users immediately get starter practice coins!
            let addr = practice.to_address();
            let _ = rpc_call(
                ctx.wallet_rpc_endpoint(ActiveNetworkMode::PracticeTestnet),
                &NodeRpcRequest::RegisterPocket {
                    address: addr,
                    public_key: practice,
                    grant_from_miner: Amount::from_credits(25).unwrap(),
                    daily_limit: Amount::from_credits(250).unwrap(),
                },
                Duration::from_secs(3),
            );
            if enable_earning {
                ensure_node_running(app_dir, false, practice, t_port);
                if arm_mainnet {
                    ensure_node_running(app_dir, true, mainnet, m_port);
                }
            }
        }
        mutate_state(state, |st| {
            set_toast(
                st,
                "Welcome to Credits! Connected to global mesh & earning automatically.",
                true,
            );
        });
    }
    true
}

fn handle_set_earning_enabled(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        t_port,
        m_port,
        ..
    } = *ctx;
    let UserCommand::SetEarningEnabled(enabled) = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let (pk_opt, run_main, settings_body) = mutate_state(state, |st| {
            st.earning_enabled = enabled;
            (
                st.practice_pubkey.zip(st.mainnet_pubkey),
                st.auto_mainnet_armed || st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby,
                format_settings_body(st),
            )
        });
        write_settings_body(app_dir, &settings_body);
        if enabled {
            if let Some((practice, mainnet)) = pk_opt {
                ensure_node_running(app_dir, false, practice, t_port);
                if run_main {
                    ensure_node_running(app_dir, true, mainnet, m_port);
                }
            }
            mutate_state(state, |st| {
                set_toast(st, "Automatic background earning resumed.", true);
            });
        } else {
            stop_node_if_running(t_port);
            stop_node_if_running(m_port);
            mutate_state(state, |st| {
                set_toast(st, "Background earning paused.", true);
            });
        }
    }
    true
}

fn handle_send_simple_payment(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::SendSimplePayment {
        to,
        amount_str,
        memo,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| {
                set_toast(st, "Unlock your wallet first to send.", false);
            });
            return true;
        };
        // Parse strictly before anything is signed: unrecognised text used to be hashed
        // into a stealth address nobody holds, silently burning the payment.
        let parsed = match parse_recipient(&to) {
            Ok(p) => p,
            Err(e) => {
                mutate_state(state, |st| set_toast(st, e.to_string(), false));
                return true;
            }
        };
        // A payment request's amount and note win, as they always did for private sends.
        let Some(amount) = parsed
            .amount
            .or_else(|| parse_decimal_xcr(&amount_str))
            .filter(|a| !a.is_zero())
        else {
            mutate_state(state, |st| {
                set_toast(st, "Enter a valid amount (e.g. 5.00).", false);
            });
            return true;
        };
        let memo = if memo.trim().is_empty() {
            parsed.memo.unwrap_or_default()
        } else {
            memo.trim().to_owned()
        };
        let snap = read_state(state);
        if amount > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Exceeds Available Wallet Balance (funds in Safety Vault require a 24h withdrawal).",
                    false,
                );
            });
            return true;
        }
        let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let msg = match cli_send_to_recipient_with_seed(
            &seed,
            &parsed.recipient,
            amount,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            &memo,
            now_unix,
            ep,
        ) {
            Ok(SafeSendOutcome::FreeTransfer { message }) => Ok(format!(
                "✔ Sent {} FREE! ({message})",
                amount.format_display()
            )),
            Ok(SafeSendOutcome::Private { latency_ms }) => Ok(format!(
                "✔ Sent {} privately in {latency_ms} ms!",
                amount.format_display()
            )),
            Err(e) => Err(format!("Send failed: {e}")),
        };
        if msg.is_ok() {
            record_in_book(
                app_dir,
                state,
                &seed,
                xcr_sdk::KIND_SENT,
                amount,
                to.trim(),
                &memo,
            );
            crate::safety_tab::after_send(app_dir, state, &seed, to.trim(), amount);
            cancellable::remember_paid(app_dir, state, &seed, to.trim());
        }
        mutate_state(state, |st| match msg {
            Ok(m) => set_toast(st, m, true),
            Err(m) => set_toast(st, m, false),
        });
    }
    true
}

fn handle_claim_handle(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::ClaimHandle { handle } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let ep = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
        let res = cli_register_handle_with_seed(&seed, &handle, ep);
        match res {
            Ok((disp, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                let settings_body = mutate_state(state, |st| {
                    st.claimed_handle = disp.clone();
                    match st.active_mode {
                        ActiveNetworkMode::PracticeTestnet => {
                            st.practice_claimed_handle = disp.clone();
                        }
                        ActiveNetworkMode::MainnetLiveOrStandby => {
                            st.mainnet_claimed_handle = disp.clone();
                        }
                    }
                    let body = format_settings_body(st);
                    set_toast(st, format!("✔ Username {disp} is now yours!"), true);
                    body
                });
                write_settings_body(app_dir, &settings_body);
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_create_drop(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::CreateDrop {
        each_amount_str,
        claims,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let Some(each) = parse_decimal_xcr(&each_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid gift amount.", false));
            return true;
        };
        let ep = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
        let os_ent = xcr_crypto::os_random_32();
        let sec = domain_hash("XCR.DESKTOP.GIFT.V1", &[&os_ent]).0;
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(86_400 * 7);
        let res = cli_drop_create_with_seed(&seed, each, claims.max(1), sec, exp, ep);
        match res {
            Ok((
                uri,
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                },
            )) => {
                record_in_book(
                    app_dir,
                    state,
                    &seed,
                    "voucher_out",
                    Amount::from_bits(each.bits().saturating_mul(u64::from(claims.max(1)))),
                    "Drop",
                    "",
                );
                mutate_state(state, |st| {
                    st.latest_drop = uri;
                    set_toast(st, format!("✔ Drop ready to share! ({message})"), true);
                });
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_redeem_gift_or_held_payment(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::RedeemGiftOrHeldPayment { code_or_id } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let ep = ctx.wallet_rpc_endpoint(read_state(state).active_mode);
        let clean = code_or_id.trim();
        let res = if clean.starts_with("xcrdrop1_") {
            cli_drop_claim_with_seed(&seed, clean, ep)
        } else {
            cli_held_payment_claim_with_seed(&seed, clean, ep)
        };
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                amount,
                message,
                ..
            }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!("✔ Claimed +{}! ({message})", amount.format_display()),
                        true,
                    );
                });
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

/// Syncs live on-chain `VaultState` and metadata-only owner `LegacyOwnerStatusWire` for `(owner, mode)`,
/// guarding against stale cross-network poll replies.
pub(crate) fn refresh_vault_and_legacy_from_node(
    app_dir: &Path,
    mode: ActiveNetworkMode,
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
    state: &SharedUiState,
) {
    if let Ok(info) = xcr_cli::vault_and_legacy_cli::fetch_vault_state(primary, &owner)
        .or_else(|_| xcr_cli::vault_and_legacy_cli::fetch_vault_state(fallback, &owner))
    {
        let synced_vault = crate::state::vault_state_from_wire(&info);
        let body = format_vault_state_body(&synced_vault);
        let accepted = mutate_state(state, |st| {
            if st.active_mode == mode && st.pocket_address == owner {
                st.vault = synced_vault;
                st.vault_onchain = true;
                true
            } else {
                false
            }
        });
        if accepted {
            write_vault_state_for_mode(app_dir, mode, &body);
        }
    }

    if let Ok(leg_st) = xcr_cli::vault_and_legacy_cli::fetch_legacy_owner_status(&owner, primary)
        .or_else(|_| xcr_cli::vault_and_legacy_cli::fetch_legacy_owner_status(&owner, fallback))
    {
        mutate_state(state, |st| {
            if st.active_mode == mode && st.pocket_address == owner {
                st.legacy.owner_status = Some(leg_st);
            }
        });
    }
}

/// Checks whether this device holds an active WOTS+ Guardian key for `seed` on `mode`, updating
/// `st.guardian` in place and returning `(PaymentsCtx, has_ready_wots_guardian)`.
pub(crate) fn probe_device_wots_guardian<'a>(
    app_dir: &'a Path,
    mode: ActiveNetworkMode,
    seed: [u8; 32],
    node: SocketAddr,
    state: &SharedUiState,
) -> (xcr_cli::payments::PaymentsCtx<'a>, bool) {
    let ctx = xcr_cli::payments::PaymentsCtx {
        seed: Some(seed),
        node,
        dir: app_dir,
        network: mode_net_tag(mode),
        now_unix: now_unix_secs(),
    };
    let mut g_view = read_state(state).guardian.clone();
    let _ = xcr_cli::guardian::run(
        xcr_cli::guardian::GuardianAction::Refresh,
        &ctx,
        &mut g_view,
    );
    let ready = matches!(
        g_view.status,
        xcr_cli::guardian::GuardianStatus::Ready { .. }
    );
    mutate_state(state, |st| {
        if st.active_mode == mode {
            st.guardian = g_view;
        }
    });
    (ctx, ready)
}

fn handle_vault_deposit(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::VaultDeposit { amount_str } = cmd else {
        unreachable!("dispatched by command")
    };
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return true;
    };
    let Some(amt) = parse_decimal_xcr(&amount_str).filter(|a| !a.is_zero()) else {
        mutate_state(state, |st| {
            set_toast(st, "Enter a valid amount (e.g. 10.00).", false);
        });
        return true;
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let snap = read_state(state);
    if amt.saturating_add(fee) > snap.available_wallet_balance() {
        mutate_state(state, |st| {
            set_toast(
                st,
                "Enter an amount up to your Available Wallet Balance (plus network fee).",
                false,
            );
        });
        return true;
    }
    let mode = snap.active_mode;
    let owner = snap.pocket_address;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);
    let res = xcr_cli::vault_and_legacy_cli::vault_deposit_with_seed(
        &seed,
        amt,
        xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        primary,
    )
    .or_else(|_| {
        xcr_cli::vault_and_legacy_cli::vault_deposit_with_seed(
            &seed,
            amt,
            xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            fee,
            fallback,
        )
    });
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        }) => {
            record_in_book(
                app_dir,
                state,
                &seed,
                xcr_sdk::KIND_MOVED_OUT,
                amt,
                &contract_id.to_hex(),
                "Safety Vault deposit",
            );
            refresh_vault_and_legacy_from_node(app_dir, mode, owner, primary, fallback, state);
            mutate_state(state, |st| {
                if st.active_mode == mode && st.vault_onchain {
                    st.balance = st
                        .balance
                        .checked_sub(amt.saturating_add(fee))
                        .unwrap_or(st.balance);
                }
                set_toast(
                    st,
                    format!(
                        "Moved {} into your 24-Hour Safety Vault ({message}).",
                        amt.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault deposit: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!("Unexpected Safety Vault reply: {other:?}"),
                    false,
                );
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault deposit failed: {e}"), false);
            });
        }
    }
    true
}

pub(crate) fn submit_vault_queue_withdraw(
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    destination_opt: Option<&str>,
    amount_str: &str,
    primary: SocketAddr,
    fallback: SocketAddr,
) {
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let Some(amt) = parse_decimal_xcr(amount_str).filter(|a| !a.is_zero()) else {
        mutate_state(state, |st| {
            set_toast(st, "Enter a valid withdrawal amount.", false);
        });
        return;
    };
    let snap = read_state(state);
    if amt > snap.vault.balance {
        mutate_state(state, |st| {
            set_toast(st, "Amount exceeds parked Safety Vault balance.", false);
        });
        return;
    }
    let mode = snap.active_mode;
    let owner = snap.pocket_address;
    let dest = match destination_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_dest) => match xcr_cli::cli_resolve_pocket_address(raw_dest, primary)
            .or_else(|_| xcr_cli::cli_resolve_pocket_address(raw_dest, fallback))
        {
            Ok(a) => a,
            Err(e) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Invalid withdrawal destination: {e}"), false);
                });
                return;
            }
        },
        None => owner,
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let res = xcr_cli::vault_and_legacy_cli::vault_queue_withdrawal_with_seed(
        &seed, dest, amt, fee, primary,
    )
    .or_else(|_| {
        xcr_cli::vault_and_legacy_cli::vault_queue_withdrawal_with_seed(
            &seed, dest, amt, fee, fallback,
        )
    });
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => {
            refresh_vault_and_legacy_from_node(app_dir, mode, owner, primary, fallback, state);
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "Queued Safety Vault withdrawal of {} ({message}).",
                        amt.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault withdrawal: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!("Unexpected Safety Vault reply: {other:?}"),
                    false,
                );
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault withdrawal failed: {e}"), false);
            });
        }
    }
}

fn handle_vault_queue_withdraw(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::VaultQueueWithdraw { amount_str } = cmd else {
        unreachable!("dispatched by command")
    };
    let mode = read_state(state).active_mode;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);
    submit_vault_queue_withdraw(
        app_dir,
        state,
        unlocked_seed,
        None,
        &amount_str,
        primary,
        fallback,
    );
    true
}

fn handle_vault_emergency_undo(id: u64, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let snap = read_state(state);
    let mode = snap.active_mode;
    let owner = snap.pocket_address;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);

    let (g_ctx, wots_ready) = probe_device_wots_guardian(app_dir, mode, seed, primary, state);
    let mut used_wots = false;
    let res = if wots_ready {
        match xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(
            &seed,
            id,
            Some(&g_ctx),
            primary,
        ) {
            Ok(resp @ NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                used_wots = true;
                Ok(resp)
            }
            _ => xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(
                &seed, id, None, primary,
            )
            .or_else(|_| {
                xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(
                    &seed, id, None, fallback,
                )
            }),
        }
    } else {
        xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(&seed, id, None, primary)
            .or_else(|_| {
                xcr_cli::vault_and_legacy_cli::vault_emergency_cancel_with_seed(
                    &seed, id, None, fallback,
                )
            })
    };

    if used_wots {
        let _ = probe_device_wots_guardian(app_dir, mode, seed, primary, state);
    }

    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            amount,
            message,
            ..
        }) => {
            refresh_vault_and_legacy_from_node(app_dir, mode, owner, primary, fallback, state);
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "Emergency cancel complete: restored {} to Safety Vault ({message}).",
                        amount.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Cancel error: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Unexpected cancel reply: {other:?}"), false);
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Emergency cancel failed: {e}"), false);
            });
        }
    }
}

fn handle_export_tax_records(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::ExportTaxRecords { year } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let snap = read_state(state);
        let entries = with_book(app_dir, snap.pocket_address, snap.active_mode, |b| {
            b.entries(&seed)
        });
        let csv = xcr_sdk::tax_csv(&entries, year);
        let rows = csv.lines().count().saturating_sub(1);
        let practice = if snap.active_mode == ActiveNetworkMode::PracticeTestnet {
            "practice-"
        } else {
            ""
        };
        let span = year.map_or_else(|| "all".to_string(), |y| y.to_string());
        let path = downloads_dir()
            .unwrap_or_else(|| app_dir.to_path_buf())
            .join(format!("credits-{practice}tax-{span}.csv"));
        match fs::write(&path, csv) {
            Ok(()) => mutate_state(state, |st| {
                st.last_tax_export = path.display().to_string();
                set_toast(
                    st,
                    format!(
                        "✔ Saved {rows} payment{} to {}",
                        if rows == 1 { "" } else { "s" },
                        path.display()
                    ),
                    true,
                );
            }),
            Err(e) => mutate_state(state, |st| {
                set_toast(st, format!("Couldn't save {}: {e}", path.display()), false);
            }),
        }
    }
    true
}

fn handle_execute_best_price_swap(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::ExecuteBestPriceSwap {
        asset_id,
        ticker,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let snap = read_state(state);
        if is_buy_asset {
            let need = Amount::from_bits(amount_in_bits_or_units.saturating_add(MIN_BASE_FEE_BITS));
            if need > snap.available_wallet_balance() {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "Exceeds Available Wallet Balance (Safety Vault funds are protected).",
                        false,
                    );
                });
                return true;
            }
        }
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let salt = random_salt16("XCR.DESKTOP.SWAP.V1");
        let res = cli_best_price_swap_with_seed(
            &seed,
            &asset_id.to_hex(),
            is_buy_asset,
            amount_in_bits_or_units,
            min_out_units_or_bits,
            salt,
            ep,
        );
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                mutate_state(state, |st| set_toast(st, format!("⚡ {message}"), true));
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Swap {ticker}: {message}"), false);
                });
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_place_limit_order(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::PlaceLimitOrder {
        asset_id,
        ticker,
        is_sell_asset,
        units,
        price_bits_per_unit,
        immediate_or_cancel,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        if units == 0 || price_bits_per_unit == 0 {
            mutate_state(state, |st| {
                set_toast(st, "Enter positive units and limit price.", false);
            });
            return true;
        }
        let snap = read_state(state);
        if !is_sell_asset {
            let need = Amount::from_bits(
                units
                    .saturating_mul(price_bits_per_unit)
                    .saturating_add(MIN_BASE_FEE_BITS),
            );
            if need > snap.available_wallet_balance() {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "Limit BUY exceeds Available Wallet Balance (Safety Vault funds are protected).",
                        false,
                    );
                });
                return true;
            }
        }
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let salt = random_salt16("XCR.DESKTOP.ORDER.V1");
        let res = cli_place_order_with_seed(
            &seed,
            &asset_id.to_hex(),
            is_sell_asset,
            units,
            price_bits_per_unit,
            immediate_or_cancel,
            salt,
            ep,
        );
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("📊 {ticker}: {message}"), true);
                });
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_cancel_limit_order(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::CancelLimitOrder { order_id } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let snap = read_state(state);
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = cli_cancel_order_with_seed(&seed, &order_id.to_hex(), ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                mutate_state(state, |st| set_toast(st, format!("✔ {message}"), true));
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_modify_pool_liquidity(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::ModifyPoolLiquidity {
        asset_id,
        ticker,
        is_remove,
        xcr_amount_str,
        units_or_lp_str,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let snap = read_state(state);
        let xcr_amt = if is_remove {
            Amount::ZERO
        } else {
            let Some(a) = parse_decimal_xcr(&xcr_amount_str) else {
                mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
                return true;
            };
            if a.saturating_add(Amount::from_bits(MIN_BASE_FEE_BITS))
                > snap.available_wallet_balance()
            {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "Exceeds Available Wallet Balance (Safety Vault funds are protected).",
                        false,
                    );
                });
                return true;
            }
            a
        };
        let Ok(units_or_lp) = units_or_lp_str.trim().parse::<u64>() else {
            mutate_state(state, |st| {
                set_toast(st, "Enter whole units/LP shares.", false);
            });
            return true;
        };
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let salt = random_salt16("XCR.DESKTOP.POOL_LP.V1");
        let res = cli_pool_liquidity_with_seed(
            &seed,
            is_remove,
            &asset_id.to_hex(),
            xcr_amt,
            units_or_lp,
            salt,
            ep,
        );
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("💧 {ticker}: {message}"), true);
                });
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_configure_spread_bot(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        bot_proxy_seed,
        ..
    } = *ctx;
    let UserCommand::ConfigureSpreadBot {
        enable,
        asset_id,
        half_spread_bps,
        units_per_side,
        max_xcr_str,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Unlock wallet once to bind or revoke your on-chain trade-only key.",
                    false,
                );
            });
            return true;
        };
        let max_budget =
            parse_decimal_xcr(&max_xcr_str).unwrap_or_else(|| Amount::from_credits(20).unwrap());
        let ep = ctx.wallet_rpc_endpoint(read_state(state).active_mode);

        match bind_or_revoke_trade_key(&seed, enable, ep) {
            Ok((
                proxy_pk,
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                },
            )) => {
                if enable {
                    let p_seed = derive_trade_key_seed(&seed);
                    *bot_proxy_seed.lock().unwrap() = Some(p_seed);
                    let short_proxy = proxy_pk.to_address().short_hex();
                    mutate_state(state, |st| {
                        st.exchange.spread_bot.enabled = true;
                        st.exchange.spread_bot.asset_id = Some(asset_id);
                        st.exchange.spread_bot.half_spread_bps = half_spread_bps.clamp(10, 2_000);
                        st.exchange.spread_bot.units_per_side = units_per_side.max(1);
                        st.exchange.spread_bot.max_xcr_budget = max_budget;
                        st.exchange.spread_bot.proxy_address_short = short_proxy;
                        st.exchange.spread_bot.last_status = format!(
                            "Active via {message} — quoting Bid & Ask around mid-price every ~12s."
                        );
                        set_toast(
                            st,
                            "🔄 Spread Bot started with a trade-only key that can never withdraw.",
                            true,
                        );
                    });
                } else {
                    *bot_proxy_seed.lock().unwrap() = None;
                    mutate_state(state, |st| {
                        st.exchange.spread_bot.enabled = false;
                        st.exchange.spread_bot.proxy_address_short.clear();
                        st.exchange.spread_bot.last_status =
                            String::from("Stopped — on-chain trade-only key revoked.");
                        set_toast(st, "⏹ Spread Bot stopped & trade-only key revoked.", true);
                    });
                }
                if enable {
                    run_spread_bot_tick(ep, state, bot_proxy_seed);
                }
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_launch_asset_and_optional_pool(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::LaunchAssetAndOptionalPool {
        ticker,
        total_supply,
        pool_xcr_str,
        pool_units,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let pool_xcr = parse_decimal_xcr(&pool_xcr_str).unwrap_or(Amount::ZERO);
        let snap = read_state(state);
        let need = pool_xcr.saturating_add(Amount::from_bits(MIN_BASE_FEE_BITS * 2));
        if need > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Initial pool XCR exceeds Available Wallet Balance (earn a few more practice XCR or enter 0).",
                    false,
                );
            });
            return true;
        }
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let mint_salt = random_salt16("XCR.DESKTOP.TOKEN_ISSUE.V1");
        let mint_res = cli_issue_token_with_seed(&seed, &ticker, total_supply, mint_salt, ep);
        match mint_res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: minted_asset_id,
                message,
                ..
            }) => {
                let mut final_msg = format!("🚀 Minted `{ticker}`! ({message})");
                if !pool_xcr.is_zero() && pool_units > 0 && pool_units <= total_supply {
                    let lp_salt = random_salt16("XCR.DESKTOP.INIT_POOL.V1");
                    if let Ok(NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        message: lp_msg,
                        ..
                    }) = cli_pool_liquidity_with_seed(
                        &seed,
                        false,
                        &minted_asset_id.to_hex(),
                        pool_xcr,
                        pool_units,
                        lp_salt,
                        ep,
                    ) {
                        final_msg = format!("🚀 `{ticker}` live with a liquidity pool! ({lp_msg})");
                    }
                }
                mutate_state(state, |st| {
                    st.exchange.selected_asset = Some(minted_asset_id);
                    set_toast(st, final_msg, true);
                });
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => {
                mutate_state(state, |st| set_toast(st, format!("{e}"), false));
            }
            _ => {}
        }
    }
    true
}

fn handle_post_cross_chain_offer(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::PostCrossChainOffer {
        counter_asset,
        counter_amount,
        xcr_amount_str,
        timelock_secs,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return true;
        };
        let mode = read_state(state).active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let (secret, res) = post_cross_chain_offer(
            app_dir,
            &seed,
            xcr_amt,
            &counter_asset,
            &counter_amount,
            timelock_secs,
            ep,
        );
        let addr = mutate_state(state, |st| {
            st.atomic_swaps.local_secrets.push(secret);
            st.pocket_address
        });
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!(
                            "🔗 Published Cross-Chain Swap Offer: {} <-> {counter_amount} {counter_asset}",
                            xcr_amt.format_display()
                        ),
                        true,
                    );
                });
                refresh_swaps_and_fiat_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(other) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Offer reply: {other:?}"), false);
                });
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
        }
    }
    true
}

fn handle_lock_cross_chain_htlc(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::LockCrossChainHtlc {
        recipient,
        xcr_amount_str,
        hashlock,
        timelock_secs,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return true;
        };
        let snap = read_state(state);
        if xcr_amt.saturating_add(Amount::from_bits(MIN_BASE_FEE_BITS))
            > snap.available_wallet_balance()
        {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "HTLC lock exceeds Available Wallet Balance (Safety Vault is protected).",
                    false,
                );
            });
            return true;
        }
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = lock_htlc(&seed, &recipient, xcr_amt, hashlock, timelock_secs, ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                mutate_state(state, |st| set_toast(st, format!("🔒 {message}"), true));
                refresh_swaps_and_fiat_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_post_p2p_fiat_offer(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::PostP2pFiatOffer {
        fiat_rail_code,
        fiat_amount_str,
        xcr_amount_str,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let Some(xcr_amt) = parse_decimal_xcr(&xcr_amount_str) else {
            mutate_state(state, |st| set_toast(st, "Invalid XCR amount.", false));
            return true;
        };
        let snap = read_state(state);
        let cap_xcr =
            Amount::from_credits(snap.p2p_fiat.max_trade_limit_xcr()).unwrap_or(Amount::ZERO);
        if xcr_amt > cap_xcr {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "Exceeds your current Zero-PII Reputation tier cap ({}). Complete a smaller P2P trade first to age your account!",
                        cap_xcr.format_display()
                    ),
                    false,
                );
            });
            return true;
        }
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let res = post_fiat_offer(&seed, xcr_amt, &fiat_rail_code, &fiat_amount_str, ep);
        match res {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!(
                            "🏦 Published P2P Fiat Offer: {} for {fiat_amount_str} ({fiat_rail_code})",
                            xcr_amt.format_display()
                        ),
                        true,
                    );
                });
                refresh_swaps_and_fiat_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(other) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Fiat offer: {other:?}"), false);
                });
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
        }
    }
    true
}

fn handle_lock_p2p_fiat_escrow(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::LockP2pFiatEscrow {
        buyer_pubkey_hex66,
        trade_xcr_str,
        bond_pct,
        fiat_label,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let Some(buyer_pk) = decode_pubkey_hex66(&buyer_pubkey_hex66) else {
            mutate_state(state, |st| {
                set_toast(st, "Enter a valid 66-hex Buyer PublicKey.", false);
            });
            return true;
        };
        let Some(trade_xcr) = parse_decimal_xcr(&trade_xcr_str) else {
            mutate_state(state, |st| {
                set_toast(st, "Invalid Trade XCR amount.", false)
            });
            return true;
        };
        let bond_xcr = seller_bond(trade_xcr, bond_pct);
        let total_need = fiat_lock_total(trade_xcr, bond_xcr);

        let snap = read_state(state);
        if total_need > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Trade + Security Bond exceeds Available Wallet Balance (Safety Vault is protected).",
                    false,
                );
            });
            return true;
        }
        let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
        match lock_fiat_escrow(&seed, buyer_pk, trade_xcr, bond_xcr, &fiat_label, ep) {
            Ok((
                escrow,
                NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                },
            )) => {
                let escrows_snapshot = mutate_state(state, |st| {
                    st.p2p_fiat.escrows.push(escrow);
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        format!(
                            "🔒 Locked 2-of-3 Fiat Escrow + Bond! Share `📋 Ticket` with Buyer ({message})"
                        ),
                        true,
                    );
                    copy
                });
                save_fiat_escrows(app_dir, &escrows_snapshot);
            }
            Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_import_p2p_fiat_ticket(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx { app_dir, state, .. } = *ctx;
    let UserCommand::ImportP2pFiatTicket { ticket } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(esc) = decode_fiat_escrow_ticket(&ticket) else {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Invalid `xcrfiat1_` escrow ticket or tampered 2-of-3 script hash.",
                    false,
                );
            });
            return true;
        };
        let maybe_escrows = mutate_state(state, |st| {
            if !st
                .p2p_fiat
                .escrows
                .iter()
                .any(|e| e.vault_id == esc.vault_id)
            {
                st.p2p_fiat.escrows.push(esc);
                let copy = st.p2p_fiat.escrows.clone();
                set_toast(
                    st,
                    "✔ Verified & imported 2-of-3 P2P Fiat Escrow ticket!",
                    true,
                );
                Some(copy)
            } else {
                None
            }
        });
        if let Some(escrows) = maybe_escrows {
            save_fiat_escrows(app_dir, &escrows);
        }
    }
    true
}

fn handle_buyer_sign_fiat_sent(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::BuyerSignFiatSent { vault_id } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let Some(esc) = read_state(state)
            .p2p_fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned()
        else {
            return true;
        };
        match buyer_sign_fiat_sent(&seed, &esc) {
            Ok(sig_hex) => {
                let maybe_escrows = mutate_state(state, |st| {
                    let slot = st
                        .p2p_fiat
                        .escrows
                        .iter_mut()
                        .find(|e| e.vault_id == vault_id)?;
                    slot.buyer_cosig_hex = sig_hex;
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        "💸 Signed Fiat-Sent Co-Signature! Click `📋 Copy Co-Sig` to send to Seller.",
                        true,
                    );
                    Some(copy)
                });
                if let Some(escrows) = maybe_escrows {
                    save_fiat_escrows(app_dir, &escrows);
                }
            }
            Err(e) => mutate_state(state, |st| set_toast(st, e, false)),
        }
    }
    true
}

fn handle_seller_release_fiat_escrow(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::SellerReleaseFiatEscrow {
        vault_id,
        buyer_cosig_hex,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        let snap = read_state(state);
        let Some(esc) = snap
            .p2p_fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned()
        else {
            return true;
        };
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        match seller_release_fiat_escrow(&seed, &esc, &buyer_cosig_hex, ep) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                let escrows_snapshot = mutate_state(state, |st| {
                    if let Some(slot) = st
                        .p2p_fiat
                        .escrows
                        .iter_mut()
                        .find(|e| e.vault_id == vault_id)
                    {
                        slot.settled = true;
                    }
                    let copy = st.p2p_fiat.escrows.clone();
                    set_toast(
                        st,
                        format!(
                            "✅ Released XCR to Buyer, reclaimed your Bond, & minted Zero-PII Reputation! ({message})"
                        ),
                        true,
                    );
                    copy
                });
                save_fiat_escrows(app_dir, &escrows_snapshot);
                refresh_swaps_and_fiat_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_send_native_currency(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let UserCommand::SendNativeCurrency {
        asset_id,
        ticker,
        recipient,
        units,
        fee_in_token,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    {
        let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
            return true;
        };
        if units == 0 || recipient.trim().is_empty() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Please enter a recipient and positive unit amount.",
                    false,
                );
            });
            return true;
        }
        let snap = read_state(state);
        if !fee_in_token && Amount::from_bits(MIN_BASE_FEE_BITS) > snap.available_wallet_balance() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    "Insufficient spendable XCR for fee — enable 'Pay network fee in token'.",
                    false,
                );
            });
            return true;
        }
        let addr = snap.pocket_address;
        let mode = snap.active_mode;
        let ep = ctx.wallet_rpc_endpoint(mode);
        let salt = random_salt16("XCR.DESKTOP.TOKEN_SEND.V1");
        let res = if fee_in_token {
            cli_token_fee_transfer_with_seed(
                &seed,
                &asset_id.to_hex(),
                recipient.trim(),
                units,
                1,
                salt,
                ep,
            )
        } else {
            cli_send_token_with_seed(&seed, &asset_id.to_hex(), recipient.trim(), units, salt, ep)
        };
        match res {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("✔ Sent {units} {ticker}! ({message})"), true);
                });
                refresh_exchange_snapshot(addr, ep, fallback_rpc_endpoint(mode), state, None);
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                mutate_state(state, |st| set_toast(st, message, false));
            }
            Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
            _ => {}
        }
    }
    true
}

fn handle_prepare_wallet_move(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        wallet_file,
        ..
    } = *ctx;
    let UserCommand::PrepareWalletMove { password } = cmd else {
        unreachable!("dispatched by command")
    };
    {
        // The master seed: it's what the wallet files hold.
        let Some(old) = unlocked_seed.lock().unwrap().as_ref().map(|z| *z.master()) else {
            mutate_state(state, |st| {
                set_toast(st, "Unlock your wallet first.", false)
            });
            return true;
        };
        let snap = read_state(state);
        if let Some(why) = wallet_move_blocker(&snap) {
            mutate_state(state, |st| set_toast(st, why, false));
            return true;
        }
        let pw = snap.encrypted_on_disk.then_some(password.as_str());
        // The new wallet is sealed with this wallet's password, so check it opens this wallet.
        let opens = fs::read(wallet_file)
            .ok()
            .and_then(|raw| open_wallet_bytes(&raw, pw).ok())
            .is_some_and(|s| *s.as_bytes() == old);
        if !opens {
            mutate_state(state, |st| {
                set_toast(st, "That password doesn't open this wallet.", false);
            });
            return true;
        }
        let pending_file = app_dir.join(PENDING_MOVE_FILE);
        // A wallet prepared earlier is reused: its words were shown, and money may already be
        // on its way to it.
        let reused = fs::read(&pending_file)
            .ok()
            .and_then(|raw| open_wallet_bytes(&raw, pw).ok())
            .map(|s| *s.as_bytes())
            .filter(|s| xcr_sdk::is_current_seed(s) && *s != old);
        let new_seed = if let Some(s) = reused {
            s
        } else {
            let s = xcr_sdk::new_master_seed();
            let bytes = match pw {
                Some(pw) => match xcr_sdk::seal_paired_wallet(&s, pw) {
                    Ok(b) => b.to_vec(),
                    Err(e) => {
                        mutate_state(state, |st| {
                            set_toast(st, format!("Couldn't encrypt the new wallet: {e}"), false);
                        });
                        return true;
                    }
                },
                None => [PLAIN_WALLET_MAGIC.as_slice(), s.as_slice()].concat(),
            };
            if let Err(e) = fs::write(&pending_file, bytes) {
                mutate_state(state, |st| {
                    set_toast(st, format!("Couldn't save the new wallet: {e}"), false);
                });
                return true;
            }
            s
        };
        let words = encode_mnemonic_24(&new_seed);
        let new_short = xcr_sdk::pocket_keypair(&xcr_sdk::network_seed(
            &new_seed,
            snap.active_mode.network(),
        ))
        .address()
        .short_hex();
        *PENDING_MOVE.lock().unwrap() = Some(ZeroizingSeed::new(new_seed));
        mutate_state(state, |st| {
            st.wallet_move = WalletMove::Ready { words, new_short };
        });
    }
    true
}

fn handle_confirm_wallet_move(cmd: UserCommand, ctx: &CommandCtx<'_>) -> bool {
    let CommandCtx {
        app_dir,
        state,
        unlocked_seed,
        t_port,
        m_port,
        wallet_file,
        pubkey_cache_file,
        ..
    } = *ctx;
    let UserCommand::ConfirmWalletMove = cmd else {
        unreachable!("dispatched by command")
    };
    {
        let Some(old) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        else {
            mutate_state(state, |st| {
                set_toast(st, "Unlock your wallet first.", false)
            });
            return true;
        };
        let pending = PENDING_MOVE.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        let snap = read_state(state);
        let (Some(new_seed), WalletMove::Ready { words, new_short }) =
            (pending, snap.wallet_move.clone())
        else {
            mutate_state(state, |st| st.wallet_move = WalletMove::Idle);
            return true;
        };
        if let Some(why) = wallet_move_blocker(&snap) {
            mutate_state(state, |st| set_toast(st, why, false));
            return true;
        }
        mutate_state(state, |st| st.wallet_move = WalletMove::Moving);
        let ep = ctx.wallet_rpc_endpoint(snap.active_mode);
        // Both wallets' keys on the network in use: `old` is already the unlocked wallet's.
        let moved = match cli_move_to_new_wallet_with_seeds(
            &old,
            &xcr_sdk::network_seed(&new_seed, snap.active_mode.network()),
            snap.available_wallet_balance(),
            ep,
        ) {
            Ok(m) => m,
            Err(e) => {
                mutate_state(state, |st| {
                    st.wallet_move = WalletMove::Ready { words, new_short };
                    set_toast(
                        st,
                        format!(
                            "Nothing was moved: {e}. Your new wallet is saved, so you can try again."
                        ),
                        false,
                    );
                });
                return true;
            }
        };
        if !moved.is_zero() {
            record_in_book(
                app_dir,
                state,
                &old,
                xcr_sdk::KIND_MOVED_OUT,
                moved,
                &new_short,
                xcr_sdk::MOVE_TO_NEW_WALLET_MEMO,
            );
        }
        // The old file is kept: anything left at the old address can still be recovered.
        let kept = app_dir.join(format!("wallet-earlier-build-{}.dat", snap.short_address));
        let pending_file = app_dir.join(PENDING_MOVE_FILE);
        let switched = fs::rename(wallet_file, &kept).and_then(|()| {
            fs::rename(&pending_file, wallet_file).inspect_err(|_| {
                let _ = fs::rename(&kept, wallet_file);
            })
        });
        if let Err(e) = switched {
            mutate_state(state, |st| {
                st.wallet_move = WalletMove::Ready { words, new_short };
                set_toast(
                    st,
                    format!(
                        "Your money was sent to the new wallet, but switching files failed ({e}). Try again, or restore the new wallet from its 24 words."
                    ),
                    false,
                );
            });
            return true;
        }
        *PENDING_MOVE.lock().unwrap() = None;
        let derived = derive_identity_from_seed(&new_seed, snap.active_mode);
        let _ = fs::write(pubkey_cache_file, &derived.pubkey_cache_hex);
        note_seed_check(app_dir, &new_seed, derived.mainnet_pubkey.to_address());
        let (new_practice, new_mainnet) = (derived.practice_pubkey, derived.mainnet_pubkey);
        let keys = derived.keys_seed;
        *unlocked_seed.lock().unwrap() = Some(UnlockedSeed::new(
            ZeroizingSeed::new(new_seed),
            snap.active_mode.network(),
        ));
        let (onboarded, earning, run_main) = mutate_state(state, |st| {
            apply_derived_identity(st, derived);
            st.seed_outdated = false;
            st.balance = Amount::ZERO;
            st.session_start_balance = None;
            st.balance_history.clear();
            st.wallet_move = WalletMove::Done { moved };
            crate::safety_tab::begin_session(app_dir, st, &keys, xcr_sdk::SlotRole::Alone);
            set_toast(st, "✔ You're now using your new wallet.", true);
            (
                st.onboarding_done,
                st.earning_enabled,
                st.auto_mainnet_armed || st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby,
            )
        });
        // Mine into the new wallet from now on.
        stop_node_if_running(t_port);
        stop_node_if_running(m_port);
        if onboarded && earning {
            thread::sleep(Duration::from_millis(1_500));
            ensure_node_running(app_dir, false, new_practice, t_port);
            if run_main {
                ensure_node_running(app_dir, true, new_mainnet, m_port);
            }
        }
    }
    true
}

fn refresh_exchange_snapshot(
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
    state: &SharedUiState,
    pool: Option<&mut PollerRpcPool>,
) {
    if let Some((assets, pools, orders, price_feeds)) =
        fetch_exchange_network_data_pooled(owner, primary, fallback, pool)
    {
        mutate_state(state, |st| {
            if st.exchange.selected_asset.is_none()
                && let Some(first) = assets.first()
            {
                st.exchange.selected_asset = Some(first.asset_id);
            }
            st.exchange.assets = assets;
            st.exchange.pools = pools;
            st.exchange.orders = orders;
            st.exchange.price_feeds = price_feeds;
            st.exchange.rebuild_derived_caches();
        });
    }
}

fn run_spread_bot_tick(
    node_addr: SocketAddr,
    state: &SharedUiState,
    bot_proxy_seed: &Arc<Mutex<Option<[u8; 32]>>>,
) {
    let Some(proxy_seed) = *bot_proxy_seed.lock().unwrap() else {
        return;
    };
    let snap = read_state(state);
    if !snap.exchange.spread_bot.enabled {
        return;
    }
    let Some(asset_id) = snap.exchange.spread_bot.asset_id else {
        return;
    };
    let mid_opt = snap.exchange.mid_price_bits(&asset_id);
    let owned_units = snap
        .exchange
        .assets
        .iter()
        .find(|a| a.asset_id == asset_id)
        .map(|a| a.owner_balance)
        .unwrap_or(0);
    let has_bid = snap.exchange.orders.iter().any(|o| {
        o.maker == snap.pocket_address
            && o.asset_id == asset_id
            && !o.is_sell_asset
            && o.remaining_units > 0
    });
    let has_ask = snap.exchange.orders.iter().any(|o| {
        o.maker == snap.pocket_address
            && o.asset_id == asset_id
            && o.is_sell_asset
            && o.remaining_units > 0
    });
    let owner = snap.pocket_address;
    let avail_xcr = snap.available_wallet_balance();
    let half_bps = snap.exchange.spread_bot.half_spread_bps;
    let units = snap.exchange.spread_bot.units_per_side;
    let max_budget = snap.exchange.spread_bot.max_xcr_budget;
    drop(snap);

    let Some(mid_bits) = mid_opt.filter(|&m| m > 100) else {
        return;
    };
    let bid_price =
        ((mid_bits as u128 * (10_000u128.saturating_sub(half_bps as u128))) / 10_000).max(1) as u64;
    let ask_price =
        (((mid_bits as u128 * (10_000u128 + half_bps as u128)) / 10_000) as u64).max(bid_price + 1);

    let mut placed_now = 0u64;
    if !has_bid {
        let cost = Amount::from_bits(
            units
                .saturating_mul(bid_price)
                .saturating_add(MIN_BASE_FEE_BITS),
        );
        if cost <= avail_xcr
            && cost <= max_budget
            && let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                submit_proxy_dex_quote(
                    &proxy_seed,
                    owner,
                    asset_id,
                    false,
                    units,
                    bid_price,
                    node_addr,
                )
        {
            placed_now += 1;
        }
    }

    if !has_ask
        && owned_units >= units
        && avail_xcr >= Amount::from_bits(MIN_BASE_FEE_BITS)
        && let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) = submit_proxy_dex_quote(
            &proxy_seed,
            owner,
            asset_id,
            true,
            units,
            ask_price,
            node_addr,
        )
    {
        placed_now += 1;
    }

    if placed_now > 0 {
        mutate_state(state, |st| {
            st.exchange.spread_bot.quotes_placed = st
                .exchange
                .spread_bot
                .quotes_placed
                .saturating_add(placed_now);
            st.exchange.spread_bot.last_status = format!(
                "Quoted live spread around ∀ {:.4} XCR (Bid ∀ {:.4} / Ask ∀ {:.4})",
                mid_bits as f64 / 1_000_000.0,
                bid_price as f64 / 1_000_000.0,
                ask_price as f64 / 1_000_000.0
            );
        });
    }
}

/// Checks whether `st.auto_mainnet_armed` should trigger the automatic `2027-01-01T00:00:00Z`
/// rollover (`now_unix >= MAINNET_GENESIS_UNLOCK_UNIX`). Disarms `st.auto_mainnet_armed = false`
/// immediately upon firing so the user can manually switch back to Testnet afterwards if desired.
pub(crate) fn evaluate_auto_mainnet_rollover(
    st: &mut UiSnapshot,
    now_unix: u64,
) -> (bool, Option<String>) {
    if st.auto_mainnet_armed && now_unix >= crate::state::MAINNET_GENESIS_UNLOCK_UNIX {
        st.auto_mainnet_armed = false;
        let should_switch =
            st.active_mode == ActiveNetworkMode::PracticeTestnet && !st.seed_outdated;
        (should_switch, Some(format_settings_body(st)))
    } else {
        (false, None)
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_network_and_wallet(
    tick: u64,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<[u8; 32]>>>,
    t_port: &Arc<Mutex<Option<u16>>>,
    m_port: &Arc<Mutex<Option<u16>>>,
    rpc_pool: &mut PollerRpcPool,
    sync_watch: &mut wallet_route::SyncWatch,
    scanned_non_mine: &mut HashSet<Address>,
    last_scan_scope: &mut Option<(Address, ActiveNetworkMode)>,
) {
    let real_app_dir = app_dir;
    // While the duress PIN's decoy is open, its history goes to its throwaway folder.
    let data_dir = crate::safety_tab::data_dir(app_dir);
    let app_dir = data_dir.as_path();
    let now_unix = now_unix_secs();
    let secs_to_mainnet =
        match VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None) {
            GenesisStandbyStatus::StandbyCountdown {
                seconds_remaining, ..
            } => seconds_remaining,
            _ => 0,
        };
    let hps = local_ponc_hashrate_hps();
    let weight = local_ponc_epoch_weight();
    let gpu_on = is_gpu_zk_boost_enabled();
    let gpu_eps = local_gpu_zk_evals_per_sec();
    let maybe_gpu_dev = gpu_zk_device_name();
    let now_ms = now_unix_ms();

    let (initialized, go_mainnet, maybe_settings_body, maybe_vault_info) = mutate_state(
        state,
        |st| {
            st.seconds_to_mainnet = secs_to_mainnet;
            st.hashrate_hps = hps;
            st.local_epoch_weight = weight;
            st.gpu_boost_enabled = gpu_on;
            st.gpu_evals_per_sec = gpu_eps;
            if let Some(dev_name) = maybe_gpu_dev
                && st.gpu_device_name != dev_name
            {
                st.gpu_device_name = dev_name;
            }
            // Only run local fallback vault timer when not yet synced with on-chain `GetVaultState`:
            let vault_info = if !st.vault_onchain {
                let matured = st.vault.release_matured(now_ms);
                if !matured.is_empty() {
                    let released = matured
                        .iter()
                        .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount));
                    set_toast(
                        st,
                        format!(
                            "✔ 24h Safety Vault withdrawal matured: {} moved to Available Wallet Balance.",
                            released.format_display()
                        ),
                        true,
                    );
                    Some((st.active_mode, format_vault_state_body(&st.vault)))
                } else {
                    None
                }
            } else {
                None
            };
            // Automatically switch to Mainnet whenever `2027-01-01T00:00:00Z` arrives if armed,
            // and immediately disarm so the user can manually switch back to Testnet afterwards!
            let (go_mainnet, settings_body) = evaluate_auto_mainnet_rollover(st, now_unix);
            (st.initialized, go_mainnet, settings_body, vault_info)
        },
    );
    if let Some((v_mode, body)) = maybe_vault_info {
        write_vault_state_for_mode(app_dir, v_mode, &body);
    }
    if let Some(settings_body) = maybe_settings_body {
        write_settings_body(app_dir, &settings_body);
    }
    if go_mainnet {
        // Mainnet's keys and address, not just its view ([`UnlockedSeed`]).
        switch_network(
            real_app_dir,
            state,
            unlocked_seed,
            bot_proxy_seed,
            ActiveNetworkMode::MainnetLiveOrStandby,
        );
        let snap = read_state(state);
        if snap.onboarding_done
            && snap.earning_enabled
            && !snap.seed_outdated
            && let Some(mainnet_pk) = snap.mainnet_pubkey
        {
            ensure_node_running(real_app_dir, true, mainnet_pk, m_port);
        }
    }
    let (active_mode, addr) = {
        let snap = read_state(state);
        (snap.active_mode, snap.pocket_address)
    };
    if !initialized {
        return;
    }

    if *last_scan_scope != Some((addr, active_mode)) {
        scanned_non_mine.clear();
        *last_scan_scope = Some((addr, active_mode));
    }

    // Decide first whether the own node has caught up, so this tick's wallet reads go to the
    // right place ([`wallet_route`]).
    let own_port = wallet_route::own_node_port(active_mode, t_port, m_port);
    let telem = sync_watch.check(active_mode, own_port, rpc_pool);
    let primary = wallet_rpc_endpoint(active_mode, t_port, m_port);
    let fallback = fallback_rpc_endpoint(active_mode);

    if let Some(NodeRpcResponse::NetworkTelemetry {
        epoch,
        circulating_supply,
        total_burned,
        connected_peers,
        active_miners,
        ..
    }) = telem
    {
        mutate_state(state, |st| {
            if epoch.0 != st.epoch {
                st.epoch = epoch.0;
                st.last_epoch_change = Instant::now();
            }
            st.circulating_supply = circulating_supply;
            st.total_burned = total_burned;
            st.connected_peers = connected_peers;
            st.active_miners = active_miners;
            st.node_online = true;
        });
    }

    let pocket_res = rpc_pool.call_prefer_primary(
        primary,
        fallback,
        &NodeRpcRequest::GetPocket { address: addr },
    );

    if let Ok(NodeRpcResponse::PocketInfo { found, balance, .. }) = pocket_res {
        // Keep the tax history in step with the balance (only while unlocked: it's encrypted
        // with the seed). Changes while locked are picked up at the next unlocked reading.
        if let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        {
            let seen = if found { balance } else { Amount::ZERO };
            if let Some((kind, amount)) =
                with_book(app_dir, addr, active_mode, |b| b.observe(&seed, seen))
            {
                crate::safety_tab::after_balance_change(state, kind, amount);
            }
        }
        mutate_state(state, |st| {
            let new_bal = if found { balance } else { Amount::ZERO };
            let start = *st.session_start_balance.get_or_insert(new_bal);
            if new_bal > st.balance && st.session_start_balance.is_some() && !st.balance.is_zero() {
                let delta = new_bal.checked_sub(st.balance).unwrap_or(Amount::ZERO);
                let ep_num = st.epoch;
                st.recent_events.push_front(format!(
                    "⚡ Earned / Received +{} (Epoch #{ep_num})",
                    delta.format_display(),
                ));
                while st.recent_events.len() > 25 {
                    st.recent_events.pop_back();
                }
            }
            st.balance = new_bal;
            st.session_earned = new_bal.checked_sub(start).unwrap_or(Amount::ZERO);
            let xcr_f64 = new_bal.bits() as f64 / 1_000_000.0;
            if st
                .balance_history
                .last()
                .is_none_or(|&last| (last - xcr_f64).abs() > 1e-7)
                || tick.is_multiple_of(4)
            {
                st.balance_history.push(xcr_f64);
                if st.balance_history.len() > 60 {
                    st.balance_history.remove(0);
                }
            }
        });
    }

    // Background zero-click Stealth incoming sweep every ~9 seconds when unlocked (in-memory + O(1) negative cache):
    if tick.is_multiple_of(6)
        && let Some(seed) = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes())
        && let Ok((_, matches)) =
            cli_scan_and_claim_stealth_v2_with_seed(&seed, primary, true, Some(scanned_non_mine))
    {
        for (_, amount, _, _, memo) in matches.iter().filter(|m| m.2) {
            with_book(app_dir, addr, active_mode, |b| {
                b.record(
                    &seed,
                    xcr_sdk::kind_for_private_payment(memo.as_deref()),
                    *amount,
                    "Private payment",
                    memo.as_deref().unwrap_or(""),
                );
            });
            let kind = xcr_sdk::kind_for_private_payment(memo.as_deref());
            crate::safety_tab::after_balance_change(state, kind, *amount);
        }
        let total_in = matches
            .iter()
            .filter(|(_, _, was_claimed, _, _)| *was_claimed)
            .fold(Amount::ZERO, |s, (_, a, _, _, _)| s.saturating_add(*a));
        if !total_in.is_zero() {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "✔ Auto-received private payment +{}",
                        total_in.format_display()
                    ),
                    true,
                );
            });
        }
    }

    // Refresh tokens, liquidity pools, open orders, and on-chain Safety Vault / Legacy status:
    if tick == 1 || tick.is_multiple_of(2) {
        refresh_exchange_snapshot(addr, primary, fallback, state, Some(rpc_pool));
        let seed = unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes());
        cancellable::poll(app_dir, state, seed, primary);
        if seed.is_some() && read_state(state).node_online {
            refresh_vault_and_legacy_from_node(
                app_dir,
                active_mode,
                addr,
                primary,
                fallback,
                state,
            );
        }
    }

    // Refresh Cross-Chain Atomic Swaps, auto-claim matching HTLCs, & refresh P2P Fiat Reputation every ~6s:
    if tick == 1 || tick.is_multiple_of(4) {
        refresh_swaps_and_fiat_snapshot(addr, primary, fallback, state, Some(rpc_pool));
    }

    // Run non-withdrawal `TradeOnly` Spread Bot cycle every ~12 seconds if armed:
    if tick.is_multiple_of(8) {
        run_spread_bot_tick(primary, state, bot_proxy_seed);
    }
}

fn refresh_swaps_and_fiat_snapshot(
    owner: Address,
    primary: SocketAddr,
    fallback: SocketAddr,
    state: &SharedUiState,
    mut pool: Option<&mut PollerRpcPool>,
) {
    let board = SwapBoard::fetch(owner, &mut |req| {
        rpc_call_prefer_primary_pooled(pool.as_deref_mut(), primary, fallback, req)
    });

    // Claim any incoming HTLC that one of our saved secrets unlocks.
    if let Some(htlcs) = &board.htlcs {
        let secrets = read_state(state).atomic_swaps.local_secrets.clone();
        for (h, preimage) in claimable_htlcs(htlcs, &owner, &secrets) {
            if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                claim_htlc(h.escrow_id, preimage, primary)
            {
                let amt = h.amount;
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        format!("🔓 Claimed an incoming swap: +{}", amt.format_display()),
                        true,
                    );
                });
            }
        }
    }

    if !board.is_empty() {
        mutate_state(state, |st| {
            let st = &mut *st;
            board.apply(&mut st.atomic_swaps, &mut st.p2p_fiat);
        });
    }
}

pub fn format_countdown(secs: u64) -> String {
    if secs == 0 {
        return format!("LIVE ({MAINNET_GENESIS_ISO8601})");
    }
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3_600;
    let m = (secs % 3_600) / 60;
    let s = secs % 60;
    format!("{d}d {h:02}h {m:02}m {s:02}s")
}

/// Formats remaining time until `unlock_at_ms` for pending 24-hour Safety Vault withdrawals.
pub fn format_vault_remaining(unlock_at_ms: u64) -> String {
    let rem_secs = unlock_at_ms.saturating_sub(now_unix_ms()) / 1_000;
    if rem_secs == 0 {
        return String::from("Releasing now...");
    }
    let h = rem_secs / 3_600;
    let m = (rem_secs % 3_600) / 60;
    let s = rem_secs % 60;
    format!("{h}h {m:02}m {s:02}s left")
}

/// Computes the 0.0..=1.0 completion fraction of a 24-hour (`86_400_000 ms`) Safety Vault timer.
pub fn vault_unlock_progress(unlock_at_ms: u64) -> f32 {
    const WINDOW_MS: f64 = 86_400_000.0;
    let rem_ms = unlock_at_ms.saturating_sub(now_unix_ms()) as f64;
    ((WINDOW_MS - rem_ms) / WINDOW_MS).clamp(0.01, 1.0) as f32
}

/// Masks `∀ <digits> XCR` substrings inside activity log lines when `hide_figures` is enabled.
pub fn mask_figures_in_line(line: &str, hide_figures: bool) -> String {
    if !hide_figures {
        return line.to_owned();
    }
    // Amounts are written as `1,284.52 XCR` (and older lines as `∀ 1284.520000 XCR`): mask the
    // number in front of every " XCR", plus a `∀ ` prefix if there is one.
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(idx) = rest.find(" XCR") {
        let head = &rest[..idx];
        let digits = head
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_digit() || *c == ',' || *c == '.')
            .last()
            .map_or(idx, |(i, _)| i);
        if digits == idx {
            // " XCR" with no number in front (e.g. "your XCR"): leave it.
            out.push_str(&rest[..idx + " XCR".len()]);
        } else {
            let before = head[..digits].strip_suffix("∀ ").unwrap_or(&head[..digits]);
            out.push_str(before);
            out.push_str("•••• XCR");
        }
        rest = &rest[idx + " XCR".len()..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod mask_tests {
    use std::sync::{Arc, Mutex};

    use xcr_net::LegacyOwnerStatusWire;
    use xcr_sdk::{UnlockedSeed, ZeroizingSeed};
    use xcr_types::{Address, Amount, Hash32, VaultState};

    use super::{
        ActiveNetworkMode, UiSnapshot, evaluate_auto_mainnet_rollover, mask_figures_in_line,
        read_state, switch_network,
    };
    use crate::state::MAINNET_GENESIS_UNLOCK_UNIX;

    #[test]
    fn hides_every_amount_and_nothing_else() {
        assert_eq!(
            mask_figures_in_line("✔ Sent 1,284.52 XCR to @maya, fee 0.00001 XCR", true),
            "✔ Sent •••• XCR to @maya, fee •••• XCR"
        );
        assert_eq!(
            mask_figures_in_line("Earned +∀ 12.500000 XCR (Epoch #4)", true),
            "Earned +•••• XCR (Epoch #4)"
        );
        assert_eq!(
            mask_figures_in_line("Buy XCR with your XCR", true),
            "Buy XCR with your XCR"
        );
        assert_eq!(
            mask_figures_in_line("Sent 5.00 XCR", false),
            "Sent 5.00 XCR"
        );
    }

    #[test]
    fn auto_mainnet_rollover_switches_across_midnight_and_disarms_for_manual_return() {
        let mut st = UiSnapshot {
            initialized: true,
            onboarding_done: true,
            auto_mainnet_armed: true,
            active_mode: ActiveNetworkMode::PracticeTestnet,
            ..UiSnapshot::default()
        };

        // 1 second before 2027-01-01T00:00:00Z: stays armed on PracticeTestnet.
        let (go, saved) = evaluate_auto_mainnet_rollover(&mut st, MAINNET_GENESIS_UNLOCK_UNIX - 1);
        assert!(!go);
        assert!(saved.is_none());
        assert!(st.auto_mainnet_armed);

        // At/after 2027-01-01T00:00:00Z (any tick, even when left running overnight):
        // triggers Mainnet switch AND immediately sets auto_mainnet_armed = false!
        let (go, saved) = evaluate_auto_mainnet_rollover(&mut st, MAINNET_GENESIS_UNLOCK_UNIX + 42);
        assert!(go);
        assert!(!st.auto_mainnet_armed);
        assert!(saved.unwrap().contains("arm_mainnet=0"));

        // User manually switches back to PracticeTestnet afterwards -> never forced back!
        st.active_mode = ActiveNetworkMode::PracticeTestnet;
        let (go_again, _) =
            evaluate_auto_mainnet_rollover(&mut st, MAINNET_GENESIS_UNLOCK_UNIX + 1_000);
        assert!(!go_again);
    }

    #[test]
    fn switch_network_isolates_vault_legacy_handle_and_spread_bot() {
        let tmp = std::env::temp_dir().join(format!("xcr-desk-netiso-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::create_dir_all(&tmp);

        let master = [0x5A; 32];
        let unlocked = Arc::new(Mutex::new(Some(UnlockedSeed::new(
            ZeroizingSeed::new(master),
            ActiveNetworkMode::PracticeTestnet.network(),
        ))));
        let bot_seed = Arc::new(Mutex::new(Some([0xAA; 32])));

        let mut init = UiSnapshot {
            initialized: true,
            active_mode: ActiveNetworkMode::PracticeTestnet,
            claimed_handle: String::from("@testnet.xcr"),
            practice_claimed_handle: String::from("@testnet.xcr"),
            mainnet_claimed_handle: String::new(),
            balance: Amount::from_credits(500).unwrap(),
            vault: VaultState::new(
                Amount::from_credits(200).unwrap(),
                86_400_000,
                1,
                Hash32::ZERO,
            ),
            vault_onchain: true,
            ..UiSnapshot::default()
        };
        init.exchange.spread_bot.enabled = true;
        init.exchange.spread_bot.proxy_address_short = String::from("xcr1_testbot");
        init.legacy.owner_status = Some(LegacyOwnerStatusWire {
            owner: Address::from_bytes([1; 32]),
            has_policy: true,
            recipient_count: 3,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            last_active_epoch: 100,
            claim_started_epoch: Some(600_000),
            finalized_epoch: None,
            active_epoch: 600_010,
        });

        let state = Arc::new(Mutex::new(Arc::new(init)));
        switch_network(
            &tmp,
            &state,
            &unlocked,
            &bot_seed,
            ActiveNetworkMode::MainnetLiveOrStandby,
        );

        let after_main = read_state(&state);
        assert_eq!(
            after_main.active_mode,
            ActiveNetworkMode::MainnetLiveOrStandby
        );
        assert!(after_main.claimed_handle.is_empty());
        assert_eq!(after_main.vault.balance, Amount::ZERO);
        assert!(!after_main.vault_onchain);
        assert!(after_main.legacy.owner_status.is_none());
        assert!(!after_main.exchange.spread_bot.enabled);
        assert!(
            after_main
                .exchange
                .spread_bot
                .proxy_address_short
                .is_empty()
        );
        assert!(bot_seed.lock().unwrap().is_none());
        let mainnet_addr = after_main.pocket_address;

        // Switching back to PracticeTestnet restores Practice handle and derives distinct Testnet address:
        switch_network(
            &tmp,
            &state,
            &unlocked,
            &bot_seed,
            ActiveNetworkMode::PracticeTestnet,
        );
        let after_test = read_state(&state);
        assert_eq!(after_test.active_mode, ActiveNetworkMode::PracticeTestnet);
        assert_eq!(after_test.claimed_handle, "@testnet.xcr");
        assert_ne!(after_test.pocket_address, mainnet_addr);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
