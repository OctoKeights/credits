//! Background controller: owns the seed, runs commands, and polls the network.
//!
//! The UI thread never blocks. It reads an `Arc<Snapshot>` and sends [`Command`]s. Two worker
//! threads do the rest:
//!
//! - the **command thread** signs and submits transactions one at a time;
//! - the **poller** refreshes balance and market data, and sweeps incoming private payments.
//!   It sleeps while the app is in the background, so a backgrounded wallet uses no data.

use std::collections::HashSet;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_cli::swaps::{
    LocalFiatEscrow, SwapBoard, buyer_sign_fiat_sent, claim_htlc, claimable_htlcs,
    decode_fiat_escrow_ticket, decode_pubkey_hex66, fiat_lock_total, load_fiat_escrows,
    load_swap_secrets, lock_fiat_escrow, lock_htlc, my_trade_pubkey_hex, post_cross_chain_offer,
    post_fiat_offer, refund_htlc, save_fiat_escrows, seller_bond, seller_release_fiat_escrow,
};
use xcr_cli::{
    SafeSendError, SafeSendOutcome, cli_best_price_swap_with_seed, cli_cancel_order_with_seed,
    cli_move_to_new_wallet_with_seeds, cli_place_order_with_seed, cli_pool_liquidity_with_seed,
    cli_register_handle_with_seed, cli_scan_and_claim_stealth_v2_with_seed,
    cli_send_to_recipient_with_seed, cli_send_token_with_seed, cli_token_fee_transfer_with_seed,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    UnlockedSeed, ZeroizingSeed, decode_mnemonic_24, encode_mnemonic_24, is_encrypted_wallet_bytes,
    open_wallet_bytes, random_salt16,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use super::market::fetch_market;
use super::net::{Network, Nodes, RpcPool};
use super::secure::{
    BIOMETRIC_SEED, DEVICE_KEY, Protection, SecureError, SecureStore, device_key, wallet_passphrase,
};
use super::state::{Activity, Appearance, Snapshot, WalletMove};
use super::storage::{
    Paths, Settings, load_network_handle, load_vault_for_network, save_network_handle,
    save_vault_for_network, write_atomic,
};
use super::{AUTO_LOCK_AFTER_SECS, MIN_PASSCODE_LEN};

/// Deeds, endorsements and the deposit filter.
mod family;
mod mining;
mod ownership;
use xcr_sdk::{PocketBook, Recipient};

// Converting payments and bundles: their command handlers (`controller/trade_plans.rs`).
/// Cancellable sends: the cancel window on the send review, and pending payments both ways.
pub mod cancellable;
/// Paying with no internet and sending with poor internet (`xcr_cli::offline`).
mod offline;
/// Alerts, contacts, envelopes and the duress PIN (the Safeguards screen).
pub mod safety;
/// Held payments, group pledges, burn receipts and polls (the Together screen).
pub mod together;
// Receipts, refunds and reserves checks (`controller/merchant.rs`).
mod merchant;
mod trade_plans;

/// Everything the UI can ask the wallet to do. Amounts are parsed and range-checked by the UI;
/// the controller re-checks balances before signing.
#[derive(Debug)]
pub enum Command {
    CreateWallet {
        passcode: String,
        recovery_words: Option<String>,
    },
    Unlock {
        passcode: String,
    },
    /// Shows the system Face ID / fingerprint prompt and unlocks on success.
    UnlockWithBiometric,
    /// Checks the passcode, then keeps a copy of the seed behind biometrics.
    EnableBiometric {
        passcode: String,
    },
    DisableBiometric,
    Lock,
    ConfirmBackup,
    /// Makes (or reloads) the wallet that replaces one an earlier build made guessable, and
    /// shows its words. `passcode` must open the current wallet.
    PrepareWalletMove {
        passcode: String,
    },
    /// Moves the money to the prepared wallet and switches to it.
    ConfirmWalletMove,
    DismissWalletMove,
    /// Deeds, endorsements and the deposit filter (`xcr_cli::ownership_panel`).
    Ownership(xcr_cli::ownership_panel::OwnershipCommand),
    SetAppearance(Appearance),
    /// Phone mining choices: on or off, network, battery and temperature limits, intensity.
    SetMiningPrefs(crate::core::mining::MiningPrefs),
    SetHideFigures(bool),
    SetNetwork(Network),
    Refresh,
    /// Adds a node the user typed to the current network's list of nodes.
    AddNode {
        address: String,
    },
    DismissToast,
    Send {
        to: Recipient,
        amount: Amount,
        memo: String,
    },
    SendAsset {
        asset_id: Hash32,
        ticker: String,
        to: String,
        units: u64,
        fee_in_asset: bool,
    },
    /// Pay `to` with up to `max_in_units` of one token, converted through the order book so
    /// they get exactly `min_out` XCR bits (`out_asset_id` = `None`) or at least `min_out`
    /// units of another token. See `controller/trade_plans.rs`.
    PayConverting {
        to: String,
        in_asset_id: Hash32,
        in_ticker: String,
        max_in_units: u64,
        out_asset_id: Option<Hash32>,
        min_out: u64,
    },
    /// Run up to 16 steps all-or-nothing, signed with `max_xcr_debit` from
    /// `xcr_sdk::check_bundle`. See `controller/trade_plans.rs`.
    RunBundle {
        steps: Vec<xcr_sdk::BundleStep>,
        max_xcr_debit: Amount,
    },
    Swap {
        asset_id: Hash32,
        ticker: String,
        buy_asset: bool,
        amount_in: u64,
        min_out: u64,
    },
    PlaceOrder {
        asset_id: Hash32,
        ticker: String,
        sell_asset: bool,
        units: u64,
        price_bits: u64,
        immediate_or_cancel: bool,
    },
    CancelOrder {
        order_id: Hash32,
    },
    AddLiquidity {
        asset_id: Hash32,
        ticker: String,
        xcr: Amount,
        units: u64,
    },
    RemoveLiquidity {
        asset_id: Hash32,
        ticker: String,
        lp_shares: u64,
    },
    VaultDeposit(Amount),
    VaultWithdraw(Amount),
    VaultUndo(u64),
    ClaimHandle(String),
    /// Asks the practice network for its 25 starter XCR again.
    GetPracticeCoins,

    // Cross-chain swaps (see `xcr_cli::swaps`).
    /// Offer `xcr` for `counter_amount` of another chain's coin. Makes and saves the secret.
    PostSwapOffer {
        counter_asset: String,
        counter_amount: String,
        xcr: Amount,
        timelock_secs: u64,
    },
    /// Take an offer: lock `xcr` to its maker under the offer's hashlock.
    LockHtlc {
        recipient: String,
        xcr: Amount,
        hashlock: Hash32,
        timelock_secs: u64,
    },
    RefundHtlc(Hash32),

    // P2P fiat.
    PostFiatOffer {
        rail: String,
        fiat_amount: String,
        xcr: Amount,
    },
    /// Seller: lock the trade and bond with the buyer whose key is `buyer_key_hex`.
    LockFiatEscrow {
        buyer_key_hex: String,
        trade: Amount,
        bond_pct: u64,
        label: String,
    },
    /// Buyer: add the ticket the seller sent.
    ImportFiatTicket(String),
    /// Buyer: "I've paid". Signs the release; the signature is copied to send to the seller.
    FiatPaid(Hash32),
    /// Seller: the money arrived. Adds our signature and releases the XCR.
    FiatRelease {
        vault_id: Hash32,
        buyer_cosig_hex: String,
    },
    /// Limited keys, covered fees, pre-signed transfers, pay buttons and local-currency
    /// invoices (`xcr_cli::payments`). Money-moving actions come here only after a review.
    Payments(xcr_cli::payments::PaymentsAction),
    /// Receipts, travel-rule details, refunds and reserves checks (`xcr_cli::merchant`).
    /// Money-moving actions come here only after a review.
    Merchant(xcr_cli::merchant::MerchantAction),

    /// Held payments, group pledges, burn receipts and polls.
    Together(together::TogetherCommand),
    /// Family Pockets (`xcr_cli::family`). Actions that sign come here only after a review.
    Family(xcr_cli::family::FamilyAction),
    /// The vault guardian key (`xcr_cli::guardian`).
    Guardian(xcr_cli::guardian::GuardianAction),

    /// Offline allowances and payments, and payments passed on by someone else
    /// (`xcr_cli::offline`). Money-moving actions come here only after a review.
    Offline(xcr_cli::offline::OfflineAction),
    /// Alerts, contacts, check words, envelopes and the duress PIN.
    Safety(safety::SafetyCommand),
    /// Sending with a cancel window, cancelling, and the new-recipient threshold.
    Cancellable(cancellable::CancellableCommand),
}

/// The replacement wallet file while a move to a new wallet is in progress.
const PENDING_MOVE_FILE: &str = "wallet-move-pending.dat";
/// The replacement wallet's seed while a move is in progress.
static PENDING_MOVE: Mutex<Option<ZeroizingSeed>> = Mutex::new(None);

type Shared = Arc<Mutex<Arc<Snapshot>>>;
/// The unlocked wallet: its master seed and the seed for the network in use
/// ([`xcr_sdk::UnlockedSeed`]). Everything that signs or shows an address uses the network's seed.
type SeedSlot = Arc<Mutex<Option<UnlockedSeed>>>;
type Repaint = Arc<dyn Fn() + Send + Sync>;

pub struct Controller {
    state: Shared,
    books: Books,
    /// The data folder; `None` for an offline (screenshot) controller.
    dir: Option<std::path::PathBuf>,
    cmd_tx: mpsc::Sender<Command>,
    poke_tx: mpsc::Sender<()>,
    mining_poke_tx: mpsc::Sender<()>,
    mining_poke_rx: Mutex<Option<mpsc::Receiver<()>>>,
    seed: SeedSlot,
    foreground: Arc<AtomicBool>,
    backgrounded_at: Mutex<Option<Instant>>,
    /// The node the poller last reached, for the phone miner.
    nodes: Nodes,
    /// A heavy screen (the camera) is open, so the phone miner pauses.
    busy_screen: Arc<AtomicBool>,
    /// Redraws the UI; `None` for an offline controller.
    repaint: Option<Repaint>,
    /// The phone mining loop has been started.
    mining_started: AtomicBool,
}

impl Controller {
    /// Loads the wallet from `data_dir` and starts the worker threads. `repaint` is called
    /// whenever the snapshot changes so the UI can redraw. `store` is the platform's secure
    /// store (Keychain / Keystore), if it has one.
    pub fn start(
        data_dir: std::path::PathBuf,
        repaint: Repaint,
        store: Option<Arc<dyn SecureStore>>,
    ) -> Self {
        let paths = Arc::new(Paths::new(data_dir));
        let settings = Settings::load(&paths);
        let biometric = store.as_ref().and_then(|s| s.biometric());

        let mut init = Snapshot {
            appearance: settings.appearance,
            hide_figures: settings.hide_figures,
            network: settings.network,
            handle: load_network_handle(&paths, settings.network, &settings),
            backup_confirmed: settings.backup_confirmed,
            device_bound: settings.device_bound,
            biometric,
            biometric_unlock: settings.biometric_unlock && biometric.is_some(),
            mining: crate::core::mining::MiningView {
                prefs: settings.mining.clamped(),
                ..Default::default()
            },
            ..Snapshot::default()
        };
        load_vault_for_network(&paths, init.network, &mut init.vault);
        init.balance = init.total_in_vault();
        init.swaps.local_secrets = load_swap_secrets(&paths.dir);
        init.fiat.escrows = load_fiat_escrows(&paths.dir);
        if let Ok(raw) = fs::read(paths.wallet()) {
            init.initialized = true;
            // Mobile always encrypts. A plain wallet copied over from the desktop still opens.
            init.locked = is_encrypted_wallet_bytes(&raw);
        }

        let seed: SeedSlot = Arc::new(Mutex::new(None));
        if init.initialized
            && !init.locked
            && let Ok(raw) = fs::read(paths.wallet())
            && let Ok(s) = open_wallet_bytes(&raw, None)
        {
            let s = UnlockedSeed::new(s, init.network.profile());
            apply_identity(&mut init, &s);
            *seed.lock().unwrap() = Some(s);
        }

        let state: Shared = Arc::new(Mutex::new(Arc::new(init)));
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>();
        let (poke_tx, poke_rx) = mpsc::channel::<()>();
        let (mining_poke_tx, mining_poke_rx) = mpsc::channel::<()>();
        let foreground = Arc::new(AtomicBool::new(true));
        // The wallet's own lists of nodes, kept beside the wallet (never in a decoy's folder).
        let nodes = Nodes::open(Some(&paths.dir));
        let books = Books::default();

        {
            let w = Worker {
                paths: Arc::clone(&paths),
                books: books.clone(),
                state: Arc::clone(&state),
                seed: Arc::clone(&seed),
                nodes: nodes.clone(),
                poke: poke_tx.clone(),
                mining_poke: mining_poke_tx.clone(),
                repaint: Arc::clone(&repaint),
                store,
            };
            thread::Builder::new()
                .name("xcr-commands".into())
                .spawn(move || {
                    while let Ok(cmd) = cmd_rx.recv() {
                        w.run(cmd);
                        w.repaint();
                    }
                })
                .expect("spawn command thread");
        }
        {
            let p = Poller {
                paths: Arc::clone(&paths),
                books: books.clone(),
                state: Arc::clone(&state),
                seed: Arc::clone(&seed),
                nodes: nodes.clone(),
                foreground: Arc::clone(&foreground),
                repaint: Arc::clone(&repaint),
            };
            thread::Builder::new()
                .name("xcr-poller".into())
                .spawn(move || p.run(poke_rx))
                .expect("spawn poller thread");
        }

        Self {
            state,
            books,
            dir: Some(paths.dir.clone()),
            cmd_tx,
            poke_tx,
            mining_poke_tx,
            mining_poke_rx: Mutex::new(Some(mining_poke_rx)),
            seed,
            foreground,
            backgrounded_at: Mutex::new(None),
            nodes,
            busy_screen: Arc::new(AtomicBool::new(false)),
            repaint: Some(repaint),
            mining_started: AtomicBool::new(false),
        }
    }

    /// Gives the controller the platform's device readings and starts the phone mining loop.
    /// Without readings (or on an offline controller) the Earn screen says mining isn't
    /// available here. Called once, after `start`.
    pub fn set_device_sensors(&self, sensors: Option<Arc<dyn crate::core::mining::DeviceSensors>>) {
        let (Some(sensors), Some(_), Some(repaint)) = (sensors, &self.dir, &self.repaint) else {
            return;
        };
        if self.mining_started.swap(true, Ordering::Relaxed) {
            return;
        }
        let Some(poke_rx) = self.mining_poke_rx.lock().unwrap().take() else {
            return;
        };
        mutate(&self.state, |st| st.mining.supported = true);
        mining::MiningLoop {
            state: Arc::clone(&self.state),
            seed: Arc::clone(&self.seed),
            nodes: self.nodes.clone(),
            sensors,
            busy_screen: Arc::clone(&self.busy_screen),
            foreground: Arc::clone(&self.foreground),
            repaint: Arc::clone(repaint),
        }
        .spawn(poke_rx);
    }

    /// Tells the phone miner a heavy screen (the camera) is open or closed; it pauses while
    /// one is open.
    pub fn set_busy_screen(&self, busy: bool) {
        if self.busy_screen.swap(busy, Ordering::Relaxed) != busy {
            let _ = self.mining_poke_tx.send(());
        }
    }

    /// A controller that only shows `snapshot`: no threads, no network, no wallet file.
    /// Commands are dropped. Used for UI screenshots and the demo mode of the preview.
    pub fn offline(snapshot: Snapshot) -> Self {
        let (cmd_tx, _) = mpsc::channel();
        let (poke_tx, _) = mpsc::channel();
        let (mining_poke_tx, _) = mpsc::channel();
        Self {
            state: Arc::new(Mutex::new(Arc::new(snapshot))),
            books: Books::default(),
            dir: None,
            cmd_tx,
            poke_tx,
            mining_poke_tx,
            mining_poke_rx: Mutex::new(None),
            seed: Arc::new(Mutex::new(None)),
            foreground: Arc::new(AtomicBool::new(true)),
            backgrounded_at: Mutex::new(None),
            nodes: Nodes::default(),
            busy_screen: Arc::new(AtomicBool::new(false)),
            repaint: None,
            mining_started: AtomicBool::new(false),
        }
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.state.lock().unwrap())
    }

    pub fn send(&self, cmd: Command) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// The 24 recovery words, only while unlocked.
    pub fn recovery_words(&self) -> Option<String> {
        self.seed
            .lock()
            .unwrap()
            .as_ref()
            // The master seed's words: they restore the wallet on every network.
            .map(|s| encode_mnemonic_24(s.master()))
    }

    /// A tax CSV of this wallet's history on the current network, for one UTC year or all,
    /// and how many payments it lists. Built on the phone; nothing is sent anywhere. `None`
    /// while locked.
    pub fn tax_csv(&self, year: Option<i64>) -> Option<(String, usize)> {
        let seed = *self.seed.lock().unwrap().as_ref()?.as_bytes();
        let dir = self.dir.as_ref()?;
        let entries = self.books.current(dir, &self.state, |b| b.entries(&seed));
        let csv = xcr_sdk::tax_csv(&entries, year);
        let rows = csv.lines().count().saturating_sub(1);
        Some((csv, rows))
    }

    /// An `xcrown1_` proof that this wallet controls its address, for an exchange that asks
    /// before sending to it. `None` while locked.
    pub fn prove_ownership(
        &self,
        challenge: &str,
    ) -> Option<Result<String, xcr_sdk::OwnershipError>> {
        let seed = self.seed.lock().unwrap();
        Some(xcr_sdk::prove_pocket_ownership(
            seed.as_ref()?.as_bytes(),
            challenge,
        ))
    }

    /// Called by the runner on `Suspended` / `Resumed`. Polling and PoNC phone mining stop in the
    /// background, and an encrypted wallet locks itself if the app was away for longer than
    /// [`AUTO_LOCK_AFTER_SECS`].
    pub fn set_foreground(&self, fg: bool) {
        self.foreground.store(fg, Ordering::Relaxed);
        let _ = self.mining_poke_tx.send(());
        let mut at = self.backgrounded_at.lock().unwrap();
        if !fg {
            at.get_or_insert_with(Instant::now);
            return;
        }
        let away = at.take().map(|t| t.elapsed());
        if away.is_some_and(|d| d.as_secs() >= AUTO_LOCK_AFTER_SECS) && self.snapshot().ready() {
            self.send(Command::Lock);
        }
        let _ = self.poke_tx.send(());
    }
}

// ---------------------------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------------------------

/// The wallet's tax history ([`xcr_sdk::PocketBook`]): one per wallet and network, so practice
/// coins never mix with real ones. Shared by the UI, the command thread and the poller.
#[derive(Clone, Default)]
struct Books(Arc<Mutex<Option<PocketBook>>>);

impl Books {
    fn with<R>(
        &self,
        dir: &std::path::Path,
        addr: Address,
        net: Network,
        f: impl FnOnce(&mut PocketBook) -> R,
    ) -> R {
        let label = match net {
            Network::Testnet => "practice",
            Network::Mainnet => "mainnet",
        };
        let path = dir.join(format!("history-{}-{label}.dat", addr.short_hex()));
        let mut guard = self.0.lock().unwrap();
        if guard
            .as_ref()
            .is_none_or(|b| b.history_path() != path.as_path())
        {
            *guard = Some(PocketBook::open(path));
        }
        f(guard.as_mut().expect("just opened"))
    }

    /// `with` for the wallet and network `state` shows.
    fn current<R>(
        &self,
        dir: &std::path::Path,
        state: &Shared,
        f: impl FnOnce(&mut PocketBook) -> R,
    ) -> R {
        let snap = read(state);
        self.with(dir, snap.address, snap.network, f)
    }
}

fn mutate<R>(state: &Shared, f: impl FnOnce(&mut Snapshot) -> R) -> R {
    let mut g = state.lock().unwrap();
    f(Arc::make_mut(&mut g))
}

fn read(state: &Shared) -> Arc<Snapshot> {
    Arc::clone(&state.lock().unwrap())
}

fn toast(st: &mut Snapshot, msg: impl Into<String>, ok: bool) {
    let text = msg.into();
    st.activity.push_front(Activity {
        text: text.clone(),
        ok,
        at_unix: now_secs(),
    });
    st.activity.truncate(40);
    st.toast = Some((text, ok, Instant::now()));
}

/// Shows the unlocked wallet as it is on the network in use (keys are per network).
fn apply_identity(st: &mut Snapshot, unlocked: &UnlockedSeed) {
    let seed = unlocked.as_bytes();
    let kp = xcr_sdk::pocket_keypair(seed);
    let addr = kp.address();
    st.address = addr;
    st.short_address = addr.short_hex();
    st.full_address_hex = Hash32(addr.0).to_hex();
    st.stealth_uri = xcr_sdk::stealth_keypair(seed).meta_address().to_uri();
    st.stealth_code.clear();
    st.trade_key_hex = my_trade_pubkey_hex(seed);
    st.seed_outdated = !xcr_sdk::is_current_seed(unlocked.master());
    st.locked = false;
}

/// The node in use answered `req` with `mine`; checks it against a node introduced by someone
/// else. If they disagree, both are asked again (a payment may have landed in between); if they
/// still disagree, a third node decides and the odd one out is set aside, so one wrong or hostile
/// node can't show the wallet a false balance for long. Returns the answer to show.
fn checked_against_others(
    p: &mut RpcPool,
    req: &NodeRpcRequest,
    mine: NodeRpcResponse,
) -> NodeRpcResponse {
    let key = |r: &NodeRpcResponse| match r {
        NodeRpcResponse::PocketInfo {
            found,
            balance,
            nonce,
            ..
        } => Some((*found, *balance, *nonce)),
        _ => None,
    };
    let Some((other, theirs)) = p.second_opinion(req, &[]) else {
        return mine;
    };
    if key(&theirs) == key(&mine) {
        return mine;
    }
    let mine = p.call(req).unwrap_or(mine);
    let theirs = p.ask(other, req).unwrap_or(theirs);
    if key(&theirs) == key(&mine) {
        return mine;
    }
    let Some((_, deciding)) = p.second_opinion(req, &[other]) else {
        return mine;
    };
    if key(&deciding) == key(&theirs) {
        log::warn!("the node in use disagreed with two others; moving off it");
        p.move_off_current();
        theirs
    } else {
        if key(&deciding) == key(&mine) {
            p.report_wrong(other);
        }
        mine
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

/// Collapses the `ContractReceipt` pattern every order book call returns into `Ok(message)` / `Err(why)`.
fn receipt(res: std::io::Result<NodeRpcResponse>) -> Result<String, String> {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => Ok(message),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(other) => Err(format!("Unexpected reply from node: {other:?}")),
        Err(e) => Err(network_error(&e)),
    }
}

fn network_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock | ConnectionRefused | ConnectionReset | ConnectionAborted
        | NotConnected | HostUnreachable | NetworkUnreachable => {
            String::from("Couldn't reach the network. Check your connection and try again.")
        }
        _ => e.to_string(),
    }
}

// ---------------------------------------------------------------------------------------------
// Command thread
// ---------------------------------------------------------------------------------------------

struct Worker {
    paths: Arc<Paths>,
    books: Books,
    state: Shared,
    seed: SeedSlot,
    nodes: Nodes,
    poke: mpsc::Sender<()>,
    mining_poke: mpsc::Sender<()>,
    repaint: Repaint,
    store: Option<Arc<dyn SecureStore>>,
}

impl Worker {
    fn repaint(&self) {
        (self.repaint)();
    }

    fn fail(&self, msg: impl Into<String>) {
        mutate(&self.state, |st| toast(st, msg, false));
    }

    fn ok(&self, msg: impl Into<String>) {
        mutate(&self.state, |st| toast(st, msg, true));
        // Pull fresh balances right away instead of waiting for the next tick.
        let _ = self.poke.send(());
    }

    /// The unlocked wallet's master seed: what its wallet files hold. Keys come from
    /// [`Self::seed`].
    fn master_seed(&self) -> Option<[u8; 32]> {
        let s = self.seed.lock().unwrap().as_ref().map(|z| *z.master());
        if s.is_none() {
            self.fail("Unlock your wallet first.");
        }
        s
    }

    /// The unlocked wallet's seed on the network in use, which every key comes from.
    fn seed(&self) -> Option<[u8; 32]> {
        let s = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        if s.is_none() {
            self.fail("Unlock your wallet first.");
        }
        s
    }

    fn endpoint(&self) -> std::net::SocketAddr {
        self.nodes.get(read(&self.state).network)
    }

    fn save_settings(&self) {
        let st = read(&self.state);
        Settings {
            appearance: st.appearance,
            hide_figures: st.hide_figures,
            network: st.network,
            handle: st.handle.clone(),
            backup_confirmed: st.backup_confirmed,
            device_bound: st.device_bound,
            biometric_unlock: st.biometric_unlock,
            mining: st.mining.prefs,
        }
        .save(&self.paths);
    }

    fn store(&self) -> Option<&dyn SecureStore> {
        self.store.as_deref()
    }

    /// Opens the wallet file with the passcode (see [`Worker::open_with_role`]).
    fn open_with_passcode(&self, passcode: &str) -> Result<ZeroizingSeed, String> {
        self.open_with_role(passcode).map(|o| o.seed)
    }

    /// The real wallet, or a biometric copy of it, is open.
    fn unlocked(&self, s: ZeroizingSeed) {
        self.unlocked_as(s, xcr_sdk::SlotRole::Alone);
    }

    /// `role` says whether the duress PIN's decoy opened (see `controller/safety.rs`).
    fn unlocked_as(&self, s: ZeroizingSeed, role: xcr_sdk::SlotRole) {
        let s = UnlockedSeed::new(s, read(&self.state).network.profile());
        self.begin_session(role);
        mutate(&self.state, |st| apply_identity(st, &s));
        self.load_notebook(s.as_bytes(), role);
        self.publish_stealth_address(*s.as_bytes());
        *self.seed.lock().unwrap() = Some(s);
        let _ = self.mining_poke.send(());
        let _ = self.poke.send(());
    }

    /// Publishes the wallet's stealth address to the node in the background, so the receive
    /// screen can show its short code (`xcrsid1_`): a small QR code any phone reads instantly.
    fn publish_stealth_address(&self, seed: [u8; 32]) {
        let ep = self.endpoint();
        let state = Arc::clone(&self.state);
        let poke = self.poke.clone();
        thread::spawn(
            move || match xcr_cli::cli_publish_stealth_address_with_seed(&seed, ep) {
                Ok(code) => {
                    mutate(&state, |st| st.stealth_code = code);
                    let _ = poke.send(());
                }
                Err(e) => log::warn!("couldn't publish stealth address: {e}"),
            },
        );
    }

    /// Adds a node the user typed to the current network's list (port optional).
    fn add_node(&self, address: &str) {
        let network = read(&self.state).network;
        let port = match network {
            Network::Testnet => 9501,
            Network::Mainnet => 9500,
        };
        let text = address.trim();
        let parsed = text.parse::<std::net::SocketAddr>().ok().or_else(|| {
            text.parse::<std::net::IpAddr>()
                .ok()
                .map(|ip| std::net::SocketAddr::new(ip, port))
        });
        let Some(addr) = parsed else {
            return self.fail("That isn't a node address. Use an IP address, with :port if it isn't the usual one.");
        };
        self.nodes.book(network).lock().unwrap().add_by_hand(addr);
        self.ok(format!("Added {addr} to your nodes."));
        let _ = self.poke.send(());
    }

    fn set_biometric_unlock(&self, on: bool) {
        mutate(&self.state, |st| st.biometric_unlock = on);
        self.save_settings();
    }

    /// The replacement wallet, saved before any money moves to it.
    fn pending_move_path(&self) -> std::path::PathBuf {
        self.paths.data().join(PENDING_MOVE_FILE)
    }

    /// Makes (or reloads) the wallet that replaces one an earlier build made guessable, and
    /// shows its words. Nothing moves until [`Self::confirm_wallet_move`].
    fn prepare_wallet_move(&self, passcode: &str) {
        let Some(old) = self.master_seed() else {
            return;
        };
        if !read(&self.state).total_in_vault().is_zero() {
            return self.fail(
                "Withdraw everything from your vault first. Withdrawals take 24 hours; then come back here.",
            );
        }
        match self.open_with_passcode(passcode) {
            Ok(s) if *s.as_bytes() == old => {}
            Ok(_) | Err(_) => return self.fail("Wrong passcode."),
        }
        let key = match device_key(self.store()) {
            Ok(k) => k,
            Err(e) => return self.fail(format!("Couldn't use this phone's secure storage: {e}")),
        };
        let pass = wallet_passphrase(passcode, key.as_deref());
        // A wallet prepared earlier is reused: its words were shown, and money may already be on
        // its way to it.
        let reused = fs::read(self.pending_move_path())
            .ok()
            .and_then(|raw| open_wallet_bytes(&raw, Some(&pass)).ok())
            .map(|s| *s.as_bytes())
            .filter(|s| xcr_sdk::is_current_seed(s) && *s != old);
        let new_seed = if let Some(s) = reused {
            s
        } else {
            let s = xcr_sdk::new_master_seed();
            let file = match xcr_sdk::seal_paired_wallet(&s, &pass) {
                Ok(b) => b,
                Err(e) => return self.fail(format!("Couldn't encrypt the new wallet: {e}")),
            };
            if let Err(e) = write_atomic(&self.pending_move_path(), &file) {
                return self.fail(format!("Couldn't save the new wallet: {e}"));
            }
            s
        };
        let words = encode_mnemonic_24(&new_seed);
        let network = read(&self.state).network.profile();
        let new_short = xcr_sdk::pocket_keypair(&xcr_sdk::network_seed(&new_seed, network))
            .address()
            .short_hex();
        *PENDING_MOVE.lock().unwrap() = Some(ZeroizingSeed::new(new_seed));
        mutate(&self.state, |st| {
            st.wallet_move = WalletMove::Ready { words, new_short };
        });
    }

    /// Moves the money to the prepared wallet and switches to it. The old wallet file is kept
    /// beside it, so anything that later arrives at the old address can still be recovered.
    fn confirm_wallet_move(&self) {
        let Some(old) = self.seed() else { return };
        let st = read(&self.state);
        let pending = PENDING_MOVE.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        let (Some(new_seed), WalletMove::Ready { words, new_short }) =
            (pending, st.wallet_move.clone())
        else {
            mutate(&self.state, |st| st.wallet_move = WalletMove::Idle);
            return;
        };
        mutate(&self.state, |st| st.wallet_move = WalletMove::Moving);
        self.repaint();
        let back_to_ready = |msg: String| {
            mutate(&self.state, |st| {
                st.wallet_move = WalletMove::Ready {
                    words: words.clone(),
                    new_short: new_short.clone(),
                };
            });
            self.fail(msg);
        };
        // Both wallets' keys on the network in use: `old` is already the unlocked wallet's.
        let moved = match cli_move_to_new_wallet_with_seeds(
            &old,
            &xcr_sdk::network_seed(&new_seed, st.network.profile()),
            st.available(),
            self.endpoint(),
        ) {
            Ok(m) => m,
            Err(SafeSendError::Network(e)) => {
                return back_to_ready(format!(
                    "{} Nothing was moved; try again.",
                    network_error(&e)
                ));
            }
            Err(SafeSendError::Rejected(m)) => {
                return back_to_ready(format!("{m}. Nothing was moved; try again."));
            }
        };
        if !moved.is_zero() {
            self.books.current(&self.paths.data(), &self.state, |b| {
                b.record(
                    &old,
                    xcr_sdk::KIND_MOVED_OUT,
                    moved,
                    &new_short,
                    xcr_sdk::MOVE_TO_NEW_WALLET_MEMO,
                );
            });
        }
        let wallet = self.paths.wallet();
        let kept = self
            .paths
            .dir
            .join(format!("wallet-earlier-build-{}.dat", st.short_address));
        let switched = fs::rename(&wallet, &kept).and_then(|()| {
            fs::rename(self.pending_move_path(), &wallet).inspect_err(|_| {
                let _ = fs::rename(&kept, &wallet);
            })
        });
        if let Err(e) = switched {
            return back_to_ready(format!(
                "Your money was sent to the new wallet, but switching failed ({e}). Try again."
            ));
        }
        *PENDING_MOVE.lock().unwrap() = None;
        // A biometric copy of the old seed must never unlock the new wallet.
        if let Some(store) = self.store() {
            store.remove(BIOMETRIC_SEED);
        }
        let bound = self
            .store()
            .is_some_and(|s| matches!(s.get(DEVICE_KEY, ""), Ok(Some(_))));
        mutate(&self.state, |st| {
            st.biometric_unlock = false;
            st.device_bound = bound;
            st.backup_confirmed = true;
            st.balance = Amount::ZERO;
            st.last_sync = None;
            st.wallet_move = WalletMove::Done { moved };
        });
        self.save_settings();
        self.unlocked(ZeroizingSeed::new(new_seed));
        self.ok("You're now using your new wallet.");
    }

    fn spendable_check(&self, need: Amount) -> bool {
        let st = read(&self.state);
        if need > st.available() {
            self.fail(format!(
                "Not enough available XCR. You need {} and have {} (vault funds aren't spendable).",
                st.show(need),
                st.show(st.available())
            ));
            return false;
        }
        true
    }

    fn run(&self, cmd: Command) {
        let label = match &cmd {
            Command::CreateWallet { .. } => Some("Securing your wallet…"),
            Command::Unlock { .. } | Command::UnlockWithBiometric => Some("Unlocking…"),
            Command::EnableBiometric { .. } => Some("Turning on…"),
            Command::Send { .. } | Command::SendAsset { .. } => Some("Sending…"),
            Command::PayConverting { .. } => Some("Paying…"),
            Command::RunBundle { .. } => Some("Running your bundle…"),
            Command::Swap { .. } => Some("Swapping…"),
            Command::PlaceOrder { .. } | Command::CancelOrder { .. } => Some("Updating orders…"),
            Command::AddLiquidity { .. } | Command::RemoveLiquidity { .. } => {
                Some("Updating liquidity…")
            }
            Command::VaultDeposit(_) => Some("Moving into Safety Vault…"),
            Command::VaultWithdraw(_) => Some("Queueing withdrawal…"),
            Command::VaultUndo(_) => Some("Cancelling withdrawal…"),
            Command::ClaimHandle(_) => Some("Registering handle…"),
            Command::PostSwapOffer { .. } | Command::PostFiatOffer { .. } => {
                Some("Posting your offer…")
            }
            Command::LockHtlc { .. } | Command::LockFiatEscrow { .. } => Some("Locking funds…"),
            Command::RefundHtlc(_) => Some("Refunding…"),
            Command::FiatRelease { .. } => Some("Releasing…"),
            Command::PrepareWalletMove { .. } => Some("Making your new wallet…"),
            Command::ConfirmWalletMove => Some("Moving your money…"),
            Command::Payments(a) => a.busy_label(),
            Command::Merchant(a) => a.busy_label(),
            Command::Together(c) => c.busy_label(),
            Command::Offline(a) => a.busy_label(),
            Command::Family(a) => a.busy_label(),
            Command::Guardian(a) => a.busy_label(),
            Command::Safety(c) => c.busy_label(),
            Command::Cancellable(c) => c.busy_label(),
            _ => None,
        };
        if let Some(l) = label {
            mutate(&self.state, |st| st.busy = Some(l.to_owned()));
            self.repaint();
        }
        self.handle(cmd);
        if label.is_some() {
            mutate(&self.state, |st| st.busy = None);
        }
    }

    fn handle(&self, cmd: Command) {
        match cmd {
            Command::CreateWallet {
                passcode,
                recovery_words,
            } => self.create_wallet(&passcode, recovery_words.as_deref()),

            Command::Unlock { passcode } => match self.open_with_role(&passcode) {
                Ok(o) => self.unlocked_as(o.seed, o.role),
                Err(e) => self.fail(e),
            },

            Command::UnlockWithBiometric => {
                let Some(store) = self.store() else { return };
                match store.get(BIOMETRIC_SEED, "Unlock your Credits wallet") {
                    Ok(Some(b)) if b.len() == 32 => {
                        let mut s = [0u8; 32];
                        s.copy_from_slice(&b);
                        self.unlocked(ZeroizingSeed::new(s));
                    }
                    Ok(_) => {
                        // The OS drops the item when enrolled biometrics change.
                        self.set_biometric_unlock(false);
                        let kind = read(&self.state)
                            .biometric
                            .map_or("Biometrics", |b| b.label());
                        self.fail(format!(
                            "{kind} changed on this phone. Unlock with your passcode, then turn it back on in Settings."
                        ));
                    }
                    Err(SecureError::Cancelled) => {}
                    Err(e) => self.fail(format!("Couldn't unlock: {e}")),
                }
            }

            Command::EnableBiometric { passcode } => {
                let Some(store) = self.store() else { return };
                let seed = match self.open_with_passcode(&passcode) {
                    Ok(s) => s,
                    Err(e) => return self.fail(e),
                };
                // Inside the decoy, leave the stored biometric copy (the real wallet's) alone.
                let put = if self.decoy_open() {
                    Ok(())
                } else {
                    store.put(BIOMETRIC_SEED, seed.as_bytes(), Protection::Biometric)
                };
                match put {
                    Ok(()) => {
                        self.set_biometric_unlock(true);
                        let kind = read(&self.state)
                            .biometric
                            .map_or("Biometric", |b| b.label());
                        mutate(&self.state, |st| {
                            toast(st, format!("{kind} unlock is on"), true)
                        });
                    }
                    Err(e) => self.fail(format!("Couldn't turn it on: {e}")),
                }
            }

            Command::DisableBiometric => {
                if let Some(store) = self.store() {
                    store.remove(BIOMETRIC_SEED);
                }
                self.set_biometric_unlock(false);
            }

            Command::Lock => {
                *self.seed.lock().unwrap() = None;
                let _ = self.mining_poke.send(());
                self.end_session();
                mutate(&self.state, |st| {
                    st.locked = true;
                    st.busy = None;
                });
            }

            Command::PrepareWalletMove { passcode } => self.prepare_wallet_move(&passcode),
            Command::ConfirmWalletMove => self.confirm_wallet_move(),
            Command::DismissWalletMove => {
                mutate(&self.state, |st| st.wallet_move = WalletMove::Idle);
            }
            Command::Ownership(c) => self.handle_ownership(c),

            Command::ConfirmBackup => {
                mutate(&self.state, |st| st.backup_confirmed = true);
                self.save_settings();
            }
            Command::SetAppearance(v) => {
                mutate(&self.state, |st| st.appearance = v);
                self.save_settings();
            }
            Command::SetMiningPrefs(p) => {
                mutate(&self.state, |st| st.mining.prefs = p.clamped());
                self.save_settings();
                let _ = self.mining_poke.send(());
            }
            Command::SetHideFigures(v) => {
                mutate(&self.state, |st| st.hide_figures = v);
                self.save_settings();
            }
            Command::SetNetwork(n) => {
                if n == Network::Mainnet && read(&self.state).seed_outdated {
                    return self.fail(
                        "Move to a new wallet before using mainnet: this wallet's key can be guessed.",
                    );
                }
                // Each network has its own keys and address; the seed's lock is released before
                // the state's is taken.
                let switched = self.seed.lock().unwrap().as_mut().map(|s| {
                    s.set_network(n.profile());
                    UnlockedSeed::new(ZeroizingSeed::new(*s.master()), n.profile())
                });
                mutate(&self.state, |st| {
                    safety::reset_network_scoped_state(&self.paths, st, n, switched.as_ref());
                });
                if let Some(s) = switched {
                    self.publish_stealth_address(*s.as_bytes());
                }
                self.save_settings();
                let _ = self.mining_poke.send(());
                let _ = self.poke.send(());
            }
            Command::AddNode { address } => self.add_node(&address),
            Command::Refresh => {
                let _ = self.poke.send(());
            }
            Command::DismissToast => mutate(&self.state, |st| st.toast = None),

            Command::Send { to, amount, memo } => self.send_xcr(&to, amount, &memo),

            Command::SendAsset {
                asset_id,
                ticker,
                to,
                units,
                fee_in_asset,
            } => {
                let Some(seed) = self.seed() else { return };
                if !fee_in_asset && !self.spendable_check(fee()) {
                    return;
                }
                let ep = self.endpoint();
                let salt = random_salt16("XCR.MOBILE.TOKEN_SEND.V1");
                let res = if fee_in_asset {
                    cli_token_fee_transfer_with_seed(
                        &seed,
                        &asset_id.to_hex(),
                        to.trim(),
                        units,
                        1,
                        salt,
                        ep,
                    )
                } else {
                    cli_send_token_with_seed(&seed, &asset_id.to_hex(), to.trim(), units, salt, ep)
                };
                match receipt(res) {
                    Ok(_) => self.ok(format!("Sent {units} {ticker}")),
                    Err(e) => self.fail(format!("{ticker} transfer failed: {e}")),
                }
            }

            cmd @ Command::PayConverting { .. } => self.pay_converting(cmd),
            cmd @ Command::RunBundle { .. } => self.run_bundle(cmd),

            Command::Swap {
                asset_id,
                ticker,
                buy_asset,
                amount_in,
                min_out,
            } => {
                let Some(seed) = self.seed() else { return };
                if buy_asset
                    && !self.spendable_check(Amount::from_bits(
                        amount_in.saturating_add(MIN_BASE_FEE_BITS),
                    ))
                {
                    return;
                }
                let res = cli_best_price_swap_with_seed(
                    &seed,
                    &asset_id.to_hex(),
                    buy_asset,
                    amount_in,
                    min_out,
                    random_salt16("XCR.MOBILE.SWAP.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("Swap filled: {m}")),
                    Err(e) => self.fail(format!("{ticker} swap failed: {e}")),
                }
            }

            Command::PlaceOrder {
                asset_id,
                ticker,
                sell_asset,
                units,
                price_bits,
                immediate_or_cancel,
            } => {
                let Some(seed) = self.seed() else { return };
                if !sell_asset
                    && !self.spendable_check(Amount::from_bits(
                        units
                            .saturating_mul(price_bits)
                            .saturating_add(MIN_BASE_FEE_BITS),
                    ))
                {
                    return;
                }
                let res = cli_place_order_with_seed(
                    &seed,
                    &asset_id.to_hex(),
                    sell_asset,
                    units,
                    price_bits,
                    immediate_or_cancel,
                    random_salt16("XCR.MOBILE.ORDER.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("{ticker} order placed: {m}")),
                    Err(e) => self.fail(format!("{ticker} order failed: {e}")),
                }
            }

            Command::CancelOrder { order_id } => {
                let Some(seed) = self.seed() else { return };
                match receipt(cli_cancel_order_with_seed(
                    &seed,
                    &order_id.to_hex(),
                    self.endpoint(),
                )) {
                    Ok(_) => self.ok("Order cancelled"),
                    Err(e) => self.fail(format!("Cancel failed: {e}")),
                }
            }

            Command::AddLiquidity {
                asset_id,
                ticker,
                xcr,
                units,
            } => {
                let Some(seed) = self.seed() else { return };
                if !self.spendable_check(xcr.saturating_add(fee())) {
                    return;
                }
                let res = cli_pool_liquidity_with_seed(
                    &seed,
                    false,
                    &asset_id.to_hex(),
                    xcr,
                    units,
                    random_salt16("XCR.MOBILE.POOL_LP.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("Added liquidity to XCR/{ticker}: {m}")),
                    Err(e) => self.fail(format!("Couldn't add liquidity: {e}")),
                }
            }

            Command::RemoveLiquidity {
                asset_id,
                ticker,
                lp_shares,
            } => {
                let Some(seed) = self.seed() else { return };
                let res = cli_pool_liquidity_with_seed(
                    &seed,
                    true,
                    &asset_id.to_hex(),
                    Amount::ZERO,
                    lp_shares,
                    random_salt16("XCR.MOBILE.POOL_LP.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("Withdrew from XCR/{ticker}: {m}")),
                    Err(e) => self.fail(format!("Couldn't withdraw liquidity: {e}")),
                }
            }

            Command::VaultDeposit(amt) => {
                self.vault_deposit(amt, xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS)
            }

            Command::VaultWithdraw(amt) => self.vault_queue_withdrawal(amt, ""),

            Command::VaultUndo(id) => self.vault_emergency_cancel(id),

            Command::ClaimHandle(h) => {
                let Some(seed) = self.seed() else { return };
                match cli_register_handle_with_seed(&seed, &h, self.endpoint()) {
                    Ok((shown, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                        let net = mutate(&self.state, |st| {
                            st.handle = shown.clone();
                            st.network
                        });
                        save_network_handle(&self.paths, net, &shown);
                        self.save_settings();
                        self.ok(format!("{shown} is yours"));
                    }
                    Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => self.fail(message),
                    Ok(_) => self.fail("Unexpected reply from node."),
                    Err(e) => self.fail(network_error(&e)),
                }
            }

            Command::GetPracticeCoins => {
                let Some(seed) = self.seed() else { return };
                if read(&self.state).network == Network::Testnet {
                    self.request_practice_coins(&seed, true);
                }
            }

            Command::Payments(action) => self.payments(action),
            Command::Merchant(action) => self.merchant(action),
            Command::Together(c) => self.handle_together(c),
            Command::Offline(a) => self.offline(a),
            Command::Family(a) => self.family(a),
            Command::Guardian(a) => self.guardian(a),
            Command::Safety(c) => self.handle_safety(c),
            Command::Cancellable(c) => self.handle_cancellable(c),

            other => self.handle_swap(other),
        }
    }

    /// Cross-chain swaps and P2P fiat. The logic is in `xcr_cli::swaps`, shared with the
    /// desktop; this only checks balances, keeps the snapshot current and saves to disk.
    fn handle_swap(&self, cmd: Command) {
        let dir = &self.paths.data();
        match cmd {
            Command::PostSwapOffer {
                counter_asset,
                counter_amount,
                xcr,
                timelock_secs,
            } => {
                let Some(seed) = self.seed() else { return };
                let (secret, res) = post_cross_chain_offer(
                    dir,
                    &seed,
                    xcr,
                    &counter_asset,
                    &counter_amount,
                    timelock_secs,
                    self.endpoint(),
                );
                // Saved to disk before posting; keep it whatever the outcome.
                mutate(&self.state, |st| st.swaps.local_secrets.push(secret));
                match receipt(res) {
                    Ok(_) => self.ok(format!(
                        "Offer posted: {} for {counter_amount} {counter_asset}",
                        read(&self.state).show(xcr)
                    )),
                    Err(e) => self.fail(format!("Couldn't post the offer: {e}")),
                }
            }

            Command::LockHtlc {
                recipient,
                xcr,
                hashlock,
                timelock_secs,
            } => {
                let Some(seed) = self.seed() else { return };
                if !self.spendable_check(xcr.saturating_add(fee())) {
                    return;
                }
                let res = lock_htlc(
                    &seed,
                    &recipient,
                    xcr,
                    hashlock,
                    timelock_secs,
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(_) => self.ok(format!(
                        "Locked {}. Send your side now; you can take it back if they don't.",
                        read(&self.state).show(xcr)
                    )),
                    Err(e) => self.fail(format!("Couldn't lock the swap: {e}")),
                }
            }

            Command::RefundHtlc(id) => match receipt(refund_htlc(id, self.endpoint())) {
                Ok(_) => self.ok("Refunded. The XCR is back in your wallet."),
                Err(e) => self.fail(format!("Couldn't refund: {e}")),
            },

            Command::PostFiatOffer {
                rail,
                fiat_amount,
                xcr,
            } => {
                let Some(seed) = self.seed() else { return };
                let cap = read(&self.state).fiat.max_trade_limit_xcr();
                if xcr > Amount::from_credits(cap).unwrap_or(Amount::ZERO) {
                    return self.fail(format!(
                        "New traders can sell up to {} XCR at a time. Finish a smaller trade first.",
                        xcr_types::group_thousands(cap)
                    ));
                }
                match receipt(post_fiat_offer(
                    &seed,
                    xcr,
                    &rail,
                    &fiat_amount,
                    self.endpoint(),
                )) {
                    Ok(_) => self.ok(format!(
                        "Offer posted: {} for {fiat_amount}",
                        read(&self.state).show(xcr)
                    )),
                    Err(e) => self.fail(format!("Couldn't post the offer: {e}")),
                }
            }

            Command::LockFiatEscrow {
                buyer_key_hex,
                trade,
                bond_pct,
                label,
            } => {
                let Some(seed) = self.seed() else { return };
                let Some(buyer) = decode_pubkey_hex66(&buyer_key_hex) else {
                    return self.fail("That buyer key isn't valid. Ask them to copy it again.");
                };
                let bond = seller_bond(trade, bond_pct);
                if !self.spendable_check(fiat_lock_total(trade, bond)) {
                    return;
                }
                match lock_fiat_escrow(&seed, buyer, trade, bond, &label, self.endpoint()) {
                    Ok((esc, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                        self.update_escrows(|v| v.push(esc));
                        self.ok("Locked. Send the buyer the trade ticket.");
                    }
                    Ok((_, other)) => self.fail(format!(
                        "Couldn't lock the trade: {}",
                        receipt(Ok(other)).err().unwrap_or_default()
                    )),
                    Err(e) => self.fail(network_error(&e)),
                }
            }

            Command::ImportFiatTicket(ticket) => {
                let Some(esc) = decode_fiat_escrow_ticket(&ticket) else {
                    return self.fail("That isn't a valid trade ticket.");
                };
                let me = read(&self.state).address;
                if esc.buyer_address != me && esc.seller_address != me {
                    return self.fail("That ticket is for a different wallet.");
                }
                let mut added = false;
                self.update_escrows(|v| {
                    if !v.iter().any(|e| e.vault_id == esc.vault_id) {
                        v.push(esc);
                        added = true;
                    }
                });
                if added {
                    self.ok("Trade added. Pay the seller, then tap I've paid.");
                } else {
                    self.fail("You already have this trade.");
                }
            }

            Command::FiatPaid(vault_id) => {
                let Some(seed) = self.seed() else { return };
                let Some(esc) = self.escrow(vault_id) else {
                    return;
                };
                match buyer_sign_fiat_sent(&seed, &esc) {
                    Ok(sig) => {
                        self.update_escrows(|v| {
                            if let Some(e) = v.iter_mut().find(|e| e.vault_id == vault_id) {
                                e.buyer_cosig_hex = sig;
                            }
                        });
                        mutate(&self.state, |st| {
                            toast(
                                st,
                                "Confirmed. Copy your release code and send it to the seller.",
                                true,
                            );
                        });
                    }
                    Err(e) => self.fail(e),
                }
            }

            Command::FiatRelease {
                vault_id,
                buyer_cosig_hex,
            } => {
                let Some(seed) = self.seed() else { return };
                let Some(esc) = self.escrow(vault_id) else {
                    return;
                };
                match receipt(seller_release_fiat_escrow(
                    &seed,
                    &esc,
                    &buyer_cosig_hex,
                    self.endpoint(),
                )) {
                    Ok(_) => {
                        self.update_escrows(|v| {
                            if let Some(e) = v.iter_mut().find(|e| e.vault_id == vault_id) {
                                e.buyer_cosig_hex = buyer_cosig_hex.trim().to_owned();
                                e.settled = true;
                            }
                        });
                        self.ok(format!(
                            "Released {} to the buyer and your bond to you.",
                            read(&self.state).show(esc.trade_xcr)
                        ));
                    }
                    Err(e) => self.fail(format!("Couldn't release: {e}")),
                }
            }

            _ => unreachable!("handled in Worker::handle"),
        }
    }

    fn escrow(&self, vault_id: Hash32) -> Option<LocalFiatEscrow> {
        let found = read(&self.state)
            .fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned();
        if found.is_none() {
            self.fail("That trade isn't on this device any more.");
        }
        found
    }

    /// Changes the escrow list and saves it.
    fn update_escrows(&self, f: impl FnOnce(&mut Vec<LocalFiatEscrow>)) {
        let all = mutate(&self.state, |st| {
            f(&mut st.fiat.escrows);
            st.fiat.escrows.clone()
        });
        save_fiat_escrows(&self.paths.data(), &all);
    }

    fn create_wallet(&self, passcode: &str, words: Option<&str>) {
        if passcode.chars().count() < MIN_PASSCODE_LEN {
            return self.fail(format!(
                "Use a passcode of at least {MIN_PASSCODE_LEN} characters."
            ));
        }
        if self.paths.wallet().exists() {
            return self.fail("A wallet already exists on this device.");
        }
        let restoring = words.is_some_and(|w| !w.trim().is_empty());
        let seed = match words.filter(|w| !w.trim().is_empty()) {
            Some(w) => match decode_mnemonic_24(w) {
                Ok(s) => s,
                Err(e) => return self.fail(format!("Recovery phrase: {e}")),
            },
            None => xcr_sdk::new_master_seed(),
        };
        let key = match device_key(self.store()) {
            Ok(k) => k,
            Err(e) => return self.fail(format!("Couldn't use this phone's secure storage: {e}")),
        };
        let pass = wallet_passphrase(passcode, key.as_deref());
        let file = match xcr_sdk::seal_paired_wallet(&seed, &pass) {
            Ok(b) => b,
            Err(e) => return self.fail(format!("Couldn't encrypt wallet: {e}")),
        };
        if let Err(e) = write_atomic(&self.paths.wallet(), &file) {
            return self.fail(format!("Couldn't save wallet: {e}"));
        }
        // A biometric copy of an earlier wallet's seed must never unlock this one.
        if let Some(store) = self.store() {
            store.remove(BIOMETRIC_SEED);
        }

        let unlocked = UnlockedSeed::new(
            ZeroizingSeed::new(seed),
            read(&self.state).network.profile(),
        );
        let keys = *unlocked.as_bytes();
        let network = mutate(&self.state, |st| {
            st.initialized = true;
            st.device_bound = key.is_some();
            st.biometric_unlock = false;
            // A restored phrase was backed up already; a fresh one must be shown first.
            st.backup_confirmed = restoring;
            apply_identity(st, &unlocked);
            st.network
        });
        self.load_notebook(&keys, xcr_sdk::SlotRole::Alone);
        *self.seed.lock().unwrap() = Some(unlocked);
        self.save_settings();
        let _ = self.mining_poke.send(());

        // On the practice network, register the pocket so new users get starter coins to try
        // sending and trading with, as the desktop onboarding does.
        if network == Network::Testnet {
            self.request_practice_coins(&keys, false);
        }
        let _ = self.poke.send(());
    }

    /// Registers the pocket on the practice network, which grants 25 test XCR, as the desktop
    /// onboarding does. Runs in the background; says so if the network refuses, so an empty
    /// wallet isn't a mystery. `asked` is true when the user tapped the button.
    fn request_practice_coins(&self, seed: &[u8; 32], asked: bool) {
        let pk = xcr_sdk::pocket_keypair(seed).public_key();
        let ep = self.endpoint();
        let addr = read(&self.state).address;
        let state = Arc::clone(&self.state);
        let poke = self.poke.clone();
        let repaint = Arc::clone(&self.repaint);
        thread::spawn(move || {
            let res = xcr_net::rpc_call(
                ep,
                &NodeRpcRequest::RegisterPocket {
                    address: addr,
                    public_key: pk,
                    grant_from_miner: Amount::from_credits(25).unwrap_or(Amount::ZERO),
                    daily_limit: Amount::from_credits(250).unwrap_or(Amount::ZERO),
                },
                Duration::from_secs(4),
            );
            let failure = match res {
                Ok(NodeRpcResponse::PocketInfo { found: true, .. }) => None,
                Ok(NodeRpcResponse::Error(e)) => Some(e),
                Ok(other) => Some(format!("{other:?}")),
                Err(e) => Some(network_error(&e)),
            };
            match failure {
                None => {
                    if asked {
                        mutate(&state, |st| toast(st, "Practice XCR requested", true));
                    }
                    let _ = poke.send(());
                }
                Some(why) => {
                    log::warn!("practice coins refused: {why}");
                    mutate(&state, |st| {
                        toast(
                            st,
                            format!(
                                "The practice network didn't send starter XCR ({why}). Try again later from the Wallet screen."
                            ),
                            false,
                        );
                    });
                }
            }
            repaint();
        });
    }

    fn record_sent(&self, seed: &[u8; 32], to: &Recipient, amount: Amount, memo: &str) {
        self.books.current(&self.paths.data(), &self.state, |b| {
            b.record(seed, xcr_sdk::KIND_SENT, amount, to.as_str(), memo);
        });
        self.safety_after_send(seed, to.as_str(), amount);
    }

    /// Sends XCR through [`cli_send_to_recipient_with_seed`], which never falls back to a
    /// hashed, unspendable address (see `xcr_sdk::recipient`).
    fn send_xcr(&self, to: &Recipient, amount: Amount, memo: &str) {
        let Some(seed) = self.seed() else { return };
        if !self.spendable_check(amount.saturating_add(fee())) {
            return;
        }
        let shown = read(&self.state).show(amount);
        match cli_send_to_recipient_with_seed(
            &seed,
            to,
            amount,
            fee(),
            memo,
            now_secs(),
            self.endpoint(),
        ) {
            Ok(SafeSendOutcome::Private { .. }) => {
                self.record_sent(&seed, to, amount, memo);
                self.remember_paid(&seed, to.as_str());
                self.ok(format!("Sent {shown} privately to {}", short(to.as_str())));
            }
            Ok(SafeSendOutcome::FreeTransfer { .. }) => {
                self.record_sent(&seed, to, amount, memo);
                self.remember_paid(&seed, to.as_str());
                self.ok(format!("Sent {shown} to {}", short(to.as_str())));
            }
            Err(SafeSendError::Network(e)) => self.fail(network_error(&e)),
            Err(SafeSendError::Rejected(m)) => self.fail(m),
        }
    }
}

fn short(s: &str) -> String {
    if s.chars().count() <= 20 {
        s.to_owned()
    } else {
        let head: String = s.chars().take(14).collect();
        let tail: String = s
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{head}…{tail}")
    }
}

// ---------------------------------------------------------------------------------------------
// More ways to pay: limited keys, covered fees, pre-signed transfers, pay buttons and
// local-currency invoices. The logic is in `xcr_cli::payments`, shared with the desktop.
// ---------------------------------------------------------------------------------------------

impl Worker {
    fn payments(&self, action: xcr_cli::payments::PaymentsAction) {
        use xcr_cli::payments::{PaymentsCtx, run};
        let snap = read(&self.state);
        let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        let network = match snap.network {
            Network::Testnet => "practice",
            Network::Mainnet => "mainnet",
        };
        let ctx = PaymentsCtx {
            seed,
            node: self.endpoint(),
            dir: &self.paths.data(),
            network,
            now_unix: now_secs(),
        };
        // Background refreshes stay quiet when they fail; the screen keeps what it had.
        let quiet = action.is_background();
        let mut view = snap.payments.clone();
        let res = run(action, &ctx, &mut view);
        mutate(&self.state, |st| st.payments = view);
        match res {
            Ok(m) if !m.is_empty() => self.ok(m),
            Err(e) if !quiet => self.fail(e),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Poller
// ---------------------------------------------------------------------------------------------

struct Poller {
    paths: Arc<Paths>,
    books: Books,
    state: Shared,
    seed: SeedSlot,
    nodes: Nodes,
    foreground: Arc<AtomicBool>,
    repaint: Repaint,
}

const TICK: Duration = Duration::from_secs(4);
/// Every ten minutes or so, a short list of nodes asks for introductions.
const INTRODUCE_EVERY_TICKS: u64 = 150;
/// About every half minute, the balance is checked against a second node.
const CHECK_EVERY_TICKS: u64 = 8;

impl Poller {
    fn run(self, poke: mpsc::Receiver<()>) {
        let mut pool: Option<RpcPool> = None;
        let mut tick: u64 = 0;
        let mut not_mine: HashSet<Address> = HashSet::new();
        let mut scope: Option<(Address, Network)> = None;

        loop {
            match poke.recv_timeout(TICK) {
                Ok(()) => {
                    // A poke after resume or a network switch: start from a fresh socket.
                    if let Some(p) = pool.as_mut() {
                        p.reset();
                    }
                    tick = 0;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => tick += 1,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            if !self.foreground.load(Ordering::Relaxed) {
                continue;
            }
            let st = read(&self.state);
            if !st.ready() {
                continue;
            }
            // A short list asks for introductions now and then (built-in seeds only introduce).
            if tick.is_multiple_of(INTRODUCE_EVERY_TICKS) {
                self.nodes.introduce_if_short(st.network);
            }
            if pool.as_ref().is_none_or(|p| p.network() != st.network) {
                pool = Some(RpcPool::new(st.network, self.nodes.clone()));
            }
            let p = pool.as_mut().expect("pool set above");
            if scope != Some((st.address, st.network)) {
                not_mine.clear();
                scope = Some((st.address, st.network));
            }

            self.poll_balance(p, st.address, tick.is_multiple_of(CHECK_EVERY_TICKS));
            if tick.is_multiple_of(2) {
                self.poll_market(p, st.address);
                self.poll_swaps(p, st.address);
                safety::poll_legacy_status(&self.state, st.address, p.endpoint());
                let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
                cancellable::refresh(
                    &self.state,
                    &self.paths.dir,
                    st.address,
                    seed.as_ref(),
                    p.endpoint(),
                );
            }
            if tick.is_multiple_of(4) {
                self.sweep_incoming(p, &mut not_mine);
            }
            (self.repaint)();
        }
    }

    fn poll_balance(&self, p: &mut RpcPool, addr: Address, check: bool) {
        let telem = p.call(&NodeRpcRequest::GetNetworkTelemetry);
        let req = NodeRpcRequest::GetPocket { address: addr };
        let mut pocket = p.call(&req);
        if check && let Ok(mine) = pocket {
            pocket = Ok(checked_against_others(p, &req, mine));
        }
        let vault_wire = xcr_cli::vault_and_legacy_cli::fetch_vault_state(p.endpoint(), &addr);
        let endpoint = p.endpoint().to_string();
        let synced_vault = vault_wire.ok().map(|w| safety::vault_state_from_wire(&w));
        let vault_total = synced_vault
            .as_ref()
            .map(|v| {
                let pending = v
                    .pending
                    .iter()
                    .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount));
                v.balance.saturating_add(pending)
            })
            .unwrap_or_else(|| read(&self.state).total_in_vault());
        // Keep the tax history in step with the total XCR balance (Pocket + Safety Vault) so
        // moving funds into or out of your own Safety Vault isn't misread as an incoming payment.
        if let Ok(NodeRpcResponse::PocketInfo { found, balance, .. }) = &pocket
            && let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes())
        {
            let seen = if *found { *balance } else { Amount::ZERO }.saturating_add(vault_total);
            if let Some((kind, amount)) = self
                .books
                .current(&self.paths.data(), &self.state, |b| b.observe(&seed, seen))
            {
                safety::alert(&self.state, kind, amount);
            }
        }
        let saved_vault = mutate(&self.state, |st| {
            if st.address != addr {
                return None;
            }
            st.endpoint = endpoint;
            st.online = telem.is_ok() || pocket.is_ok();
            if let Ok(NodeRpcResponse::NetworkTelemetry { epoch, .. }) = telem {
                st.epoch = epoch.0;
            }
            let mut to_save = None;
            if let Some(v) = synced_vault {
                if st.vault != v {
                    to_save = Some((st.network, v.clone()));
                }
                st.vault = v;
            }
            let cur_vault_total = st.total_in_vault();
            if let Ok(NodeRpcResponse::PocketInfo { found, balance, .. }) = pocket {
                let pocket_bal = if found { balance } else { Amount::ZERO };
                let new = pocket_bal.saturating_add(cur_vault_total);
                if st.last_sync.is_some() && new > st.balance {
                    let delta = new.checked_sub(st.balance).unwrap_or(Amount::ZERO);
                    let shown = st.show(delta);
                    st.activity.push_front(Activity {
                        text: format!("Received +{shown}"),
                        ok: true,
                        at_unix: now_secs(),
                    });
                    st.activity.truncate(40);
                }
                st.balance = new;
                st.last_sync = Some(Instant::now());
            } else if to_save.is_some() {
                st.balance = st.available().saturating_add(cur_vault_total);
            }
            to_save
        });
        if let Some((net, v)) = saved_vault {
            save_vault_for_network(&self.paths, net, &v);
        }
    }

    fn poll_market(&self, p: &mut RpcPool, addr: Address) {
        if let Some(m) = fetch_market(p, addr) {
            mutate(&self.state, |st| st.market = m);
        }
    }

    /// Swap and fiat boards, and claims any incoming swap one of our secrets unlocks.
    fn poll_swaps(&self, p: &mut RpcPool, addr: Address) {
        let board = SwapBoard::fetch(addr, &mut |req| p.call(req));
        if let Some(htlcs) = &board.htlcs {
            let secrets = read(&self.state).swaps.local_secrets.clone();
            for (h, preimage) in claimable_htlcs(htlcs, &addr, &secrets) {
                if let Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) =
                    claim_htlc(h.escrow_id, preimage, p.endpoint())
                {
                    mutate(&self.state, |st| {
                        let shown = st.show(h.amount);
                        toast(st, format!("Swap complete: received {shown}"), true);
                    });
                }
            }
        }
        if !board.is_empty() {
            mutate(&self.state, |st| {
                let st = &mut *st;
                board.apply(&mut st.swaps, &mut st.fiat);
            });
        }
    }

    /// Finds and claims incoming private (stealth) payments.
    fn sweep_incoming(&self, p: &mut RpcPool, not_mine: &mut HashSet<Address>) {
        let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) else {
            return;
        };
        if let Ok((_, matches)) =
            cli_scan_and_claim_stealth_v2_with_seed(&seed, p.endpoint(), true, Some(not_mine))
        {
            for (_, amount, _, _, memo) in matches.iter().filter(|m| m.2) {
                self.books.current(&self.paths.data(), &self.state, |b| {
                    b.record(
                        &seed,
                        xcr_sdk::kind_for_private_payment(memo.as_deref()),
                        *amount,
                        "Private payment",
                        memo.as_deref().unwrap_or(""),
                    );
                });
                let kind = xcr_sdk::kind_for_private_payment(memo.as_deref());
                safety::alert(&self.state, kind, *amount);
            }
            let total = matches
                .iter()
                .filter(|m| m.2)
                .fold(Amount::ZERO, |s, m| s.saturating_add(m.1));
            if !total.is_zero() {
                mutate(&self.state, |st| {
                    let shown = st.show(total);
                    toast(st, format!("Received a private payment of {shown}"), true);
                });
            }
        }
    }
}
