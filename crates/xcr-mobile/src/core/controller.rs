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

use xcr_cli::{
    SafeSendError, SafeSendOutcome, cli_amm_liquidity_with_seed,
    cli_babel_asset_transfer_with_seed, cli_dex_cancel_order_with_seed,
    cli_dex_place_order_with_seed, cli_hybrid_smart_swap_with_seed, cli_register_handle_with_seed,
    cli_scan_and_claim_stealth_v2_with_seed, cli_send_to_recipient_with_seed,
    cli_transfer_native_asset_with_seed,
};
use xcr_crypto::domain_hash;
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    ZeroizingSeed, decode_mnemonic_24, encode_mnemonic_24, encrypt_wallet_seed,
    is_encrypted_wallet_bytes, open_wallet_bytes,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use super::market::fetch_market;
use super::net::{HealthySeed, Network, RpcPool};
use super::state::{Activity, Appearance, Snapshot};
use super::storage::{Paths, Settings, load_vault, save_vault, write_atomic};
use super::{AUTO_LOCK_AFTER_SECS, MIN_PASSCODE_LEN};
use xcr_sdk::Recipient;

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
    Lock,
    ConfirmBackup,
    SetAppearance(Appearance),
    SetHideFigures(bool),
    SetNetwork(Network),
    Refresh,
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
}

type Shared = Arc<Mutex<Arc<Snapshot>>>;
type SeedSlot = Arc<Mutex<Option<ZeroizingSeed>>>;
type Repaint = Arc<dyn Fn() + Send + Sync>;

pub struct Controller {
    state: Shared,
    cmd_tx: mpsc::Sender<Command>,
    poke_tx: mpsc::Sender<()>,
    seed: SeedSlot,
    foreground: Arc<AtomicBool>,
    backgrounded_at: Mutex<Option<Instant>>,
}

impl Controller {
    /// Loads the wallet from `data_dir` and starts the worker threads. `repaint` is called
    /// whenever the snapshot changes so the UI can redraw.
    pub fn start(data_dir: std::path::PathBuf, repaint: Repaint) -> Self {
        let paths = Arc::new(Paths::new(data_dir));
        let settings = Settings::load(&paths);

        let mut init = Snapshot {
            appearance: settings.appearance,
            hide_figures: settings.hide_figures,
            network: settings.network,
            handle: settings.handle.clone(),
            backup_confirmed: settings.backup_confirmed,
            ..Snapshot::default()
        };
        load_vault(&paths, &mut init.vault);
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
            apply_identity(&mut init, s.as_bytes());
            *seed.lock().unwrap() = Some(s);
        }

        let state: Shared = Arc::new(Mutex::new(Arc::new(init)));
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>();
        let (poke_tx, poke_rx) = mpsc::channel::<()>();
        let foreground = Arc::new(AtomicBool::new(true));
        let healthy = HealthySeed::default();

        {
            let w = Worker {
                paths: Arc::clone(&paths),
                state: Arc::clone(&state),
                seed: Arc::clone(&seed),
                healthy: healthy.clone(),
                poke: poke_tx.clone(),
                repaint: Arc::clone(&repaint),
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
                state: Arc::clone(&state),
                seed: Arc::clone(&seed),
                healthy,
                foreground: Arc::clone(&foreground),
                repaint,
            };
            thread::Builder::new()
                .name("xcr-poller".into())
                .spawn(move || p.run(poke_rx))
                .expect("spawn poller thread");
        }

        Self {
            state,
            cmd_tx,
            poke_tx,
            seed,
            foreground,
            backgrounded_at: Mutex::new(None),
        }
    }

    /// A controller that only shows `snapshot`: no threads, no network, no wallet file.
    /// Commands are dropped. Used for UI screenshots and the demo mode of the preview.
    pub fn offline(snapshot: Snapshot) -> Self {
        let (cmd_tx, _) = mpsc::channel();
        let (poke_tx, _) = mpsc::channel();
        Self {
            state: Arc::new(Mutex::new(Arc::new(snapshot))),
            cmd_tx,
            poke_tx,
            seed: Arc::new(Mutex::new(None)),
            foreground: Arc::new(AtomicBool::new(true)),
            backgrounded_at: Mutex::new(None),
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
            .map(|s| encode_mnemonic_24(s.as_bytes()))
    }

    /// Called by the runner on `Suspended` / `Resumed`. Polling stops in the background, and
    /// an encrypted wallet locks itself if the app was away for longer than
    /// [`AUTO_LOCK_AFTER_SECS`].
    pub fn set_foreground(&self, fg: bool) {
        self.foreground.store(fg, Ordering::Relaxed);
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
    });
    st.activity.truncate(40);
    st.toast = Some((text, ok, Instant::now()));
}

fn apply_identity(st: &mut Snapshot, seed: &[u8; 32]) {
    let kp = xcr_sdk::pocket_keypair(seed);
    let addr = kp.address();
    st.address = addr;
    st.short_address = addr.short_hex();
    st.full_address_hex = Hash32(addr.0).to_hex();
    st.stealth_uri = xcr_sdk::stealth_keypair(seed).meta_address().to_uri();
    st.locked = false;
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn salt16(tag: &str) -> [u8; 16] {
    let h = domain_hash(tag, &[&xcr_crypto::os_random_32()]).0;
    let mut s = [0u8; 16];
    s.copy_from_slice(&h[..16]);
    s
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

/// Collapses the `ContractReceipt` pattern every DEX call returns into `Ok(message)` / `Err(why)`.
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
    state: Shared,
    seed: SeedSlot,
    healthy: HealthySeed,
    poke: mpsc::Sender<()>,
    repaint: Repaint,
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

    fn seed(&self) -> Option<[u8; 32]> {
        let s = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        if s.is_none() {
            self.fail("Unlock your wallet first.");
        }
        s
    }

    fn endpoint(&self) -> std::net::SocketAddr {
        self.healthy.get(read(&self.state).network)
    }

    fn save_settings(&self) {
        let st = read(&self.state);
        Settings {
            appearance: st.appearance,
            hide_figures: st.hide_figures,
            network: st.network,
            handle: st.handle.clone(),
            backup_confirmed: st.backup_confirmed,
        }
        .save(&self.paths);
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
            Command::Unlock { .. } => Some("Unlocking…"),
            Command::Send { .. } | Command::SendAsset { .. } => Some("Sending…"),
            Command::Swap { .. } => Some("Swapping…"),
            Command::PlaceOrder { .. } | Command::CancelOrder { .. } => Some("Updating orders…"),
            Command::AddLiquidity { .. } | Command::RemoveLiquidity { .. } => {
                Some("Updating liquidity…")
            }
            Command::ClaimHandle(_) => Some("Registering handle…"),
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

            Command::Unlock { passcode } => {
                let Ok(raw) = fs::read(self.paths.wallet()) else {
                    return self.fail("No wallet on this device.");
                };
                match open_wallet_bytes(&raw, Some(&passcode)) {
                    Ok(s) => {
                        mutate(&self.state, |st| apply_identity(st, s.as_bytes()));
                        *self.seed.lock().unwrap() = Some(s);
                        let _ = self.poke.send(());
                    }
                    Err(_) => self.fail("Wrong passcode."),
                }
            }

            Command::Lock => {
                *self.seed.lock().unwrap() = None;
                mutate(&self.state, |st| {
                    st.locked = true;
                    st.busy = None;
                });
            }

            Command::ConfirmBackup => {
                mutate(&self.state, |st| st.backup_confirmed = true);
                self.save_settings();
            }
            Command::SetAppearance(v) => {
                mutate(&self.state, |st| st.appearance = v);
                self.save_settings();
            }
            Command::SetHideFigures(v) => {
                mutate(&self.state, |st| st.hide_figures = v);
                self.save_settings();
            }
            Command::SetNetwork(n) => {
                mutate(&self.state, |st| {
                    st.network = n;
                    st.balance = Amount::ZERO;
                    st.market = Default::default();
                    st.online = false;
                    st.last_sync = None;
                });
                self.save_settings();
                let _ = self.poke.send(());
            }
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
                let salt = salt16("XCR.MOBILE.ASSET_XFER.V1");
                let res = if fee_in_asset {
                    cli_babel_asset_transfer_with_seed(
                        &seed,
                        &asset_id.to_hex(),
                        to.trim(),
                        units,
                        1,
                        salt,
                        ep,
                    )
                } else {
                    cli_transfer_native_asset_with_seed(
                        &seed,
                        &asset_id.to_hex(),
                        to.trim(),
                        units,
                        salt,
                        ep,
                    )
                };
                match receipt(res) {
                    Ok(_) => self.ok(format!("Sent {units} {ticker}")),
                    Err(e) => self.fail(format!("{ticker} transfer failed: {e}")),
                }
            }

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
                let res = cli_hybrid_smart_swap_with_seed(
                    &seed,
                    &asset_id.to_hex(),
                    buy_asset,
                    amount_in,
                    min_out,
                    salt16("XCR.MOBILE.SWAP.V1"),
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
                let res = cli_dex_place_order_with_seed(
                    &seed,
                    &asset_id.to_hex(),
                    sell_asset,
                    units,
                    price_bits,
                    immediate_or_cancel,
                    salt16("XCR.MOBILE.DEX_ORDER.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("{ticker} order placed: {m}")),
                    Err(e) => self.fail(format!("{ticker} order failed: {e}")),
                }
            }

            Command::CancelOrder { order_id } => {
                let Some(seed) = self.seed() else { return };
                match receipt(cli_dex_cancel_order_with_seed(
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
                let res = cli_amm_liquidity_with_seed(
                    &seed,
                    false,
                    &asset_id.to_hex(),
                    xcr,
                    units,
                    salt16("XCR.MOBILE.AMM_LP.V1"),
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
                let res = cli_amm_liquidity_with_seed(
                    &seed,
                    true,
                    &asset_id.to_hex(),
                    Amount::ZERO,
                    lp_shares,
                    salt16("XCR.MOBILE.AMM_LP.V1"),
                    self.endpoint(),
                );
                match receipt(res) {
                    Ok(m) => self.ok(format!("Withdrew from XCR/{ticker}: {m}")),
                    Err(e) => self.fail(format!("Couldn't withdraw liquidity: {e}")),
                }
            }

            Command::VaultDeposit(amt) => {
                if amt.is_zero() || !self.spendable_check(amt) {
                    return;
                }
                let vault = mutate(&self.state, |st| {
                    st.vault.balance = st.vault.balance.saturating_add(amt);
                    let msg = format!("Moved {} into the Safety Vault", st.show(amt));
                    toast(st, msg, true);
                    st.vault.clone()
                });
                save_vault(&self.paths, &vault);
            }

            Command::VaultWithdraw(amt) => {
                let res = mutate(&self.state, |st| {
                    let dest = st.address;
                    match st.vault.queue_withdrawal(dest, amt, now_ms()) {
                        Ok(id) => {
                            toast(st, format!("Withdrawal #{id} unlocks in 24 hours"), true);
                            Some(st.vault.clone())
                        }
                        Err(e) => {
                            toast(st, format!("Safety Vault: {e}"), false);
                            None
                        }
                    }
                });
                if let Some(v) = res {
                    save_vault(&self.paths, &v);
                }
            }

            Command::VaultUndo(id) => {
                let res = mutate(&self.state, |st| match st.vault.emergency_cancel(id) {
                    Ok(back) => {
                        let msg = format!("Cancelled. {} is back in the vault", st.show(back));
                        toast(st, msg, true);
                        Some(st.vault.clone())
                    }
                    Err(e) => {
                        toast(st, format!("Couldn't cancel: {e}"), false);
                        None
                    }
                });
                if let Some(v) = res {
                    save_vault(&self.paths, &v);
                }
            }

            Command::ClaimHandle(h) => {
                let Some(seed) = self.seed() else { return };
                match cli_register_handle_with_seed(&seed, &h, self.endpoint()) {
                    Ok((shown, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                        mutate(&self.state, |st| st.handle = shown.clone());
                        self.save_settings();
                        self.ok(format!("{shown} is yours"));
                    }
                    Ok((_, NodeRpcResponse::ContractReceipt { message, .. })) => self.fail(message),
                    Ok(_) => self.fail("Unexpected reply from node."),
                    Err(e) => self.fail(network_error(&e)),
                }
            }
        }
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
            None => domain_hash("XCR.MOBILE.NEW_WALLET.V1", &[&xcr_crypto::os_random_32()]).0,
        };
        let file = match encrypt_wallet_seed(&seed, passcode, xcr_crypto::os_random_16(), 1) {
            Ok(b) => b,
            Err(e) => return self.fail(format!("Couldn't encrypt wallet: {e}")),
        };
        if let Err(e) = write_atomic(&self.paths.wallet(), &file) {
            return self.fail(format!("Couldn't save wallet: {e}"));
        }

        let network = mutate(&self.state, |st| {
            st.initialized = true;
            // A restored phrase was backed up already; a fresh one must be shown first.
            st.backup_confirmed = restoring;
            apply_identity(st, &seed);
            st.network
        });
        *self.seed.lock().unwrap() = Some(ZeroizingSeed::new(seed));
        self.save_settings();

        // On the practice network, register the pocket so new users get starter coins to try
        // sending and trading with, as the desktop onboarding does.
        if network == Network::Testnet {
            let st = read(&self.state);
            let pk = xcr_sdk::pocket_keypair(&seed).public_key();
            let ep = self.endpoint();
            let addr = st.address;
            thread::spawn(move || {
                let _ = xcr_net::rpc_call(
                    ep,
                    &NodeRpcRequest::RegisterPocket {
                        address: addr,
                        public_key: pk,
                        grant_from_miner: Amount::from_credits(25).unwrap_or(Amount::ZERO),
                        daily_limit: Amount::from_credits(250).unwrap_or(Amount::ZERO),
                    },
                    Duration::from_secs(4),
                );
            });
        }
        let _ = self.poke.send(());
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
                self.ok(format!("Sent {shown} privately to {}", short(to.as_str())));
            }
            Ok(SafeSendOutcome::FreeTransfer { .. }) => {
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
// Poller
// ---------------------------------------------------------------------------------------------

struct Poller {
    paths: Arc<Paths>,
    state: Shared,
    seed: SeedSlot,
    healthy: HealthySeed,
    foreground: Arc<AtomicBool>,
    repaint: Repaint,
}

const TICK: Duration = Duration::from_secs(4);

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
            if pool.as_ref().is_none_or(|p| p.network() != st.network) {
                pool = Some(RpcPool::new(st.network, self.healthy.clone()));
            }
            let p = pool.as_mut().expect("pool set above");
            if scope != Some((st.address, st.network)) {
                not_mine.clear();
                scope = Some((st.address, st.network));
            }

            self.poll_balance(p, st.address);
            if tick.is_multiple_of(2) {
                self.poll_market(p, st.address);
            }
            if tick.is_multiple_of(4) {
                self.sweep_incoming(p, &mut not_mine);
            }
            self.release_matured_vault();
            (self.repaint)();
        }
    }

    fn poll_balance(&self, p: &mut RpcPool, addr: Address) {
        let telem = p.call(&NodeRpcRequest::GetNetworkTelemetry);
        let pocket = p.call(&NodeRpcRequest::GetPocket { address: addr });
        let endpoint = p.endpoint().to_string();
        mutate(&self.state, |st| {
            st.endpoint = endpoint;
            st.online = telem.is_ok() || pocket.is_ok();
            if let Ok(NodeRpcResponse::NetworkTelemetry { epoch, .. }) = telem {
                st.epoch = epoch.0;
            }
            if let Ok(NodeRpcResponse::PocketInfo { found, balance, .. }) = pocket {
                let new = if found { balance } else { Amount::ZERO };
                if st.last_sync.is_some() && new > st.balance {
                    let delta = new.checked_sub(st.balance).unwrap_or(Amount::ZERO);
                    let shown = st.show(delta);
                    st.activity.push_front(Activity {
                        text: format!("Received +{shown}"),
                        ok: true,
                    });
                    st.activity.truncate(40);
                }
                st.balance = new;
                st.last_sync = Some(Instant::now());
            }
        });
    }

    fn poll_market(&self, p: &mut RpcPool, addr: Address) {
        if let Some(m) = fetch_market(p, addr) {
            mutate(&self.state, |st| st.market = m);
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

    fn release_matured_vault(&self) {
        let changed = mutate(&self.state, |st| {
            let matured = st.vault.release_matured(now_ms());
            if matured.is_empty() {
                return None;
            }
            let sum = matured
                .iter()
                .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount));
            let shown = st.show(sum);
            toast(
                st,
                format!("{shown} left the Safety Vault and is spendable"),
                true,
            );
            Some(st.vault.clone())
        });
        if let Some(v) = changed {
            save_vault(&self.paths, &v);
        }
    }
}
