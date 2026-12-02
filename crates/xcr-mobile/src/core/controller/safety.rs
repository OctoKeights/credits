//! The Safeguards screen's commands, On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian
//! Cancel), Heartbeat Legacy Splits + 1-Tap Live Veto, Shamir `k`-of-`n` Guardian Share backups,
//! and the duress PIN's decoy session.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The wallet-side logic is shared with `xcr-cli` and `xcr-desktop` in
//! `xcr_cli::vault_and_legacy_cli`, `xcr_cli::wallet_safety`, and `xcr_cli::duress_pin`.

use std::net::SocketAddr;

use xcr_cli::duress_pin::{remove_duress_pin, set_duress_pin, unlock_and_pair};
use xcr_cli::guardian::{GuardianAction, GuardianStatus};
use xcr_cli::payments::PaymentsCtx;
use xcr_cli::vault_and_legacy_cli::{
    build_legacy_policy_from_specs, cancel_legacy_claim_with_seed, export_executor_card,
    fetch_legacy_owner_status, fetch_vault_state, heartbeat_ping_with_seed,
    parse_legacy_recipient_specs, scan_and_optionally_claim_finalized_legacies_with_seed,
    set_legacy_policy_with_seed, vault_deposit_with_seed, vault_emergency_cancel_with_seed,
    vault_queue_withdrawal_with_seed,
};
use xcr_cli::wallet_safety::{self, SafetyAction, SafetyView, notebook_path};
use xcr_crypto::os_random_32;
use xcr_net::VaultInfoWire;
use xcr_sdk::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, DuressError, MIN_DURESS_PIN_LEN, OpenedWallet, ShamirShare,
    SlotRole, UnlockedSeed, WalletNotebook, ZeroizingSeed, combine_secret_shamir,
    decode_mnemonic_24, encode_mnemonic_24, is_paired_wallet_bytes, open_paired_wallet,
    reseal_slot, seal_paired_wallet, split_secret_shamir,
};
use xcr_types::{Address, Amount, Hash32, PendingWithdrawal, VaultState};

use super::{
    Shared, Worker, apply_identity, fee, mutate, network_error, now_secs, read, receipt, toast,
};
use crate::core::net::Network;
use crate::core::secure::{DEVICE_KEY, device_key, wallet_passphrase};
use crate::core::state::{LegacyView, ShamirCombineOutcome, ShamirView, Snapshot};
use crate::core::storage::{
    Paths, Settings, load_network_handle, load_vault_for_network, save_network_handle,
    save_vault_for_network, write_atomic,
};

/// 60-second epochs per UTC day (`1,440`).
pub const EPOCHS_PER_DAY: u64 = 1_440;
/// Public-network Legacy Split inactivity bounds in days (`LegacyWindowRules::PUBLIC`).
pub const LEGACY_INACTIVITY_DAYS_RANGE: (u64, u64) = (30, 1_825);
/// Public-network Legacy Split grace bounds in days (`LegacyWindowRules::PUBLIC`).
pub const LEGACY_GRACE_DAYS_RANGE: (u64, u64) = (30, 90);

/// What the Safeguards screen asks for.
#[derive(Debug)]
pub enum SafetyCommand {
    Notebook(SafetyAction),
    SetDuressPin {
        passcode: String,
        pin: String,
        decoy_words: String,
    },
    RemoveDuressPin {
        passcode: String,
    },
    /// Queries live on-chain `VaultState` and `LegacyOwnerStatusWire` for the active wallet.
    RefreshVaultAndLegacy,
    /// Deposits `amount` into the on-chain Safety Vault (`timelock_ms == 0` uses 24h default).
    VaultDeposit {
        amount: Amount,
        timelock_ms: u64,
    },
    /// Queues a time-locked withdrawal of `amount` from the Safety Vault to `destination`
    /// (empty string sends back to this wallet's own Pocket).
    VaultQueueWithdrawal {
        amount: Amount,
        destination: String,
    },
    /// Immediately cancels queued withdrawal `withdrawal_id` (zero network fee), signing with this
    /// phone's active WOTS+ Guardian key if ready or falling back to owner hybrid signature.
    VaultEmergencyCancel {
        withdrawal_id: u64,
    },
    /// Saves a stealth-blinded multi-recipient Heartbeat Legacy Split policy.
    SaveLegacyPolicy {
        recipients_spec: String,
        inactivity_days: u64,
        grace_days: u64,
    },
    /// Clears the wallet's Heartbeat Legacy Split policy on-chain.
    ClearLegacyPolicy,
    /// Zero-fee 1-tap owner Heartbeat Check-In resetting `last_active_epoch`.
    HeartbeatPing,
    /// Zero-fee 1-tap Live Veto aborting an active Legacy claim during its grace window.
    CancelLegacyClaim,
    /// Exports `(owner_address, xcrlegacy1_...)` so an executor can sweep shielded pool notes
    /// after finalization without ever holding spend authority.
    ExportExecutorCard,
    /// Hides the exported Executor Card from memory.
    DismissExecutorCard,
    /// Scans **strictly finalized** Legacy distributions (`finalized_epoch.is_some()`), decrypting
    /// 512-byte personal notes and claiming stealth shares addressed to this wallet.
    CheckFinalizedLegacyGifts,
    /// Splits the unlocked master seed into `total_shares` (`n`) Shamir Guardian Shares with
    /// reconstruction threshold `threshold` (`k`).
    SplitShamirShares {
        threshold: u8,
        total_shares: u8,
    },
    /// Parses and combines `k` `xcrshare1_...` Guardian Share URIs via `combine_secret_shamir`.
    CombineShamirShares {
        raw_shares: String,
    },
    /// Clears generated or reconstructed Shamir share material from memory.
    ClearShamir,
}

impl SafetyCommand {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::VaultDeposit { .. } => Some("Moving into Safety Vault…"),
            Self::VaultQueueWithdrawal { .. } => Some("Queueing withdrawal…"),
            Self::VaultEmergencyCancel { .. } => Some("Cancelling withdrawal…"),
            Self::SaveLegacyPolicy { .. } => Some("Saving Legacy Split plan…"),
            Self::ClearLegacyPolicy => Some("Clearing Legacy Split plan…"),
            Self::HeartbeatPing => Some("Checking in…"),
            Self::CancelLegacyClaim => Some("Cancelling Legacy claim…"),
            Self::CheckFinalizedLegacyGifts => Some("Checking finalized Legacy gifts…"),
            _ => None,
        }
    }
}

/// Converts an on-chain [`VaultInfoWire`] RPC snapshot into a [`VaultState`].
pub fn vault_state_from_wire(info: &VaultInfoWire) -> VaultState {
    let pending: Vec<PendingWithdrawal> = info
        .pending
        .iter()
        .map(
            |&(id, destination, amount, unlock_at_ms)| PendingWithdrawal {
                id,
                destination,
                amount,
                unlock_at_ms,
            },
        )
        .collect();
    let next_id = pending
        .iter()
        .map(|w| w.id)
        .max()
        .map_or(1, |m| m.saturating_add(1));
    let tl = if info.timelock_ms == 0 {
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        info.timelock_ms
    };
    let mut v = VaultState::new(
        info.balance,
        tl,
        u8::from(info.has_active_guardian),
        Hash32::ZERO,
    );
    v.next_withdrawal_id = next_id;
    v.pending = pending;
    v
}

/// Parses whitespace-, newline-, comma-, or semicolon-separated `xcrshare1_...` Guardian Share
/// URIs and reconstructs the 32-byte secret via [`combine_secret_shamir`].
pub fn parse_and_combine_shamir_uris(
    raw: &str,
) -> Result<(ZeroizingSeed, Vec<ShamirShare>), String> {
    let shares: Vec<ShamirShare> = raw
        .split(['\n', '\r', ';', ',', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|uri| ShamirShare::from_uri(uri).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let secret = combine_secret_shamir(&shares).map_err(|e| e.to_string())?;
    Ok((secret, shares))
}

/// Cleanly resets and re-scopes all network-dependent account, balance, Safety Vault, Legacy Split,
/// `@handle`, swap, market, and panel state when switching between Practice (`Testnet`) and
/// `Mainnet`, so Testnet state never bleeds into Mainnet views.
pub(super) fn reset_network_scoped_state(
    paths: &Paths,
    st: &mut Snapshot,
    target_network: Network,
    unlocked: Option<&UnlockedSeed>,
) {
    if st.network != target_network && !st.handle.is_empty() {
        save_network_handle(paths, st.network, &st.handle);
    }
    let saved_settings = Settings::load(paths);
    st.network = target_network;
    st.handle = load_network_handle(paths, target_network, &saved_settings);
    st.vault = VaultState::new(
        Amount::ZERO,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        2,
        Hash32::ZERO,
    );
    load_vault_for_network(paths, target_network, &mut st.vault);
    st.balance = st.total_in_vault();
    st.legacy = LegacyView::default();
    st.shamir = ShamirView::default();
    st.market = Default::default();
    st.swaps = xcr_cli::swaps::AtomicSwapSnapshot {
        local_secrets: xcr_cli::swaps::load_swap_secrets(&paths.data()),
        ..Default::default()
    };
    st.fiat = xcr_cli::swaps::P2pFiatSnapshot {
        escrows: xcr_cli::swaps::load_fiat_escrows(&paths.data()),
        ..Default::default()
    };
    st.online = false;
    st.endpoint.clear();
    st.epoch = 0;
    st.last_sync = None;
    st.activity.clear();
    st.ownership = Default::default();
    st.payments = Default::default();
    st.merchant = Default::default();
    st.together = Default::default();
    st.offline = Default::default();
    st.family = Default::default();
    st.guardian = Default::default();
    st.cancellable = Default::default();
    st.mining.epoch = None;
    st.mining.hashes_per_sec = 0.0;
    st.mining.last_message.clear();
    st.safety.alerts.clear();
    st.safety.unseen = 0;
    st.safety.send_envelope = None;

    if let Some(s) = unlocked {
        apply_identity(st, s);
        reload_notebook(paths, st, s.as_bytes());
    } else {
        st.address = Address::default();
        st.short_address.clear();
        st.full_address_hex.clear();
        st.stealth_uri.clear();
        st.stealth_code.clear();
        st.trade_key_hex.clear();
    }
}

/// Background poller hook: queries metadata-only `LegacyOwnerStatusWire` for `owner`.
pub(super) fn poll_legacy_status(state: &Shared, owner: Address, node: SocketAddr) {
    if let Ok(status) = fetch_legacy_owner_status(&owner, node) {
        mutate(state, |st| {
            if st.address == owner {
                st.legacy.status = status;
                st.legacy.synced = true;
            }
        });
    }
}

fn mainnet(st: &Snapshot) -> bool {
    st.network == Network::Mainnet
}

/// Loads the wallet's notebook into the snapshot after an unlock.
pub(super) fn load_view(paths: &Paths, st: &mut Snapshot, seed: &[u8; 32], role: SlotRole) {
    st.safety = SafetyView {
        notebook: WalletNotebook::load(&notebook_path(&paths.data(), st.address), seed),
        duress_on: role == SlotRole::Guarded,
        ..SafetyView::default()
    };
}

/// After switching network: the notebook of the wallet's address there (keys and addresses are
/// per network). The rest of the session stays as it is.
pub(super) fn reload_notebook(paths: &Paths, st: &mut Snapshot, seed: &[u8; 32]) {
    st.safety.notebook = WalletNotebook::load(&notebook_path(&paths.data(), st.address), seed);
}

/// Forgets everything shown for the wallet that was open, for a decoy session that must start
/// from nothing.
pub(super) fn clear_wallet_view(st: &mut Snapshot) {
    let fresh = Snapshot::default();
    st.handle = fresh.handle;
    st.balance = fresh.balance;
    st.vault = fresh.vault;
    st.swaps = fresh.swaps;
    st.fiat = fresh.fiat;
    st.activity = fresh.activity;
    st.wallet_move = fresh.wallet_move;
    st.ownership = fresh.ownership;
    st.payments = fresh.payments;
    st.merchant = fresh.merchant;
    st.together = fresh.together;
    st.offline = fresh.offline;
    st.family = fresh.family;
    st.guardian = fresh.guardian;
    st.safety = fresh.safety;
    st.legacy = fresh.legacy;
    st.shamir = fresh.shamir;
    st.cancellable = fresh.cancellable;
    st.last_sync = None;
    // A decoy made on this phone was never "backed up" here; don't nag about it.
    st.backup_confirmed = true;
}

/// After a decoy session: the real wallet's saved settings and files again.
pub(super) fn restore_real_view(paths: &Paths, st: &mut Snapshot) {
    clear_wallet_view(st);
    let s = Settings::load(paths);
    st.backup_confirmed = s.backup_confirmed;
    st.appearance = s.appearance;
    st.hide_figures = s.hide_figures;
    st.network = s.network;
    st.handle = load_network_handle(paths, s.network, &s);
    load_vault_for_network(paths, s.network, &mut st.vault);
    st.balance = st.total_in_vault();
    st.swaps.local_secrets = xcr_cli::swaps::load_swap_secrets(&paths.dir);
    st.fiat.escrows = xcr_cli::swaps::load_fiat_escrows(&paths.dir);
}

/// After the history noticed a balance change, or a private payment came in.
pub(super) fn alert(state: &Shared, kind: &str, amount: Amount) {
    mutate(state, |st| {
        if let Some(text) = wallet_safety::after_balance_change(&mut st.safety, kind, amount) {
            toast(st, text, true);
        }
    });
}

impl Worker {
    /// Opens the wallet file with the passcode, bound to this device's key if it is, and says
    /// which wallet opened. An older one-slot file becomes two-slot on the way, and an older
    /// wallet that isn't bound yet gets bound.
    pub(super) fn open_with_role(&self, passcode: &str) -> Result<OpenedWallet, String> {
        let path = self.paths.wallet();
        if !path.exists() {
            return Err("No wallet on this device.".into());
        }
        if !read(&self.state).device_bound {
            let o = unlock_and_pair(&path, passcode).map_err(|_| "Wrong passcode.")?;
            if !o.role.is_decoy() {
                self.bind_to_device(&o, passcode);
            }
            return Ok(o);
        }
        let store = self.store().ok_or(
            "This wallet is tied to secure storage this app can't reach. \
             Restore it from your recovery phrase.",
        )?;
        let key = store
            .get(DEVICE_KEY, "")
            .map_err(|e| format!("Couldn't read this phone's secure storage: {e}"))?
            .ok_or(
                "This phone's secure storage no longer has the key for this wallet. \
                 Restore it from your recovery phrase.",
            )?;
        // A decoy added before the wallet was bound to this phone opens with the PIN alone.
        unlock_and_pair(&path, &wallet_passphrase(passcode, Some(&key)))
            .or_else(|_| unlock_and_pair(&path, passcode))
            .map_err(|_| "Wrong passcode.".into())
    }

    /// Re-encrypts the wallet's own slot so it only opens on this device, leaving the other slot
    /// (random bytes or the decoy) as it is. Best effort: without a store, or if it fails, the
    /// wallet stays passcode-only and still works.
    pub(super) fn bind_to_device(&self, opened: &OpenedWallet, passcode: &str) {
        let Ok(Some(key)) = device_key(self.store()) else {
            return;
        };
        let pass = wallet_passphrase(passcode, Some(&key));
        let seed = opened.seed.as_bytes();
        let raw = std::fs::read(self.paths.wallet()).unwrap_or_default();
        let file = match opened.slot {
            Some(slot) if is_paired_wallet_bytes(&raw) => {
                reseal_slot(&raw, slot, seed, &pass, opened.role)
            }
            _ => seal_paired_wallet(seed, &pass),
        };
        let Ok(file) = file else { return };
        // Check the new file opens before replacing the old one.
        if open_paired_wallet(&file, &pass).is_ok_and(|o| o.seed.as_bytes() == seed)
            && write_atomic(&self.paths.wallet(), &file).is_ok()
        {
            mutate(&self.state, |st| st.device_bound = true);
            self.save_settings();
        }
    }

    /// The passphrase this wallet's file is sealed with for `passcode`.
    fn sealing_pass(&self, passcode: &str) -> Result<String, String> {
        if !read(&self.state).device_bound {
            return Ok(passcode.to_owned());
        }
        let key = device_key(self.store())
            .map_err(|e| format!("Couldn't use this phone's secure storage: {e}"))?;
        Ok(wallet_passphrase(passcode, key.as_deref()))
    }

    /// Starts or ends the decoy session for what just opened, and loads its notebook.
    pub(super) fn begin_session(&self, role: SlotRole) {
        if role.is_decoy() {
            self.paths.begin_decoy();
        } else {
            self.paths.end_decoy();
        }
        mutate(&self.state, |st| {
            if role.is_decoy() {
                clear_wallet_view(st);
            }
        });
    }

    /// After the identity is applied: the notebook for this wallet.
    pub(super) fn load_notebook(&self, seed: &[u8; 32], role: SlotRole) {
        mutate(&self.state, |st| load_view(&self.paths, st, seed, role));
    }

    /// On lock: ends a decoy session and puts the real wallet's view back.
    pub(super) fn end_session(&self) {
        let was_decoy = self.paths.end_decoy();
        mutate(&self.state, |st| {
            st.safety = SafetyView::default();
            st.shamir = ShamirView::default();
            st.legacy.executor_card = None;
            if was_decoy {
                restore_real_view(&self.paths, st);
            }
        });
    }

    fn save_notebook(&self, seed: &[u8; 32]) {
        let st = read(&self.state);
        let path = notebook_path(&self.paths.data(), st.address);
        let _ = st.safety.notebook.save(&path, seed);
    }

    /// After a send went through: remember the recipient, fill the envelope, raise alerts.
    pub(super) fn safety_after_send(&self, seed: &[u8; 32], to: &str, amount: Amount) {
        mutate(&self.state, |st| {
            let main = mainnet(st);
            wallet_safety::after_send(&mut st.safety, to, amount, main);
        });
        self.save_notebook(seed);
    }

    /// Refreshes on-chain `VaultState` and `LegacyOwnerStatusWire` right after a Vault or Legacy
    /// transaction is accepted.
    pub(super) fn sync_vault_and_legacy(&self, seed: &[u8; 32], node: SocketAddr) {
        let owner = xcr_sdk::pocket_keypair(seed).address();
        let vault_opt = fetch_vault_state(node, &owner)
            .ok()
            .map(|w| vault_state_from_wire(&w));
        let legacy_opt = fetch_legacy_owner_status(&owner, node).ok();
        mutate(&self.state, |st| {
            if st.address != owner {
                return;
            }
            if let Some(new_vault) = vault_opt {
                let prev_spendable = st.available();
                st.vault = new_vault;
                st.balance = prev_spendable.saturating_add(st.total_in_vault());
                save_vault_for_network(&self.paths, st.network, &st.vault);
            }
            if let Some(status) = legacy_opt {
                st.legacy.status = status;
                st.legacy.synced = true;
            }
        });
    }

    fn guardian_ready_on_device(&self, ctx: &PaymentsCtx<'_>) -> bool {
        let mut g_view = read(&self.state).guardian.clone();
        if xcr_cli::guardian::run(GuardianAction::Refresh, ctx, &mut g_view).is_ok() {
            let ready = matches!(g_view.status, GuardianStatus::Ready { .. });
            mutate(&self.state, |st| st.guardian = g_view);
            ready
        } else {
            matches!(g_view.status, GuardianStatus::Ready { .. })
        }
    }

    pub(super) fn vault_deposit(&self, amount: Amount, timelock_ms: u64) {
        let Some(seed) = self.seed() else { return };
        let tx_fee = fee();
        if amount.is_zero() || !self.spendable_check(amount.saturating_add(tx_fee)) {
            return;
        }
        let ep = self.endpoint();
        let tl = if timelock_ms == 0 {
            DEFAULT_SAFETY_VAULT_TIMELOCK_MS
        } else {
            timelock_ms
        };
        match receipt(vault_deposit_with_seed(&seed, amount, tl, tx_fee, ep)) {
            Ok(_) => {
                self.books.current(&self.paths.data(), &self.state, |b| {
                    b.record(
                        &seed,
                        xcr_sdk::KIND_MOVED_OUT,
                        amount,
                        "Safety Vault",
                        "Safety Vault deposit",
                    );
                });
                self.sync_vault_and_legacy(&seed, ep);
                let shown = read(&self.state).show(amount);
                self.ok(format!("Moved {shown} into the Safety Vault"));
            }
            Err(e) => self.fail(format!("Safety Vault deposit failed: {e}")),
        }
    }

    pub(super) fn vault_queue_withdrawal(&self, amount: Amount, destination: &str) {
        let Some(seed) = self.seed() else { return };
        let st = read(&self.state);
        if amount.is_zero() {
            return self.fail("Enter a withdrawal amount.");
        }
        if amount > st.vault.balance {
            return self.fail(format!(
                "More than is in the Safety Vault ({} available).",
                st.show(st.vault.balance)
            ));
        }
        let ep = self.endpoint();
        let dest_trimmed = destination.trim();
        let dest_addr = if dest_trimmed.is_empty() {
            st.address
        } else {
            match xcr_cli::cli_resolve_pocket_address(dest_trimmed, ep) {
                Ok(a) => a,
                Err(e) => return self.fail(format!("Invalid destination address: {e}")),
            }
        };
        match receipt(vault_queue_withdrawal_with_seed(
            &seed,
            dest_addr,
            amount,
            fee(),
            ep,
        )) {
            Ok(_) => {
                self.sync_vault_and_legacy(&seed, ep);
                let shown = read(&self.state).show(amount);
                self.ok(format!(
                    "Queued {shown} withdrawal from the Safety Vault (24-hour cooling window)"
                ));
            }
            Err(e) => self.fail(format!("Safety Vault withdrawal failed: {e}")),
        }
    }

    pub(super) fn vault_emergency_cancel(&self, withdrawal_id: u64) {
        let Some(seed) = self.seed() else { return };
        let snap = read(&self.state);
        let data_dir = self.paths.data();
        let ep = self.endpoint();
        let net_tag = match snap.network {
            Network::Testnet => "practice",
            Network::Mainnet => "mainnet",
        };
        let ctx = PaymentsCtx {
            seed: Some(seed),
            node: ep,
            dir: &data_dir,
            network: net_tag,
            now_unix: now_secs(),
        };
        let use_guardian = self.guardian_ready_on_device(&ctx);
        let res = if use_guardian {
            match vault_emergency_cancel_with_seed(&seed, withdrawal_id, Some(&ctx), ep) {
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                    vault_emergency_cancel_with_seed(&seed, withdrawal_id, None, ep)
                }
                other => other,
            }
        } else {
            vault_emergency_cancel_with_seed(&seed, withdrawal_id, None, ep)
        };
        match receipt(res) {
            Ok(_) => {
                if use_guardian {
                    let _ = self.guardian_ready_on_device(&ctx);
                }
                self.sync_vault_and_legacy(&seed, ep);
                self.ok(format!(
                    "Emergency cancel complete for withdrawal #{withdrawal_id}. Funds remain locked in the Safety Vault."
                ));
            }
            Err(e) => self.fail(format!("Couldn't cancel withdrawal #{withdrawal_id}: {e}")),
        }
    }

    pub(super) fn handle_safety(&self, cmd: SafetyCommand) {
        match cmd {
            SafetyCommand::Notebook(action) => {
                let Some(seed) = self.seed() else { return };
                let mut view = read(&self.state).safety.clone();
                let res = wallet_safety::apply(action, &mut view);
                mutate(&self.state, |st| st.safety = view);
                match res {
                    Ok(true) => self.save_notebook(&seed),
                    Ok(false) => {}
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::SetDuressPin {
                passcode,
                pin,
                decoy_words,
            } => {
                if self.seed().is_none() {
                    return;
                }
                let words = Some(decoy_words.as_str()).filter(|w| !w.trim().is_empty());
                let res = self.set_pin(&passcode, &pin, words);
                match res {
                    Ok(decoy) => {
                        mutate(&self.state, |st| {
                            st.safety.duress_on = true;
                            st.safety.show_new_decoy(&decoy, st.network.profile());
                        });
                        self.ok("Duress PIN is on.");
                    }
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::RemoveDuressPin { passcode } => {
                if self.seed().is_none() {
                    return;
                }
                let res = if self.paths.decoy_open() {
                    self.check_passcode(&passcode)
                } else {
                    self.sealing_pass(&passcode)
                        .and_then(|p| remove_duress_pin(&self.paths.wallet(), &p))
                };
                match res {
                    Ok(()) => {
                        mutate(&self.state, |st| {
                            st.safety.duress_on = false;
                            st.safety.new_decoy = None;
                        });
                        self.ok("Duress PIN is off.");
                    }
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::RefreshVaultAndLegacy => {
                let Some(seed) = self.seed() else { return };
                self.sync_vault_and_legacy(&seed, self.endpoint());
            }
            SafetyCommand::VaultDeposit {
                amount,
                timelock_ms,
            } => self.vault_deposit(amount, timelock_ms),
            SafetyCommand::VaultQueueWithdrawal {
                amount,
                destination,
            } => self.vault_queue_withdrawal(amount, &destination),
            SafetyCommand::VaultEmergencyCancel { withdrawal_id } => {
                self.vault_emergency_cancel(withdrawal_id)
            }
            SafetyCommand::SaveLegacyPolicy {
                recipients_spec,
                inactivity_days,
                grace_days,
            } => {
                let Some(seed) = self.seed() else { return };
                let specs = match parse_legacy_recipient_specs(&recipients_spec) {
                    Ok(s) => s,
                    Err(e) => return self.fail(e),
                };
                if !(LEGACY_INACTIVITY_DAYS_RANGE.0..=LEGACY_INACTIVITY_DAYS_RANGE.1)
                    .contains(&inactivity_days)
                {
                    return self.fail(format!(
                        "Inactivity window must be between {} and {} days.",
                        LEGACY_INACTIVITY_DAYS_RANGE.0, LEGACY_INACTIVITY_DAYS_RANGE.1
                    ));
                }
                if !(LEGACY_GRACE_DAYS_RANGE.0..=LEGACY_GRACE_DAYS_RANGE.1).contains(&grace_days) {
                    return self.fail(format!(
                        "Live-veto grace window must be between {} and {} days.",
                        LEGACY_GRACE_DAYS_RANGE.0, LEGACY_GRACE_DAYS_RANGE.1
                    ));
                }
                if !self.spendable_check(fee()) {
                    return;
                }
                let ep = self.endpoint();
                let policy = match build_legacy_policy_from_specs(
                    &seed,
                    None,
                    &specs,
                    inactivity_days.saturating_mul(EPOCHS_PER_DAY),
                    grace_days.saturating_mul(EPOCHS_PER_DAY),
                    0,
                    ep,
                ) {
                    Ok(p) => p,
                    Err(e) => return self.fail(network_error(&e)),
                };
                match receipt(set_legacy_policy_with_seed(&seed, Some(policy), fee(), ep)) {
                    Ok(_) => {
                        self.sync_vault_and_legacy(&seed, ep);
                        self.ok(
                            "Heartbeat Legacy Split saved. Beneficiaries are never informed while you are alive.",
                        );
                    }
                    Err(e) => self.fail(format!("Couldn't save Legacy Split plan: {e}")),
                }
            }
            SafetyCommand::ClearLegacyPolicy => {
                let Some(seed) = self.seed() else { return };
                if !self.spendable_check(fee()) {
                    return;
                }
                let ep = self.endpoint();
                match receipt(set_legacy_policy_with_seed(&seed, None, fee(), ep)) {
                    Ok(_) => {
                        self.sync_vault_and_legacy(&seed, ep);
                        self.ok("Heartbeat Legacy Split plan cleared.");
                    }
                    Err(e) => self.fail(format!("Couldn't clear Legacy Split plan: {e}")),
                }
            }
            SafetyCommand::HeartbeatPing => {
                let Some(seed) = self.seed() else { return };
                let ep = self.endpoint();
                match receipt(heartbeat_ping_with_seed(&seed, ep)) {
                    Ok(_) => {
                        self.sync_vault_and_legacy(&seed, ep);
                        self.ok("Heartbeat check-in recorded.");
                    }
                    Err(e) => self.fail(format!("Heartbeat check-in failed: {e}")),
                }
            }
            SafetyCommand::CancelLegacyClaim => {
                let Some(seed) = self.seed() else { return };
                let snap = read(&self.state);
                let data_dir = self.paths.data();
                let ep = self.endpoint();
                let net_tag = match snap.network {
                    Network::Testnet => "practice",
                    Network::Mainnet => "mainnet",
                };
                let ctx = PaymentsCtx {
                    seed: Some(seed),
                    node: ep,
                    dir: &data_dir,
                    network: net_tag,
                    now_unix: now_secs(),
                };
                let use_guardian = self.guardian_ready_on_device(&ctx);
                let res = if use_guardian {
                    match cancel_legacy_claim_with_seed(&seed, Some(&ctx), ep) {
                        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                            cancel_legacy_claim_with_seed(&seed, None, ep)
                        }
                        other => other,
                    }
                } else {
                    cancel_legacy_claim_with_seed(&seed, None, ep)
                };
                match receipt(res) {
                    Ok(_) => {
                        if use_guardian {
                            let _ = self.guardian_ready_on_device(&ctx);
                        }
                        self.sync_vault_and_legacy(&seed, ep);
                        self.ok("Legacy claim vetoed. Your wallet remains active.");
                    }
                    Err(e) => self.fail(format!("Couldn't cancel Legacy claim: {e}")),
                }
            }
            SafetyCommand::ExportExecutorCard => {
                let Some(seed) = self.seed() else { return };
                let (owner, card_uri) = export_executor_card(&seed);
                mutate(&self.state, |st| {
                    st.legacy.executor_card = Some((owner, card_uri));
                });
            }
            SafetyCommand::DismissExecutorCard => {
                mutate(&self.state, |st| st.legacy.executor_card = None);
            }
            SafetyCommand::CheckFinalizedLegacyGifts => {
                let Some(seed) = self.seed() else { return };
                let ep = self.endpoint();
                match scan_and_optionally_claim_finalized_legacies_with_seed(&seed, None, true, ep)
                {
                    Ok(mut found) => {
                        // Strict "Never Inform While Alive" invariant: retain strictly finalized
                        // distributions (`finalized_epoch > 0`), never unfinalized plans.
                        found.retain(|g| g.finalized_epoch > 0);
                        let mut claimed_total = Amount::ZERO;
                        for g in &found {
                            if g.claimed && !g.claimed_amount.is_zero() {
                                claimed_total = claimed_total.saturating_add(g.claimed_amount);
                                self.books.current(&self.paths.data(), &self.state, |b| {
                                    b.record(
                                        &seed,
                                        xcr_sdk::KIND_RECEIVED,
                                        g.claimed_amount,
                                        "Legacy gift",
                                        &g.personal_note,
                                    );
                                });
                                alert(&self.state, xcr_sdk::KIND_RECEIVED, g.claimed_amount);
                            }
                        }
                        let count = found.len();
                        mutate(&self.state, |st| {
                            st.legacy.finalized_gifts = found;
                            st.legacy.scanned = true;
                        });
                        if count == 0 {
                            self.ok("No finalized Legacy gifts found for this wallet.");
                        } else if !claimed_total.is_zero() {
                            let shown = read(&self.state).show(claimed_total);
                            self.ok(format!("Claimed {shown} from finalized Legacy gift(s)."));
                        } else {
                            self.ok(format!("Found {count} finalized Legacy gift(s)."));
                        }
                    }
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            SafetyCommand::SplitShamirShares {
                threshold,
                total_shares,
            } => {
                let Some(master) = self.master_seed() else {
                    return;
                };
                match split_secret_shamir(&master, threshold, total_shares, &os_random_32()) {
                    Ok(shares) => {
                        mutate(&self.state, |st| st.shamir.shares = shares);
                        self.ok(format!(
                            "Created {total_shares} Guardian Shares (any {threshold} recover wallet)."
                        ));
                    }
                    Err(e) => self.fail(e.to_string()),
                }
            }
            SafetyCommand::CombineShamirShares { raw_shares } => {
                let Some(master) = self.master_seed() else {
                    return;
                };
                match parse_and_combine_shamir_uris(&raw_shares) {
                    Ok((recovered, _)) => {
                        let matches_current_wallet = *recovered.as_bytes() == master;
                        let net = read(&self.state).network.profile();
                        let recovered_short_address = xcr_sdk::pocket_keypair(
                            &xcr_sdk::network_seed(recovered.as_bytes(), net),
                        )
                        .address()
                        .short_hex();
                        let recovery_words = encode_mnemonic_24(recovered.as_bytes());
                        mutate(&self.state, |st| {
                            st.shamir.combined = Some(ShamirCombineOutcome {
                                matches_current_wallet,
                                recovered_short_address: recovered_short_address.clone(),
                                recovery_words,
                            });
                        });
                        if matches_current_wallet {
                            self.ok("Verified: these Guardian Shares reconstruct this wallet.");
                        } else {
                            self.ok(format!(
                                "Guardian Shares combined into wallet {recovered_short_address}."
                            ));
                        }
                    }
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::ClearShamir => {
                mutate(&self.state, |st| st.shamir = ShamirView::default());
            }
        }
    }

    fn check_passcode(&self, passcode: &str) -> Result<(), String> {
        self.open_with_role(passcode)
            .map(|_| ())
            .map_err(|_| DuressError::WrongPassword.to_string())
    }

    fn set_pin(&self, passcode: &str, pin: &str, words: Option<&str>) -> Result<[u8; 32], String> {
        if pin.chars().count() < MIN_DURESS_PIN_LEN {
            return Err(DuressError::PinTooShort.to_string());
        }
        if pin == passcode {
            return Err(DuressError::PinIsPassword.to_string());
        }
        if self.paths.decoy_open() {
            // The decoy can't hold a second decoy: it looks the same, but lasts only until it
            // locks (docs/GETTING_STARTED.md, "Duress PIN").
            self.check_passcode(passcode)?;
            return match words {
                Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}")),
                None => Ok(xcr_sdk::new_master_seed()),
            };
        }
        // After a biometric unlock the app can't tell a duress PIN is set; don't replace it.
        if self
            .open_with_role(passcode)
            .is_ok_and(|o| o.role == SlotRole::Guarded)
        {
            mutate(&self.state, |st| st.safety.duress_on = true);
            return Err("A duress PIN is already set. Turn it off first to change it.".into());
        }
        let pass = self.sealing_pass(passcode)?;
        let pin_pass = self.sealing_pass(pin)?;
        set_duress_pin(&self.paths.wallet(), &pass, &pin_pass, words)
    }

    /// Turning on biometric unlock inside the decoy: the same steps on screen, but the stored
    /// biometric copy (of the real wallet) is left alone.
    pub(super) fn decoy_open(&self) -> bool {
        self.paths.decoy_open()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decoy_session_hides_the_real_wallet_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("xcr-mobile-decoy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.clone());
        Settings {
            handle: "@me".into(),
            backup_confirmed: true,
            ..Settings::default()
        }
        .save(&paths);
        let mut st = Snapshot {
            handle: "@me".into(),
            ..Snapshot::default()
        };

        paths.begin_decoy();
        assert!(paths.decoy_open());
        let scratch = paths.data();
        assert_ne!(scratch, dir);
        clear_wallet_view(&mut st);
        assert!(
            st.handle.is_empty(),
            "the decoy must not show the real handle"
        );
        // Settings saved inside the decoy never reach the real folder.
        Settings {
            handle: "@decoy".into(),
            ..Settings::default()
        }
        .save(&paths);
        assert!(scratch.join("settings.txt").exists());

        assert!(paths.end_decoy());
        assert!(!scratch.exists(), "the throwaway folder is deleted on lock");
        restore_real_view(&paths, &mut st);
        assert_eq!(st.handle, "@me");
        assert!(st.backup_confirmed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn switching_networks_isolates_account_vault_legacy_and_handle_state() {
        let dir = std::env::temp_dir().join(format!("xcr-mobile-netswitch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.clone());

        let master = xcr_sdk::new_master_seed();
        let testnet_seed =
            UnlockedSeed::new(ZeroizingSeed::new(master), Network::Testnet.profile());
        let mainnet_seed =
            UnlockedSeed::new(ZeroizingSeed::new(master), Network::Mainnet.profile());

        let mut st = Snapshot {
            initialized: true,
            network: Network::Testnet,
            handle: "@alice.xcr".into(),
            online: true,
            endpoint: "127.0.0.1:9501".into(),
            epoch: 999,
            ..Snapshot::default()
        };
        apply_identity(&mut st, &testnet_seed);
        let testnet_addr = st.address;
        st.vault = VaultState::new(
            Amount::from_credits(250).unwrap(),
            DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            1,
            Hash32([0x11; 32]),
        );
        st.vault.pending.push(PendingWithdrawal {
            id: 1,
            destination: testnet_addr,
            amount: Amount::from_credits(40).unwrap(),
            unlock_at_ms: 1_900_000_000_000,
        });
        save_vault_for_network(&paths, Network::Testnet, &st.vault);
        st.balance = Amount::from_credits(500).unwrap();
        st.legacy = LegacyView {
            status: xcr_net::LegacyOwnerStatusWire {
                owner: testnet_addr,
                has_policy: true,
                recipient_count: 2,
                inactivity_epochs: 525_600,
                grace_epochs: 43_200,
                last_active_epoch: 990,
                claim_started_epoch: Some(995),
                finalized_epoch: None,
                active_epoch: 999,
            },
            synced: true,
            executor_card: Some((testnet_addr, "xcrlegacy1_demo".into())),
            finalized_gifts: vec![xcr_cli::vault_and_legacy_cli::DiscoveredFinalizedLegacy {
                deceased_owner: Address::from_bytes([0x22; 32]),
                finalized_epoch: 900,
                one_time_address: Address::from_bytes([0x33; 32]),
                share_bps: 5_000,
                personal_note: "Testnet note".into(),
                claimed_amount: Amount::from_credits(10).unwrap(),
                claimed: true,
            }],
            scanned: true,
        };
        st.shamir.shares = split_secret_shamir(&master, 2, 3, &[7u8; 32]).unwrap();
        toast(&mut st, "Practice XCR requested", true);

        // Switch to Mainnet: zero Testnet state may bleed over!
        reset_network_scoped_state(&paths, &mut st, Network::Mainnet, Some(&mainnet_seed));
        assert_eq!(st.network, Network::Mainnet);
        assert_ne!(
            st.address, testnet_addr,
            "Mainnet derives a distinct network key"
        );
        assert!(st.handle.is_empty(), "Testnet handle bled into Mainnet");
        assert!(
            st.vault.balance.is_zero(),
            "Testnet vault balance bled into Mainnet"
        );
        assert!(
            st.vault.pending.is_empty(),
            "Testnet pending withdrawal bled into Mainnet"
        );
        assert!(st.balance.is_zero(), "Testnet balance bled into Mainnet");
        assert_eq!(
            st.legacy,
            LegacyView::default(),
            "Testnet Legacy state bled into Mainnet"
        );
        assert_eq!(
            st.shamir,
            ShamirView::default(),
            "Shamir shares were not cleared on switch"
        );
        assert!(st.activity.is_empty(), "Testnet activity bled into Mainnet");
        assert!(!st.online);
        assert_eq!(st.epoch, 0);

        // Switching back to Testnet restores Testnet's saved handle and cached vault cleanly:
        reset_network_scoped_state(&paths, &mut st, Network::Testnet, Some(&testnet_seed));
        assert_eq!(st.address, testnet_addr);
        assert_eq!(st.handle, "@alice.xcr");
        assert_eq!(st.vault.balance, Amount::from_credits(250).unwrap());
        assert_eq!(st.vault.pending.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreground_lifecycle_pauses_and_resumes_mining_and_shamir_legacy_roundtrip() {
        use crate::core::mining::{Decision, FixedSensors, MiningPrefs, PauseReason};
        use crate::core::{Command, Controller, MemoryStore, SecureStore};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!("xcr-mobile-fg-shamir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
        let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
        ctrl.set_device_sensors(Some(Arc::new(FixedSensors::from_spec(""))));
        // Mainnet keeps the test strictly offline (no practice faucet call).
        ctrl.send(Command::SetNetwork(Network::Mainnet));
        ctrl.send(Command::AddNode {
            address: "127.0.0.1:9".into(),
        });
        ctrl.send(Command::CreateWallet {
            passcode: "correct horse".into(),
            recovery_words: None,
        });

        let wait = |pred: &dyn Fn(&Snapshot) -> bool| -> Arc<Snapshot> {
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let s = ctrl.snapshot();
                if pred(&s) && s.busy.is_none() {
                    return s;
                }
                assert!(Instant::now() < deadline, "timed out waiting on controller");
                std::thread::sleep(Duration::from_millis(20));
            }
        };

        let unlocked_snap = wait(&|s| s.ready() && s.network == Network::Mainnet);
        let words = ctrl.recovery_words().unwrap();

        // 1. Enable phone mining in foreground -> Decision::Run:
        ctrl.send(Command::SetMiningPrefs(MiningPrefs {
            enabled: true,
            ..MiningPrefs::default()
        }));
        wait(&|s| s.mining.decision == Some(Decision::Run));

        // 2. Background the app -> immediately pauses PoNC mining with PauseReason::Backgrounded:
        ctrl.set_foreground(false);
        let bg_snap =
            wait(&|s| s.mining.decision == Some(Decision::Pause(PauseReason::Backgrounded)));
        assert_eq!(bg_snap.mining.hashes_per_sec, 0.0);

        // 3. Return to foreground -> cleanly resumes to Decision::Run:
        ctrl.set_foreground(true);
        wait(&|s| s.mining.decision == Some(Decision::Run));

        // Turn mining off so background threads stop cleanly:
        ctrl.send(Command::SetMiningPrefs(MiningPrefs::default()));
        wait(&|s| s.mining.decision == Some(Decision::Pause(PauseReason::TurnedOff)));

        // 4. Shamir 2-of-3 split & combine roundtrip + Executor Card export:
        ctrl.send(Command::Safety(SafetyCommand::SplitShamirShares {
            threshold: 2,
            total_shares: 3,
        }));
        let sh_snap = wait(&|s| s.shamir.shares.len() == 3);
        let raw_two = format!(
            "{}\n{}",
            sh_snap.shamir.shares[0].to_uri(),
            sh_snap.shamir.shares[2].to_uri()
        );
        ctrl.send(Command::Safety(SafetyCommand::CombineShamirShares {
            raw_shares: raw_two,
        }));
        let comb_snap = wait(&|s| s.shamir.combined.is_some());
        let comb = comb_snap.shamir.combined.as_ref().unwrap();
        assert!(comb.matches_current_wallet);
        assert_eq!(comb.recovered_short_address, unlocked_snap.short_address);
        assert_eq!(comb.recovery_words, words);

        ctrl.send(Command::Safety(SafetyCommand::ExportExecutorCard));
        let card_snap = wait(&|s| s.legacy.executor_card.is_some());
        let (card_owner, card_uri) = card_snap.legacy.executor_card.as_ref().unwrap();
        assert_eq!(*card_owner, unlocked_snap.address);
        assert!(card_uri.starts_with("xcrlegacy1_"), "{card_uri}");

        // 5. Legacy recipient spec integration (summing to 100% + encrypted personal notes):
        let stealth_a = xcr_sdk::stealth_keypair(&[0x31; 32])
            .meta_address()
            .to_uri();
        let stealth_b = xcr_sdk::stealth_keypair(&[0x32; 32])
            .meta_address()
            .to_uri();
        let spec_str =
            format!("{stealth_a}:60:For family home\n{stealth_b}:40:For scholarship fund");
        let specs = parse_legacy_recipient_specs(&spec_str).unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].share_bps, 6_000);
        assert_eq!(specs[0].personal_note, "For family home");
        assert_eq!(specs[1].share_bps, 4_000);
        assert_eq!(specs[1].personal_note, "For scholarship fund");
        assert!(parse_legacy_recipient_specs(&format!("{stealth_a}:70;{stealth_b}:20")).is_err());

        // Locking wipes Shamir shares and exported Executor Card from memory:
        ctrl.send(Command::Lock);
        let locked_snap = wait(&|s| s.locked);
        assert!(locked_snap.shamir.shares.is_empty());
        assert!(locked_snap.shamir.combined.is_none());
        assert!(locked_snap.legacy.executor_card.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
