//! The Safeguards tab: 1-tap Legacy live-veto banner, payment alerts, contacts with check words
//! (look-alike address protection), envelopes with monthly limits, duress PIN, on-chain Safety
//! Vault (`VaultState` + WOTS+ Guardian emergency cancel), multi-recipient Heartbeat Legacy Split
//! plans ("Never Inform While Alive"), and Shamir `k`-of-`n` Guardian Share backups.
//!
//! The wallet logic is shared with Credits CLI and Credits Mobile (`xcr_cli::wallet_safety`,
//! `xcr_cli::duress_pin`, `xcr_cli::vault_and_legacy_cli`, `xcr_sdk::shamir`). While the duress
//! PIN's decoy wallet is open, everything the app would write to its data folder goes to a
//! throwaway folder instead ([`data_dir`]), so the folder never shows a second wallet.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use eframe::egui::{self, RichText};
use xcr_cli::duress_pin::{DecoyScratch, remove_duress_pin, set_duress_pin};
use xcr_cli::guardian::GuardianStatus;
use xcr_cli::vault_and_legacy_cli::{
    build_legacy_policy_from_specs, cancel_legacy_claim_with_seed, export_executor_card,
    heartbeat_ping_with_seed, parse_legacy_recipient_specs,
    scan_and_optionally_claim_finalized_legacies_with_seed, set_legacy_policy_with_seed,
};
use xcr_cli::wallet_safety::{
    self, SafetyAction, SafetyView, envelope_rows, notebook_path, review_notes, unassigned_spends,
};
use xcr_crypto::os_random_32;
use xcr_net::NodeRpcResponse;
use xcr_sdk::{
    LimitStatus, MAX_LEGACY_NOTE_TEXT_BYTES, MIN_DURESS_PIN_LEN, RecipientCheck, ShamirShare,
    SlotRole, WalletNotebook, check_recipient, check_words, check_words_match,
    combine_secret_shamir, decode_mnemonic_24, encode_mnemonic_24, network_seed,
    open_paired_wallet, parse_decimal_xcr, pocket_keypair, split_secret_shamir, utc_date_string,
};
use xcr_types::{Address, Amount, LEGACY_BPS_TOTAL, MAX_LEGACY_RECIPIENTS, MIN_BASE_FEE_BITS};
use xcr_ui::{Banner, Button, Icon, space};

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, format_vault_remaining,
    mutate_state, probe_device_wots_guardian, read_state, record_in_book,
    refresh_vault_and_legacy_from_node, set_toast, submit_vault_queue_withdraw,
};
use crate::kit;
use crate::review::Review;
use crate::state::{
    DEFAULT_LEGACY_GRACE_DAYS, DEFAULT_LEGACY_INACTIVITY_DAYS, LegacyDraftRow,
    compile_legacy_recipient_specs, days_to_epochs, format_epochs_window, sum_draft_rows_bps,
};
use crate::theme_qr::{ThemePalette, primary_button};

/// What the Safeguards tab asks the backend to do.
pub enum SafetyCommand {
    Notebook(SafetyAction),
    SetDuressPin {
        password: String,
        pin: String,
        decoy_words: String,
    },
    RemoveDuressPin {
        password: String,
    },
    RefreshVaultAndLegacy,
    VaultQueueWithdrawTo {
        destination: String,
        amount_str: String,
    },
    SaveLegacyPlan {
        rows: Vec<LegacyDraftRow>,
        raw_batch_spec: String,
        inactivity_days: u64,
        grace_days: u64,
        deeds_recipient_index: u8,
    },
    ClearLegacyPlan,
    HeartbeatPing,
    CancelLegacyClaim,
    ExportExecutorCard,
    DismissExecutorCard,
    ScanFinalizedLegacies,
    SplitShamirShares {
        threshold: u8,
        total_shares: u8,
    },
    ClearShamirShares,
    CombineShamirShares {
        raw_shares: String,
    },
}

// ---------------------------------------------------------------------------------------------
// Decoy session
// ---------------------------------------------------------------------------------------------

/// The open decoy session: its throwaway folder and the real data folder it stands in for.
static DECOY: Mutex<Option<(DecoyScratch, PathBuf)>> = Mutex::new(None);

/// Where wallet data goes: the app's folder, or the decoy session's throwaway folder.
pub(crate) fn data_dir(app_dir: &Path) -> PathBuf {
    match DECOY.lock().unwrap().as_ref() {
        Some((scratch, real)) if real == app_dir => scratch.path().to_path_buf(),
        _ => app_dir.to_path_buf(),
    }
}

/// The app's own folder, even when `dir` is a decoy session's throwaway folder. For things that
/// aren't wallet data: the background node and updates.
pub(crate) fn real_dir(dir: &Path) -> PathBuf {
    match DECOY.lock().unwrap().as_ref() {
        Some((scratch, real)) if scratch.path() == dir => real.clone(),
        _ => dir.to_path_buf(),
    }
}

/// `true` while the duress PIN's wallet is open.
pub(crate) fn decoy_open() -> bool {
    DECOY.lock().unwrap().is_some()
}

/// Called after an unlock with what opened. Starts a decoy session for the decoy, and loads the
/// wallet's notebook into the snapshot either way.
pub(crate) fn begin_session(app_dir: &Path, st: &mut UiSnapshot, seed: &[u8; 32], role: SlotRole) {
    if role.is_decoy() {
        if let Ok(scratch) = DecoyScratch::create() {
            *DECOY.lock().unwrap() = Some((scratch, app_dir.to_path_buf()));
        }
    } else {
        *DECOY.lock().unwrap() = None;
    }
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
    st.safety = SafetyView {
        notebook: WalletNotebook::load(&path, seed),
        duress_on: role == SlotRole::Guarded,
        ..SafetyView::default()
    };
}

/// After switching network: the notebook of the wallet's address there (keys and addresses are
/// per network). The rest of the session stays as it is.
pub(crate) fn reload_notebook(app_dir: &Path, st: &mut UiSnapshot, seed: &[u8; 32]) {
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
    st.safety.notebook = WalletNotebook::load(&path, seed);
}

/// Called on lock. Ends a decoy session (deleting its folder) and returns `true` if one was
/// open, so the backend can put the real wallet's view back.
pub(crate) fn end_session(st: &mut UiSnapshot) -> bool {
    st.safety = SafetyView::default();
    DECOY.lock().unwrap().take().is_some()
}

fn save_notebook(app_dir: &Path, st: &UiSnapshot, seed: &[u8; 32]) {
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
    let _ = st.safety.notebook.save(&path, seed);
}

fn mainnet(st: &UiSnapshot) -> bool {
    st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby
}

/// After a send went through: remember the recipient, fill the envelope, raise alerts.
pub(crate) fn after_send(
    app_dir: &Path,
    state: &SharedUiState,
    seed: &[u8; 32],
    to: &str,
    amount: Amount,
) {
    mutate_state(state, |st| {
        let main = mainnet(st);
        if wallet_safety::after_send(&mut st.safety, to, amount, main) {
            save_notebook(app_dir, st, seed);
        }
    });
}

/// After the history noticed a balance change, or a private payment came in.
pub(crate) fn after_balance_change(state: &SharedUiState, kind: &str, amount: Amount) {
    mutate_state(state, |st| {
        if let Some(text) = wallet_safety::after_balance_change(&mut st.safety, kind, amount) {
            set_toast(st, text, true);
        }
    });
}

/// Parses newline-, semicolon-, or comma-separated `xcrshare1_...` Guardian Share URIs and
/// reconstructs `(short_address, mnemonic_24_words)`.
pub(crate) fn reconstruct_from_share_lines(
    raw_shares: &str,
    mode: ActiveNetworkMode,
) -> Result<(String, String), String> {
    let tokens: Vec<&str> = raw_shares
        .split(['\n', '\r', ';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return Err(String::from(
            "Paste at least two xcrshare1_ Guardian Share lines.",
        ));
    }
    let mut parsed = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let sh = ShamirShare::from_uri(tok).map_err(|e| format!("{e}"))?;
        parsed.push(sh);
    }
    let master_seed = combine_secret_shamir(&parsed).map_err(|e| format!("{e}"))?;
    let words = encode_mnemonic_24(master_seed.as_bytes());
    let net_seed = network_seed(master_seed.as_bytes(), mode.network());
    let short_addr = pocket_keypair(&net_seed).address().short_hex();
    Ok((short_addr, words))
}

/// Runs a Safeguards command on the backend thread.
pub(crate) fn handle(
    cmd: SafetyCommand,
    app_dir: &Path,
    wallet_file: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<crate::backend::UnlockedSeed>>>,
    primary: SocketAddr,
    fallback: SocketAddr,
) {
    match cmd {
        SafetyCommand::ClearShamirShares => {
            mutate_state(state, |st| {
                st.shamir.generated_shares.clear();
                st.shamir.reconstructed = None;
            });
            return;
        }
        SafetyCommand::DismissExecutorCard => {
            mutate_state(state, |st| {
                st.legacy.executor_card = None;
            });
            return;
        }
        SafetyCommand::CombineShamirShares { raw_shares } => {
            let mode = read_state(state).active_mode;
            match reconstruct_from_share_lines(&raw_shares, mode) {
                Ok((short_addr, words)) => {
                    mutate_state(state, |st| {
                        st.shamir.reconstructed = Some((short_addr.clone(), words));
                        set_toast(
                            st,
                            format!(
                                "Reconstructed 24-word recovery phrase for wallet {short_addr}."
                            ),
                            true,
                        );
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        st.shamir.reconstructed = None;
                        set_toast(st, format!("Shamir reconstruction failed: {e}"), false);
                    });
                }
            }
            return;
        }
        _ => {}
    }

    let Some((seed, master_seed)) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| (*z.as_bytes(), *z.master()))
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };

    let scoped_dir_buf = data_dir(app_dir);
    let scoped_dir = scoped_dir_buf.as_path();

    match cmd {
        SafetyCommand::Notebook(action) => {
            let mut view = read_state(state).safety.clone();
            let res = wallet_safety::apply(action, &mut view);
            mutate_state(state, |st| {
                st.safety = view;
                match res {
                    Ok(true) => save_notebook(app_dir, st, &seed),
                    Ok(false) => {}
                    Err(e) => set_toast(st, e, false),
                }
            });
        }
        SafetyCommand::SetDuressPin {
            password,
            pin,
            decoy_words,
        } => {
            let words = Some(decoy_words.as_str()).filter(|w| !w.trim().is_empty());
            let res = if decoy_open() {
                // The decoy can't hold a second decoy: it looks the same, but lasts only until
                // it locks (see docs/GETTING_STARTED.md, "Duress PIN").
                pretend_duress(wallet_file, &password, &pin, words)
            } else {
                set_duress_pin(wallet_file, &password, &pin, words)
            };
            mutate_state(state, |st| match res {
                Ok(decoy) => {
                    st.safety.duress_on = true;
                    st.safety.show_new_decoy(&decoy, st.active_mode.network());
                    set_toast(st, "Duress PIN is on.", true);
                }
                Err(e) => set_toast(st, e, false),
            });
        }
        SafetyCommand::RemoveDuressPin { password } => {
            let res = if decoy_open() {
                check_password(wallet_file, &password)
            } else {
                remove_duress_pin(wallet_file, &password)
            };
            mutate_state(state, |st| match res {
                Ok(()) => {
                    st.safety.duress_on = false;
                    st.safety.new_decoy = None;
                    set_toast(st, "Duress PIN is off.", true);
                }
                Err(e) => set_toast(st, e, false),
            });
        }
        SafetyCommand::RefreshVaultAndLegacy => {
            let snap = read_state(state);
            refresh_vault_and_legacy_from_node(
                scoped_dir,
                snap.active_mode,
                snap.pocket_address,
                primary,
                fallback,
                state,
            );
        }
        SafetyCommand::VaultQueueWithdrawTo {
            destination,
            amount_str,
        } => {
            let dest_opt = Some(destination.as_str()).filter(|s| !s.trim().is_empty());
            submit_vault_queue_withdraw(
                scoped_dir,
                state,
                unlocked_seed,
                dest_opt,
                &amount_str,
                primary,
                fallback,
            );
        }
        SafetyCommand::SaveLegacyPlan {
            rows,
            raw_batch_spec,
            inactivity_days,
            grace_days,
            deeds_recipient_index,
        } => {
            let specs = match compile_legacy_recipient_specs(&rows, &raw_batch_spec) {
                Ok(s) => s,
                Err(e) => {
                    mutate_state(state, |st| set_toast(st, e, false));
                    return;
                }
            };
            let inactivity_epochs = days_to_epochs(inactivity_days.max(1));
            let grace_epochs = days_to_epochs(grace_days.max(1));
            let snap = read_state(state);
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            if fee > snap.available_wallet_balance() {
                mutate_state(state, |st| {
                    set_toast(
                        st,
                        "Insufficient available XCR to pay the network fee for saving your Legacy plan.",
                        false,
                    );
                });
                return;
            }
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let wallet_opt = (!decoy_open() && wallet_file.exists()).then_some(wallet_file);
            let policy = match build_legacy_policy_from_specs(
                &seed,
                wallet_opt,
                &specs,
                inactivity_epochs,
                grace_epochs,
                deeds_recipient_index,
                primary,
            )
            .or_else(|_| {
                build_legacy_policy_from_specs(
                    &seed,
                    wallet_opt,
                    &specs,
                    inactivity_epochs,
                    grace_epochs,
                    deeds_recipient_index,
                    fallback,
                )
            }) {
                Ok(p) => p,
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Legacy plan error: {e}"), false);
                    });
                    return;
                }
            };
            let count = policy.allocations.len();
            let res = set_legacy_policy_with_seed(&seed, Some(policy.clone()), fee, primary)
                .or_else(|_| set_legacy_policy_with_seed(&seed, Some(policy), fee, fallback));
            match res {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    refresh_vault_and_legacy_from_node(
                        scoped_dir, mode, owner, primary, fallback, state,
                    );
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!(
                                "Saved Heartbeat Legacy Split plan ({count} recipient(s), private until finalized: {message})."
                            ),
                            true,
                        );
                    });
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                | Ok(NodeRpcResponse::Error(message)) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Legacy plan refused: {message}"), false);
                    });
                }
                Ok(other) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Unexpected Legacy reply: {other:?}"), false);
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Couldn't save Legacy plan: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::ClearLegacyPlan => {
            let snap = read_state(state);
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            let res = set_legacy_policy_with_seed(&seed, None, fee, primary)
                .or_else(|_| set_legacy_policy_with_seed(&seed, None, fee, fallback));
            match res {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    refresh_vault_and_legacy_from_node(
                        scoped_dir, mode, owner, primary, fallback, state,
                    );
                    mutate_state(state, |st| {
                        st.legacy.executor_card = None;
                        set_toast(
                            st,
                            format!("Cleared Heartbeat Legacy Split plan ({message})."),
                            true,
                        );
                    });
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                | Ok(NodeRpcResponse::Error(message)) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Clear plan refused: {message}"), false);
                    });
                }
                Ok(other) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Unexpected Legacy reply: {other:?}"), false);
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Couldn't clear Legacy plan: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::HeartbeatPing => {
            let snap = read_state(state);
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let res = heartbeat_ping_with_seed(&seed, primary)
                .or_else(|_| heartbeat_ping_with_seed(&seed, fallback));
            match res {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    refresh_vault_and_legacy_from_node(
                        scoped_dir, mode, owner, primary, fallback, state,
                    );
                    mutate_state(state, |st| {
                        set_toast(st, format!("Check-in complete ({message})."), true);
                    });
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                | Ok(NodeRpcResponse::Error(message)) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Heartbeat check-in: {message}"), false);
                    });
                }
                Ok(other) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Unexpected Heartbeat reply: {other:?}"), false);
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Heartbeat check-in failed: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::CancelLegacyClaim => {
            let snap = read_state(state);
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let (g_ctx, wots_ready) =
                probe_device_wots_guardian(scoped_dir, mode, seed, primary, state);
            let mut used_wots = false;
            let res = if wots_ready {
                match cancel_legacy_claim_with_seed(&seed, Some(&g_ctx), primary) {
                    Ok(resp @ NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                        used_wots = true;
                        Ok(resp)
                    }
                    _ => cancel_legacy_claim_with_seed(&seed, None, primary)
                        .or_else(|_| cancel_legacy_claim_with_seed(&seed, None, fallback)),
                }
            } else {
                cancel_legacy_claim_with_seed(&seed, None, primary)
                    .or_else(|_| cancel_legacy_claim_with_seed(&seed, None, fallback))
            };
            if used_wots {
                let _ = probe_device_wots_guardian(scoped_dir, mode, seed, primary, state);
            }
            match res {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    message,
                    ..
                }) => {
                    refresh_vault_and_legacy_from_node(
                        scoped_dir, mode, owner, primary, fallback, state,
                    );
                    mutate_state(state, |st| {
                        if let Some(os) = st.legacy.owner_status.as_mut() {
                            os.claim_started_epoch = None;
                        }
                        set_toast(
                            st,
                            format!("Legacy claim cancelled immediately ({message})."),
                            true,
                        );
                    });
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                | Ok(NodeRpcResponse::Error(message)) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Cancel Legacy claim: {message}"), false);
                    });
                }
                Ok(other) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Unexpected veto reply: {other:?}"), false);
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Cancel Legacy claim failed: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::ExportExecutorCard => {
            let (owner_addr, card_uri) = export_executor_card(&seed);
            mutate_state(state, |st| {
                st.legacy.executor_card = Some((owner_addr, card_uri));
                set_toast(
                    st,
                    "Exported Shielded Pool Executor Card (sweeps private pool notes into your Legacy Split without spend authority).",
                    true,
                );
            });
        }
        SafetyCommand::ScanFinalizedLegacies => {
            // Strict "Never Inform While Alive" invariant: queries ONLY finalized distributions
            // (`finalized_epoch.is_some()`) via `owner: None`.
            let snap = read_state(state);
            let mode = snap.active_mode;
            let owner = snap.pocket_address;
            let res =
                scan_and_optionally_claim_finalized_legacies_with_seed(&seed, None, true, primary)
                    .or_else(|_| {
                        scan_and_optionally_claim_finalized_legacies_with_seed(
                            &seed, None, true, fallback,
                        )
                    });
            match res {
                Ok(found) => {
                    let mut total_claimed = Amount::ZERO;
                    for item in found
                        .iter()
                        .filter(|g| g.claimed && !g.claimed_amount.is_zero())
                    {
                        total_claimed = total_claimed.saturating_add(item.claimed_amount);
                        let memo = if item.personal_note.is_empty() {
                            format!(
                                "Finalized Legacy gift ({}.{:02}%)",
                                item.share_bps / 100,
                                item.share_bps % 100
                            )
                        } else {
                            format!(
                                "Finalized Legacy gift ({}.{:02}%): {}",
                                item.share_bps / 100,
                                item.share_bps % 100,
                                item.personal_note
                            )
                        };
                        record_in_book(
                            scoped_dir,
                            state,
                            &seed,
                            "received",
                            item.claimed_amount,
                            &item.one_time_address.short_hex(),
                            &memo,
                        );
                        after_balance_change(state, "received", item.claimed_amount);
                    }
                    let count = found.len();
                    mutate_state(state, |st| {
                        if st.active_mode == mode && st.pocket_address == owner {
                            st.legacy.finalized_gifts = found;
                            st.legacy.last_gift_scan_count = Some(count);
                        }
                        if count == 0 {
                            set_toast(
                                st,
                                "Checked finalized estates: no finalized Legacy gifts found for this wallet.",
                                true,
                            );
                        } else if !total_claimed.is_zero() {
                            set_toast(
                                st,
                                format!(
                                    "Claimed {} from {count} finalized Legacy gift(s).",
                                    total_claimed.format_display()
                                ),
                                true,
                            );
                        } else {
                            set_toast(
                                st,
                                format!(
                                    "Found {count} finalized Legacy gift(s) addressed to this wallet."
                                ),
                                true,
                            );
                        }
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(
                            st,
                            format!("Couldn't check finalized Legacy gifts: {e}"),
                            false,
                        );
                    });
                }
            }
        }
        SafetyCommand::SplitShamirShares {
            threshold,
            total_shares,
        } => {
            let entropy = os_random_32();
            match split_secret_shamir(&master_seed, threshold, total_shares, &entropy) {
                Ok(shares) => {
                    let cards: Vec<(u8, String, String)> = shares
                        .iter()
                        .map(|sh| (sh.index, sh.to_uri(), sh.format_guardian_card()))
                        .collect();
                    mutate_state(state, |st| {
                        st.shamir.threshold = threshold;
                        st.shamir.total_shares = total_shares;
                        st.shamir.generated_shares = cards;
                        set_toast(
                            st,
                            format!(
                                "Generated {total_shares} Guardian Share cards (any {threshold} reconstruct your wallet)."
                            ),
                            true,
                        );
                    });
                }
                Err(e) => {
                    mutate_state(state, |st| {
                        set_toast(st, format!("Shamir split error: {e}"), false);
                    });
                }
            }
        }
        SafetyCommand::ClearShamirShares
        | SafetyCommand::DismissExecutorCard
        | SafetyCommand::CombineShamirShares { .. } => unreachable!("handled above"),
    }
}

fn check_password(wallet_file: &Path, password: &str) -> Result<(), String> {
    let raw = std::fs::read(wallet_file).map_err(|_| "No wallet on this device.".to_owned())?;
    open_paired_wallet(&raw, password)
        .map(|_| ())
        .map_err(|_| xcr_sdk::DuressError::WrongPassword.to_string())
}

/// What setting a duress PIN does inside the decoy: the same checks and the same result on
/// screen, but nothing is written, so the real wallet's slot is never touched.
fn pretend_duress(
    wallet_file: &Path,
    password: &str,
    pin: &str,
    words: Option<&str>,
) -> Result<[u8; 32], String> {
    check_password(wallet_file, password)?;
    if pin.chars().count() < MIN_DURESS_PIN_LEN {
        return Err(xcr_sdk::DuressError::PinTooShort.to_string());
    }
    if pin == password {
        return Err(xcr_sdk::DuressError::PinIsPassword.to_string());
    }
    match words {
        Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}")),
        None => Ok(xcr_sdk::new_master_seed()),
    }
}

// ---------------------------------------------------------------------------------------------
// Send screen and review
// ---------------------------------------------------------------------------------------------

fn send(cmd_tx: &Sender<UserCommand>, a: SafetyAction) {
    let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::Notebook(a)));
}

/// Under the send form: pay a contact, choose an envelope, and see at once whether the
/// recipient is known, new or a look-alike.
pub fn send_extras(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
    send_to: &mut String,
) {
    let nb = &snap.safety.notebook;
    ui.horizontal_wrapped(|ui| {
        if !nb.contacts.is_empty() {
            egui::ComboBox::from_id_salt("send_contact")
                .selected_text("Pay a contact…")
                .show_ui(ui, |ui| {
                    for c in &nb.contacts {
                        let label = if c.confirmed {
                            format!("{} ", c.name)
                        } else {
                            c.name.clone()
                        };
                        if ui.selectable_label(false, label).clicked() {
                            *send_to = c.address.clone();
                        }
                    }
                });
        }
        if !nb.envelopes.is_empty() {
            let current = snap.safety.send_envelope.clone();
            let mut chosen = current.clone();
            egui::ComboBox::from_id_salt("send_envelope")
                .selected_text(match &current {
                    Some(e) => format!("Envelope: {e}"),
                    None => "No envelope".to_owned(),
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut chosen, None, "No envelope");
                    for e in &nb.envelopes {
                        ui.selectable_value(&mut chosen, Some(e.name.clone()), &e.name);
                    }
                });
            if chosen != current {
                send(cmd_tx, SafetyAction::ChooseEnvelope(chosen));
            }
        }
    });
    if xcr_sdk::parse_recipient(send_to).is_ok() {
        let (text, color) = match check_recipient(send_to, &nb.known_recipients()) {
            RecipientCheck::Known(k) => (
                match (k.name, k.confirmed) {
                    (Some(n), true) => format!("{n}, confirmed with check words"),
                    (Some(n), false) => format!("Contact: {n}"),
                    (None, _) => "You've paid this address before".to_owned(),
                },
                pal.green,
            ),
            RecipientCheck::New => (
                "New recipient: check the whole address with them before sending.".to_owned(),
                pal.muted,
            ),
            RecipientCheck::LookAlike { like, .. } => (
                format!(
                    "Looks like {} but isn't the same address.",
                    like.name
                        .map_or_else(|| "an address you've paid".to_owned(), |n| format!("{n}'s"))
                ),
                pal.red,
            ),
        };
        ui.label(RichText::new(text).small().color(color));
    }
}

/// Adds the recipient check and the envelope to a send's review. A look-alike recipient puts
/// its warning first and renames the button.
pub fn annotate_review(mut r: Review, snap: &UiSnapshot, to: &str, amount: Amount) -> Review {
    let notes = review_notes(&snap.safety, to, amount, mainnet(snap));
    for (k, v) in notes.lines {
        r = r.line(k, v);
    }
    for w in notes.warnings.into_iter().rev() {
        r = r.warn_first(w);
    }
    if notes.look_alike {
        r = r.confirm_label("Send anyway");
    }
    r
}

// ---------------------------------------------------------------------------------------------
// The Safeguards tab
// ---------------------------------------------------------------------------------------------

/// Input boxes on the Safeguards tab.
pub struct SafetyUi {
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    contact_name: String,
    contact_address: String,
    /// The address the check words are for, and which of my addresses I gave them.
    check_their: String,
    check_mine: usize,
    check_typed: String,
    env_name: String,
    env_limit: String,
    duress_password: String,
    duress_pin: String,
    duress_pin_again: String,
    duress_words: String,
    duress_off_password: String,
    // On-chain Safety Vault quick controls:
    vault_amount: String,
    vault_withdraw_dest: String,
    // Multi-recipient Heartbeat Legacy Split builder:
    pub legacy_rows: Vec<LegacyDraftRow>,
    pub legacy_batch_spec: String,
    pub legacy_inactivity_days: String,
    pub legacy_grace_days: String,
    pub legacy_deeds_index: u8,
    // Shamir k-of-n Guardian Share backup:
    pub shamir_threshold: u8,
    pub shamir_total: u8,
    pub shamir_combine_input: String,
}

impl Default for SafetyUi {
    fn default() -> Self {
        Self {
            loaded_for: None,
            contact_name: String::new(),
            contact_address: String::new(),
            check_their: String::new(),
            check_mine: 0,
            check_typed: String::new(),
            env_name: String::new(),
            env_limit: String::new(),
            duress_password: String::new(),
            duress_pin: String::new(),
            duress_pin_again: String::new(),
            duress_words: String::new(),
            duress_off_password: String::new(),
            vault_amount: String::new(),
            vault_withdraw_dest: String::new(),
            legacy_rows: vec![LegacyDraftRow {
                recipient: String::new(),
                percent: String::from("100"),
                personal_note: String::new(),
            }],
            legacy_batch_spec: String::new(),
            legacy_inactivity_days: DEFAULT_LEGACY_INACTIVITY_DAYS.to_string(),
            legacy_grace_days: DEFAULT_LEGACY_GRACE_DAYS.to_string(),
            legacy_deeds_index: 0,
            shamir_threshold: 2,
            shamir_total: 3,
            shamir_combine_input: String::new(),
        }
    }
}

/// Draws the tab.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let scope = (snap.pocket_address, snap.active_mode);
    if st.loaded_for != Some(scope) {
        st.loaded_for = Some(scope);
        let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::RefreshVaultAndLegacy));
    }

    live_veto_banner(ui, snap, pal, cmd_tx);
    alerts_card(ui, snap, pal, cmd_tx);
    contacts_card(ui, snap, pal, st, cmd_tx);
    check_words_card(ui, snap, pal, st, cmd_tx);
    envelopes_card(ui, snap, pal, st, cmd_tx);
    onchain_vault_card(ui, snap, pal, st, cmd_tx);
    legacy_split_card(ui, snap, pal, st, cmd_tx);
    shamir_backup_card(ui, snap, pal, st, cmd_tx);
    duress_card(ui, snap, pal, st, cmd_tx);
}

/// Prominent 1-Tap Live Veto Banner shown whenever `legacy_owner_status.claim_started_epoch.is_some()`.
fn live_veto_banner(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    let Some(started_epoch) = snap.legacy.pending_claim_epoch() else {
        return;
    };
    let th = kit::theme(pal);
    let _ = Banner::danger("Someone started a Legacy claim on your wallet — tap Cancel Legacy Claim to stop it immediately")
        .message(&format!(
            "Claim opened at epoch #{started_epoch}. Cancelling is instant and costs zero network fee."
        ))
        .show(ui, &th);
    ui.add_space(space::XS);
    ui.horizontal_wrapped(|ui| {
        if Button::destructive("Cancel Legacy Claim")
            .icon(Icon::Warning)
            .show(ui, &th)
            .clicked()
        {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CancelLegacyClaim));
        }
        if Button::secondary("Check In (Heartbeat Ping)")
            .icon(Icon::Check)
            .show(ui, &th)
            .clicked()
        {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::HeartbeatPing));
        }
    });
    ui.add_space(space::SM);
}

fn onchain_vault_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let th = kit::theme(pal);
    kit::card(ui, &th, "On-Chain Safety Vault & Guardian Cancel", |ui| {
        kit::para(
            ui,
            &th,
            "Funds parked in your on-chain Safety Vault enforce a cooling window before leaving. \
             Any queued withdrawal can be cancelled at once with zero fee using your device's \
             WOTS+ Guardian key (or your wallet's hybrid account key).",
        );
        ui.add_space(space::XS);
        let guardian_ready = matches!(snap.guardian.status, GuardianStatus::Ready { .. })
            || snap.vault.guardian_threshold > 0;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "In Vault: {}",
                    snap.display_amount(snap.vault.balance)
                ))
                .strong(),
            );
            ui.label(
                RichText::new(format!(
                    "· Cooling window: {}h · Cancel signer: {}",
                    (snap.vault.timelock_ms / 3_600_000).max(1),
                    if guardian_ready {
                        "WOTS+ Guardian key ready"
                    } else {
                        "Owner hybrid key (register WOTS+ Guardian on Grow for post-compromise veto)"
                    }
                ))
                .small()
                .color(pal.muted),
            );
            if ui.small_button("Refresh").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::RefreshVaultAndLegacy));
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.vault_amount)
                    .hint_text("Amount (XCR)")
                    .desired_width(130.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.vault_withdraw_dest)
                    .hint_text("Withdrawal destination (blank = my wallet)")
                    .desired_width(250.0),
            );
            let amt = parse_decimal_xcr(st.vault_amount.trim()).filter(|a| !a.is_zero());
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            let can_dep =
                amt.is_some_and(|a| a.saturating_add(fee) <= snap.available_wallet_balance());
            if ui
                .add_enabled(can_dep, egui::Button::new("Deposit to Vault"))
                .clicked()
                && let Some(a) = amt
            {
                let _ = cmd_tx.send(UserCommand::VaultDeposit {
                    amount_str: a.to_decimal_string(),
                });
                st.vault_amount.clear();
            }
            let can_wd = amt.is_some_and(|a| a <= snap.vault.balance);
            if ui
                .add_enabled(can_wd, egui::Button::new("Queue Withdrawal"))
                .clicked()
                && let Some(a) = amt
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::VaultQueueWithdrawTo {
                    destination: st.vault_withdraw_dest.trim().to_owned(),
                    amount_str: a.to_decimal_string(),
                }));
                st.vault_amount.clear();
            }
        });
        if !snap.vault.pending.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new("Queued Vault withdrawals").strong());
            for w in &snap.vault.pending {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "#{} · {} to {} · {}",
                        w.id,
                        snap.display_amount(w.amount),
                        w.destination.short_hex(),
                        format_vault_remaining(w.unlock_at_ms)
                    ));
                    if Button::destructive("Emergency Cancel")
                        .compact()
                        .show(ui, &th)
                        .clicked()
                    {
                        let _ = cmd_tx.send(UserCommand::VaultEmergencyUndo { id: w.id });
                    }
                });
            }
        }
    });
}

fn is_public_non_stealth_recipient(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    !(t.starts_with("xcrstealth2_")
        || t.starts_with('@')
        || t.starts_with("xcrsid1_")
        || t.contains('@'))
}

fn legacy_split_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let th = kit::theme(pal);
    kit::card(ui, &th, "Heartbeat Legacy Split Plan", |ui| {
        kit::para(
            ui,
            &th,
            "Pass your XCR, private shielded pool notes, and Deeds on to family, friends, or \
             charities if your wallet goes inactive for your chosen window and a grace period \
             passes without your veto. Strict privacy rule: beneficiaries are never informed and \
             cannot detect your plan while you are alive.",
        );
        ui.add_space(space::XS);

        // Status + 1-Tap Check-In
        ui.horizontal_wrapped(|ui| {
            match &snap.legacy.owner_status {
                Some(os) if os.has_policy => {
                    let state_txt = if let Some(fin_ep) = os.finalized_epoch {
                        format!("Finalized at epoch #{fin_ep}")
                    } else if let Some(cl_ep) = os.claim_started_epoch {
                        format!("Claim in grace window since epoch #{cl_ep}")
                    } else {
                        format!(
                            "Active · {} recipient(s) · inactivity {} · grace {} · last active epoch #{}",
                            os.recipient_count,
                            format_epochs_window(os.inactivity_epochs),
                            format_epochs_window(os.grace_epochs),
                            os.last_active_epoch
                        )
                    };
                    let col = if os.claim_started_epoch.is_some() && os.finalized_epoch.is_none() {
                        pal.red
                    } else {
                        pal.green
                    };
                    ui.label(RichText::new(state_txt).color(col).strong());
                }
                Some(_) => {
                    ui.label(
                        RichText::new("No Heartbeat Legacy Split plan saved on this network.")
                            .color(pal.muted),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("Connect to a node to view on-chain Legacy status.")
                            .color(pal.muted),
                    );
                }
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if Button::secondary("Check In (Heartbeat Ping)")
                .compact()
                .show(ui, &th)
                .clicked()
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::HeartbeatPing));
            }
            if snap.legacy.pending_claim_epoch().is_some()
                && Button::destructive("Cancel Legacy Claim")
                    .compact()
                    .show(ui, &th)
                    .clicked()
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CancelLegacyClaim));
            }
            if ui.button("Export Executor Card").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ExportExecutorCard));
            }
            if ui.button("Check for Finalized Legacy Gifts").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ScanFinalizedLegacies));
            }
        });

        // Executor Card (`xcrlegacy1_...`) panel:
        if let Some((owner_addr, card_uri)) = &snap.legacy.executor_card {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "Shielded Pool Executor Card for {} (holds zero spend authority; only sweeps private pool notes into your finalized Legacy Split):",
                        owner_addr.short_hex()
                    ))
                    .small()
                    .strong()
                    .color(pal.gold),
                );
                ui.label(RichText::new(card_uri).monospace().small());
                ui.horizontal(|ui| {
                    if ui.button("Copy Executor Card").clicked() {
                        ui.ctx().copy_text(card_uri.clone());
                    }
                    if ui.button("Hide").clicked() {
                        let _ =
                            cmd_tx.send(UserCommand::Safety(SafetyCommand::DismissExecutorCard));
                    }
                });
            });
        }

        // Finalized Legacy Gifts discovered strictly post-finalization:
        if let Some(scan_count) = snap.legacy.last_gift_scan_count {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if snap.legacy.finalized_gifts.is_empty() || scan_count == 0 {
                    ui.label(
                        RichText::new(
                            "No finalized Legacy gifts addressed to this wallet were found.",
                        )
                        .small()
                        .color(pal.muted),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("Finalized Legacy gifts ({scan_count})"))
                            .strong()
                            .color(pal.green),
                    );
                    for g in &snap.legacy.finalized_gifts {
                        ui.label(
                            RichText::new(format!(
                                "From {} · Finalized epoch #{} · Share {}.{:02}% · {}",
                                g.deceased_owner.short_hex(),
                                g.finalized_epoch,
                                g.share_bps / 100,
                                g.share_bps % 100,
                                if g.claimed && !g.claimed_amount.is_zero() {
                                    format!("Claimed {}", snap.display_amount(g.claimed_amount))
                                } else {
                                    String::from("Already claimed or 0 XCR remaining")
                                }
                            ))
                            .small(),
                        );
                        if !g.personal_note.is_empty() {
                            ui.label(
                                RichText::new(format!("Personal message: “{}”", g.personal_note))
                                    .italics()
                                    .color(pal.text),
                            );
                        }
                    }
                }
            });
        }

        ui.add_space(8.0);
        ui.label(RichText::new("Beneficiaries & percentage split (must total 100.00%)").strong());
        let mut remove_idx = None;
        let row_count = st.legacy_rows.len();
        for (idx, row) in st.legacy_rows.iter_mut().enumerate() {
            ui.add_space(4.0);
            ui.push_id(("legacy_row", idx), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("#{}", idx + 1)).monospace());
                    ui.add(
                        egui::TextEdit::singleline(&mut row.recipient)
                            .hint_text("xcrstealth2_…, @handle, or charity xcr1_…")
                            .desired_width(250.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut row.percent)
                            .hint_text("Share % (e.g. 50)")
                            .desired_width(95.0),
                    );
                    ui.label("%");
                    if row_count > 1 && ui.small_button("Remove").clicked() {
                        remove_idx = Some(idx);
                    }
                });
                let note_bytes = row.personal_note.trim().len();
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut row.personal_note)
                            .hint_text("Optional encrypted personal message (stealth/@handle only, up to 512 bytes)")
                            .desired_width(ui.available_width().min(480.0)),
                    );
                    let byte_col = if note_bytes > MAX_LEGACY_NOTE_TEXT_BYTES {
                        pal.red
                    } else {
                        pal.muted
                    };
                    ui.label(
                        RichText::new(format!("{note_bytes}/{MAX_LEGACY_NOTE_TEXT_BYTES} B"))
                            .small()
                            .color(byte_col),
                    );
                });
                if !row.personal_note.trim().is_empty()
                    && is_public_non_stealth_recipient(&row.recipient)
                {
                    ui.label(
                        RichText::new(
                            "Public Pocket addresses cannot hold encrypted personal messages — use an xcrstealth2_… address or @handle, or clear the message.",
                        )
                        .small()
                        .color(pal.red),
                    );
                }
            });
        }
        if let Some(i) = remove_idx {
            st.legacy_rows.remove(i);
            if usize::from(st.legacy_deeds_index) >= st.legacy_rows.len() {
                st.legacy_deeds_index = 0;
            }
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if st.legacy_rows.len() < MAX_LEGACY_RECIPIENTS && ui.button("Add recipient").clicked()
            {
                st.legacy_rows.push(LegacyDraftRow::default());
            }
            match sum_draft_rows_bps(&st.legacy_rows) {
                Some(bps) if bps == u32::from(LEGACY_BPS_TOTAL) => {
                    ui.label(RichText::new("Total: 100.00%").strong().color(pal.green));
                }
                Some(bps) => {
                    ui.label(
                        RichText::new(format!(
                            "Total: {}.{:02}% (must equal 100.00%)",
                            bps / 100,
                            bps % 100
                        ))
                        .color(pal.gold),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("Enter valid percentages (up to 2 decimals, e.g. 33.33).")
                            .small()
                            .color(pal.muted),
                    );
                }
            }
        });

        ui.collapsing("Import semicolon-separated recipient spec", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.legacy_batch_spec)
                    .hint_text("xcrstealth2_…:60:All my love; @charity.xcr:40")
                    .desired_rows(2)
                    .desired_width(ui.available_width() - 16.0),
            );
            if ui.small_button("Load into rows").clicked()
                && let Ok(specs) = parse_legacy_recipient_specs(&st.legacy_batch_spec)
            {
                st.legacy_rows = specs
                    .into_iter()
                    .map(|s| LegacyDraftRow {
                        recipient: s.recipient,
                        percent: if s.share_bps.is_multiple_of(100) {
                            (s.share_bps / 100).to_string()
                        } else {
                            format!("{}.{:02}", s.share_bps / 100, s.share_bps % 100)
                        },
                        personal_note: s.personal_note,
                    })
                    .collect();
                st.legacy_batch_spec.clear();
            }
        });

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Inactivity days");
            ui.add(
                egui::TextEdit::singleline(&mut st.legacy_inactivity_days)
                    .hint_text("365")
                    .desired_width(70.0),
            );
            ui.label("Grace days");
            ui.add(
                egui::TextEdit::singleline(&mut st.legacy_grace_days)
                    .hint_text("30")
                    .desired_width(70.0),
            );
            if st.legacy_rows.len() > 1 {
                ui.label("Deeds recipient");
                let max_idx = (st.legacy_rows.len() - 1) as u8;
                st.legacy_deeds_index = st.legacy_deeds_index.min(max_idx);
                egui::ComboBox::from_id_salt("legacy_deeds_recipient")
                    .selected_text(format!("#{}", st.legacy_deeds_index + 1))
                    .show_ui(ui, |ui| {
                        for idx in 0..=max_idx {
                            ui.selectable_value(
                                &mut st.legacy_deeds_index,
                                idx,
                                format!("#{}", idx + 1),
                            );
                        }
                    });
            }
        });

        let inact_days = st.legacy_inactivity_days.trim().parse::<u64>().ok();
        let grace_days = st.legacy_grace_days.trim().parse::<u64>().ok();
        let specs_valid =
            compile_legacy_recipient_specs(&st.legacy_rows, &st.legacy_batch_spec).is_ok();
        let windows_valid = inact_days.is_some_and(|d| (30..=1_825).contains(&d))
            && grace_days.is_some_and(|d| (30..=90).contains(&d));
        if !windows_valid {
            ui.label(
                RichText::new(
                    "Inactivity window must be 30–1,825 days and live-veto grace window 30–90 days.",
                )
                .small()
                .color(pal.muted),
            );
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let can_save = specs_valid && windows_valid;
            if primary_button(ui, pal, "Save Plan", can_save).clicked()
                && let (Some(inact), Some(grace)) = (inact_days, grace_days)
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::SaveLegacyPlan {
                    rows: st.legacy_rows.clone(),
                    raw_batch_spec: st.legacy_batch_spec.trim().to_owned(),
                    inactivity_days: inact,
                    grace_days: grace,
                    deeds_recipient_index: st.legacy_deeds_index,
                }));
            }
            if ui.button("Clear Plan").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ClearLegacyPlan));
            }
        });
    });
}

fn shamir_backup_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let th = kit::theme(pal);
    kit::card(ui, &th, "Shamir k-of-n Guardian Share Backup", |ui| {
        kit::para(
            ui,
            &th,
            "Split your master recovery seed into N Guardian Share cards (xcrshare1_…) so any K \
             shares reconstruct your wallet while K − 1 or fewer shares reveal strictly zero bits \
             of information.",
        );
        ui.add_space(space::XS);
        st.shamir_total = st.shamir_total.clamp(2, 16);
        st.shamir_threshold = st.shamir_threshold.clamp(2, st.shamir_total);
        ui.horizontal_wrapped(|ui| {
            ui.label("Threshold (K)");
            egui::ComboBox::from_id_salt("shamir_k")
                .selected_text(format!("{}", st.shamir_threshold))
                .show_ui(ui, |ui| {
                    for k in 2..=st.shamir_total {
                        ui.selectable_value(&mut st.shamir_threshold, k, format!("{k}"));
                    }
                });
            ui.label("of Total Shares (N)");
            egui::ComboBox::from_id_salt("shamir_n")
                .selected_text(format!("{}", st.shamir_total))
                .show_ui(ui, |ui| {
                    for n in 2..=16 {
                        ui.selectable_value(&mut st.shamir_total, n, format!("{n}"));
                    }
                });
            if primary_button(ui, pal, "Split into Guardian Shares", true).clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::SplitShamirShares {
                    threshold: st.shamir_threshold,
                    total_shares: st.shamir_total,
                }));
            }
        });

        if !snap.shamir.generated_shares.is_empty() {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "Generated {}-of-{} Guardian Share cards — store each share with a separate trusted person or vault:",
                        snap.shamir.threshold, snap.shamir.total_shares
                    ))
                    .small()
                    .strong()
                    .color(pal.gold),
                );
                for (idx, uri, card_text) in &snap.shamir.generated_shares {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("Share #{idx}")).strong());
                        ui.label(RichText::new(uri).monospace().small().color(pal.muted));
                        if ui.small_button("Copy URI").clicked() {
                            ui.ctx().copy_text(uri.clone());
                        }
                        if ui.small_button("Copy Card").clicked() {
                            ui.ctx().copy_text(card_text.clone());
                        }
                    });
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Copy All Share URIs").clicked() {
                        let all = snap
                            .shamir
                            .generated_shares
                            .iter()
                            .map(|(_, uri, _)| uri.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.ctx().copy_text(all);
                    }
                    if ui.button("Hide Shares").clicked() {
                        let _ =
                            cmd_tx.send(UserCommand::Safety(SafetyCommand::ClearShamirShares));
                    }
                });
            });
        }

        ui.add_space(4.0);
        ui.collapsing("Reconstruct from Guardian Shares", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.shamir_combine_input)
                    .hint_text("Paste K or more xcrshare1_… lines (one per line)")
                    .desired_rows(3)
                    .desired_width(ui.available_width() - 16.0),
            );
            let has_input = !st.shamir_combine_input.trim().is_empty();
            if ui
                .add_enabled(has_input, egui::Button::new("Reconstruct Recovery Phrase"))
                .clicked()
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CombineShamirShares {
                    raw_shares: st.shamir_combine_input.clone(),
                }));
            }
            if let Some((short_addr, words)) = &snap.shamir.reconstructed {
                ui.add_space(4.0);
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(format!("Recovered 24-word phrase for wallet {short_addr}:"))
                            .strong()
                            .color(pal.green),
                    );
                    ui.label(RichText::new(words).monospace());
                    ui.horizontal(|ui| {
                        if ui.button("Copy 24 Words").clicked() {
                            ui.ctx().copy_text(words.clone());
                        }
                        if ui.button("Clear").clicked() {
                            let _ =
                                cmd_tx.send(UserCommand::Safety(SafetyCommand::ClearShamirShares));
                            st.shamir_combine_input.clear();
                        }
                    });
                });
            }
        });
    });
}

fn alerts_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    let v = &snap.safety;
    if v.unseen > 0 {
        send(cmd_tx, SafetyAction::MarkAlertsSeen);
    }
    kit::card(ui, &kit::theme(pal), "Alerts", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Money in and out of this wallet while the app is open, and envelopes nearing their limits.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mut a = v.notebook.alerts;
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut a.incoming, "Money in");
            ui.checkbox(&mut a.outgoing, "Money out");
            ui.checkbox(&mut a.limits, "Envelope limits");
        });
        if a != v.notebook.alerts {
            send(cmd_tx, SafetyAction::SetAlerts(a));
        }
        if v.alerts.is_empty() {
            ui.label(RichText::new("No alerts yet.").color(pal.muted));
        } else {
            for line in v.alerts.iter().take(12) {
                ui.label(RichText::new(line).color(pal.text));
            }
            if ui.small_button("Clear").clicked() {
                send(cmd_tx, SafetyAction::ClearAlerts);
            }
        }
    });
}

fn contacts_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Contacts", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Scammers plant addresses that start and end like ones you know. The send review \
             warns about a new recipient, and loudly about a look-alike of a contact or anyone \
             you've paid.",
        );
        ui.add_space(xcr_ui::space::XS);
        for c in &snap.safety.notebook.contacts {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&c.name).strong());
                ui.label(RichText::new(&c.address).monospace().color(pal.muted));
                if c.confirmed {
                    ui.label(RichText::new("confirmed").small().color(pal.green));
                } else if ui.small_button("Check words").clicked() {
                    st.check_their = c.address.clone();
                }
                if ui.small_button("Remove").clicked() {
                    send(cmd_tx, SafetyAction::RemoveContact(c.address.clone()));
                }
            });
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.contact_name)
                    .hint_text("Name")
                    .desired_width(120.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.contact_address)
                    .hint_text("@handle, xcr1_… or private address")
                    .desired_width(260.0),
            );
            let ok = !st.contact_name.trim().is_empty()
                && xcr_sdk::parse_recipient(&st.contact_address).is_ok();
            if ui.add_enabled(ok, egui::Button::new("Add")).clicked() {
                send(
                    cmd_tx,
                    SafetyAction::AddContact {
                        name: std::mem::take(&mut st.contact_name),
                        address: std::mem::take(&mut st.contact_address),
                    },
                );
            }
        });
    });
}

/// The addresses this wallet can give out, for the check words.
fn my_addresses(snap: &UiSnapshot) -> Vec<(&'static str, String)> {
    let mut v = vec![("My address", snap.short_address.clone())];
    if !snap.claimed_handle.is_empty() {
        v.push(("My handle", snap.claimed_handle.clone()));
    }
    if !snap.stealth_uri.is_empty() {
        v.push(("My private address", snap.stealth_uri.clone()));
    }
    v
}

fn check_words_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Check words", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Confirm each other's address without reading it out. You both enter your own address \
             and the other's; if both are right, you both see the same four words. Read them \
             aloud or compare screens.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mine = my_addresses(snap);
        st.check_mine = st.check_mine.min(mine.len() - 1);
        egui::ComboBox::from_id_salt("check_mine")
            .selected_text(mine[st.check_mine].0)
            .show_ui(ui, |ui| {
                for (i, (label, _)) in mine.iter().enumerate() {
                    ui.selectable_value(&mut st.check_mine, i, *label);
                }
            });
        ui.add(
            egui::TextEdit::singleline(&mut st.check_their)
                .hint_text("Their address, exactly as they gave it")
                .desired_width(ui.available_width() - 16.0),
        );
        if xcr_sdk::parse_recipient(&st.check_their).is_ok() {
            let words = check_words(&mine[st.check_mine].1, &st.check_their);
            ui.add_space(4.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(&words).size(22.0).strong().color(pal.text));
                });
            });
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.check_typed)
                        .hint_text("Or type the words they read out")
                        .desired_width(260.0),
                );
                if !st.check_typed.trim().is_empty() {
                    if check_words_match(&words, &st.check_typed) {
                        ui.label(RichText::new("Same words").color(pal.green));
                    } else {
                        ui.label(
                            RichText::new("Different words: don't pay this address").color(pal.red),
                        );
                    }
                }
            });
            let canon = xcr_sdk::canonical_address(&st.check_their);
            let is_contact = snap
                .safety
                .notebook
                .contacts
                .iter()
                .any(|c| c.address == canon);
            if is_contact {
                if ui.button("The words match: mark confirmed").clicked() {
                    send(cmd_tx, SafetyAction::ConfirmContact(canon));
                    st.check_typed.clear();
                }
            } else {
                ui.label(
                    RichText::new("Save this address as a contact to mark it confirmed.")
                        .small()
                        .color(pal.muted),
                );
            }
        }
    });
}

fn envelopes_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let main = mainnet(snap);
    kit::card(ui, &kit::theme(pal), "Envelopes", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Budget categories for what you send. Pick one on the Send form, or sort this month's \
             sends below. A limit warns you before a send would take an envelope near or over it. \
             Kept on this computer, encrypted with your wallet.",
        );
        ui.add_space(xcr_ui::space::XS);
        for (name, spent, limit, status) in envelope_rows(&snap.safety, main) {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&name).strong());
                let text = match limit {
                    Some(l) => format!(
                        "{} of {} this month",
                        snap.display_amount(spent),
                        snap.display_amount(l)
                    ),
                    None => format!("{} this month", snap.display_amount(spent)),
                };
                ui.label(RichText::new(text).color(pal.muted));
                if ui.small_button("Remove").clicked() {
                    send(cmd_tx, SafetyAction::RemoveEnvelope(name.clone()));
                }
            });
            if let Some(l) = limit {
                let frac = (spent.bits() as f32 / l.bits().max(1) as f32).min(1.0);
                let color = match status {
                    LimitStatus::Over { .. } | LimitStatus::Reached => pal.red,
                    LimitStatus::Near { .. } => pal.gold,
                    _ => pal.progress_green,
                };
                ui.add(egui::ProgressBar::new(frac).fill(color).desired_height(6.0));
                if let Some(w) = status.warning(&name, limit) {
                    ui.label(RichText::new(w.to_string()).small().color(color));
                }
            }
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.env_name)
                    .hint_text("Envelope, e.g. Food")
                    .desired_width(150.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.env_limit)
                    .hint_text("Monthly limit (optional)")
                    .desired_width(150.0),
            );
            let limit = parse_decimal_xcr(st.env_limit.trim());
            let ok = !st.env_name.trim().is_empty()
                && (st.env_limit.trim().is_empty() || limit.is_some());
            if ui.add_enabled(ok, egui::Button::new("Add")).clicked() {
                send(
                    cmd_tx,
                    SafetyAction::AddEnvelope {
                        name: std::mem::take(&mut st.env_name),
                        limit,
                    },
                );
                st.env_limit.clear();
            }
        });
        let open = unassigned_spends(&snap.safety, main);
        if !open.is_empty() && !snap.safety.notebook.envelopes.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new("This month's sends without an envelope").strong());
            for (index, s) in open.into_iter().take(15) {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{}  {}  to {}",
                        utc_date_string(s.at_unix),
                        snap.display_amount(s.amount),
                        s.to
                    ));
                    egui::ComboBox::from_id_salt(("assign", index))
                        .selected_text("Put in…")
                        .show_ui(ui, |ui| {
                            for e in &snap.safety.notebook.envelopes {
                                if ui.selectable_label(false, &e.name).clicked() {
                                    send(
                                        cmd_tx,
                                        SafetyAction::AssignSpend {
                                            index,
                                            envelope: Some(e.name.clone()),
                                        },
                                    );
                                }
                            }
                        });
                });
            }
        }
    });
}

fn duress_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let v = &snap.safety;
    kit::card(ui, &kit::theme(pal), "Duress PIN", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "A second PIN that opens a decoy: a separate, real wallet with a small balance. If \
             someone forces you to unlock, type the duress PIN instead of your password and \
             they see only the decoy. Nothing on screen or in the wallet file shows there's a \
             second wallet.",
        );
        ui.add_space(xcr_ui::space::XS);
        if let Some((addr, words)) = &v.new_decoy {
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(
                        "Your decoy wallet. Write its 24 words down somewhere separate from your \
                         real ones, then send it a small amount, and use it now and then, so it \
                         looks lived-in.",
                    )
                    .small()
                    .strong()
                    .color(pal.gold),
                );
                ui.label(RichText::new(format!("Decoy address: {addr}")).monospace());
                ui.label(RichText::new(words).monospace());
                if ui.button("I've written these down").clicked() {
                    send(cmd_tx, SafetyAction::DismissNewDecoy);
                }
            });
        }
        if !snap.encrypted_on_disk {
            ui.label(
                RichText::new("Protect your wallet with a password first: a duress PIN needs one.")
                    .color(pal.muted),
            );
            return;
        }
        if v.duress_on {
            ui.label(RichText::new("Duress PIN is on.").color(pal.green));
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.duress_off_password)
                        .password(true)
                        .hint_text("Wallet password")
                        .desired_width(200.0),
                );
                if ui
                    .add_enabled(
                        !st.duress_off_password.is_empty(),
                        egui::Button::new("Turn off"),
                    )
                    .clicked()
                {
                    let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::RemoveDuressPin {
                        password: std::mem::take(&mut st.duress_off_password),
                    }));
                }
            });
            return;
        }
        egui::Grid::new("duress_form")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Wallet password");
                ui.add(egui::TextEdit::singleline(&mut st.duress_password).password(true));
                ui.end_row();
                ui.label("Duress PIN");
                ui.add(egui::TextEdit::singleline(&mut st.duress_pin).password(true));
                ui.end_row();
                ui.label("Duress PIN again");
                ui.add(egui::TextEdit::singleline(&mut st.duress_pin_again).password(true));
                ui.end_row();
            });
        ui.collapsing("Use a decoy wallet you already have", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.duress_words)
                    .hint_text("The decoy's 24 recovery words (leave empty to make a new decoy)")
                    .desired_rows(2)
                    .desired_width(ui.available_width() - 16.0),
            );
        });
        let pin_len = st.duress_pin.chars().count();
        let (label, can) = if st.duress_password.is_empty() {
            ("Enter your wallet password".to_owned(), false)
        } else if pin_len < MIN_DURESS_PIN_LEN {
            (
                format!("Use a PIN of at least {MIN_DURESS_PIN_LEN} characters"),
                false,
            )
        } else if st.duress_pin != st.duress_pin_again {
            ("The PINs don't match".to_owned(), false)
        } else if st.duress_pin == st.duress_password {
            ("Use a PIN that isn't your password".to_owned(), false)
        } else {
            ("Turn on duress PIN".to_owned(), true)
        };
        if primary_button(ui, pal, &label, can).clicked() {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::SetDuressPin {
                password: std::mem::take(&mut st.duress_password),
                pin: std::mem::take(&mut st.duress_pin),
                decoy_words: std::mem::take(&mut st.duress_words),
            }));
            st.duress_pin_again.clear();
        }
        ui.label(
            RichText::new(
                "Limits: someone with a copy of this computer's disk and time to guess can try \
                 PINs offline, so a longer PIN is safer. The decoy keeps no history on this \
                 computer between unlocks. Read \"Duress PIN\" in the Getting Started guide.",
            )
            .small()
            .color(pal.muted),
        );
    });
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use xcr_net::LegacyOwnerStatusWire;
    use xcr_sdk::{UnlockedSeed, ZeroizingSeed};

    use super::*;

    #[test]
    fn a_decoy_session_writes_to_its_own_folder_and_cleans_up() {
        let app = std::env::temp_dir().join(format!("xcr-desk-safety-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&app);
        let mut st = UiSnapshot::default();
        begin_session(&app, &mut st, &[5; 32], SlotRole::Decoy);
        assert!(decoy_open());
        let scratch = data_dir(&app);
        assert_ne!(scratch, app);
        assert!(scratch.exists());
        assert_eq!(real_dir(&scratch), app);
        assert!(!st.safety.duress_on, "the decoy shows the PIN as off");
        assert!(end_session(&mut st));
        assert!(!scratch.exists());
        assert_eq!(data_dir(&app), app);

        begin_session(&app, &mut st, &[5; 32], SlotRole::Guarded);
        assert!(!decoy_open());
        assert!(st.safety.duress_on);
        assert!(!end_session(&mut st));
        let _ = std::fs::remove_dir_all(&app);
    }

    #[test]
    fn a_look_alike_review_warns_first_and_renames_the_button() {
        let mut snap = UiSnapshot::default();
        snap.safety
            .notebook
            .add_contact("Maya", "xcr1_9f2c41aa0b7e", 0)
            .unwrap();
        let cmd = UserCommand::LockWallet;
        let r =
            Review::new("You're sending", "Send 5.00 XCR", cmd).warn("Payments can't be undone.");
        let r = annotate_review(
            r,
            &snap,
            "xcr1_9f2000000b7e",
            Amount::from_credits(5).unwrap(),
        );
        assert_eq!(r.confirm_text(), "Send anyway");
        assert!(r.warning_texts()[0].contains("Maya's address"));
        assert_eq!(
            r.warning_texts().last().unwrap(),
            "Payments can't be undone."
        );
    }

    #[test]
    fn shamir_split_and_combine_roundtrips_via_safeguards_handler() {
        let app = std::env::temp_dir().join(format!("xcr-desk-shamir-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&app);
        let wallet_file = app.join("wallet.dat");
        let master = [0x4D; 32];
        let expected_words = encode_mnemonic_24(&master);
        let unlocked = Arc::new(Mutex::new(Some(UnlockedSeed::new(
            ZeroizingSeed::new(master),
            ActiveNetworkMode::PracticeTestnet.network(),
        ))));
        let state: SharedUiState = Arc::new(Mutex::new(Arc::new(UiSnapshot {
            initialized: true,
            ..UiSnapshot::default()
        })));
        let dummy_ep: SocketAddr = "127.0.0.1:9".parse().unwrap();

        handle(
            SafetyCommand::SplitShamirShares {
                threshold: 2,
                total_shares: 3,
            },
            &app,
            &wallet_file,
            &state,
            &unlocked,
            dummy_ep,
            dummy_ep,
        );
        let snap = read_state(&state);
        assert_eq!(snap.shamir.generated_shares.len(), 3);
        let two_shares = format!(
            "{}\n{}",
            snap.shamir.generated_shares[0].1, snap.shamir.generated_shares[2].1
        );

        // Export executor card also derives deterministic `xcrlegacy1_` URI:
        handle(
            SafetyCommand::ExportExecutorCard,
            &app,
            &wallet_file,
            &state,
            &unlocked,
            dummy_ep,
            dummy_ep,
        );
        let snap = read_state(&state);
        assert!(
            snap.legacy
                .executor_card
                .as_ref()
                .is_some_and(|(_, u)| u.starts_with("xcrlegacy1_"))
        );

        // Reconstruct from shares #1 and #3:
        handle(
            SafetyCommand::CombineShamirShares {
                raw_shares: two_shares,
            },
            &app,
            &wallet_file,
            &state,
            &unlocked,
            dummy_ep,
            dummy_ep,
        );
        let snap = read_state(&state);
        assert_eq!(
            snap.shamir.reconstructed.as_ref().map(|(_, w)| w.as_str()),
            Some(expected_words.as_str())
        );
        let _ = std::fs::remove_dir_all(&app);
    }

    #[test]
    fn live_veto_banner_renders_and_dispatches_one_tap_cancel() {
        let (tx, rx) = mpsc::channel();
        let me = Address::from_bytes([0x77; 32]);
        let mut snap = UiSnapshot {
            initialized: true,
            locked: false,
            pocket_address: me,
            short_address: me.short_hex(),
            ..UiSnapshot::default()
        };
        snap.legacy.owner_status = Some(LegacyOwnerStatusWire {
            owner: me,
            has_policy: true,
            recipient_count: 2,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            last_active_epoch: 10,
            claim_started_epoch: Some(525_620),
            finalized_epoch: None,
            active_epoch: 525_625,
        });
        let pal = xcr_ui::Palette::light();
        let mut st = SafetyUi::default();
        let mut h = Harness::builder()
            .with_size(egui::vec2(1000.0, 1400.0))
            .build(move |ctx| {
                if !crate::kit::fonts_ready(ctx) {
                    return;
                }
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        render(ui, &snap, &pal, &mut st, &tx);
                    });
                });
            });
        crate::theme_qr::install_fonts(&h.ctx);
        crate::theme_qr::apply_credits_theme(&h.ctx, false);
        h.run();
        let _ = rx.try_iter().collect::<Vec<_>>();

        assert!(
            h.query_all_by_label_contains("Someone started a Legacy claim on your wallet")
                .next()
                .is_some()
        );
        h.query_all_by_label("Cancel Legacy Claim")
            .next()
            .unwrap()
            .click();
        h.run();
        let cmds: Vec<UserCommand> = rx.try_iter().collect();
        assert!(matches!(
            cmds.as_slice(),
            [UserCommand::Safety(SafetyCommand::CancelLegacyClaim)]
        ));
    }
}
