//! Shared Desktop state models for Credits 4.0 On-Chain Safety Vaults, Heartbeat Legacy Split
//! Plans, and Shamir `k`-of-`n` Guardian Share Backups.

use xcr_cli::vault_and_legacy_cli::{
    DiscoveredFinalizedLegacy, LegacyRecipientSpec, parse_legacy_recipient_specs,
    parse_percent_to_bps,
};
use xcr_consensus::MAINNET_GENESIS_UNIX;
use xcr_net::{LegacyOwnerStatusWire, VaultInfoWire};
use xcr_sdk::MAX_LEGACY_NOTE_TEXT_BYTES;
use xcr_types::{
    Address, Hash32, LEGACY_BPS_TOTAL, MAX_LEGACY_RECIPIENTS, PendingWithdrawal, VaultState,
};

/// Canonical Unix timestamp (`2027-01-01T00:00:00Z` = `1_798_761_600`) when Mainnet unlocks.
pub const MAINNET_GENESIS_UNLOCK_UNIX: u64 = MAINNET_GENESIS_UNIX;

/// Number of 60-second PoNC epochs per 24-hour UTC day (`24 * 60 = 1,440`).
pub const EPOCHS_PER_DAY: u64 = 1_440;

/// Default owner inactivity window before a Legacy claim grace period can begin (`365` days).
pub const DEFAULT_LEGACY_INACTIVITY_DAYS: u64 = 365;

/// Default live-veto grace period after a Legacy claim is opened (`30` days).
pub const DEFAULT_LEGACY_GRACE_DAYS: u64 = 30;

/// Editable row in the Safeguards multi-recipient Heartbeat Legacy Split builder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyDraftRow {
    pub recipient: String,
    pub percent: String,
    pub personal_note: String,
}

/// Network-scoped UI state for the owner's Heartbeat Legacy Split plan and finalized gift scans.
///
/// ### Privacy Invariant ("Never Inform While Alive")
/// `owner_status` holds metadata strictly for *this* wallet's own address (`owner: Some(me)`).
/// `finalized_gifts` is populated exclusively from finalized distributions
/// (`finalized_epoch.is_some()`), never from living or grace-period policies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyUiState {
    pub owner_status: Option<LegacyOwnerStatusWire>,
    pub executor_card: Option<(Address, String)>,
    pub finalized_gifts: Vec<DiscoveredFinalizedLegacy>,
    pub last_gift_scan_count: Option<usize>,
}

impl LegacyUiState {
    /// Returns `Some(claim_started_epoch)` when an active Legacy claim is open in its grace window
    /// on this owner's wallet and has not yet finalized, triggering the 1-Tap Live Veto Banner.
    pub fn pending_claim_epoch(&self) -> Option<u64> {
        let st = self.owner_status.as_ref()?;
        if st.finalized_epoch.is_some() {
            return None;
        }
        st.claim_started_epoch
    }
}

/// Ephemeral in-memory state for Shamir `k`-of-`n` Guardian Share generation and reconstruction.
/// Cleared immediately whenever the wallet locks or switches sessions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShamirUiState {
    /// Generated `(share_index, xcrshare1_uri, printable_guardian_card)` tuples.
    pub generated_shares: Vec<(u8, String, String)>,
    pub threshold: u8,
    pub total_shares: u8,
    /// `(reconstructed_short_address, mnemonic_24_words)` after combining `k` shares.
    pub reconstructed: Option<(String, String)>,
}

/// Maps an on-chain [`VaultInfoWire`] response into [`VaultState`].
pub fn vault_state_from_wire(info: &VaultInfoWire) -> VaultState {
    let next_id = info
        .pending
        .iter()
        .map(|(id, _, _, _)| *id)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    VaultState {
        balance: info.balance,
        timelock_ms: info.timelock_ms,
        guardian_threshold: u8::from(info.has_active_guardian),
        pq_guardian_root: Hash32::ZERO,
        next_withdrawal_id: next_id,
        pending: info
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
            .collect(),
    }
}

/// Converts whole days (`>= 1`) into 60-second PoNC epochs (`days * 1,440`).
pub const fn days_to_epochs(days: u64) -> u64 {
    days.saturating_mul(EPOCHS_PER_DAY)
}

/// Formats an epoch duration in whole days when at least 1 day, or epochs on fast local devnets.
pub fn format_epochs_window(epochs: u64) -> String {
    if epochs >= EPOCHS_PER_DAY && epochs.is_multiple_of(EPOCHS_PER_DAY) {
        let d = epochs / EPOCHS_PER_DAY;
        if d == 1 {
            String::from("1 day")
        } else {
            format!("{d} days")
        }
    } else if epochs >= EPOCHS_PER_DAY {
        format!(
            "{:.1} days ({epochs} epochs)",
            epochs as f64 / EPOCHS_PER_DAY as f64
        )
    } else {
        format!("{epochs} epochs")
    }
}

/// Computes the current sum of basis points across `rows` (`10_000 == 100.00%`), returning `None`
/// if any non-empty row has an invalid percentage string.
pub fn sum_draft_rows_bps(rows: &[LegacyDraftRow]) -> Option<u32> {
    let mut total = 0u32;
    let mut any = false;
    for r in rows {
        if r.recipient.trim().is_empty() && r.percent.trim().is_empty() {
            continue;
        }
        any = true;
        let bps = parse_percent_to_bps(&r.percent).ok()?;
        total = total.saturating_add(u32::from(bps));
    }
    any.then_some(total)
}

/// Validates and converts structured UI rows (or a raw batch spec string when `raw_batch_spec` is
/// non-empty) into [`LegacyRecipientSpec`] entries summing to exactly `100.00%` (`10_000` bps).
pub fn compile_legacy_recipient_specs(
    rows: &[LegacyDraftRow],
    raw_batch_spec: &str,
) -> Result<Vec<LegacyRecipientSpec>, String> {
    if !raw_batch_spec.trim().is_empty() {
        return parse_legacy_recipient_specs(raw_batch_spec);
    }

    let active_rows: Vec<&LegacyDraftRow> = rows
        .iter()
        .filter(|r| {
            !r.recipient.trim().is_empty()
                || !r.percent.trim().is_empty()
                || !r.personal_note.trim().is_empty()
        })
        .collect();

    if active_rows.is_empty() {
        return Err(String::from("Add at least one recipient."));
    }
    if active_rows.len() > MAX_LEGACY_RECIPIENTS {
        return Err(format!(
            "At most {MAX_LEGACY_RECIPIENTS} recipients are supported in one Legacy Split plan."
        ));
    }

    // Fast path via shared CLI parser when notes do not contain ';' or '\n' delimiters:
    let can_roundtrip_wire_str = active_rows.iter().all(|r| {
        !r.recipient.contains([':', ';', '\n'])
            && !r.percent.contains([':', ';', '\n'])
            && !r.personal_note.contains([';', '\n'])
    });
    if can_roundtrip_wire_str {
        let joined = active_rows
            .iter()
            .map(|r| {
                let rec = r.recipient.trim();
                let pct = r.percent.trim();
                let note = r.personal_note.trim();
                if note.is_empty() {
                    format!("{rec}:{pct}")
                } else {
                    format!("{rec}:{pct}:{note}")
                }
            })
            .collect::<Vec<_>>()
            .join(";");
        return parse_legacy_recipient_specs(&joined);
    }

    let mut specs = Vec::with_capacity(active_rows.len());
    for r in active_rows {
        let rec = r.recipient.trim();
        if rec.is_empty() {
            return Err(String::from(
                "Each row must include a recipient address or @handle.",
            ));
        }
        let share_bps = parse_percent_to_bps(&r.percent)?;
        let note = r.personal_note.trim().to_owned();
        if note.len() > MAX_LEGACY_NOTE_TEXT_BYTES {
            return Err(format!(
                "Personal message for `{rec}` is {} bytes (maximum is {MAX_LEGACY_NOTE_TEXT_BYTES} UTF-8 bytes).",
                note.len()
            ));
        }
        specs.push(LegacyRecipientSpec {
            recipient: rec.to_owned(),
            share_bps,
            personal_note: note,
        });
    }
    let total_bps: u32 = specs.iter().map(|s| u32::from(s.share_bps)).sum();
    if total_bps != u32::from(LEGACY_BPS_TOTAL) {
        return Err(format!(
            "Recipient percentages must add up to exactly 100.00% (currently {}.{:02}%).",
            total_bps / 100,
            total_bps % 100
        ));
    }
    Ok(specs)
}

#[cfg(test)]
mod tests {
    use xcr_types::Amount;

    use super::*;

    #[test]
    fn vault_wire_maps_balance_guardian_and_pending_withdrawals() {
        let owner = Address::from_bytes([0x11; 32]);
        let dest = Address::from_bytes([0x22; 32]);
        let wire = VaultInfoWire {
            owner,
            balance: Amount::from_credits(250).unwrap(),
            timelock_ms: 86_400_000,
            now_ms: 1_000_000,
            has_active_guardian: true,
            pending: vec![(4, dest, Amount::from_credits(50).unwrap(), 87_400_000)],
        };
        let vs = vault_state_from_wire(&wire);
        assert_eq!(vs.balance, Amount::from_credits(250).unwrap());
        assert_eq!(vs.timelock_ms, 86_400_000);
        assert_eq!(vs.guardian_threshold, 1);
        assert_eq!(vs.next_withdrawal_id, 5);
        assert_eq!(vs.pending.len(), 1);
        assert_eq!(vs.pending[0].id, 4);
        assert_eq!(vs.pending[0].destination, dest);
    }

    #[test]
    fn legacy_draft_rows_enforce_100_percent_and_512_byte_note_cap() {
        let rows = vec![
            LegacyDraftRow {
                recipient: String::from("xcrstealth2_spouse"),
                percent: String::from("60"),
                personal_note: String::from("For our family"),
            },
            LegacyDraftRow {
                recipient: String::from("@charity.xcr"),
                percent: String::from("40"),
                personal_note: String::new(),
            },
        ];
        assert_eq!(sum_draft_rows_bps(&rows), Some(10_000));
        let specs = compile_legacy_recipient_specs(&rows, "").unwrap();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].share_bps, 6_000);
        assert_eq!(specs[0].personal_note, "For our family");
        assert_eq!(specs[1].share_bps, 4_000);

        // Rejects non-100% totals:
        let bad = vec![LegacyDraftRow {
            recipient: String::from("@charity.xcr"),
            percent: String::from("90"),
            personal_note: String::new(),
        }];
        assert!(compile_legacy_recipient_specs(&bad, "").is_err());

        // Rejects >512 byte personal message even with newlines/semicolons:
        let over = vec![LegacyDraftRow {
            recipient: String::from("xcrstealth2_spouse"),
            percent: String::from("100"),
            personal_note: "a;\n".repeat(200),
        }];
        assert!(compile_legacy_recipient_specs(&over, "").is_err());
    }

    #[test]
    fn pending_claim_epoch_only_triggers_when_unfinalized_claim_active() {
        let owner = Address::from_bytes([0x33; 32]);
        let mut st = LegacyUiState {
            owner_status: Some(LegacyOwnerStatusWire {
                owner,
                has_policy: true,
                recipient_count: 2,
                inactivity_epochs: 525_600,
                grace_epochs: 43_200,
                last_active_epoch: 10,
                claim_started_epoch: Some(525_620),
                finalized_epoch: None,
                active_epoch: 525_625,
            }),
            ..LegacyUiState::default()
        };
        assert_eq!(st.pending_claim_epoch(), Some(525_620));

        // Once finalized, live veto banner no longer shows:
        st.owner_status.as_mut().unwrap().finalized_epoch = Some(568_825);
        assert_eq!(st.pending_claim_epoch(), None);
    }
}
