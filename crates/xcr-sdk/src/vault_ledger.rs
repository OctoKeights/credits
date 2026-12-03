// SPDX-License-Identifier: Apache-2.0

//! The on-device Safety Vault ledger (`vault_state.txt`), shared by Credits Desktop and
//! Credits Mobile so both read and write exactly the same file.
//!
//! ```text
//! balance_bits=5000000
//! next_id=3
//! pending=<id>:<amount_bits>:<unlock_at_ms>
//! ```

use xcr_types::{Address, Amount, PendingWithdrawal, VaultState};

/// The ledger's file name inside a wallet's data directory.
pub const VAULT_LEDGER_FILE: &str = "vault_state.txt";

/// Serialises the vault's balance, next id and pending withdrawals.
pub fn format_vault_ledger(vault: &VaultState) -> String {
    let mut out = format!(
        "balance_bits={}\nnext_id={}\n",
        vault.balance.bits(),
        vault.next_withdrawal_id
    );
    for w in &vault.pending {
        out.push_str(&format!(
            "pending={}:{}:{}\n",
            w.id,
            w.amount.bits(),
            w.unlock_at_ms
        ));
    }
    out
}

/// Loads a ledger into `vault`, replacing its balance, next id and pending withdrawals.
/// Malformed lines are skipped. Pending withdrawals always pay the wallet's own pocket, so
/// the destination isn't stored.
pub fn apply_vault_ledger(vault: &mut VaultState, text: &str) {
    vault.pending.clear();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("balance_bits=")
            && let Ok(bits) = v.trim().parse()
        {
            vault.balance = Amount::from_bits(bits);
        } else if let Some(v) = line.strip_prefix("next_id=")
            && let Ok(id) = v.trim().parse::<u64>()
        {
            vault.next_withdrawal_id = id.max(1);
        } else if let Some(v) = line.strip_prefix("pending=") {
            let parts: Vec<&str> = v.split(':').collect();
            if let [id, bits, unlock] = parts[..]
                && let (Ok(id), Ok(bits), Ok(unlock_at_ms)) =
                    (id.parse(), bits.parse(), unlock.parse())
            {
                vault.pending.push(PendingWithdrawal {
                    id,
                    destination: Address::default(),
                    amount: Amount::from_bits(bits),
                    unlock_at_ms,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_types::Hash32;

    #[test]
    fn ledger_round_trips() {
        let mut v = VaultState::new(Amount::from_bits(5_000_000), 86_400_000, 2, Hash32::ZERO);
        v.queue_withdrawal(Address::default(), Amount::from_bits(1_000_000), 1_000)
            .unwrap();
        let text = format_vault_ledger(&v);

        let mut back = VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO);
        apply_vault_ledger(&mut back, &text);
        assert_eq!(back.balance, v.balance);
        assert_eq!(back.next_withdrawal_id, v.next_withdrawal_id);
        assert_eq!(back.pending.len(), 1);
        assert_eq!(back.pending[0].amount, Amount::from_bits(1_000_000));
        assert_eq!(back.pending[0].unlock_at_ms, v.pending[0].unlock_at_ms);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let mut v = VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO);
        apply_vault_ledger(
            &mut v,
            "balance_bits=x\npending=1:2\nnext_id=0\nbalance_bits=7\n",
        );
        assert_eq!(v.balance, Amount::from_bits(7));
        assert_eq!(v.next_withdrawal_id, 1);
        assert!(v.pending.is_empty());
    }
}
