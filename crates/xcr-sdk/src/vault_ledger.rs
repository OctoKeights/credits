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

//! The on-device Safety Vault ledger, shared by Credits Desktop and Credits Mobile so both read
//! and write exactly the same file.
//!
//! **Sealed (current).** [`seal_vault_ledger`] writes a fixed-size file
//! ([`VAULT_LEDGER_SEALED_LEN`] bytes, whatever the balance or number of pending withdrawals)
//! sealed with ChaCha20-Poly1305 under a key derived from the seed of the wallet slot that was
//! opened ([`crate::payment_receipts::seal_for_wallet`]). Without that seed it is random bytes:
//! it does not show the vault's balance, and a decoy wallet (duress PIN) opening the same folder
//! cannot read the real wallet's ledger or tell it from its own. [`open_vault_ledger`] reads it.
//!
//! ```text
//! plain (before sealing): [version 1][balance_bits u64][next_id u64][count u8]
//!                         [count x (id u64, amount_bits u64, unlock_at_ms u64)][zeros]
//! ```
//!
//! **Plain text (earlier builds, read once).** `vault_state.txt` / `vault-<net>.txt` held
//! `balance_bits=…`, `next_id=…` and `pending=<id>:<amount_bits>:<unlock_at_ms>` lines in the
//! clear. [`open_vault_ledger`] still reads one and says so
//! ([`VaultLedgerRead::LegacyPlainText`]): the app must then write [`seal_vault_ledger`]'s bytes
//! over it at once, so the clear-text file is gone after the first unlock.

use xcr_types::{Address, Amount, MAX_PENDING_VAULT_WITHDRAWALS, PendingWithdrawal, VaultState};

/// Version byte of the sealed ledger's plain body.
const SEALED_VERSION: u8 = 1;
/// One pending withdrawal: id, amount, unlock time.
const PENDING_LEN: usize = 8 + 8 + 8;
/// The sealed ledger's plain body: always this long, padded with zeros.
pub const VAULT_LEDGER_PLAIN_LEN: usize =
    1 + 8 + 8 + 1 + MAX_PENDING_VAULT_WITHDRAWALS * PENDING_LEN;
/// A sealed ledger file: nonce, sealed body, tag.
pub const VAULT_LEDGER_SEALED_LEN: usize = 12 + VAULT_LEDGER_PLAIN_LEN + 16;
/// The AEAD purpose (and associated data) of the sealed ledger.
const SEAL_PURPOSE: &str = "XCR.VAULT_LEDGER.V1";

/// What [`open_vault_ledger`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultLedgerRead {
    /// A sealed ledger of this wallet: loaded.
    Sealed,
    /// A clear-text ledger from an earlier build: loaded. Write [`seal_vault_ledger`]'s bytes over
    /// the file now.
    LegacyPlainText,
    /// Not this wallet's ledger (the other slot's, or damaged): nothing loaded. Treat the vault as
    /// unknown until the node says otherwise, and do not overwrite the file on this unlock unless
    /// the user acts on the vault.
    NotThisWallet,
}

/// Seals `vault`'s balance, next id and pending withdrawals for the wallet whose slot seed is
/// `seed`: always [`VAULT_LEDGER_SEALED_LEN`] bytes, fresh nonce every time. At most
/// [`MAX_PENDING_VAULT_WITHDRAWALS`] pending withdrawals are kept, as the node allows.
pub fn seal_vault_ledger(seed: &[u8; 32], vault: &VaultState) -> Vec<u8> {
    let mut plain = vec![0u8; VAULT_LEDGER_PLAIN_LEN];
    plain[0] = SEALED_VERSION;
    plain[1..9].copy_from_slice(&vault.balance.bits().to_le_bytes());
    plain[9..17].copy_from_slice(&vault.next_withdrawal_id.to_le_bytes());
    let pending = &vault.pending[..vault.pending.len().min(MAX_PENDING_VAULT_WITHDRAWALS)];
    plain[17] = pending.len() as u8;
    for (i, w) in pending.iter().enumerate() {
        let at = 18 + i * PENDING_LEN;
        plain[at..at + 8].copy_from_slice(&w.id.to_le_bytes());
        plain[at + 8..at + 16].copy_from_slice(&w.amount.bits().to_le_bytes());
        plain[at + 16..at + 24].copy_from_slice(&w.unlock_at_ms.to_le_bytes());
    }
    let sealed = crate::payment_receipts::seal_for_wallet(
        seed,
        SEAL_PURPOSE,
        &plain,
        xcr_crypto::os_random_32(),
    );
    plain.fill(0);
    debug_assert_eq!(sealed.len(), VAULT_LEDGER_SEALED_LEN);
    sealed
}

/// Reads a ledger file's bytes into `vault`: a sealed ledger of the wallet whose slot seed is
/// `seed`, or a clear-text ledger an earlier build wrote (which must then be sealed over at once:
/// see [`VaultLedgerRead`]).
pub fn open_vault_ledger(seed: &[u8; 32], raw: &[u8], vault: &mut VaultState) -> VaultLedgerRead {
    if raw.len() == VAULT_LEDGER_SEALED_LEN {
        if let Some(plain) = crate::payment_receipts::open_for_wallet(seed, SEAL_PURPOSE, raw)
            && apply_sealed_body(vault, &plain)
        {
            return VaultLedgerRead::Sealed;
        }
        return VaultLedgerRead::NotThisWallet;
    }
    match core::str::from_utf8(raw) {
        Ok(text) if is_legacy_text(text) => {
            apply_vault_ledger(vault, text);
            VaultLedgerRead::LegacyPlainText
        }
        _ => VaultLedgerRead::NotThisWallet,
    }
}

fn is_legacy_text(text: &str) -> bool {
    text.lines().any(|l| {
        l.starts_with("balance_bits=") || l.starts_with("next_id=") || l.starts_with("pending=")
    })
}

fn apply_sealed_body(vault: &mut VaultState, plain: &[u8]) -> bool {
    if plain.len() != VAULT_LEDGER_PLAIN_LEN || plain[0] != SEALED_VERSION {
        return false;
    }
    let u64_at = |at: usize| u64::from_le_bytes(plain[at..at + 8].try_into().expect("8 bytes"));
    let count = usize::from(plain[17]);
    if count > MAX_PENDING_VAULT_WITHDRAWALS {
        return false;
    }
    vault.balance = Amount::from_bits(u64_at(1));
    vault.next_withdrawal_id = u64_at(9).max(1);
    vault.pending = (0..count)
        .map(|i| {
            let at = 18 + i * PENDING_LEN;
            PendingWithdrawal {
                id: u64_at(at),
                destination: Address::default(),
                amount: Amount::from_bits(u64_at(at + 8)),
                unlock_at_ms: u64_at(at + 16),
            }
        })
        .collect();
    true
}

/// The ledger's file name inside a wallet's data directory.
pub const VAULT_LEDGER_FILE: &str = "vault_state.txt";

/// Serialises the vault's balance, next id and pending withdrawals as the clear-text ledger of
/// earlier builds. Do not write this to disk: it shows the vault's balance to anyone who can read
/// the folder. Write [`seal_vault_ledger`]'s bytes instead.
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

/// Loads a clear-text ledger into `vault`, replacing its balance, next id and pending
/// withdrawals. For migrating old files; [`open_vault_ledger`] calls it.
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

    fn sample() -> VaultState {
        let mut v = VaultState::new(Amount::from_bits(5_000_000), 86_400_000, 2, Hash32::ZERO);
        v.queue_withdrawal(Address::default(), Amount::from_bits(1_000_000), 1_000)
            .unwrap();
        v
    }

    fn empty() -> VaultState {
        VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO)
    }

    #[test]
    fn sealed_ledger_round_trips_for_its_own_wallet_only() {
        let (real, decoy) = ([1u8; 32], [2u8; 32]);
        let v = sample();
        let sealed = seal_vault_ledger(&real, &v);
        assert_eq!(sealed.len(), VAULT_LEDGER_SEALED_LEN);
        // No clear text: the balance does not appear, in digits or as bytes.
        let bits = v.balance.bits();
        assert!(!sealed.windows(7).any(|w| w == bits.to_string().as_bytes()));
        assert!(!sealed.windows(8).any(|w| w == bits.to_le_bytes()));
        assert!(!sealed.starts_with(b"balance_bits"));

        let mut back = empty();
        assert_eq!(
            open_vault_ledger(&real, &sealed, &mut back),
            VaultLedgerRead::Sealed
        );
        assert_eq!(back.balance, v.balance);
        assert_eq!(back.next_withdrawal_id, v.next_withdrawal_id);
        assert_eq!(back.pending.len(), 1);
        assert_eq!(back.pending[0].amount, Amount::from_bits(1_000_000));
        assert_eq!(back.pending[0].unlock_at_ms, v.pending[0].unlock_at_ms);

        // The decoy's seed cannot read it and loads nothing.
        let mut other = empty();
        assert_eq!(
            open_vault_ledger(&decoy, &sealed, &mut other),
            VaultLedgerRead::NotThisWallet
        );
        assert_eq!(other.balance, Amount::ZERO);
        // A changed byte is refused.
        let mut t = sealed.clone();
        t[40] ^= 1;
        assert_eq!(
            open_vault_ledger(&real, &t, &mut empty()),
            VaultLedgerRead::NotThisWallet
        );
    }

    #[test]
    fn sealed_ledgers_are_the_same_size_whatever_they_hold() {
        let seed = [7u8; 32];
        let mut full = VaultState::new(Amount::from_bits(u64::MAX / 2), 1, 2, Hash32::ZERO);
        for i in 0..MAX_PENDING_VAULT_WITHDRAWALS {
            full.queue_withdrawal(Address::default(), Amount::from_bits(1 + i as u64), 1)
                .unwrap();
        }
        let a = seal_vault_ledger(&seed, &empty());
        let b = seal_vault_ledger(&seed, &full);
        assert_eq!(a.len(), b.len());
        // Fresh nonce: sealing the same state twice gives different bytes.
        assert_ne!(a, seal_vault_ledger(&seed, &empty()));
        let mut back = empty();
        assert_eq!(
            open_vault_ledger(&seed, &b, &mut back),
            VaultLedgerRead::Sealed
        );
        assert_eq!(back.pending.len(), MAX_PENDING_VAULT_WITHDRAWALS);
    }

    #[test]
    fn a_clear_text_ledger_is_read_once_for_migration() {
        let seed = [3u8; 32];
        let text = format_vault_ledger(&sample());
        let mut back = empty();
        assert_eq!(
            open_vault_ledger(&seed, text.as_bytes(), &mut back),
            VaultLedgerRead::LegacyPlainText
        );
        assert_eq!(back.balance, sample().balance);
        // The app then writes the sealed form over it.
        let sealed = seal_vault_ledger(&seed, &back);
        let mut again = empty();
        assert_eq!(
            open_vault_ledger(&seed, &sealed, &mut again),
            VaultLedgerRead::Sealed
        );
        assert_eq!(again.balance, back.balance);
        // Random bytes of another length are nobody's ledger.
        assert_eq!(
            open_vault_ledger(&seed, &[0xff; 40], &mut empty()),
            VaultLedgerRead::NotThisWallet
        );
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
