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

//! The Pocket and the Vault: what an account holds and the only ways it may change.

use super::*;

/// Maximum concurrent unmatured withdrawals queued inside a single `VaultState`.
pub const MAX_PENDING_VAULT_WITHDRAWALS: usize = 64;

/// Errors produced by `Pocket` and `Vault` sovereign account transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    InsufficientBalance {
        available: Amount,
        requested: Amount,
    },
    DailyPocketLimitExceeded {
        remaining_today: Amount,
        requested: Amount,
    },
    InvalidNonce {
        expected: u64,
        actual: u64,
    },
    AmountOverflow,
    WithdrawalNotFound(u64),
    ZeroWithdrawalAmount,
    PendingWithdrawalLimitExceeded {
        max_pending: usize,
    },
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientBalance {
                available,
                requested,
            } => {
                write!(
                    f,
                    "insufficient balance: available {available}, requested {requested}"
                )
            }
            Self::DailyPocketLimitExceeded {
                remaining_today,
                requested,
            } => {
                write!(
                    f,
                    "daily Pocket tap limit exceeded: remaining {remaining_today}, requested {requested}"
                )
            }
            Self::InvalidNonce { expected, actual } => {
                write!(
                    f,
                    "invalid account nonce: expected {expected}, got {actual}"
                )
            }
            Self::AmountOverflow => f.write_str("fixed-point XCR amount overflow"),
            Self::WithdrawalNotFound(id) => write!(f, "pending Vault withdrawal #{id} not found"),
            Self::ZeroWithdrawalAmount => {
                f.write_str("Vault withdrawal amount must be greater than zero")
            }
            Self::PendingWithdrawalLimitExceeded { max_pending } => {
                write!(
                    f,
                    "maximum pending Vault withdrawals ({max_pending}) reached"
                )
            }
        }
    }
}

impl std::error::Error for AccountError {}

/// The daily limit of a Pocket the protocol opens while crediting it: a claimed stealth output,
/// held payment or drop, a cashed cheque, or a miner's reward Pocket. It is the same for every
/// such Pocket, so whoever sends the credit has no say in it. An owner who wants another limit
/// opens the Pocket first with a registration signed by its own key (`RegisterPocket`).
pub const DEFAULT_POCKET_DAILY_LIMIT: Amount = Amount::from_bits(250 * BITS_PER_CREDIT);

/// Instant-tap `Spending Pocket`, signed with an edwards25519 Schnorr key
/// (`SignatureScheme::PocketSchnorr25519`) and bounded by a daily limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PocketState {
    pub balance: Amount,
    pub nonce: u64,
    pub daily_spent: Amount,
    pub daily_limit: Amount,
    pub current_day: u64,
    /// A spare 32-byte commitment, [`Hash32::ZERO`] while unset. No operation sets it yet. It
    /// is kept for an upgrade that lets an account commit to a second key (a quantum-safe
    /// escape key, or the record of a key rotation) without changing how a Pocket is stored
    /// or hashed into the state root: the Pocket leaf always commits to the slot, so setting it
    /// changes only that Pocket's leaf, and one proof of a Pocket also proves whether its slot
    /// is set.
    pub aux_commitment: Hash32,
}

impl PocketState {
    pub const fn new(balance: Amount, daily_limit: Amount) -> Self {
        Self {
            balance,
            nonce: 0,
            daily_spent: Amount::ZERO,
            daily_limit,
            current_day: 0,
            aux_commitment: Hash32::ZERO,
        }
    }

    /// Executes a 1-RTT single-owner debit, enforcing nonce sequence and daily tap cap.
    pub fn spend_fast(
        &mut self,
        total_debit: Amount,
        nonce: u64,
        day_index: u64,
    ) -> Result<(), AccountError> {
        if nonce != self.nonce {
            return Err(AccountError::InvalidNonce {
                expected: self.nonce,
                actual: nonce,
            });
        }
        if day_index > self.current_day {
            self.current_day = day_index;
            self.daily_spent = Amount::ZERO;
        }
        let remaining_today = self
            .daily_limit
            .checked_sub(self.daily_spent)
            .unwrap_or(Amount::ZERO);
        if total_debit > remaining_today {
            return Err(AccountError::DailyPocketLimitExceeded {
                remaining_today,
                requested: total_debit,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        let next_daily = self
            .daily_spent
            .checked_add(total_debit)
            .ok_or(AccountError::AmountOverflow)?;

        self.balance = next_balance;
        self.daily_spent = next_daily;
        self.nonce += 1;
        Ok(())
    }

    /// Executes a contract or shielded-pool debit from a `Pocket` without incrementing the
    /// fast-path sequence `nonce` (contracts carry their own signed domain IDs), while strictly
    /// enforcing `daily_limit` and advancing `current_day`. The ledger applies this rule to every
    /// contract record that lowers a Pocket's balance, on the day of the seal it runs in
    /// (`xcr_storage::pocket_spending`).
    pub fn debit_contract(
        &mut self,
        total_debit: Amount,
        day_index: u64,
    ) -> Result<(), AccountError> {
        if day_index > self.current_day {
            self.current_day = day_index;
            self.daily_spent = Amount::ZERO;
        }
        let remaining_today = self
            .daily_limit
            .checked_sub(self.daily_spent)
            .unwrap_or(Amount::ZERO);
        if total_debit > remaining_today {
            return Err(AccountError::DailyPocketLimitExceeded {
                remaining_today,
                requested: total_debit,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        let next_daily = self
            .daily_spent
            .checked_add(total_debit)
            .ok_or(AccountError::AmountOverflow)?;
        self.balance = next_balance;
        self.daily_spent = next_daily;
        Ok(())
    }

    pub fn credit(&mut self, incoming: Amount) -> Result<(), AccountError> {
        self.balance = self
            .balance
            .checked_add(incoming)
            .ok_or(AccountError::AmountOverflow)?;
        Ok(())
    }

    /// Sweeps `amount` (paying `fee`) from this `Pocket` into the **same owner's** time-locked
    /// `Savings Vault` (`docs/LONG_TERM_SUSTAINABILITY.md` #25), bypassing `daily_limit` so a
    /// dormant pocket whose historical `daily_limit` fell below a future century's `base_fee` can
    /// always rescue its own funds into Vault custody.
    pub fn rescue_to_own_vault(
        &mut self,
        amount: Amount,
        fee: Amount,
        nonce: u64,
    ) -> Result<(), AccountError> {
        if nonce != self.nonce {
            return Err(AccountError::InvalidNonce {
                expected: self.nonce,
                actual: nonce,
            });
        }
        if amount.is_zero() {
            return Err(AccountError::ZeroWithdrawalAmount);
        }
        let total_debit = amount
            .checked_add(fee)
            .ok_or(AccountError::AmountOverflow)?;
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        self.balance = next_balance;
        self.nonce += 1;
        Ok(())
    }
}

/// Time-locked withdrawal queued inside a user's `Savings Vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWithdrawal {
    pub id: u64,
    pub destination: Address,
    pub amount: Amount,
    pub unlock_at_ms: u64,
}

/// Wrench-attack-resistant `Savings Vault` with protocol-enforced cooling window
/// and hash-based WOTS+ guardian Merkle root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultState {
    pub balance: Amount,
    pub timelock_ms: u64,
    pub guardian_threshold: u8,
    pub pq_guardian_root: Hash32,
    pub next_withdrawal_id: u64,
    pub pending: Vec<PendingWithdrawal>,
}

impl VaultState {
    pub const fn new(
        balance: Amount,
        timelock_ms: u64,
        guardian_threshold: u8,
        pq_guardian_root: Hash32,
    ) -> Self {
        Self {
            balance,
            timelock_ms,
            guardian_threshold,
            pq_guardian_root,
            next_withdrawal_id: 1,
            pending: Vec::new(),
        }
    }

    /// Escrows `amount` into a time-locked withdrawal maturing at `now_ms + timelock_ms`.
    pub fn queue_withdrawal(
        &mut self,
        destination: Address,
        amount: Amount,
        now_ms: u64,
    ) -> Result<u64, AccountError> {
        if amount.is_zero() {
            return Err(AccountError::ZeroWithdrawalAmount);
        }
        if self.pending.len() >= MAX_PENDING_VAULT_WITHDRAWALS {
            return Err(AccountError::PendingWithdrawalLimitExceeded {
                max_pending: MAX_PENDING_VAULT_WITHDRAWALS,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(amount)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: amount,
                })?;
        let unlock_at_ms = now_ms
            .checked_add(self.timelock_ms)
            .ok_or(AccountError::AmountOverflow)?;
        let id = self.next_withdrawal_id;
        self.next_withdrawal_id = self
            .next_withdrawal_id
            .checked_add(1)
            .ok_or(AccountError::AmountOverflow)?;
        self.balance = next_balance;
        self.pending.push(PendingWithdrawal {
            id,
            destination,
            amount,
            unlock_at_ms,
        });
        Ok(id)
    }

    /// Cancels an unmatured withdrawal under duress/phishing recovery, restoring `Vault` funds.
    pub fn emergency_cancel(&mut self, withdrawal_id: u64) -> Result<Amount, AccountError> {
        let pos = self
            .pending
            .iter()
            .position(|w| w.id == withdrawal_id)
            .ok_or(AccountError::WithdrawalNotFound(withdrawal_id))?;
        // Add first. Removing the withdrawal and then failing the add would drop the escrowed bits.
        let next_balance = self
            .balance
            .checked_add(self.pending[pos].amount)
            .ok_or(AccountError::AmountOverflow)?;
        let cancelled = self.pending.remove(pos);
        self.balance = next_balance;
        Ok(cancelled.amount)
    }

    /// Releases all queued withdrawals whose cooling window has elapsed (`unlock_at_ms <= now_ms`).
    pub fn release_matured(&mut self, now_ms: u64) -> Vec<PendingWithdrawal> {
        let mut matured = Vec::new();
        let mut remaining = Vec::with_capacity(self.pending.len());
        for item in self.pending.drain(..) {
            if item.unlock_at_ms <= now_ms {
                matured.push(item);
            } else {
                remaining.push(item);
            }
        }
        self.pending = remaining;
        matured
    }
}
