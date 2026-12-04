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

//! **The money rules no upgrade may change**, as every node checks them while it runs
//! (`docs/UPGRADES.md` §12 item 1).
//!
//! New coins appear only in a seal's settlement: never more than that epoch's emission, once per
//! epoch, and on Mainnet never more in total than the schedule allows up to that epoch. A node
//! checks each settlement against these rules before it writes it, and checks its whole ledger
//! when it starts. A record that breaks them stops the node with an error instead of being
//! applied. This module is in the rules layer, which every release carries, and the check every
//! node runs before installing a release (`docs/UPGRADES.md` §12) makes sure no release drops it.

use core::fmt;

use xcr_consensus::NetworkProfile;
use xcr_ponc::{EpochShareDag, INITIAL_EPOCH_EMISSION_BITS, TAIL_EPOCH_EMISSION_BITS};
use xcr_types::{Amount, EpochId};

/// Epochs between halvings of the part of the emission above the tail (about a year).
pub const HALVING_EPOCHS: u64 = 525_600;

/// The emission of `epoch`: what a seal for it mints when it pays any work (WHITEPAPER §5.3).
pub fn epoch_emission(epoch: EpochId) -> Amount {
    EpochShareDag::phase1_epoch_emission(epoch)
}

/// Everything the schedule lets exist once epoch `epoch` is settled: the sum of the emission of
/// every epoch from 0 to `epoch`, in bits. Exact, in closed form, for every epoch.
pub fn issuance_cap(epoch: EpochId) -> u128 {
    let epochs = u128::from(epoch.0) + 1;
    let mut total = epochs * u128::from(TAIL_EPOCH_EMISSION_BITS);
    let bonus = u128::from(INITIAL_EPOCH_EMISSION_BITS - TAIL_EPOCH_EMISSION_BITS);
    let period = u128::from(HALVING_EPOCHS);
    // `phase1_epoch_emission` caps the halvings at 63; the bonus is zero long before.
    for k in 0..64u32 {
        let start = u128::from(k) * period;
        if start >= epochs {
            break;
        }
        let in_period = if k == 63 {
            epochs - start
        } else {
            (epochs - start).min(period)
        };
        total += in_period * (bonus >> k);
    }
    total
}

/// The money a ledger holds before a seal's settlement, as the money rules need it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IssuedBefore {
    /// Everything issued so far: what circulates plus everything burned.
    pub issued_bits: u128,
    /// The epoch of the last settlement the ledger applied (`latest_epoch`).
    pub latest_epoch: EpochId,
}

impl IssuedBefore {
    /// A ledger that has settled nothing yet: nothing issued, at epoch 0.
    pub const fn is_empty(&self) -> bool {
        self.issued_bits == 0 && self.latest_epoch.0 == 0
    }
}

/// A money rule a settlement or a ledger would break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoneyRuleBroken {
    /// A settlement mints more than its epoch's emission.
    MintsMoreThanEmission {
        epoch: EpochId,
        minted_bits: u64,
        emission_bits: u64,
    },
    /// A settlement mints for an epoch at or before one the ledger already settled.
    MintsTwice {
        epoch: EpochId,
        latest_epoch: EpochId,
    },
    /// More would exist than the schedule allows up to the epoch (Mainnet).
    AboveSchedule {
        epoch: EpochId,
        issued_bits: u128,
        cap_bits: u128,
    },
}

impl fmt::Display for MoneyRuleBroken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MintsMoreThanEmission {
                epoch,
                minted_bits,
                emission_bits,
            } => write!(
                f,
                "money rule broken: the settlement of epoch {} mints {minted_bits} bits, more \
                 than the epoch's emission of {emission_bits} bits",
                epoch.0
            ),
            Self::MintsTwice {
                epoch,
                latest_epoch,
            } => write!(
                f,
                "money rule broken: a settlement mints for epoch {} after epoch {} was already \
                 settled",
                epoch.0, latest_epoch.0
            ),
            Self::AboveSchedule {
                epoch,
                issued_bits,
                cap_bits,
            } => write!(
                f,
                "money rule broken: {issued_bits} bits would exist at epoch {}, more than the \
                 {cap_bits} bits the emission schedule allows",
                epoch.0
            ),
        }
    }
}

impl std::error::Error for MoneyRuleBroken {}

/// Checks a settlement for `epoch` that mints `minted` on a ledger holding `before`: at most the
/// epoch's emission, never for an epoch already settled, and on Mainnet never above the
/// schedule. A settlement that mints nothing (an epoch with no work, or a ledger restating
/// payouts) passes the first two rules whatever its epoch.
pub fn check_settlement_mint(
    network: NetworkProfile,
    before: IssuedBefore,
    epoch: EpochId,
    minted: Amount,
) -> Result<(), MoneyRuleBroken> {
    if minted.is_zero() {
        return Ok(());
    }
    let emission = epoch_emission(epoch);
    if minted > emission {
        return Err(MoneyRuleBroken::MintsMoreThanEmission {
            epoch,
            minted_bits: minted.bits(),
            emission_bits: emission.bits(),
        });
    }
    if !before.is_empty() && epoch <= before.latest_epoch {
        return Err(MoneyRuleBroken::MintsTwice {
            epoch,
            latest_epoch: before.latest_epoch,
        });
    }
    check_issued_within_schedule(
        network,
        before.issued_bits + u128::from(minted.bits()),
        epoch,
    )
}

/// Checks the settlement that opens a compacted or freshly synced log: it restates everything
/// issued so far (`minted`) at `epoch`, the ledger's latest settled epoch, so the per-epoch
/// rules don't apply to it; on Mainnet it must still be within the schedule.
pub fn check_restated_issuance(
    network: NetworkProfile,
    epoch: EpochId,
    minted: Amount,
) -> Result<(), MoneyRuleBroken> {
    check_issued_within_schedule(network, u128::from(minted.bits()), epoch)
}

/// Checks that `issued_bits` (circulating plus burned) is no more than the schedule allows once
/// `epoch` is settled. Only Mainnet: the test networks grant new accounts a little test money
/// outside seals.
pub fn check_issued_within_schedule(
    network: NetworkProfile,
    issued_bits: u128,
    epoch: EpochId,
) -> Result<(), MoneyRuleBroken> {
    if network != NetworkProfile::Mainnet {
        return Ok(());
    }
    let cap_bits = issuance_cap(epoch);
    if issued_bits > cap_bits {
        return Err(MoneyRuleBroken::AboveSchedule {
            epoch,
            issued_bits,
            cap_bits,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summed_cap(epoch: u64) -> u128 {
        (0..=epoch)
            .map(|e| u128::from(epoch_emission(EpochId(e)).bits()))
            .sum()
    }

    #[test]
    fn the_cap_is_the_sum_of_every_epochs_emission() {
        for e in [
            0, 1, 2, 525_598, 525_599, 525_600, 525_601, 1_051_199, 1_051_200, 1_400_000,
        ] {
            assert_eq!(issuance_cap(EpochId(e)), summed_cap(e), "epoch {e}");
        }
        // A year of 1-minute epochs: 52.56 M XCR in year 1 (WHITEPAPER §5.3).
        assert_eq!(
            issuance_cap(EpochId(HALVING_EPOCHS - 1)),
            u128::from(epoch_emission(EpochId(0)).bits()) * u128::from(HALVING_EPOCHS)
        );
        // Far in the future only the tail is left, and nothing overflows.
        let far = EpochId(u64::MAX);
        assert!(issuance_cap(far) > issuance_cap(EpochId(u64::MAX / 2)));
        assert_eq!(
            issuance_cap(EpochId(70 * HALVING_EPOCHS))
                - issuance_cap(EpochId(70 * HALVING_EPOCHS - 1)),
            u128::from(TAIL_EPOCH_EMISSION_BITS)
        );
    }

    /// Proves CLAIM-UPG-06.
    #[test]
    fn a_settlement_never_mints_more_than_the_schedule_or_twice() {
        let empty = IssuedBefore::default();
        let e5 = EpochId(5);
        let emission = epoch_emission(e5);
        for network in [
            NetworkProfile::Mainnet,
            NetworkProfile::TestnetBeta,
            NetworkProfile::LocalDevnet,
        ] {
            // The epoch's emission, once, is fine; a bit more is not.
            let after_four = IssuedBefore {
                issued_bits: issuance_cap(EpochId(4)),
                latest_epoch: EpochId(4),
            };
            assert_eq!(
                check_settlement_mint(network, after_four, e5, emission),
                Ok(())
            );
            assert!(matches!(
                check_settlement_mint(
                    network,
                    after_four,
                    e5,
                    emission.saturating_add(Amount::from_bits(1))
                ),
                Err(MoneyRuleBroken::MintsMoreThanEmission { .. })
            ));
            // Minting again for an epoch already settled is refused.
            let after_five = IssuedBefore {
                issued_bits: issuance_cap(e5),
                latest_epoch: e5,
            };
            assert!(matches!(
                check_settlement_mint(network, after_five, e5, emission),
                Err(MoneyRuleBroken::MintsTwice { .. })
            ));
            assert!(matches!(
                check_settlement_mint(network, after_five, EpochId(3), Amount::from_bits(1)),
                Err(MoneyRuleBroken::MintsTwice { .. })
            ));
            // An epoch with no work mints nothing, whatever its epoch.
            assert_eq!(
                check_settlement_mint(network, after_five, e5, Amount::ZERO),
                Ok(())
            );
            // A new ledger may settle its first epoch, epoch 0 included.
            assert_eq!(
                check_settlement_mint(network, empty, EpochId(0), epoch_emission(EpochId(0))),
                Ok(())
            );
        }
        // On Mainnet nothing may exist beyond the schedule, even from settlements that are each
        // within their epoch's emission.
        let overfull = IssuedBefore {
            issued_bits: issuance_cap(EpochId(4)) + 1,
            latest_epoch: EpochId(4),
        };
        assert!(matches!(
            check_settlement_mint(NetworkProfile::Mainnet, overfull, e5, emission),
            Err(MoneyRuleBroken::AboveSchedule { .. })
        ));
        assert!(
            check_issued_within_schedule(NetworkProfile::Mainnet, issuance_cap(e5) + 1, e5)
                .is_err()
        );
        assert!(
            check_issued_within_schedule(NetworkProfile::Mainnet, issuance_cap(e5), e5).is_ok()
        );
        // Test networks grant test money outside seals, so only the per-seal rules apply there.
        assert_eq!(
            check_settlement_mint(NetworkProfile::TestnetBeta, overfull, e5, emission),
            Ok(())
        );
    }

    /// A compacted or synced log opens with one settlement restating everything issued so far;
    /// on Mainnet it must still be within the schedule.
    ///
    /// Proves CLAIM-UPG-06.
    #[test]
    fn a_restated_ledger_is_held_to_the_schedule() {
        let e9 = EpochId(9);
        let all = Amount::from_bits(u64::try_from(issuance_cap(e9)).unwrap());
        for network in [NetworkProfile::Mainnet, NetworkProfile::TestnetBeta] {
            assert_eq!(check_restated_issuance(network, e9, all), Ok(()));
        }
        let more = all.saturating_add(Amount::from_bits(1));
        assert!(matches!(
            check_restated_issuance(NetworkProfile::Mainnet, e9, more),
            Err(MoneyRuleBroken::AboveSchedule { .. })
        ));
        assert_eq!(
            check_restated_issuance(NetworkProfile::LocalDevnet, e9, more),
            Ok(())
        );
    }
}
