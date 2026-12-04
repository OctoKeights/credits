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

//! Long-horizon simulations of the money (`docs/TESTING.md` §5): 1,000 years of epochs under each
//! fee scenario, every epoch checked for conservation and overflow.

use xcr_sim::{EPOCHS_PER_YEAR, Scenario, run, run_with_supply_floor};
use xcr_types::BITS_PER_CREDIT;

const XCR: u128 = BITS_PER_CREDIT as u128;

/// Proves CLAIM-INV-01: over 1,000 years, issuance stays about 2.73 billion XCR, a tiny fraction
/// of the `u64` range of `Amount`, money is conserved to the bit in every epoch under every fee
/// scenario, and the supply never leaves the `u64` range even when burning outruns issuance.
#[test]
fn a_thousand_years_of_money_is_conserved_and_never_overflows() {
    // One thread per scenario: each steps 525.6 million epochs.
    let runs: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = Scenario::ALL
            .map(|scenario| s.spawn(move || (scenario, run(scenario, 1_000))))
            .into_iter()
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (scenario, result) in runs {
        let rows =
            result.unwrap_or_else(|v| panic!("{}: epoch {}: {}", scenario.name(), v.epoch, v.what));
        let last = rows.last().unwrap();
        // 5 XCR a tail epoch plus the bootstrap bonus that halves yearly: 2.628 M a year.
        let tail = 1_000 * EPOCHS_PER_YEAR as u128 * 5 * XCR;
        let bonus = 2 * EPOCHS_PER_YEAR as u128 * 95 * XCR;
        assert!(last.minted_bits <= tail + bonus, "{}", scenario.name());
        assert!(last.minted_bits >= tail, "{}", scenario.name());
        assert!(last.minted_bits / XCR > 2_700_000_000 && last.minted_bits / XCR < 2_730_000_000);
        // 0.015% of the u64 range, as LONG_TERM_SUSTAINABILITY.md §1 says.
        assert!(last.minted_bits * 10_000 / u64::MAX as u128 <= 2);
    }
}

/// Without a supply floor (the practice network before its rule version 2), heavy fee demand
/// burns supply year after year.
#[test]
fn without_the_supply_floor_guard_a_burn_that_outruns_issuance_shrinks_supply() {
    let rows = run(Scenario::BurnOutrunsIssuance, 60).unwrap();
    let peak = rows.iter().map(|r| r.circulating_bits).max().unwrap();
    // With 100 XCR an epoch of demand the 15% burn outruns the 5 XCR tail; within about 30
    // years circulation settles where the burn equals issuance, under a thousandth of its peak.
    assert!(rows.last().unwrap().circulating_bits < peak / 1_000);
}

/// A silent network still pays workers every epoch: issuance never stops and the pool drains
/// to them slowly, so security does not starve when nobody pays fees.
#[test]
fn a_silent_network_still_pays_workers_every_year() {
    let rows = run(Scenario::Silent, 200).unwrap();
    for r in &rows {
        assert!(r.paid_to_workers_bits >= EPOCHS_PER_YEAR as u128 * 5 * XCR);
    }
}

/// Safeguard 16 over 60 years: with Mainnet's supply floor (half of everything ever issued), the same
/// demand that burns circulation down to about 33,000 XCR never takes supply below the floor by
/// more than one epoch's burn. Circulation stays in the tens of millions, the floor engages in
/// the eighth year, and money is still conserved to the bit in every epoch.
#[test]
fn with_the_supply_floor_a_burn_that_outruns_issuance_cannot_shrink_supply_below_half_of_issuance()
{
    let floor_bps = xcr_consensus::SUPPLY_FLOOR_BPS as u128;
    let rows = run_with_supply_floor(Scenario::BurnOutrunsIssuance, 60, floor_bps as u16).unwrap();
    // At most one epoch's burn below the floor: 15% of 100 XCR.
    let slack = 15 * XCR;
    for r in &rows {
        let supply = r.minted_bits - r.burned_bits;
        assert!(
            supply * 10_000 + slack * 10_000 >= r.minted_bits * floor_bps,
            "year {}: supply {} of {} issued",
            r.year,
            supply / XCR,
            r.minted_bits / XCR
        );
    }
    let first_guarded = rows.iter().find(|r| r.guarded_epochs > 0).unwrap().year;
    assert_eq!(first_guarded, 8);
    let year_30 = &rows[29];
    assert!(year_30.circulating_bits / XCR as u64 > 70_000_000);
    // The floor changes nothing under ordinary demand.
    assert_eq!(
        run_with_supply_floor(Scenario::Steady, 60, floor_bps as u16).unwrap(),
        run(Scenario::Steady, 60).unwrap()
    );
}
