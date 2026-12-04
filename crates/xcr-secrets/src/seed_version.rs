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

//! Telling seeds made by this version of Credits apart from guessable ones made by earlier builds.
//!
//! Builds before 2026-11-29 derived wallet seeds, node identities and the release-signing key from
//! the clock (`docs/QUANTUM_READINESS.md` §3.4). Anyone who can guess roughly when a key was made
//! can recompute it. Such a seed can't be repaired, only replaced, so the apps have to be able to
//! recognise one.
//!
//! Every seed made from now on carries a **version mark**: it is drawn from the operating system's
//! generator until `domain_hash(SEED_MARK_TAG, seed)` begins with [`SEED_MARK`]. The mark is a
//! property of the 32 seed bytes themselves, so it survives the 24 recovery words, Shamir shares
//! and every file format. A seed without it was made by an earlier build (or by other software),
//! and wallets treat it as guessable.
//!
//! - **Cost to security:** fixing 16 bits leaves 240 bits of secret, far beyond any search.
//! - **Cost to speed:** about 65,000 hashes per new seed, a few milliseconds.
//! - **False reassurance:** an old seed carries the mark by chance once in 65,536 seeds.

use xcr_crypto::domain_hash;

/// Domain tag of the hash whose first bytes must equal [`SEED_MARK`].
pub const SEED_MARK_TAG: &str = "XCR.SEED.VERSION_MARK.V2";
/// The 16-bit version mark every new seed carries.
pub const SEED_MARK: [u8; 2] = [0x5e, 0xed];
/// Domain tag used to draw candidate seeds from one OS random value.
const CANDIDATE_TAG: &str = "XCR.SEED.CANDIDATE.V2";

/// Memo on the private payment that moves a wallet's money to its replacement, so the new wallet
/// records it as a transfer between your own wallets rather than as income.
pub const MOVE_TO_NEW_WALLET_MEMO: &str = "Moved to a new wallet";

/// `true` if `seed` carries this version's mark, so it came from the operating system's
/// generator rather than an earlier build's clock-derived key generation.
#[must_use]
pub fn is_current_seed(seed: &[u8; 32]) -> bool {
    domain_hash(SEED_MARK_TAG, &[seed]).0[..2] == SEED_MARK
}

/// A fresh 32-byte master seed from the operating system's generator, carrying the version mark.
/// Use this for every wallet, node identity, miner wallet and release-signing key.
///
/// # Panics
/// Panics if the operating system's generator fails (see `xcr_crypto::os_random_fill`): there is
/// deliberately no weaker fallback.
#[must_use]
pub fn new_master_seed() -> [u8; 32] {
    loop {
        // Candidates are hashes of one secret OS value and a counter, so they're as unpredictable
        // as the OS value itself. A fresh OS value per round keeps the search short in the
        // vanishingly rare case that 2^20 candidates all miss.
        let base = xcr_crypto::os_random_32();
        for counter in 0u64..(1 << 20) {
            let candidate = domain_hash(CANDIDATE_TAG, &[&base, &counter.to_le_bytes()]).0;
            if is_current_seed(&candidate) {
                return candidate;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_seeds_carry_the_mark_and_differ() {
        let a = new_master_seed();
        let b = new_master_seed();
        assert!(is_current_seed(&a));
        assert!(is_current_seed(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn clock_derived_seeds_are_flagged() {
        // The old desktop and CLI seeds: a hash of a timestamp. Almost none carry the mark.
        let marked = (0u64..10_000)
            .map(|t| {
                domain_hash(
                    "XCR.DESKTOP.NEW_WALLET.V1",
                    &[
                        &(1_764_000_000_000_000_000u128 + u128::from(t)).to_le_bytes(),
                        &4242u32.to_le_bytes(),
                    ],
                )
                .0
            })
            .filter(is_current_seed)
            .count();
        assert!(marked <= 2, "{marked} of 10,000 old seeds looked current");
        assert!(!is_current_seed(&[42u8; 32]));
    }
}
