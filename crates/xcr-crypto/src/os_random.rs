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

//! Randomness from the operating system: the only source of secrets in the workspace.

/// Fills `buf` from the operating system's CSPRNG (`BCryptGenRandom` / `/dev/urandom`).
///
/// Use this, never the clock, process ID or file paths, for every secret: seeds, nonces,
/// ephemeral keys, HTLC preimages, Shamir entropy, salts and tokens.
///
/// # Panics
/// Panics if the operating system's generator fails. There is deliberately no weaker fallback:
/// aborting is safer than issuing guessable keys.
pub fn os_random_fill(buf: &mut [u8]) {
    if let Err(e) = xcr_os_rng::fill_bytes(buf) {
        panic!("operating-system CSPRNG unavailable, refusing to generate weak secrets: {e}");
    }
}

/// Returns 32 bytes from the operating system's CSPRNG. See [`os_random_fill`].
#[must_use]
pub fn os_random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    os_random_fill(&mut out);
    out
}

/// Returns 16 bytes from the operating system's CSPRNG (e.g. keystore salts). See
/// [`os_random_fill`].
#[must_use]
pub fn os_random_16() -> [u8; 16] {
    let mut out = [0u8; 16];
    os_random_fill(&mut out);
    out
}
