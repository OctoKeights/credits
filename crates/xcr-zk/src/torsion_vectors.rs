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

//! Test-only XCR-20 vectors: Curve25519 small-order points and non-canonical encodings that
//! every zero-knowledge decode site must refuse.

use xcr_crypto::EdwardsPoint;

/// Canonical order-2 point `(0, -1)` (`y = p - 1`).
pub(crate) const ORDER2: [u8; 32] = {
    let mut b = [0xffu8; 32];
    b[0] = 0xec;
    b[31] = 0x7f;
    b
};

/// Canonical order-4 point `(sqrt(-1), 0)` (`y = 0`).
pub(crate) const ORDER4: [u8; 32] = [0u8; 32];

/// Canonical order-8 point (one of the four generators of the 8-torsion subgroup).
pub(crate) const ORDER8: [u8; 32] = [
    0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
    0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
];

/// Non-canonical encoding of the identity: `y = p + 1` (reduces to `y = 1`).
pub(crate) const NON_CANONICAL_IDENTITY: [u8; 32] = {
    let mut b = [0xffu8; 32];
    b[0] = 0xee;
    b[31] = 0x7f;
    b
};

/// Non-canonical encoding of the identity: `x = 0` with the sign bit set.
pub(crate) const NEGATIVE_ZERO_IDENTITY: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 1;
    b[31] = 0x80;
    b
};

pub(crate) fn torsion_points() -> [EdwardsPoint; 3] {
    let pts = [ORDER2, ORDER4, ORDER8].map(|b| EdwardsPoint::from_bytes(&b).unwrap());
    let id = EdwardsPoint::identity();
    assert_eq!(pts[0].double(), id);
    assert_ne!(pts[1].double(), id);
    assert_eq!(pts[1].double().double(), id);
    assert_ne!(pts[2].double().double(), id);
    assert_eq!(pts[2].double().double().double(), id);
    pts
}

/// Encodings a strict decoder must refuse in place of the honest point `honest`: the honest
/// point plus each small-order point, each bare small-order point, and the non-canonical
/// encodings of the identity.
pub(crate) fn malleated(honest: &[u8; 32]) -> Vec<[u8; 32]> {
    let p = EdwardsPoint::from_bytes(honest).expect("honest point decodes");
    let mut out = Vec::new();
    for t in torsion_points() {
        out.push((p + t).to_bytes());
        out.push(t.to_bytes());
    }
    out.push(NON_CANONICAL_IDENTITY);
    out.push(NEGATIVE_ZERO_IDENTITY);
    out
}

#[test]
fn vectors_are_what_they_claim() {
    torsion_points();
    assert!(EdwardsPoint::from_bytes(&NON_CANONICAL_IDENTITY).is_none());
    assert!(EdwardsPoint::from_bytes(&NEGATIVE_ZERO_IDENTITY).is_none());
}
