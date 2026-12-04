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

//! The state commitment an epoch header carries, and the four-dot Credchip status.

use super::*;

/// Versioned cryptographic state-commitment envelope (`docs/LONG_TERM_SUSTAINABILITY.md` #14),
/// allowing future protocol eras to widen state roots from 256-bit (`SHA-256` / `RPO-256`) to
/// 384-bit (`SHA-3-384`) or 512-bit (`SHA-3-512`) without rewriting wire structs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateCommitment {
    /// Genesis v1 256-bit state root (`tag = 1`, `32` bytes).
    V1_256(Hash32),
    /// Post-century 384-bit state root (`tag = 2`, `48` bytes).
    V2_384([u8; 48]),
    /// Maximum-margin 512-bit state root (`tag = 3`, `64` bytes).
    V3_512([u8; 64]),
}

impl StateCommitment {
    pub const TAG_V1_256: u8 = 1;
    pub const TAG_V2_384: u8 = 2;
    pub const TAG_V3_512: u8 = 3;

    #[inline]
    pub const fn bit_width(&self) -> u16 {
        match self {
            Self::V1_256(_) => 256,
            Self::V2_384(_) => 384,
            Self::V3_512(_) => 512,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::V1_256(h) => {
                let mut out = Vec::with_capacity(33);
                out.push(Self::TAG_V1_256);
                out.extend_from_slice(h.as_bytes());
                out
            }
            Self::V2_384(b) => {
                let mut out = Vec::with_capacity(49);
                out.push(Self::TAG_V2_384);
                out.extend_from_slice(b);
                out
            }
            Self::V3_512(b) => {
                let mut out = Vec::with_capacity(65);
                out.push(Self::TAG_V3_512);
                out.extend_from_slice(b);
                out
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&tag, rest) = bytes.split_first()?;
        match tag {
            Self::TAG_V1_256 if rest.len() == 32 => {
                Some(Self::V1_256(Hash32::from_bytes(rest.try_into().ok()?)))
            }
            Self::TAG_V2_384 if rest.len() == 48 => Some(Self::V2_384(rest.try_into().ok()?)),
            Self::TAG_V3_512 if rest.len() == 64 => Some(Self::V3_512(rest.try_into().ok()?)),
            _ => None,
        }
    }
}

/// 4-Dot Credchip visual status indicator surfaced on hardware cards and mobile wallets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredchipStatus {
    /// Dot 1: Spending Pocket funded and ready for ~200 ms tap-to-pay.
    pub pocket_active: bool,
    /// Dot 2: Savings Vault withdrawal time-lock and hash-based (WOTS+) guardian root armed.
    pub vault_shielded: bool,
    /// Dot 3: Client-side ZK Proof of Innocence tree synced for regulated commerce.
    pub zk_proof_synced: bool,
    /// Dot 4: Local PoNC CPU / edge relay worker earning epoch micro-rewards.
    pub node_earning: bool,
}

impl CredchipStatus {
    pub const fn active_dots(&self) -> u8 {
        (self.pocket_active as u8)
            + (self.vault_shielded as u8)
            + (self.zk_proof_synced as u8)
            + (self.node_earning as u8)
    }
}
