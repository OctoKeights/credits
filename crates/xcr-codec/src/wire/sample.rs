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

//! Deterministic sample values, so every message a table describes can be generated for tests
//! and pinned as a vector. Nothing here is random: the same seed gives the same values.

/// How big a sampled message should be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleMode {
    /// Empty text, empty lists, absent optionals.
    Smallest,
    /// Short text and lists.
    Typical,
    /// Every variable-length field at its maximum.
    Largest,
}

/// A deterministic source of test values (SplitMix64), so sampled messages are the same on
/// every run and can be pinned as vectors.
pub struct Sampler {
    state: u64,
    pub mode: SampleMode,
}

impl Sampler {
    pub fn new(seed: u64, mode: SampleMode) -> Self {
        Self { state: seed, mode }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next() as u8;
        }
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }

    /// Text of exactly `len` bytes; mostly ASCII with some two-byte characters.
    pub fn text(&mut self, len: usize) -> String {
        let mut out = String::with_capacity(len);
        while out.len() < len {
            let r = self.next();
            if len - out.len() >= 2 && r.is_multiple_of(7) {
                out.push('é');
            } else {
                out.push((b'a' + (r % 26) as u8) as char);
            }
        }
        out
    }

    /// A byte length between `min` and `max` for the current mode.
    pub fn length(&mut self, min: usize, max: usize) -> usize {
        match self.mode {
            SampleMode::Smallest => min,
            SampleMode::Typical => min.max((1 + self.next() as usize % 24).min(max)),
            SampleMode::Largest => max,
        }
    }

    /// An item count between `min` and `max` for the current mode.
    pub fn count(&mut self, min: usize, max: usize) -> usize {
        match self.mode {
            SampleMode::Smallest => min,
            SampleMode::Typical => min.max((1 + self.next() as usize % 3).min(max)),
            SampleMode::Largest => max,
        }
    }
}
