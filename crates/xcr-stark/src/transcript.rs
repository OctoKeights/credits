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

//! Fiat-Shamir transcript over SHA-256: the prover's messages are absorbed in order, and every
//! verifier challenge is derived from everything absorbed before it.

use xcr_crypto::domain_hash;

use crate::field::{Fp, Fp3, P};

pub struct Transcript {
    state: [u8; 32],
    counter: u64,
}

impl Transcript {
    pub fn new(label: &[u8]) -> Self {
        Self {
            state: domain_hash("XCR.STARK.TRANSCRIPT.V1", &[label]).0,
            counter: 0,
        }
    }

    pub fn absorb(&mut self, bytes: &[u8]) {
        self.state = domain_hash("XCR.STARK.ABSORB.V1", &[&self.state, bytes]).0;
        self.counter = 0;
    }

    fn squeeze(&mut self) -> [u8; 32] {
        let block = domain_hash(
            "XCR.STARK.SQUEEZE.V1",
            &[&self.state, &self.counter.to_le_bytes()],
        );
        self.counter += 1;
        block.0
    }

    /// A uniform base-field element (rejection sampling, so no modular bias).
    pub fn draw_fp(&mut self) -> Fp {
        loop {
            let block = self.squeeze();
            let v = u64::from_le_bytes(block[..8].try_into().unwrap());
            if v < P {
                return Fp::new(v);
            }
        }
    }

    pub fn draw_fp3(&mut self) -> Fp3 {
        Fp3::new(self.draw_fp(), self.draw_fp(), self.draw_fp())
    }

    /// A uniform index below `bound` (a power of two).
    pub fn draw_index(&mut self, bound: usize) -> usize {
        debug_assert!(bound.is_power_of_two());
        let block = self.squeeze();
        (u64::from_le_bytes(block[..8].try_into().unwrap()) as usize) & (bound - 1)
    }

    fn pow_ok(&self, nonce: u64, bits: u32) -> bool {
        let h = domain_hash("XCR.STARK.POW.V1", &[&self.state, &nonce.to_le_bytes()]);
        let lead = u64::from_be_bytes(h.0[..8].try_into().unwrap()).leading_zeros();
        lead >= bits
    }

    /// Proof of work: the prover finds a nonce whose hash with the transcript has `bits`
    /// leading zero bits, adding `bits` of security to the query phase.
    pub fn grind(&mut self, bits: u32) -> u64 {
        // On every core, in fixed blocks, so the nonce is the same smallest one a serial
        // search finds (and proofs don't change).
        let nonce = crate::par::first_match(|n| self.pow_ok(n, bits));
        self.absorb(&nonce.to_le_bytes());
        nonce
    }

    pub fn check_pow(&mut self, nonce: u64, bits: u32) -> bool {
        let ok = self.pow_ok(nonce, bits);
        self.absorb(&nonce.to_le_bytes());
        ok
    }
}
