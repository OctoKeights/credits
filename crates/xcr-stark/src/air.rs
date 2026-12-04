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

//! Algebraic intermediate representation: the statement a STARK proves.

use crate::field::{FieldElement, Fp};

/// A column must equal `value` at `row`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boundary {
    pub column: usize,
    pub row: usize,
    pub value: Fp,
}

/// A computation whose execution trace (`width` columns of `trace_rows` rows) satisfies a set of
/// transition constraints between each row and the next.
///
/// - Transition constraints are enforced for every step `r -> r + 1` with `r + 1 < trace_rows`.
///   The prover pads the trace with random rows after `trace_rows` (that is what makes the proof
///   zero knowledge); no constraint ever touches them.
/// - Periodic columns are public, repeat with a power-of-two period, and are indexed by row.
/// - `constraint_degree` bounds every constraint's degree in the trace and periodic columns
///   together (a periodic column counts like a trace column).
pub trait Air: Sync {
    /// A unique statement name, bound into the transcript (with [`Air::public_inputs`]).
    fn id(&self) -> &'static str;
    fn width(&self) -> usize;
    fn trace_rows(&self) -> usize;
    fn constraint_degree(&self) -> usize;
    fn num_constraints(&self) -> usize;

    /// Public cycles of power-of-two length; row `r` sees `cycle[r % cycle.len()]`.
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        Vec::new()
    }

    /// Writes each constraint's value for one step into `out` (zero when satisfied).
    fn evaluate<E: FieldElement>(&self, current: &[E], next: &[E], periodic: &[E], out: &mut [E]);

    /// Values the trace must take at given rows (each `row < trace_rows`).
    fn boundaries(&self) -> Vec<Boundary>;

    /// Encoding of the public statement, bound into the Fiat-Shamir transcript.
    fn public_inputs(&self) -> Vec<u8>;
}
