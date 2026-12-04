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

//! The rules for this feature live in [`xcr_contracts::deeds_and_endorsements`], a crate that cannot reach files,
//! sockets, clocks or randomness. They are re-exported here so wallet code keeps one import path.

use xcr_types::{Amount, Hash32};

pub use xcr_contracts::deeds_and_endorsements::*;

// ---------------------------------------------------------------------------------------------
// Deed journal: this wallet's own record of the deeds it issued, sent and received. The chain
// keeps only each deed's issuer and current holder; the journal adds what this wallet saw,
// encrypted with the wallet's key like its payment history.
// ---------------------------------------------------------------------------------------------

/// Journal entry: this wallet issued the deed to someone else.
pub const DEED_ISSUED: &str = "deed_issued";
/// Journal entry: this wallet sent the deed on.
pub const DEED_SENT: &str = "deed_sent";
/// Journal entry: the deed arrived in this wallet (or this wallet issued it to itself).
pub const DEED_RECEIVED: &str = "deed_received";
/// Journal entry: this wallet issued an endorsement; the memo holds its proof.
pub const ENDORSEMENT_ISSUED: &str = "endorsement_issued";

/// Writes one event about `id` to the journal at `path`. `note` says who else was involved.
pub fn journal_record(
    path: &std::path::Path,
    seed: &[u8; 32],
    kind: &str,
    id: &Hash32,
    note: &str,
) {
    crate::history::EncryptedActivityLog::append_and_persist(
        path,
        seed,
        kind,
        Amount::ZERO,
        id.to_hex(),
        note,
    );
}

/// The journal's entries about `id`, oldest first.
pub fn journal_entries_for(
    path: &std::path::Path,
    seed: &[u8; 32],
    id: &Hash32,
) -> Vec<crate::history::ActivityEntry> {
    let hex = id.to_hex();
    crate::history::EncryptedActivityLog::load(path, seed)
        .entries()
        .iter()
        .filter(|e| e.reference == hex)
        .cloned()
        .collect()
}

/// Notes deeds that are now held but that the journal doesn't yet show arriving: deeds sent to
/// this wallet by someone else. Returns how many were new.
pub fn journal_note_held(path: &std::path::Path, seed: &[u8; 32], held: &[Hash32]) -> usize {
    let log = crate::history::EncryptedActivityLog::load(path, seed);
    let mut new = 0;
    for id in held {
        let hex = id.to_hex();
        let last = log.entries().iter().rev().find(|e| e.reference == hex);
        if last.is_none_or(|e| e.kind != DEED_RECEIVED) {
            journal_record(path, seed, DEED_RECEIVED, id, "arrived in your wallet");
            new += 1;
        }
    }
    new
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deed_journal_notes_arrivals_once() {
        let dir = std::env::temp_dir().join(format!("xcr-deed-journal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("deeds.dat");
        let seed = [3u8; 32];
        let a = Hash32::from_bytes([1; 32]);
        let b = Hash32::from_bytes([2; 32]);
        journal_record(&path, &seed, DEED_ISSUED, &a, "to @maya");
        assert_eq!(journal_note_held(&path, &seed, &[b]), 1);
        assert_eq!(journal_note_held(&path, &seed, &[b]), 0, "noted twice");
        let kinds: Vec<_> = journal_entries_for(&path, &seed, &a)
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(kinds, [DEED_ISSUED]);
        // Another wallet's key can't read it.
        assert!(journal_entries_for(&path, &[4u8; 32], &a).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
