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

//! Running independent work on every core, with scoped threads from the standard library.
//!
//! The prover was single-threaded (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.6). Every helper
//! here returns exactly what the serial loop would, in the same order, so proofs don't change.

use std::ops::Range;

/// Threads to use: the machine's cores, at most 16.
pub fn threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16)
}

/// Splits `0..n` into contiguous ranges (each at least `min_chunk` long), runs `f` on each
/// range on its own thread, and concatenates the results in order.
pub fn par_ranges<R: Send>(
    n: usize,
    min_chunk: usize,
    f: impl Fn(Range<usize>) -> Vec<R> + Sync,
) -> Vec<R> {
    let t = threads().min(n.div_ceil(min_chunk.max(1))).max(1);
    if t <= 1 {
        return f(0..n);
    }
    let chunk = n.div_ceil(t);
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..n)
            .step_by(chunk)
            .map(|start| s.spawn(move || f(start..(start + chunk).min(n))))
            .collect();
        let mut out = Vec::with_capacity(n);
        for h in handles {
            out.extend(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
        }
        out
    })
}

/// `items.iter().map(f).collect()`, on every core.
pub fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    par_ranges(items.len(), 1, |r| items[r].iter().map(&f).collect())
}

/// The smallest `n` for which `ok(n)` holds, searched on every core in rounds of fixed-size
/// blocks, so the answer is the one a serial search from 0 would find.
pub fn first_match(ok: impl Fn(u64) -> bool + Sync) -> u64 {
    const BLOCK: u64 = 4_096;
    let t = threads() as u64;
    let ok = &ok;
    let mut base = 0u64;
    loop {
        let found = std::thread::scope(|s| {
            let handles: Vec<_> = (0..t)
                .map(|k| {
                    let start = base + k * BLOCK;
                    s.spawn(move || (start..start + BLOCK).find(|&n| ok(n)))
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .min()
        });
        if let Some(n) = found {
            return n;
        }
        base += t * BLOCK;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_helpers_match_serial_loops() {
        for n in [0usize, 1, 7, 100, 10_001] {
            let serial: Vec<usize> = (0..n).map(|i| i * i + 1).collect();
            assert_eq!(
                par_ranges(n, 16, |r| r.map(|i| i * i + 1).collect()),
                serial
            );
            let items: Vec<usize> = (0..n).collect();
            assert_eq!(par_map(&items, |&i| i * i + 1), serial);
        }
        for target in [0u64, 5, 4_095, 4_096, 70_000, 200_003] {
            let ok = |n: u64| n >= target && n % 3 == target % 3;
            assert_eq!(first_match(ok), (0u64..).find(|&n| ok(n)).unwrap());
        }
    }
}
