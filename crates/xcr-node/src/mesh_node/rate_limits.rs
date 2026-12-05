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

//! Per-address limits on Pocket registrations.

use super::*;

thread_local! {
    /// Recent non-loopback Pocket registrations per IP: (window start, count).
    static POCKET_REG_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
}

pub(super) const POCKET_REGISTRATIONS_PER_MINUTE: u32 = 12;
/// Most distinct senders remembered in the one-minute window. A new address past this is
/// refused instead of stored, so a stream of spoofed sources cannot grow the map without
/// bound. Senders already in the window still count against their own allowance.
pub(super) const MAX_POCKET_REG_SENDERS: usize = 4_096;

pub(super) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(super) fn clear_pocket_registration_counts() {
    POCKET_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
}

/// Counts a registration from `ip` and says whether it's within the per-minute allowance.
pub(super) fn pocket_registration_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    POCKET_REG_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        // Forget senders whose window has passed, so the map stays small.
        senders.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        if !senders.contains_key(&ip) && senders.len() >= MAX_POCKET_REG_SENDERS {
            return false;
        }
        let entry = senders.entry(ip).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= POCKET_REGISTRATIONS_PER_MINUTE
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn spoofed_senders_stop_at_the_map_cap() {
        POCKET_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
        let now = Instant::now();
        for i in 0..MAX_POCKET_REG_SENDERS {
            let ip = std::net::IpAddr::V4(Ipv4Addr::from(i as u32));
            assert!(
                pocket_registration_allowed(ip, now),
                "sender {i} was refused under the cap"
            );
        }
        let extra = std::net::IpAddr::V4(Ipv4Addr::new(255, 255, 255, 254));
        assert!(
            !pocket_registration_allowed(extra, now),
            "a new sender past the cap was stored"
        );
        let first = std::net::IpAddr::V4(Ipv4Addr::from(0u32));
        assert!(
            pocket_registration_allowed(first, now),
            "a sender already in the window was dropped at the cap"
        );
        POCKET_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
    }
}
