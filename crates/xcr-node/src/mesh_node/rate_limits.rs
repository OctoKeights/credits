// SPDX-License-Identifier: Apache-2.0

//! Per-address limits on earn-only share submissions and Pocket registrations.

use super::*;

thread_local! {
    /// Recent earn-only submissions per sender: (window start, count).
    static EARN_ONLY_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
    /// Recent non-loopback Pocket registrations per IP: (window start, count).
    static POCKET_REG_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
}

/// Most earn-only share submissions one address may make per minute. A phone needs a few per
/// epoch (it keeps only its two best), so this is generous for wallets and bounds the VM runs
/// anyone can make a node do.
pub(super) const EARN_ONLY_SUBMISSIONS_PER_MINUTE: u32 = 30;
pub(super) const POCKET_REGISTRATIONS_PER_MINUTE: u32 = 12;

pub(super) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Counts a submission from `ip` and says whether it's within the per-minute allowance.
pub(super) fn earn_only_submission_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    EARN_ONLY_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        // Forget senders whose window has passed, so the map stays small.
        senders.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        let entry = senders.entry(ip).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= EARN_ONLY_SUBMISSIONS_PER_MINUTE
    })
}

pub(super) fn pocket_registration_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    POCKET_REG_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        senders.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        let entry = senders.entry(ip).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= POCKET_REGISTRATIONS_PER_MINUTE
    })
}
