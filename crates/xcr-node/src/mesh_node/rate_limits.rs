// SPDX-License-Identifier: Apache-2.0

//! Per-address limits on Pocket registrations.

use super::*;

thread_local! {
    /// Recent non-loopback Pocket registrations per IP: (window start, count).
    static POCKET_REG_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
}

pub(super) const POCKET_REGISTRATIONS_PER_MINUTE: u32 = 12;

pub(super) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Counts a registration from `ip` and says whether it's within the per-minute allowance.
pub(super) fn pocket_registration_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    POCKET_REG_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        // Forget senders whose window has passed, so the map stays small.
        senders.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
        let entry = senders.entry(ip).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= POCKET_REGISTRATIONS_PER_MINUTE
    })
}
