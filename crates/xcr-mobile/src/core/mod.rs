//! Platform-independent wallet core: no UI, no windowing, no GPU.

pub mod controller;
pub mod demo;
pub mod market;
pub mod net;
pub mod state;
pub mod storage;

pub use controller::{Command, Controller};
pub use market::{MarketAsset, MarketSnapshot, OrderRow, PoolView};
pub use net::Network;
pub use state::{Activity, Appearance, Snapshot};
pub use xcr_sdk::{ParsedRecipient, Recipient, RecipientError, parse_recipient};
pub use xcr_sdk::{SmartSwapQuote, SwapVenue};

/// Minimum passcode length for a new wallet. Phones get lost, so mobile always encrypts.
pub const MIN_PASSCODE_LEN: usize = 6;

/// How long the app may sit in the background before an encrypted wallet locks itself.
pub const AUTO_LOCK_AFTER_SECS: u64 = 120;

/// Groups thousands: `1284` → `1,284`.
pub fn group_thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// An XCR amount split for display: (`"1,284"`, `".52"`). The fraction keeps every
/// significant digit (never rounding money away) but at least two.
pub fn xcr_parts(bits: u64) -> (String, String) {
    let whole = bits / xcr_types::BITS_PER_CREDIT;
    let frac = format!("{:06}", bits % xcr_types::BITS_PER_CREDIT);
    let trimmed = frac.trim_end_matches('0');
    let frac = if trimmed.len() < 2 {
        &frac[..2]
    } else {
        trimmed
    };
    (group_thousands(whole), format!(".{frac}"))
}

/// Formats bits (`1 XCR = 1_000_000 bits`) as `1,284.52 XCR`, honouring hide-figures.
pub fn format_xcr_bits(bits: u64, hide: bool) -> String {
    if hide {
        return String::from("•••• XCR");
    }
    let (w, f) = xcr_parts(bits);
    format!("{w}{f} XCR")
}

/// The same without the unit, for input boxes and inline maths.
pub fn plain_xcr(bits: u64) -> String {
    let (w, f) = xcr_parts(bits);
    let f = f.trim_end_matches('0').trim_end_matches('.');
    format!("{}{f}", w.replace(',', ""))
}

/// Formats whole asset units with a ticker, honouring hide-figures.
pub fn format_units(units: u64, ticker: &str, hide: bool) -> String {
    if hide {
        format!("•••• {ticker}")
    } else {
        format!("{} {ticker}", group_thousands(units))
    }
}

#[cfg(test)]
mod format_tests {
    use super::*;

    #[test]
    fn amounts_read_like_money() {
        assert_eq!(format_xcr_bits(1_284_520_000, false), "1,284.52 XCR");
        assert_eq!(format_xcr_bits(5_000_000, false), "5.00 XCR");
        assert_eq!(format_xcr_bits(1_234_567, false), "1.234567 XCR");
        assert_eq!(format_xcr_bits(0, false), "0.00 XCR");
        assert_eq!(
            format_xcr_bits(1_000_000_000_000, false),
            "1,000,000.00 XCR"
        );
        assert_eq!(format_units(250_000, "SUN", false), "250,000 SUN");
        assert_eq!(plain_xcr(1_284_520_000), "1284.52");
        assert_eq!(plain_xcr(5_000_000), "5");
    }
}
