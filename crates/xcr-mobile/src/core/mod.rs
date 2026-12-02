//! Platform-independent wallet core: no UI, no windowing, no GPU.

pub mod controller;
pub mod demo;
pub mod market;
pub mod mining;
pub mod net;
pub mod scan;
pub mod secure;
pub mod state;
pub mod storage;

pub use controller::{Command, Controller};
pub use market::{MarketAsset, MarketSnapshot, OrderRow, PoolView};
pub use net::Network;
pub use scan::{Camera, CameraEvents, FrameSink, GrayFrame, Scanner, StillCamera};
pub use secure::{Biometric, MemoryStore, Protection, SecureError, SecureStore};
pub use state::{
    Activity, Appearance, LegacyView, ShamirCombineOutcome, ShamirView, Snapshot, WalletMove,
};
pub use xcr_sdk::{BestPriceQuote, SwapVenue};
pub use xcr_sdk::{ParsedRecipient, Recipient, RecipientError, parse_recipient};

/// Minimum passcode length for a new wallet. Phones get lost, so mobile always encrypts.
pub const MIN_PASSCODE_LEN: usize = 6;

/// How long the app may sit in the background before an encrypted wallet locks itself.
pub const AUTO_LOCK_AFTER_SECS: u64 = 120;

pub use xcr_types::group_thousands;

/// An XCR amount split for display; the format lives in `xcr_types::Amount::display_parts`.
pub fn xcr_parts(bits: u64) -> (String, String) {
    xcr_types::Amount::from_bits(bits).display_parts()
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
