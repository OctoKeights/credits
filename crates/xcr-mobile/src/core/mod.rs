//! Platform-independent wallet core: no UI, no windowing, no GPU.

pub mod controller;
pub mod market;
pub mod net;
pub mod state;
pub mod storage;

pub use controller::{Command, Controller};
pub use market::{MarketAsset, MarketSnapshot, OrderRow, PoolView};
pub use net::Network;
pub use state::{Activity, Snapshot};
pub use xcr_sdk::{ParsedRecipient, Recipient, RecipientError, parse_recipient};
pub use xcr_sdk::{SmartSwapQuote, SwapVenue};

/// Minimum passcode length for a new wallet. Phones get lost, so mobile always encrypts.
pub const MIN_PASSCODE_LEN: usize = 6;

/// How long the app may sit in the background before an encrypted wallet locks itself.
pub const AUTO_LOCK_AFTER_SECS: u64 = 120;

/// Formats whole asset units with a ticker, honouring the hide-figures toggle.
pub fn format_units(units: u64, ticker: &str, hide: bool) -> String {
    if hide {
        format!("•••• {ticker}")
    } else {
        format!("{units} {ticker}")
    }
}

/// Formats an XCR amount given in bits (`1 XCR = 1_000_000 bits`) as `12.345678 XCR`.
pub fn format_xcr_bits(bits: u64, hide: bool) -> String {
    if hide {
        return String::from("•••••• XCR");
    }
    let whole = bits / xcr_types::BITS_PER_CREDIT;
    let frac = bits % xcr_types::BITS_PER_CREDIT;
    format!("{whole}.{frac:06} XCR")
}
