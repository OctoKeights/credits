//! Strict recipient parsing for wallet sends.
//!
//! `xcr_cli::resolve_recipient_destination` never rejects anything. When it can't recognise a
//! string, it hashes it into a stealth address that nobody holds the key for, so a typo'd
//! recipient silently burns the payment. Wallets (desktop and mobile) parse with
//! [`parse_recipient`] first and only send to recipients it can classify:
//!
//! - [`Recipient::Stealth`] (`xcrstealth1_…`): a private payment straight to that meta-address.
//! - [`Recipient::Handle`] (`@alice`, `alice.xcr`, `@alice.xcr`): an on-chain handle. The wallet
//!   looks up its stealth address and pays that; an unregistered handle is an error.
//! - [`Recipient::Remote`] (`user@domain`, `$domain`): a `.well-known/xcr-pay.json` handle,
//!   resolved and point-checked before paying.
//! - [`Recipient::Pocket`] (`xcr1_…` short id or 64-hex address): a public transfer. The node
//!   resolves it to a registered pocket or refuses, so nothing is sent to a guess.
//!
//! Any of these may arrive wrapped in an `xcr:` payment request carrying an amount and memo.

use core::fmt;

use xcr_crypto::StealthMetaAddress;
use xcr_types::Amount;

use crate::onchain_names::normalize_xcr_handle;
use crate::payment_uri::PaymentRequestUri;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// A private stealth meta-address URI.
    Stealth(String),
    /// A normalized on-chain handle, stored as `@name`.
    Handle(String),
    /// A domain handle resolved over `.well-known/xcr-pay.json`.
    Remote(String),
    /// A registered public pocket: `xcr1_` short id or full 64-hex address.
    Pocket(String),
}

impl Recipient {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Stealth(s) | Self::Handle(s) | Self::Remote(s) | Self::Pocket(s) => s,
        }
    }

    /// Payments to everything except a raw pocket go out as private stealth payments.
    pub fn is_private(&self) -> bool {
        !matches!(self, Self::Pocket(_))
    }
}

/// A recipient plus anything a payment request asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRecipient {
    pub recipient: Recipient,
    pub amount: Option<Amount>,
    pub memo: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientError {
    Empty,
    Unrecognized,
}

impl fmt::Display for RecipientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "Enter who you're paying.",
            Self::Unrecognized => {
                "That isn't an address this wallet recognises. Use an xcr1_ address, an @handle or an xcrstealth1_ private address."
            }
        })
    }
}

pub fn parse_recipient(input: &str) -> Result<ParsedRecipient, RecipientError> {
    let t = input.trim();
    if t.is_empty() {
        return Err(RecipientError::Empty);
    }
    if let Some(r) = classify(t) {
        return Ok(ParsedRecipient {
            recipient: r,
            amount: None,
            memo: None,
        });
    }
    if let Some(req) = PaymentRequestUri::parse(t) {
        let recipient = classify(req.recipient.trim()).ok_or(RecipientError::Unrecognized)?;
        let memo = match (req.invoice, req.memo) {
            (Some(i), Some(m)) => Some(format!("{i}: {m}")),
            (i, m) => i.or(m),
        };
        return Ok(ParsedRecipient {
            recipient,
            amount: req.amount.filter(|a| !a.is_zero()),
            memo,
        });
    }
    Err(RecipientError::Unrecognized)
}

fn classify(t: &str) -> Option<Recipient> {
    if StealthMetaAddress::from_uri(t).is_some() {
        return Some(Recipient::Stealth(t.to_owned()));
    }
    if let Some(hex) = t.strip_prefix("xcr1_")
        && hex.len() == 12
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some(Recipient::Pocket(t.to_ascii_lowercase()));
    }
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(Recipient::Pocket(t.to_ascii_lowercase()));
    }
    if is_remote_handle(t) {
        return Some(Recipient::Remote(t.trim_start_matches('@').to_owned()));
    }
    // On-chain handles need an `@` or `.xcr` so a bare word (a typo, a name) isn't taken as one.
    if (t.starts_with('@') || t.to_ascii_lowercase().ends_with(".xcr"))
        && let Some(name) = normalize_xcr_handle(t)
    {
        return Some(Recipient::Handle(format!("@{name}")));
    }
    None
}

/// `user@host[.tld][:port]` or `$host[:port]`, matching `resolve_remote_handle`.
fn is_remote_handle(t: &str) -> bool {
    let host_ok = |h: &str| {
        let name = h.split(':').next().unwrap_or("");
        name.contains('.')
            && !name.starts_with('.')
            && !name.ends_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    };
    if let Some(host) = t.strip_prefix('$') {
        return host_ok(host);
    }
    match t.trim_start_matches('@').split_once('@') {
        Some((user, host)) => {
            !user.is_empty()
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
                && host_ok(host)
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::StealthKeypair;

    fn stealth() -> String {
        StealthKeypair::from_seed(&[7u8; 32])
            .meta_address()
            .to_uri()
    }

    #[test]
    fn accepts_every_supported_form() {
        let s = stealth();
        assert_eq!(
            parse_recipient(&s).unwrap().recipient,
            Recipient::Stealth(s.clone())
        );
        assert_eq!(
            parse_recipient(" xcr1_ABCDEF012345 ").unwrap().recipient,
            Recipient::Pocket("xcr1_abcdef012345".into())
        );
        let full = "ab".repeat(32);
        assert_eq!(
            parse_recipient(&full).unwrap().recipient,
            Recipient::Pocket(full.clone())
        );
        for h in ["@Alice.xcr", "@alice", "alice.xcr"] {
            assert_eq!(
                parse_recipient(h).unwrap().recipient,
                Recipient::Handle("@alice".into()),
                "{h}"
            );
        }
        assert_eq!(
            parse_recipient("bob@pay.example.com").unwrap().recipient,
            Recipient::Remote("bob@pay.example.com".into())
        );
        assert_eq!(
            parse_recipient("$shop.example:8080").unwrap().recipient,
            Recipient::Remote("$shop.example:8080".into())
        );
    }

    #[test]
    fn unwraps_payment_requests() {
        let p = parse_recipient("xcr:xcr1_abcdef012345?bits=2500000&memo=coffee").unwrap();
        assert_eq!(p.recipient, Recipient::Pocket("xcr1_abcdef012345".into()));
        assert_eq!(p.amount, Some(Amount::from_bits(2_500_000)));
        assert_eq!(p.memo.as_deref(), Some("coffee"));
        let p = parse_recipient("xcr:@alice.xcr").unwrap();
        assert_eq!(p.recipient, Recipient::Handle("@alice".into()));
    }

    #[test]
    fn rejects_anything_that_would_be_hashed_into_a_dead_address() {
        for bad in [
            "",
            "   ",
            "bob",
            "alice",
            "xcr1_abc",
            "xcr1_zzzzzzzzzzzz",
            "xcrstealth1_deadbeef",
            "@x",
            "x.xcr",
            "bob@localhost",
            "$nodot",
            "xcr:nobody",
            "abcd".repeat(15).as_str(),
        ] {
            assert!(parse_recipient(bad).is_err(), "accepted {bad:?}");
        }
    }
}
