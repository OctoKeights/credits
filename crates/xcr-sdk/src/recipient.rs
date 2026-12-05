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

//! Strict recipient parsing for wallet sends.
//!
//! `xcr_cli::resolve_recipient_destination` never rejects anything. When it can't recognise a
//! string, it hashes it into a stealth address that nobody holds the key for, so a typo'd
//! recipient silently burns the payment. Wallets (desktop and mobile) parse with
//! [`parse_recipient`] first and only send to recipients it can classify:
//!
//! - [`Recipient::Stealth`] (`address/private:…`): a private payment straight to that meta-address.
//! - [`Recipient::Handle`] (`@alice`, `alice.xcr`, `@alice.xcr`): an on-chain handle. The wallet
//!   looks up its stealth address and pays that; an unregistered handle is an error.
//! - [`Recipient::Remote`] (`user@domain`, `$domain`): a `.well-known/xcr-pay.json` handle,
//!   resolved and point-checked before paying.
//! - [`Recipient::Pocket`] (`address:…` or raw 64-hex): a public transfer. The node resolves it
//!   to a registered pocket or refuses, so nothing is sent to a guess.
//!
//! Any of these may arrive wrapped in an `xcr:` payment request carrying an amount and memo.

use core::fmt;

use xcr_crypto::{
    StealthMetaAddress, format_payable_address, is_node_address_text, parse_payable_address,
    parse_stealth_short_code,
};
use xcr_types::Amount;

use crate::onchain_names::normalize_xcr_handle;
use crate::payment_uri::PaymentRequestUri;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// A private stealth meta-address URI.
    Stealth(String),
    /// A short code (`xcrsid1_`) naming a published stealth address, fetched and checked
    /// against its hash before paying.
    StealthId(String),
    /// A normalized on-chain handle, stored as `@name`.
    Handle(String),
    /// A domain handle resolved over `.well-known/xcr-pay.json`.
    Remote(String),
    /// A registered public pocket: `address:…` text or full 64-hex address.
    Pocket(String),
}

impl Recipient {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Stealth(s)
            | Self::StealthId(s)
            | Self::Handle(s)
            | Self::Remote(s)
            | Self::Pocket(s) => s,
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
    /// A `node:` value names a node. A payment accepts an `address:` string (or raw 64 hex).
    NodeAddress,
}

impl fmt::Display for RecipientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "Enter who you're paying.",
            Self::Unrecognized => {
                "That isn't an address this wallet recognises. Use an address:… string, an @handle or an address/private:… private address."
            }
            Self::NodeAddress => {
                "That identifies a node, so it can't be paid. Pay an address:… string (or raw 64 hex)."
            }
        })
    }
}

pub fn parse_recipient(input: &str) -> Result<ParsedRecipient, RecipientError> {
    let t = input.trim();
    if t.is_empty() {
        return Err(RecipientError::Empty);
    }
    if is_node_address_text(t) {
        return Err(RecipientError::NodeAddress);
    }
    if let Some(r) = classify(t) {
        return Ok(ParsedRecipient {
            recipient: r,
            amount: None,
            memo: None,
        });
    }
    if let Some(req) = PaymentRequestUri::parse(t) {
        if is_node_address_text(req.recipient.trim()) {
            return Err(RecipientError::NodeAddress);
        }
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
    if parse_stealth_short_code(t).is_some() {
        return Some(Recipient::StealthId(t.to_ascii_lowercase()));
    }
    if let Some(addr) = parse_payable_address(t) {
        let stored = if t.contains(':') {
            format_payable_address(&addr)
        } else {
            t.to_ascii_lowercase()
        };
        return Some(Recipient::Pocket(stored));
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
    // A typed recipient names a host with a dot in it (not a bare word or a bracketed address),
    // and an optional numeric port with nothing after it.
    let host_ok = |h: &str| {
        !h.starts_with('[')
            && crate::handles::split_handle_authority(h).is_some_and(|(name, _)| {
                name.contains('.') && !name.starts_with('.') && !name.ends_with('.')
            })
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

/// What an on-chain `@handle` lookup found. Supplied by the caller, because this crate has no
/// network access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandleLookup {
    Found { stealth_uri: String },
    NotFound,
}

/// A recipient resolved to a stealth address, plus anything a payment request asked for.
#[derive(Clone, Debug)]
pub struct StealthTarget {
    pub meta: StealthMetaAddress,
    pub amount: Option<Amount>,
    pub memo: Option<String>,
}

/// Why [`resolve_stealth_target`] couldn't produce an address. Nothing should be signed.
#[derive(Debug)]
pub enum ResolveError {
    Empty,
    /// Not a format any wallet recognises.
    Unrecognized(String),
    /// A public pocket: pay it with a public (fee-free) transfer, not a stealth payment.
    PublicPocket(String),
    HandleNotRegistered(String),
    HandleWithoutPrivateAddress(String),
    /// No node has the stealth address this short code names (it was never published, or
    /// hasn't reached this node yet).
    ShortCodeNotFound(String),
    /// A node returned an address that doesn't hash to the short code: refused, never paid.
    ShortCodeMismatch(String),
    /// The node or a handle's host couldn't be reached.
    Lookup(String, std::io::Error),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("enter a recipient"),
            Self::Unrecognized(r) => write!(
                f,
                "unrecognised recipient `{r}`: nothing was sent. Use an address/private:… address, an @handle, a user@domain handle or a saved contact"
            ),
            Self::PublicPocket(r) => write!(
                f,
                "{r} is a public address: send it a public (fee-free) transfer, or ask for an @handle or address/private:… address to pay privately"
            ),
            Self::HandleNotRegistered(h) => write!(f, "{h} isn't registered"),
            Self::HandleWithoutPrivateAddress(h) => write!(f, "{h} has no private address"),
            Self::ShortCodeNotFound(c) => {
                write!(
                    f,
                    "no node has the address for {c} yet; ask the recipient to publish it"
                )
            }
            Self::ShortCodeMismatch(c) => write!(
                f,
                "a node returned the wrong address for {c}: refused, nothing was sent"
            ),
            Self::Lookup(r, e) => write!(f, "couldn't look up {r}: {e}"),
        }
    }
}

impl std::error::Error for ResolveError {}

impl From<ResolveError> for std::io::Error {
    fn from(e: ResolveError) -> Self {
        let kind = match &e {
            ResolveError::Lookup(_, io) => io.kind(),
            _ => std::io::ErrorKind::InvalidInput,
        };
        Self::new(kind, e.to_string())
    }
}

/// **The** recipient resolver for stealth payments. Every wallet (CLI, desktop, mobile,
/// gateway) goes through this, so there is one place that decides who gets paid.
///
/// Accepts a stealth URI, an `xcr:` payment request, a saved contact in `contacts`, an
/// on-chain `@handle` / `name.xcr` (looked up with `lookup_handle`), or a `user@domain` /
/// `$domain` handle. Everything else is an error: in particular there is no fallback that
/// hashes the text into an address, which used to burn payments sent to typos.
pub fn resolve_stealth_target(
    input: &str,
    contacts: Option<&crate::handles::LocalHandleBook>,
    lookup_handle: &mut dyn FnMut(&str) -> std::io::Result<HandleLookup>,
) -> Result<StealthTarget, ResolveError> {
    let t = input.trim();
    if t.is_empty() {
        return Err(ResolveError::Empty);
    }
    if let Some(meta) = StealthMetaAddress::from_uri(t) {
        return Ok(StealthTarget {
            meta,
            amount: None,
            memo: None,
        });
    }
    if let Some(req) = PaymentRequestUri::parse(t) {
        let inner = resolve_stealth_target(&req.recipient, contacts, lookup_handle)?;
        let memo = match (req.invoice, req.memo) {
            (Some(i), Some(m)) => Some(format!("{i}: {m}")),
            (i, m) => i.or(m),
        };
        return Ok(StealthTarget {
            meta: inner.meta,
            amount: req.amount.filter(|a| !a.is_zero()),
            memo,
        });
    }
    if let Some(meta) = contacts.and_then(|c| c.resolve(t)) {
        return Ok(StealthTarget {
            meta,
            amount: None,
            memo: None,
        });
    }
    let meta = match classify(t) {
        Some(Recipient::Handle(h)) => match lookup_handle(&h) {
            Ok(HandleLookup::Found { stealth_uri }) => {
                StealthMetaAddress::from_uri(&stealth_uri)
                    .ok_or(ResolveError::HandleWithoutPrivateAddress(h))?
            }
            Ok(HandleLookup::NotFound) => return Err(ResolveError::HandleNotRegistered(h)),
            Err(e) => return Err(ResolveError::Lookup(h, e)),
        },
        Some(Recipient::StealthId(code)) => {
            // The lookup callback fetches published addresses by short code. Whatever comes
            // back must hash to the code, so a node can't redirect the payment.
            let id = parse_stealth_short_code(&code).expect("classified as a short code");
            match lookup_handle(&code) {
                Ok(HandleLookup::Found { stealth_uri }) => {
                    StealthMetaAddress::from_uri(&stealth_uri)
                        .filter(|m| m.id() == id)
                        .ok_or(ResolveError::ShortCodeMismatch(code))?
                }
                Ok(HandleLookup::NotFound) => return Err(ResolveError::ShortCodeNotFound(code)),
                Err(e) => return Err(ResolveError::Lookup(code, e)),
            }
        }
        Some(Recipient::Remote(r)) => {
            crate::handles::resolve_remote_handle(&r, std::time::Duration::from_millis(2_500))
                .map_err(|e| ResolveError::Lookup(r, e))?
        }
        Some(Recipient::Stealth(_)) => unreachable!("stealth URIs are handled above"),
        Some(Recipient::Pocket(p)) => return Err(ResolveError::PublicPocket(p)),
        None => return Err(ResolveError::Unrecognized(t.to_owned())),
    };
    Ok(StealthTarget {
        meta,
        amount: None,
        memo: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{StealthKeypair, format_node_address, format_payable_address};

    fn stealth() -> String {
        StealthKeypair::from_seed(&[7u8; 32])
            .meta_address()
            .to_uri()
    }

    #[test]
    fn a_remote_handle_is_a_host_and_at_most_a_numeric_port() {
        for bad in [
            "$pay.example.com:@evil.example",
            "$pay.example.com:443/../x",
            "$pay.example.com:44\n3",
            "$pay.example.com:\u{0661}\u{0662}",
            "maya@pay.example.com:99999999",
            "maya@pay.example.com:65536",
            "maya@pay.example.com:0",
            "maya@pay.example.com:",
            "maya@pay.example.com:443:443",
            "maya@[::1]:8080",
        ] {
            assert!(parse_recipient(bad).is_err(), "{bad:?} was accepted");
        }
        for good in [
            "maya@pay.example.com",
            "maya@pay.example.com:8443",
            "$pay.example.com:443",
        ] {
            assert!(
                matches!(
                    parse_recipient(good).unwrap().recipient,
                    Recipient::Remote(_)
                ),
                "{good:?}"
            );
        }
    }

    #[test]
    fn a_node_address_is_refused_as_a_payment() {
        let addr = xcr_types::Address::from_bytes([0xab; 32]);
        let node = format_node_address(&addr);
        assert_eq!(parse_recipient(&node), Err(RecipientError::NodeAddress));
        assert_eq!(
            RecipientError::NodeAddress.to_string(),
            "That identifies a node, so it can't be paid. Pay an address:… string (or raw 64 hex)."
        );
        assert_eq!(
            parse_recipient(&format!("node_{}", "ab".repeat(32))),
            Err(RecipientError::NodeAddress)
        );
    }

    #[test]
    fn accepts_every_supported_form() {
        let s = stealth();
        assert_eq!(
            parse_recipient(&s).unwrap().recipient,
            Recipient::Stealth(s.clone())
        );
        let addr = xcr_types::Address::from_bytes([0xcd; 32]);
        let labeled = format_payable_address(&addr);
        assert_eq!(
            parse_recipient(&format!(" {labeled} ")).unwrap().recipient,
            Recipient::Pocket(labeled.clone())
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
        let addr = xcr_types::Address::from_bytes([0x12; 32]);
        let labeled = format_payable_address(&addr);
        let p = parse_recipient(&format!("xcr:{labeled}?bits=2500000&memo=coffee")).unwrap();
        assert_eq!(p.recipient, Recipient::Pocket(labeled));
        assert_eq!(p.amount, Some(Amount::from_bits(2_500_000)));
        assert_eq!(p.memo.as_deref(), Some("coffee"));
        let p = parse_recipient("xcr:@alice.xcr").unwrap();
        assert_eq!(p.recipient, Recipient::Handle("@alice".into()));
    }

    fn fake_lookup(name: &str) -> std::io::Result<HandleLookup> {
        Ok(match name {
            "@alice" => HandleLookup::Found {
                stealth_uri: stealth(),
            },
            "@broken" => HandleLookup::Found {
                stealth_uri: "address/private:00".into(),
            },
            _ => HandleLookup::NotFound,
        })
    }
    #[test]
    fn resolver_pays_only_addresses_someone_holds() {
        let s = stealth();
        let mut lookup = fake_lookup;
        let t = resolve_stealth_target(&s, None, &mut lookup).unwrap();
        assert_eq!(t.meta.to_uri(), s);
        let t = resolve_stealth_target("xcr:@alice.xcr?bits=1500000&memo=lunch", None, &mut lookup)
            .unwrap();
        assert_eq!(t.meta.to_uri(), s);
        assert_eq!(t.amount, Some(Amount::from_bits(1_500_000)));
        assert_eq!(t.memo.as_deref(), Some("lunch"));
        let mut book = crate::handles::LocalHandleBook::default();
        assert!(book.upsert("bob", &s));
        let t = resolve_stealth_target("bob", Some(&book), &mut lookup).unwrap();
        assert_eq!(t.meta.to_uri(), s);
        let err = |input: &str| resolve_stealth_target(input, None, &mut fake_lookup).unwrap_err();
        assert!(matches!(err(""), ResolveError::Empty));
        assert!(matches!(err("bob"), ResolveError::Unrecognized(_)));
        assert!(matches!(
            err("coffee-merchant-01"),
            ResolveError::Unrecognized(_)
        ));
        assert!(matches!(
            err("@nobody"),
            ResolveError::HandleNotRegistered(_)
        ));
        assert!(matches!(
            err("@broken"),
            ResolveError::HandleWithoutPrivateAddress(_)
        ));
        let pay = format_payable_address(&xcr_types::Address::from_bytes([0x44; 32]));
        assert!(matches!(err(&pay), ResolveError::PublicPocket(_)));
        assert!(matches!(err("xcr:bob"), ResolveError::Unrecognized(_)));
    }
    #[test]
    fn short_codes_resolve_only_to_the_address_they_name() {
        let alice = xcr_crypto::StealthKeypair::from_seed(&[0x31; 32]).meta_address();
        let mallory = xcr_crypto::StealthKeypair::from_seed(&[0x32; 32]).meta_address();
        let code = alice.short_code();
        assert_eq!(
            parse_recipient(&code).unwrap().recipient,
            Recipient::StealthId(code.clone())
        );

        let honest = |found: xcr_crypto::StealthMetaAddress| {
            move |_: &str| -> std::io::Result<HandleLookup> {
                Ok(HandleLookup::Found {
                    stealth_uri: found.to_uri(),
                })
            }
        };
        let t = resolve_stealth_target(&code, None, &mut honest(alice.clone())).unwrap();
        assert_eq!(t.meta, alice);
        // A node answering with someone else's address is caught, not paid.
        assert!(matches!(
            resolve_stealth_target(&code, None, &mut honest(mallory)),
            Err(ResolveError::ShortCodeMismatch(_))
        ));
        assert!(matches!(
            resolve_stealth_target(&code, None, &mut |_: &str| Ok(HandleLookup::NotFound)),
            Err(ResolveError::ShortCodeNotFound(_))
        ));

        // A payment request naming the short code keeps its amount and makes a small QR code.
        let req = PaymentRequestUri::new(code.clone())
            .with_amount(Amount::from_chips(495).unwrap())
            .with_invoice("POS-1")
            .with_memo("Flat White");
        let t = resolve_stealth_target(&req.to_uri(), None, &mut honest(alice.clone())).unwrap();
        assert_eq!(
            (t.meta, t.amount),
            (alice, Some(Amount::from_chips(495).unwrap()))
        );
        let qr = req.to_qr_code().unwrap();
        assert!(qr.version() <= 7, "version {}", qr.version());
    }

    #[test]
    fn rejects_anything_that_would_be_hashed_into_a_dead_address() {
        for bad in [
            "",
            "   ",
            "bob",
            "alice",
            "address:abc",
            "address:zzzzzzzzzzzz",
            "address/private:deadbeef",
            "address:ff",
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
