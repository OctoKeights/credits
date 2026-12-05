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

//! **What a shop or a friend hands a wallet**: covered-fee requests, pay buttons and
//! local-currency invoices, plus the small plain-HTTP client wallets use to fetch and post them.
//!
//! ## Covered fees
//!
//! A shop (or a friend helping someone new) pays the customer's network fee. The customer's
//! wallet makes a one-off [`LimitedKeyGrant`] whose limit is exactly the payment, payable only to
//! the shop and valid for an hour, signs the payment with it, and hands the shop the result as
//! a [`FeeCoverRequest`] (`xcrfeecover1_…`). The shop adds its covered-fee signature and submits.
//!
//! Consensus counts an uncovered fee against the key's limit, and this key's limit is the
//! payment itself, so the payment can only ever settle with someone else paying the fee: the
//! customer pays exactly the amount, to exactly that shop, or nothing.
//!
//! A shop's payment link says it covers the fee with a `cover=` parameter naming where the
//! wallet posts the request: `xcr:<shop address>?amount=4.95&memo=Coffee&cover=http://shop/api/cover-fee`.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use xcr_types::ChainDomain;

use xcr_crypto::{Signature, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::hex::{hex_decode, hex_encode};
use crate::limited_keys::{LimitedKeyGrant, limited_key_spend_digest};
use crate::payment_uri::{url_decode, url_encode};

/// How long a covered-fee request stays valid.
pub const FEE_COVER_WINDOW_SECS: u64 = 3_600;
/// Longest invoice reference a covered-fee request carries.
pub const MAX_FEE_COVER_INVOICE_BYTES: usize = 64;

/// A customer's payment, signed with a one-off limited key, waiting for someone to cover its fee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeCoverRequest {
    /// Public grant (no secret): limit = `amount`, payable only to `recipient`.
    pub grant: LimitedKeyGrant,
    pub recipient: Address,
    pub amount: Amount,
    pub spend_salt: [u8; 16],
    /// The one-off key's signature over the spend.
    pub spend_sig: Vec<u8>,
    /// The shop's invoice reference, if the link had one.
    pub invoice: String,
}

impl FeeCoverRequest {
    pub const PREFIX: &'static str = "xcrfeecover1_";

    /// Signs a payment of `amount` to `recipient` that only settles if someone covers its fee.
    pub fn build(
        chain: &ChainDomain,
        owner_seed: &[u8; 32],
        recipient: Address,
        amount: Amount,
        invoice: &str,
        now_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        if amount.is_zero() {
            return Err("enter an amount");
        }
        let invoice = invoice.trim();
        if invoice.len() > MAX_FEE_COVER_INVOICE_BYTES {
            return Err("invoice reference is too long");
        }
        let grant = LimitedKeyGrant::issue(
            chain,
            owner_seed,
            amount,
            Some(recipient),
            now_unix.saturating_add(FEE_COVER_WINDOW_SECS),
            entropy,
        )?;
        let mut spend_salt = [0u8; 16];
        spend_salt
            .copy_from_slice(&domain_hash("XCR.COVERED_FEE.SPEND_SALT.V1", &[&entropy]).0[..16]);
        let (_, spend_sig) = grant.sign_session_spend(chain, recipient, amount, spend_salt)?;
        Ok(Self {
            grant: grant.public_grant(),
            recipient,
            amount,
            spend_salt,
            spend_sig,
            invoice: invoice.to_owned(),
        })
    }

    /// Who is paying.
    pub fn payer(&self) -> Address {
        self.grant.owner
    }

    pub fn spend_id(&self, chain: &ChainDomain) -> Hash32 {
        limited_key_spend_digest(
            chain,
            &self.grant.session_id,
            &self.recipient,
            self.amount,
            &self.spend_salt,
        )
    }

    /// Checks everything a fee coverer relies on before signing: the grant is the payer's, its
    /// limit is exactly this payment to exactly this recipient (so nothing else can be drawn
    /// from it), it hasn't expired, and the payment is signed by its key.
    pub fn check(&self, chain: &ChainDomain, now_unix: u64) -> Result<(), &'static str> {
        if !self.grant.verify_grant(chain) {
            return Err("the payment's key isn't signed by the payer");
        }
        if self.grant.allowed_recipient != Some(self.recipient) {
            return Err("the payment's key isn't tied to this recipient");
        }
        if self.grant.max_spend != self.amount || self.amount.is_zero() {
            return Err("the payment's key allows more than this payment");
        }
        if now_unix > self.grant.expiry_unix {
            return Err("this request has expired; ask for a new one");
        }
        if self.grant.expiry_unix > now_unix.saturating_add(FEE_COVER_WINDOW_SECS + 300) {
            return Err("this request stays valid for too long");
        }
        let sig = Signature::from_bytes(&self.spend_sig).ok_or("malformed payment signature")?;
        if !self
            .grant
            .session_pubkey
            .verify(self.spend_id(chain).as_bytes(), &sig)
        {
            return Err("the payment signature doesn't match");
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let g = self.grant.public_grant().to_bytes();
        let mut out = Vec::with_capacity(g.len() + 160);
        out.extend_from_slice(&(g.len() as u32).to_le_bytes());
        out.extend_from_slice(&g);
        out.extend_from_slice(self.recipient.as_bytes());
        out.extend_from_slice(&self.amount.bits().to_le_bytes());
        out.extend_from_slice(&self.spend_salt);
        out.extend_from_slice(&(self.spend_sig.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.spend_sig);
        out.push(self.invoice.len() as u8);
        out.extend_from_slice(self.invoice.as_bytes());
        out
    }

    pub fn from_bytes(chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
            let s = raw.get(*pos..pos.checked_add(n)?)?;
            *pos += n;
            Some(s)
        };
        let glen = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
        if glen > 230 + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let grant = LimitedKeyGrant::from_bytes(chain, take(&mut pos, glen)?)?;
        if grant.session_secret.is_some() {
            return None;
        }
        let recipient = Address::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
        let amount = Amount::from_bits(u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?));
        let spend_salt: [u8; 16] = take(&mut pos, 16)?.try_into().ok()?;
        let slen = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?) as usize;
        if slen > xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let spend_sig = take(&mut pos, slen)?.to_vec();
        let ilen = *take(&mut pos, 1)?.first()? as usize;
        if ilen > MAX_FEE_COVER_INVOICE_BYTES {
            return None;
        }
        let invoice = String::from_utf8(take(&mut pos, ilen)?.to_vec()).ok()?;
        (pos == raw.len()).then_some(Self {
            grant,
            recipient,
            amount,
            spend_salt,
            spend_sig,
            invoice,
        })
    }

    pub fn to_code(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_code(chain: &ChainDomain, code: &str) -> Option<Self> {
        Self::from_bytes(chain, &hex_decode(code.trim().strip_prefix(Self::PREFIX)?)?)
    }
}

// ---------------------------------------------------------------------------------------------
// Payment-link parameters
// ---------------------------------------------------------------------------------------------

/// The value of `key` in an `xcr:` link's query, URL-decoded.
pub fn link_param(link: &str, key: &str) -> Option<String> {
    let (_, query) = link.trim().split_once('?')?;
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| url_decode(v))
        .filter(|v| !v.is_empty())
}

/// Where to post a covered-fee request, when a shop's payment link offers to cover the fee.
pub fn fee_cover_url(link: &str) -> Option<String> {
    link_param(link, "cover").filter(|u| u.starts_with("http://") || u.starts_with("https://"))
}

/// Adds a `cover=` parameter to a payment link.
pub fn with_fee_cover(link: &str, cover_url: &str) -> String {
    let sep = if link.contains('?') { '&' } else { '?' };
    format!("{link}{sep}cover={}", url_encode(cover_url))
}

// ---------------------------------------------------------------------------------------------
// Pay buttons
// ---------------------------------------------------------------------------------------------

/// The pay button format's name, in the JSON's `schema` field.
pub const PAY_BUTTON_SCHEMA: &str = "xcr-pay-button-v1";

/// One choice on a pay button: a label and the `xcr:` payment link it pays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayButtonAction {
    pub label: String,
    pub href: String,
}

/// A pay button: JSON a website serves (for example the gateway's `GET /api/pay-button`) that a
/// wallet opens, shows, and pays after the usual review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayButton {
    pub title: String,
    pub description: String,
    pub label: String,
    /// Only `xcr:` payment links; anything else is dropped when reading.
    pub actions: Vec<PayButtonAction>,
}

impl PayButton {
    /// A button that pays `amount_xcr` (decimal text, e.g. `"5.00"`) to `target` with `label` as
    /// the note, plus a 1.00 XCR tip.
    pub fn standard(target: &str, amount_xcr: &str, label: &str) -> Self {
        let link = |amount: &str, memo: &str| {
            format!(
                "xcr:{}?amount={}&memo={}",
                target.trim(),
                url_encode(amount.trim()),
                url_encode(memo)
            )
        };
        Self {
            title: String::from("Pay with Credits"),
            description: format!("Pays {} XCR to {}", amount_xcr.trim(), target.trim()),
            label: format!("{} ({} XCR)", label.trim(), amount_xcr.trim()),
            actions: vec![
                PayButtonAction {
                    label: format!("Pay {} XCR", amount_xcr.trim()),
                    href: link(amount_xcr, label.trim()),
                },
                PayButtonAction {
                    label: String::from("Tip 1.00 XCR"),
                    href: link("1.00", "Tip"),
                },
            ],
        }
    }

    pub fn to_json(&self) -> String {
        let actions: Vec<String> = self
            .actions
            .iter()
            .map(|a| {
                format!(
                    r#"{{"label":"{}","href":"{}"}}"#,
                    json_escape(&a.label),
                    json_escape(&a.href)
                )
            })
            .collect();
        format!(
            r#"{{"schema":"{PAY_BUTTON_SCHEMA}","title":"{}","description":"{}","label":"{}","links":{{"actions":[{}]}}}}"#,
            json_escape(&self.title),
            json_escape(&self.description),
            json_escape(&self.label),
            actions.join(",")
        )
    }

    /// Reads a pay button's JSON. Also accepts the `xcr-pay_button-v1` name earlier gateways
    /// served. `None` if it isn't a pay button or has no `xcr:` action to pay.
    pub fn parse_json(json: &str) -> Option<Self> {
        let schema = json_string_field(json, "schema")?;
        if schema != PAY_BUTTON_SCHEMA && schema != "xcr-pay_button-v1" {
            return None;
        }
        let head = json.find("\"actions\"").map_or(json, |i| &json[..i]);
        let tail = json.find("\"actions\"").map_or("", |i| &json[i..]);
        let mut actions = Vec::new();
        let mut label: Option<String> = None;
        for (k, v) in json_string_pairs(tail) {
            match k.as_str() {
                "label" => label = Some(v),
                "href" if v.starts_with("xcr:") => {
                    actions.push(PayButtonAction {
                        label: label.take().unwrap_or_else(|| String::from("Pay")),
                        href: v,
                    });
                }
                _ => {}
            }
        }
        if actions.is_empty() {
            return None;
        }
        let field = |k: &str| json_string_field(head, k).unwrap_or_default();
        Some(Self {
            title: field("title"),
            description: field("description"),
            label: field("label"),
            actions,
        })
    }

    /// A one-action button for a bare `xcr:` payment link.
    pub fn from_link(link: &str) -> Option<Self> {
        let link = link.trim();
        if !link.starts_with("xcr:") {
            return None;
        }
        Some(Self {
            title: String::from("Payment link"),
            description: String::new(),
            label: String::new(),
            actions: vec![PayButtonAction {
                label: String::from("Pay"),
                href: link.to_owned(),
            }],
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Local-currency invoices
// ---------------------------------------------------------------------------------------------

/// An invoice priced in a local currency and paid in XCR at the network's reference price:
/// `xcr:<recipient>?price=15.00&currency=USD&inv=…&memo=…`. Wallets that don't know the format
/// see an ordinary payment link with no amount, so nothing is paid at a wrong amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalCurrencyInvoice {
    pub recipient: String,
    /// Three capital letters, e.g. `USD` or `EUR`.
    pub currency: String,
    /// The price in cents (hundredths of the currency).
    pub fiat_cents: u64,
    pub invoice: Option<String>,
    pub memo: Option<String>,
}

impl LocalCurrencyInvoice {
    /// The reference price that converts it, e.g. `USD/XCR` (dollars per XCR).
    pub fn feed_id(&self) -> String {
        format!("{}/XCR", self.currency)
    }

    /// `15.00 USD`.
    pub fn price_text(&self) -> String {
        format!(
            "{}.{:02} {}",
            self.fiat_cents / 100,
            self.fiat_cents % 100,
            self.currency
        )
    }

    pub fn to_uri(&self) -> String {
        let mut s = format!(
            "xcr:{}?price={}.{:02}&currency={}",
            self.recipient.trim(),
            self.fiat_cents / 100,
            self.fiat_cents % 100,
            self.currency
        );
        if let Some(i) = self.invoice.as_ref().filter(|i| !i.is_empty()) {
            s.push_str(&format!("&inv={}", url_encode(i)));
        }
        if let Some(m) = self.memo.as_ref().filter(|m| !m.is_empty()) {
            s.push_str(&format!("&memo={}", url_encode(m)));
        }
        s
    }

    /// Reads an invoice link. `None` if it isn't one (no `price`/`currency`, a bad currency, or
    /// a price with more than two decimals).
    pub fn parse(link: &str) -> Option<Self> {
        let link = link.trim();
        let rest = link.strip_prefix("xcr:")?;
        let recipient = url_decode(rest.split('?').next()?);
        if recipient.is_empty() {
            return None;
        }
        let currency = link_param(link, "currency")?.to_ascii_uppercase();
        if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return None;
        }
        let fiat_cents = parse_cents(&link_param(link, "price")?)?;
        Some(Self {
            recipient,
            currency,
            fiat_cents,
            invoice: link_param(link, "inv").or_else(|| link_param(link, "invoice")),
            memo: link_param(link, "memo"),
        })
    }
}

/// `"15"`, `"15.5"` or `"15.00"` as cents; `None` for anything else, zero, or more than two
/// decimals.
pub fn parse_cents(s: &str) -> Option<u64> {
    let s = s.trim();
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty()
        || frac.len() > 2
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let frac_cents = match frac.len() {
        0 => 0,
        1 => frac.parse::<u64>().ok()? * 10,
        _ => frac.parse::<u64>().ok()?,
    };
    let cents = whole
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(frac_cents)?;
    (cents > 0).then_some(cents)
}

/// HTML a website pastes to show a pay button through a Credits gateway at `gateway_origin`
/// (e.g. `http://shop.example:8080`).
pub fn pay_button_embed_html(gateway_origin: &str, amount_xcr: &str, label: &str) -> String {
    let attr = |s: &str| {
        s.replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('<', "&lt;")
    };
    format!(
        r#"<script src="{}/embed/xcr-checkout.js"></script>
<div class="xcr-pay-button" data-amount="{}" data-memo="{}"></div>"#,
        attr(gateway_origin.trim_end_matches('/')),
        attr(amount_xcr.trim()),
        attr(label.trim())
    )
}

// ---------------------------------------------------------------------------------------------
// Plain HTTP
// ---------------------------------------------------------------------------------------------

/// Largest HTTP response a wallet reads.
pub const MAX_HTTP_RESPONSE_BYTES: usize = 256 * 1024;

/// Makes one plain-HTTP request and returns `(status, body)`. Only `http://` URLs: this crate has
/// no TLS, so an `https://` link is refused with an error saying so rather than sent in the clear.
pub fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout: Duration,
) -> io::Result<(u16, String)> {
    http_request_limited(method, url, body, timeout, MAX_HTTP_RESPONSE_BYTES)
}

/// [`http_request`] with a larger reply limit, for documents such as a proof-of-reserves report.
pub fn http_request_limited(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> io::Result<(u16, String)> {
    let url = url.trim();
    if url.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this wallet can't open https:// links yet; ask for an http:// link on your own network, or a code to paste",
        ));
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not an http:// link"))?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() || host_port.contains(['@', ' ']) || path.contains([' ', '\r', '\n']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "malformed link",
        ));
    }
    let addr_spec = if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:80")
    };
    let sock = addr_spec
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "couldn't find that host"))?;
    let mut stream = TcpStream::connect_timeout(&sock, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut raw = Vec::new();
    stream.take(max_bytes as u64 + 1).read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reply too large",
        ));
    }
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP reply"))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP status"))?;
    let chunked = head.lines().any(|l| {
        l.to_ascii_lowercase()
            .replace(' ', "")
            .starts_with("transfer-encoding:chunked")
    });
    let body = if chunked {
        dechunk(body).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad chunks"))?
    } else {
        body.to_owned()
    };
    Ok((status, body))
}

fn dechunk(mut s: &str) -> Option<String> {
    let mut out = String::new();
    loop {
        let (size_line, rest) = s.split_once("\r\n")?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        out.push_str(rest.get(..size)?);
        s = rest.get(size..)?.strip_prefix("\r\n")?;
    }
}

// ---------------------------------------------------------------------------------------------
// Minimal JSON reading
// ---------------------------------------------------------------------------------------------

/// Reads a JSON string starting at the opening quote; returns it and the byte after the quote.
fn json_string_at(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = s[start + 1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, start + 1 + i + 1)),
            '\\' => match chars.next()?.1 {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'b' | 'f' => {}
                'u' => {
                    let hex: String = (0..4).filter_map(|_| chars.next().map(|x| x.1)).collect();
                    let cp = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

/// Every `"key": "value"` string pair in `json`, in order, at any depth. Enough for the flat
/// replies wallets read (pay buttons, covered-fee answers); not a general JSON parser.
pub fn json_string_pairs(json: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let b = json.as_bytes();
    while i < b.len() {
        if b[i] == b'"' {
            let Some((key, after)) = json_string_at(json, i) else {
                break;
            };
            let mut j = after;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if b.get(j) == Some(&b':') {
                j += 1;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if b.get(j) == Some(&b'"') {
                    let Some((val, end)) = json_string_at(json, j) else {
                        break;
                    };
                    out.push((key, val));
                    i = end;
                    continue;
                }
            }
            i = after;
        } else {
            i += 1;
        }
    }
    out
}

/// The first string value under `key`.
pub fn json_string_field(json: &str, key: &str) -> Option<String> {
    json_string_pairs(json)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

/// The boolean under `key` (`"key": true`).
pub fn json_bool_field(json: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\"");
    let at = json.find(&pat)? + pat.len();
    let rest = json[at..].trim_start().strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Escapes text for a JSON string.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_keys::pocket_keypair;

    #[test]
    fn fee_cover_request_round_trips_and_is_tied_to_one_payment() {
        let seed = [0x61; 32];
        let shop = Address::from_bytes([0x77; 32]);
        let now = 1_800_000_000;
        let amount = Amount::from_chips(495).unwrap();
        let req = FeeCoverRequest::build(
            &crate::TEST_CHAIN,
            &seed,
            shop,
            amount,
            "POS-7",
            now,
            [3; 32],
        )
        .unwrap();
        assert_eq!(req.payer(), pocket_keypair(&seed).address());
        assert!(
            req.grant.session_secret.is_none(),
            "the key's secret left the wallet"
        );
        assert_eq!(req.grant.max_spend, amount);
        assert!(req.check(&crate::TEST_CHAIN, now).is_ok());
        let code = req.to_code();
        assert!(code.starts_with(FeeCoverRequest::PREFIX));
        assert_eq!(
            FeeCoverRequest::from_code(&crate::TEST_CHAIN, &code),
            Some(req.clone())
        );

        // Expired.
        assert!(
            req.check(&crate::TEST_CHAIN, now + FEE_COVER_WINDOW_SECS + 1)
                .is_err()
        );
        // Pointed at someone else, or for a different amount: the signature no longer matches.
        let mut other = req.clone();
        other.recipient = Address::from_bytes([0x78; 32]);
        assert!(other.check(&crate::TEST_CHAIN, now).is_err());
        let mut more = req.clone();
        more.amount = Amount::from_chips(496).unwrap();
        assert!(more.check(&crate::TEST_CHAIN, now).is_err());
        // Trailing bytes are refused.
        let mut raw = req.to_bytes();
        raw.push(0);
        assert!(FeeCoverRequest::from_bytes(&crate::TEST_CHAIN, &raw).is_none());
    }

    #[test]
    fn links_carry_the_cover_url() {
        let pay = xcr_crypto::format_payable_address(&xcr_types::Address::from_bytes([0x01; 32]));
        let link = format!("xcr:{pay}?amount=4.95&memo=Coffee");
        assert_eq!(fee_cover_url(&link), None);
        let covered = with_fee_cover(&link, "http://shop.example:8080/api/cover-fee");
        assert_eq!(
            fee_cover_url(&covered).as_deref(),
            Some("http://shop.example:8080/api/cover-fee")
        );
        assert_eq!(link_param(&covered, "memo").as_deref(), Some("Coffee"));
        // Only web links count.
        assert_eq!(fee_cover_url("xcr:a?cover=file%3A%2F%2Fx"), None);
        // The covered link still pays the same recipient and amount.
        let p = crate::parse_recipient(&covered).unwrap();
        assert_eq!(p.amount, Some(Amount::from_chips(495).unwrap()));
    }

    #[test]
    fn json_reading_handles_escapes_and_nesting() {
        let j = r#"{"accepted":true,"message":"settled \"4.95\" é","links":{"actions":[{"label":"Pay","href":"xcr:a?b=c"}]}}"#;
        assert_eq!(json_bool_field(j, "accepted"), Some(true));
        assert_eq!(
            json_string_field(j, "message").as_deref(),
            Some("settled \"4.95\" é")
        );
        let pairs = json_string_pairs(j);
        assert!(pairs.contains(&("href".into(), "xcr:a?b=c".into())));
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
        assert_eq!(
            dechunk("4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n").as_deref(),
            Some("Wikipedia")
        );
    }

    #[test]
    fn https_is_refused_not_sent_in_the_clear() {
        let e = http_request(
            "GET",
            "https://shop.example/x",
            None,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn pay_buttons_round_trip_and_only_pay_xcr_links() {
        let b = PayButton::standard("@cafe.xcr", "4.95", "Flat \"white\" & cake");
        let json = b.to_json();
        assert!(json.contains(r#""schema":"xcr-pay-button-v1""#));
        assert!(!json.to_lowercase().contains("blink"));
        let back = PayButton::parse_json(&json).unwrap();
        assert_eq!(back, b);
        // The pay action is an ordinary payment link with the amount and note.
        let p = crate::parse_recipient(&back.actions[0].href).unwrap();
        assert_eq!(p.amount, Some(Amount::from_chips(495).unwrap()));
        assert_eq!(p.memo.as_deref(), Some("Flat \"white\" & cake"));
        assert_eq!(p.recipient, crate::Recipient::Handle(String::from("@cafe")));

        // Earlier gateways' name still opens; links that aren't payments are dropped.
        let old = r#"{"schema":"xcr-pay_button-v1","title":"T","label":"L","links":{"actions":[{"label":"Evil","href":"javascript:alert(1)"},{"label":"Pay 1 XCR","href":"xcr:@a.xcr?amount=1"}]}}"#;
        let o = PayButton::parse_json(old).unwrap();
        assert_eq!(o.actions.len(), 1);
        assert_eq!(o.actions[0].label, "Pay 1 XCR");
        assert!(
            PayButton::parse_json(
                r#"{"schema":"other","links":{"actions":[{"label":"x","href":"xcr:a"}]}}"#
            )
            .is_none()
        );
        assert!(PayButton::from_link("xcr:@a.xcr?amount=1").is_some());
        assert!(PayButton::from_link("https://a").is_none());

        let html = pay_button_embed_html("http://shop:8080/", "4.95", "A \"B\"");
        assert!(html.contains(r#"src="http://shop:8080/embed/xcr-checkout.js""#));
        assert!(html.contains(r#"data-memo="A &quot;B&quot;""#));
    }

    #[test]
    fn local_currency_invoices_round_trip_and_stay_unpayable_elsewhere() {
        let inv = LocalCurrencyInvoice {
            recipient: String::from("@cafe.xcr"),
            currency: String::from("USD"),
            fiat_cents: 1_500,
            invoice: Some(String::from("T-12")),
            memo: Some(String::from("Lunch & tip")),
        };
        let uri = inv.to_uri();
        assert_eq!(LocalCurrencyInvoice::parse(&uri), Some(inv.clone()));
        assert_eq!(inv.feed_id(), "USD/XCR");
        assert_eq!(inv.price_text(), "15.00 USD");
        // A wallet that only knows ordinary links sees no amount to pay.
        let p = crate::parse_recipient(&uri).unwrap();
        assert_eq!(p.amount, None);

        assert_eq!(parse_cents("15"), Some(1_500));
        assert_eq!(parse_cents("15.5"), Some(1_550));
        assert_eq!(parse_cents("0.07"), Some(7));
        for bad in ["", "0", "1.234", "-1", "1,50", ".5", "1e3"] {
            assert_eq!(parse_cents(bad), None, "{bad}");
        }
        assert!(LocalCurrencyInvoice::parse("xcr:@a?price=1&currency=US").is_none());
        assert!(LocalCurrencyInvoice::parse("xcr:@a?price=1").is_none());
        assert!(LocalCurrencyInvoice::parse("xcr:@a?amount=1").is_none());
    }
}
