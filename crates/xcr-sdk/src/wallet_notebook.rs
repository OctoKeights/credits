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

//! **Wallet notebook** (`XCRNOTE1`): contacts, the addresses this wallet has paid, envelopes,
//! spending and alert settings. It stays on the device, sealed with a key from the wallet's seed,
//! so nothing in it can be read without unlocking the wallet.
//!
//! **Envelopes** are budget categories. Each send can go in one, an envelope can have a monthly
//! limit (UTC calendar month, counted separately on the practice and main networks), and
//! [`WalletNotebook::spend_warning`] says before a send when it would take an envelope near or
//! over its limit.

use std::fs;
use std::io;
use std::path::Path;

use xcr_crypto::{ct_eq_slice, domain_hash, os_random_fill};
use xcr_types::Amount;

use crate::address_check::{KnownRecipient, canonical_address};
use crate::history::utc_date_string;

const NOTEBOOK_MAGIC: [u8; 8] = *b"XCRNOTE1";

/// Most addresses remembered as paid before; the oldest go first.
pub const MAX_PAID_TO: usize = 1_000;
/// Most spends kept; the oldest go first.
pub const MAX_SPENDS: usize = 5_000;
/// Most contacts and most envelopes.
pub const MAX_CONTACTS: usize = 500;
pub const MAX_ENVELOPES: usize = 50;
/// An envelope is "near" its limit from this share of it.
pub const NEAR_LIMIT_PERCENT: u64 = 80;

/// Someone saved by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub name: String,
    pub address: String,
    /// Both people compared check words for this address.
    pub confirmed: bool,
    pub added_unix: u64,
}

/// An address this wallet has paid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidTo {
    pub address: String,
    pub last_paid_unix: u64,
}

/// A budget category.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub name: String,
    pub monthly_limit: Option<Amount>,
}

/// Money sent, and the envelope it went in, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spend {
    pub at_unix: u64,
    pub amount: Amount,
    pub to: String,
    pub envelope: Option<String>,
    /// On the main network rather than the practice one.
    pub mainnet: bool,
}

/// Which payments and limits raise an alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlertSettings {
    pub incoming: bool,
    pub outgoing: bool,
    pub limits: bool,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            incoming: true,
            outgoing: true,
            limits: true,
        }
    }
}

/// Where an envelope stands this month.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitStatus {
    NoLimit,
    Under { percent: u64 },
    Near { percent: u64 },
    Reached,
    Over { by: Amount },
}

impl LimitStatus {
    pub fn of(spent: Amount, limit: Option<Amount>) -> Self {
        let Some(limit) = limit.filter(|l| !l.is_zero()) else {
            return Self::NoLimit;
        };
        match spent.bits().cmp(&limit.bits()) {
            core::cmp::Ordering::Greater => Self::Over {
                by: Amount::from_bits(spent.bits() - limit.bits()),
            },
            core::cmp::Ordering::Equal => Self::Reached,
            core::cmp::Ordering::Less => {
                let percent = (u128::from(spent.bits()) * 100 / u128::from(limit.bits())) as u64;
                if percent >= NEAR_LIMIT_PERCENT {
                    Self::Near { percent }
                } else {
                    Self::Under { percent }
                }
            }
        }
    }

    /// A warning to show, or `None` while comfortably under.
    pub fn warning(self, envelope: &str, limit: Option<Amount>) -> Option<String> {
        let limit = limit?.format_display();
        match self {
            Self::NoLimit | Self::Under { .. } => None,
            Self::Near { percent } => Some(format!(
                "{envelope} is at {percent}% of its {limit} monthly limit."
            )),
            Self::Reached => Some(format!("{envelope} has reached its {limit} monthly limit.")),
            Self::Over { by } => Some(format!(
                "{envelope} is {} over its {limit} monthly limit.",
                by.format_display()
            )),
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::NoLimit | Self::Under { .. } => 0,
            Self::Near { .. } => 1,
            Self::Reached | Self::Over { .. } => 2,
        }
    }
}

/// `YYYY-MM` (UTC) for a Unix time.
pub fn month_of(t: u64) -> String {
    utc_date_string(t)[..7].to_owned()
}

/// The decrypted notebook.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletNotebook {
    pub contacts: Vec<Contact>,
    pub paid_to: Vec<PaidTo>,
    pub envelopes: Vec<Envelope>,
    pub spends: Vec<Spend>,
    pub alerts: AlertSettings,
}

impl WalletNotebook {
    /// Contacts and past recipients, for [`crate::address_check::check_recipient`].
    pub fn known_recipients(&self) -> Vec<KnownRecipient> {
        let mut out: Vec<KnownRecipient> = self
            .contacts
            .iter()
            .map(|c| KnownRecipient {
                address: c.address.clone(),
                name: Some(c.name.clone()),
                confirmed: c.confirmed,
            })
            .collect();
        out.extend(self.paid_to.iter().map(|p| KnownRecipient {
            address: p.address.clone(),
            name: None,
            confirmed: false,
        }));
        out
    }

    /// Adds a contact, or renames the one with this address.
    pub fn add_contact(&mut self, name: &str, address: &str, now: u64) -> Result<(), String> {
        let name = clean(name, 40);
        let address = canonical_address(address);
        if name.is_empty() {
            return Err("Give the contact a name.".into());
        }
        if address.is_empty() {
            return Err("Enter the contact's address.".into());
        }
        if let Some(c) = self.contacts.iter_mut().find(|c| c.address == address) {
            c.name = name;
            return Ok(());
        }
        if self.contacts.len() >= MAX_CONTACTS {
            return Err(format!("You can save up to {MAX_CONTACTS} contacts."));
        }
        self.contacts.push(Contact {
            name,
            address,
            confirmed: false,
            added_unix: now,
        });
        Ok(())
    }

    pub fn remove_contact(&mut self, address: &str) {
        let a = canonical_address(address);
        self.contacts.retain(|c| c.address != a);
    }

    /// Marks a contact's address as confirmed with check words.
    pub fn confirm_contact(&mut self, address: &str) -> bool {
        let a = canonical_address(address);
        self.contacts
            .iter_mut()
            .find(|c| c.address == a)
            .map(|c| c.confirmed = true)
            .is_some()
    }

    pub fn add_envelope(&mut self, name: &str, limit: Option<Amount>) -> Result<(), String> {
        let name = clean(name, 30);
        if name.is_empty() {
            return Err("Give the envelope a name.".into());
        }
        if let Some(e) = self.envelope_mut(&name) {
            e.monthly_limit = limit.filter(|l| !l.is_zero());
            return Ok(());
        }
        if self.envelopes.len() >= MAX_ENVELOPES {
            return Err(format!("You can have up to {MAX_ENVELOPES} envelopes."));
        }
        self.envelopes.push(Envelope {
            name,
            monthly_limit: limit.filter(|l| !l.is_zero()),
        });
        Ok(())
    }

    /// Removes an envelope. Its spends stay, unassigned.
    pub fn remove_envelope(&mut self, name: &str) {
        self.envelopes
            .retain(|e| !e.name.eq_ignore_ascii_case(name));
        for s in &mut self.spends {
            if s.envelope
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(name))
            {
                s.envelope = None;
            }
        }
    }

    fn envelope_mut(&mut self, name: &str) -> Option<&mut Envelope> {
        self.envelopes
            .iter_mut()
            .find(|e| e.name.eq_ignore_ascii_case(name))
    }

    pub fn envelope(&self, name: &str) -> Option<&Envelope> {
        self.envelopes
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
    }

    /// What went in `envelope` this month on one network.
    pub fn spent_this_month(&self, envelope: &str, now: u64, mainnet: bool) -> Amount {
        let month = month_of(now);
        self.spends
            .iter()
            .filter(|s| {
                s.mainnet == mainnet
                    && s.envelope
                        .as_deref()
                        .is_some_and(|e| e.eq_ignore_ascii_case(envelope))
                    && month_of(s.at_unix) == month
            })
            .fold(Amount::ZERO, |t, s| t.saturating_add(s.amount))
    }

    pub fn status(&self, envelope: &str, now: u64, mainnet: bool) -> LimitStatus {
        LimitStatus::of(
            self.spent_this_month(envelope, now, mainnet),
            self.envelope(envelope).and_then(|e| e.monthly_limit),
        )
    }

    /// For the review screen: what sending `amount` from `envelope` would do to its limit.
    pub fn spend_warning(
        &self,
        envelope: &str,
        amount: Amount,
        now: u64,
        mainnet: bool,
    ) -> Option<String> {
        let limit = self.envelope(envelope)?.monthly_limit;
        let after = self
            .spent_this_month(envelope, now, mainnet)
            .saturating_add(amount);
        LimitStatus::of(after, limit).warning(envelope, limit)
    }

    /// Writes down a send. Returns a limit alert if this send took its envelope near, to or
    /// over its limit.
    pub fn record_spend(
        &mut self,
        to: &str,
        amount: Amount,
        envelope: Option<&str>,
        now: u64,
        mainnet: bool,
    ) -> Option<String> {
        let to = canonical_address(to);
        match self.paid_to.iter_mut().find(|p| p.address == to) {
            Some(p) => p.last_paid_unix = now,
            None => self.paid_to.push(PaidTo {
                address: to.clone(),
                last_paid_unix: now,
            }),
        }
        if self.paid_to.len() > MAX_PAID_TO {
            self.paid_to
                .sort_by_key(|p| core::cmp::Reverse(p.last_paid_unix));
            self.paid_to.truncate(MAX_PAID_TO);
        }
        let envelope = envelope
            .and_then(|e| self.envelope(e))
            .map(|e| e.name.clone());
        let before = envelope
            .as_deref()
            .map(|e| self.status(e, now, mainnet).rank());
        self.spends.push(Spend {
            at_unix: now,
            amount,
            to,
            envelope: envelope.clone(),
            mainnet,
        });
        if self.spends.len() > MAX_SPENDS {
            let drop = self.spends.len() - MAX_SPENDS;
            self.spends.drain(..drop);
        }
        self.limit_alert_if_worse(envelope.as_deref(), before, now, mainnet)
    }

    /// Puts an earlier spend in an envelope (or none). Returns a limit alert like
    /// [`Self::record_spend`].
    pub fn assign_spend(
        &mut self,
        index: usize,
        envelope: Option<&str>,
        now: u64,
    ) -> Option<String> {
        let envelope = envelope
            .and_then(|e| self.envelope(e))
            .map(|e| e.name.clone());
        let mainnet = self.spends.get(index)?.mainnet;
        let before = envelope
            .as_deref()
            .map(|e| self.status(e, now, mainnet).rank());
        self.spends.get_mut(index)?.envelope = envelope.clone();
        self.limit_alert_if_worse(envelope.as_deref(), before, now, mainnet)
    }

    fn limit_alert_if_worse(
        &self,
        envelope: Option<&str>,
        before: Option<u8>,
        now: u64,
        mainnet: bool,
    ) -> Option<String> {
        let e = envelope?;
        let status = self.status(e, now, mainnet);
        (status.rank() > before.unwrap_or(0))
            .then(|| status.warning(e, self.envelope(e)?.monthly_limit))
            .flatten()
    }

    // ---- storage -------------------------------------------------------------------------

    fn encode(&self) -> String {
        let mut out = String::new();
        let b = |v: bool| if v { "1" } else { "0" };
        out.push_str(&format!(
            "a\t{}\t{}\t{}\n",
            b(self.alerts.incoming),
            b(self.alerts.outgoing),
            b(self.alerts.limits)
        ));
        for c in &self.contacts {
            out.push_str(&format!(
                "c\t{}\t{}\t{}\t{}\n",
                esc(&c.name),
                esc(&c.address),
                b(c.confirmed),
                c.added_unix
            ));
        }
        for p in &self.paid_to {
            out.push_str(&format!("p\t{}\t{}\n", esc(&p.address), p.last_paid_unix));
        }
        for e in &self.envelopes {
            let limit = e
                .monthly_limit
                .map_or_else(|| "-".to_owned(), |l| l.bits().to_string());
            out.push_str(&format!("e\t{}\t{limit}\n", esc(&e.name)));
        }
        for s in &self.spends {
            out.push_str(&format!(
                "s\t{}\t{}\t{}\t{}\t{}\n",
                s.at_unix,
                s.amount.bits(),
                b(s.mainnet),
                s.envelope.as_deref().map_or_else(|| "-".to_owned(), esc),
                esc(&s.to)
            ));
        }
        out
    }

    fn decode(text: &str) -> Self {
        let mut nb = Self::default();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                ["a", i, o, l] => {
                    nb.alerts = AlertSettings {
                        incoming: *i == "1",
                        outgoing: *o == "1",
                        limits: *l == "1",
                    }
                }
                ["c", name, addr, conf, added] => nb.contacts.push(Contact {
                    name: unesc(name),
                    address: unesc(addr),
                    confirmed: *conf == "1",
                    added_unix: added.parse().unwrap_or(0),
                }),
                ["p", addr, at] => nb.paid_to.push(PaidTo {
                    address: unesc(addr),
                    last_paid_unix: at.parse().unwrap_or(0),
                }),
                ["e", name, limit] => nb.envelopes.push(Envelope {
                    name: unesc(name),
                    monthly_limit: limit.parse().ok().map(Amount::from_bits),
                }),
                ["s", at, bits, main, env, to] => nb.spends.push(Spend {
                    at_unix: at.parse().unwrap_or(0),
                    amount: Amount::from_bits(bits.parse().unwrap_or(0)),
                    mainnet: *main == "1",
                    envelope: (*env != "-").then(|| unesc(env)),
                    to: unesc(to),
                }),
                _ => {}
            }
        }
        nb
    }

    /// Seals the notebook with a key from `seed`.
    pub fn seal(&self, seed: &[u8; 32]) -> Vec<u8> {
        let pt = self.encode().into_bytes();
        let key = notebook_key(seed);
        let mut nonce = [0u8; 16];
        os_random_fill(&mut nonce);
        let ct = xor_stream(&key, &nonce, &pt);
        let mac = domain_hash("XCR.NOTEBOOK.MAC.V1", &[&key, &NOTEBOOK_MAGIC, &nonce, &ct]).0;
        let mut out = Vec::with_capacity(8 + 16 + ct.len() + 16);
        out.extend_from_slice(&NOTEBOOK_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mac[..16]);
        out
    }

    /// Opens a sealed notebook. `None` if it isn't one or `seed` is the wrong wallet's.
    pub fn open(raw: &[u8], seed: &[u8; 32]) -> Option<Self> {
        if raw.len() < 40 || raw[..8] != NOTEBOOK_MAGIC {
            return None;
        }
        let key = notebook_key(seed);
        let nonce = &raw[8..24];
        let ct = &raw[24..raw.len() - 16];
        let tag = &raw[raw.len() - 16..];
        let mac = domain_hash("XCR.NOTEBOOK.MAC.V1", &[&key, &NOTEBOOK_MAGIC, nonce, ct]).0;
        if !ct_eq_slice(tag, &mac[..16]) {
            return None;
        }
        let pt = xor_stream(&key, nonce, ct);
        Some(Self::decode(&String::from_utf8(pt).ok()?))
    }

    /// Reads the notebook at `path`; empty if there is none yet.
    pub fn load(path: &Path, seed: &[u8; 32]) -> Self {
        fs::read(path)
            .ok()
            .and_then(|raw| Self::open(&raw, seed))
            .unwrap_or_default()
    }

    /// Seals and saves the notebook through a temp file.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        xcr_durable_fs::write_synced(&tmp, &self.seal(seed))?;
        xcr_durable_fs::rename_durably(&tmp, path)
    }
}

fn notebook_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.NOTEBOOK.KEY.V1", &[seed]).0
}

fn xor_stream(key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks(32).enumerate() {
        let ks = domain_hash(
            "XCR.NOTEBOOK.STREAM.V1",
            &[key, nonce, &(i as u64).to_le_bytes()],
        )
        .0;
        out.extend(chunk.iter().zip(ks).map(|(b, k)| b ^ k));
    }
    out
}

/// Trims, drops control characters and caps the length of a name typed by the user.
fn clean(s: &str, max_chars: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}

fn unesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-15 12:00 UTC.
    const NOW: u64 = 1_797_336_000;
    const SEED: [u8; 32] = [9; 32];

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    #[test]
    fn months_are_utc_calendar_months() {
        assert_eq!(month_of(NOW), "2026-12");
        assert_eq!(month_of(NOW + 20 * 86_400), "2027-01");
    }

    #[test]
    fn sealed_notebook_round_trips_and_needs_its_wallet() {
        let mut nb = WalletNotebook::default();
        nb.add_contact("Maya\tTab", "address:9F2C41AA0B7E", NOW)
            .unwrap();
        nb.confirm_contact("address:9f2c41aa0b7e");
        nb.add_envelope("Food", Some(xcr(200))).unwrap();
        nb.add_envelope("Fun", None).unwrap();
        nb.record_spend("@maya", xcr(5), Some("food"), NOW, true);
        nb.alerts.incoming = false;
        let sealed = nb.seal(&SEED);
        let back = WalletNotebook::open(&sealed, &SEED).unwrap();
        assert_eq!(back, nb);
        assert_eq!(back.contacts[0].name, "Maya\tTab".replace('\t', ""));
        assert!(back.contacts[0].confirmed);
        assert!(WalletNotebook::open(&sealed, &[8; 32]).is_none());
        // The address isn't readable in the sealed file.
        assert!(!sealed.windows(4).any(|w| w == b"maya"));
    }

    #[test]
    fn envelopes_count_this_month_on_one_network() {
        let mut nb = WalletNotebook::default();
        nb.add_envelope("Food", Some(xcr(100))).unwrap();
        nb.record_spend("@a", xcr(30), Some("Food"), NOW - 40 * 86_400, true); // last month
        nb.record_spend("@a", xcr(30), Some("Food"), NOW, false); // practice
        nb.record_spend("@a", xcr(30), Some("Food"), NOW, true);
        assert_eq!(nb.spent_this_month("food", NOW, true), xcr(30));
        assert_eq!(
            nb.status("Food", NOW, true),
            LimitStatus::Under { percent: 30 }
        );
    }

    #[test]
    fn limits_warn_before_and_alert_when_crossed() {
        let mut nb = WalletNotebook::default();
        nb.add_envelope("Food", Some(xcr(100))).unwrap();
        assert_eq!(
            nb.record_spend("@a", xcr(50), Some("Food"), NOW, true),
            None
        );
        let warn = nb.spend_warning("Food", xcr(35), NOW, true).unwrap();
        assert!(warn.contains("85%"), "{warn}");
        let alert = nb
            .record_spend("@a", xcr(35), Some("Food"), NOW, true)
            .unwrap();
        assert!(alert.contains("85%"), "{alert}");
        // Still near: no second alert.
        assert_eq!(nb.record_spend("@a", xcr(1), Some("Food"), NOW, true), None);
        let over = nb
            .record_spend("@a", xcr(20), Some("Food"), NOW, true)
            .unwrap();
        assert!(
            over.contains("6.00 XCR over") || over.contains("over"),
            "{over}"
        );
        assert!(nb.spend_warning("Fun", xcr(1), NOW, true).is_none());
    }

    #[test]
    fn spends_can_be_assigned_later_and_removed_envelopes_free_them() {
        let mut nb = WalletNotebook::default();
        nb.add_envelope("Rent", Some(xcr(10))).unwrap();
        nb.record_spend("@landlord", xcr(10), None, NOW, true);
        let alert = nb.assign_spend(0, Some("rent"), NOW).unwrap();
        assert!(alert.contains("reached"), "{alert}");
        assert_eq!(nb.spends[0].envelope.as_deref(), Some("Rent"));
        nb.remove_envelope("Rent");
        assert_eq!(nb.spends[0].envelope, None);
    }

    #[test]
    fn paid_addresses_become_known_recipients() {
        let mut nb = WalletNotebook::default();
        nb.record_spend("address:9F2C41AA0B7E", xcr(1), None, NOW, true);
        nb.record_spend("address:9f2c41aa0b7e", xcr(1), None, NOW + 1, true);
        assert_eq!(nb.paid_to.len(), 1);
        assert_eq!(nb.known_recipients()[0].address, "address:9f2c41aa0b7e");
    }
}
