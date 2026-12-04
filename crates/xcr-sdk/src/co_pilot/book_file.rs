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

//! The co-pilot book as text and as the encrypted file the wallet keeps.

use super::*;

impl CoPilotBook {
    pub(super) fn encode(&self) -> String {
        let pol = |p: &ShieldPolicy| {
            format!(
                "{}\t{}\t{}",
                u8::from(p.enabled),
                p.threshold.bits(),
                p.window_secs
            )
        };
        let cp = |c: &Option<CoPilot>| match c {
            Some(c) => format!(
                "{}\t{}\t{}",
                esc(&c.name),
                esc(&c.stealth_uri),
                c.since_unix
            ),
            None => "-\t-\t0".to_owned(),
        };
        let opt = |v: Option<u64>| v.map_or("-".to_owned(), |v| v.to_string());
        let mut out = String::new();
        out.push_str(&format!("policy\t{}\n", pol(&self.active)));
        if let Some(p) = &self.pending {
            out.push_str(&format!(
                "pending\t{}\t{}\n",
                pol(&p.policy),
                p.effective_unix
            ));
        }
        if self.co_pilot.is_some() {
            out.push_str(&format!("copilot\t{}\n", cp(&self.co_pilot)));
        }
        if let Some(p) = &self.pending_co_pilot {
            out.push_str(&format!(
                "copilot_next\t{}\t{}\n",
                cp(&p.next),
                p.effective_unix
            ));
        }
        for k in &self.trusted {
            out.push_str(&format!(
                "trusted\t{}\t{}\t{}\n",
                esc(&k.address),
                esc(k.name.as_deref().unwrap_or("")),
                k.since_unix
            ));
        }
        for k in &self.paid {
            out.push_str(&format!("paid\t{}\t{}\n", esc(&k.address), k.since_unix));
        }
        for s in &self.shielded {
            out.push_str(&format!(
                "shielded\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                s.send_id.to_hex(),
                hex_encode(s.recipient.as_bytes()),
                esc(&s.to_text),
                s.amount.bits(),
                s.created_unix,
                s.cancel_until_unix,
                s.note_parts_sent,
                opt(s.undo_requested_unix),
                opt(s.cancelled_unix)
            ));
        }
        for w in &self.wards {
            out.push_str(&format!(
                "ward\t{}\t{}\t{}\n",
                esc(&w.name),
                hex_encode(w.address.as_bytes()),
                esc(&w.stealth_uri)
            ));
        }
        for n in &self.notes {
            out.push_str(&format!(
                "note\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                n.send_id.to_hex(),
                n.amount.bits(),
                n.cancel_until_unix,
                n.recipient
                    .map_or("-".to_owned(), |r| hex_encode(r.as_bytes())),
                n.undo_token.map_or("-".to_owned(), |t| hex_encode(&t)),
                n.received_unix,
                n.ward.map_or("-".to_owned(), |r| hex_encode(r.as_bytes())),
                opt(n.undo_requested_unix)
            ));
        }
        for (recipient, prefix, token) in &self.loose_parts {
            out.push_str(&format!(
                "part\t{}\t{}\t{}\n",
                hex_encode(recipient.as_bytes()),
                hex_encode(prefix),
                hex_encode(token)
            ));
        }
        out
    }

    pub(super) fn decode(text: &str) -> Option<Self> {
        let num = |s: &str| s.parse::<u64>().ok();
        let opt = |s: &str| -> Option<Option<u64>> {
            if s == "-" {
                Some(None)
            } else {
                s.parse().ok().map(Some)
            }
        };
        let addr = |s: &str| hex_decode_array::<32>(s).map(Address::from_bytes);
        let opt_addr = |s: &str| -> Option<Option<Address>> {
            if s == "-" {
                Some(None)
            } else {
                addr(s).map(Some)
            }
        };
        let id = |s: &str| hex_decode_array::<32>(s).map(Hash32::from_bytes);
        let pol = |on: &str, bits: &str, window: &str| {
            Some(ShieldPolicy {
                enabled: match on {
                    "1" => true,
                    "0" => false,
                    _ => return None,
                },
                threshold: Amount::from_bits(num(bits)?),
                window_secs: num(window)?,
            })
        };
        let cp = |name: &str, uri: &str, since: &str| -> Option<Option<CoPilot>> {
            if name == "-" && uri == "-" {
                return Some(None);
            }
            Some(Some(CoPilot {
                name: unesc(name)?,
                stealth_uri: unesc(uri)?,
                since_unix: num(since)?,
            }))
        };
        let mut book = Self::default();
        let mut saw_policy = false;
        // Every line must parse: a book that reads only in part could read as "shield off".
        for line in text.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["policy", on, bits, window] => {
                    book.active = pol(on, bits, window)?;
                    saw_policy = true;
                }
                ["pending", on, bits, window, at] => {
                    book.pending = Some(PendingPolicy {
                        policy: pol(on, bits, window)?,
                        effective_unix: num(at)?,
                    });
                }
                ["copilot", name, uri, since] => book.co_pilot = cp(name, uri, since)?,
                ["copilot_next", name, uri, since, at] => {
                    book.pending_co_pilot = Some(PendingCoPilot {
                        next: cp(name, uri, since)?,
                        effective_unix: num(at)?,
                    });
                }
                ["trusted", address, name, since] => book.trusted.push(KnownParty {
                    address: unesc(address)?,
                    name: Some(unesc(name)?),
                    since_unix: num(since)?,
                }),
                ["paid", address, since] => book.paid.push(KnownParty {
                    address: unesc(address)?,
                    name: None,
                    since_unix: num(since)?,
                }),
                [
                    "shielded",
                    send,
                    to,
                    text,
                    bits,
                    created,
                    until,
                    sent,
                    asked,
                    cancelled,
                ] => book.shielded.push(ShieldedSend {
                    send_id: id(send)?,
                    recipient: addr(to)?,
                    to_text: unesc(text)?,
                    amount: Amount::from_bits(num(bits)?),
                    created_unix: num(created)?,
                    cancel_until_unix: num(until)?,
                    note_parts_sent: sent.parse().ok()?,
                    undo_requested_unix: opt(asked)?,
                    cancelled_unix: opt(cancelled)?,
                }),
                ["ward", name, address, uri] => book.wards.push(Ward {
                    name: unesc(name)?,
                    address: addr(address)?,
                    stealth_uri: unesc(uri)?,
                }),
                ["note", send, bits, until, to, token, received, ward, asked] => {
                    book.notes.push(ReceivedNote {
                        send_id: id(send)?,
                        amount: Amount::from_bits(num(bits)?),
                        cancel_until_unix: num(until)?,
                        recipient: opt_addr(to)?,
                        undo_token: if *token == "-" {
                            None
                        } else {
                            Some(hex_decode_array::<UNDO_TOKEN_BYTES>(token)?)
                        },
                        received_unix: num(received)?,
                        ward: opt_addr(ward)?,
                        undo_requested_unix: opt(asked)?,
                    })
                }
                ["part", to, prefix, token] => book.loose_parts.push((
                    addr(to)?,
                    hex_decode_array::<4>(prefix)?,
                    hex_decode_array::<UNDO_TOKEN_BYTES>(token)?,
                )),
                _ => return None,
            }
        }
        saw_policy.then_some(book)
    }

    /// Seals the book with a key from `seed`.
    pub fn seal(&self, seed: &[u8; 32]) -> Vec<u8> {
        let pt = self.encode().into_bytes();
        let key = book_key(seed);
        let mut nonce = [0u8; 16];
        os_random_fill(&mut nonce);
        let ct = xor_stream(&key, &nonce, &pt);
        let mac = domain_hash("XCR.COPILOT.BOOK_MAC.V1", &[&key, &BOOK_MAGIC, &nonce, &ct]).0;
        let mut out = Vec::with_capacity(8 + 16 + ct.len() + 16);
        out.extend_from_slice(&BOOK_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mac[..16]);
        out
    }

    /// Opens a sealed book. `None` if it isn't one, was changed, or `seed` is another wallet's.
    pub fn open(raw: &[u8], seed: &[u8; 32]) -> Option<Self> {
        if raw.len() < 40 || raw[..8] != BOOK_MAGIC {
            return None;
        }
        let key = book_key(seed);
        let nonce = &raw[8..24];
        let ct = &raw[24..raw.len() - 16];
        let tag = &raw[raw.len() - 16..];
        let mac = domain_hash("XCR.COPILOT.BOOK_MAC.V1", &[&key, &BOOK_MAGIC, nonce, ct]).0;
        if !ct_eq_slice(tag, &mac[..16]) {
            return None;
        }
        Self::decode(&String::from_utf8(xor_stream(&key, nonce, ct)).ok()?)
    }

    /// Reads the book at `path`. No file is an empty book (shield off). A file that is there
    /// but can't be opened with `seed` is an error, never "shield off": the caller must not
    /// send on the strength of settings it couldn't read.
    pub fn load(path: &Path, seed: &[u8; 32]) -> io::Result<Self> {
        match fs::read(path) {
            Ok(raw) => Self::open(&raw, seed).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the shield settings at {} can't be read with this wallet",
                        path.display()
                    ),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Seals and saves the book through a temp file.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("copilot-tmp");
        xcr_durable_fs::write_synced(&tmp, &self.seal(seed))?;
        xcr_durable_fs::rename_durably(&tmp, path)
    }
}

const BOOK_MAGIC: [u8; 8] = *b"XCRCOPL1";

fn book_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.COPILOT.BOOK_KEY.V1", &[seed]).0
}

fn xor_stream(key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks(32).enumerate() {
        let ks = domain_hash(
            "XCR.COPILOT.BOOK_STREAM.V1",
            &[key, nonce, &(i as u64).to_le_bytes()],
        )
        .0;
        out.extend(chunk.iter().zip(ks).map(|(b, k)| b ^ k));
    }
    out
}

/// Text as one tab-free, newline-free field: hex of its bytes, `=` for empty.
fn esc(s: &str) -> String {
    if s.is_empty() {
        "=".to_owned()
    } else {
        hex_encode(s.as_bytes())
    }
}

fn unesc(s: &str) -> Option<String> {
    if s == "=" {
        return Some(String::new());
    }
    String::from_utf8(hex_decode(s)?).ok()
}
