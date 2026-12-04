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

//! The wallet's encrypted record of offline money: what is set aside, sent, received and
//! waiting to be passed on.

use super::*;

/// The first entry of a record written before relayed payments kept their tries (read, never
/// written).
pub(super) const K_HEADER_V1: &str = "offline_book_v1";
/// The first entry of the record as it is written now. A version of the apps that only knows
/// [`K_HEADER_V1`] finds the record unreadable and so refuses to pay offline, rather than save
/// over what it can't read.
pub(super) const K_HEADER: &str = "offline_book_v2";
pub(super) const K_ALLOWANCE: &str = "offline_allowance";
pub(super) const K_SENT: &str = "offline_sent";
pub(super) const K_RECEIVED: &str = "offline_received";
pub(super) const K_OUTBOX: &str = "relay_outbox";
pub(super) const K_LIMIT: &str = "offline_limit";
pub(super) const K_FOUND: &str = "offline_found";
/// Payment lanes this wallet used for relayed payments it has since removed from its list, so
/// a new one never takes the same lane.
pub(super) const K_LANES: &str = "relay_lanes_used";
/// The rest of the previous entry's reference: the history file keeps at most 4,096 bytes per
/// field, and signed payments are longer.
pub(super) const K_MORE: &str = "offline_more";
pub(super) const CHUNK: usize = 4_000;

/// Records an entry whose reference may be longer than one field holds.
pub(super) fn record_long(
    log: &mut EncryptedActivityLog,
    kind: &str,
    amount: Amount,
    reference: &str,
    memo: String,
) {
    let mut chunks = reference
        .as_bytes()
        .chunks(CHUNK)
        .map(|c| String::from_utf8_lossy(c).into_owned());
    log.record_now(kind, amount, chunks.next().unwrap_or_default(), memo);
    for c in chunks {
        log.record_now(K_MORE, Amount::ZERO, c, "");
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SentRecord {
    pub(super) allowance_id: Hash32,
    pub(super) counter: u32,
    pub(super) slice_start: Amount,
    pub(super) amount: Amount,
    pub(super) recipient: Address,
    pub(super) made_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReceivedRecord {
    pub(super) payment: OfflinePayment,
    pub(super) status: String,
}

/// A signed payment waiting to reach the network: one this wallet signed for someone to pass
/// on, or someone else's code this phone was given to pass on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OutboxRecord {
    pub(super) code: String,
    pub(super) tx_id: Hash32,
    /// Who signed it. Read from the code, not stored.
    pub(super) from: Address,
    pub(super) to: Address,
    pub(super) amount: Amount,
    /// The payment lane (0 for an offline payment, which has none).
    pub(super) lane_id: u32,
    /// A payment made from an offline allowance (`xcroffline1_`), handed in rather than sent.
    /// Read from the code, not stored.
    pub(super) offline_payment: bool,
    /// When it was signed (this wallet's own) or kept (someone else's).
    pub(super) made_unix: u64,
    pub(super) via: String,
    /// `waiting`, `settled`, `held`, `cancelled`, `gaveup` or `refused:<reason>`.
    pub(super) status: String,
    /// Tries that couldn't reach the network since it was kept, or since it was last sent by
    /// hand.
    pub(super) tries: u32,
    /// Not sent again by itself before this time.
    pub(super) next_try_unix: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct OfflineBook {
    pub(super) allowances: Vec<OfflineAllowanceTerms>,
    pub(super) sent: Vec<SentRecord>,
    pub(super) received: Vec<ReceivedRecord>,
    pub(super) outbox: Vec<OutboxRecord>,
    pub(super) limit: Option<Amount>,
    /// Allowances the network says this wallet owns that it has no record of.
    pub(super) found: Vec<(Hash32, Amount, u64, u64)>,
    /// Lanes of this wallet's relayed payments removed from [`Self::outbox`].
    pub(super) used_lanes: Vec<u32>,
}

/// The encrypted record of one wallet's offline payments on one network.
pub fn offline_book_path(dir: &Path, wallet: &Address, network: &str) -> PathBuf {
    dir.join(format!("offline-{}-{network}.dat", wallet.short_hex()))
}

pub(super) enum BookLoad {
    Fresh,
    Loaded(OfflineBook),
    Unreadable,
}

impl OfflineBook {
    pub(super) fn load(path: &Path, seed: &[u8; 32]) -> BookLoad {
        match fs::metadata(path) {
            Err(_) => return BookLoad::Fresh,
            Ok(m) if m.len() == 0 => return BookLoad::Fresh,
            Ok(_) => {}
        }
        let log = EncryptedActivityLog::load(path, seed);
        let mut entries: Vec<xcr_sdk::history::ActivityEntry> = Vec::new();
        for e in log.entries() {
            match entries.last_mut() {
                Some(prev) if e.kind == K_MORE => prev.reference.push_str(&e.reference),
                _ => entries.push(e.clone()),
            }
        }
        let version = match entries.first().map(|e| e.kind.as_str()) {
            Some(K_HEADER_V1) => 1,
            Some(K_HEADER) => 2,
            _ => return BookLoad::Unreadable,
        };
        let mut b = Self::default();
        for e in &entries[1..] {
            match e.kind.as_str() {
                K_ALLOWANCE => {
                    let Some(t) = b64url_decode(&e.reference)
                        .and_then(|bytes| OfflineAllowanceTerms::decode_at(&bytes, &mut 0))
                    else {
                        return BookLoad::Unreadable;
                    };
                    b.allowances.push(t);
                }
                K_SENT => {
                    let Some(s) = parse_sent(&e.reference, e.amount) else {
                        return BookLoad::Unreadable;
                    };
                    b.sent.push(s);
                }
                K_RECEIVED => {
                    if let Some(payment) = OfflinePayment::from_text(&e.reference) {
                        b.received.push(ReceivedRecord {
                            payment,
                            status: e.memo.clone(),
                        });
                    }
                }
                K_OUTBOX => {
                    if let Some(o) = parse_outbox(&e.reference, &e.memo, e.amount, version)
                        && !b.outbox.iter().any(|x| x.tx_id == o.tx_id)
                    {
                        b.outbox.push(o);
                    }
                }
                K_LIMIT => b.limit = Some(e.amount),
                K_LANES => b
                    .used_lanes
                    .extend(e.reference.split(',').filter_map(|l| l.parse::<u32>().ok())),
                K_FOUND => {
                    let mut it = e.reference.split(':');
                    if let (Some(id), Some(p), Some(r)) = (it.next(), it.next(), it.next())
                        && let (Some(id), Ok(p), Ok(r)) =
                            (hex_decode_array::<32>(id), p.parse(), r.parse())
                    {
                        b.found.push((Hash32::from_bytes(id), e.amount, p, r));
                    }
                }
                _ => {}
            }
        }
        BookLoad::Loaded(b)
    }

    /// Writes the whole record to a temporary file and renames it over the old one.
    pub(super) fn save(&self, path: &Path, seed: &[u8; 32], now_unix: u64) -> io::Result<()> {
        let mut log = EncryptedActivityLog::default();
        log.record_now(K_HEADER, Amount::ZERO, "", "");
        for t in &self.allowances {
            let mut bytes = Vec::new();
            t.encode_into(&mut bytes);
            log.record_now(K_ALLOWANCE, t.amount, b64url_encode(&bytes), "");
        }
        for s in &self.sent {
            log.record_now(
                K_SENT,
                s.amount,
                format!(
                    "{}:{}:{}:{}:{}",
                    s.allowance_id.to_hex(),
                    s.counter,
                    s.slice_start.bits(),
                    hex_encode(s.recipient.as_bytes()),
                    s.made_unix
                ),
                "",
            );
        }
        for r in &self.received {
            record_long(
                &mut log,
                K_RECEIVED,
                r.payment.amount,
                &r.payment.to_text(),
                r.status.clone(),
            );
        }
        for o in &self.outbox {
            record_long(
                &mut log,
                K_OUTBOX,
                o.amount,
                &o.code,
                format!(
                    "{}|{}|{}|{}|{}|{}|{}",
                    hex_encode(o.to.as_bytes()),
                    o.lane_id,
                    o.made_unix,
                    o.tries,
                    o.next_try_unix,
                    o.via.replace('|', "/"),
                    o.status.replace('|', "/")
                ),
            );
        }
        if let Some(l) = self.limit {
            log.record_now(K_LIMIT, l, "", "");
        }
        if !self.used_lanes.is_empty() {
            let lanes: Vec<String> = self.used_lanes.iter().map(u32::to_string).collect();
            log.record_now(K_LANES, Amount::ZERO, lanes.join(","), "");
        }
        for (id, amount, pay_until, returns) in &self.found {
            log.record_now(
                K_FOUND,
                *amount,
                format!("{}:{pay_until}:{returns}", id.to_hex()),
                "",
            );
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        // A fresh random nonce for every save. The key stream depends only on the key and the
        // nonce, so two versions of the record saved with the same nonce (it is often saved more
        // than once within a second) would give away what changed.
        let r = xcr_crypto::os_random_32();
        let nonce = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]) ^ now_unix;
        // The log's own save is crash-safe: temporary file, fsync, rename, folder fsync.
        log.save(path, seed, nonce)
    }

    pub(super) fn sent_from(&self, id: &Hash32) -> impl Iterator<Item = &SentRecord> {
        self.sent.iter().filter(move |s| s.allowance_id == *id)
    }

    /// The next counter and slice start for an allowance.
    pub(super) fn position(&self, id: &Hash32) -> (u32, Amount) {
        let mut counter = 0u32;
        let mut end = Amount::ZERO;
        for s in self.sent_from(id) {
            counter = counter.max(s.counter);
            end = end.max(s.slice_start.saturating_add(s.amount));
        }
        (counter + 1, end)
    }
}

pub(super) fn parse_sent(reference: &str, amount: Amount) -> Option<SentRecord> {
    let mut it = reference.split(':');
    let allowance_id = Hash32::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let counter = it.next()?.parse().ok()?;
    let slice_start = Amount::from_bits(it.next()?.parse().ok()?);
    let recipient = Address::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let made_unix = it.next()?.parse().ok()?;
    Some(SentRecord {
        allowance_id,
        counter,
        slice_start,
        amount,
        recipient,
        made_unix,
    })
}

/// Reads one outbox entry: the code, and `to|lane|made|via|status` (version 1) or
/// `to|lane|made|tries|next_try|via|status` (version 2). A code that no longer checks out is
/// dropped.
pub(super) fn parse_outbox(
    code: &str,
    memo: &str,
    amount: Amount,
    version: u8,
) -> Option<OutboxRecord> {
    let mut it = memo.splitn(if version >= 2 { 7 } else { 5 }, '|');
    let to = Address::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let lane_id = it.next()?.parse().ok()?;
    let made_unix = it.next()?.parse().ok()?;
    let (tries, next_try_unix) = if version >= 2 {
        (it.next()?.parse().ok()?, it.next()?.parse().ok()?)
    } else {
        (0, 0)
    };
    let via = it.next()?.to_owned();
    let status = it.next()?.to_owned();
    let r = read_relay_code(code).ok()?;
    Some(OutboxRecord {
        code: code.to_owned(),
        tx_id: r.tx_id,
        from: r.from,
        to,
        amount,
        lane_id,
        offline_payment: matches!(r.request, NodeRpcRequest::ClaimOfflinePayment { .. }),
        made_unix,
        via,
        status,
        tries,
        next_try_unix,
    })
}
