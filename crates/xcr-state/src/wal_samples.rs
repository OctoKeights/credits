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

//! Hand-built samples of every write-ahead log record, for the pinned vectors and the codec
//! tests. Each kind of record is built at three sizes; records with several optional parts
//! are also built with each part on its own. Nothing here is random: a seed gives the same
//! record on every run.

use xcr_contracts::wire::{SampleMode, Sampler};
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_types::{Address, Amount, Hash32, PocketState};

use crate::records::*;
use crate::wal_record::WalRecord;

mod accounts;
mod contracts;
mod extra;

use accounts::*;
use contracts::*;
pub use extra::refused;

pub const MODES: [SampleMode; 3] = [
    SampleMode::Smallest,
    SampleMode::Typical,
    SampleMode::Largest,
];

/// A named record. `mode` is `smallest`, `typical`, `largest`, or `edge` for the extra cases.
pub struct Sample {
    pub name: String,
    pub mode: &'static str,
    pub record: WalRecord,
}

/// Builds field values for one sample.
pub struct Maker {
    s: Sampler,
    /// Which optional parts are present, one bit per call to [`Maker::opt`], in call order.
    present: u32,
    opt_calls: u32,
}

impl Maker {
    pub fn new(seed: u64, mode: SampleMode) -> Self {
        let present = if mode == SampleMode::Smallest {
            0
        } else {
            u32::MAX
        };
        Self {
            s: Sampler::new(seed, mode),
            present,
            opt_calls: 0,
        }
    }

    /// One of three sizes, by mode.
    fn pick(&self, smallest: usize, typical: usize, largest: usize) -> usize {
        match self.s.mode {
            SampleMode::Smallest => smallest,
            SampleMode::Typical => typical,
            SampleMode::Largest => largest,
        }
    }

    /// Length of a list whose count takes one byte below 255 items and five from there on.
    fn many(&self) -> usize {
        self.pick(0, 2, 300)
    }

    /// Length of a list with a two-byte count.
    fn few(&self) -> usize {
        self.pick(0, 3, 40)
    }

    fn opt<T>(&mut self, make: impl FnOnce(&mut Self) -> T) -> Option<T> {
        let on = self.present >> self.opt_calls & 1 == 1;
        self.opt_calls += 1;
        on.then(|| make(self))
    }

    fn u64(&mut self) -> u64 {
        self.s.next()
    }

    fn u8(&mut self) -> u8 {
        self.s.next() as u8
    }

    fn flag(&mut self) -> bool {
        self.s.next() & 1 == 1
    }

    fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.s.fill(&mut a);
        a
    }

    fn hash(&mut self) -> Hash32 {
        Hash32::from_bytes(self.arr())
    }

    fn addr(&mut self) -> Address {
        Address::from_bytes(self.arr())
    }

    fn amt(&mut self) -> Amount {
        Amount::from_bits(self.s.next())
    }

    fn text(&mut self, min: usize, max: usize) -> String {
        let len = self.pick(min, min.midpoint(max), max);
        self.s.text(len)
    }

    fn pubkey(&mut self) -> PublicKey {
        let scheme = loop {
            if let Some(scheme) = SignatureScheme::from_u8(self.u8() % 8) {
                break scheme;
            }
        };
        PublicKey {
            scheme,
            merkle_root: self.hash(),
        }
    }

    fn pocket_state(&mut self) -> PocketState {
        PocketState {
            balance: self.amt(),
            nonce: self.u64(),
            daily_spent: self.amt(),
            daily_limit: self.amt(),
            current_day: self.u64(),
            aux_commitment: Hash32::ZERO,
        }
    }

    fn onboard(&mut self) -> (Address, PublicKey, PocketState) {
        (self.addr(), self.pubkey(), self.pocket_state())
    }

    pub fn pockets(&mut self, n: usize) -> Vec<(Address, Amount)> {
        (0..n).map(|_| (self.addr(), self.amt())).collect()
    }

    pub fn assets(&mut self, n: usize) -> Vec<(Address, Hash32, u64)> {
        (0..n)
            .map(|_| (self.addr(), self.hash(), self.u64()))
            .collect()
    }

    /// Orders the decoder accepts: an open order has a price, and an open bid's cost fits.
    pub fn orders(&mut self, n: usize) -> Vec<StoredOrder> {
        (0..n)
            .map(|_| StoredOrder {
                order_id: self.hash(),
                seq_priority: self.u64(),
                maker: self.addr(),
                asset_id: self.hash(),
                is_sell_asset: self.flag(),
                remaining_units: self.u64() % 1_000_000,
                price_bits_per_unit: 1 + self.u64() % 1_000_000_000,
                escrowed_xcr: self.amt(),
                closed: self.flag(),
            })
            .collect()
    }

    pub fn hashes(&mut self, n: usize) -> Vec<Hash32> {
        (0..n).map(|_| self.hash()).collect()
    }

    pub fn addrs(&mut self, n: usize) -> Vec<Address> {
        (0..n).map(|_| self.addr()).collect()
    }

    fn poll(&mut self) -> StoredPoll {
        StoredPoll {
            poll_id: self.hash(),
            proposer: self.addr(),
            title: self.text(1, 48),
            param_key: self.text(1, 40),
            param_value: self.u64(),
            deadline_unix: self.u64(),
            votes: (0..self.few())
                .map(|_| (self.addr(), self.u8() % 3))
                .collect(),
        }
    }
}

type Build = fn(&mut Maker) -> WalRecord;

/// Every kind of record: its name, how to build it, and its optional parts in the order the
/// builder asks for them.
const KINDS: &[(&str, Build, &[&str])] = &[
    ("PublishKeyBundle", key_bundle, &[]),
    ("UpsertPocket", pocket, &[]),
    ("RecordFastFinality", fast_finality, &["nullifier"]),
    ("RecordEpochSettlement", epoch_settlement, &[]),
    ("UpsertVault", vault, &[]),
    ("ClaimStealthUtxo", claim_stealth, &[]),
    ("KeepStealthRemainder", keep_remainder, &[]),
    ("UpsertHtlc", htlc, &["preimage"]),
    ("UpsertPayChan", paychan, &[]),
    ("SettleCheck", settle_check, &["auto_onboard"]),
    ("UpsertScriptVault", script_vault, &[]),
    ("UpsertSessionState", session_state, &[]),
    ("UpsertToken", token, &["asset"]),
    ("UpsertGroupPledge", group_pledge, &[]),
    ("UpsertOrderBook", order_book, &[]),
    ("UpsertHandle", handle, &[]),
    ("UpsertLaneOrBundle", lane_or_bundle, &["lane"]),
    (
        "UpsertDeedOrEndorsement",
        deed_or_endorsement,
        &["deed", "endorsement"],
    ),
    (
        "UpsertGovOrShield",
        gov_or_shield,
        &["poll", "delegate", "shield"],
    ),
    ("UpsertLiquidityPool", liquidity_pool, &["pool"]),
    (
        "UpsertPriceOrFreeTransfer",
        price_or_free_transfer,
        &["oracle_report", "free_slot"],
    ),
    (
        "UpsertHeldGiftOrBurn",
        held_gift_or_burn,
        &["held_payment", "drop", "auto_onboard", "asset_supply"],
    ),
    (
        "UpsertRestrictedKey",
        restricted_key,
        &["proxy_bind", "poll"],
    ),
    ("UpsertPqPool", pq_pool, &[]),
    ("RecordSpentNullifiers", spent_nullifiers, &[]),
    (
        "UpsertOfflineAllowance",
        offline_allowance,
        &["auto_onboard"],
    ),
    ("UpsertGuardianKey", guardian_key, &[]),
    ("UpsertLimitedKeyLimits", limited_key_limits, &[]),
    ("LimitedKeySpendNote", limited_key_spend, &[]),
    ("UpsertCancellableSend", cancellable_send, &[]),
    (
        "UpsertLegacyState",
        legacy_state,
        &["claim_started", "finalized", "policy"],
    ),
    ("UpsertVaultState", vault_state, &["tx_id"]),
    ("Archive.Archive", archive_batch, &[]),
    ("Archive.Revive", archive_revive, &[]),
    ("Archive.Snapshot", archive_snapshot, &[]),
    ("UpsertTradeKey", trade_key, &[]),
    ("UpsertCopilot", copilot, &["current", "pending"]),
    ("UpsertMilestonePledge", milestone_pledge, &[]),
    ("OpenSeal", open_seal, &[]),
    ("ReleaseHandle", release_handle, &[]),
    ("UpsertEstateEscrow", estate_escrow, &[]),
    ("SetKeyRecord", key_record, &["tx_id", "escape_root"]),
    ("RecordSealCompute", seal_compute, &[]),
    ("RestoreReleaseHandover", restore_release_handover, &[]),
    ("SetPqPoolFastState", pool_fast_state, &[]),
    ("SetSignalTally", signal_tally, &[]),
];

/// Every sample: each kind at each size, each optional part alone, and the extra cases.
pub fn all() -> Vec<Sample> {
    let mut out = Vec::new();
    for (index, (name, build, parts)) in KINDS.iter().enumerate() {
        let seed = 1_000 * (index as u64 + 1);
        for (m, mode) in MODES.into_iter().enumerate() {
            out.push(Sample {
                name: (*name).to_owned(),
                mode: ["smallest", "typical", "largest"][m],
                record: build(&mut Maker::new(seed + m as u64, mode)),
            });
        }
        if parts.len() > 1 {
            for (bit, part) in parts.iter().enumerate() {
                let mut maker = Maker::new(seed + 10 + bit as u64, SampleMode::Typical);
                maker.present = 1 << bit;
                out.push(Sample {
                    name: format!("{name}.only_{part}"),
                    mode: "edge",
                    record: build(&mut maker),
                });
            }
        }
    }
    out.extend(extra::edge_cases());
    out
}
