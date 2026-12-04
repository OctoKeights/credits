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

//! **Trade-only restricted keys with their limits** (`xcr_contracts::restricted_keys`).
//!
//! A trade-only key may place orders for its owner only inside the band the owner bound it
//! with: one token, a lowest sell price, a highest buy price, and caps on units and fees for
//! one order and for one day. The ledger keeps the band and what the key has used of its daily
//! caps, so every node judges the key's next order against the same numbers.
//!
//! Every change is one WAL record (`UpsertTradeKey`, tag 49): the key with its band and its
//! usage after the change, and whatever the change moved (the fee, an order and its escrow).
//! Binding the key again replaces the band and starts the usage again. Revoking the key, or
//! binding it to another role, is an `UpsertRestrictedKey` record, which removes the band.

use xcr_codec::struct_codec;
use xcr_contracts::restricted_keys::{KEY_ROLE_TRADE_ONLY, TradeKeyBand, TradeKeyUsage};
use xcr_contracts::wire::{Addr, Hash, Opt, Pubkey, U64};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::records::StoredOrder;
use crate::state_leaves::restricted_key_leaf_hash;
use crate::{PersistentLedger, WalRecord};

/// A trade-only key as the ledger keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredTradeKey {
    /// The Pocket the key trades for.
    pub owner: Address,
    /// The key itself. Its address is the delegate the key is stored under.
    pub proxy_pubkey: PublicKey,
    /// The limits the owner signed.
    pub band: TradeKeyBand,
    /// What the key has used of its daily caps.
    pub usage: TradeKeyUsage,
    /// The id of the bind that put this band in force: the key's bind generation, which every
    /// order it signs commits to.
    pub bind_id: Hash32,
}

struct_codec! {
    /// A band as a log record stores it, field by field.
    pub(crate) Band for TradeKeyBand {
        asset_id: Hash, min_sell_price_bits: U64, max_buy_price_bits: U64,
        max_units_per_order: Opt(U64), max_units_per_day: U64, max_fee_bits_per_order: U64,
        max_fee_bits_per_day: U64,
    }
}

struct_codec! {
    pub(crate) Usage for TradeKeyUsage { day: U64, units: U64, fee_bits: U64 }
}

struct_codec! {
    pub(crate) TradeKey for StoredTradeKey {
        owner: Addr, proxy_pubkey: Pubkey, band: Band, usage: Usage, bind_id: Hash,
    }
}

/// A trade-only key's leaf in the state root: the band and the usage, so two nodes that
/// disagree on either disagree on the root.
pub(crate) fn leaf_hash(key: &StoredTradeKey) -> Hash32 {
    domain_hash(
        "XCR.STATE.TRADE_KEY.V2",
        &[
            key.owner.as_bytes(),
            &[key.proxy_pubkey.scheme as u8],
            key.proxy_pubkey.merkle_root.as_bytes(),
            &key.band.encode(),
            &key.usage.day.to_le_bytes(),
            &key.usage.units.to_le_bytes(),
            &key.usage.fee_bits.to_le_bytes(),
            key.bind_id.as_bytes(),
        ],
    )
}

impl PersistentLedger {
    /// The band and usage of the trade-only key `delegate` bound to `owner`, if it has one.
    pub fn trade_key(&self, owner: &Address, delegate: &Address) -> Option<&StoredTradeKey> {
        self.trade_keys.get(&(*owner, *delegate))
    }

    /// Records a trade-only key's band and usage, and the key itself as bound in that role.
    pub(crate) fn apply_trade_key_mem(&mut self, key: StoredTradeKey, update_acc: bool) {
        let owner = key.owner;
        let pk = key.proxy_pubkey;
        let delegate = pk.to_address();
        let bind_id = key.bind_id;
        let old_role = self
            .role_proxies
            .insert((owner, delegate), (pk, KEY_ROLE_TRADE_ONLY, bind_id));
        let new_leaf = update_acc.then(|| leaf_hash(&key));
        let old_key = self.trade_keys.insert((owner, delegate), key);
        if update_acc {
            let old_role_leaf =
                old_role
                    .filter(|&(_, role, _)| role > 0)
                    .map(|(old_pk, role, b)| {
                        restricted_key_leaf_hash(&owner, &delegate, &old_pk, role, &b)
                    });
            let new_role_leaf =
                restricted_key_leaf_hash(&owner, &delegate, &pk, KEY_ROLE_TRADE_ONLY, &bind_id);
            self.state_tree
                .replace(old_role_leaf.as_ref(), Some(new_role_leaf));
            let old_leaf = old_key.as_ref().map(leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Forgets the band of a key that was revoked or bound to another role.
    pub(crate) fn remove_trade_key_mem(
        &mut self,
        owner: &Address,
        delegate: &Address,
        update_acc: bool,
    ) {
        if let Some(old) = self.trade_keys.remove(&(*owner, *delegate))
            && update_acc
        {
            self.state_tree.remove(&leaf_hash(&old));
        }
    }

    /// Adds every trade-only key's band to a state tree being rebuilt.
    pub(crate) fn add_trade_key_leaves(&self, tree: &mut RadixMerkleSet) {
        for key in self.trade_keys.values() {
            tree.insert(leaf_hash(key));
        }
    }

    /// Snapshot records for every trade-only key, anchored to an already-spent id. They come
    /// after the plain restricted-key records, which would otherwise remove the bands.
    pub(crate) fn trade_key_snapshot(&self, anchor_tx: Hash32) -> Vec<WalRecord> {
        self.trade_keys
            .values()
            .map(|key| WalRecord::UpsertTradeKey {
                tx_id: anchor_tx,
                key: key.clone(),
                order_updates: Vec::<StoredOrder>::new(),
                asset_updates: Vec::new(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_types::{EpochId, PocketState};

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn temp_wal(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("xcr_tk_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.wal")
    }

    fn keypair(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [seed; 32])
    }

    fn funded_ledger(path: &std::path::Path) -> (PersistentLedger, Address) {
        let mut ledger = PersistentLedger::open(path).unwrap();
        ledger
            .append(WalRecord::RecordEpochSettlement {
                epoch: EpochId(1),
                minted_emission: xcr(200),
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            })
            .unwrap();
        let owner = keypair(1);
        ledger
            .append(WalRecord::UpsertPocket {
                address: owner.address(),
                public_key: owner.public_key(),
                state: PocketState::new(xcr(200), xcr(500)),
            })
            .unwrap();
        (ledger, owner.address())
    }

    fn key(owner: Address, units_used: u64) -> StoredTradeKey {
        StoredTradeKey {
            owner,
            proxy_pubkey: keypair(2).public_key(),
            band: TradeKeyBand {
                asset_id: Hash32::from_bytes([7; 32]),
                min_sell_price_bits: 900,
                max_buy_price_bits: 800,
                max_units_per_order: Some(10),
                max_units_per_day: 50,
                max_fee_bits_per_order: 2_000,
                max_fee_bits_per_day: 20_000,
            },
            usage: TradeKeyUsage {
                day: 19_000,
                units: units_used,
                fee_bits: 1_000 * units_used,
            },
            bind_id: Hash32::from_bytes([1; 32]),
        }
    }

    fn record(n: u8, key: StoredTradeKey) -> WalRecord {
        WalRecord::UpsertTradeKey {
            tx_id: Hash32::from_bytes([n; 32]),
            key,
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        }
    }

    #[test]
    fn record_round_trips_under_tag_49() {
        let rec = record(1, key(Address::from_bytes([3; 32]), 4));
        let mut out = Vec::new();
        let tag = rec.encode_payload_into(&mut out);
        assert_eq!(tag, 49);
        assert_eq!(out.len(), rec.payload_size_hint());
        assert_eq!(WalRecord::decode(tag, &out), Some(rec));
        assert!(crate::wal_codec::is_known_wal_tag(49));
    }

    /// The band and the usage are in the state root, and reopening the log (replay) and
    /// compaction give the same root.
    #[test]
    fn band_and_usage_are_in_the_state_root_and_survive_restart_and_compaction() {
        let path = temp_wal("restart");
        let (mut ledger, owner) = funded_ledger(&path);
        let delegate = keypair(2).address();
        let before = ledger.state_merkle_root();
        ledger.append(record(1, key(owner, 0))).unwrap();
        let bound = ledger.state_merkle_root();
        assert_ne!(before, bound);
        assert_eq!(
            ledger.role_proxies.get(&(owner, delegate)).map(|p| p.1),
            Some(KEY_ROLE_TRADE_ONLY)
        );
        // Usage alone moves the root.
        ledger.append(record(2, key(owner, 5))).unwrap();
        let used = ledger.state_merkle_root();
        assert_ne!(bound, used);
        assert_eq!(ledger.trade_key(&owner, &delegate).unwrap().usage.units, 5);
        drop(ledger);

        let mut reopened = PersistentLedger::open(&path).unwrap();
        assert_eq!(reopened.state_merkle_root(), used);
        assert_eq!(reopened.trade_key(&owner, &delegate), Some(&key(owner, 5)));
        reopened.compact_checkpoint().unwrap();
        assert_eq!(reopened.state_merkle_root(), used);
        drop(reopened);

        let compacted = PersistentLedger::open(&path).unwrap();
        assert_eq!(compacted.state_merkle_root(), used);
        assert_eq!(compacted.trade_key(&owner, &delegate), Some(&key(owner, 5)));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A revoke, and a bind to another role, both remove the band, on a live ledger and on
    /// replay alike.
    #[test]
    fn a_revoke_or_another_role_removes_the_band() {
        for (name, role) in [("revoke", 0u8), ("poll", 1u8)] {
            let path = temp_wal(name);
            let (mut ledger, owner) = funded_ledger(&path);
            let delegate = keypair(2).address();
            ledger.append(record(1, key(owner, 3))).unwrap();
            let rebind = WalRecord::UpsertRestrictedKey {
                tx_id: Hash32::from_bytes([9; 32]),
                proxy_bind: Some((
                    owner,
                    keypair(2).public_key(),
                    role,
                    Hash32::from_bytes([9; 32]),
                )),
                poll: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                pocket_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            };
            ledger.append(rebind).unwrap();
            assert_eq!(ledger.trade_key(&owner, &delegate), None);
            let root = ledger.state_merkle_root();
            drop(ledger);
            let reopened = PersistentLedger::open(&path).unwrap();
            assert_eq!(reopened.trade_key(&owner, &delegate), None);
            assert_eq!(reopened.state_merkle_root(), root);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }
}
