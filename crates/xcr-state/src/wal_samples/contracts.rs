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

//! Builders for the records of contracts, tokens, markets and the shielded pool.

use super::Maker;
use crate::records::*;
use crate::wal_record::{MAX_NULLIFIERS_PER_RECORD, MAX_PQ_NOTE_BYTES, WalRecord};

pub(super) fn htlc(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertHtlc {
        htlc: StoredHtlc {
            escrow_id: m.hash(),
            sender: m.addr(),
            recipient: m.addr(),
            amount: m.amt(),
            hashlock: m.hash(),
            expiry_unix: m.u64(),
            status: m.u8(),
            revealed_preimage: m.opt(Maker::arr),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn paychan(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertPayChan {
        channel: StoredPayChannel {
            channel_id: m.hash(),
            payer: m.addr(),
            payer_pubkey: m.pubkey(),
            payee: m.addr(),
            deposit: m.amt(),
            expiry_unix: m.u64(),
            closed: m.flag(),
            settled_amount: m.amt(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn settle_check(m: &mut Maker) -> WalRecord {
    WalRecord::SettleCheck {
        check_id: m.hash(),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
        auto_onboard_pocket: m.opt(Maker::onboard),
    }
}

pub(super) fn script_vault(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertScriptVault {
        vault: StoredScriptVault {
            vault_id: m.hash(),
            depositor: m.addr(),
            script_hash: m.hash(),
            amount: m.amt(),
            spent: m.flag(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn session_state(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertSessionState {
        tx_id: m.hash(),
        state: StoredSessionState {
            session_id: m.hash(),
            cumulative_spent: m.amt(),
            revoked: m.flag(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn token(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertToken {
        tx_id: m.hash(),
        asset: m.opt(|m| StoredToken {
            asset_id: m.hash(),
            issuer: m.addr(),
            ticker: m.text(1, 12),
            total_supply: m.u64(),
            decimals: m.u8(),
        }),
        balance_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn group_pledge(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertGroupPledge {
        tx_id: m.hash(),
        group_pledge: StoredGroupPledge {
            group_pledge_id: m.hash(),
            creator: m.addr(),
            beneficiary: m.addr(),
            title: m.text(1, 48),
            goal_amount: m.amt(),
            deadline_unix: m.u64(),
            status: m.u8(),
            pledges: m.pockets(m.few()),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn order_book(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertOrderBook {
        tx_id: m.hash(),
        order_updates: m.orders(m.many().max(1)),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn handle(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertHandle {
        tx_id: m.hash(),
        handle: StoredOnchainHandle {
            name: m.text(3, 24),
            owner: m.addr(),
            owner_pubkey: m.pubkey(),
            stealth_uri: m.text(0, xcr_crypto::STEALTH_URI_MAX_LEN),
            owner_since_epoch: m.u64(),
        },
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn release_handle(m: &mut Maker) -> WalRecord {
    WalRecord::ReleaseHandle {
        tx_id: m.hash(),
        name: m.text(3, 24),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn lane_or_bundle(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLaneOrBundle {
        tx_id: m.hash(),
        lane_update: m.opt(|m| (m.addr(), m.u64() as u32, m.u64())),
        order_updates: m.orders(m.many()),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn deed_or_endorsement(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertDeedOrEndorsement {
        tx_id: m.hash(),
        deed: m.opt(|m| StoredDeed {
            deed_id: m.hash(),
            issuer: m.addr(),
            owner: m.addr(),
            collection: m.text(1, 24),
            title: m.text(1, 48),
            content_hash: m.hash(),
        }),
        endorsement: m.opt(|m| StoredEndorsement {
            endorsement_id: m.hash(),
            endorser: m.addr(),
            subject: m.addr(),
            schema: m.text(1, 32),
            claim_commitment: m.hash(),
            expiry_unix: m.u64(),
            revoked: m.flag(),
        }),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn gov_or_shield(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertGovOrShield {
        tx_id: m.hash(),
        poll: m.opt(Maker::poll),
        delegate_update: m.opt(|m| (m.addr(), m.addr())),
        shield: m.opt(|m| StoredDepositFilter {
            owner: m.addr(),
            min_deposit: m.amt(),
            strict_allowlist_only: m.flag(),
            allowlist: m.addrs(m.many()),
        }),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn liquidity_pool(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLiquidityPool {
        tx_id: m.hash(),
        pool: m.opt(|m| StoredLiquidityPool {
            asset_id: m.hash(),
            reserve_xcr: m.amt(),
            reserve_asset: m.u64(),
            total_lp_shares: m.u64(),
        }),
        lp_updates: m.assets(m.many()),
        order_updates: m.orders(m.many()),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn price_or_free_transfer(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertPriceOrFreeTransfer {
        tx_id: m.hash(),
        oracle_report: m.opt(|m| (m.text(3, 20), m.addr(), m.u64(), m.u64())),
        free_slot: m.opt(|m| (m.addr(), m.u64(), m.u8())),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn held_gift_or_burn(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertHeldGiftOrBurn {
        tx_id: m.hash(),
        held_payment: m.opt(|m| StoredHeldPayment {
            claim_id: m.hash(),
            sender: m.addr(),
            recipient: m.addr(),
            amount: m.amt(),
            expiry_unix: m.u64(),
            closed: m.flag(),
        }),
        drop_entry: m.opt(|m| StoredDrop {
            drop_id: m.hash(),
            creator: m.addr(),
            each_amount: m.amt(),
            remaining_claims: m.u64() as u16,
            claim_key_root: m.hash(),
            expiry_unix: m.u64(),
            claimants: m.addrs(m.few()),
        }),
        auto_onboard_pocket: m.opt(Maker::onboard),
        asset_supply_update: m.opt(|m| (m.hash(), m.u64())),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        total_burned_delta: m.amt(),
    }
}

pub(super) fn restricted_key(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertRestrictedKey {
        tx_id: m.hash(),
        proxy_bind: m.opt(|m| (m.addr(), m.pubkey(), m.u8(), m.hash())),
        poll: m.opt(Maker::poll),
        order_updates: m.orders(m.many()),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn trade_key(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertTradeKey {
        tx_id: m.hash(),
        key: crate::trade_keys::StoredTradeKey {
            owner: m.addr(),
            proxy_pubkey: m.pubkey(),
            band: xcr_contracts::restricted_keys::TradeKeyBand {
                asset_id: m.hash(),
                min_sell_price_bits: m.u64(),
                max_buy_price_bits: m.u64(),
                max_units_per_order: m.opt(Maker::u64),
                max_units_per_day: m.u64(),
                max_fee_bits_per_order: m.u64(),
                max_fee_bits_per_day: m.u64(),
            },
            usage: xcr_contracts::restricted_keys::TradeKeyUsage {
                day: m.u64(),
                units: m.u64(),
                fee_bits: m.u64(),
            },
            bind_id: m.hash(),
        },
        order_updates: m.orders(m.many()),
        asset_updates: m.assets(m.many()),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn pq_pool(m: &mut Maker) -> WalRecord {
    let note_len = m.pick(0, 600, MAX_PQ_NOTE_BYTES);
    let frontier_len = m.pick(0, 200, 65_535);
    WalRecord::UpsertPqPool {
        tx_id: m.hash(),
        nullifiers: m.hashes(m.many()),
        notes: (0..m.pick(0, 2, 5))
            .map(|i| m.s.bytes(note_len.saturating_sub(i)))
            .collect(),
        roots: m.hashes(m.many()),
        frontier: m.s.bytes(frontier_len),
        new_pool_balance: m.amt(),
        pocket_updates: m.pockets(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn spent_nullifiers(m: &mut Maker) -> WalRecord {
    WalRecord::RecordSpentNullifiers {
        nullifiers: m.hashes(m.pick(0, 3, MAX_NULLIFIERS_PER_RECORD)),
    }
}

/// A milestone pledge. The largest is the largest there can be: four tranches and 500
/// backers who all vetoed, are all owed a refund and are all paid in the same record.
pub(super) fn milestone_pledge(m: &mut Maker) -> WalRecord {
    use xcr_contracts::milestone_pledges::{MAX_PLEDGE_BACKERS, MAX_TRANCHES, Tranche};
    let tranche_count = m.pick(0, 3, MAX_TRANCHES);
    let backers = m.pick(0, 3, MAX_PLEDGE_BACKERS);
    WalRecord::UpsertMilestonePledge {
        tx_id: m.hash(),
        pledge: crate::milestone_pledges::StoredMilestonePledge {
            group_pledge_id: m.hash(),
            creator: m.addr(),
            beneficiary: m.addr(),
            title: m.text(1, 48),
            goal_amount: m.amt(),
            deadline_unix: m.u64(),
            status: m.u8() % 5,
            tranches: (0..tranche_count)
                .map(|_| Tranche {
                    share_bps: m.u64() as u16,
                    unlock_unix: m.u64(),
                })
                .collect(),
            released_tranches: tranche_count as u8,
            pledges: m.pockets(backers),
            vetoes: m.addrs(backers),
            owed: m.pockets(backers),
            closed_unix: m.u64(),
        },
        pocket_updates: m.pockets(backers),
        fee_burned: m.amt(),
    }
}
