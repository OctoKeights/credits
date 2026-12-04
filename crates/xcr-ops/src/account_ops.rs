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

//! **Creating and crediting Pockets** as contract operations (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! Two requests change a Pocket from outside it: [`NodeRpcRequest::RegisterPocket`] creates
//! one ([`register`]), and [`NodeRpcRequest::ClaimStealthUtxo`] moves a stealth output into one,
//! creating it if need be ([`claim_stealth`]). Both are contract operations: a node holds them,
//! a seal lists them, and every node runs them at that seal in the seal's order. So every node
//! agrees which Pockets exist and what each holds at each seal. A Pocket's balance then
//! changes in two ways only: at a seal, and by the Pocket's own payments, which its owner signs
//! one after another.
//!
//! A registration is signed by the Pocket's own key over the address, the daily limit, the
//! starting grant and the network (`xcr_contracts::pocket_registration`). Nobody can open a
//! Pocket for someone else's key or choose its limit for them. A Pocket opened while being
//! credited (a stealth claim, a held payment, a drop, a cheque) is opened by its owner's own
//! signed claim and gets the protocol's [`DEFAULT_POCKET_DAILY_LIMIT`].
//!
//! Both take one input that is not in [`Ctx`], so the node calls them directly rather than
//! through [`crate::execute`]: a registration needs the network (for the starting grant), and
//! a claim at a seal needs how much of the output that seal reserved for it.

use xcr_consensus::NetworkProfile;
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::{domain_hash, verify_stealth_claim};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, ChainDomain, DEFAULT_POCKET_DAILY_LIMIT, MIN_BASE_FEE_BITS, PocketState};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Change, Ctx, Outcome, Reply, charge_split};

/// The most a new test-network account may start with, in whole XCR.
pub const MAX_TESTNET_STARTING_GRANT_XCR: u64 = 25;

/// The starting balance a node grants a newly registered account.
///
/// A registration asks for a starting balance, but that request comes from the
/// wallet and must never be trusted: an uncapped grant lets anyone create money.
/// Mainnet accounts always start empty and earn or receive every unit. Test
/// networks allow a small faucet grant, capped at
/// [`MAX_TESTNET_STARTING_GRANT_XCR`].
pub fn capped_starting_grant(network: NetworkProfile, requested: Amount) -> Amount {
    if network == NetworkProfile::Mainnet {
        Amount::ZERO
    } else {
        requested.min(Amount::from_credits(MAX_TESTNET_STARTING_GRANT_XCR).unwrap_or(Amount::ZERO))
    }
}

fn error(msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::Error(msg.to_owned()))
}

/// Runs a [`NodeRpcRequest::RegisterPocket`] on `network`: creates the Pocket of the signing
/// key if it does not exist, and answers with the Pocket as it then stands. Asking for a
/// Pocket that exists changes nothing. It is the one operation that makes money (a test
/// network's capped starting grant, none on Mainnet), and it charges no fee.
pub fn register(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    network: NetworkProfile,
) -> Outcome {
    let NodeRpcRequest::RegisterPocket {
        address,
        public_key,
        grant_from_miner,
        daily_limit,
        signature,
    } = req
    else {
        return error("not a Pocket registration");
    };
    let (address, public_key) = (*address, *public_key);
    if !xcr_contracts::pocket_registration::verify_pocket_registration(
        chain,
        &address,
        &public_key,
        *daily_limit,
        *grant_from_miner,
        signature,
    ) {
        return error(
            "a Pocket is opened only by its own key: the registration signature does not verify",
        );
    }
    // The registration signature above is checked statelessly (the key must hash to the
    // address). An address that has changed its key keeps refusing its first key here.
    if !may_act(state, &address, &public_key) {
        return error("address/pubkey mismatch");
    }
    if ctx.hybrid_accounts_only && !public_key.scheme.is_quantum_safe_account() {
        // D1: every mainnet account is quantum-safe from genesis.
        return error(
            "mainnet accounts must use hybrid Schnorr + ML-DSA-65 or hybrid multisig keys",
        );
    }
    if let Some(held) = state.pockets.get(&address) {
        return Outcome::Answer(NodeRpcResponse::PocketInfo {
            found: true,
            balance: held.state.balance,
            nonce: held.state.nonce,
            daily_limit: held.state.daily_limit,
        });
    }
    // An address with an archived pocket isn't new: it gets no second starting grant, and
    // the ledger starts it at its archived nonce floor.
    let grant = if state.is_archived(&address) {
        Amount::ZERO
    } else {
        capped_starting_grant(network, *grant_from_miner)
    };
    let pocket = PocketState::new(grant, *daily_limit);
    let nonce = match state.archived_stubs.get(&address) {
        Some(stub) if pocket.nonce < stub.nonce_floor => stub.nonce_floor,
        _ => pocket.nonce,
    };
    let reply = Reply::PocketInfo {
        balance: pocket.balance,
        nonce,
        daily_limit: pocket.daily_limit,
    };
    Outcome::Write(Change {
        records: vec![WalRecord::UpsertPocket {
            address,
            public_key,
            state: pocket,
        }],
        fees: Vec::new(),
        reply,
    })
}

fn claim_refused(state: &LedgerState, msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::StealthClaimReceipt {
        accepted: false,
        claimed_amount: Amount::ZERO,
        fee_burned: Amount::ZERO,
        new_pocket_balance: Amount::ZERO,
        new_state_root: state.state_merkle_root(),
        message: format!("rejected: {msg}"),
    })
}

/// Runs a [`NodeRpcRequest::ClaimStealthUtxo`]: moves the stealth output into the claimant's
/// Pocket, less the base fee, if the claim proves ownership of the output.
///
/// `take` is how much of the output to claim: `None` for all this ledger holds (used only to
/// check a claim before it is sent on), and at a seal the amount the seal reserved. An instant
/// payment into the output may have reached this node and not another, so the two hold
/// different amounts when the seal runs; claiming exactly the reserved amount, and leaving
/// the rest in the output for a later claim ([`WalRecord::KeepStealthRemainder`]), gives the
/// same result on both. A claim that writes no remainder record empties the output, and the
/// node then forgets the output's announcement.
pub fn claim_stealth(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
    take: Option<Amount>,
) -> Outcome {
    let NodeRpcRequest::ClaimStealthUtxo {
        one_time_address,
        claimant_pocket,
        claimant_pubkey,
        spend_pub,
        kdf,
        claim_signature,
    } = req
    else {
        return error("not a stealth claim");
    };
    let (one_time_address, claimant_pocket) = (*one_time_address, *claimant_pocket);
    if !may_act(state, &claimant_pocket, claimant_pubkey) {
        return claim_refused(state, "claimant pubkey does not match pocket address");
    }
    if ctx.hybrid_accounts_only && !claimant_pubkey.scheme.is_quantum_safe_account() {
        return claim_refused(
            state,
            "mainnet claimant Pocket must use a quantum-safe hybrid key",
        );
    }
    let base_nullifier = domain_hash("XCR.STEALTH.CLAIM_NULL.V1", &[one_time_address.as_bytes()]);
    let utxo_opt = state
        .stealth_utxos
        .get(&one_time_address)
        .copied()
        .filter(|a| !a.is_zero());
    if utxo_opt.is_none() && state.spent_nullifiers.contains(&base_nullifier) {
        return claim_refused(state, "stealth output already claimed");
    }
    if !verify_stealth_claim(
        chain,
        &one_time_address,
        &claimant_pocket,
        spend_pub,
        kdf,
        claim_signature,
    ) {
        return claim_refused(state, "invalid hybrid stealth ownership proof");
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let Some(held) = utxo_opt else {
        return claim_refused(state, "unspent stealth output not found");
    };
    let utxo_amt = match take {
        None => held,
        Some(reserved) if !reserved.is_zero() && reserved <= held => reserved,
        Some(_) => {
            return claim_refused(
                state,
                "the seal reserved nothing of this stealth output for this claim; \
                 send the claim again",
            );
        }
    };
    let remainder = held.checked_sub(utxo_amt).unwrap_or(Amount::ZERO);
    let Some(net_credit) = utxo_amt.checked_sub(fee).filter(|a| !a.is_zero()) else {
        return claim_refused(state, "stealth output smaller than base fee");
    };
    let mut wave = 0u64;
    let (claim_nullifier, tx_id) = loop {
        let nf = if wave == 0 {
            base_nullifier
        } else {
            domain_hash(
                "XCR.STEALTH.CLAIM_NULL.V2",
                &[one_time_address.as_bytes(), &wave.to_le_bytes()],
            )
        };
        if !state.spent_nullifiers.contains(&nf) {
            let tid = if wave == 0 {
                domain_hash(
                    "XCR.STEALTH.CLAIM_TX.V1",
                    &[one_time_address.as_bytes(), claimant_pocket.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.STEALTH.CLAIM_TX.V2",
                    &[
                        one_time_address.as_bytes(),
                        claimant_pocket.as_bytes(),
                        &wave.to_le_bytes(),
                    ],
                )
            };
            break (nf, tid);
        }
        wave += 1;
        if wave > 1024 {
            return claim_refused(state, "stealth output already claimed");
        }
    };
    let mut records = Vec::with_capacity(3);
    let mut next_state = match state.pockets.get(&claimant_pocket) {
        Some(held) => held.state.clone(),
        None => {
            let st = PocketState::new(Amount::ZERO, DEFAULT_POCKET_DAILY_LIMIT);
            records.push(WalRecord::UpsertPocket {
                address: claimant_pocket,
                public_key: *claimant_pubkey,
                state: st.clone(),
            });
            st
        }
    };
    let _ = next_state.credit(net_credit);
    let fs = charge_split(ctx.supply_floor_bps, fee);
    records.push(WalRecord::ClaimStealthUtxo {
        tx_id,
        one_time_address,
        claimant_pocket,
        new_pocket_balance: next_state.balance,
        fee_burned: fs.burned,
        claim_nullifier,
    });
    if !remainder.is_zero() {
        // The claim record empties the output; what the seal did not reserve goes back.
        records.push(WalRecord::KeepStealthRemainder {
            one_time_address,
            amount: remainder,
        });
    }
    Outcome::Write(Change {
        records,
        fees: vec![fs],
        reply: Reply::StealthClaim {
            claimed_amount: net_credit,
            fee_burned: fs.burned,
            new_pocket_balance: next_state.balance,
        },
    })
}
