//! Every ledger operation, on fixed keys and an in-memory ledger, before a release is signed.
//!
//! Each module's apply or validate function is called once with a request that must be
//! accepted and once with one that must be refused: an empty signature, a zero amount, a
//! malformed certificate, or a window that has not opened. No socket, file, or random source
//! is used. Pool transactions are not proved.

use std::collections::BTreeMap;

use xcr_consensus::{KeyRotationRules, NetworkProfile, RuleSchedule};
use xcr_contracts::cancel_copilot::{CopilotChange, sign_copilot_register};
use xcr_contracts::cancellable_sends::sign_cancellable_send;
use xcr_contracts::checks::{DigitalCheck, sign_check_cash};
use xcr_contracts::credscript::{CredOp, CredScript, encode_witness_stack, sign_script_vault_lock};
use xcr_contracts::deeds_and_endorsements::sign_deed_issue;
use xcr_contracts::free_transfers::sign_free_transfer;
use xcr_contracts::group_pledges::sign_group_pledge_create;
use xcr_contracts::guardian_keys::sign_guardian_registration;
use xcr_contracts::held_payments_and_drops::{
    sign_burn_receipt_with_fee, sign_drop_create, sign_held_payment_create,
};
use xcr_contracts::htlc_offers::{generate_htlc_secret, sign_htlc_lock};
use xcr_contracts::key_rotation::{
    escape_keypair, sign_escape_root_register, sign_key_rotation,
};
use xcr_contracts::keys::pocket_keypair;
use xcr_contracts::lanes_and_bundles::{BundleOp, sign_bundle, sign_parallel_lane_pay};
use xcr_contracts::legacy_and_vault::{
    build_direct_legacy_allocation, heartbeat_ping_digest, legacy_set_policy_digest,
    sign_vault_or_legacy_owner, vault_deposit_digest, vault_emergency_cancel_digest,
    vault_queue_withdrawal_digest,
};
use xcr_contracts::limited_keys::LimitedKeyGrant;
use xcr_contracts::liquidity_pools::{sign_best_price_swap, sign_pool_liquidity};
use xcr_contracts::metered_checks::{MeteredCheck, sign_metered_cancel};
use xcr_contracts::milestone_pledges::{
    Tranche, UNLOCKS_WHEN_FUNDED, sign_milestone_pledge_create,
};
use xcr_contracts::offline_allowance::sign_allowance_open;
use xcr_contracts::onchain_names::sign_handle_register;
use xcr_contracts::order_book::{LimitOrder, sign_converting_payment, sign_token_fee_transfer};
use xcr_contracts::paychan::sign_paychan_open;
use xcr_contracts::pocket_registration::sign_pocket_registration;
use xcr_contracts::polls_and_deposit_filter::{sign_deposit_filter, sign_poll_create};
use xcr_contracts::price_feeds::{sign_local_currency_payment, sign_price_report};
use xcr_contracts::restricted_keys::{TradeKeyBand, sign_trade_key_bind};
use xcr_contracts::tokens::{TokenIssue, sign_token_send};
use xcr_crypto::stealth::{StealthKeypair, one_time_address_for};
use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{
    Address, Amount, ChainDomain, EpochId, Hash32, LegacySplitPolicy, PocketState,
};
use xcr_wire::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire::rpc_family_guardian::GuardianRegistrationWire;
use xcr_wire::rpc_key_rotation::{EscapeKeyRegistrationWire, KeyRotationWire};
use xcr_wire::rpc_vault_and_legacy::{
    HeartbeatPingWire, LegacySetPolicyWire, VaultCancelWire, VaultDepositWire, VaultQueueWire,
};

use crate::staged_ledger::StagedLedger;
use crate::{
    Ctx, Outcome, Reply, account_ops, best_price_swap, burns, cancel_copilot, cancellable_sends,
    charge_split, checks, deeds_and_endorsements, deposit_filter, drops, execute, free_transfers,
    group_pledges, guardian_and_family, handles, held_payments, htlc, key_rotation,
    lanes_and_bundles, legacy_policy, limited_keys, liquidity_pools, metered_checks,
    milestone_pledges, offline_allowance, opened_marker, orders, paychan, polls, pq_pool, prices,
    reject, restricted_keys, script_vaults, summary, token_payments, tokens, unchanged, vault,
};

const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB2; 32];
const CAROL: [u8; 32] = [0xC3; 32];
const SALT: [u8; 16] = [0x57; 16];
const NOW: u64 = 1_800_000_000;
const FUND: u64 = 50_000_000;

struct World {
    chain: ChainDomain,
    ctx: Ctx,
    state: LedgerState,
    alice: Address,
    alice_pk: PublicKey,
    bob: Address,
    bob_pk: PublicKey,
    carol_pk: PublicKey,
    fee: Amount,
    asset: Hash32,
}

fn one() -> Amount {
    Amount::from_bits(1_000_000)
}

fn chip() -> Amount {
    Amount::from_bits(10_000)
}

fn owner_sig(digest: &Hash32) -> Vec<u8> {
    let mut kp = pocket_keypair(&ALICE);
    sign_vault_or_legacy_owner(&mut kp, digest)
}

fn pocket(address: Address, public_key: PublicKey) -> WalRecord {
    WalRecord::UpsertPocket {
        address,
        public_key,
        state: PocketState::new(Amount::from_bits(FUND), Amount::from_bits(FUND)),
    }
}

impl World {
    fn new() -> Self {
        let alice_kp = pocket_keypair(&ALICE);
        let bob_kp = pocket_keypair(&BOB);
        let carol_kp = pocket_keypair(&CAROL);
        let alice = alice_kp.address();
        let alice_pk = alice_kp.public_key();
        let bob = bob_kp.address();
        let bob_pk = bob_kp.public_key();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), NOW);
        let mut state = LedgerState::new();
        state.apply_in_memory(pocket(alice, alice_pk.clone()), true);
        state.apply_in_memory(pocket(bob, bob_pk.clone()), true);
        Self {
            chain: NetworkProfile::LocalDevnet.chain_domain(),
            fee: ctx.min_fee,
            ctx,
            state,
            alice,
            alice_pk,
            bob,
            bob_pk,
            carol_pk: carol_kp.public_key(),
            asset: Hash32::ZERO,
        }
    }

    fn funded(&self) -> LedgerState {
        let mut state = LedgerState::new();
        state.apply_in_memory(pocket(self.alice, self.alice_pk.clone()), true);
        state.apply_in_memory(pocket(self.bob, self.bob_pk.clone()), true);
        state
    }
}

fn accepted(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Write(_) => true,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => true,
        Outcome::Answer(NodeRpcResponse::PocketInfo { found: true, .. }) => true,
        Outcome::Answer(NodeRpcResponse::StealthClaimReceipt { accepted: true, .. }) => true,
        _ => false,
    }
}

fn refused(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Write(_) => false,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted: false, .. }) => true,
        Outcome::Answer(NodeRpcResponse::Error(_)) => true,
        Outcome::Answer(NodeRpcResponse::PocketInfo { found: false, .. }) => true,
        Outcome::Answer(NodeRpcResponse::StealthClaimReceipt { accepted: false, .. }) => true,
        _ => false,
    }
}

fn brief(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Write(change) => match &change.reply {
            Reply::Receipt { message, .. } => format!("write {message}"),
            Reply::PocketInfo { balance, .. } => format!("write pocket {}", balance.bits()),
            Reply::StealthClaim { claimed_amount, .. } => {
                format!("write claim {}", claimed_amount.bits())
            }
        },
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, message, .. }) => {
            format!("receipt {accepted} {message}")
        }
        Outcome::Answer(NodeRpcResponse::Error(message)) => format!("error {message}"),
        Outcome::Answer(NodeRpcResponse::PocketInfo { found, .. }) => format!("pocket {found}"),
        Outcome::Answer(NodeRpcResponse::StealthClaimReceipt { accepted, .. }) => {
            format!("claim {accepted}")
        }
        Outcome::Answer(other) => format!("answer {other:?}"),
    }
}

fn check(module: &str, decision: &str, outcome: &Outcome, accept: bool) -> Result<(), String> {
    let good = if accept { accepted(outcome) } else { refused(outcome) };
    if good {
        Ok(())
    } else {
        Err(format!("ops.{module} {decision} {}", brief(outcome)))
    }
}

fn keep(state: &mut LedgerState, outcome: Outcome) {
    if let Outcome::Write(change) = outcome {
        for record in change.records {
            state.apply_in_memory(record, true);
        }
    }
}

fn miss(module: &str, decision: &str, err: impl std::fmt::Display) -> String {
    format!("ops.{module} {decision} {err}")
}

/// The operations pre-sign report. `Err` names the module and the decision that came out wrong.
pub fn release_probe() -> Result<Vec<String>, String> {
    let mut w = World::new();
    let mut got = BTreeMap::new();
    got.insert("root", root(&w)?);
    got.insert("account_ops", account(&w)?);
    got.insert("staged_ledger", staged(&w)?);
    got.insert("summary", supply(&w)?);
    got.insert("pq_pool", pool_tx(&w)?);
    got.insert("tokens", token_ops(&mut w)?);
    got.insert("orders", order_ops(&mut w)?);
    got.insert("liquidity_pools", pool_ops(&mut w)?);
    got.insert("best_price_swap", swap_ops(&mut w)?);
    got.insert("token_payments", pay_ops(&mut w)?);
    got.insert("prices", price_ops(&mut w)?);
    got.insert("burns", burn_ops(&mut w)?);
    got.insert("cancel_copilot", copilot_ops(&mut w)?);
    got.insert("cancellable_sends", cancel_send_ops(&mut w)?);
    got.insert("checks", check_ops(&mut w)?);
    got.insert("deeds_and_endorsements", deed_ops(&mut w)?);
    got.insert("deposit_filter", filter_ops(&mut w)?);
    got.insert("drops", drop_ops(&mut w)?);
    got.insert("free_transfers", free_ops(&mut w)?);
    got.insert("group_pledges", pledge_ops(&mut w)?);
    got.insert("guardian_and_family", guardian_ops(&mut w)?);
    got.insert("handles", handle_ops(&mut w)?);
    got.insert("held_payments", held_ops(&mut w)?);
    got.insert("htlc", htlc_ops(&mut w)?);
    got.insert("lanes_and_bundles", lane_ops(&mut w)?);
    got.insert("legacy_policy", legacy_ops(&mut w)?);
    got.insert("limited_keys", limited_ops(&mut w)?);
    got.insert("metered_checks", meter_ops(&mut w)?);
    got.insert("milestone_pledges", milestone_ops(&mut w)?);
    got.insert("offline_allowance", offline_ops(&mut w)?);
    got.insert("paychan", paychan_ops(&mut w)?);
    got.insert("polls", poll_ops(&mut w)?);
    got.insert("restricted_keys", trade_ops(&mut w)?);
    got.insert("script_vaults", script_ops(&mut w)?);
    got.insert("vault", vault_ops(&mut w)?);
    got.insert("key_rotation", rotate_ops(&w)?);

    let order = [
        "account_ops",
        "best_price_swap",
        "burns",
        "cancel_copilot",
        "cancellable_sends",
        "checks",
        "deeds_and_endorsements",
        "deposit_filter",
        "drops",
        "free_transfers",
        "group_pledges",
        "guardian_and_family",
        "handles",
        "held_payments",
        "htlc",
        "key_rotation",
        "lanes_and_bundles",
        "legacy_policy",
        "limited_keys",
        "liquidity_pools",
        "metered_checks",
        "milestone_pledges",
        "offline_allowance",
        "orders",
        "paychan",
        "polls",
        "pq_pool",
        "prices",
        "restricted_keys",
        "script_vaults",
        "staged_ledger",
        "summary",
        "token_payments",
        "tokens",
        "vault",
        "root",
    ];
    let mut lines = vec!["component xcr-ops modules=36 accept=1 refuse=1".to_owned()];
    for name in order {
        lines.push(got.remove(name).ok_or_else(|| format!("ops.{name} missing"))?);
    }
    Ok(lines)
}

fn root(w: &World) -> Result<String, String> {
    let m = "root";
    let none = execute(
        &w.chain,
        &NodeRpcRequest::GetPocket { address: w.alice },
        &w.state,
        &w.ctx,
    );
    if none.is_some() {
        return Err(format!("ops.{m} execute_none"));
    }
    let some = execute(
        &w.chain,
        &NodeRpcRequest::LockHtlc {
            escrow_id: Hash32::ZERO,
            sender: w.alice,
            sender_pubkey: w.alice_pk.clone(),
            recipient: w.bob,
            amount: Amount::ZERO,
            fee: Amount::ZERO,
            hashlock: Hash32::ZERO,
            expiry_unix: 0,
            salt: SALT,
            sig65: Vec::new(),
        },
        &w.state,
        &w.ctx,
    );
    let Some(refused_lock) = some else {
        return Err(format!("ops.{m} execute_some"));
    };
    check(m, "execute_lock", &refused_lock, false)?;
    let burned = charge_split(0, w.fee);
    let deferred = charge_split(5_000, w.fee);
    if w.fee.is_zero() || deferred.burned.bits() != 0 || burned.unburned().bits() == w.fee.bits() {
        return Err(format!(
            "ops.{m} charge_split burned={} deferred={}",
            burned.burned.bits(),
            deferred.unburned().bits()
        ));
    }
    let a = opened_marker(&Hash32([1; 32]));
    let b = opened_marker(&Hash32([2; 32]));
    if a == b {
        return Err(format!("ops.{m} opened_marker"));
    }
    check(m, "reject", &reject(&w.state, Hash32::ZERO, "probe"), false)?;
    check(
        m,
        "unchanged",
        &unchanged(&w.state, Hash32::ZERO, Amount::ZERO, "probe"),
        true,
    )?;
    Ok(format!(
        "ops.{m} execute=none+malformed_lock charge_split=burn_now+deferred opened_marker=distinct reject=refused unchanged=accepted"
    ))
}

fn account(w: &World) -> Result<String, String> {
    let m = "account_ops";
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    let ctx = Ctx::new(schedule.rules_at(EpochId(0)), NOW);
    let limit = Amount::from_bits(40_000_000);
    let grant = one();
    let bare = LedgerState::new();
    let (address, public_key, _) = sign_pocket_registration(&chain, &ALICE, limit, grant);
    let refused = NodeRpcRequest::RegisterPocket {
        address,
        public_key: public_key.clone(),
        grant_from_miner: grant,
        daily_limit: limit,
        signature: Vec::new(),
    };
    check(
        m,
        "register_refuse",
        &account_ops::register(&chain, &refused, &bare, &ctx, NetworkProfile::TestnetBeta),
        false,
    )?;
    let (address, public_key, signature) = sign_pocket_registration(&chain, &ALICE, limit, grant);
    let accepted_req = NodeRpcRequest::RegisterPocket {
        address,
        public_key,
        grant_from_miner: grant,
        daily_limit: limit,
        signature,
    };
    check(
        m,
        "register_accept",
        &account_ops::register(
            &chain,
            &accepted_req,
            &bare,
            &ctx,
            NetworkProfile::TestnetBeta,
        ),
        true,
    )?;

    let stealth = StealthKeypair::from_seed(&[0x5E; 32]);
    let spend_pub = stealth.meta_address().spend_pub;
    let kdf = [0x07; 32];
    let one_time = one_time_address_for(&spend_pub, &kdf);
    let mut stealth_state = LedgerState::new();
    stealth_state.add_stealth_utxo_mem(one_time, Amount::from_bits(2_000_000), true);
    let claimant = pocket_keypair(&BOB);
    let claimant_pocket = claimant.address();
    let claim = NodeRpcRequest::ClaimStealthUtxo {
        one_time_address: one_time,
        claimant_pocket,
        claimant_pubkey: claimant.public_key(),
        spend_pub,
        kdf,
        claim_signature: stealth.sign_claim(&chain, &one_time, &claimant_pocket),
    };
    check(
        m,
        "claim_refuse",
        &account_ops::claim_stealth(&chain, &claim, &stealth_state, &ctx, Some(Amount::ZERO)),
        false,
    )?;
    check(
        m,
        "claim_accept",
        &account_ops::claim_stealth(&chain, &claim, &stealth_state, &ctx, Some(one())),
        true,
    )?;
    let _ = w;
    Ok(format!(
        "ops.{m} register=accept+empty_sig_refuse claim_stealth=reserved+zero_reserved_refuse"
    ))
}

fn staged(w: &World) -> Result<String, String> {
    let m = "staged_ledger";
    let missing = Address::from_bytes([0x11; 32]);
    let mut stage = StagedLedger::new(&w.state);
    if stage.debit_xcr(&missing, chip()).is_ok() {
        return Err(format!("ops.{m} debit_missing"));
    }
    stage.debit_xcr(&w.alice, chip()).map_err(|e| miss(m, "debit", e))?;
    if stage.credit_xcr(&missing, chip()).is_ok() {
        return Err(format!("ops.{m} credit_missing"));
    }
    stage.credit_xcr(&w.bob, chip()).map_err(|e| miss(m, "credit", e))?;
    if stage.credit_xcr(&w.bob, Amount::from_bits(u64::MAX)).is_ok() {
        return Err(format!("ops.{m} credit_overflow"));
    }
    Ok(format!(
        "ops.{m} debit=missing_refuse+funded_accept credit=missing_refuse+funded_accept+overflow_refuse"
    ))
}

fn supply(w: &World) -> Result<String, String> {
    let outcome = summary::supply_and_contracts(&w.state);
    if !matches!(outcome, Outcome::Answer(NodeRpcResponse::SupplyAndContractsSummary { .. })) {
        return Err(format!("ops.summary {}", brief(&outcome)));
    }
    Ok("ops.summary supply_and_contracts=accept refuse=none_read_only".to_owned())
}

fn pool_tx(w: &World) -> Result<String, String> {
    let m = "pq_pool";
    let tx = pq_pool::transact(&w.chain, &[], &w.state, &w.ctx)
        .map_err(|_| format!("ops.{m} transact"))?;
    check(m, "transact_malformed", &tx.outcome, false)?;
    pq_pool::frontier(&w.state).map_err(|_| format!("ops.{m} frontier_empty"))?;
    let mut corrupt = LedgerState::new();
    corrupt.pq_pool_frontier = vec![1, 2, 3];
    if pq_pool::frontier(&corrupt).is_ok() {
        return Err(format!("ops.{m} frontier_corrupt"));
    }
    pq_pool::notes(0, &w.state).map_err(|_| format!("ops.{m} notes"))?;
    let listed = pq_pool::nullifier_status(&[], &w.state);
    if !matches!(listed, Outcome::Answer(_)) {
        return Err(format!("ops.{m} nullifier {}", brief(&listed)));
    }
    Ok(format!(
        "ops.{m} transact=malformed_bytes_refuse frontier=empty_accept+corrupt_refuse notes=accept nullifier_status=accept live_proof=not_built"
    ))
}

fn token_ops(w: &mut World) -> Result<String, String> {
    let m = "tokens";
    let zero = NodeRpcRequest::IssueToken {
        asset_id: Hash32::ZERO,
        issuer: w.alice,
        issuer_pubkey: w.alice_pk.clone(),
        ticker: "NO".to_owned(),
        total_supply: 0,
        decimals: 0,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "issue_refuse", &tokens::issue(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let issued = TokenIssue::sign_new(&w.chain, &ALICE, "TOK", 1_000, 2, w.fee, SALT)
        .map_err(|e| miss(m, "issue_sign", e))?;
    let req = NodeRpcRequest::IssueToken {
        asset_id: issued.asset_id,
        issuer: issued.issuer,
        issuer_pubkey: issued.issuer_pubkey,
        ticker: issued.ticker,
        total_supply: issued.total_supply,
        decimals: issued.decimals,
        fee: issued.fee,
        salt: issued.salt,
        sig65: issued.sig65,
    };
    let out = tokens::issue(&w.chain, &req, &w.state, &w.ctx);
    check(m, "issue_accept", &out, true)?;
    keep(&mut w.state, out);
    w.asset = issued.asset_id;

    let send_zero = NodeRpcRequest::SendToken {
        xfer_id: Hash32::ZERO,
        asset_id: w.asset,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        units: 0,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "send_refuse", &tokens::send(&w.chain, &send_zero, &w.state, &w.ctx), false)?;
    let (sender, sender_pubkey, xfer_id, sig65) =
        sign_token_send(&w.chain, &ALICE, &w.asset, &w.bob, 10, w.fee, SALT);
    let send = NodeRpcRequest::SendToken {
        xfer_id,
        asset_id: w.asset,
        sender,
        sender_pubkey,
        recipient: w.bob,
        units: 10,
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = tokens::send(&w.chain, &send, &w.state, &w.ctx);
    check(m, "send_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} issue=accept+zero_supply_refuse send=accept+zero_units_refuse"))
}

fn order_ops(w: &mut World) -> Result<String, String> {
    let m = "orders";
    let zero = NodeRpcRequest::PlaceOrder {
        order_id: Hash32::ZERO,
        maker: w.alice,
        maker_pubkey: w.alice_pk.clone(),
        asset_id: w.asset,
        is_sell_asset: false,
        asset_units: 0,
        price_bits_per_unit: 0,
        immediate_or_cancel: false,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "place_refuse", &orders::place(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let order = LimitOrder::sign_new(
        &w.chain, &ALICE, w.asset, false, 20, 10_000, false, w.fee, SALT,
    )
    .map_err(|e| miss(m, "place_sign", e))?;
    let req = NodeRpcRequest::PlaceOrder {
        order_id: order.order_id,
        maker: order.maker,
        maker_pubkey: order.maker_pubkey,
        asset_id: order.asset_id,
        is_sell_asset: order.is_sell_asset,
        asset_units: order.asset_units,
        price_bits_per_unit: order.price_bits_per_unit,
        immediate_or_cancel: order.immediate_or_cancel,
        fee: order.fee,
        salt: order.salt,
        sig65: order.sig65,
    };
    let out = orders::place(&w.chain, &req, &w.state, &w.ctx);
    check(m, "place_accept", &out, true)?;
    keep(&mut w.state, out);
    let cancel = NodeRpcRequest::CancelOrder {
        order_id: Hash32::ZERO,
        maker: w.alice,
        maker_pubkey: w.alice_pk.clone(),
        sig65: Vec::new(),
    };
    check(m, "cancel_refuse", &orders::cancel(&w.chain, &cancel, &w.state), false)?;
    Ok(format!(
        "ops.{m} place=bid_accept+zero_units_refuse cancel=empty_sig_refuse live_cancel_accept=not_built"
    ))
}

fn pool_ops(w: &mut World) -> Result<String, String> {
    let m = "liquidity_pools";
    let zero = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id: Hash32::ZERO,
        provider: w.alice,
        provider_pubkey: w.alice_pk.clone(),
        asset_id: w.asset,
        xcr_amount: Amount::ZERO,
        asset_units_or_lp_shares: 0,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(
        m,
        "add_refuse",
        &liquidity_pools::pool_liquidity(&w.chain, &zero, &w.state, &w.ctx),
        false,
    )?;
    let (provider, provider_pubkey, tx_id, sig65) = sign_pool_liquidity(
        &w.chain, &ALICE, false, &w.asset, one(), 100, w.fee, SALT,
    )
    .map_err(|e| miss(m, "add_sign", e))?;
    let req = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: w.asset,
        xcr_amount: one(),
        asset_units_or_lp_shares: 100,
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = liquidity_pools::pool_liquidity(&w.chain, &req, &w.state, &w.ctx);
    check(m, "add_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} pool_liquidity=add_accept+zero_refuse"))
}

fn swap_ops(w: &mut World) -> Result<String, String> {
    let m = "best_price_swap";
    let zero = NodeRpcRequest::BestPriceSwap {
        tx_id: Hash32::ZERO,
        trader: w.alice,
        trader_pubkey: w.alice_pk.clone(),
        asset_id: w.asset,
        is_buy_asset: true,
        amount_in_bits_or_units: 0,
        min_out_units_or_bits: 0,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "swap_refuse", &best_price_swap::swap(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (trader, trader_pubkey, tx_id, sig65) = sign_best_price_swap(
        &w.chain, &ALICE, &w.asset, true, 100_000, 1, w.fee, SALT,
    )
    .map_err(|e| miss(m, "swap_sign", e))?;
    let req = NodeRpcRequest::BestPriceSwap {
        tx_id,
        trader,
        trader_pubkey,
        asset_id: w.asset,
        is_buy_asset: true,
        amount_in_bits_or_units: 100_000,
        min_out_units_or_bits: 1,
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = best_price_swap::swap(&w.chain, &req, &w.state, &w.ctx);
    check(m, "swap_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} swap=buy_accept+zero_in_refuse"))
}

fn pay_ops(w: &mut World) -> Result<String, String> {
    let m = "token_payments";
    let zero = NodeRpcRequest::ConvertingPayment {
        tx_id: Hash32::ZERO,
        payer: w.alice,
        payer_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        in_asset_id: w.asset,
        max_in_units: 0,
        out_asset_id: None,
        min_out_amount_or_units: 0,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(
        m,
        "convert_refuse",
        &token_payments::converting_payment(&w.chain, &zero, &w.state, &w.ctx),
        false,
    )?;
    let (payer, payer_pubkey, tx_id, sig65) = sign_converting_payment(
        &w.chain, &ALICE, &w.bob, &w.asset, 2, None, 1, w.fee, SALT,
    )
    .map_err(|e| miss(m, "convert_sign", e))?;
    let req = NodeRpcRequest::ConvertingPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient: w.bob,
        in_asset_id: w.asset,
        max_in_units: 2,
        out_asset_id: None,
        min_out_amount_or_units: 1,
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = token_payments::converting_payment(&w.chain, &req, &w.state, &w.ctx);
    check(m, "convert_accept", &out, true)?;
    keep(&mut w.state, out);

    let fee_zero = NodeRpcRequest::TokenFeeTransfer {
        xfer_id: Hash32::ZERO,
        asset_id: w.asset,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        units: 0,
        fee_token_units: 0,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(
        m,
        "fee_refuse",
        &token_payments::token_fee_transfer(&w.chain, &fee_zero, &w.state, &w.ctx),
        false,
    )?;
    let (sender, sender_pubkey, xfer_id, sig65) =
        sign_token_fee_transfer(&w.chain, &ALICE, &w.asset, &w.bob, 1, 1, SALT)
            .map_err(|e| miss(m, "fee_sign", e))?;
    let fee_req = NodeRpcRequest::TokenFeeTransfer {
        xfer_id,
        asset_id: w.asset,
        sender,
        sender_pubkey,
        recipient: w.bob,
        units: 1,
        fee_token_units: 1,
        salt: SALT,
        sig65,
    };
    let out = token_payments::token_fee_transfer(&w.chain, &fee_req, &w.state, &w.ctx);
    check(m, "fee_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!(
        "ops.{m} converting_payment=accept+zero_refuse token_fee_transfer=accept+zero_refuse"
    ))
}

fn price_ops(w: &mut World) -> Result<String, String> {
    let m = "prices";
    let zero = NodeRpcRequest::SubmitPriceReport {
        tx_id: Hash32::ZERO,
        reporter: w.alice,
        reporter_pubkey: w.alice_pk.clone(),
        feed_id: "no".to_owned(),
        price_micros: 0,
        timestamp_unix: NOW,
        sig65: Vec::new(),
    };
    check(m, "report_refuse", &prices::submit_report(&w.chain, &zero, &w.state), false)?;
    let (reporter, reporter_pubkey, tx_id, sig65) =
        sign_price_report(&w.chain, &ALICE, "USD/XCR", 2_500_000, NOW)
            .map_err(|e| miss(m, "report_sign", e))?;
    let report = NodeRpcRequest::SubmitPriceReport {
        tx_id,
        reporter,
        reporter_pubkey,
        feed_id: "USD/XCR".to_owned(),
        price_micros: 2_500_000,
        timestamp_unix: NOW,
        sig65,
    };
    let out = prices::submit_report(&w.chain, &report, &w.state);
    check(m, "report_accept", &out, true)?;
    keep(&mut w.state, out);

    let pay_zero = NodeRpcRequest::LocalCurrencyPayment {
        tx_id: Hash32::ZERO,
        payer: w.alice,
        payer_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        feed_id: "USD/XCR".to_owned(),
        fiat_cents: 0,
        max_xcr_spend: Amount::ZERO,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(
        m,
        "pay_refuse",
        &prices::local_currency_payment(&w.chain, &pay_zero, &w.state, &w.ctx),
        false,
    )?;
    let (payer, payer_pubkey, tx_id, sig65) = sign_local_currency_payment(
        &w.chain, &ALICE, &w.bob, "USD/XCR", 100, one(), w.fee, SALT,
    )
    .map_err(|e| miss(m, "pay_sign", e))?;
    let pay = NodeRpcRequest::LocalCurrencyPayment {
        tx_id,
        payer,
        payer_pubkey,
        recipient: w.bob,
        feed_id: "USD/XCR".to_owned(),
        fiat_cents: 100,
        max_xcr_spend: one(),
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = prices::local_currency_payment(&w.chain, &pay, &w.state, &w.ctx);
    check(m, "pay_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!(
        "ops.{m} submit_report=accept+bad_feed_refuse local_currency_payment=accept+zero_refuse"
    ))
}

fn burn_ops(w: &mut World) -> Result<String, String> {
    let m = "burns";
    let zero = NodeRpcRequest::BurnWithReceipt {
        burn_id: Hash32::ZERO,
        burner: w.alice,
        burner_pubkey: w.alice_pk.clone(),
        asset_id: None,
        amount_bits_or_units: 0,
        memo: String::new(),
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "burn_refuse", &burns::burn_with_receipt(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (burner, burner_pubkey, burn_id, sig65) =
        sign_burn_receipt_with_fee(&w.chain, &ALICE, None, chip().bits(), "ash", w.fee, SALT)
            .map_err(|e| miss(m, "burn_sign", e))?;
    let req = NodeRpcRequest::BurnWithReceipt {
        burn_id,
        burner,
        burner_pubkey,
        asset_id: None,
        amount_bits_or_units: chip().bits(),
        memo: "ash".to_owned(),
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = burns::burn_with_receipt(&w.chain, &req, &w.state, &w.ctx);
    check(m, "burn_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} burn_with_receipt=xcr_accept+zero_refuse"))
}

fn copilot_ops(w: &mut World) -> Result<String, String> {
    let m = "cancel_copilot";
    let zero = NodeRpcRequest::RegisterCopilot {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        copilot: None,
        effective_from_unix: 0,
        fee: Amount::ZERO,
        salt: SALT,
        sig: Vec::new(),
    };
    check(m, "register_refuse", &cancel_copilot::register(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let signed = sign_copilot_register(
        &w.chain,
        &ALICE,
        CopilotChange::Set(w.bob_pk.clone()),
        0,
        w.fee,
        SALT,
    )
    .map_err(|e| miss(m, "register_sign", e))?;
    let copilot = match signed.change {
        CopilotChange::Set(key) => Some(key),
        CopilotChange::Remove => None,
    };
    let req = NodeRpcRequest::RegisterCopilot {
        tx_id: signed.tx_id,
        owner: signed.owner,
        owner_pubkey: signed.owner_pubkey,
        copilot,
        effective_from_unix: signed.effective_from_unix,
        fee: signed.fee,
        salt: signed.salt,
        sig: signed.sig,
    };
    let out = cancel_copilot::register(&w.chain, &req, &w.state, &w.ctx);
    check(m, "register_accept", &out, true)?;
    keep(&mut w.state, out);
    let cancel = NodeRpcRequest::CopilotCancelSend {
        send_id: Hash32::ZERO,
        sender: w.alice,
        copilot_pubkey: w.bob_pk.clone(),
        sig: Vec::new(),
    };
    check(m, "cancel_refuse", &cancel_copilot::cancel(&w.chain, &cancel, &w.state, &w.ctx), false)?;
    Ok(format!(
        "ops.{m} register=accept+empty_sig_refuse cancel=empty_sig_refuse live_cancel_accept=not_built"
    ))
}

fn cancel_send_ops(w: &mut World) -> Result<String, String> {
    let m = "cancellable_sends";
    let until = NOW + w.ctx.cancel_window.min_secs;
    let zero = NodeRpcRequest::CreateCancellableSend {
        send_id: Hash32::ZERO,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        amount: Amount::ZERO,
        cancel_until_unix: until,
        fee: Amount::ZERO,
        salt: SALT,
        sig: Vec::new(),
    };
    check(m, "create_refuse", &cancellable_sends::create(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let signed = sign_cancellable_send(&w.chain, &ALICE, &w.bob, chip(), until, w.fee, SALT)
        .map_err(|e| miss(m, "create_sign", e))?;
    let req = NodeRpcRequest::CreateCancellableSend {
        send_id: signed.send_id,
        sender: signed.sender,
        sender_pubkey: signed.sender_pubkey,
        recipient: signed.recipient,
        amount: signed.amount,
        cancel_until_unix: signed.cancel_until_unix,
        fee: signed.fee,
        salt: signed.salt,
        sig: signed.sig,
    };
    let out = cancellable_sends::create(&w.chain, &req, &w.state, &w.ctx);
    check(m, "create_accept", &out, true)?;
    keep(&mut w.state, out);
    let cancel = NodeRpcRequest::CancelCancellableSend {
        send_id: signed.send_id,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        sig: Vec::new(),
    };
    check(m, "cancel_refuse", &cancellable_sends::cancel(&w.chain, &cancel, &w.state, &w.ctx), false)?;
    Ok(format!(
        "ops.{m} create=accept+zero_refuse cancel=empty_sig_refuse live_cancel_accept=not_built"
    ))
}

fn check_ops(w: &mut World) -> Result<String, String> {
    let m = "checks";
    let zero = NodeRpcRequest::CashOrCancelCheck {
        is_cancel: false,
        check_bytes: Vec::new(),
        check_id: Hash32::ZERO,
        actor_pubkey: w.bob_pk.clone(),
        actual_amount: Amount::ZERO,
        actor_sig65: Vec::new(),
    };
    check(m, "cash_refuse", &checks::cash_or_cancel(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let cheque = DigitalCheck::issue(&w.chain, &ALICE, w.bob, chip(), NOW + 86_400, SALT)
        .map_err(|e| miss(m, "issue", e))?;
    let (actor_pubkey, actor_sig65) = sign_check_cash(&w.chain, &BOB, &cheque, chip())
        .map_err(|e| miss(m, "cash_sign", e))?;
    let req = NodeRpcRequest::CashOrCancelCheck {
        is_cancel: false,
        check_bytes: cheque.to_bytes(),
        check_id: cheque.check_id,
        actor_pubkey,
        actual_amount: chip(),
        actor_sig65,
    };
    let out = checks::cash_or_cancel(&w.chain, &req, &w.state, &w.ctx);
    check(m, "cash_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} cash_or_cancel=cash_accept+empty_bytes_refuse"))
}

fn deed_ops(w: &mut World) -> Result<String, String> {
    let m = "deeds_and_endorsements";
    let zero = NodeRpcRequest::IssueOrTransferDeed {
        is_transfer: false,
        tx_id: Hash32::ZERO,
        deed_id: Hash32::ZERO,
        actor: w.alice,
        actor_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        collection: String::new(),
        title: String::new(),
        content_hash: Hash32::ZERO,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(
        m,
        "issue_refuse",
        &deeds_and_endorsements::issue_or_transfer_deed(&w.chain, &zero, &w.state, &w.ctx),
        false,
    )?;
    let (actor, actor_pubkey, deed_id, sig65) = sign_deed_issue(
        &w.chain, &ALICE, &w.bob, "land", "plot", Hash32([0x0d; 32]), w.fee, SALT,
    )
    .map_err(|e| miss(m, "issue_sign", e))?;
    let req = NodeRpcRequest::IssueOrTransferDeed {
        is_transfer: false,
        tx_id: deed_id,
        deed_id,
        actor,
        actor_pubkey,
        recipient: w.bob,
        collection: "land".to_owned(),
        title: "plot".to_owned(),
        content_hash: Hash32([0x0d; 32]),
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = deeds_and_endorsements::issue_or_transfer_deed(&w.chain, &req, &w.state, &w.ctx);
    check(m, "issue_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} issue_or_transfer_deed=accept+empty_refuse"))
}

fn filter_ops(w: &mut World) -> Result<String, String> {
    let m = "deposit_filter";
    let zero = NodeRpcRequest::SetDepositFilter {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        min_deposit: Amount::ZERO,
        strict_allowlist_only: false,
        allowlist: Vec::new(),
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "set_refuse", &deposit_filter::set(&w.chain, &zero, &w.state), false)?;
    let (owner, owner_pubkey, tx_id, sig65) =
        sign_deposit_filter(&w.chain, &ALICE, chip(), false, &[], SALT)
            .map_err(|e| miss(m, "set_sign", e))?;
    let req = NodeRpcRequest::SetDepositFilter {
        tx_id,
        owner,
        owner_pubkey,
        min_deposit: chip(),
        strict_allowlist_only: false,
        allowlist: Vec::new(),
        salt: SALT,
        sig65,
    };
    let out = deposit_filter::set(&w.chain, &req, &w.state);
    check(m, "set_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} set=accept+empty_sig_refuse"))
}

fn drop_ops(w: &mut World) -> Result<String, String> {
    let m = "drops";
    let zero = NodeRpcRequest::CreateDrop {
        drop_id: Hash32::ZERO,
        creator: w.alice,
        creator_pubkey: w.alice_pk.clone(),
        each_amount: Amount::ZERO,
        max_claims: 0,
        claim_key_root: Hash32::ZERO,
        expiry_unix: NOW + 86_400,
        fee: Amount::ZERO,
        sig65: Vec::new(),
    };
    check(m, "create_refuse", &drops::create(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (creator, creator_pubkey, drop_id, root, _uri, sig65) =
        sign_drop_create(&w.chain, &ALICE, chip(), 1, [0xD0; 32], NOW + 86_400, w.fee)
            .map_err(|e| miss(m, "create_sign", e))?;
    let req = NodeRpcRequest::CreateDrop {
        drop_id,
        creator,
        creator_pubkey,
        each_amount: chip(),
        max_claims: 1,
        claim_key_root: root,
        expiry_unix: NOW + 86_400,
        fee: w.fee,
        sig65,
    };
    let out = drops::create(&w.chain, &req, &w.state, &w.ctx);
    check(m, "create_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} create=accept+zero_refuse"))
}

fn free_ops(w: &mut World) -> Result<String, String> {
    let m = "free_transfers";
    let day = NOW / 86_400;
    let zero = NodeRpcRequest::FreeDailyTransfer {
        tx_id: Hash32::ZERO,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        utc_day: day,
        slot_index: 0,
        amount: Amount::ZERO,
        sig65: Vec::new(),
    };
    check(m, "transfer_refuse", &free_transfers::transfer(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (sender, sender_pubkey, tx_id, sig65) =
        sign_free_transfer(&w.chain, &ALICE, &w.bob, day, 0, chip())
            .map_err(|e| miss(m, "transfer_sign", e))?;
    let req = NodeRpcRequest::FreeDailyTransfer {
        tx_id,
        sender,
        sender_pubkey,
        recipient: w.bob,
        utc_day: day,
        slot_index: 0,
        amount: chip(),
        sig65,
    };
    let out = free_transfers::transfer(&w.chain, &req, &w.state, &w.ctx);
    check(m, "transfer_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} transfer=accept+zero_refuse"))
}

fn pledge_ops(w: &mut World) -> Result<String, String> {
    let m = "group_pledges";
    let deadline = NOW + 86_400;
    let zero = NodeRpcRequest::CreateGroupPledge {
        group_pledge_id: Hash32::ZERO,
        creator: w.alice,
        creator_pubkey: w.alice_pk.clone(),
        beneficiary: w.bob,
        title: String::new(),
        goal_amount: Amount::ZERO,
        deadline_unix: deadline,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "create_refuse", &group_pledges::create(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (creator, creator_pubkey, group_pledge_id, sig65) = sign_group_pledge_create(
        &w.chain, &ALICE, &w.bob, "school", one(), deadline, w.fee, SALT,
    )
    .map_err(|e| miss(m, "create_sign", e))?;
    let req = NodeRpcRequest::CreateGroupPledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary: w.bob,
        title: "school".to_owned(),
        goal_amount: one(),
        deadline_unix: deadline,
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = group_pledges::create(&w.chain, &req, &w.state, &w.ctx);
    check(m, "create_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} create=accept+empty_title_refuse"))
}

fn guardian_ops(w: &mut World) -> Result<String, String> {
    let m = "guardian_and_family";
    let zero = NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        generation: 0,
        new_root: Hash32::ZERO,
        active_from_unix: 0,
        sig: Vec::new(),
    });
    check(m, "register_refuse", &guardian_and_family::execute(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let signed = sign_guardian_registration(&w.chain, &ALICE, 1, Hash32([0x61; 32]), NOW);
    let req = NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id: signed.tx_id,
        owner: signed.owner,
        owner_pubkey: signed.owner_pubkey,
        generation: signed.generation,
        new_root: signed.new_root,
        active_from_unix: signed.active_from_unix,
        sig: signed.sig,
    });
    let out = guardian_and_family::execute(&w.chain, &req, &w.state, &w.ctx);
    check(m, "register_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} register_guardian_key=accept+empty_sig_refuse"))
}

fn handle_ops(w: &mut World) -> Result<String, String> {
    let m = "handles";
    let zero = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id: Hash32::ZERO,
        normalized_name: "ab".to_owned(),
        actor: w.alice,
        actor_pubkey: w.alice_pk.clone(),
        target_owner: w.alice,
        stealth_uri: String::new(),
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(
        m,
        "register_refuse",
        &handles::register_or_transfer(&w.chain, &zero, &w.state, &w.ctx),
        false,
    )?;
    let (name, owner, owner_pubkey, fee, tx_id, sig65) =
        sign_handle_register(&w.chain, &ALICE, "@Alice.xcr", "")
            .map_err(|e| miss(m, "register_sign", e))?;
    let req = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id,
        normalized_name: name,
        actor: owner,
        actor_pubkey: owner_pubkey,
        target_owner: owner,
        stealth_uri: String::new(),
        fee,
        salt: SALT,
        sig65,
    };
    let out = handles::register_or_transfer(&w.chain, &req, &w.state, &w.ctx);
    check(m, "register_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} register_or_transfer=alice_accept+short_name_refuse"))
}

fn held_ops(w: &mut World) -> Result<String, String> {
    let m = "held_payments";
    let zero = NodeRpcRequest::CreateHeldPayment {
        claim_id: Hash32::ZERO,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        amount: Amount::ZERO,
        expiry_unix: NOW + 86_400,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "create_refuse", &held_payments::create(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (sender, sender_pubkey, claim_id, sig65) =
        sign_held_payment_create(&w.chain, &ALICE, &w.bob, chip(), NOW + 86_400, w.fee, SALT)
            .map_err(|e| miss(m, "create_sign", e))?;
    let req = NodeRpcRequest::CreateHeldPayment {
        claim_id,
        sender,
        sender_pubkey,
        recipient: w.bob,
        amount: chip(),
        expiry_unix: NOW + 86_400,
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = held_payments::create(&w.chain, &req, &w.state, &w.ctx);
    check(m, "create_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} create=accept+zero_refuse"))
}

fn htlc_ops(w: &mut World) -> Result<String, String> {
    let m = "htlc";
    let (preimage, hashlock) = generate_htlc_secret(&[0x09; 32]);
    let zero = NodeRpcRequest::LockHtlc {
        escrow_id: Hash32::ZERO,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        amount: Amount::ZERO,
        fee: Amount::ZERO,
        hashlock,
        expiry_unix: NOW + 3_600,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "lock_refuse", &htlc::lock(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (sender, sender_pubkey, escrow_id, sig65) = sign_htlc_lock(
        &w.chain, &ALICE, &w.bob, chip(), w.fee, &hashlock, NOW + 3_600, SALT,
    );
    let req = NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey,
        recipient: w.bob,
        amount: chip(),
        fee: w.fee,
        hashlock,
        expiry_unix: NOW + 3_600,
        salt: SALT,
        sig65,
    };
    let out = htlc::lock(&w.chain, &req, &w.state, &w.ctx);
    check(m, "lock_accept", &out, true)?;
    keep(&mut w.state, out);
    let wrong = NodeRpcRequest::ClaimHtlc { escrow_id, preimage: [0; 32] };
    check(m, "claim_refuse", &htlc::claim(&wrong, &w.state, &w.ctx), false)?;
    let claim = NodeRpcRequest::ClaimHtlc { escrow_id, preimage };
    let out = htlc::claim(&claim, &w.state, &w.ctx);
    check(m, "claim_accept", &out, true)?;
    keep(&mut w.state, out);
    let refund = NodeRpcRequest::RefundHtlc { escrow_id: Hash32::ZERO };
    check(m, "refund_refuse", &htlc::refund(&refund, &w.state, &w.ctx), false)?;
    Ok(format!(
        "ops.{m} lock=accept+empty_sig_refuse claim=preimage_accept+wrong_preimage_refuse refund=unknown_refuse"
    ))
}

fn lane_ops(w: &mut World) -> Result<String, String> {
    let m = "lanes_and_bundles";
    let zero = NodeRpcRequest::ParallelLanePay {
        tx_id: Hash32::ZERO,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        recipient: w.bob,
        lane_id: 0,
        lane_seq: 0,
        amount: Amount::ZERO,
        fee: Amount::ZERO,
        sig65: Vec::new(),
    };
    check(m, "lane_refuse", &lanes_and_bundles::lane_pay(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (sender, sender_pubkey, tx_id, sig65) =
        sign_parallel_lane_pay(&w.chain, &ALICE, &w.bob, 1, 0, chip(), w.fee)
            .map_err(|e| miss(m, "lane_sign", e))?;
    let req = NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient: w.bob,
        lane_id: 1,
        lane_seq: 0,
        amount: chip(),
        fee: w.fee,
        sig65,
    };
    let out = lanes_and_bundles::lane_pay(&w.chain, &req, &w.state, &w.ctx);
    check(m, "lane_accept", &out, true)?;
    keep(&mut w.state, out);

    let advance = NodeRpcRequest::LaneAdvance {
        tx_id: Hash32::ZERO,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        lane_id: 0,
        new_seq: 0,
        fee: Amount::ZERO,
        sig65: Vec::new(),
    };
    check(
        m,
        "advance_refuse",
        &lanes_and_bundles::lane_advance(&w.chain, &advance, &w.state, &w.ctx),
        false,
    )?;

    let bundle_zero = NodeRpcRequest::ExecuteBundle {
        batch_id: Hash32::ZERO,
        sender: w.alice,
        sender_pubkey: w.alice_pk.clone(),
        ops_bytes: Vec::new(),
        max_xcr_debit: Amount::ZERO,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "bundle_refuse", &lanes_and_bundles::bundle(&w.chain, &bundle_zero, &w.state, &w.ctx), false)?;
    let ops = [BundleOp::TransferXcr { to: w.bob, amount: chip() }];
    let max_debit = Amount::from_bits(chip().bits() + w.fee.bits());
    let (sender, sender_pubkey, ops_bytes, batch_id, sig65) =
        sign_bundle(&w.chain, &ALICE, &ops, max_debit, w.fee, SALT)
            .map_err(|e| miss(m, "bundle_sign", e))?;
    let bundle = NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender,
        sender_pubkey,
        ops_bytes,
        max_xcr_debit: max_debit,
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = lanes_and_bundles::bundle(&w.chain, &bundle, &w.state, &w.ctx);
    check(m, "bundle_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!(
        "ops.{m} lane_pay=accept+lane0_refuse lane_advance=empty_refuse live_advance_accept=not_built bundle=transfer_accept+empty_refuse"
    ))
}

fn legacy_ops(w: &mut World) -> Result<String, String> {
    let m = "legacy_policy";
    let epoch = EpochId(0);
    let zero = LegacySetPolicyWire {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        clear: false,
        policy: None,
        fee: Amount::ZERO,
        salt: SALT,
        sig: Vec::new(),
    };
    check(m, "policy_refuse", &legacy_policy::set_policy(&w.chain, &zero, &w.state, &w.ctx, epoch), false)?;
    let alloc = build_direct_legacy_allocation(w.bob, 10_000).ok_or_else(|| format!("ops.{m} allocation"))?;
    let policy = LegacySplitPolicy {
        owner: w.alice,
        allocations: vec![alloc],
        inactivity_epochs: w.ctx.legacy_window.min_inactivity_epochs,
        grace_epochs: w.ctx.legacy_window.min_grace_epochs,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let digest = legacy_set_policy_digest(&w.chain, &w.alice, false, Some(&policy), w.fee, &SALT);
    let set = LegacySetPolicyWire {
        tx_id: digest,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        clear: false,
        policy: Some(policy),
        fee: w.fee,
        salt: SALT,
        sig: owner_sig(&digest),
    };
    let out = legacy_policy::set_policy(&w.chain, &set, &w.state, &w.ctx, epoch);
    check(m, "policy_accept", &out, true)?;
    keep(&mut w.state, out);

    let ping_zero = HeartbeatPingWire {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        epoch,
        salt: SALT,
        sig: Vec::new(),
    };
    check(m, "heartbeat_refuse", &legacy_policy::heartbeat(&w.chain, &ping_zero, &w.state, epoch), false)?;
    let digest = heartbeat_ping_digest(&w.chain, &w.alice, epoch, &SALT);
    let ping = HeartbeatPingWire {
        tx_id: digest,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        epoch,
        salt: SALT,
        sig: owner_sig(&digest),
    };
    let out = legacy_policy::heartbeat(&w.chain, &ping, &w.state, epoch);
    check(m, "heartbeat_accept", &out, true)?;
    keep(&mut w.state, out);
    check(
        m,
        "begin_claim_refuse",
        &legacy_policy::begin_claim(&w.bob, &w.state, epoch),
        false,
    )?;
    Ok(format!(
        "ops.{m} set_policy=accept+empty_sig_refuse heartbeat=accept+empty_sig_refuse begin_claim=no_plan_refuse live_claim_accept=not_built"
    ))
}

fn limited_ops(w: &mut World) -> Result<String, String> {
    let m = "limited_keys";
    let zero = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: Vec::new(),
        session_id: Hash32::ZERO,
        spend_id: Hash32::ZERO,
        recipient: w.bob,
        amount: Amount::ZERO,
        fee: Amount::ZERO,
        spend_salt: SALT,
        actor_pubkey: w.alice_pk.clone(),
        actor_sig65: Vec::new(),
        sponsor: None,
    };
    check(m, "execute_refuse", &limited_keys::execute(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let grant = LimitedKeyGrant::issue(
        &w.chain, &ALICE, one(), Some(w.bob), NOW + 86_400, [0x11; 32],
    )
    .map_err(|e| miss(m, "issue", e))?;
    let (spend_id, actor_sig65) = grant
        .sign_session_spend(&w.chain, w.bob, chip(), SALT)
        .map_err(|e| miss(m, "spend_sign", e))?;
    let req = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: grant.to_bytes(),
        session_id: grant.session_id,
        spend_id,
        recipient: w.bob,
        amount: chip(),
        fee: w.fee,
        spend_salt: SALT,
        actor_pubkey: grant.session_pubkey.clone(),
        actor_sig65,
        sponsor: None,
    };
    let out = limited_keys::execute(&w.chain, &req, &w.state, &w.ctx);
    check(m, "execute_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} execute=spend_accept+empty_grant_refuse"))
}

fn meter_ops(w: &mut World) -> Result<String, String> {
    let m = "metered_checks";
    let zero = NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: true,
        check_bytes: Vec::new(),
        check_id: Hash32::ZERO,
        actor_pubkey: w.alice_pk.clone(),
        actual_amount: Amount::ZERO,
        reading_amount: Amount::ZERO,
        reading_sig: Vec::new(),
        actor_sig: Vec::new(),
    };
    check(m, "cancel_refuse", &metered_checks::cash_or_cancel(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let meter = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x4d; 32]).public_key();
    let cheque = MeteredCheck::issue(
        &w.chain, &ALICE, w.bob, one(), NOW + 86_400, meter, SALT,
    )
    .map_err(|e| miss(m, "issue", format!("{e:?}")))?;
    let (actor_pubkey, actor_sig) = sign_metered_cancel(&w.chain, &ALICE, &cheque.check_id);
    let req = NodeRpcRequest::CashOrCancelMeteredCheck {
        is_cancel: true,
        check_bytes: cheque.to_bytes(),
        check_id: cheque.check_id,
        actor_pubkey,
        actual_amount: Amount::ZERO,
        reading_amount: Amount::ZERO,
        reading_sig: Vec::new(),
        actor_sig,
    };
    let out = metered_checks::cash_or_cancel(&w.chain, &req, &w.state, &w.ctx);
    check(m, "cancel_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} cash_or_cancel=cancel_accept+empty_bytes_refuse"))
}

fn milestone_ops(w: &mut World) -> Result<String, String> {
    let m = "milestone_pledges";
    let deadline = NOW + 86_400;
    let zero = NodeRpcRequest::CreateMilestonePledge {
        group_pledge_id: Hash32::ZERO,
        creator: w.alice,
        creator_pubkey: w.alice_pk.clone(),
        beneficiary: w.bob,
        title: String::new(),
        goal_amount: Amount::ZERO,
        deadline_unix: deadline,
        tranches: Vec::new(),
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "create_refuse", &milestone_pledges::create(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let tranches = vec![
        Tranche { share_bps: 5_000, unlock_unix: UNLOCKS_WHEN_FUNDED },
        Tranche { share_bps: 5_000, unlock_unix: deadline + 10 },
    ];
    let pairs: Vec<(u16, u64)> = tranches.iter().map(|t| (t.share_bps, t.unlock_unix)).collect();
    let (creator, creator_pubkey, group_pledge_id, sig65) = sign_milestone_pledge_create(
        &w.chain, &ALICE, &w.bob, "roof", one(), deadline, &tranches, w.fee, SALT,
    )
    .map_err(|e| miss(m, "create_sign", e))?;
    let req = NodeRpcRequest::CreateMilestonePledge {
        group_pledge_id,
        creator,
        creator_pubkey,
        beneficiary: w.bob,
        title: "roof".to_owned(),
        goal_amount: one(),
        deadline_unix: deadline,
        tranches: pairs,
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = milestone_pledges::create(&w.chain, &req, &w.state, &w.ctx);
    check(m, "create_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} create=accept+empty_refuse"))
}

fn offline_ops(w: &mut World) -> Result<String, String> {
    let m = "offline_allowance";
    let until = NOW + 86_400;
    let zero = NodeRpcRequest::OpenOfflineAllowance {
        allowance_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        amount: Amount::ZERO,
        pay_until_unix: until,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "open_refuse", &offline_allowance::open(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let amount = if w.ctx.max_offline_allowance < chip() {
        w.ctx.max_offline_allowance
    } else {
        chip()
    };
    if amount.is_zero() {
        return Err(format!(
            "ops.{m} open_accept live_apply=not_built called=offline_allowance::open"
        ));
    }
    let (terms, sig65) = sign_allowance_open(&w.chain, &ALICE, amount, until, w.fee, SALT);
    let req = NodeRpcRequest::OpenOfflineAllowance {
        allowance_id: terms.id(&w.chain),
        owner: terms.owner,
        owner_pubkey: terms.owner_pubkey,
        amount: terms.amount,
        pay_until_unix: terms.pay_until_unix,
        fee: terms.fee,
        salt: terms.salt,
        sig65,
    };
    let out = offline_allowance::open(&w.chain, &req, &w.state, &w.ctx);
    check(m, "open_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} open=accept+zero_refuse"))
}

fn paychan_ops(w: &mut World) -> Result<String, String> {
    let m = "paychan";
    let zero = NodeRpcRequest::OpenPayChannel {
        channel_id: Hash32::ZERO,
        payer: w.alice,
        payer_pubkey: w.alice_pk.clone(),
        payee: w.bob,
        deposit: Amount::ZERO,
        fee: Amount::ZERO,
        expiry_unix: NOW + 86_400,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "open_refuse", &paychan::open(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (payer, payer_pubkey, channel_id, sig65) =
        sign_paychan_open(&w.chain, &ALICE, &w.bob, chip(), w.fee, NOW + 86_400, SALT);
    let req = NodeRpcRequest::OpenPayChannel {
        channel_id,
        payer,
        payer_pubkey,
        payee: w.bob,
        deposit: chip(),
        fee: w.fee,
        expiry_unix: NOW + 86_400,
        salt: SALT,
        sig65,
    };
    let out = paychan::open(&w.chain, &req, &w.state, &w.ctx);
    check(m, "open_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} open=accept+zero_refuse"))
}

fn poll_ops(w: &mut World) -> Result<String, String> {
    let m = "polls";
    let mut ctx = w.ctx;
    ctx.polls_enabled = true;
    let deadline = NOW + 86_400;
    let zero = NodeRpcRequest::PollAction {
        kind: 0,
        tx_id: Hash32::ZERO,
        actor: w.alice,
        actor_pubkey: w.alice_pk.clone(),
        target_id: Hash32::ZERO,
        title: String::new(),
        param_key: String::new(),
        param_value: 0,
        deadline_unix: deadline,
        choice: 0,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "create_refuse", &polls::action(&w.chain, &zero, &w.state, &ctx), false)?;
    let (actor, actor_pubkey, tx_id, sig65) = sign_poll_create(
        &w.chain, &ALICE, "fee", "min_relay_fee_bits", 1_000, deadline, SALT,
    )
    .map_err(|e| miss(m, "create_sign", e))?;
    let req = NodeRpcRequest::PollAction {
        kind: 0,
        tx_id,
        actor,
        actor_pubkey,
        target_id: Hash32::ZERO,
        title: "fee".to_owned(),
        param_key: "min_relay_fee_bits".to_owned(),
        param_value: 1_000,
        deadline_unix: deadline,
        choice: 0,
        salt: SALT,
        sig65,
    };
    let out = polls::action(&w.chain, &req, &w.state, &ctx);
    check(m, "create_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} action=create_accept+empty_refuse"))
}

fn trade_ops(w: &mut World) -> Result<String, String> {
    let m = "restricted_keys";
    let zero = NodeRpcRequest::BindTradeKey {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        proxy_pubkey: w.bob_pk.clone(),
        band_bytes: Vec::new(),
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "bind_refuse", &restricted_keys::bind_trade_key(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let band = TradeKeyBand {
        asset_id: w.asset,
        min_sell_price_bits: 100,
        max_buy_price_bits: 80,
        max_units_per_order: Some(10),
        max_units_per_day: 100,
        max_fee_bits_per_order: 1_000_000,
        max_fee_bits_per_day: 5_000_000,
    };
    let (owner, owner_pubkey, tx_id, sig65) =
        sign_trade_key_bind(&w.chain, &ALICE, &w.bob_pk, &band, w.fee, SALT)
            .map_err(|e| miss(m, "bind_sign", format!("{e:?}")))?;
    let req = NodeRpcRequest::BindTradeKey {
        tx_id,
        owner,
        owner_pubkey,
        proxy_pubkey: w.bob_pk.clone(),
        band_bytes: band.encode().to_vec(),
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = restricted_keys::bind_trade_key(&w.chain, &req, &w.state, &w.ctx);
    check(m, "bind_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} bind_trade_key=accept+empty_band_refuse"))
}

fn script_ops(w: &mut World) -> Result<String, String> {
    let m = "script_vaults";
    let missing = NodeRpcRequest::SpendScriptVault {
        vault_id: Hash32::ZERO,
        script_bytes: Vec::new(),
        witness_bytes: Vec::new(),
        payouts: Vec::new(),
    };
    check(m, "spend_refuse", &script_vaults::spend(&w.chain, &missing, &w.state, &w.ctx), false)?;
    let script = CredScript::new(vec![CredOp::PushTrue]).map_err(|e| miss(m, "script", e))?;
    let script_hash = script.script_hash();
    let zero = NodeRpcRequest::LockScriptVault {
        vault_id: Hash32::ZERO,
        depositor: w.alice,
        depositor_pubkey: w.alice_pk.clone(),
        script_hash,
        amount: Amount::ZERO,
        fee: Amount::ZERO,
        salt: SALT,
        sig65: Vec::new(),
    };
    check(m, "lock_refuse", &script_vaults::lock(&w.chain, &zero, &w.state, &w.ctx), false)?;
    let (depositor, depositor_pubkey, vault_id, sig65) =
        sign_script_vault_lock(&w.chain, &ALICE, &script_hash, chip(), w.fee, SALT);
    let req = NodeRpcRequest::LockScriptVault {
        vault_id,
        depositor,
        depositor_pubkey,
        script_hash,
        amount: chip(),
        fee: w.fee,
        salt: SALT,
        sig65,
    };
    let out = script_vaults::lock(&w.chain, &req, &w.state, &w.ctx);
    check(m, "lock_accept", &out, true)?;
    keep(&mut w.state, out);
    let spend = NodeRpcRequest::SpendScriptVault {
        vault_id,
        script_bytes: script.to_bytes(),
        witness_bytes: encode_witness_stack(&[]),
        payouts: vec![(w.bob, chip())],
    };
    let out = script_vaults::spend(&w.chain, &spend, &w.state, &w.ctx);
    check(m, "spend_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!("ops.{m} lock=accept+empty_sig_refuse spend=push_true_accept+missing_refuse"))
}

fn vault_ops(w: &mut World) -> Result<String, String> {
    let m = "vault";
    let epoch = EpochId(0);
    let zero = VaultDepositWire {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        amount: Amount::ZERO,
        timelock_ms: 1_000,
        fee: Amount::ZERO,
        salt: SALT,
        sig: Vec::new(),
    };
    check(m, "deposit_refuse", &vault::deposit(&w.chain, &zero, &w.state, &w.ctx, epoch), false)?;
    let digest = vault_deposit_digest(&w.chain, &w.alice, one(), 1_000, w.fee, &SALT);
    let deposit = VaultDepositWire {
        tx_id: digest,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        amount: one(),
        timelock_ms: 1_000,
        fee: w.fee,
        salt: SALT,
        sig: owner_sig(&digest),
    };
    let out = vault::deposit(&w.chain, &deposit, &w.state, &w.ctx, epoch);
    check(m, "deposit_accept", &out, true)?;
    keep(&mut w.state, out);

    let queue_zero = VaultQueueWire {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        destination: w.bob,
        amount: Amount::ZERO,
        fee: Amount::ZERO,
        salt: SALT,
        sig: Vec::new(),
    };
    check(m, "queue_refuse", &vault::queue_withdrawal(&w.chain, &queue_zero, &w.state, &w.ctx, epoch), false)?;
    let digest = vault_queue_withdrawal_digest(&w.chain, &w.alice, &w.bob, chip(), w.fee, &SALT);
    let queue = VaultQueueWire {
        tx_id: digest,
        owner: w.alice,
        owner_pubkey: w.alice_pk.clone(),
        destination: w.bob,
        amount: chip(),
        fee: w.fee,
        salt: SALT,
        sig: owner_sig(&digest),
    };
    let out = vault::queue_withdrawal(&w.chain, &queue, &w.state, &w.ctx, epoch);
    check(m, "queue_accept", &out, true)?;
    keep(&mut w.state, out);
    let wid = w
        .state
        .vaults
        .get(&w.alice)
        .and_then(|v| v.pending.last().map(|p| p.id))
        .ok_or_else(|| format!("ops.{m} queue_id"))?;
    let cancel_zero = VaultCancelWire {
        tx_id: Hash32::ZERO,
        owner: w.alice,
        withdrawal_id: wid,
        actor_pubkey: w.alice_pk.clone(),
        is_guardian_wots: false,
        salt: SALT,
        sig: Vec::new(),
    };
    check(
        m,
        "cancel_refuse",
        &vault::emergency_cancel(&w.chain, &cancel_zero, &w.state, &w.ctx, epoch),
        false,
    )?;
    let digest = vault_emergency_cancel_digest(&w.chain, &w.alice, wid, false, &SALT);
    let cancel = VaultCancelWire {
        tx_id: digest,
        owner: w.alice,
        withdrawal_id: wid,
        actor_pubkey: w.alice_pk.clone(),
        is_guardian_wots: false,
        salt: SALT,
        sig: owner_sig(&digest),
    };
    let out = vault::emergency_cancel(&w.chain, &cancel, &w.state, &w.ctx, epoch);
    check(m, "cancel_accept", &out, true)?;
    keep(&mut w.state, out);
    Ok(format!(
        "ops.{m} deposit=accept+zero_refuse queue_withdrawal=accept+zero_refuse emergency_cancel=owner_accept+empty_sig_refuse"
    ))
}

fn rotate_ops(w: &World) -> Result<String, String> {
    let m = "key_rotation";
    let mut ctx = w.ctx;
    ctx.key_rotation = KeyRotationRules::DEPLOYMENT;
    let epoch = EpochId(0);
    let malformed = KeyRotationWire {
        account: w.alice,
        generation: 1,
        previous_pubkey: w.alice_pk.clone(),
        new_pubkey: w.carol_pk.clone(),
        effective_epoch: epoch,
        outgoing_sig: None,
        escape: None,
        new_key_pop_sig: Vec::new(),
    };
    let state = w.funded();
    check(m, "rotate_refuse", &key_rotation::rotate(&w.chain, &malformed, &state, &ctx, epoch), false)?;
    let cert = sign_key_rotation(&w.chain, &w.alice, 1, &ALICE, &CAROL, epoch)
        .map_err(|e| miss(m, "rotate_sign", e))?;
    let wire = KeyRotationWire::from_cert(&cert);
    let out = key_rotation::rotate(&w.chain, &wire, &state, &ctx, epoch);
    check(m, "rotate_accept", &out, true)?;

    let escape_zero = EscapeKeyRegistrationWire {
        tx_id: Hash32::ZERO,
        account: w.alice,
        pubkey: w.alice_pk.clone(),
        escape_root: Hash32::ZERO,
        fee: Amount::ZERO,
        escape_signed_only: false,
        sig: Vec::new(),
    };
    check(
        m,
        "escape_refuse",
        &key_rotation::register_escape_key(&w.chain, &escape_zero, &state, &ctx, epoch),
        false,
    )?;
    let escape = escape_keypair(&[0xE5; 32]);
    let root = escape.public_key().root;
    let (account, pubkey, tx_id, sig) =
        sign_escape_root_register(&w.chain, &ALICE, &escape.public_key(), w.fee, false);
    let reg = EscapeKeyRegistrationWire {
        tx_id,
        account,
        pubkey,
        escape_root: root,
        fee: w.fee,
        escape_signed_only: false,
        sig,
    };
    let fresh = w.funded();
    let out = key_rotation::register_escape_key(&w.chain, &reg, &fresh, &ctx, epoch);
    check(m, "escape_accept", &out, true)?;
    Ok(format!(
        "ops.{m} rotate=accept+malformed_refuse register_escape_key=accept+empty_sig_refuse"
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
