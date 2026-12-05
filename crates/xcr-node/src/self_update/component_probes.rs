//! One accept and one refuse for every crate compiled into this binary, and for every node
//! module whose decision can run on fixed inputs. The kernel is checked through every decision
//! it makes, because a kernel change ships inside this binary. The mesh's socket loop is named
//! by [`crate::mesh_node`] and is not started.

use std::collections::BTreeMap;
use std::path::PathBuf;

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_storage::PersistentLedger;
use xcr_types::{Amount, EpochId, Hash32};

use super::health::{HealthMeter, HealthWatch, NO_SEAL_ROLLBACK, rollback_reason};
use super::settings::auto_update_mode_from_env_value;
use super::shadow::required_shadow_seals;
use super::{AutoUpdateMode, is_release_side_document};

pub(super) fn component_lines() -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    lines.extend(xcr_types::release_probe()?);
    lines.extend(xcr_codec::release_probe()?);
    lines.extend(xcr_os_rng::release_probe()?);
    lines.extend(xcr_crypto::release_probe()?);
    lines.extend(xcr_ponc::release_probe()?);
    lines.extend(xcr_zk::release_probe()?);
    lines.extend(xcr_consensus::release_probe()?);
    lines.extend(xcr_net::release_probe()?);
    lines.extend(xcr_wire::release_probe()?);
    lines.extend(xcr_state::release_probe()?);
    lines.extend(xcr_storage::release_probe()?);
    lines.extend(xcr_contracts::release_probe()?);
    lines.extend(xcr_release::release_probe()?);
    lines.extend(xcr_secrets::release_probe()?);
    lines.extend(xcr_stark::release_probe()?);
    lines.extend(xcr_gpu_sys::release_probe()?);
    lines.extend(kernel_lines()?);
    lines.extend(xcr_ops::release_probe()?);
    lines.extend(xcr_durable_fs::release_probe()?);
    lines.extend(node_lines()?);
    lines.extend(crate::mesh_node::mesh_component_lines()?);
    Ok(lines)
}

fn kernel_lines() -> Result<Vec<String>, String> {
    xcr_kernel::release_probe()
}

fn node_lines() -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let dir = temp_dir("node")?;
    let mut ledger = PersistentLedger::open(dir.join("node.wal")).map_err(|e| e.to_string())?;
    let network = NetworkProfile::LocalDevnet;
    let chain = network.chain_domain();
    let rules = RuleSchedule::for_network(network)
        .rules_at(EpochId(0))
        .clone();
    let mut fees = 0i64;

    let seed = [0x61; 32];
    let limit = Amount::from_credits(40).ok_or("limit")?;
    let (address, public_key, sig) = xcr_contracts::pocket_registration::sign_pocket_registration(
        &chain,
        &seed,
        limit,
        Amount::ZERO,
    );
    let bad = crate::account_ops::execute_account_rpc(
        &chain,
        &xcr_net::NodeRpcRequest::RegisterPocket {
            address,
            public_key: public_key.clone(),
            grant_from_miner: Amount::ZERO,
            daily_limit: Amount::from_bits(1),
            signature: sig.clone(),
        },
        &mut ledger,
        &mut BTreeMap::new(),
        &mut fees,
        &rules,
        network,
        None,
        0,
    )
    .map_err(|e| format!("node.account_ops: {e}"))?;
    let opened = crate::account_ops::execute_account_rpc(
        &chain,
        &xcr_net::NodeRpcRequest::RegisterPocket {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit: limit,
            signature: sig,
        },
        &mut ledger,
        &mut BTreeMap::new(),
        &mut fees,
        &rules,
        network,
        None,
        0,
    )
    .map_err(|e| format!("node.account_ops: {e}"))?;
    let bad_is_error = bad
        .as_ref()
        .is_some_and(|(resp, _, _)| matches!(resp, xcr_net::NodeRpcResponse::Error(_)));
    let opened_ok = ledger.pockets.contains_key(&address);
    if !bad_is_error || !opened_ok || opened.is_none() {
        return Err("node.account_ops opened a Pocket for a signature of a different limit, or refused the owner's own".to_owned());
    }
    lines.push("node.account_ops wrong_limit_refused owner_opened".to_owned());

    let swaps = crate::contracts::execute_contract_rpc_at(
        &chain,
        &xcr_net::NodeRpcRequest::GetSwapOffers,
        &mut ledger,
        &mut BTreeMap::new(),
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.contracts: {e}"))?;
    let junk = crate::contracts::execute_contract_rpc_at(
        &chain,
        &xcr_net::NodeRpcRequest::PostSwapOffer {
            offer_bytes: vec![0],
        },
        &mut ledger,
        &mut BTreeMap::new(),
        &mut fees,
        &rules,
        0,
    );
    let junk_refused = match &junk {
        Err(_) => true,
        Ok((xcr_net::NodeRpcResponse::Error(_), _)) => true,
        Ok((
            xcr_net::NodeRpcResponse::ContractReceipt {
                accepted: false, ..
            },
            _,
        )) => true,
        Ok(_) => false,
    };
    if !matches!(swaps.0, xcr_net::NodeRpcResponse::SwapOfferList { .. }) || !junk_refused {
        return Err(format!("node.contracts list={:?} junk={junk:?}", swaps.0));
    }
    lines.push("node.contracts offer_list_accepted junk_offer_refused".to_owned());

    let polls = crate::exchange_and_polls::execute_exchange_and_polls_rpc_at(
        &chain,
        &xcr_net::NodeRpcRequest::GetPollSummary,
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.exchange_and_polls: {e}"))?;
    let cancel = crate::exchange_and_polls::execute_exchange_and_polls_rpc_at(
        &chain,
        &xcr_net::NodeRpcRequest::CancelOrder {
            order_id: Hash32::ZERO,
            maker: address,
            maker_pubkey: Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                [0x62; 32],
            )
            .public_key(),
            sig65: Vec::new(),
        },
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.exchange_and_polls: {e}"))?;
    let cancel_refused = matches!(
        cancel.0,
        xcr_net::NodeRpcResponse::Error(_)
            | xcr_net::NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
    );
    if matches!(polls.0, xcr_net::NodeRpcResponse::Error(_)) || !cancel_refused {
        return Err(format!(
            "node.exchange_and_polls summary={:?} cancel={:?}",
            polls.0, cancel.0
        ));
    }
    lines.push("node.exchange_and_polls summary_accepted unsigned_cancel_refused".to_owned());

    let proof = xcr_consensus::BitcoinGenesisChainProof::new(vec![[0u8; 80]; 7])
        .map_err(|e| format!("node.genesis_unlock: {e}"))?;
    if xcr_consensus::BitcoinGenesisChainProof::new(Vec::new()).is_ok() {
        return Err("node.genesis_unlock accepted a proof with no headers".to_owned());
    }
    if crate::genesis_unlock::genesis_chain_candidate_from_headers_reply(&[], 0).is_some() {
        return Err("node.genesis_unlock read a genesis proof out of an empty reply".to_owned());
    }
    let refused = crate::genesis_unlock::judge_genesis_proof(true, None, &proof, |_| Err("bad"));
    if refused.is_ok() {
        return Err("node.genesis_unlock unlocked from a proof its verifier refused".to_owned());
    }
    lines.push("node.genesis_unlock empty_refused verifier_refused".to_owned());

    let grant = limited_grant();
    let (spend, expiry) = xcr_ops::limited_keys::effective_limits(&ledger, &grant);
    if spend != grant.max_spend || expiry != grant.expiry_unix {
        return Err(
            "node.guardian_and_family ignored a grant that is not on the ledger".to_owned(),
        );
    }
    ledger.limited_key_limits.insert(
        grant.session_id,
        xcr_state::StoredLimitedKeyLimits {
            session_id: grant.session_id,
            max_spend: Amount::from_bits(1),
            expiry_unix: 1,
            version: 1,
        },
    );
    let (spend, _) = xcr_ops::limited_keys::effective_limits(&ledger, &grant);
    if spend != Amount::from_bits(1) {
        return Err("node.guardian_and_family ignored the limit stored for a grant".to_owned());
    }
    lines.push("node.guardian_and_family grant_used stored_limit_used".to_owned());

    let notes = crate::pq_pool::execute_pq_pool_rpc_full(
        &chain,
        &xcr_net::NodeRpcRequest::GetPqPoolNotes { start_index: 0 },
        &mut ledger,
        &mut BTreeMap::new(),
        None,
        &mut fees,
        &rules,
    )
    .map_err(|e| format!("node.pq_pool: {e}"))?;
    let bad_tx = crate::pq_pool::execute_pq_pool_rpc_full(
        &chain,
        &xcr_net::NodeRpcRequest::PqPoolTransact { tx_bytes: vec![0] },
        &mut ledger,
        &mut BTreeMap::new(),
        None,
        &mut fees,
        &rules,
    );
    let notes_ok = matches!(
        notes,
        Some((ref resp, _, _)) if !matches!(resp, xcr_net::NodeRpcResponse::Error(_))
    );
    let bad_refused = match &bad_tx {
        Err(_) => true,
        Ok(Some((
            xcr_net::NodeRpcResponse::Error(_)
            | xcr_net::NodeRpcResponse::ContractReceipt {
                accepted: false, ..
            },
            _,
            _,
        ))) => true,
        Ok(_) => false,
    };
    if !notes_ok || !bad_refused {
        return Err(format!("node.pq_pool notes={notes:?} bad={bad_tx:?}"));
    }
    lines.push("node.pq_pool notes_accepted bad_tx_refused".to_owned());

    let prices = crate::pools_and_onboarding::execute_pools_and_onboarding_rpc_at(
        &chain,
        &xcr_net::NodeRpcRequest::GetPoolsAndPrices,
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.pools_and_onboarding: {e}"))?;
    let unsigned_price = crate::pools_and_onboarding::execute_pools_and_onboarding_rpc_at(
        &chain,
        &xcr_net::NodeRpcRequest::SubmitPriceReport {
            tx_id: Hash32::ZERO,
            reporter: address,
            reporter_pubkey: Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                [0x64; 32],
            )
            .public_key(),
            feed_id: "aud".to_owned(),
            price_micros: 1,
            timestamp_unix: 0,
            sig65: Vec::new(),
        },
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.pools_and_onboarding: {e}"))?;
    let price_refused = matches!(
        unsigned_price.0,
        xcr_net::NodeRpcResponse::Error(_)
            | xcr_net::NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
    );
    if matches!(prices.0, xcr_net::NodeRpcResponse::Error(_)) || !price_refused {
        return Err(format!(
            "node.pools_and_onboarding prices={:?} report={:?}",
            prices.0, unsigned_price.0
        ));
    }
    lines.push("node.pools_and_onboarding prices_accepted unsigned_report_refused".to_owned());

    let status = crate::cancel_copilot::copilot_status_reply(&ledger, &address, &rules, 0);
    if !matches!(
        status,
        xcr_net::NodeRpcResponse::CopilotStatus { in_force: None, .. }
    ) {
        return Err("node.cancel_copilot reported a co-pilot that was never registered".to_owned());
    }
    lines.push("node.cancel_copilot none_in_force".to_owned());

    let settled = crate::cancellable_sends::settle_due_cancellable_sends(&mut ledger, &rules, 0)
        .map_err(|e| format!("node.cancellable_sends: {e}"))?;
    let unsigned = crate::cancellable_sends::execute_cancellable_send_rpc(
        &chain,
        &xcr_net::NodeRpcRequest::CancelCancellableSend {
            send_id: Hash32::ZERO,
            sender: address,
            sender_pubkey: Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                [0x63; 32],
            )
            .public_key(),
            sig: Vec::new(),
        },
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.cancellable_sends: {e}"))?;
    let unsigned_refused = matches!(
        unsigned.0,
        xcr_net::NodeRpcResponse::Error(_)
            | xcr_net::NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
    );
    if settled != 0 || !unsigned_refused {
        return Err(format!(
            "node.cancellable_sends settled={settled} cancel={:?}",
            unsigned.0
        ));
    }
    lines.push("node.cancellable_sends none_due unsigned_cancel_refused".to_owned());

    let vault_read = xcr_net::NodeRpcRequest::GetVaultState { owner: address };
    let not_vault = xcr_net::NodeRpcRequest::GetStatus;
    if !crate::vault_and_legacy::is_vault_or_legacy_read_rpc(&vault_read)
        || crate::vault_and_legacy::is_vault_or_legacy_read_rpc(&not_vault)
    {
        return Err("node.vault_and_legacy classified a vault read as a write, or a status read as a vault read".to_owned());
    }
    lines.push("node.vault_and_legacy vault_read_is_read status_is_not".to_owned());

    let day = required_shadow_seals(None, 0);
    let short = required_shadow_seals(Some(10), 0);
    if day < short {
        return Err(
            "node.self_update asked for fewer shadow seals when there is no deadline".to_owned(),
        );
    }
    if auto_update_mode_from_env_value(Some("canary")) != Ok(Some(AutoUpdateMode::Canary))
        || auto_update_mode_from_env_value(Some("nope")).is_ok()
    {
        return Err("node.self_update accepted an auto-update mode that is not one".to_owned());
    }
    if !is_release_side_document("format=XCR_RELEASE_POLICY_ROTATION_V1\n")
        || is_release_side_document("format=XCR_NODE_RELEASE_V1\n")
    {
        return Err("node.self_update treated a node release as a side document, or a policy as a binary release".to_owned());
    }
    let watch = HealthWatch {
        previous_build: 1,
        build: 2,
        seal_ms: None,
        confirm_ms: None,
        until_epoch: 10,
    };
    let meter = HealthMeter::default();
    if rollback_reason(&watch, &meter, &[], std::time::Duration::ZERO).is_some()
        || rollback_reason(&watch, &meter, &[], NO_SEAL_ROLLBACK).is_none()
    {
        return Err("node.self_update rolled back a release that just started, or kept one that had sealed nothing".to_owned());
    }
    lines.push(format!(
        "node.self_update shadow_day={day} shadow_deadline={short} mode_parsed side_document health_rollback"
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(lines)
}

fn limited_grant() -> xcr_contracts::limited_keys::LimitedKeyGrant {
    let owner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let session = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    xcr_contracts::limited_keys::LimitedKeyGrant {
        session_id: Hash32([0x73; 32]),
        owner: owner.address(),
        owner_pubkey: owner.public_key(),
        session_pubkey: session.public_key(),
        max_spend: Amount::from_bits(50),
        allowed_recipient: None,
        expiry_unix: 100,
        salt: [0; 16],
        owner_sig65: Vec::new(),
        session_secret: None,
    }
}

fn temp_dir(name: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("xcr-release-suite-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{name} folder: {e}"))?;
    Ok(dir)
}
