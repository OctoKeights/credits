//! One accept and one refuse for every crate compiled into this binary, and for every node
//! module whose decision can run on fixed inputs. The kernel is the exception: every decision
//! it makes is checked, because a kernel change ships inside this binary. The mesh's socket
//! loop is named by [`crate::mesh_node`] and is not started.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

use xcr_consensus::{EndogenousThermodynamicIndex, NetworkProfile, RuleSchedule};
use xcr_crypto::{Keypair, Scalar, SignatureScheme};
use xcr_ops::charge_split;
use xcr_ponc::{ComputeShare, EpochShareDag, PoncVmConfig};
use xcr_release::{CanaryWave, NodeReleaseManifest, chunk_leaf_hash, verify_binary_chunk};
use xcr_state::{DailyLimitExceeded, WalRecord};
use xcr_storage::{PersistentLedger, over_daily_limit};
use xcr_types::{Address, Amount, EpochId, FeeSplit, Hash32};
use xcr_wire::{ChannelTag, WireFrame};
use xcr_zk::BulletproofRange64;

use super::health::{HealthMeter, HealthWatch, NO_SEAL_ROLLBACK, rollback_reason};
use super::settings::auto_update_mode_from_env_value;
use super::shadow::required_shadow_seals;
use super::{AutoUpdateMode, is_release_side_document};

pub(super) fn component_lines() -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    lines.push(types_line()?);
    lines.push(codec_line()?);
    lines.push(os_rng_line()?);
    lines.push(crypto_line()?);
    lines.push(ponc_line()?);
    lines.push(zk_line()?);
    lines.push(consensus_line()?);
    lines.push(net_line()?);
    lines.push(wire_line()?);
    lines.push(state_line()?);
    lines.push(storage_line()?);
    lines.push(contracts_line()?);
    lines.push(release_line()?);
    lines.push(secrets_line()?);
    lines.push(stark_line()?);
    lines.push(gpu_line()?);
    lines.extend(kernel_lines()?);
    lines.push(ops_line()?);
    lines.push(durable_fs_line()?);
    lines.extend(node_lines()?);
    lines.extend(crate::mesh_node::mesh_component_lines()?);
    Ok(lines)
}

fn types_line() -> Result<String, String> {
    let fee = Amount::from_bits(1_000_003);
    let split = FeeSplit::compute(fee);
    let sum = split.worker_reward.bits() as u128
        + split.endurance_deposit.bits() as u128
        + split.burned.bits() as u128;
    if sum != fee.bits() as u128 {
        return Err("xcr-types paid out a different number of bits than the fee".to_owned());
    }
    if Amount::from_credits(u64::MAX).is_some() {
        return Err("xcr-types accepted a credit count that does not fit".to_owned());
    }
    Ok("component xcr-types fee_conserved overflow_refused".to_owned())
}

fn codec_line() -> Result<String, String> {
    let encoded = xcr_codec::hex::hex_encode(&[0xab, 0xcd]);
    let decoded = xcr_codec::hex::hex_decode(&encoded);
    if encoded != "abcd" || decoded.as_deref() != Some(&[0xab, 0xcd][..]) {
        return Err("xcr-codec hex did not round-trip".to_owned());
    }
    if xcr_codec::hex::hex_decode("zz").is_some() {
        return Err("xcr-codec accepted hex that is not hex".to_owned());
    }
    Ok("component xcr-codec hex_round_trip bad_hex_refused".to_owned())
}

fn os_rng_line() -> Result<String, String> {
    let mut secret = [0x5au8; 32];
    xcr_os_rng::wipe_bytes(&mut secret);
    if secret != [0; 32] {
        return Err("xcr-os-rng left a wiped buffer readable".to_owned());
    }
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    xcr_os_rng::fill_bytes(&mut a).map_err(|e| format!("xcr-os-rng: {e}"))?;
    xcr_os_rng::fill_bytes(&mut b).map_err(|e| format!("xcr-os-rng: {e}"))?;
    if a == b {
        return Err("xcr-os-rng returned the same bytes twice".to_owned());
    }
    Ok("component xcr-os-rng wiped differed".to_owned())
}

fn crypto_line() -> Result<String, String> {
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x24; 32]);
    let msg = b"release-suite-component";
    let sig = kp
        .sign_publishing_key_bundle(msg)
        .ok_or("xcr-crypto did not sign")?;
    if !kp.public_key().verify(msg, &sig) {
        return Err("xcr-crypto refused its own signature".to_owned());
    }
    let mut bad = sig.clone();
    match &mut bad {
        xcr_crypto::Signature::Hybrid { sig64, .. } => sig64[0] ^= 0xff,
        _ => return Err("xcr-crypto signed with an unexpected signature".to_owned()),
    }
    if kp.public_key().verify(msg, &bad) {
        return Err("xcr-crypto accepted a flipped signature".to_owned());
    }
    Ok("component xcr-crypto signature_accepted flipped_refused".to_owned())
}

fn ponc_line() -> Result<String, String> {
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x17; 32]);
    let seed = Hash32([0x11; 32]);
    let share = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        kp.address(),
        Some(kp.address()),
        Vec::new(),
        0,
        1,
        &PoncVmConfig::devnet_profile(),
    );
    if share.verified_weight == 0 {
        return Err("xcr-ponc mined a share with no weight".to_owned());
    }
    let mut dag = EpochShareDag::new(EpochId(0), seed, 0, PoncVmConfig::devnet_profile());
    dag.submit_share(share.clone())
        .map_err(|e| format!("xcr-ponc refused its own share: {e:?}"))?;
    let mut tampered = share;
    tampered.id = Hash32([0xff; 32]);
    if dag.submit_share(tampered).is_ok() {
        return Err("xcr-ponc accepted a share whose id was swapped".to_owned());
    }
    Ok("component xcr-ponc share_accepted swapped_id_refused".to_owned())
}

fn zk_line() -> Result<String, String> {
    let amount = Amount::from_credits(10).ok_or("amount")?;
    let gamma = Scalar::hash_from_parts("XCR.RELEASE_SUITE.GAMMA", &[b"ok"]);
    let (comm, mut proof) = BulletproofRange64::prove(amount, gamma, 64, &[0x24; 32])
        .ok_or("xcr-zk did not prove a range")?;
    if !proof.verify(&comm, 64) {
        return Err("xcr-zk refused its own range proof".to_owned());
    }
    proof.a_commit[0] ^= 0xff;
    if proof.verify(&comm, 64) {
        return Err("xcr-zk accepted a flipped range proof".to_owned());
    }
    if BulletproofRange64::prove(amount, gamma, 7, &[0x24; 32]).is_some() {
        return Err("xcr-zk proved a range whose width is not a power of two".to_owned());
    }
    Ok("component xcr-zk proof_accepted flipped_refused bad_width_refused".to_owned())
}

fn consensus_line() -> Result<String, String> {
    let mut rate = EndogenousThermodynamicIndex::new(1_000_000);
    let stayed = rate.observe_epoch(50_000, Amount::ZERO);
    let stepped = rate.observe_epoch(u128::MAX / 4, Amount::from_bits(1));
    if stayed != 1_000_000 || stepped <= 1_000_000 || stepped > 1_010_000 {
        return Err("xcr-consensus moved the work rate by more than one percent, or moved it for an epoch that paid nothing".to_owned());
    }
    let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
    if main.rules_at(EpochId(0)).shielded_pool_deposits {
        return Err("xcr-consensus opened shielded deposits at Mainnet genesis".to_owned());
    }
    if !xcr_consensus::holder_consent::holders_refuse(0, 100_000, 1_000_000)
        || xcr_consensus::holder_consent::holders_refuse(0, 0, 1_000_000)
    {
        return Err(
            "xcr-consensus let silence refuse a change, or ignored a tenth of the pool".to_owned(),
        );
    }
    Ok("component xcr-consensus rate_capped deposits_closed holders_refuse".to_owned())
}

fn net_line() -> Result<String, String> {
    use std::net::IpAddr;
    if xcr_net::is_public_ip(&IpAddr::from([127, 0, 0, 1])) {
        return Err("xcr-net treated loopback as a public address".to_owned());
    }
    if !xcr_net::is_public_ip(&IpAddr::from([1, 1, 1, 1])) {
        return Err("xcr-net treated a public address as private".to_owned());
    }
    if xcr_net::decode_krpc_peers_and_nodes(&[]).is_some() {
        return Err("xcr-net decoded an empty DHT packet".to_owned());
    }
    Ok("component xcr-net loopback_private public_accepted empty_dht_refused".to_owned())
}

fn wire_line() -> Result<String, String> {
    let frame = WireFrame {
        channel: ChannelTag::ClientRpcRequest,
        payload: b"ping".to_vec(),
    };
    let bytes = frame.encode();
    if WireFrame::decode(&bytes) != Some(frame) {
        return Err("xcr-wire did not decode a frame it encoded".to_owned());
    }
    let mut bad = bytes.clone();
    bad[0] ^= 0xff;
    if WireFrame::decode(&bad).is_some() {
        return Err("xcr-wire accepted a frame with the wrong magic".to_owned());
    }
    if WireFrame::decode(&bytes[..bytes.len() - 1]).is_some() {
        return Err("xcr-wire accepted a truncated frame".to_owned());
    }
    Ok("component xcr-wire frame_round_trip bad_magic_refused truncated_refused".to_owned())
}

fn state_line() -> Result<String, String> {
    if WalRecord::from_tagged_bytes(&[]).is_some()
        || WalRecord::from_tagged_bytes(&[0xff]).is_some()
    {
        return Err("xcr-state decoded a record that is not a record".to_owned());
    }
    Ok("component xcr-state empty_refused unknown_tag_refused".to_owned())
}

fn storage_line() -> Result<String, String> {
    let address = Address::from_bytes([0x51; 32]);
    let refused = io::Error::new(
        io::ErrorKind::InvalidData,
        DailyLimitExceeded {
            address,
            remaining_today: Amount::ZERO,
            requested: Amount::from_bits(1),
        },
    );
    if over_daily_limit(&refused) != Some(address) {
        return Err("xcr-storage did not recognise a daily-limit refusal".to_owned());
    }
    let other = io::Error::other("something else");
    if over_daily_limit(&other).is_some() {
        return Err("xcr-storage treated an ordinary error as a daily limit".to_owned());
    }
    let dir = temp_dir("storage")?;
    let path = dir.join("ledger.wal");
    let opened = PersistentLedger::open(&path).map_err(|e| format!("xcr-storage: {e}"))?;
    let count = opened.record_count();
    drop(opened);
    let again = PersistentLedger::open(&path).map_err(|e| format!("xcr-storage: {e}"))?;
    if again.record_count() != count {
        return Err("xcr-storage changed an untouched log when it was opened again".to_owned());
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok("component xcr-storage daily_limit_named other_error_not reopened_same".to_owned())
}

fn contracts_line() -> Result<String, String> {
    let ok = xcr_contracts::onchain_names::normalize_xcr_handle("@Alice.xcr");
    let short = xcr_contracts::onchain_names::normalize_xcr_handle("ab");
    let reserved = xcr_contracts::onchain_names::normalize_xcr_handle("address-one");
    if ok.as_deref() != Some("alice") || short.is_some() || reserved.is_some() {
        return Err(
            "xcr-contracts normalised a handle it should have refused, or refused a real one"
                .to_owned(),
        );
    }
    Ok("component xcr-contracts handle_accepted short_refused reserved_refused".to_owned())
}

fn release_line() -> Result<String, String> {
    let bytes = b"xcr-release-suite-chunk";
    let root = chunk_leaf_hash(0, bytes);
    if !verify_binary_chunk(0, 1, bytes, &[], &root) {
        return Err("xcr-release refused a one-chunk binary whose root matches".to_owned());
    }
    if verify_binary_chunk(0, 1, bytes, &[], &Hash32::ZERO) {
        return Err("xcr-release accepted a chunk against the wrong root".to_owned());
    }
    if verify_binary_chunk(0, 1, &[], &[], &root) {
        return Err("xcr-release accepted an empty chunk".to_owned());
    }
    let mut manifest = NodeReleaseManifest {
        version: "suite".to_owned(),
        build_number: 2,
        protocol_version: 1,
        practice_network_run: 1,
        required_by_epoch: None,
        rollout_window_epochs: 0,
        notes: String::new(),
        artifacts: BTreeMap::new(),
        schnorr_sig: [0; 64],
        hybrid_commitment: [0; 32],
        hybrid_sig: Vec::new(),
        multisig_policy_root: None,
        multisig_sig: None,
    };
    let (_, immediate) = manifest.rollout_schedule_for_node(&Address::from_bytes([1; 32]), 10);
    manifest.rollout_window_epochs = 10_000;
    manifest.required_by_epoch = Some(11);
    let mut saw_clamped = false;
    for byte in 0..255u8 {
        let (wave, unlock) =
            manifest.rollout_schedule_for_node(&Address::from_bytes([byte; 32]), 10);
        if wave != CanaryWave::CanaryOnePercent && unlock == 10 {
            saw_clamped = true;
        }
    }
    if immediate != 10 || !saw_clamped {
        return Err("xcr-release did not both release a zero window at once and hold a later wave for the deadline".to_owned());
    }
    Ok("component xcr-release chunk_accepted wrong_root_refused empty_refused waves_ok".to_owned())
}

fn secrets_line() -> Result<String, String> {
    let master = [0x33; 32];
    let main = xcr_secrets::network_seed(&master, NetworkProfile::Mainnet);
    let test = xcr_secrets::network_seed(&master, NetworkProfile::TestnetBeta);
    let again = xcr_secrets::network_seed(&master, NetworkProfile::Mainnet);
    if main == test || main != again {
        return Err(
            "xcr-secrets derived the same key for two networks, or a different key the second time"
                .to_owned(),
        );
    }
    Ok("component xcr-secrets networks_differ repeat_stable".to_owned())
}

fn stark_line() -> Result<String, String> {
    if xcr_stark::pool_tx::note_from_bytes(&[]).is_some()
        || xcr_stark::pool_tx::note_from_bytes(&[0; 8]).is_some()
    {
        return Err("xcr-stark parsed a note that is too short to be one".to_owned());
    }
    Ok("component xcr-stark empty_note_refused short_note_refused".to_owned())
}

fn gpu_line() -> Result<String, String> {
    xcr_gpu_sys::component_probe()?;
    Ok("component xcr-gpu-sys zero_batch_refused batch_clamped kernel_present".to_owned())
}

fn kernel_lines() -> Result<Vec<String>, String> {
    xcr_kernel::release_probe()
}

fn ops_line() -> Result<String, String> {
    let fee = Amount::from_bits(10_000);
    let plain = charge_split(0, fee);
    let held = charge_split(1, fee);
    if plain.burned.is_zero() || !held.burned.is_zero() {
        return Err(
            "xcr-ops burned a fee the seal should burn, or burned one at the moment it was charged"
                .to_owned(),
        );
    }
    let id = Hash32([0x42; 32]);
    if xcr_ops::opened_marker(&id) == id {
        return Err("xcr-ops used a contract id as its own spent marker".to_owned());
    }
    Ok("component xcr-ops burn_now burn_at_seal marker_differs".to_owned())
}

fn durable_fs_line() -> Result<String, String> {
    let dir = temp_dir("durable")?;
    let path = dir.join("note.txt");
    xcr_durable_fs::write_synced(&path, b"kept").map_err(|e| format!("xcr-durable-fs: {e}"))?;
    let got = std::fs::read(&path).map_err(|e| format!("xcr-durable-fs: {e}"))?;
    if got != b"kept" {
        return Err("xcr-durable-fs did not read back what it wrote".to_owned());
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok("component xcr-durable-fs write_read_back".to_owned())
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
