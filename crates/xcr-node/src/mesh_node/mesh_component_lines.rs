/// White-box checks of the mesh modules, run from `mesh_node` so they can call each module's
/// own decisions. A module whose body is only the socket loop is named and not started.

use std::net::{IpAddr, Ipv4Addr};

pub(crate) fn mesh_component_lines() -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let dir = std::env::temp_dir().join(format!("xcr-release-suite-mesh-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("mesh probe folder: {e}"))?;

    lines.push(anchors_line());
    lines.push(client_rpc_line());
    lines.push(commits_line(&dir)?);
    lines.push(contract_ops_line());
    lines.push(contract_routing_line());
    lines.push(data_folder_line(&dir)?);
    lines.push(epoch_shares_line(&dir)?);
    lines.push(epoch_state_line(&dir)?);
    lines.push(fast_pay_line(&dir)?);
    lines.push(frames_line());
    lines.push(genesis_line());
    lines.push(gossip_line());
    lines.push(gpu_line());
    lines.push(handovers_line());
    lines.push(identity_line(&dir)?);
    lines.push(mine_line());
    lines.push(payment_guards_line(&dir)?);
    lines.push(payment_handlers_line());
    lines.push(payment_verify_line());
    lines.push(peer_handlers_line());
    lines.push(peers_line(&dir)?);
    lines.push(ponc_miner_line());
    lines.push(pool_handlers_line());
    lines.push(pool_spends_line());
    lines.push(rate_limits_line());
    lines.push(seal_agreement_line());
    lines.push(seal_apply_line(&dir)?);
    lines.push(seal_chain_line());
    lines.push(seal_snapshot_line());
    lines.push(side_log_line(&dir)?);
    lines.push(startup_line());
    lines.push(stealth_handlers_line());
    lines.push(stealth_store_line(&dir)?);
    lines.push(sync_handlers_line());
    lines.push(tick_line());
    lines.push(votes_line());
    lines.push(wan_sync_line());

    let _ = fs::remove_dir_all(&dir);
    Ok(lines)
}

fn anchors_line() -> String {
    let now = Instant::now();
    let bad = AnchorSet::from_text("not an anchor", now);
    let identity = xcr_types::hex_encode(&[0x11; 32]);
    let good = AnchorSet::from_text(&format!("1.1.1.1:9730 {identity}"), now);
    format!(
        "mesh.anchors bad={} good={}",
        bad.addrs().len(),
        good.addrs().len()
    )
}

fn client_rpc_line() -> String {
    "mesh.client_rpc socket-loop".to_owned()
}

fn commits_line(dir: &Path) -> Result<String, String> {
    let mut tracker = CommitTracker::open(dir);
    let missing = tracker.payment_day(EpochId(4));
    tracker.note_epoch_opened(EpochId(4), 1_700_000_000);
    let day = tracker.payment_day(EpochId(4));
    if missing.is_some() || day != Some(1_700_000_000 / 86_400) {
        return Err("mesh.commits dated a payment before its seal, or dated it on the wrong day".to_owned());
    }
    Ok(format!("mesh.commits missing=none day={}", day.unwrap()))
}

fn contract_ops_line() -> String {
    "mesh.contract_ops socket-loop".to_owned()
}

fn contract_routing_line() -> String {
    let read = NodeRpcRequest::GetPayChannels;
    let other = NodeRpcRequest::GetStatus;
    format!(
        "mesh.contract_routing pay_channels={} status={}",
        is_contract_request(&read),
        is_contract_request(&other)
    )
}

fn data_folder_line(dir: &Path) -> Result<String, String> {
    let fresh = dir.join("fresh-net");
    let wrong = dir.join("wrong-net");
    fs::create_dir_all(&fresh).map_err(|e| e.to_string())?;
    fs::create_dir_all(&wrong).map_err(|e| e.to_string())?;
    check_data_folder_network(&fresh, NetworkProfile::LocalDevnet)
        .map_err(|e| format!("mesh.data_folder: {e}"))?;
    fs::write(wrong.join(NETWORK_FILE), "mainnet run 1\n").map_err(|e| e.to_string())?;
    let refused = check_data_folder_network(&wrong, NetworkProfile::LocalDevnet).is_err();
    if !refused {
        return Err("mesh.data_folder accepted a folder from another network".to_owned());
    }
    Ok("mesh.data_folder fresh=accepted other_network=refused".to_owned())
}

fn epoch_shares_line(dir: &Path) -> Result<String, String> {
    let (time, shares) = load_last_seal_shares(dir);
    if time != 0 || !shares.is_empty() {
        return Err("mesh.epoch_shares invented a seal that was never saved".to_owned());
    }
    fs::write(dir.join(LAST_SEAL_SHARES_FILE), b"not-a-seal").map_err(|e| e.to_string())?;
    let (time, shares) = load_last_seal_shares(dir);
    if time != 0 || !shares.is_empty() {
        return Err("mesh.epoch_shares accepted a damaged share file".to_owned());
    }
    let _ = fs::remove_file(dir.join(LAST_SEAL_SHARES_FILE));
    Ok("mesh.epoch_shares missing=empty damaged=empty".to_owned())
}

fn epoch_state_line(dir: &Path) -> Result<String, String> {
    if load_epoch_state(dir).is_some() {
        return Err("mesh.epoch_state loaded a snapshot that was never saved".to_owned());
    }
    let snapshot = EpochStateSnapshot {
        active_epoch: EpochId(3),
        active_epoch_seed: Hash32([9; 32]),
        endurance_balance: Amount::ZERO,
        unsettled_fee_bits: 0,
        members: Vec::new(),
        bundles: Vec::new(),
    };
    save_epoch_state(dir, &snapshot).map_err(|e| format!("mesh.epoch_state: {e}"))?;
    let loaded = load_epoch_state(dir).ok_or("mesh.epoch_state did not read back its snapshot")?;
    if loaded.active_epoch != EpochId(3) {
        return Err("mesh.epoch_state read back a different epoch".to_owned());
    }
    Ok("mesh.epoch_state missing=none saved=3".to_owned())
}

fn fast_pay_line(dir: &Path) -> Result<String, String> {
    let ledger = PersistentLedger::open(dir.join("fast.wal")).map_err(|e| e.to_string())?;
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let vault = Transaction {
        id: Hash32([1; 32]),
        kind: TransactionKind::VaultQueueWithdrawal {
            vault_owner: Address::from_bytes([2; 32]),
            destination: Address::from_bytes([3; 32]),
            amount: Amount::from_bits(1),
            fee: Amount::from_bits(1),
            nonce: 0,
        },
        signature_bytes: Vec::new(),
    };
    let mut locks = BTreeMap::new();
    let not_fast = validate_fast_transfer_state(
        &chain,
        &vault,
        &[0; 32],
        &ledger,
        &mut locks,
        false,
        1,
        0,
        None,
    );
    let commitment = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&[4; 32]]);
    let fast = Transaction {
        id: Hash32([5; 32]),
        kind: TransactionKind::FastTransfer {
            from: Address::from_bytes([6; 32]),
            to_stealth: Address::from_bytes([7; 32]),
            stealth_view_tag: 1,
            amount: Amount::from_bits(1),
            fee: Amount::from_bits(1),
            nonce: 0,
            commitment,
            innocence_nullifier: None,
        },
        signature_bytes: Vec::new(),
    };
    let unknown = validate_fast_transfer_state(
        &chain,
        &fast,
        &[4; 32],
        &ledger,
        &mut locks,
        false,
        1,
        0,
        None,
    );
    let not_fast_ok = matches!(not_fast, Err(PaymentRejection::NotFastTransfer));
    let unknown_ok = matches!(unknown, Err(PaymentRejection::UnknownSender));
    if !not_fast_ok || !unknown_ok {
        return Err("mesh.fast_pay accepted a payment it should have refused".to_owned());
    }
    Ok("mesh.fast_pay vault=refused unknown_sender=refused".to_owned())
}

fn frames_line() -> String {
    let now = Instant::now();
    let heard = now.checked_sub(peers::REHANDSHAKE_SILENCE);
    let again = frames::should_rehandshake(now, 24, true, heard, None);
    let stranger = frames::should_rehandshake(now, 24, false, None, None);
    let short = frames::should_rehandshake(now, 8, true, None, None);
    format!("mesh.frames known={again} stranger={stranger} short={short}")
}

fn genesis_line() -> String {
    "mesh.genesis socket-loop".to_owned()
}

fn gossip_line() -> String {
    "mesh.gossip_outbox socket-loop".to_owned()
}

fn gpu_line() -> String {
    let _ = gpu_zk_device_name();
    let _ = local_gpu_zk_evals_per_sec();
    let _ = is_gpu_zk_boost_enabled();
    "mesh.gpu_prover read".to_owned()
}

fn handovers_line() -> String {
    "mesh.handovers socket-loop".to_owned()
}

fn identity_line(dir: &Path) -> Result<String, String> {
    let one = dir.join("id-a");
    let two = dir.join("id-b");
    fs::create_dir_all(&one).map_err(|e| e.to_string())?;
    fs::create_dir_all(&two).map_err(|e| e.to_string())?;
    let first = load_or_create_node_identity(&one).map_err(|e| format!("mesh.identity: {e}"))?;
    let again = load_or_create_node_identity(&one).map_err(|e| format!("mesh.identity: {e}"))?;
    let other = load_or_create_node_identity(&two).map_err(|e| format!("mesh.identity: {e}"))?;
    if first.address() != again.address() || first.address() == other.address() {
        return Err("mesh.identity did not keep one key per folder".to_owned());
    }
    fs::write(dir.join("miner.wallet"), b"nope").map_err(|e| e.to_string())?;
    let corrupt = load_or_create_miner_wallet_pubkey(dir, NetworkProfile::LocalDevnet);
    if corrupt.is_ok() {
        return Err("mesh.identity accepted a damaged miner wallet".to_owned());
    }
    Ok("mesh.identity reload=same other_folder=different damaged_wallet=refused".to_owned())
}

fn mine_line() -> String {
    "mesh.mine_and_vote socket-loop".to_owned()
}

fn payment_guards_line(dir: &Path) -> Result<String, String> {
    let ledger = PersistentLedger::open(dir.join("reserves.wal")).map_err(|e| e.to_string())?;
    let ready = check_reserves(&SealReserves::default(), &ledger);
    let behind = check_reserves(
        &SealReserves {
            pockets: vec![(Address::from_bytes([8; 32]), 1)],
            ..SealReserves::default()
        },
        &ledger,
    );
    if !ready.ready() || behind.ready() {
        return Err("mesh.payment_guards mis-read a seal's reserves".to_owned());
    }
    Ok("mesh.payment_guards empty=ready pocket_ahead_of_ledger=not_ready".to_owned())
}

fn payment_handlers_line() -> String {
    "mesh.payment_handlers socket-loop".to_owned()
}

fn payment_verify_line() -> String {
    let accepted = bulletproof_verdict(true);
    let refused = bulletproof_verdict(false);
    format!(
        "mesh.payment_verify proof_ok={} proof_bad={}",
        accepted.is_ok(),
        refused.is_err()
    )
}

fn peer_handlers_line() -> String {
    "mesh.peer_handlers socket-loop".to_owned()
}

fn peers_line(dir: &Path) -> Result<String, String> {
    let missing = load_saved_peers(dir);
    fs::write(dir.join(PEERS_FILE), "not-an-address\n127.0.0.1:9730\n").map_err(|e| e.to_string())?;
    let parsed = load_saved_peers(dir);
    if !missing.is_empty() || parsed.len() != 1 {
        return Err("mesh.peers kept a line that is not an address, or dropped a real one".to_owned());
    }
    let heard = peers_heard_within(&BTreeMap::new(), PEER_SEEN_WINDOW);
    Ok(format!("mesh.peers missing=0 parsed={} heard_empty={heard}", parsed.len()))
}

fn ponc_miner_line() -> String {
    format!(
        "mesh.ponc_miner one_core={} many_cores={}",
        default_miner_threads(1),
        default_miner_threads(64)
    )
}

fn pool_handlers_line() -> String {
    "mesh.pool_spend_handlers socket-loop".to_owned()
}

fn pool_spends_line() -> String {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let refused = PoolSpend::decode(&chain, &[]).is_none();
    let wide = member_vote_cap(1);
    let narrow = member_vote_cap(8);
    let id = Hash32([9; 32]);
    let digest = pool_spend_vote_digest(&chain, &id);
    let again = pool_spend_vote_digest(&chain, &id);
    format!(
        "mesh.pool_spends empty_refused={refused} cap_one={wide} cap_eight={narrow} digest_stable={}",
        digest == again
    )
}

fn rate_limits_line() -> String {
    clear_pocket_registration_counts();
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let now = Instant::now();
    let mut allowed = 0;
    for _ in 0..POCKET_REGISTRATIONS_PER_MINUTE + 2 {
        if pocket_registration_allowed(ip, now) {
            allowed += 1;
        }
    }
    format!(
        "mesh.rate_limits allowed={allowed} cap={POCKET_REGISTRATIONS_PER_MINUTE}"
    )
}

fn seal_agreement_line() -> String {
    let (short, long) = seal_agreement::release_known_work_grace();
    format!("mesh.seal_agreement grace_short={short}s grace_long={long}s")
}

fn seal_apply_line(dir: &Path) -> Result<String, String> {
    let ledger = PersistentLedger::open(dir.join("supply.wal")).map_err(|e| e.to_string())?;
    let supply = supply_before_seal(&ledger);
    if !supply.circulating.is_zero() || !supply.burned.is_zero() {
        return Err("mesh.seal_apply saw money in an empty ledger".to_owned());
    }
    Ok("mesh.seal_apply empty_circulating=0 empty_burned=0".to_owned())
}

fn seal_chain_line() -> String {
    let not_a_link = seal_chain_store::item_link(SyncItem::FinalizedTx(Hash32([1; 32]))).is_none();
    format!("mesh.seal_chain_store finalized_tx_is_link={}", !not_a_link)
}

fn seal_snapshot_line() -> String {
    let bad = seal_snapshot_store::decode_snapshot(&[]).is_none();
    let magic = seal_snapshot_store::decode_snapshot(b"not a snapshot and not long enough!!").is_none();
    format!("mesh.seal_snapshot_store empty_refused={bad} garbage_refused={magic}")
}

fn side_log_line(dir: &Path) -> Result<String, String> {
    let path = dir.join("probe.side");
    fs::write(&path, b"BADMAGIC more").map_err(|e| e.to_string())?;
    let (_log, bodies) = side_log::SideLog::open(path, *b"GOODMAG1", "XCR.RELEASE.SUITE");
    if !bodies.is_empty() {
        return Err("mesh.side_log read records from a file with the wrong magic".to_owned());
    }
    let fresh = dir.join("probe-fresh.side");
    let (mut log, bodies) = side_log::SideLog::open(fresh.clone(), *b"GOODMAG1", "XCR.RELEASE.SUITE");
    if !bodies.is_empty() {
        return Err("mesh.side_log invented records".to_owned());
    }
    log.append(b"one");
    let (_log, bodies) = side_log::SideLog::open(fresh, *b"GOODMAG1", "XCR.RELEASE.SUITE");
    if bodies != vec![b"one".to_vec()] {
        return Err("mesh.side_log did not read back the record it wrote".to_owned());
    }
    Ok("mesh.side_log bad_magic=empty append=read_back".to_owned())
}

fn startup_line() -> String {
    "mesh.startup socket-loop".to_owned()
}

fn stealth_handlers_line() -> String {
    "mesh.stealth_handlers socket-loop".to_owned()
}

fn stealth_store_line(dir: &Path) -> Result<String, String> {
    let mut directory = BTreeMap::new();
    if accept_stealth_address(&mut directory, dir, &[]).is_some() {
        return Err("mesh.stealth_store accepted an empty stealth address".to_owned());
    }
    let keys = xcr_crypto::StealthKeypair::from_seed(&[0x44; 32]);
    let bytes = keys.meta_address().to_bytes();
    let first = accept_stealth_address(&mut directory, dir, &bytes);
    let second = accept_stealth_address(&mut directory, dir, &bytes);
    match (first, second) {
        (Some((_, true)), Some((_, false))) => {}
        _ => return Err("mesh.stealth_store did not keep one copy of a stealth address".to_owned()),
    }
    Ok("mesh.stealth_store empty=refused first=stored second=already".to_owned())
}

fn sync_handlers_line() -> String {
    "mesh.sync_handlers socket-loop".to_owned()
}

fn tick_line() -> String {
    "mesh.tick socket-loop".to_owned()
}

fn votes_line() -> String {
    let committee = QuorumCommittee::new(EpochId(1), Vec::new());
    let found = committee_for_epoch(&Some(committee), &VecDeque::new(), EpochId(1)).is_some();
    let missing = committee_for_epoch(&None, &VecDeque::new(), EpochId(1)).is_none();
    format!("mesh.votes this_epoch={found} no_committee={missing}")
}

fn wan_sync_line() -> String {
    let empty = parse_synced_contracts(&[]).map(|v| v.len());
    let bad = parse_synced_contracts(&[vec![0xff]]).is_none();
    format!("mesh.wan_sync empty={empty:?} bad_record_refused={bad}")
}
