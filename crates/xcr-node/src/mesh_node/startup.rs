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

//! Starting a mesh peer: opening the data folder and ledger, building `NodeState` and running the loop.

use super::*;

/// Drops announcements and memos of stealth outputs that are already claimed, so a restart never
/// brings spent entries back into the `32,768`-entry announcement cap
/// (`docs/LONG_TERM_SUSTAINABILITY.md` item 9).
pub(super) fn prune_spent_stealth_entries(
    ledger: &PersistentLedger,
    announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    memos: &mut BTreeMap<Address, Vec<u8>>,
) {
    let unspent = |addr: &Address| ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero());
    announcements.retain(|addr, _| unspent(addr));
    memos.retain(|addr, _| unspent(addr));
}

/// Runs a live distributed P2P Credits node (`xcr-node peer`).
pub fn run_mesh_peer(cfg: MeshPeerConfig) -> io::Result<()> {
    run_mesh_peer_with_reward_pubkey(cfg, None)
}

/// Runs a live distributed P2P Credits node crediting epoch rewards to `reward_pubkey_override`
/// (allowing `xcr-desktop` to mine directly into an `XCRENC01`-encrypted user wallet).
pub fn run_mesh_peer_with_reward_pubkey(
    cfg: MeshPeerConfig,
    reward_pubkey_override: Option<PublicKey>,
) -> io::Result<()> {
    fs::create_dir_all(&cfg.data_dir)?;
    check_data_folder_network(&cfg.data_dir, cfg.network)?;
    let identity = load_or_create_node_identity(&cfg.data_dir)?;
    let local_address = identity.address();
    let local_val_pk = identity.validator_public_key();
    let local_reward_pk = match reward_pubkey_override {
        Some(pk) => pk,
        None => load_or_create_miner_wallet_pubkey(&cfg.data_dir, cfg.network)?,
    };

    let wal_path = cfg.data_dir.join("credit.wal");
    let ledger = PersistentLedger::open(&wal_path)?;
    // The money rules (`docs/UPGRADES.md` §12): a ledger holding more than the emission
    // schedule allows is never run on.
    xcr_kernel::money::check_issued_within_schedule(
        cfg.network,
        u128::from(ledger.circulating_supply.bits()) + u128::from(ledger.total_burned.bits()),
        ledger.latest_epoch,
    )
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {e}", wal_path.display()),
        )
    })?;
    let mut stealth_announcements = load_stealth_announcements(&cfg.data_dir);
    let mut stealth_memos = load_stealth_memos(&cfg.data_dir);
    prune_spent_stealth_entries(&ledger, &mut stealth_announcements, &mut stealth_memos);
    // Content-addressed directory of published stealth addresses (short codes, `xcrsid1_`).
    let stealth_directory = load_stealth_directory(&cfg.data_dir);
    // Ids recently asked of peers, so a lookup miss is relayed at most every few seconds.
    let stealth_id_requests: BTreeMap<Hash32, Instant> = BTreeMap::new();

    let mut endpoint = UdpQuicEndpoint::bind(cfg.bind_addr, 0x7270_0001, Duration::from_millis(4))?;
    endpoint.spawn_receive_thread()?;
    let actual_bind = endpoint.local_addr();
    let _ = fs::write(
        cfg.data_dir.join(xcr_secrets::BOUND_PORT_FILE),
        actual_bind.port().to_string(),
    );
    let raw_admin_token = xcr_secrets::load_or_create_admin_token(&cfg.data_dir)?;
    if let Err(e) = xcr_secrets::register_local_admin_token(actual_bind.port(), raw_admin_token) {
        eprintln!(
            "note: no per-user copy of the admin cookie ({e}); local commands need --admin-cookie {}",
            cfg.data_dir.join(xcr_secrets::ADMIN_COOKIE_FILE).display()
        );
    }
    let admin_token = xcr_secrets::ZeroizingSeed::new(raw_admin_token);

    let dht = KademliaRoutingTable::new(local_address);
    let nat_detector = NatDetector::new(actual_bind);
    let mut pending_handshakes: BTreeMap<SocketAddr, (InitiatorHandshake, Instant)> =
        BTreeMap::new();
    // Handshakes are for this network and run only, and both sides sign that.
    let inbound_handshakes = InboundHandshakes::new(handshake_network_id(
        cfg.network.chain_id(),
        cfg.network.run(),
    ));
    let sessions: BTreeMap<SocketAddr, EstablishedPeer> = BTreeMap::new();
    // Every peer identity heard from in the last 24 hours, for the "seen" count.
    let peers_seen: BTreeMap<Address, Instant> = BTreeMap::new();
    let last_peer_sweep = Instant::now();
    // Seeds are keyed as the transport reports senders: IPv4-mapped IPv6 unwrapped to IPv4.
    let mut known_targets: BTreeSet<SocketAddr> = cfg
        .seed_peers
        .iter()
        .map(|&a| xcr_net::canonical_peer_addr(a))
        .collect();
    // Peers from last time come first in importance: with them, the seed list isn't needed.
    known_targets.extend(load_saved_peers(&cfg.data_dir));
    // Anchors from last time: long-standing peers this node dialled. They are dialled before
    // anything else below, and the transport never evicts them for newcomers.
    let mut anchors = AnchorSet::load(&cfg.data_dir, Instant::now());
    anchors.forget(&actual_bind);
    known_targets.extend(anchors.addrs());
    known_targets.remove(&actual_bind);

    let mut rules = match cfg.rules.clone() {
        None => RuleSchedule::for_network(cfg.network),
        Some(s) if s.network() == cfg.network => s,
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the rule schedule given is for a different network",
            ));
        }
    };
    install_persisted_signal_tally(&mut rules, &ledger);
    let active_epoch = if ledger.circulating_supply.is_zero() {
        EpochId(0)
    } else {
        EpochId(ledger.latest_epoch.0 + 1)
    };
    let mut active_epoch_seed = derive_epoch_seed(cfg.network, active_epoch, &Hash32::ZERO);
    let mut standby_locked = cfg.network == NetworkProfile::Mainnet
        && ledger.circulating_supply.is_zero()
        && ledger.latest_epoch == EpochId(0);
    // Mainnet leaves standby in exactly one way: a Bitcoin header chain that
    // `VerifiableGenesisBeacon::from_mainnet_bitcoin_chain` accepts against the checkpoint
    // compiled into this release. A proof kept from an earlier run is checked again like any
    // other; a bare block hash (the old `genesis_beacon.txt` and `--genesis-beacon`) unlocks
    // nothing.
    let mut genesis_proof: Option<GenesisUnlock> = None;
    let beacon_file = cfg.data_dir.join("genesis_beacon.txt");
    let genesis_headers_file = cfg.data_dir.join("genesis_headers.bin");
    if cfg.network == NetworkProfile::Mainnet
        && let Ok(raw_hdrs) = fs::read(&genesis_headers_file)
        && let Some(proof) = BitcoinGenesisChainProof::from_bytes(&raw_hdrs)
        && let Ok((b, crossing)) =
            VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(current_unix_secs(), &proof)
    {
        if standby_locked {
            active_epoch_seed = b.derive_epoch0_seed();
            standby_locked = false;
        }
        // Kept after `Epoch 0` too, to answer peers that join later.
        genesis_proof = Some(GenesisUnlock {
            proof: proof.canonical(&crossing),
            crossing_hash: crossing.block_hash,
        });
    }
    let btc_proof_rx = if standby_locked && MAINNET_BTC_GENESIS_CHECKPOINT.is_some() {
        let (tx, rx) = mpsc::channel::<BitcoinGenesisChainProof>();
        thread::spawn(move || {
            loop {
                if current_unix_secs() >= MAINNET_GENESIS_UNIX
                    && let Some(proof) =
                        crate::vault_and_legacy::try_fetch_mainnet_bitcoin_genesis_chain()
                {
                    let _ = tx.send(proof);
                    break;
                }
                thread::sleep(Duration::from_secs(30));
            }
        });
        Some(rx)
    } else {
        None
    };

    let lan_beacon =
        if cfg.network != NetworkProfile::LocalDevnet && !cfg.bind_addr.ip().is_loopback() {
            LanRendezvousBeacon::bind_multicast(
                cfg.network.chain_id(),
                cfg.network.run(),
                local_address,
                identity.static_pub(),
                actual_bind.port(),
            )
            .ok()
        } else {
            None
        };

    let (last_seal_time_unix, last_seal_shares) = load_last_seal_shares(&cfg.data_dir);
    let mut share_dag =
        new_share_dag_with_history(&rules, active_epoch, active_epoch_seed, &last_seal_shares);
    // Maps validator `author` -> `(validator_pubkey, miner_reward_pocket_pubkey)`.
    let mut share_meta: BTreeMap<Address, (PublicKey, PublicKey)> = BTreeMap::new();
    let non_equivocation_locks: BTreeMap<(Address, u64), Hash32> = BTreeMap::new();
    let payment_guards = payment_guards::PaymentGuards::load(&cfg.data_dir);
    let mut committee: Option<QuorumCommittee> = None;
    let mut endurance_pool = SecurityEndurancePool::new();
    let mut unsettled_fee_bits: i64 = 0;
    let boot_instant = Instant::now();
    let epoch_started_at = boot_instant;
    let mut has_mined_current_epoch = false;
    let awaiting_initial_sync = !known_targets.is_empty();
    let wan_sync = InFlightWanSync::default();
    let failed_sync_peers: BTreeMap<SocketAddr, Instant> = BTreeMap::new();

    // Bootstrap seed node (no `--seed` flags) mines its Genesis Epoch-0 PoNC share immediately:
    if !standby_locked && !awaiting_initial_sync && active_epoch == EpochId(0) {
        let r0 = rules.rules_at(EpochId(0));
        let sig0 = rules.share_signal_bits_at(EpochId(0));
        let own_share = ComputeShare::mine_cpu_share_with_signals(
            EpochId(0),
            &active_epoch_seed,
            local_address,
            own_share_reward(r0, &local_reward_pk),
            vec![],
            0,
            sig0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        share_dag
            .submit_share(own_share)
            .expect("valid local genesis share");
        share_meta.insert(local_address, (local_val_pk, local_reward_pk));
        has_mined_current_epoch = true;
    }

    let bg_ponc_pool =
        BackgroundPoncPool::spawn(local_address, cfg.epoch_interval >= Duration::from_secs(5));
    bg_ponc_pool.sync_epoch(
        active_epoch,
        active_epoch_seed,
        own_share_reward(rules.rules_at(active_epoch), &local_reward_pk),
        rules.share_signal_bits_at(active_epoch),
        share_dag.min_difficulty_q8,
        rules.rules_at(active_epoch),
        !standby_locked && !awaiting_initial_sync,
    );
    let bg_gpu_zk_pool =
        BackgroundGpuZkPool::spawn(local_address, cfg.epoch_interval >= Duration::from_secs(5));
    let epoch_start_tx_count = ledger.finalized_txs.len();

    let next_vote_req_id = 1u64;
    let pending_votes: BTreeMap<u64, PendingQuorumRequest> = BTreeMap::new();
    // Adaptive batched voting (D6): votes this validator owes, waiting for the next signature.
    let vote_queue: Vec<QueuedVote> = Vec::new();
    let vote_queue_since: Option<Instant> = None;
    let vote_cache = VerifiedVoteCache::default();
    let committee_history: VecDeque<QuorumCommittee> = VecDeque::new();
    // Hybrid validator key bundles (§6.3), needed to check votes. Seeded with our own.
    let mut validator_bundles: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
    // Restore the epoch state the log doesn't hold, if it belongs to the epoch the log
    // resumes in. A peer that syncs afterwards replaces it with the network's state.
    if active_epoch > EpochId(0)
        && let Some(saved) = load_epoch_state(&cfg.data_dir)
        && saved.active_epoch == active_epoch
    {
        active_epoch_seed = saved.active_epoch_seed;
        share_dag =
            new_share_dag_with_history(&rules, active_epoch, active_epoch_seed, &last_seal_shares);
        endurance_pool.balance = saved.endurance_balance;
        unsettled_fee_bits = saved.unsettled_fee_bits;
        for b in saved.bundles {
            let addr = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: b.commitment(),
            }
            .to_address();
            validator_bundles.insert(addr, b);
        }
        if !saved.members.is_empty() {
            committee = Some(QuorumCommittee::new(active_epoch, saved.members));
        }
    }
    // The chain of seals this node applied. The last one recorded is certified, so it, not the
    // epoch state file, says what the epoch's seed and committee are and what the Endurance
    // Pool holds. A node whose ledger is past Epoch 0 with no certified record of the seal that
    // opened its epoch (a data folder from before seals were recorded, or a damaged one) has no
    // committee it can trust and syncs the network's state, checking it from Epoch 0.
    let seal_chain = seal_chain_store::SealChainStore::open(
        &cfg.data_dir,
        cfg.network.chain_domain(),
        cfg.network,
        active_epoch,
    );
    let epoch0_seed = match seal_chain.genesis() {
        Some(genesis) => genesis.header.epoch_seed,
        None if active_epoch == EpochId(0) => active_epoch_seed,
        None => derive_epoch_seed(cfg.network, EpochId(0), &Hash32::ZERO),
    };
    if active_epoch > EpochId(0) {
        match seal_chain.last() {
            Some(last) if last.header.epoch.0 + 1 == active_epoch.0 => {
                active_epoch_seed = last.header.next_epoch_seed;
                endurance_pool.balance = last.header.endurance_after;
                let mut certified = last.elected_committee();
                for member in certified.members_missing_key_bundles() {
                    if let Some(bundle) = validator_bundles
                        .get(&member)
                        .or_else(|| seal_chain.bundles.get(&member))
                    {
                        certified.attach_key_bundle(bundle);
                    }
                }
                committee = Some(certified);
                share_dag = new_share_dag_with_history(
                    &rules,
                    active_epoch,
                    active_epoch_seed,
                    &last_seal_shares,
                );
            }
            _ => {
                eprintln!(
                    "[seal] no certified record of the seal that opened epoch {}: syncing the \
                     network's state",
                    active_epoch.0
                );
                committee = None;
            }
        }
    }
    let saved_epoch_state: Option<EpochStateSnapshot> = None;
    let epoch_state_writer = EpochStateWriter::spawn(cfg.data_dir.clone())?;
    let seal_snapshots = seal_snapshot_store::load_seal_snapshots(&cfg.data_dir, active_epoch);
    let seal_snapshot_writer = seal_snapshot_store::SealSnapshotWriter::spawn(&cfg.data_dir)?;
    // Ids start at a random point, so a restarted node's gossip isn't taken for duplicates.
    let gossip_outbox = GossipOutbox::new(u64::from_le_bytes(
        xcr_crypto::os_random_32()[..8].try_into().unwrap_or([1; 8]),
    ));
    validator_bundles.insert(local_address, identity.validator_key_bundle().clone());
    // Peers we have sent our own validator bundle to on their current session.
    let bundle_sent_to: BTreeSet<SocketAddr> = BTreeSet::new();
    let swap_offers: BTreeMap<Hash32, (u64, Vec<u8>)> = BTreeMap::new();
    // Key bundles don't change the state root (they hash to stored commitments), so their count
    // is part of the snapshot key.
    // Ids start at a random point, so a joiner can't mistake a restarted peer's new
    // snapshot for the one it was paging through.
    let sync_snapshots: SyncSnapshotCache<SyncSnapshotKey, SyncPages> = SyncSnapshotCache::new(
        u64::from_le_bytes(xcr_crypto::os_random_32()[..8].try_into().unwrap_or([1; 8])),
    );
    let chain = cfg.network.chain_domain();
    let bp_pool = BulletproofVerifierPool::new(chain);
    // Payments whose signature and Bulletproof have both been checked, keyed by id together
    // with the exact commitment and signature bytes.
    let verified_cache: BTreeMap<Hash32, ([u8; 32], Hash32)> = BTreeMap::new();
    let in_flight_peer_votes: BTreeMap<Hash32, Vec<(SocketAddr, u64)>> = BTreeMap::new();
    let in_flight_client_txs: BTreeSet<Hash32> = BTreeSet::new();
    let pool_book = PoolSpendBook::open(&cfg.data_dir);
    let mut commit_tracker = CommitTracker::open(&cfg.data_dir);
    commit_tracker.note_epoch_opened(active_epoch, last_seal_time_unix);
    let contract_ops = contract_ops::ContractOps::open(&cfg.data_dir);
    let mut handshake_counter = 1u64;
    let last_maintenance = Instant::now() - Duration::from_secs(1);
    let last_wal_flush = Instant::now();
    let last_anti_entropy = Instant::now();
    let last_peer_gossip = Instant::now() - Duration::from_secs(1);

    // Mainnet trusts only a pinned k-of-n release authority; without one its updater refuses
    // every release, with no unsigned fallback (docs/UPGRADES.md §11).
    let release_authority = crate::self_update::release_authority_for_network(cfg.network)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut swarm_updater = match release_authority {
        Some(authority) => crate::self_update::NodeSwarmUpdater::open(
            cfg.data_dir.clone(),
            local_address,
            crate::self_update::current_node_auto_update_mode(),
            authority,
        )
        .with_network(cfg.network),
        None => {
            eprintln!(
                "[self-update] WARNING: this Mainnet build has no pinned k-of-n release authority. \
                 Automatic updates are OFF and every release is refused. Install a release \
                 built after the key ceremony (docs/KEY_CEREMONY.md)."
            );
            crate::self_update::NodeSwarmUpdater::open_refusing(cfg.data_dir.clone(), local_address)
                .with_network(cfg.network)
        }
    };
    swarm_updater.adopt_ledger_handover(ledger.release_keys_retired_at_epoch());
    crate::self_update::mark_boot_healthy(&cfg.data_dir);

    println!(
        "READY bind={} peer_id={} state_root={}",
        actual_bind,
        local_address,
        ledger.state_merkle_root()
    );
    io::stdout().flush()?;
    eprintln!(
        "[upgrade] protocol version {} at epoch {} (this release knows up to {}); scheduled: {}",
        rules.rules_at(active_epoch).version,
        active_epoch.0,
        rules.max_known_version(),
        match rules.upcoming(active_epoch).as_slice() {
            [] => "none".to_owned(),
            ups => ups
                .iter()
                .map(|(v, e)| format!("v{v} at epoch {}", e.0))
                .collect::<Vec<_>>()
                .join(", "),
        }
    );

    // Anchors first, so they are the first handshakes in flight; then everyone else.
    let anchor_addrs = anchors.addrs();
    for &anchor in &anchor_addrs {
        endpoint.set_peer_protected(anchor, true);
    }
    let dial_order = anchor_addrs
        .iter()
        .chain(known_targets.iter().filter(|addr| !anchors.contains(addr)));
    for &seed_addr in dial_order {
        initiate_handshake(
            &mut endpoint,
            &identity,
            inbound_handshakes.network_id(),
            seed_addr,
            &mut pending_handshakes,
            &mut handshake_counter,
        )?;
    }

    let mut node = NodeState {
        active_epoch,
        active_epoch_seed,
        actual_bind,
        admin_token,
        awaiting_initial_sync,
        beacon_file,
        bg_gpu_zk_pool,
        bg_ponc_pool,
        boot_instant,
        bp_pool,
        btc_proof_rx,
        bundle_sent_to,
        cfg,
        chain,
        commit_tracker,
        committee,
        committee_history,
        dht,
        endpoint,
        endurance_pool,
        epoch_start_tx_count,
        epoch_started_at,
        epoch_state_writer,
        failed_sync_peers,
        genesis_headers_file,
        genesis_proof,
        genesis_proof_served: BTreeMap::new(),
        genesis_proof_asked: (Instant::now(), 0),
        gossip_outbox,
        handshake_counter,
        has_mined_current_epoch,
        identity,
        in_flight_client_txs,
        in_flight_peer_votes,
        inbound_handshakes,
        hello_backoff: BTreeMap::new(),
        saved_peers: Vec::new(),
        anchors,
        known_targets,
        rehandshake_at: BTreeMap::new(),
        lan_beacon,
        last_anti_entropy,
        last_maintenance,
        last_peer_gossip,
        last_peer_sweep,
        last_seal_shares,
        last_upgrade_warning: None,
        last_wal_flush,
        ledger,
        local_address,
        local_reward_pk,
        local_val_pk,
        main_loop_mine_epoch: active_epoch,
        main_loop_mine_nonce: active_epoch.0.wrapping_mul(131).wrapping_add(1),
        nat_detector,
        next_vote_req_id,
        non_equivocation_locks,
        peers_seen,
        pending_handshakes,
        pending_votes,
        pending_pool_votes: BTreeMap::new(),
        pool_book,
        rules,
        saved_epoch_state,
        seal: seal_agreement::SealAgreement::new(last_seal_time_unix),
        seal_chain,
        handovers: handovers::HandoverGossip::default(),
        epoch0_seed,
        seal_snapshots,
        seal_snapshot_writer,
        sessions,
        share_dag,
        share_meta,
        standby_locked,
        stealth_announcements,
        stealth_directory,
        stealth_id_requests,
        stealth_memos,
        swap_offers,
        contract_ops,
        sealed_stealth: None,
        payment_guards,
        last_reserve_request: None,
        swarm_updater,
        sync_snapshots,
        unsettled_fee_bits,
        validator_bundles,
        verified_cache,
        vote_cache,
        vote_queue,
        vote_queue_since,
        wan_sync,
    };
    node.restore_payment_guards();
    loop {
        match node.step()? {
            Flow::Continue => {}
            Flow::Stop => return Ok(()),
            Flow::UpgradeRestart(new_exe) => {
                // Drop `node` first so `endpoint` closes `bind_addr` and worker pools stop cleanly!
                drop(node);
                return crate::self_update::exec_or_spawn_updated_node(&new_exe);
            }
        }
    }
}
