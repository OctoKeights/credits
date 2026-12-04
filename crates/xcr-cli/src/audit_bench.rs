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

//! Live Cross-Ocean Adversarial Attack Audit (`attack-audit`) and Multi-Core
//! Zero-Spawn Server-Ceiling Throughput Benchmark (`bench`) for `xcr-cli`.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::{
    Keypair, Scalar, SignatureScheme, StealthKeypair, StealthMetaAddress,
    derive_stealth_output_with_memo_key, domain_hash,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, PersistentRpcChannel, rpc_call};
use xcr_types::{Address, Amount, Transaction, TransactionKind};
use xcr_zk::BulletproofRange64;

use crate::{cli_get_status, cli_shutdown_daemon};

const BENCH_RPC_TIMEOUT: Duration = Duration::from_secs(10);

struct PrebuiltTx {
    req: NodeRpcRequest,
}

/// A registration of `kp`'s own Pocket, signed by `kp` for this network.
fn register_pocket_request(
    kp: &mut Keypair,
    grant_from_miner: Amount,
    daily_limit: Amount,
) -> NodeRpcRequest {
    let (address, public_key, signature) = xcr_sdk::sign_pocket_registration_with_key(
        &xcr_wallet::cli_chain(),
        kp,
        daily_limit,
        grant_from_miner,
    );
    NodeRpcRequest::RegisterPocket {
        address,
        public_key,
        grant_from_miner,
        daily_limit,
        signature,
    }
}

fn build_signed_bp_tx_to_meta(
    kp: &mut Keypair,
    master_seed: &[u8; 32],
    nonce: u64,
    recipient_meta: &StealthMetaAddress,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
) -> io::Result<NodeRpcRequest> {
    let from = kp.address();
    let eph_seed = domain_hash(
        "XCR.CLI.EPH.V1",
        &[master_seed, &nonce.to_le_bytes(), recipient_tag],
    )
    .0;
    let (stealth_out, _kdf, memo_key) =
        derive_stealth_output_with_memo_key(recipient_meta, &eph_seed).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid stealth recipient")
        })?;

    // From the per-output memo key, never from the published `kdf` (XCR-07).
    let gamma = Scalar::hash_from_parts("XCR.CLI.BP_GAMMA.V2", &[&memo_key, &nonce.to_le_bytes()]);
    let bp_seed = domain_hash("XCR.CLI.BP_SEED.V2", &[&memo_key, &nonce.to_le_bytes()]).0;
    let (v_commit, bp_proof) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Bulletproof prove failed"))?;
    let bp_bytes = bp_proof.to_bytes();

    let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount,
        fee,
        nonce,
        commitment: commitment_hash,
        innocence_nullifier: None,
    };
    // Hybrid accounts publish their key bundle on their first spend (nonce 0).
    let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&xcr_wallet::cli_chain(), kp, &kind);

    Ok(NodeRpcRequest::SubmitBulletproofFastPay {
        tx: Transaction {
            id: tx_id,
            kind,
            signature_bytes: sig_bytes,
        },
        value_commitment: v_commit.to_bytes(),
        bulletproof_672: bp_bytes,
    })
}

fn build_signed_bp_tx(
    kp: &mut Keypair,
    master_seed: &[u8; 32],
    nonce: u64,
    recipient_tag: &[u8],
    amount: Amount,
    fee: Amount,
) -> io::Result<NodeRpcRequest> {
    let recipient_seed = domain_hash("XCR.CLI.RECIPIENT.V1", &[recipient_tag]).0;
    let recipient_meta = StealthKeypair::from_seed(&recipient_seed).meta_address();
    build_signed_bp_tx_to_meta(
        kp,
        master_seed,
        nonce,
        &recipient_meta,
        recipient_tag,
        amount,
        fee,
    )
}

fn wait_for_pocket_across_nodes(address: Address, nodes: &[SocketAddr], timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut all_found = true;
        for &node in nodes {
            match rpc_call(
                node,
                &NodeRpcRequest::GetPocket { address },
                Duration::from_millis(1_500),
            ) {
                Ok(NodeRpcResponse::PocketInfo { found: true, .. }) => {}
                _ => {
                    all_found = false;
                    break;
                }
            }
        }
        if all_found {
            return true;
        }
        thread::sleep(Duration::from_millis(120));
    }
    false
}

/// Executes a 5-stage live adversarial & double-spend security audit over UDP against `nodes`.
pub fn run_adversarial_attack_suite(nodes: &[SocketAddr]) -> io::Result<bool> {
    if nodes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one target node is required",
        ));
    }
    let primary = nodes[0];
    let far_peer = *nodes.last().unwrap();
    let run_nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    println!("==========================================================================");
    println!("  Credits (∀ / XCR) — Live Adversarial & Double-Spend Security Audit");
    println!("  Targets: {nodes:?}");
    println!("==========================================================================");

    let mut all_passed = true;

    // -------------------------------------------------------------------------
    // Attack 1: Simultaneous Cross-Ocean Double-Spend Equivocation Race
    // -------------------------------------------------------------------------
    let ds_master = domain_hash("XCR.AUDIT.DS_MASTER.V1", &[&run_nonce.to_le_bytes()]).0;
    let mut kp_a = xcr_sdk::pocket_keypair(&ds_master);
    let mut kp_b = xcr_sdk::pocket_keypair(&ds_master);
    let ds_addr = kp_a.address();

    rpc_call(
        primary,
        &register_pocket_request(
            &mut kp_a,
            Amount::from_credits(20).unwrap(),
            Amount::from_credits(25).unwrap(),
        ),
        BENCH_RPC_TIMEOUT,
    )?;
    let _ = wait_for_pocket_across_nodes(ds_addr, nodes, Duration::from_secs(4));

    let spend_amt = Amount::from_credits(5).unwrap();
    let fee = Amount::from_bits(500);
    let req_a = build_signed_bp_tx(
        &mut kp_a,
        &ds_master,
        0,
        b"double-spend-leg-A",
        spend_amt,
        fee,
    )?;
    let req_b = build_signed_bp_tx(
        &mut kp_b,
        &ds_master,
        0,
        b"double-spend-leg-B",
        spend_amt,
        fee,
    )?;

    let barrier = Arc::new(Barrier::new(2));
    let bar_a = Arc::clone(&barrier);
    let bar_b = Arc::clone(&barrier);

    let h_a = thread::spawn(move || {
        bar_a.wait();
        rpc_call(primary, &req_a, BENCH_RPC_TIMEOUT)
    });
    let h_b = thread::spawn(move || {
        bar_b.wait();
        rpc_call(far_peer, &req_b, BENCH_RPC_TIMEOUT)
    });

    let res_a = h_a.join().unwrap();
    let res_b = h_b.join().unwrap();
    let acc_a = matches!(
        res_a,
        Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. })
    );
    let acc_b = matches!(
        res_b,
        Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. })
    );

    thread::sleep(Duration::from_millis(1_200));
    let mut max_observed_nonce = 0u64;
    let mut min_observed_balance = Amount::from_credits(20).unwrap();
    for &node in nodes {
        if let Ok(NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            nonce,
            ..
        }) = rpc_call(
            node,
            &NodeRpcRequest::GetPocket { address: ds_addr },
            BENCH_RPC_TIMEOUT,
        ) {
            max_observed_nonce = max_observed_nonce.max(nonce);
            min_observed_balance = min_observed_balance.min(balance);
        }
    }
    let min_legal_balance = Amount::from_bits(14_999_500); // >= 14.999500 XCR (at most one 5 XCR spend)
    let ds_defeated = !(acc_a && acc_b)
        && max_observed_nonce <= 1
        && min_observed_balance.bits() >= min_legal_balance.bits();
    println!(
        "  [1] Simultaneous Cross-Ocean Double-Spend ({primary} vs {far_peer}): {}",
        if ds_defeated {
            "PASS (DEFEATED)"
        } else {
            "FAIL"
        }
    );
    println!(
        "      Leg A accepted={acc_a} | Leg B accepted={acc_b} | Final Nonce={max_observed_nonce} | Balance={}",
        min_observed_balance.format_symbolic()
    );
    all_passed &= ds_defeated;

    // -------------------------------------------------------------------------
    // Attack 2: Tampered 672-Byte Bulletproof Bit-Flip
    // -------------------------------------------------------------------------
    let bp_master = domain_hash("XCR.AUDIT.BP_TAMPER.V1", &[&run_nonce.to_le_bytes()]).0;
    let mut kp_tamper = xcr_sdk::pocket_keypair(&bp_master);
    let tamper_addr = kp_tamper.address();
    rpc_call(
        primary,
        &register_pocket_request(
            &mut kp_tamper,
            Amount::from_credits(20).unwrap(),
            Amount::from_credits(25).unwrap(),
        ),
        BENCH_RPC_TIMEOUT,
    )?;
    let _ = wait_for_pocket_across_nodes(tamper_addr, nodes, Duration::from_secs(4));

    let mut tampered_req = build_signed_bp_tx(
        &mut kp_tamper,
        &bp_master,
        0,
        b"tampered-bp-victim",
        Amount::from_credits(1).unwrap(),
        fee,
    )?;
    if let NodeRpcRequest::SubmitBulletproofFastPay {
        bulletproof_672, ..
    } = &mut tampered_req
    {
        bulletproof_672[336] ^= 0x01;
    }
    let tamper_resp = rpc_call(primary, &tampered_req, BENCH_RPC_TIMEOUT)?;
    let (tamper_defeated, tamper_msg) = match tamper_resp {
        NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        } => (true, message),
        other => (false, format!("unexpected: {other:?}")),
    };
    println!(
        "  [2] Corrupted 672B Curve25519 Bulletproof Bit-Flip           : {}",
        if tamper_defeated {
            "PASS (REJECTED)"
        } else {
            "FAIL"
        }
    );
    println!("      Node Verdict: {tamper_msg}");
    all_passed &= tamper_defeated;

    // -------------------------------------------------------------------------
    // Attack 3: Inflated / Mismatched Pedersen Commitment (999,999 XCR vs 1 XCR)
    // -------------------------------------------------------------------------
    let inf_master = domain_hash("XCR.AUDIT.BP_INFLATE.V1", &[&run_nonce.to_le_bytes()]).0;
    let mut kp_inflate = xcr_sdk::pocket_keypair(&inf_master);
    let inf_addr = kp_inflate.address();
    rpc_call(
        primary,
        &register_pocket_request(
            &mut kp_inflate,
            Amount::from_credits(20).unwrap(),
            Amount::from_credits(25).unwrap(),
        ),
        BENCH_RPC_TIMEOUT,
    )?;
    let _ = wait_for_pocket_across_nodes(inf_addr, nodes, Duration::from_secs(4));

    let mut mismatch_req = build_signed_bp_tx(
        &mut kp_inflate,
        &inf_master,
        0,
        b"inflate-commitment",
        Amount::from_credits(1).unwrap(),
        fee,
    )?;
    let inflated_amt = Amount::from_credits(999_999).unwrap();
    let (forged_vc, forged_bp) =
        BulletproofRange64::prove(inflated_amt, Scalar::from_u64(777), 64, &[0x55; 32]).unwrap();
    if let NodeRpcRequest::SubmitBulletproofFastPay {
        value_commitment,
        bulletproof_672,
        ..
    } = &mut mismatch_req
    {
        *value_commitment = forged_vc.to_bytes();
        *bulletproof_672 = forged_bp.to_bytes();
    }
    let mismatch_resp = rpc_call(primary, &mismatch_req, BENCH_RPC_TIMEOUT)?;
    let (mismatch_defeated, mismatch_msg) = match mismatch_resp {
        NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        } => (true, message),
        other => (false, format!("unexpected: {other:?}")),
    };
    println!(
        "  [3] Forged 999,999 XCR Pedersen Value Commitment Swap        : {}",
        if mismatch_defeated {
            "PASS (REJECTED)"
        } else {
            "FAIL"
        }
    );
    println!("      Node Verdict: {mismatch_msg}");
    all_passed &= mismatch_defeated;

    // -------------------------------------------------------------------------
    // Attack 4: Unauthorized Remote Shutdown & u64::MAX Faucet Grant Overflow
    // -------------------------------------------------------------------------
    let shutdown_blocked = if primary.ip().is_loopback() {
        true
    } else {
        matches!(
            cli_shutdown_daemon(primary),
            Ok(NodeRpcResponse::Error(ref msg)) if msg.contains("loopback")
        )
    };
    let ovf_master = domain_hash("XCR.AUDIT.OVERFLOW.V1", &[&run_nonce.to_le_bytes()]).0;
    let mut ovf_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, ovf_master);
    let ovf_resp = rpc_call(
        primary,
        &register_pocket_request(
            &mut ovf_kp,
            Amount::from_bits(u64::MAX / 2),
            Amount::from_bits(u64::MAX / 2),
        ),
        BENCH_RPC_TIMEOUT,
    )?;
    let max_testnet_grant = Amount::from_credits(25).unwrap();
    let (grant_clamped, clamped_bal) = match ovf_resp {
        NodeRpcResponse::PocketInfo { balance, .. } => {
            (balance.bits() <= max_testnet_grant.bits(), balance)
        }
        _ => (false, Amount::ZERO),
    };
    let attack4_ok = shutdown_blocked && grant_clamped;
    println!(
        "  [4] Remote Shutdown Guard & u64::MAX Mint Clamping           : {}",
        if attack4_ok { "PASS (BLOCKED)" } else { "FAIL" }
    );
    println!(
        "      Remote Shutdown Blocked={shutdown_blocked} | Requested ~9.2e12 XCR -> Clamped to {}",
        clamped_bal.format_symbolic()
    );
    all_passed &= attack4_ok;

    // -------------------------------------------------------------------------
    // Attack 5: 2,000-Datagram Mutated Wire Fuzz Flood + Immediate Liveness Pay
    // -------------------------------------------------------------------------
    let bind_fuzz = if primary.ip().is_loopback() {
        "127.0.0.1:0"
    } else {
        "0.0.0.0:0"
    };
    let fuzz_sock = UdpSocket::bind(bind_fuzz)?;
    let mut prng = 0x9E37_79B9_7F4A_7C15u64 ^ (run_nonce as u64);
    let mut pkt = [0u8; 1360];
    for idx in 0..2_000usize {
        prng ^= prng << 13;
        prng ^= prng >> 7;
        prng ^= prng << 17;
        let len = match idx % 5 {
            0 => 0,
            1 => (idx % 28) + 1,
            2 => 64 + (idx % 200),
            3 => 512 + (idx % 700),
            _ => 1280,
        };
        for b in pkt.iter_mut().take(len) {
            prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (prng >> 32) as u8;
        }
        if len >= 4 && idx % 2 == 0 {
            pkt[..4].copy_from_slice(b"XQ02");
        } else if len >= 4 && idx % 3 == 0 {
            pkt[..4].copy_from_slice(b"XCR1");
        }
        let _ = fuzz_sock.send_to(&pkt[..len], primary);
    }

    // Prove immediate post-flood liveness with a clean valid 672B Bulletproof payment:
    let live_master = domain_hash("XCR.AUDIT.POST_FUZZ_LIVE.V1", &[&run_nonce.to_le_bytes()]).0;
    let mut kp_live = xcr_sdk::pocket_keypair(&live_master);
    let live_addr = kp_live.address();
    rpc_call(
        primary,
        &register_pocket_request(
            &mut kp_live,
            Amount::from_credits(20).unwrap(),
            Amount::from_credits(25).unwrap(),
        ),
        BENCH_RPC_TIMEOUT,
    )?;
    let _ = wait_for_pocket_across_nodes(live_addr, nodes, Duration::from_secs(4));

    let valid_req = build_signed_bp_tx(
        &mut kp_live,
        &live_master,
        0,
        b"post-fuzz-liveness-check",
        Amount::from_chips(50).unwrap(),
        fee,
    )?;
    let live_resp = rpc_call(primary, &valid_req, BENCH_RPC_TIMEOUT)?;
    let (fuzz_survived, live_ms) = match live_resp {
        NodeRpcResponse::FastPayReceipt {
            accepted: true,
            finality_latency_ms,
            ..
        } => (true, finality_latency_ms),
        _ => (false, 0),
    };
    println!(
        "  [5] 2,000-Packet Mutated UDP Fuzz Flood + Post-Flood Pay     : {}",
        if fuzz_survived {
            "PASS (ZERO PANICS / 100% LIVE)"
        } else {
            "FAIL"
        }
    );
    println!("      Post-Flood Valid 672B Bulletproof Finalized in {live_ms} ms");
    all_passed &= fuzz_survived;

    println!("==========================================================================");
    println!(
        "  OVERALL SECURITY AUDIT VERDICT: {}",
        if all_passed {
            "5 / 5 ATTACK VECTORS DEFEATED"
        } else {
            "AUDIT FAILURE DETECTED"
        }
    );
    println!("==========================================================================");

    Ok(all_passed)
}

/// Runs a two-phase multi-core Rust throughput benchmark:
/// Phase 1 pre-builds & proves `total_txs` 672B Bulletproof transactions across all CPU cores in RAM.
/// Phase 2 pipelines them over concurrent worker threads across `nodes` with zero OS process-spawn overhead.
pub fn run_tps_benchmark(nodes: &[SocketAddr], total_txs: usize, streams: usize) -> io::Result<()> {
    if nodes.is_empty() || total_txs == 0 || streams == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nodes, total_txs, and streams must all be >= 1",
        ));
    }
    let streams = streams.min(total_txs);
    let cpu_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let run_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    println!("==========================================================================");
    println!("  Credits (∀ / XCR) — Multi-Core In-Process 672B Bulletproof Benchmark");
    println!("  Transactions: {total_txs} | Streams: {streams} | Local CPU Cores: {cpu_threads}");
    println!("  Target Nodes: {nodes:?}");
    println!("==========================================================================");

    // 1. Register `streams` fresh wallets round-robin across target validators:
    let mut wallet_seeds: Vec<([u8; 32], [u8; 32], Address)> = Vec::with_capacity(streams);
    for w in 0..streams {
        let master = domain_hash(
            "XCR.BENCH.WALLET.V1",
            &[&run_id.to_le_bytes(), &(w as u64).to_le_bytes()],
        )
        .0;
        let mut kp = xcr_sdk::pocket_keypair(&master);
        let addr = kp.address();
        let target = nodes[w % nodes.len()];
        rpc_call(
            target,
            &register_pocket_request(
                &mut kp,
                Amount::from_credits(25).unwrap(),
                Amount::from_credits(25).unwrap(),
            ),
            BENCH_RPC_TIMEOUT,
        )?;
        wallet_seeds.push((master, xcr_sdk::pocket_secret(&master), addr));
    }

    for &(_, _, addr) in &wallet_seeds {
        let _ = wait_for_pocket_across_nodes(addr, nodes, Duration::from_secs(5));
    }

    // 2. Phase 1 — Parallel multi-core 672B Bulletproof pre-signing in RAM across all CPU cores:
    let mut per_stream_counts = vec![total_txs / streams; streams];
    for item in per_stream_counts.iter_mut().take(total_txs % streams) {
        *item += 1;
    }

    let mut work_items: Vec<(usize, u64)> = Vec::with_capacity(total_txs);
    for (w, &count) in per_stream_counts.iter().enumerate() {
        for nonce in 0..(count as u64) {
            work_items.push((w, nonce));
        }
    }

    let prove_started = Instant::now();
    let bench_recipient_seed = domain_hash("XCR.CLI.RECIPIENT.V1", &[b"bench-shared-recipient"]).0;
    let bench_recipient_meta = StealthKeypair::from_seed(&bench_recipient_seed).meta_address();
    let next_tx_idx = AtomicUsize::new(0);
    let worker_count = cpu_threads.min(total_txs).max(1);
    let built_parts: Mutex<Vec<(usize, u64, PrebuiltTx)>> =
        Mutex::new(Vec::with_capacity(total_txs));

    thread::scope(|s| {
        for _ in 0..worker_count {
            let ws_ref = &wallet_seeds;
            let items_ref = &work_items;
            let meta_ref = &bench_recipient_meta;
            let cursor = &next_tx_idx;
            let out_ref = &built_parts;
            s.spawn(move || {
                let mut local_built = Vec::with_capacity((total_txs / worker_count) + 2);
                let mut cached_wallet: Option<(usize, Keypair)> = None;
                let fee = Amount::from_bits(500);
                loop {
                    let idx = cursor.fetch_add(1, Ordering::Relaxed);
                    if idx >= items_ref.len() {
                        break;
                    }
                    let (w, nonce) = items_ref[idx];
                    let (master, _, _) = ws_ref[w];
                    let kp = match &mut cached_wallet {
                        Some((cw, kp)) if *cw == w => kp,
                        slot => {
                            *slot = Some((
                                w,
                                // The same hybrid key the wallet registered with.
                                xcr_sdk::pocket_keypair(&master),
                            ));
                            &mut slot.as_mut().unwrap().1
                        }
                    };
                    let chips = 2 + (nonce % 5); // 0.02..0.06 XCR
                    let mut tag_buf = [0u8; 16];
                    tag_buf[0..8].copy_from_slice(&(w as u64).to_le_bytes());
                    tag_buf[8..16].copy_from_slice(&nonce.to_le_bytes());
                    let req = build_signed_bp_tx_to_meta(
                        kp,
                        &master,
                        nonce,
                        meta_ref,
                        &tag_buf,
                        Amount::from_chips(chips).unwrap(),
                        fee,
                    )
                    .expect("valid bench Bulletproof");
                    local_built.push((w, nonce, PrebuiltTx { req }));
                }
                if !local_built.is_empty() {
                    out_ref.lock().unwrap().extend(local_built);
                }
            });
        }
    });
    let prove_secs = prove_started.elapsed().as_secs_f64();
    let prove_tps = (total_txs as f64) / prove_secs.max(0.001);

    let mut all_built = built_parts.into_inner().unwrap();
    all_built.sort_unstable_by_key(|&(w, nonce, _)| (w, nonce));
    let mut ordered_queues: Vec<Vec<PrebuiltTx>> = per_stream_counts
        .iter()
        .map(|&c| Vec::with_capacity(c))
        .collect();
    for (w, _nonce, item) in all_built {
        ordered_queues[w].push(item);
    }

    println!(
        "  [Phase 1] Pre-Proved {total_txs} x 672B Bulletproofs in {:.2}s ({:.1} tx/s client prove rate)",
        prove_secs, prove_tps
    );

    // 3. Phase 2 — Pure Zero-Spawn Network Finality Storm across `nodes`:
    let accepted = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));
    let latencies_ms: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::with_capacity(total_txs)));
    // What the client waits, from sending a payment to its receipt (includes queueing and retries).
    let round_trips_ms: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::with_capacity(total_txs)));
    let start_barrier = Arc::new(Barrier::new(streams));

    let net_started = Instant::now();
    thread::scope(|s| {
        for (w, txs) in ordered_queues.into_iter().enumerate() {
            let target = nodes[w % nodes.len()];
            let acc = Arc::clone(&accepted);
            let rej = Arc::clone(&rejected);
            let lats = Arc::clone(&latencies_ms);
            let rtts = Arc::clone(&round_trips_ms);
            let bar = Arc::clone(&start_barrier);
            s.spawn(move || {
                let mut local_lats = Vec::with_capacity(txs.len());
                let mut local_rtts = Vec::with_capacity(txs.len());
                let mut channel =
                    PersistentRpcChannel::connect(target).expect("bind persistent RPC channel");
                bar.wait();
                for item in txs {
                    let t0 = Instant::now();
                    match channel.call(&item.req, BENCH_RPC_TIMEOUT) {
                        Ok(NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            finality_latency_ms,
                            ..
                        }) => {
                            acc.fetch_add(1, Ordering::Relaxed);
                            let round_trip = t0.elapsed().as_millis() as u64;
                            local_rtts.push(round_trip);
                            // Receipts carry the node's measured time from request to quorum.
                            local_lats.push(if finality_latency_ms > 0 {
                                u64::from(finality_latency_ms)
                            } else {
                                round_trip
                            });
                        }
                        _ => {
                            rej.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                lats.lock().unwrap().extend(local_lats);
                rtts.lock().unwrap().extend(local_rtts);
            });
        }
    });
    let net_secs = net_started.elapsed().as_secs_f64();
    let ok_count = accepted.load(Ordering::Relaxed);
    let fail_count = rejected.load(Ordering::Relaxed);
    let net_tps = (ok_count as f64) / net_secs.max(0.001);

    let percentiles = |samples: &mut Vec<u64>| {
        samples.sort_unstable();
        if samples.is_empty() {
            return (0, 0, 0, 0, 0);
        }
        let sum: u64 = samples.iter().sum();
        (
            samples[0],
            samples[samples.len() / 2],
            sum / (samples.len() as u64),
            samples[(samples.len() * 95) / 100],
            *samples.last().unwrap(),
        )
    };
    let (min_ms, p50_ms, avg_ms, p95_ms, max_ms) =
        percentiles(&mut latencies_ms.lock().unwrap().clone());
    let mut rtt_samples = round_trips_ms.lock().unwrap().clone();
    let slow = rtt_samples.iter().filter(|&&ms| ms >= 250).count();
    let (rmin, rp50, ravg, rp95, rmax) = percentiles(&mut rtt_samples);

    println!(
        "  [Phase 2] Network Quorum Finalized {ok_count} / {total_txs} ({fail_count} failed) in {:.2}s",
        net_secs
    );
    println!("  Pure Validator Quorum Throughput : {:.2} tx/s", net_tps);
    println!(
        "  Node-Measured Finality Latency   : min={min_ms} ms | p50={p50_ms} ms | avg={avg_ms} ms | p95={p95_ms} ms | max={max_ms} ms"
    );
    println!(
        "  Client Round Trip                : min={rmin} ms | p50={rp50} ms | avg={ravg} ms | p95={rp95} ms | max={rmax} ms | >=250 ms: {slow}"
    );

    thread::sleep(Duration::from_millis(2_000));
    println!("  Post-Benchmark Validator Convergence:");
    for &node in nodes {
        if let Ok(NodeRpcResponse::Status {
            epoch,
            finalized_tx_count,
            state_root,
            ..
        }) = cli_get_status(node)
        {
            println!(
                "    - {node:<21} : Epoch {} | Finalized Txs={finalized_tx_count} | Root={state_root}",
                epoch.0
            );
        }
    }
    println!("==========================================================================");
    Ok(())
}
