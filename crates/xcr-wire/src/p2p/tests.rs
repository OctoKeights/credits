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

use super::*;
use xcr_contracts::wire::{Codec, Hash, Unique32};
use xcr_crypto::{Keypair, SignatureScheme};

/// Earn-only work is retired and every node refuses it, but it still decodes, so a node can
/// tell what it refuses.
#[test]
fn earn_only_shares_round_trip_in_gossip() {
    let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
    let share = ComputeShare {
        id: Hash32::from_bytes([1; 32]),
        epoch: EpochId(42),
        author: phone.address(),
        parents: Vec::new(),
        work: WorkProof::EarnOnlyCpu {
            nonce: 77,
            digest: Hash32::from_bytes([2; 32]),
        },
        verified_weight: 31_000,
        signal_bits: 0,
        reward: None,
    };
    let msg = P2pMessage::GossipShare {
        share,
        author_pubkey: phone.public_key(),
        reward_pubkey: phone.public_key(),
    };
    let bytes = msg.encode();
    assert_eq!(bytes.len(), msg.encoded_size_hint());
    assert_eq!(P2pMessage::decode(&bytes), Some(msg));
}

#[test]
fn seal_agreement_messages_round_trip_and_stay_within_one_packet() {
    let mut validator = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
    let signature = validator.sign(b"any message").to_bytes();
    let validator = validator;
    let share = |i: u32| {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_le_bytes());
        ComputeShare {
            id: Hash32::from_bytes(id),
            epoch: EpochId(9),
            author: validator.address(),
            parents: Vec::new(),
            work: WorkProof::CpuVm {
                nonce: u64::from(i),
                digest: Hash32::from_bytes([3; 32]),
            },
            verified_weight: 31_000,
            signal_bits: 0,
            reward: Some(validator.address()),
        }
    };
    let shares: Vec<_> = (0..3)
        .map(|i| (share(i), validator.public_key(), validator.public_key()))
        .collect();
    let seal_id = Hash32::from_bytes([7; 32]);
    let proposal = SealProposal {
        epoch: EpochId(9),
        round: 2,
        valid_round: Some(1),
        seal_id,
        proposer: validator.address(),
        signature: signature.clone(),
    };
    let vote = SealVote {
        epoch: EpochId(9),
        round: 2,
        kind: xcr_consensus::SealVoteKind::Precommit,
        seal_id: Some(seal_id),
        state_root: Hash32([7u8; 32]),
        validator: validator.address(),
        signature: signature.clone(),
    };
    let certificate = SealCertificate {
        epoch: EpochId(9),
        round: 2,
        seal_id,
        precommits: vec![xcr_consensus::SealPrecommit {
            validator: validator.address(),
            state_root: Hash32([7u8; 32]),
            signature: signature.clone(),
        }],
    };
    for msg in [
        P2pMessage::SealProposal {
            proposal: proposal.clone(),
            time_unix: 1_800_000_000,
            settled_fees: Amount::from_bits(55),
            shares: shares.clone(),
            ops: vec![Hash32([3u8; 32]), Hash32([4u8; 32])],
            reserves: SealReserves {
                pockets: vec![
                    (Address::from_bytes([1u8; 32]), 7),
                    (Address::from_bytes([2u8; 32]), 0),
                ],
                stealth: vec![(Address::from_bytes([5u8; 32]), Amount::from_bits(900))],
                pool: None,
            },
            next_epoch_seed: Hash32([8u8; 32]),
            next_committee_root: Hash32([9u8; 32]),
            endurance_after: Amount::from_bits(77),
        },
        P2pMessage::RequestStealthFunding {
            one_time_addresses: vec![Address::from_bytes([6u8; 32])],
        },
        P2pMessage::ContractOp {
            encoded_rpc: vec![9u8; 40],
        },
        P2pMessage::RequestContractOps {
            ids: vec![Hash32([3u8; 32])],
        },
        P2pMessage::SealVote { vote },
        P2pMessage::SealCommit {
            certificate: certificate.clone(),
        },
        P2pMessage::RequestSeal {
            epoch: EpochId(9),
            seal_id,
        },
        P2pMessage::GenesisSeal {
            time_unix: 1_800_000_000,
            shares: shares.clone(),
        },
    ] {
        let bytes = msg.encode();
        assert_eq!(bytes.len(), msg.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&bytes), Some(msg));
        // No prefix of a message is itself a message.
        assert!(P2pMessage::decode(&bytes[..bytes.len() - 1]).is_none());
    }

    // The largest proposal (a full share budget and a hybrid signature) and the largest
    // certificate (every one of 21 members, all hybrid) each fit one transport packet.
    let per_share = seal_shares_wire_bytes(&shares[..1]);
    let full: Vec<_> = (0..(MAX_SEAL_SHARES_WIRE_BYTES / per_share).min(MAX_EPOCH_SEAL_SHARES))
        .map(|i| {
            (
                share(i as u32),
                validator.public_key(),
                validator.public_key(),
            )
        })
        .collect();
    // Addresses in rising order.
    let order_key = |i: u32| {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&i.to_be_bytes());
        key
    };
    let biggest = P2pMessage::SealProposal {
        proposal,
        time_unix: 1,
        settled_fees: Amount::ZERO,
        shares: full,
        ops: (0..MAX_SEAL_OPS as u32)
            .map(|i| xcr_crypto::domain_hash("test.op", &[&i.to_le_bytes()]))
            .collect(),
        reserves: SealReserves {
            pockets: (0..MAX_SEAL_RESERVED_POCKETS as u32)
                .map(|i| (Address::from_bytes(order_key(i)), u64::from(i)))
                .collect(),
            stealth: (0..MAX_SEAL_RESERVED_STEALTH as u32)
                .map(|i| (Address::from_bytes(order_key(i)), Amount::from_bits(1)))
                .collect(),
            pool: Some(SealPoolListRef {
                digest: Hash32([7u8; 32]),
                spends: MAX_SEAL_POOL_SPENDS as u32,
                releases: MAX_SEAL_POOL_RELEASES as u32,
            }),
        },
        next_epoch_seed: Hash32([8u8; 32]),
        next_committee_root: Hash32([9u8; 32]),
        endurance_after: Amount::from_bits(u64::MAX),
    };
    assert!(biggest.encode().len() <= crate::MAX_FRAGMENTED_PACKET_BYTES);
    assert_eq!(P2pMessage::decode(&biggest.encode()), Some(biggest));
    // Reserves name an address once and in address order, so they have one encoding.
    for pockets in [
        vec![
            (Address::from_bytes([2u8; 32]), 0),
            (Address::from_bytes([1u8; 32]), 0),
        ],
        vec![
            (Address::from_bytes([1u8; 32]), 0),
            (Address::from_bytes([1u8; 32]), 1),
        ],
    ] {
        let mut bytes = Vec::new();
        SealReserves {
            pockets,
            stealth: Vec::new(),
            pool: None,
        }
        .encode_into(&mut bytes);
        assert_eq!(SealReserves::decode_from(&bytes, &mut 0), None);
    }
    // A seal names an operation once, and at most `MAX_SEAL_OPS` of them.
    let mut twice = Vec::new();
    let op_ids = Unique32(0..=MAX_SEAL_OPS, Hash);
    op_ids.put(&vec![Hash32([1u8; 32]), Hash32([1u8; 32])], &mut twice);
    assert_eq!(op_ids.take(&twice, &mut 0), None);
    let mut too_many = Vec::new();
    op_ids.put(&vec![Hash32::ZERO; MAX_SEAL_OPS + 1], &mut too_many);
    assert_eq!(op_ids.take(&too_many, &mut 0), None);
    let everyone = P2pMessage::SealCommit {
        certificate: SealCertificate {
            precommits: vec![
                certificate.precommits[0].clone();
                xcr_consensus::MAX_COMMITTEE_MEMBERS
            ],
            ..certificate
        },
    };
    let bytes = everyone.encode();
    assert!(bytes.len() <= crate::MAX_FRAGMENTED_PACKET_BYTES);
    assert_eq!(P2pMessage::decode(&bytes), Some(everyone));
}

#[test]
fn a_seal_with_more_shares_than_the_budget_is_refused() {
    let author = Keypair::from_seed(SignatureScheme::Ed25519, [0x62; 32]);
    let share = |i: u32| {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_le_bytes());
        ComputeShare {
            id: Hash32::from_bytes(id),
            epoch: EpochId(0),
            author: author.address(),
            // Parents make a share bigger without making the list longer.
            parents: vec![Hash32::from_bytes([9; 32]); 8],
            work: WorkProof::CpuVm {
                nonce: u64::from(i),
                digest: Hash32::from_bytes([3; 32]),
            },
            verified_weight: 1,
            signal_bits: 0,
            reward: None,
        }
    };
    let one = [(share(0), author.public_key(), author.public_key())];
    let per_share = seal_shares_wire_bytes(&one);
    let count = MAX_SEAL_SHARES_WIRE_BYTES / per_share + 1;
    assert!(count <= MAX_EPOCH_SEAL_SHARES);
    let shares: Vec<_> = (0..count as u32)
        .map(|i| (share(i), author.public_key(), author.public_key()))
        .collect();
    let over = P2pMessage::GenesisSeal {
        time_unix: 1,
        shares: shares.clone(),
    };
    assert!(P2pMessage::decode(&over.encode_unchecked()).is_none());
    let within = P2pMessage::GenesisSeal {
        time_unix: 1,
        shares: shares[..count - 1].to_vec(),
    };
    assert_eq!(P2pMessage::decode(&within.encode()), Some(within));
}

#[test]
fn hello_round_trips_and_ignores_fields_a_later_release_appends() {
    let hello = P2pMessage::Hello {
        chain_id_hash: hello_chain_id_hash("xcr-testnet-beta-2027", 2),
        protocol_version: 1,
        max_known_version: 2,
        build_number: 119,
        feature_bits: 0,
    };
    let bytes = hello.encode();
    assert_eq!(bytes.len(), hello.encoded_size_hint());
    assert_eq!(P2pMessage::decode(&bytes), Some(hello.clone()));
    // A later release appends fields: this release still reads the ones it knows.
    let mut extended = bytes.clone();
    extended.extend_from_slice(&[0xee; 12]);
    assert_eq!(P2pMessage::decode(&extended), Some(hello));
    // Truncated: refused.
    assert_eq!(P2pMessage::decode(&bytes[..bytes.len() - 1]), None);
    assert_ne!(
        hello_chain_id_hash("xcr-mainnet-2027", 1),
        hello_chain_id_hash("xcr-testnet-beta-2027", 1)
    );
    // Two runs of one network are different networks.
    assert_ne!(
        hello_chain_id_hash("xcr-testnet-beta-2027", 1),
        hello_chain_id_hash("xcr-testnet-beta-2027", 2)
    );
}

/// Shares that commit to a reward address travel under work tags 6 and 7 and come back with
/// the same address; shares that don't keep tags 1 and 4. A release without tags 6 and 7
/// refuses the message (unknown work tag) rather than reading it as an unbound share.
#[test]
fn reward_bound_shares_round_trip_under_their_own_work_tags() {
    let seed = Hash32::from_bytes([0x3c; 32]);
    let cfg = xcr_ponc::PoncVmConfig::devnet_profile();
    let miner = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x31; 32]);
    let wallet = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x32; 32]);
    let cpu = |reward| {
        ComputeShare::mine_cpu_share(
            EpochId(2),
            &seed,
            miner.address(),
            reward,
            vec![],
            0,
            3,
            &cfg,
        )
    };
    let zk = |reward| {
        ComputeShare::new_zk_prover_share(
            EpochId(2),
            &seed,
            miner.address(),
            reward,
            vec![],
            4,
            Hash32::from_bytes([0x3d; 32]),
        )
    };
    let bound = Some(wallet.address());
    for (share, tag) in [
        (cpu(None), 1),
        (cpu(bound), 6),
        (zk(None), 4),
        (zk(bound), 7),
    ] {
        let msg = P2pMessage::GossipShare {
            share: share.clone(),
            author_pubkey: miner.public_key(),
            reward_pubkey: wallet.public_key(),
        };
        let bytes = msg.encode();
        assert_eq!(bytes.len(), msg.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&bytes), Some(msg));
        // The work tag sits right after the share's fixed fields and signal bits.
        let tag_at = 1 + 32 + 8 + 32 + 4 + 8 + 4;
        assert_eq!(bytes[tag_at], tag);
    }
    // Relabelling a bound share's work tag as unbound leaves the address unread: refused.
    let msg = P2pMessage::GossipShare {
        share: cpu(bound),
        author_pubkey: miner.public_key(),
        reward_pubkey: wallet.public_key(),
    };
    let mut bytes = msg.encode();
    bytes[1 + 32 + 8 + 32 + 4 + 8 + 4] = 1;
    assert_eq!(P2pMessage::decode(&bytes), None);
}

/// What a release from before `Hello` does with one: its decoder has no tag 26, so the
/// message is dropped like any unknown tag and the session carries on.
#[test]
fn unknown_message_tags_are_dropped_not_fatal() {
    let mut bytes = P2pMessage::GossipAck { id: 1 }.encode();
    bytes[0] = 200;
    assert_eq!(P2pMessage::decode(&bytes), None);
}

#[test]
fn sync_pages_respect_the_budget_and_reassemble_exactly() {
    let mut items = Vec::with_capacity(3_001);
    items.push(SyncItem::Header {
        active_epoch: EpochId(5),
        settled_epoch: EpochId(4),
        active_epoch_seed: Hash32::from_bytes([0xaa; 32]),
        circulating_supply: Amount::from_credits(500).unwrap(),
        total_burned: Amount::from_bits(1_500),
        endurance_balance: Amount::from_bits(1_500),
        unsettled_fee_bits: 0,
        seal_time_unix: 1_800_000_000,
    });
    for i in 0u32..3_000 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, seed);
        items.push(SyncItem::Pocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(
                Amount::from_credits(25).unwrap(),
                Amount::from_credits(50).unwrap(),
            ),
        });
    }

    let starts = paginate_sync_items(&items);
    let total_pages = (starts.len() - 1) as u32;
    assert!(total_pages >= 5, "3,000 accounts span several pages");
    let mut reassembled = Vec::new();
    for page in 0..total_pages {
        let range = starts[page as usize] as usize..starts[page as usize + 1] as usize;
        let msg = P2pMessage::SyncChunkResponse {
            snapshot_id: 7,
            page,
            total_pages,
            items: items[range].to_vec(),
        };
        let encoded = msg.encode();
        assert!(
            encoded.len() <= MAX_SYNC_PAGE_BYTES,
            "{} bytes",
            encoded.len()
        );
        let Some(P2pMessage::SyncChunkResponse {
            items: page_items, ..
        }) = P2pMessage::decode(&encoded)
        else {
            panic!("expected SyncChunkResponse");
        };
        reassembled.extend(page_items);
    }
    assert_eq!(reassembled, items);
    assert_eq!(paginate_sync_items(&[]), vec![0]);

    // A page claiming to be past the end, or holding too many items, is refused.
    let bad = P2pMessage::SyncChunkResponse {
        snapshot_id: 7,
        page: 3,
        total_pages: 3,
        items: Vec::new(),
    };
    assert_eq!(P2pMessage::decode(&bad.encode()), None);
}

/// A page holding items from a newer release: known items still decode, an unknown optional
/// item is kept as `Unrecognized` (the node skips it), an unknown critical one is flagged so
/// the node can stop and ask for an upgrade, and a corrupt known item still fails the page.
/// A Pocket's spare commitment travels in catch-up sync: one byte while unset, 33 when
/// set, and a set slot of all zeros (a second way to say "unset") is refused.
#[test]
fn a_pocket_sync_item_carries_its_spare_commitment() {
    let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x51; 32]);
    let mut state = PocketState::new(
        Amount::from_credits(25).unwrap(),
        Amount::from_credits(50).unwrap(),
    );
    let frame = |state: &PocketState| {
        let mut out = Vec::new();
        SyncItem::Pocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: state.clone(),
        }
        .encode_framed(&mut out);
        out
    };
    let unset = frame(&state);
    state.aux_commitment = Hash32::from_bytes([0xC3; 32]);
    let set = frame(&state);
    assert_eq!(set.len(), unset.len() + 32);
    for (bytes, want) in [(&unset, Hash32::ZERO), (&set, state.aux_commitment)] {
        let mut pos = 0;
        let Some(SyncItem::Pocket { state: got, .. }) = SyncItem::decode_framed(bytes, &mut pos)
        else {
            panic!("a Pocket item must decode");
        };
        assert_eq!(pos, bytes.len());
        assert_eq!(got.aux_commitment, want);
    }
    let mut zeroed = set.clone();
    let n = zeroed.len();
    zeroed[n - 32..].fill(0);
    assert!(SyncItem::decode_framed(&zeroed, &mut 0).is_none());
    let mut bad_flag = unset.clone();
    *bad_flag.last_mut().unwrap() = 2;
    assert!(SyncItem::decode_framed(&bad_flag, &mut 0).is_none());
}

#[test]
fn sync_pages_step_over_items_from_a_newer_release() {
    let known = SyncItem::FinalizedTx(Hash32::from_bytes([7; 32]));
    let optional = SyncItem::Unrecognized {
        critical: false,
        body: vec![200, 1, 2, 3],
    };
    let critical = SyncItem::Unrecognized {
        critical: true,
        body: vec![201, 9, 9],
    };
    let msg = P2pMessage::SyncChunkResponse {
        snapshot_id: 1,
        page: 0,
        total_pages: 1,
        items: vec![
            known.clone(),
            optional.clone(),
            critical.clone(),
            known.clone(),
        ],
    };
    let bytes = msg.encode();
    assert_eq!(bytes.len(), msg.encoded_size_hint());
    let Some(P2pMessage::SyncChunkResponse { items, .. }) = P2pMessage::decode(&bytes) else {
        panic!("a page with unknown items must still decode");
    };
    assert_eq!(
        items,
        vec![known.clone(), optional, critical, known.clone()]
    );
    assert!(items[2].is_critical() && !items[1].is_critical());

    // A known tag whose body is cut short is corruption, not a newer item.
    let mut framed = Vec::new();
    known.encode_framed(&mut framed);
    let cut = framed.len() - 1;
    framed.truncate(cut);
    framed[1..5].copy_from_slice(&((cut - 5) as u32).to_le_bytes());
    assert_eq!(SyncItem::decode_framed(&framed, &mut 0), None);
}

#[test]
fn oversized_items_get_a_page_of_their_own() {
    let items = vec![
        SyncItem::FinalizedTx(Hash32::from_bytes([1; 32])),
        SyncItem::ContractRecord(vec![5; MAX_SYNC_PAGE_BYTES + 1_000]),
        SyncItem::FinalizedTx(Hash32::from_bytes([2; 32])),
    ];
    assert_eq!(paginate_sync_items(&items), vec![0, 1, 2, 3]);
}

#[test]
fn key_bundle_sync_items_travel_alone_and_round_trip() {
    use xcr_crypto::Keypair;
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x3c; 32]);
    let bundle = kp.hybrid_key_bundle().unwrap().clone();
    let items = vec![
        SyncItem::FinalizedTx(Hash32::from_bytes([1; 32])),
        SyncItem::KeyBundle {
            address: kp.address(),
            bundle: bundle.clone(),
        },
        SyncItem::FinalizedTx(Hash32::from_bytes([2; 32])),
    ];
    assert_eq!(items[1].encoded_len(), 1 + 32 + 1_984);

    let msg = P2pMessage::SyncChunkResponse {
        snapshot_id: 7,
        page: 0,
        total_pages: 1,
        items: items.clone(),
    };
    assert_eq!(P2pMessage::decode(&msg.encode()), Some(msg));

    // A corrupted bundle (Schnorr key not on the curve) is rejected.
    let mut out = Vec::new();
    items[1].encode_into(&mut out);
    out[33..65].fill(0xff);
    assert!(SyncItem::decode_from(&out, &mut 0).is_none());
}

#[test]
fn p2p_node_release_swarm_messages_round_trip() {
    let msgs = vec![
        P2pMessage::AnnounceNodeRelease {
            manifest_text: "format=XCR_NODE_RELEASE_V1\nbuild_number=150\n".to_owned(),
        },
        P2pMessage::RequestReleaseChunk {
            build_number: 150,
            target: "linux-x86_64".to_owned(),
            chunk_index: 2,
        },
        P2pMessage::ReleaseChunkData {
            build_number: 150,
            target: "linux-x86_64".to_owned(),
            chunk_index: 2,
            total_chunks: 8,
            chunk_bytes: vec![0x7f; 32 * 1024],
            merkle_proof: vec![Hash32::from_bytes([1; 32]), Hash32::from_bytes([2; 32])],
        },
    ];
    for m in msgs {
        assert_eq!(P2pMessage::decode(&m.encode()), Some(m));
    }
}

#[test]
fn genesis_proof_carries_a_bounded_header_chain_and_no_header_pair() {
    let chain = |n: usize| -> Vec<[u8; 80]> { (0..n).map(|i| [i as u8; 80]).collect() };
    for n in [MIN_GENESIS_CHAIN_HEADERS, 300, MAX_GENESIS_CHAIN_HEADERS] {
        let msg = P2pMessage::AnnounceGenesisProof { headers: chain(n) };
        let raw = msg.encode();
        assert_eq!(raw.len(), 1 + 2 + n * 80);
        assert_eq!(raw.len(), msg.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&raw), Some(msg));
    }
    // The largest proof fits one fragmented transport packet with room for framing.
    const { assert!(1 + 2 + MAX_GENESIS_CHAIN_HEADERS * 80 < crate::MAX_FRAGMENTED_PACKET_BYTES / 2) };

    // Too few or too many headers, a count that disagrees with the bytes, trailing bytes.
    for n in [
        0,
        1,
        2,
        MIN_GENESIS_CHAIN_HEADERS - 1,
        MAX_GENESIS_CHAIN_HEADERS + 1,
    ] {
        let raw = P2pMessage::AnnounceGenesisProof { headers: chain(n) }.encode_unchecked();
        assert!(P2pMessage::decode(&raw).is_none(), "{n} headers");
    }
    let good = P2pMessage::AnnounceGenesisProof { headers: chain(8) }.encode();
    assert!(P2pMessage::decode(&good[..good.len() - 1]).is_none());
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(P2pMessage::decode(&trailing).is_none());
    let mut overclaims = good.clone();
    overclaims[1..3].copy_from_slice(&(MAX_GENESIS_CHAIN_HEADERS as u16).to_le_bytes());
    assert!(P2pMessage::decode(&overclaims).is_none());
    let mut forged_count = vec![27u8];
    forged_count.extend_from_slice(&u16::MAX.to_le_bytes());
    assert!(P2pMessage::decode(&forged_count).is_none());

    // The retired 161-byte message (tag, parent header, child header) is not accepted,
    // whatever its first bytes happen to be.
    for fill in [0x00u8, 0x02, 0x07, 0xff] {
        let mut legacy = vec![27u8];
        legacy.extend_from_slice(&[fill; 160]);
        assert!(P2pMessage::decode(&legacy).is_none(), "fill {fill:#x}");
    }

    let ask = P2pMessage::RequestGenesisProof;
    assert_eq!(ask.encode(), vec![34u8]);
    assert_eq!(ask.encoded_size_hint(), 1);
    assert_eq!(P2pMessage::decode(&[34]), Some(ask));
    assert!(P2pMessage::decode(&[34, 0]).is_none());
}

#[test]
fn forged_length_headers_on_tiny_packets_never_overallocate_or_panic() {
    // Forged `SyncChunkResponse` claiming 2,048 items in 21 bytes (~4.1 MB if uncapped):
    let mut forged_sync = vec![11u8];
    forged_sync.extend_from_slice(&7u64.to_le_bytes());
    forged_sync.extend_from_slice(&0u32.to_le_bytes());
    forged_sync.extend_from_slice(&1u32.to_le_bytes());
    forged_sync.extend_from_slice(&(MAX_SYNC_PAGE_ITEMS as u32).to_le_bytes());
    assert!(P2pMessage::decode(&forged_sync).is_none());

    // Forged `DiscoverPong` claiming `u32::MAX` peers in 12 bytes:
    let mut forged_pong = vec![2u8, 4, 8, 8, 8, 8, 0x1d, 0x25];
    forged_pong.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(P2pMessage::decode(&forged_pong).is_none());

    // A forged genesis seal claiming 512 shares on a truncated slice:
    let mut forged_seal = vec![44u8];
    forged_seal.extend_from_slice(&1u64.to_le_bytes());
    forged_seal.extend_from_slice(&0u64.to_le_bytes());
    forged_seal.extend_from_slice(&(MAX_EPOCH_SEAL_SHARES as u32).to_le_bytes());
    assert!(P2pMessage::decode(&forged_seal).is_none());

    // The retired uncertified seal (tag 12) and optional-certificate seal (tag 28) no
    // longer decode at all, whatever follows the tag.
    for tag in [12u8, 28u8] {
        let mut retired = vec![tag];
        retired.extend_from_slice(&1u64.to_le_bytes());
        retired.extend_from_slice(&0u64.to_le_bytes());
        retired.extend_from_slice(&0u32.to_le_bytes());
        assert!(P2pMessage::decode(&retired).is_none());
        retired.push(0);
        assert!(P2pMessage::decode(&retired).is_none());
    }

    // Forged `CommitSummary` and `RequestCommits` claiming 64 hashes in 5 bytes:
    for tag in [13u8, 14u8] {
        let mut pkt = vec![tag];
        pkt.extend_from_slice(&64u32.to_le_bytes());
        assert!(P2pMessage::decode(&pkt).is_none());
    }

    // The retired, uncertified `SyncItem::EpochProof` (tag 15) is no longer read:
    let mut forged_proof = vec![15u8];
    forged_proof.extend_from_slice(&[0xaa; 32]);
    forged_proof.extend_from_slice(&1u128.to_le_bytes());
    forged_proof.extend_from_slice(&0u32.to_le_bytes());
    assert!(SyncItem::decode_from(&forged_proof, &mut 0).is_none());

    // Forged `SyncItem::SealBody` claiming 512 shares in 33 bytes:
    let mut forged_body = vec![18u8];
    forged_body.extend_from_slice(&3u64.to_le_bytes());
    forged_body.extend_from_slice(&0u32.to_le_bytes());
    forged_body.extend_from_slice(&0u32.to_le_bytes());
    forged_body.extend_from_slice(&0u32.to_le_bytes());
    forged_body.extend_from_slice(&0u64.to_le_bytes());
    forged_body.extend_from_slice(&(MAX_EPOCH_SEAL_SHARES as u32).to_le_bytes());
    assert!(SyncItem::decode_from(&forged_body, &mut 0).is_none());

    // Forged `GossipShare` claiming `u32::MAX` parent hashes:
    let mut forged_share = vec![5u8];
    forged_share.extend_from_slice(&[0x11; 32]);
    forged_share.extend_from_slice(&1u64.to_le_bytes());
    forged_share.extend_from_slice(&[0x22; 32]);
    forged_share.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(P2pMessage::decode(&forged_share).is_none());
}

/// A seal's reserves name its pool-spend list only when it has one, so a seal without one keeps
/// the bytes (and the id) it had before lists existed (`docs/CONSENSUS_PONC.md` §4.3.1).
#[test]
fn a_pool_spend_list_is_named_by_the_reserves_without_changing_older_seals() {
    let plain = SealReserves {
        pockets: vec![(Address::from_bytes([1u8; 32]), 7)],
        stealth: Vec::new(),
        pool: None,
    };
    let mut old = Vec::new();
    old.extend_from_slice(&1u32.to_le_bytes());
    old.extend_from_slice(&[1u8; 32]);
    old.extend_from_slice(&7u64.to_le_bytes());
    old.extend_from_slice(&0u32.to_le_bytes());
    let mut bytes = Vec::new();
    plain.encode_into(&mut bytes);
    assert_eq!(bytes, old);

    let list = SealPoolSpendList {
        spends: vec![Hash32([1u8; 32]), Hash32([2u8; 32])],
        releases: Vec::new(),
    };
    assert!(list.is_well_formed());
    let with_list = SealReserves {
        pool: list.reference(),
        ..plain.clone()
    };
    let mut bytes = Vec::new();
    with_list.encode_into(&mut bytes);
    assert_eq!(bytes.len(), with_list.encoded_len());
    assert_eq!(
        SealReserves::decode_from(&bytes, &mut 0),
        Some(with_list.clone())
    );
    // The digest commits to every id and to the order.
    let swapped = SealPoolSpendList {
        spends: vec![Hash32([2u8; 32]), Hash32([1u8; 32])],
        releases: Vec::new(),
    };
    assert!(!swapped.is_well_formed());
    assert_ne!(swapped.digest(), list.digest());
    assert_eq!(SealPoolSpendList::default().reference(), None);
    // An empty or oversized list is never named.
    for (spends, releases) in [(0u32, 0u32), (MAX_SEAL_POOL_SPENDS as u32 + 1, 0)] {
        let mut bad = Vec::new();
        SealReserves {
            pool: Some(SealPoolListRef {
                digest: Hash32([3u8; 32]),
                spends,
                releases,
            }),
            ..plain.clone()
        }
        .encode_into(&mut bad);
        assert_eq!(SealReserves::decode_from(&bad, &mut 0), None);
    }
}
