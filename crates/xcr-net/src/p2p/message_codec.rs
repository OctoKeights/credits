// SPDX-License-Identifier: Apache-2.0

//! The bytes of each `P2pMessage`: exact size, encoder and decoder.

use super::*;

impl P2pMessage {
    pub fn encoded_size_hint(&self) -> usize {
        match self {
            Self::DiscoverPing { .. } | Self::RequestHolePunch { .. } => 33,
            Self::DiscoverPong {
                observed_caller_addr,
                closest_peers,
            } => {
                1 + socket_addr_encoded_len(observed_caller_addr)
                    + 4
                    + closest_peers
                        .iter()
                        .map(|p| 64 + socket_addr_encoded_len(&p.socket_addr))
                        .sum::<usize>()
            }
            Self::HolePunchRendezvous { peer } => {
                1 + 64 + socket_addr_encoded_len(&peer.socket_addr)
            }
            Self::GossipShare { share, .. } => 1 + share_encoded_len(share) + 66,
            Self::QuorumVoteRequest {
                tx,
                bulletproof_672,
                ..
            } => 1 + 8 + fast_tx_encoded_len(tx) + 32 + 4 + bulletproof_672.len(),
            Self::QuorumVoteReply {
                proof,
                vote_signature,
                ..
            } => 1 + 8 + 32 + 32 + 8 + proof.encoded_len() + 4 + vote_signature.len(),
            Self::FinalityCommit {
                tx, certificate, ..
            } => 1 + fast_tx_encoded_len(tx) + 16 + certificate.encoded_len(),
            Self::SyncChunkRequest { .. } => 13,
            Self::SyncChunkResponse { items, .. } => {
                SYNC_PAGE_HEADER_BYTES + items.iter().map(SyncItem::framed_len).sum::<usize>()
            }
            Self::CommitSummary { recent_tx_ids } => 1 + 4 + recent_tx_ids.len() * 32,
            Self::RequestCommits { missing_tx_ids } => 1 + 4 + missing_tx_ids.len() * 32,
            Self::RequestSenderCommits { .. } => 1 + 32 + 8,
            Self::AnnounceGenesisBeacon {
                btc_block_hash_hex,
                public_headline,
                ..
            } => 1 + 4 + btc_block_hash_hex.len() + 4 + public_headline.len() + 8,
            Self::GossipStealthOutput { kem_ciphertext, .. } => {
                1 + 32 + 32 + 1 + 4 + kem_ciphertext.len()
            }
            Self::GossipStealthOutputV2 {
                encrypted_memo,
                kem_ciphertext,
                ..
            } => 1 + 32 + 32 + 1 + 4 + encrypted_memo.len() + 4 + kem_ciphertext.len(),
            Self::ContractOp { encoded_rpc } => 1 + 4 + encoded_rpc.len(),
            Self::RequestContractOps { ids } => 1 + 4 + ids.len() * 32,
            Self::ValidatorKeyBundle { .. } => 1 + HYBRID_KEY_BUNDLE_BYTES,
            Self::GossipStealthAddress { meta_bytes } => 1 + 4 + meta_bytes.len(),
            Self::RequestStealthAddress { .. } => 33,
            Self::ReliableGossip { payload, .. } => 1 + 8 + 4 + payload.len(),
            Self::GossipAck { .. } => 9,
            Self::Hello { .. } => 1 + 32 + 2 + 2 + 8 + 8,
            Self::AnnounceGenesisProof { headers } => 1 + btc_header_chain_encoded_len(headers),
            Self::AnnounceNodeRelease { manifest_text } => 1 + 4 + manifest_text.len(),
            Self::RequestReleaseChunk { target, .. } => 1 + 8 + 4 + target.len() + 4,
            Self::ReleaseChunkData {
                target,
                chunk_bytes,
                merkle_proof,
                ..
            } => {
                1 + 8
                    + 4
                    + target.len()
                    + 4
                    + 4
                    + 4
                    + chunk_bytes.len()
                    + 4
                    + merkle_proof.len() * 32
            }
            Self::RequestGenesisProof => 1,
            Self::SealProposal {
                proposal,
                shares,
                ops,
                reserves,
                ..
            } => {
                1 + proposal.encoded_len()
                    + 8
                    + 8
                    + 4
                    + seal_shares_wire_bytes(shares)
                    + 4
                    + ops.len() * 32
                    + reserves.encoded_len()
            }
            Self::RequestStealthFunding { one_time_addresses } => {
                1 + 4 + one_time_addresses.len() * 32
            }
            Self::SealVote { vote } => 1 + vote.encoded_len(),
            Self::SealCommit { certificate } => 1 + certificate.encoded_len(),
            Self::RequestSeal { .. } => 1 + 8 + 32,
            Self::GenesisSeal { shares, .. } => 1 + 8 + 8 + 4 + seal_shares_wire_bytes(shares),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let out = self.encode_unchecked();
        // Debug builds (and so every test run) check that the hand-written encoder and
        // decoder agree: anything the decoder accepts must come back unchanged
        // (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid values, which
        // tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "P2pMessage encoder and decoder disagree");
        }
        out
    }

    pub(super) fn encode_unchecked(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        match self {
            Self::DiscoverPing { target } => {
                out.push(1);
                out.extend_from_slice(target.as_bytes());
            }
            Self::DiscoverPong {
                observed_caller_addr,
                closest_peers,
            } => {
                out.push(2);
                encode_socket_addr(observed_caller_addr, &mut out);
                out.extend_from_slice(&(closest_peers.len() as u32).to_le_bytes());
                for p in closest_peers {
                    p.encode_into(&mut out);
                }
            }
            Self::RequestHolePunch { target_peer } => {
                out.push(3);
                out.extend_from_slice(target_peer.as_bytes());
            }
            Self::HolePunchRendezvous { peer } => {
                out.push(4);
                peer.encode_into(&mut out);
            }
            Self::GossipShare {
                share,
                author_pubkey,
                reward_pubkey,
            } => {
                out.push(5);
                encode_share(share, &mut out);
                encode_pubkey(author_pubkey, &mut out);
                encode_pubkey(reward_pubkey, &mut out);
            }
            Self::QuorumVoteRequest {
                request_id,
                tx,
                value_commitment,
                bulletproof_672,
            } => {
                out.push(7);
                out.extend_from_slice(&request_id.to_le_bytes());
                encode_fast_tx(tx, &mut out);
                out.extend_from_slice(value_commitment);
                push_bytes(&mut out, bulletproof_672);
            }
            Self::QuorumVoteReply {
                request_id,
                tx_id,
                validator,
                epoch,
                proof,
                vote_signature,
            } => {
                out.push(8);
                out.extend_from_slice(&request_id.to_le_bytes());
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(validator.as_bytes());
                out.extend_from_slice(&epoch.0.to_le_bytes());
                proof.encode_into(&mut out);
                push_bytes(&mut out, vote_signature);
            }
            Self::FinalityCommit {
                tx,
                fee_worker,
                fee_burned,
                certificate,
            } => {
                out.push(9);
                encode_fast_tx(tx, &mut out);
                out.extend_from_slice(&fee_worker.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                certificate.encode_into(&mut out);
            }
            Self::SyncChunkRequest { snapshot_id, page } => {
                out.push(10);
                out.extend_from_slice(&snapshot_id.to_le_bytes());
                out.extend_from_slice(&page.to_le_bytes());
            }
            Self::SyncChunkResponse {
                snapshot_id,
                page,
                total_pages,
                items,
            } => {
                out.push(11);
                out.extend_from_slice(&snapshot_id.to_le_bytes());
                out.extend_from_slice(&page.to_le_bytes());
                out.extend_from_slice(&total_pages.to_le_bytes());
                out.extend_from_slice(&(items.len() as u32).to_le_bytes());
                for item in items {
                    item.encode_framed(&mut out);
                }
            }
            Self::CommitSummary { recent_tx_ids } => {
                out.push(13);
                out.extend_from_slice(&(recent_tx_ids.len() as u32).to_le_bytes());
                for id in recent_tx_ids {
                    out.extend_from_slice(id.as_bytes());
                }
            }
            Self::RequestCommits { missing_tx_ids } => {
                out.push(14);
                out.extend_from_slice(&(missing_tx_ids.len() as u32).to_le_bytes());
                for id in missing_tx_ids {
                    out.extend_from_slice(id.as_bytes());
                }
            }
            Self::RequestSenderCommits { sender, from_nonce } => {
                out.push(15);
                out.extend_from_slice(sender.as_bytes());
                out.extend_from_slice(&from_nonce.to_le_bytes());
            }
            Self::AnnounceGenesisBeacon {
                btc_block_hash_hex,
                public_headline,
                timestamp_unix,
            } => {
                out.push(16);
                push_bytes(&mut out, btc_block_hash_hex.as_bytes());
                push_bytes(&mut out, public_headline.as_bytes());
                out.extend_from_slice(&timestamp_unix.to_le_bytes());
            }
            Self::GossipStealthOutput {
                one_time_address,
                ephemeral_pub,
                view_tag,
                kem_ciphertext,
            } => {
                out.push(17);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(ephemeral_pub);
                out.push(*view_tag);
                push_bytes(&mut out, kem_ciphertext);
            }
            Self::GossipStealthOutputV2 {
                one_time_address,
                ephemeral_pub,
                view_tag,
                encrypted_memo,
                kem_ciphertext,
            } => {
                out.push(19);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(ephemeral_pub);
                out.push(*view_tag);
                push_bytes(&mut out, encrypted_memo);
                push_bytes(&mut out, kem_ciphertext);
            }
            Self::ContractOp { encoded_rpc } => {
                out.push(45);
                push_bytes(&mut out, encoded_rpc);
            }
            Self::RequestContractOps { ids } => {
                out.push(46);
                encode_op_ids(ids, &mut out);
            }
            Self::ValidatorKeyBundle { bundle } => {
                out.push(21);
                out.extend_from_slice(&bundle.to_bytes());
            }
            Self::GossipStealthAddress { meta_bytes } => {
                out.push(22);
                push_bytes(&mut out, meta_bytes);
            }
            Self::RequestStealthAddress { id } => {
                out.push(23);
                out.extend_from_slice(id.as_bytes());
            }
            Self::ReliableGossip { id, payload } => {
                out.push(24);
                out.extend_from_slice(&id.to_le_bytes());
                push_bytes(&mut out, payload);
            }
            Self::GossipAck { id } => {
                out.push(25);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Self::Hello {
                chain_id_hash,
                protocol_version,
                max_known_version,
                build_number,
                feature_bits,
            } => {
                out.push(26);
                out.extend_from_slice(chain_id_hash.as_bytes());
                out.extend_from_slice(&protocol_version.to_le_bytes());
                out.extend_from_slice(&max_known_version.to_le_bytes());
                out.extend_from_slice(&build_number.to_le_bytes());
                out.extend_from_slice(&feature_bits.to_le_bytes());
            }
            Self::AnnounceGenesisProof { headers } => {
                out.push(27);
                encode_btc_header_chain(headers, &mut out);
            }
            Self::AnnounceNodeRelease { manifest_text } => {
                out.push(31);
                push_bytes(&mut out, manifest_text.as_bytes());
            }
            Self::RequestReleaseChunk {
                build_number,
                target,
                chunk_index,
            } => {
                out.push(32);
                out.extend_from_slice(&build_number.to_le_bytes());
                push_bytes(&mut out, target.as_bytes());
                out.extend_from_slice(&chunk_index.to_le_bytes());
            }
            Self::ReleaseChunkData {
                build_number,
                target,
                chunk_index,
                total_chunks,
                chunk_bytes,
                merkle_proof,
            } => {
                out.push(33);
                out.extend_from_slice(&build_number.to_le_bytes());
                push_bytes(&mut out, target.as_bytes());
                out.extend_from_slice(&chunk_index.to_le_bytes());
                out.extend_from_slice(&total_chunks.to_le_bytes());
                push_bytes(&mut out, chunk_bytes);
                out.extend_from_slice(&(merkle_proof.len() as u32).to_le_bytes());
                for h in merkle_proof {
                    out.extend_from_slice(h.as_bytes());
                }
            }
            Self::RequestGenesisProof => out.push(34),
            Self::SealProposal {
                proposal,
                time_unix,
                settled_fees,
                shares,
                ops,
                reserves,
            } => {
                out.push(40);
                proposal.encode_into(&mut out);
                encode_seal_contents(*time_unix, *settled_fees, shares, &mut out);
                encode_op_ids(ops, &mut out);
                reserves.encode_into(&mut out);
            }
            Self::RequestStealthFunding { one_time_addresses } => {
                out.push(47);
                out.extend_from_slice(&(one_time_addresses.len() as u32).to_le_bytes());
                for address in one_time_addresses {
                    out.extend_from_slice(address.as_bytes());
                }
            }
            Self::SealVote { vote } => {
                out.push(41);
                vote.encode_into(&mut out);
            }
            Self::SealCommit { certificate } => {
                out.push(42);
                certificate.encode_into(&mut out);
            }
            Self::RequestSeal { epoch, seal_id } => {
                out.push(43);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(seal_id.as_bytes());
            }
            Self::GenesisSeal { time_unix, shares } => {
                out.push(44);
                encode_seal_contents(*time_unix, Amount::ZERO, shares, &mut out);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let mut pos = 1usize;
        let msg = match tag {
            1 => Self::DiscoverPing {
                target: Address::from_bytes(take32(bytes, &mut pos)?),
            },
            2 => {
                let observed_caller_addr = decode_socket_addr(bytes, &mut pos)?;
                let count = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if count > rem.len() / MIN_PEER_DESCRIPTOR_WIRE_BYTES {
                    return None;
                }
                let mut closest_peers = Vec::with_capacity(
                    count
                        .min(64)
                        .min(rem.len() / MIN_PEER_DESCRIPTOR_WIRE_BYTES),
                );
                for _ in 0..count {
                    closest_peers.push(PeerDescriptor::decode_from(bytes, &mut pos)?);
                }
                Self::DiscoverPong {
                    observed_caller_addr,
                    closest_peers,
                }
            }
            3 => Self::RequestHolePunch {
                target_peer: Address::from_bytes(take32(bytes, &mut pos)?),
            },
            4 => Self::HolePunchRendezvous {
                peer: PeerDescriptor::decode_from(bytes, &mut pos)?,
            },
            5 => {
                let share = decode_share(bytes, &mut pos)?;
                let author_pubkey = decode_pubkey(bytes, &mut pos)?;
                let reward_pubkey = decode_pubkey(bytes, &mut pos)?;
                Self::GossipShare {
                    share,
                    author_pubkey,
                    reward_pubkey,
                }
            }
            7 => {
                let request_id = take_u64(bytes, &mut pos)?;
                let tx = decode_fast_tx(bytes, &mut pos)?;
                let value_commitment = take32(bytes, &mut pos)?;
                let bulletproof_672 = take_bytes(bytes, &mut pos)?;
                Self::QuorumVoteRequest {
                    request_id,
                    tx,
                    value_commitment,
                    bulletproof_672,
                }
            }
            8 => {
                let request_id = take_u64(bytes, &mut pos)?;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let validator = Address::from_bytes(take32(bytes, &mut pos)?);
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let proof = InclusionProof::decode_from(bytes, &mut pos)?;
                let vote_signature = take_bytes(bytes, &mut pos)?;
                Self::QuorumVoteReply {
                    request_id,
                    tx_id,
                    validator,
                    epoch,
                    proof,
                    vote_signature,
                }
            }
            9 => {
                let tx = decode_fast_tx(bytes, &mut pos)?;
                let fee_worker = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let certificate = QuorumCertificate::decode_from(bytes, &mut pos)?;
                Self::FinalityCommit {
                    tx,
                    fee_worker,
                    fee_burned,
                    certificate,
                }
            }
            10 => Self::SyncChunkRequest {
                snapshot_id: take_u64(bytes, &mut pos)?,
                page: take_u32(bytes, &mut pos)?,
            },
            11 => {
                let snapshot_id = take_u64(bytes, &mut pos)?;
                let page = take_u32(bytes, &mut pos)?;
                let total_pages = take_u32(bytes, &mut pos)?;
                let item_count = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if item_count > MAX_SYNC_PAGE_ITEMS
                    || page >= total_pages
                    || item_count > rem.len() / MIN_FRAMED_SYNC_ITEM_BYTES
                {
                    return None;
                }
                let mut items =
                    Vec::with_capacity(item_count.min(rem.len() / MIN_FRAMED_SYNC_ITEM_BYTES));
                for _ in 0..item_count {
                    items.push(SyncItem::decode_framed(bytes, &mut pos)?);
                }
                Self::SyncChunkResponse {
                    snapshot_id,
                    page,
                    total_pages,
                    items,
                }
            }
            13 => {
                let count = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if count > 64 || count > rem.len() / HASH32_WIRE_BYTES {
                    return None;
                }
                let mut recent_tx_ids =
                    Vec::with_capacity(count.min(rem.len() / HASH32_WIRE_BYTES));
                for _ in 0..count {
                    recent_tx_ids.push(Hash32::from_bytes(take32(bytes, &mut pos)?));
                }
                Self::CommitSummary { recent_tx_ids }
            }
            14 => {
                let count = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if count > 64 || count > rem.len() / HASH32_WIRE_BYTES {
                    return None;
                }
                let mut missing_tx_ids =
                    Vec::with_capacity(count.min(rem.len() / HASH32_WIRE_BYTES));
                for _ in 0..count {
                    missing_tx_ids.push(Hash32::from_bytes(take32(bytes, &mut pos)?));
                }
                Self::RequestCommits { missing_tx_ids }
            }
            15 => {
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let from_nonce = take_u64(bytes, &mut pos)?;
                Self::RequestSenderCommits { sender, from_nonce }
            }
            16 => {
                let b_hex = String::from_utf8(take_bytes(bytes, &mut pos)?).ok()?;
                let headline = String::from_utf8(take_bytes(bytes, &mut pos)?).ok()?;
                let timestamp_unix = take_u64(bytes, &mut pos)?;
                if b_hex.len() > 256 || headline.len() > 512 {
                    return None;
                }
                Self::AnnounceGenesisBeacon {
                    btc_block_hash_hex: b_hex,
                    public_headline: headline,
                    timestamp_unix,
                }
            }
            17 => {
                let one_time_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let ephemeral_pub = take32(bytes, &mut pos)?;
                let view_tag = *bytes.get(pos)?;
                pos += 1;
                let kem_ciphertext = take_stealth_kem_ciphertext(bytes, &mut pos)?;
                Self::GossipStealthOutput {
                    one_time_address,
                    ephemeral_pub,
                    view_tag,
                    kem_ciphertext,
                }
            }
            19 => {
                let one_time_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let ephemeral_pub = take32(bytes, &mut pos)?;
                let view_tag = *bytes.get(pos)?;
                pos += 1;
                let encrypted_memo = take_bytes(bytes, &mut pos)?;
                if encrypted_memo.len() > 80 {
                    return None;
                }
                let kem_ciphertext = take_stealth_kem_ciphertext(bytes, &mut pos)?;
                Self::GossipStealthOutputV2 {
                    one_time_address,
                    ephemeral_pub,
                    view_tag,
                    encrypted_memo,
                    kem_ciphertext,
                }
            }
            22 => {
                let meta_bytes = take_bytes(bytes, &mut pos)?;
                if meta_bytes.len() != STEALTH_META_ADDRESS_BYTES {
                    return None;
                }
                Self::GossipStealthAddress { meta_bytes }
            }
            23 => Self::RequestStealthAddress {
                id: Hash32::from_bytes(take32(bytes, &mut pos)?),
            },
            24 => {
                let id = take_u64(bytes, &mut pos)?;
                let payload = take_bytes(bytes, &mut pos)?;
                if payload.is_empty() || payload[0] == 24 || payload[0] == 25 {
                    return None;
                }
                Self::ReliableGossip { id, payload }
            }
            25 => Self::GossipAck {
                id: take_u64(bytes, &mut pos)?,
            },
            26 => {
                let chain_id_hash = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let mut take_u16 = || -> Option<u16> {
                    let b = bytes.get(pos..pos + 2)?;
                    pos += 2;
                    Some(u16::from_le_bytes([b[0], b[1]]))
                };
                let protocol_version = take_u16()?;
                let max_known_version = take_u16()?;
                let build_number = take_u64(bytes, &mut pos)?;
                let feature_bits = take_u64(bytes, &mut pos)?;
                // Fields a later release appends are ignored (see `P2pMessage::Hello`).
                pos = bytes.len();
                Self::Hello {
                    chain_id_hash,
                    protocol_version,
                    max_known_version,
                    build_number,
                    feature_bits,
                }
            }
            21 => {
                let raw = bytes.get(pos..pos + HYBRID_KEY_BUNDLE_BYTES)?;
                pos += HYBRID_KEY_BUNDLE_BYTES;
                Self::ValidatorKeyBundle {
                    bundle: HybridKeyBundle::from_bytes(raw)?,
                }
            }
            27 => Self::AnnounceGenesisProof {
                headers: decode_btc_header_chain(bytes, &mut pos)?,
            },
            31 => {
                let raw = take_bytes(bytes, &mut pos)?;
                if raw.is_empty()
                    || raw.len() > crate::rpc_node_update::MAX_RELEASE_MANIFEST_WIRE_BYTES
                {
                    return None;
                }
                let manifest_text = String::from_utf8(raw).ok()?;
                Self::AnnounceNodeRelease { manifest_text }
            }
            32 => {
                let build_number = take_u64(bytes, &mut pos)?;
                let t_raw = take_bytes(bytes, &mut pos)?;
                if t_raw.is_empty() || t_raw.len() > 32 {
                    return None;
                }
                let target = String::from_utf8(t_raw).ok()?;
                let chunk_index = take_u32(bytes, &mut pos)?;
                Self::RequestReleaseChunk {
                    build_number,
                    target,
                    chunk_index,
                }
            }
            33 => {
                let build_number = take_u64(bytes, &mut pos)?;
                let t_raw = take_bytes(bytes, &mut pos)?;
                if t_raw.is_empty() || t_raw.len() > 32 {
                    return None;
                }
                let target = String::from_utf8(t_raw).ok()?;
                let chunk_index = take_u32(bytes, &mut pos)?;
                let total_chunks = take_u32(bytes, &mut pos)?;
                if total_chunks == 0 || chunk_index >= total_chunks {
                    return None;
                }
                let chunk_bytes = take_bytes(bytes, &mut pos)?;
                if chunk_bytes.is_empty()
                    || chunk_bytes.len() > crate::rpc_node_update::MAX_RELEASE_CHUNK_WIRE_BYTES
                {
                    return None;
                }
                let proof_len = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if proof_len > crate::rpc_node_update::MAX_RELEASE_MERKLE_PROOF_LEN
                    || proof_len > rem.len() / HASH32_WIRE_BYTES
                {
                    return None;
                }
                let mut merkle_proof =
                    Vec::with_capacity(proof_len.min(rem.len() / HASH32_WIRE_BYTES));
                for _ in 0..proof_len {
                    merkle_proof.push(Hash32::from_bytes(take32(bytes, &mut pos)?));
                }
                Self::ReleaseChunkData {
                    build_number,
                    target,
                    chunk_index,
                    total_chunks,
                    chunk_bytes,
                    merkle_proof,
                }
            }
            34 => Self::RequestGenesisProof,
            40 => {
                let proposal = SealProposal::decode_from(bytes, &mut pos)?;
                let (time_unix, settled_fees, shares) = decode_seal_contents(bytes, &mut pos)?;
                let ops = decode_op_ids(bytes, &mut pos, MAX_SEAL_OPS)?;
                let reserves = SealReserves::decode_from(bytes, &mut pos)?;
                Self::SealProposal {
                    proposal,
                    time_unix,
                    settled_fees,
                    shares,
                    ops,
                    reserves,
                }
            }
            47 => {
                let one_time_addresses: Vec<Address> =
                    decode_op_ids(bytes, &mut pos, MAX_REQUESTED_STEALTH_FUNDING)?
                        .into_iter()
                        .map(|id| Address::from_bytes(id.0))
                        .collect();
                if one_time_addresses.is_empty() {
                    return None;
                }
                Self::RequestStealthFunding { one_time_addresses }
            }
            41 => Self::SealVote {
                vote: SealVote::decode_from(bytes, &mut pos)?,
            },
            42 => Self::SealCommit {
                certificate: SealCertificate::decode_from(bytes, &mut pos)?,
            },
            43 => Self::RequestSeal {
                epoch: EpochId(take_u64(bytes, &mut pos)?),
                seal_id: Hash32::from_bytes(take32(bytes, &mut pos)?),
            },
            44 => {
                let (time_unix, settled_fees, shares) = decode_seal_contents(bytes, &mut pos)?;
                if !settled_fees.is_zero() {
                    return None;
                }
                Self::GenesisSeal { time_unix, shares }
            }
            45 => {
                let encoded_rpc = take_bytes(bytes, &mut pos)?;
                // Room for a hybrid-signed contract operation (up to 5.4 KB of signature) or a
                // quantum-safe pool transaction (about 55 KB).
                if encoded_rpc.is_empty() || encoded_rpc.len() > MAX_GOSSIPED_CONTRACT_RPC_BYTES {
                    return None;
                }
                Self::ContractOp { encoded_rpc }
            }
            46 => {
                let ids = decode_op_ids(bytes, &mut pos, MAX_REQUESTED_CONTRACT_OPS)?;
                if ids.is_empty() {
                    return None;
                }
                Self::RequestContractOps { ids }
            }
            // Tags 12 (`EpochSeal`) and 28 (`CertifiedEpochSeal`) are retired: a seal that
            // carries no committee decision is not a message this network has. Tags 20
            // (`GossipContractRpc`), 29 (`ContractVoteRequest`) and 30
            // (`CertifiedContractCommit`) are retired too: they made a node run a contract
            // operation when the message reached it, in whatever order and at whatever time
            // that was. An operation now runs only where a certified seal lists it. Tags 6
            // (`GossipPocketUpsert`) and 18 (`GossipStealthClaim`) are retired for the same
            // reason: they created or credited a Pocket on arrival. Both are contract
            // operations now (`ContractOp`).
            _ => return None,
        };
        if pos == bytes.len() { Some(msg) } else { None }
    }
}
