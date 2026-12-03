// SPDX-License-Identifier: Apache-2.0

//! Byte encoding of every node RPC response, with its opcode.

use super::wire::{MAX_PEERS_IN_REPLY, push_bytes};
use super::{NodeRpcResponse, offline_wire};

impl NodeRpcResponse {
    pub fn encoded_size_hint(&self) -> usize {
        match self {
            Self::Status { .. } => 97,
            Self::PocketInfo { .. } => 26,
            Self::FastPayReceipt { message, .. } => 88 + message.len(),
            Self::AckShutdown | Self::AckStealthAnnounce => 1,
            Self::Error(msg) => 5 + msg.len(),
            Self::LightAccountProof {
                inclusion_proof_bytes,
                ..
            } => 54 + inclusion_proof_bytes.len(),
            Self::GenesisUnlocked { message, .. } => 46 + message.len(),
            Self::StealthOutputs { outputs } => {
                5 + outputs.iter().map(|o| 77 + o.4.len()).sum::<usize>()
            }
            Self::StealthClaimReceipt { message, .. } => 62 + message.len(),
            Self::NetworkTelemetry { .. } => 109,
            Self::StealthOutputsV2 { outputs } => {
                5 + outputs
                    .iter()
                    .map(|o| 81 + o.4.len() + o.5.len())
                    .sum::<usize>()
            }
            Self::InspectResult {
                target_hex,
                inclusion_proof_bytes,
                ..
            } => 98 + target_hex.len() + inclusion_proof_bytes.len(),
            Self::ContractReceipt { message, .. } => 78 + message.len(),
            Self::HtlcList { escrows } => {
                5 + escrows
                    .iter()
                    .map(|e| 146 + if e.7.is_some() { 32 } else { 0 })
                    .sum::<usize>()
            }
            Self::PayChannelList { channels } => 5 + channels.len() * 154,
            Self::SwapOfferList { offers } => 5 + offers.iter().map(|r| 4 + r.len()).sum::<usize>(),
            Self::AssetPortfolio { assets } => {
                5 + assets.iter().map(|a| 53 + a.1.len()).sum::<usize>()
            }
            Self::SupplyAndContractsSummary { group_pledges, .. } => {
                50 + group_pledges.iter().map(|c| 61 + c.1.len()).sum::<usize>()
            }
            Self::OrderBookSnapshot { orders } => 5 + orders.len() * 121,
            Self::StealthAddressPublished { .. } => 33,
            Self::StealthAddressLookup { meta_bytes, .. } => 37 + meta_bytes.len(),
            Self::PqPoolNotes { notes, .. } => {
                1 + 4 + 4 + 8 + 32 + 2 + notes.iter().map(|n| 2 + n.len()).sum::<usize>()
            }
            Self::PqNullifierStatus { spent } => 2 + spent.len(),
            Self::HandleResolution {
                normalized_name,
                stealth_uri,
                ..
            } => 50 + normalized_name.len() + stealth_uri.len(),
            Self::LaneAndDeedSnapshot {
                deeds,
                endorsements,
                ..
            } => {
                17 + deeds
                    .iter()
                    .map(|a| 136 + a.3.len() + a.4.len())
                    .sum::<usize>()
                    + endorsements.iter().map(|t| 141 + t.3.len()).sum::<usize>()
            }
            Self::PollSnapshot { polls, .. } => {
                9 + polls
                    .iter()
                    .map(|p| 80 + p.1.len() + p.2.len())
                    .sum::<usize>()
            }
            Self::PoolsAndPricesSnapshot { pools, feeds } => {
                9 + pools.iter().map(|p| 60 + p.1.len()).sum::<usize>()
                    + feeds.iter().map(|f| 24 + f.0.len()).sum::<usize>()
            }
            Self::LimitedKeyStates { states } => 2 + 41 * states.len(),
            Self::Peers { peers } => 3 + 19 * peers.len(),
            Self::MiningJob { .. } => 1 + 8 + 32 + 4 * 4 + 1,
            Self::DepositFilterRecord { allowlist, .. } => 45 + allowlist.len() * 32,
            Self::OfflineAllowanceStates { states } => offline_wire::states_size_hint(states),
            Self::GuardianKeyRecord(_) | Self::FamilyPocketRecord(_) => {
                crate::rpc_family_guardian::response_size_hint(self)
            }
            Self::CancellableSends { sends, .. } => 18 + sends.len() * 112,
            Self::RetryWithCookie { .. }
            | Self::ContractPending { .. }
            | Self::VaultInfo(_)
            | Self::LegacyOwnerStatus(_)
            | Self::FinalizedLegacyPage { .. } => {
                crate::rpc_vault_and_legacy::response_size_hint(self)
            }
            Self::NodeUpdateStatus(_) => crate::rpc_node_update::response_size_hint(self),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        self.encode_into(&mut out);
        // Debug builds (and so every test run) check that the hand-written encoder and
        // decoder agree: anything the decoder accepts must come back unchanged
        // (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid values, which
        // tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "wire message encoder and decoder disagree");
        }
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.encoded_size_hint());
        match self {
            Self::Status {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator_address,
            } => {
                out.push(1);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(&circulating_supply.bits().to_le_bytes());
                out.extend_from_slice(&total_burned.bits().to_le_bytes());
                out.extend_from_slice(&finalized_tx_count.to_le_bytes());
                out.extend_from_slice(state_root.as_bytes());
                out.extend_from_slice(validator_address.as_bytes());
            }
            Self::PocketInfo {
                found,
                balance,
                nonce,
                daily_limit,
            } => {
                out.push(2);
                out.push(*found as u8);
                out.extend_from_slice(&balance.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(&daily_limit.bits().to_le_bytes());
            }
            Self::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                message,
            } => {
                out.push(3);
                out.push(*accepted as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(&finality_latency_ms.to_le_bytes());
                out.extend_from_slice(&fee_worker.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                out.extend_from_slice(new_state_root.as_bytes());
                push_bytes(out, message.as_bytes());
            }
            Self::AckShutdown => out.push(4),
            Self::Error(msg) => {
                out.push(5);
                push_bytes(out, msg.as_bytes());
            }
            Self::LightAccountProof {
                found,
                authenticated_root,
                balance,
                nonce,
                inclusion_proof_bytes,
            } => {
                out.push(6);
                out.push(*found as u8);
                out.extend_from_slice(authenticated_root.as_bytes());
                out.extend_from_slice(&balance.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                push_bytes(out, inclusion_proof_bytes);
            }
            Self::GenesisUnlocked {
                unlocked,
                active_epoch,
                epoch0_seed,
                message,
            } => {
                out.push(7);
                out.push(*unlocked as u8);
                out.extend_from_slice(&active_epoch.0.to_le_bytes());
                out.extend_from_slice(epoch0_seed.as_bytes());
                push_bytes(out, message.as_bytes());
            }
            Self::AckStealthAnnounce => out.push(8),
            Self::StealthOutputs { outputs } => {
                out.push(9);
                out.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
                for (addr, amt, eph, vt, kem_ct) in outputs {
                    out.extend_from_slice(addr.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                    out.extend_from_slice(eph);
                    out.push(*vt);
                    push_bytes(out, kem_ct);
                }
            }
            Self::StealthClaimReceipt {
                accepted,
                claimed_amount,
                fee_burned,
                new_pocket_balance,
                new_state_root,
                message,
            } => {
                out.push(10);
                out.push(*accepted as u8);
                out.extend_from_slice(&claimed_amount.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                out.extend_from_slice(&new_pocket_balance.bits().to_le_bytes());
                out.extend_from_slice(new_state_root.as_bytes());
                push_bytes(out, message.as_bytes());
            }
            Self::NetworkTelemetry {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator_address,
                connected_peers,
                active_miners,
                peers_seen_24h,
            } => {
                out.push(11);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(&circulating_supply.bits().to_le_bytes());
                out.extend_from_slice(&total_burned.bits().to_le_bytes());
                out.extend_from_slice(&finalized_tx_count.to_le_bytes());
                out.extend_from_slice(state_root.as_bytes());
                out.extend_from_slice(validator_address.as_bytes());
                out.extend_from_slice(&connected_peers.to_le_bytes());
                out.extend_from_slice(&active_miners.to_le_bytes());
                out.extend_from_slice(&peers_seen_24h.to_le_bytes());
            }
            Self::StealthOutputsV2 { outputs } => {
                out.push(12);
                out.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
                for (addr, amt, eph, vt, memo, kem_ct) in outputs {
                    out.extend_from_slice(addr.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                    out.extend_from_slice(eph);
                    out.push(*vt);
                    push_bytes(out, memo);
                    push_bytes(out, kem_ct);
                }
            }
            Self::InspectResult {
                kind,
                target_hex,
                address,
                balance,
                nonce,
                epoch,
                authenticated_root,
                inclusion_proof_bytes,
            } => {
                out.push(13);
                out.push(*kind);
                push_bytes(out, target_hex.as_bytes());
                out.extend_from_slice(address.as_bytes());
                out.extend_from_slice(&balance.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(authenticated_root.as_bytes());
                push_bytes(out, inclusion_proof_bytes);
            }
            Self::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            } => {
                out.push(14);
                out.push(*accepted as u8);
                out.extend_from_slice(contract_id.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(new_state_root.as_bytes());
                push_bytes(out, message.as_bytes());
            }
            Self::HtlcList { escrows } => {
                out.push(15);
                out.extend_from_slice(&(escrows.len() as u32).to_le_bytes());
                for (id, snd, rcv, amt, hl, exp, st, pre) in escrows {
                    out.extend_from_slice(id.as_bytes());
                    out.extend_from_slice(snd.as_bytes());
                    out.extend_from_slice(rcv.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                    out.extend_from_slice(hl.as_bytes());
                    out.extend_from_slice(&exp.to_le_bytes());
                    out.push(*st);
                    match pre {
                        Some(p) => {
                            out.push(1);
                            out.extend_from_slice(p);
                        }
                        None => out.push(0),
                    }
                }
            }
            Self::PayChannelList { channels } => {
                out.push(16);
                out.extend_from_slice(&(channels.len() as u32).to_le_bytes());
                for (cid, payer, pk, payee, dep, exp, closed, settled) in channels {
                    out.extend_from_slice(cid.as_bytes());
                    out.extend_from_slice(payer.as_bytes());
                    out.push(pk.scheme as u8);
                    out.extend_from_slice(pk.merkle_root.as_bytes());
                    out.extend_from_slice(payee.as_bytes());
                    out.extend_from_slice(&dep.bits().to_le_bytes());
                    out.extend_from_slice(&exp.to_le_bytes());
                    out.push(*closed as u8);
                    out.extend_from_slice(&settled.bits().to_le_bytes());
                }
            }
            Self::SwapOfferList { offers } => {
                out.push(17);
                out.extend_from_slice(&(offers.len() as u32).to_le_bytes());
                for raw in offers {
                    push_bytes(out, raw);
                }
            }
            Self::AssetPortfolio { assets } => {
                out.push(18);
                out.extend_from_slice(&(assets.len() as u32).to_le_bytes());
                for (aid, ticker, sup, dec, bal) in assets {
                    out.extend_from_slice(aid.as_bytes());
                    push_bytes(out, ticker.as_bytes());
                    out.extend_from_slice(&sup.to_le_bytes());
                    out.push(*dec);
                    out.extend_from_slice(&bal.to_le_bytes());
                }
            }
            Self::SupplyAndContractsSummary {
                pockets_total,
                stealth_utxos_total,
                locked_contracts_total,
                circulating_supply,
                total_burned,
                delta_conserved,
                open_script_vaults,
                group_pledges,
            } => {
                out.push(19);
                out.extend_from_slice(&pockets_total.bits().to_le_bytes());
                out.extend_from_slice(&stealth_utxos_total.bits().to_le_bytes());
                out.extend_from_slice(&locked_contracts_total.bits().to_le_bytes());
                out.extend_from_slice(&circulating_supply.bits().to_le_bytes());
                out.extend_from_slice(&total_burned.bits().to_le_bytes());
                out.push(*delta_conserved as u8);
                out.extend_from_slice(&open_script_vaults.to_le_bytes());
                out.extend_from_slice(&(group_pledges.len() as u32).to_le_bytes());
                for (cid, title, pledged, goal, dl, st) in group_pledges {
                    out.extend_from_slice(cid.as_bytes());
                    push_bytes(out, title.as_bytes());
                    out.extend_from_slice(&pledged.bits().to_le_bytes());
                    out.extend_from_slice(&goal.bits().to_le_bytes());
                    out.extend_from_slice(&dl.to_le_bytes());
                    out.push(*st);
                }
            }
            Self::OrderBookSnapshot { orders } => {
                out.push(20);
                out.extend_from_slice(&(orders.len() as u32).to_le_bytes());
                for (oid, maker, aid, is_sell, rem, price, esc) in orders {
                    out.extend_from_slice(oid.as_bytes());
                    out.extend_from_slice(maker.as_bytes());
                    out.extend_from_slice(aid.as_bytes());
                    out.push(*is_sell as u8);
                    out.extend_from_slice(&rem.to_le_bytes());
                    out.extend_from_slice(&price.to_le_bytes());
                    out.extend_from_slice(&esc.bits().to_le_bytes());
                }
            }
            Self::StealthAddressPublished { id } => {
                out.push(26);
                out.extend_from_slice(id.as_bytes());
            }
            Self::StealthAddressLookup { id, meta_bytes } => {
                out.push(27);
                out.extend_from_slice(id.as_bytes());
                push_bytes(out, meta_bytes);
            }
            Self::PqPoolNotes {
                total_notes,
                start_index,
                pool_balance,
                root,
                notes,
            } => {
                out.push(28);
                out.extend_from_slice(&total_notes.to_le_bytes());
                out.extend_from_slice(&start_index.to_le_bytes());
                out.extend_from_slice(&pool_balance.bits().to_le_bytes());
                out.extend_from_slice(root);
                out.extend_from_slice(&(notes.len() as u16).to_le_bytes());
                for n in notes {
                    out.extend_from_slice(&(n.len() as u16).to_le_bytes());
                    out.extend_from_slice(n);
                }
            }
            Self::PqNullifierStatus { spent } => {
                out.push(29);
                out.push(spent.len() as u8);
                spent.iter().for_each(|&s| out.push(u8::from(s)));
            }
            Self::HandleResolution {
                found,
                normalized_name,
                owner,
                stealth_uri,
                registered_epoch,
            } => {
                out.push(21);
                out.push(*found as u8);
                push_bytes(out, normalized_name.as_bytes());
                out.extend_from_slice(owner.as_bytes());
                push_bytes(out, stealth_uri.as_bytes());
                out.extend_from_slice(&registered_epoch.to_le_bytes());
            }
            Self::LaneAndDeedSnapshot {
                next_lane_seq,
                deeds,
                endorsements,
            } => {
                out.push(22);
                out.extend_from_slice(&next_lane_seq.to_le_bytes());
                out.extend_from_slice(&(deeds.len() as u32).to_le_bytes());
                for (aid, iss, own, col, title, chash) in deeds {
                    out.extend_from_slice(aid.as_bytes());
                    out.extend_from_slice(iss.as_bytes());
                    out.extend_from_slice(own.as_bytes());
                    push_bytes(out, col.as_bytes());
                    push_bytes(out, title.as_bytes());
                    out.extend_from_slice(chash.as_bytes());
                }
                out.extend_from_slice(&(endorsements.len() as u32).to_le_bytes());
                for (att_id, endorser, subj, schema, comm, exp, rev) in endorsements {
                    out.extend_from_slice(att_id.as_bytes());
                    out.extend_from_slice(endorser.as_bytes());
                    out.extend_from_slice(subj.as_bytes());
                    push_bytes(out, schema.as_bytes());
                    out.extend_from_slice(comm.as_bytes());
                    out.extend_from_slice(&exp.to_le_bytes());
                    out.push(*rev as u8);
                }
            }
            Self::PollSnapshot {
                polls,
                total_delegates,
            } => {
                out.push(23);
                out.extend_from_slice(&total_delegates.to_le_bytes());
                out.extend_from_slice(&(polls.len() as u32).to_le_bytes());
                for (pid, title, pkey, pval, yes_b, no_b, abs_b, dl) in polls {
                    out.extend_from_slice(pid.as_bytes());
                    push_bytes(out, title.as_bytes());
                    push_bytes(out, pkey.as_bytes());
                    out.extend_from_slice(&pval.to_le_bytes());
                    out.extend_from_slice(&yes_b.to_le_bytes());
                    out.extend_from_slice(&no_b.to_le_bytes());
                    out.extend_from_slice(&abs_b.to_le_bytes());
                    out.extend_from_slice(&dl.to_le_bytes());
                }
            }
            // Tag 24 is retired (`RETIRED_RESPONSE_TAGS`).
            Self::PoolsAndPricesSnapshot { pools, feeds } => {
                out.push(25);
                out.extend_from_slice(&(pools.len() as u32).to_le_bytes());
                for (aid, ticker, rxcr, rasset, lp) in pools {
                    out.extend_from_slice(aid.as_bytes());
                    push_bytes(out, ticker.as_bytes());
                    out.extend_from_slice(&rxcr.bits().to_le_bytes());
                    out.extend_from_slice(&rasset.to_le_bytes());
                    out.extend_from_slice(&lp.to_le_bytes());
                }
                out.extend_from_slice(&(feeds.len() as u32).to_le_bytes());
                for (fid, med, cnt, ts) in feeds {
                    push_bytes(out, fid.as_bytes());
                    out.extend_from_slice(&med.to_le_bytes());
                    out.extend_from_slice(&cnt.to_le_bytes());
                    out.extend_from_slice(&ts.to_le_bytes());
                }
            }
            Self::OfflineAllowanceStates { states } => offline_wire::encode_states(states, out),
            Self::LimitedKeyStates { states } => {
                out.push(61);
                out.push(states.len() as u8);
                for (id, spent, revoked) in states {
                    out.extend_from_slice(id.as_bytes());
                    out.extend_from_slice(&spent.bits().to_le_bytes());
                    out.push(u8::from(*revoked));
                }
            }
            Self::Peers { peers } => {
                out.push(100);
                let n = peers.len().min(MAX_PEERS_IN_REPLY);
                out.extend_from_slice(&(n as u16).to_le_bytes());
                for p in &peers[..n] {
                    crate::dht::encode_socket_addr(p, out);
                }
            }
            Self::MiningJob {
                epoch,
                epoch_seed,
                min_cpu_zero_bits,
                scratchpad_words,
                rounds,
                ms_left_in_epoch,
                mining_open,
            } => {
                out.push(95);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(epoch_seed.as_bytes());
                out.extend_from_slice(&min_cpu_zero_bits.to_le_bytes());
                out.extend_from_slice(&scratchpad_words.to_le_bytes());
                out.extend_from_slice(&rounds.to_le_bytes());
                out.extend_from_slice(&ms_left_in_epoch.to_le_bytes());
                out.push(u8::from(*mining_open));
            }
            Self::DepositFilterRecord {
                owner,
                active,
                min_deposit,
                strict_allowlist_only,
                allowlist,
            } => {
                out.push(40);
                out.extend_from_slice(owner.as_bytes());
                out.push(*active as u8);
                out.extend_from_slice(&min_deposit.bits().to_le_bytes());
                out.push(*strict_allowlist_only as u8);
                out.push(allowlist.len() as u8);
                for a in allowlist {
                    out.extend_from_slice(a.as_bytes());
                }
            }
            Self::GuardianKeyRecord(_) | Self::FamilyPocketRecord(_) => {
                crate::rpc_family_guardian::encode_response(self, out)
            }
            Self::CancellableSends {
                now_unix,
                settle_grace_secs,
                sends,
            } => {
                out.push(90);
                out.extend_from_slice(&now_unix.to_le_bytes());
                out.extend_from_slice(&settle_grace_secs.to_le_bytes());
                out.push(sends.len() as u8);
                for (id, from, to, amount, until) in sends {
                    out.extend_from_slice(id.as_bytes());
                    out.extend_from_slice(from.as_bytes());
                    out.extend_from_slice(to.as_bytes());
                    out.extend_from_slice(&amount.bits().to_le_bytes());
                    out.extend_from_slice(&until.to_le_bytes());
                }
            }
            Self::RetryWithCookie { .. }
            | Self::ContractPending { .. }
            | Self::VaultInfo(_)
            | Self::LegacyOwnerStatus(_)
            | Self::FinalizedLegacyPage { .. } => {
                crate::rpc_vault_and_legacy::encode_response(self, out)
            }
            Self::NodeUpdateStatus(_) => crate::rpc_node_update::encode_response(self, out),
        }
    }
}
