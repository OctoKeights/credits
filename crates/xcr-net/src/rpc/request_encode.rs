// SPDX-License-Identifier: Apache-2.0

//! Byte encoding of every node RPC request, with its opcode.

use xcr_types::TransactionKind;

use super::wire::{push_bytes, push_pubkey};
use super::{NodeRpcRequest, offline_wire};

impl NodeRpcRequest {
    pub fn encoded_size_hint(&self) -> usize {
        match self {
            Self::GetStatus
            | Self::ShutdownDaemon
            | Self::GetStealthOutputs
            | Self::GetNetworkTelemetry
            | Self::GetStealthOutputsV2
            | Self::GetHtlcs
            | Self::GetPayChannels
            | Self::GetSwapOffers
            | Self::GetSupplyAndContractsSummary
            | Self::GetPollSummary
            | Self::GetPoolsAndPrices => 1,
            Self::GetStealthOutputsAfter { .. } => 33,
            Self::RegisterPocket { .. } => 82,
            Self::GetPocket { .. }
            | Self::GetLightAccountProof { .. }
            | Self::RefundHtlc { .. }
            | Self::GetHtlcById { .. }
            | Self::FinalizeGroupPledge { .. } => 33,
            Self::SubmitBulletproofFastPay {
                tx,
                bulletproof_672,
                ..
            } => {
                let null_extra = match &tx.kind {
                    TransactionKind::FastTransfer {
                        innocence_nullifier: Some(_),
                        ..
                    } => 32,
                    _ => 0,
                };
                195 + null_extra + tx.signature_bytes.len() + bulletproof_672.len()
            }
            Self::UnlockMainnetGenesis {
                btc_block_hash_hex,
                public_headline,
            } => 9 + btc_block_hash_hex.len() + public_headline.len(),
            Self::AnnounceStealthOutput { kem_ciphertext, .. } => 70 + kem_ciphertext.len(),
            Self::ClaimStealthUtxo {
                claim_signature, ..
            } => 166 + claim_signature.len(),
            Self::AnnounceStealthOutputV2 {
                encrypted_memo,
                kem_ciphertext,
                ..
            } => 74 + encrypted_memo.len() + kem_ciphertext.len(),
            Self::InspectQuery { query } => 5 + query.len(),
            Self::LockHtlc { .. } => 267,
            Self::ClaimHtlc { .. } => 65,
            Self::OpenPayChannel { .. } | Self::CreateHeldPayment { .. } => 235,
            Self::ClosePayChannel { .. } => 106,
            Self::CashOrCancelCheck { check_bytes, .. } => 144 + check_bytes.len(),
            Self::PostSwapOffer { offer_bytes } => 5 + offer_bytes.len(),
            Self::LockScriptVault { .. } | Self::JoinGroupPledge { .. } => 227,
            Self::SpendScriptVault {
                script_bytes,
                witness_bytes,
                payouts,
                ..
            } => 42 + script_bytes.len() + witness_bytes.len() + payouts.len() * 40,
            Self::ExecuteLimitedKey {
                grant_bytes,
                sponsor,
                ..
            } => 233 + grant_bytes.len() + if sponsor.is_some() { 130 } else { 0 },
            Self::IssueToken { ticker, .. } => 200 + ticker.len(),
            Self::SendToken { .. } | Self::TokenFeeTransfer { .. } => 259,
            Self::GetTokenBalances { owner } => 2 + if owner.is_some() { 32 } else { 0 },
            Self::CreateGroupPledge { title, .. } => 231 + title.len(),
            Self::PlaceOrder { .. } => 237,
            Self::CancelOrder { .. } | Self::ClaimOrReclaimHeldPayment { .. } => 163,
            Self::ConvertingPayment { out_asset_id, .. } => {
                268 + if out_asset_id.is_some() { 32 } else { 0 }
            }
            Self::GetOrderBook { asset_id } => 2 + if asset_id.is_some() { 32 } else { 0 },
            Self::RegisterOrTransferHandle {
                normalized_name,
                stealth_uri,
                ..
            } => 228 + normalized_name.len() + stealth_uri.len(),
            Self::ResolveHandle { name } => 5 + name.len(),
            Self::PublishStealthAddress { meta_bytes } => 5 + meta_bytes.len(),
            Self::LookupStealthAddress { .. } => 33,
            Self::PqPoolTransact { tx_bytes } => 5 + tx_bytes.len(),
            Self::GetPqPoolNotes { .. } => 5,
            Self::CheckPqNullifiers { nullifiers } => 2 + 32 * nullifiers.len(),
            Self::ParallelLanePay { .. } => 223,
            Self::GetDeedsAndEndorsements {
                owner_or_subject, ..
            } => 6 + if owner_or_subject.is_some() { 32 } else { 0 },
            Self::ExecuteBundle { ops_bytes, .. } => 199 + ops_bytes.len(),
            Self::IssueOrTransferDeed {
                collection, title, ..
            } => 292 + collection.len() + title.len(),
            Self::IssueOrRevokeEndorsement { schema, .. } => 296 + schema.len(),
            Self::PollAction {
                title, param_key, ..
            } => 237 + title.len() + param_key.len(),
            Self::SetDepositFilter { allowlist, .. } => 189 + allowlist.len() * 32,
            Self::PoolLiquidity { .. } | Self::BestPriceSwap { .. } => 236,
            Self::SubmitPriceReport { feed_id, .. } => 183 + feed_id.len(),
            Self::LocalCurrencyPayment { feed_id, .. } => 239 + feed_id.len(),
            Self::FreeDailyTransfer { .. } => 212,
            Self::CreateDrop { .. } => 221,
            Self::ClaimOrReclaimDrop { .. } => 130,
            Self::BurnWithReceipt { asset_id, memo, .. } => {
                200 + if asset_id.is_some() { 32 } else { 0 } + memo.len()
            }
            Self::BindOrUseRestrictedKey { .. } => 271,
            Self::GetLimitedKeyStates { session_ids } => 2 + 32 * session_ids.len(),
            Self::GetPeers { .. } => 3,
            Self::GetMiningJob => 1,
            Self::SubmitEarnOnlyShare { .. } => 1 + 8 + 8 + 4 + 33,
            Self::LookupDeedOrEndorsement { .. } | Self::GetDepositFilter { .. } => 33,
            Self::OpenOfflineAllowance { .. }
            | Self::ClaimOfflinePayment { .. }
            | Self::CloseOfflineAllowance { .. }
            | Self::GetOfflineAllowances { .. }
            | Self::ListOfflineAllowances { .. } => offline_wire::request_size_hint(self),
            Self::RegisterGuardianKey(_)
            | Self::GetGuardianKey { .. }
            | Self::AdjustLimitedKey(_)
            | Self::GetFamilyPocket { .. } => crate::rpc_family_guardian::request_size_hint(self),
            Self::CreateCancellableSend { sig, .. } => 186 + sig.len(),
            Self::CancelCancellableSend { sig, .. } => 102 + sig.len(),
            Self::GetCancellableSends { .. } => 33,
            Self::GetContractReceipt { .. } => 33,
            Self::WithCookie { .. }
            | Self::VaultDeposit(_)
            | Self::VaultQueueWithdrawal(_)
            | Self::VaultEmergencyCancel(_)
            | Self::GetVaultState { .. }
            | Self::SetLegacySplitPolicy(_)
            | Self::HeartbeatPing(_)
            | Self::BeginLegacyClaim { .. }
            | Self::CancelLegacyClaim(_)
            | Self::FinalizeLegacyDistribution { .. }
            | Self::GetLegacyStatus { .. }
            | Self::UnlockGenesisWithHeaders { .. } => {
                crate::rpc_vault_and_legacy::request_size_hint(self)
            }
            Self::SeedNodeReleaseChunk(_) | Self::GetNodeUpdateStatus => {
                crate::rpc_node_update::request_size_hint(self)
            }
            Self::WithAdminToken { inner, .. } => 1 + 32 + 4 + inner.encoded_size_hint(),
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
            Self::GetStatus => out.push(1),
            Self::RegisterPocket {
                address,
                public_key,
                grant_from_miner,
                daily_limit,
            } => {
                out.push(2);
                out.extend_from_slice(address.as_bytes());
                out.push(public_key.scheme as u8);
                out.extend_from_slice(public_key.merkle_root.as_bytes());
                out.extend_from_slice(&grant_from_miner.bits().to_le_bytes());
                out.extend_from_slice(&daily_limit.bits().to_le_bytes());
            }
            Self::GetPocket { address } => {
                out.push(3);
                out.extend_from_slice(address.as_bytes());
            }
            Self::SubmitBulletproofFastPay {
                tx,
                value_commitment,
                bulletproof_672,
            } => {
                let TransactionKind::FastTransfer {
                    from,
                    to_stealth,
                    stealth_view_tag,
                    amount,
                    fee,
                    nonce,
                    commitment,
                    innocence_nullifier,
                } = &tx.kind
                else {
                    panic!("SubmitBulletproofFastPay requires FastTransfer");
                };
                out.push(4);
                out.extend_from_slice(tx.id.as_bytes());
                out.extend_from_slice(from.as_bytes());
                out.extend_from_slice(to_stealth.as_bytes());
                out.push(*stealth_view_tag);
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(commitment.as_bytes());
                match innocence_nullifier {
                    Some(n) => {
                        out.push(1);
                        out.extend_from_slice(n.as_bytes());
                    }
                    None => out.push(0),
                }
                push_bytes(out, &tx.signature_bytes);
                out.extend_from_slice(value_commitment);
                push_bytes(out, bulletproof_672);
            }
            Self::ShutdownDaemon => out.push(5),
            Self::GetLightAccountProof { address } => {
                out.push(6);
                out.extend_from_slice(address.as_bytes());
            }
            Self::UnlockMainnetGenesis {
                btc_block_hash_hex,
                public_headline,
            } => {
                out.push(7);
                push_bytes(out, btc_block_hash_hex.as_bytes());
                push_bytes(out, public_headline.as_bytes());
            }
            Self::AnnounceStealthOutput {
                one_time_address,
                ephemeral_pub,
                view_tag,
                kem_ciphertext,
            } => {
                out.push(8);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(ephemeral_pub);
                out.push(*view_tag);
                push_bytes(out, kem_ciphertext);
            }
            Self::GetStealthOutputs => out.push(9),
            Self::ClaimStealthUtxo {
                one_time_address,
                claimant_pocket,
                claimant_pubkey,
                spend_pub,
                kdf,
                claim_signature,
            } => {
                out.push(10);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(claimant_pocket.as_bytes());
                out.push(claimant_pubkey.scheme as u8);
                out.extend_from_slice(claimant_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(spend_pub);
                out.extend_from_slice(kdf);
                push_bytes(out, claim_signature);
            }
            Self::GetNetworkTelemetry => out.push(11),
            Self::AnnounceStealthOutputV2 {
                one_time_address,
                ephemeral_pub,
                view_tag,
                encrypted_memo,
                kem_ciphertext,
            } => {
                out.push(12);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(ephemeral_pub);
                out.push(*view_tag);
                push_bytes(out, encrypted_memo);
                push_bytes(out, kem_ciphertext);
            }
            Self::GetStealthOutputsV2 => out.push(13),
            Self::GetStealthOutputsAfter { after } => {
                out.push(70);
                out.extend_from_slice(after.as_bytes());
            }
            Self::InspectQuery { query } => {
                out.push(14);
                push_bytes(out, query.as_bytes());
            }
            Self::LockHtlc {
                escrow_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                fee,
                hashlock,
                expiry_unix,
                salt,
                sig65,
            } => {
                out.push(15);
                out.extend_from_slice(escrow_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                out.push(sender_pubkey.scheme as u8);
                out.extend_from_slice(sender_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(hashlock.as_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::ClaimHtlc {
                escrow_id,
                preimage,
            } => {
                out.push(16);
                out.extend_from_slice(escrow_id.as_bytes());
                out.extend_from_slice(preimage);
            }
            Self::RefundHtlc { escrow_id } => {
                out.push(17);
                out.extend_from_slice(escrow_id.as_bytes());
            }
            Self::GetHtlcs => out.push(18),
            Self::GetHtlcById { escrow_id } => {
                out.push(92);
                out.extend_from_slice(escrow_id.as_bytes());
            }
            Self::OpenPayChannel {
                channel_id,
                payer,
                payer_pubkey,
                payee,
                deposit,
                fee,
                expiry_unix,
                salt,
                sig65,
            } => {
                out.push(19);
                out.extend_from_slice(channel_id.as_bytes());
                out.extend_from_slice(payer.as_bytes());
                out.push(payer_pubkey.scheme as u8);
                out.extend_from_slice(payer_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(payee.as_bytes());
                out.extend_from_slice(&deposit.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::ClosePayChannel {
                channel_id,
                cumulative_amount,
                voucher_sig65,
            } => {
                out.push(20);
                out.extend_from_slice(channel_id.as_bytes());
                out.extend_from_slice(&cumulative_amount.bits().to_le_bytes());
                push_bytes(out, voucher_sig65);
            }
            Self::GetPayChannels => out.push(21),
            Self::CashOrCancelCheck {
                is_cancel,
                check_bytes,
                check_id,
                actor_pubkey,
                actual_amount,
                actor_sig65,
            } => {
                out.push(22);
                out.push(*is_cancel as u8);
                push_bytes(out, check_bytes);
                out.extend_from_slice(check_id.as_bytes());
                out.push(actor_pubkey.scheme as u8);
                out.extend_from_slice(actor_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(&actual_amount.bits().to_le_bytes());
                push_bytes(out, actor_sig65);
            }
            Self::PostSwapOffer { offer_bytes } => {
                out.push(23);
                push_bytes(out, offer_bytes);
            }
            Self::GetSwapOffers => out.push(24),
            Self::LockScriptVault {
                vault_id,
                depositor,
                depositor_pubkey,
                script_hash,
                amount,
                fee,
                salt,
                sig65,
            } => {
                out.push(25);
                out.extend_from_slice(vault_id.as_bytes());
                out.extend_from_slice(depositor.as_bytes());
                out.push(depositor_pubkey.scheme as u8);
                out.extend_from_slice(depositor_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(script_hash.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::SpendScriptVault {
                vault_id,
                script_bytes,
                witness_bytes,
                payouts,
            } => {
                out.push(26);
                out.extend_from_slice(vault_id.as_bytes());
                push_bytes(out, script_bytes);
                push_bytes(out, witness_bytes);
                out.push(payouts.len() as u8);
                for (a, amt) in payouts {
                    out.extend_from_slice(a.as_bytes());
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                }
            }
            Self::ExecuteLimitedKey {
                is_revoke,
                grant_bytes,
                session_id,
                spend_id,
                recipient,
                amount,
                fee,
                spend_salt,
                actor_pubkey,
                actor_sig65,
                sponsor,
            } => {
                out.push(27);
                out.push(*is_revoke as u8);
                push_bytes(out, grant_bytes);
                out.extend_from_slice(session_id.as_bytes());
                out.extend_from_slice(spend_id.as_bytes());
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(spend_salt);
                out.push(actor_pubkey.scheme as u8);
                out.extend_from_slice(actor_pubkey.merkle_root.as_bytes());
                push_bytes(out, actor_sig65);
                match sponsor {
                    Some((sp_addr, sp_pk, sp_sig)) => {
                        out.push(1);
                        out.extend_from_slice(sp_addr.as_bytes());
                        out.push(sp_pk.scheme as u8);
                        out.extend_from_slice(sp_pk.merkle_root.as_bytes());
                        push_bytes(out, sp_sig);
                    }
                    None => out.push(0),
                }
            }
            Self::IssueToken {
                asset_id,
                issuer,
                issuer_pubkey,
                ticker,
                total_supply,
                decimals,
                fee,
                salt,
                sig65,
            } => {
                out.push(28);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(issuer.as_bytes());
                out.push(issuer_pubkey.scheme as u8);
                out.extend_from_slice(issuer_pubkey.merkle_root.as_bytes());
                push_bytes(out, ticker.as_bytes());
                out.extend_from_slice(&total_supply.to_le_bytes());
                out.push(*decimals);
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::SendToken {
                xfer_id,
                asset_id,
                sender,
                sender_pubkey,
                recipient,
                units,
                fee,
                salt,
                sig65,
            } => {
                out.push(29);
                out.extend_from_slice(xfer_id.as_bytes());
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                out.push(sender_pubkey.scheme as u8);
                out.extend_from_slice(sender_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetTokenBalances { owner } => {
                out.push(30);
                match owner {
                    Some(a) => {
                        out.push(1);
                        out.extend_from_slice(a.as_bytes());
                    }
                    None => out.push(0),
                }
            }
            Self::CreateGroupPledge {
                group_pledge_id,
                creator,
                creator_pubkey,
                beneficiary,
                title,
                goal_amount,
                deadline_unix,
                salt,
                sig65,
            } => {
                out.push(31);
                out.extend_from_slice(group_pledge_id.as_bytes());
                out.extend_from_slice(creator.as_bytes());
                out.push(creator_pubkey.scheme as u8);
                out.extend_from_slice(creator_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(beneficiary.as_bytes());
                push_bytes(out, title.as_bytes());
                out.extend_from_slice(&goal_amount.bits().to_le_bytes());
                out.extend_from_slice(&deadline_unix.to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::JoinGroupPledge {
                pledge_id,
                group_pledge_id,
                backer,
                backer_pubkey,
                amount,
                fee,
                salt,
                sig65,
            } => {
                out.push(32);
                out.extend_from_slice(pledge_id.as_bytes());
                out.extend_from_slice(group_pledge_id.as_bytes());
                out.extend_from_slice(backer.as_bytes());
                out.push(backer_pubkey.scheme as u8);
                out.extend_from_slice(backer_pubkey.merkle_root.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::FinalizeGroupPledge { group_pledge_id } => {
                out.push(33);
                out.extend_from_slice(group_pledge_id.as_bytes());
            }
            Self::GetSupplyAndContractsSummary => out.push(34),
            Self::PlaceOrder {
                order_id,
                maker,
                maker_pubkey,
                asset_id,
                is_sell_asset,
                asset_units,
                price_bits_per_unit,
                immediate_or_cancel,
                fee,
                salt,
                sig65,
            } => {
                out.push(35);
                out.extend_from_slice(order_id.as_bytes());
                out.extend_from_slice(maker.as_bytes());
                push_pubkey(out, maker_pubkey);
                out.extend_from_slice(asset_id.as_bytes());
                out.push(*is_sell_asset as u8);
                out.extend_from_slice(&asset_units.to_le_bytes());
                out.extend_from_slice(&price_bits_per_unit.to_le_bytes());
                out.push(*immediate_or_cancel as u8);
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::CancelOrder {
                order_id,
                maker,
                maker_pubkey,
                sig65,
            } => {
                out.push(36);
                out.extend_from_slice(order_id.as_bytes());
                out.extend_from_slice(maker.as_bytes());
                push_pubkey(out, maker_pubkey);
                push_bytes(out, sig65);
            }
            Self::ConvertingPayment {
                tx_id,
                payer,
                payer_pubkey,
                recipient,
                in_asset_id,
                max_in_units,
                out_asset_id,
                min_out_amount_or_units,
                fee,
                salt,
                sig65,
            } => {
                out.push(37);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(payer.as_bytes());
                push_pubkey(out, payer_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(in_asset_id.as_bytes());
                out.extend_from_slice(&max_in_units.to_le_bytes());
                match out_asset_id {
                    Some(aid) => {
                        out.push(1);
                        out.extend_from_slice(aid.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&min_out_amount_or_units.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::TokenFeeTransfer {
                xfer_id,
                asset_id,
                sender,
                sender_pubkey,
                recipient,
                units,
                fee_token_units,
                salt,
                sig65,
            } => {
                out.push(38);
                out.extend_from_slice(xfer_id.as_bytes());
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&fee_token_units.to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetOrderBook { asset_id } => {
                out.push(39);
                match asset_id {
                    Some(aid) => {
                        out.push(1);
                        out.extend_from_slice(aid.as_bytes());
                    }
                    None => out.push(0),
                }
            }
            Self::RegisterOrTransferHandle {
                is_transfer,
                tx_id,
                normalized_name,
                actor,
                actor_pubkey,
                target_owner,
                stealth_uri,
                fee,
                salt,
                sig65,
            } => {
                out.push(40);
                out.push(*is_transfer as u8);
                out.extend_from_slice(tx_id.as_bytes());
                push_bytes(out, normalized_name.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                out.extend_from_slice(target_owner.as_bytes());
                push_bytes(out, stealth_uri.as_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::ResolveHandle { name } => {
                out.push(41);
                push_bytes(out, name.as_bytes());
            }
            Self::PublishStealthAddress { meta_bytes } => {
                out.push(65);
                push_bytes(out, meta_bytes);
            }
            Self::LookupStealthAddress { id } => {
                out.push(66);
                out.extend_from_slice(id.as_bytes());
            }
            Self::PqPoolTransact { tx_bytes } => {
                out.push(67);
                push_bytes(out, tx_bytes);
            }
            Self::GetPqPoolNotes { start_index } => {
                out.push(68);
                out.extend_from_slice(&start_index.to_le_bytes());
            }
            Self::CheckPqNullifiers { nullifiers } => {
                out.push(69);
                out.push(nullifiers.len() as u8);
                nullifiers.iter().for_each(|n| out.extend_from_slice(n));
            }
            Self::ParallelLanePay {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                lane_id,
                lane_seq,
                amount,
                fee,
                sig65,
            } => {
                out.push(42);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&lane_id.to_le_bytes());
                out.extend_from_slice(&lane_seq.to_le_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                push_bytes(out, sig65);
            }
            Self::GetDeedsAndEndorsements {
                owner_or_subject,
                lane_id,
            } => {
                out.push(43);
                match owner_or_subject {
                    Some(a) => {
                        out.push(1);
                        out.extend_from_slice(a.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&lane_id.to_le_bytes());
            }
            Self::ExecuteBundle {
                batch_id,
                sender,
                sender_pubkey,
                ops_bytes,
                max_xcr_debit,
                fee,
                salt,
                sig65,
            } => {
                out.push(44);
                out.extend_from_slice(batch_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                push_bytes(out, ops_bytes);
                out.extend_from_slice(&max_xcr_debit.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::IssueOrTransferDeed {
                is_transfer,
                tx_id,
                deed_id,
                actor,
                actor_pubkey,
                recipient,
                collection,
                title,
                content_hash,
                fee,
                salt,
                sig65,
            } => {
                out.push(45);
                out.push(*is_transfer as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(deed_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                push_bytes(out, collection.as_bytes());
                push_bytes(out, title.as_bytes());
                out.extend_from_slice(content_hash.as_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::IssueOrRevokeEndorsement {
                is_revoke,
                tx_id,
                endorsement_id,
                endorser,
                endorser_pubkey,
                subject,
                schema,
                claim_commitment,
                expiry_unix,
                fee,
                salt,
                sig65,
            } => {
                out.push(46);
                out.push(*is_revoke as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(endorsement_id.as_bytes());
                out.extend_from_slice(endorser.as_bytes());
                push_pubkey(out, endorser_pubkey);
                out.extend_from_slice(subject.as_bytes());
                push_bytes(out, schema.as_bytes());
                out.extend_from_slice(claim_commitment.as_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::PollAction {
                kind,
                tx_id,
                actor,
                actor_pubkey,
                target_id,
                title,
                param_key,
                param_value,
                deadline_unix,
                choice,
                salt,
                sig65,
            } => {
                out.push(47);
                out.push(*kind);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                out.extend_from_slice(target_id.as_bytes());
                push_bytes(out, title.as_bytes());
                push_bytes(out, param_key.as_bytes());
                out.extend_from_slice(&param_value.to_le_bytes());
                out.extend_from_slice(&deadline_unix.to_le_bytes());
                out.push(*choice);
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::SetDepositFilter {
                tx_id,
                owner,
                owner_pubkey,
                min_deposit,
                strict_allowlist_only,
                allowlist,
                salt,
                sig65,
            } => {
                out.push(48);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(owner.as_bytes());
                push_pubkey(out, owner_pubkey);
                out.extend_from_slice(&min_deposit.bits().to_le_bytes());
                out.push(*strict_allowlist_only as u8);
                out.push(allowlist.len() as u8);
                for a in allowlist {
                    out.extend_from_slice(a.as_bytes());
                }
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetPollSummary => out.push(49),
            // Tags 50, 51 and 52 are retired (`RETIRED_REQUEST_TAGS`).
            Self::PoolLiquidity {
                is_remove,
                tx_id,
                provider,
                provider_pubkey,
                asset_id,
                xcr_amount,
                asset_units_or_lp_shares,
                fee,
                salt,
                sig65,
            } => {
                out.push(53);
                out.push(*is_remove as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(provider.as_bytes());
                push_pubkey(out, provider_pubkey);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&xcr_amount.bits().to_le_bytes());
                out.extend_from_slice(&asset_units_or_lp_shares.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::BestPriceSwap {
                tx_id,
                trader,
                trader_pubkey,
                asset_id,
                is_buy_asset,
                amount_in_bits_or_units,
                min_out_units_or_bits,
                fee,
                salt,
                sig65,
            } => {
                out.push(54);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(trader.as_bytes());
                push_pubkey(out, trader_pubkey);
                out.extend_from_slice(asset_id.as_bytes());
                out.push(*is_buy_asset as u8);
                out.extend_from_slice(&amount_in_bits_or_units.to_le_bytes());
                out.extend_from_slice(&min_out_units_or_bits.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetPoolsAndPrices => out.push(55),
            Self::SubmitPriceReport {
                tx_id,
                reporter,
                reporter_pubkey,
                feed_id,
                price_micros,
                timestamp_unix,
                sig65,
            } => {
                out.push(56);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(reporter.as_bytes());
                push_pubkey(out, reporter_pubkey);
                push_bytes(out, feed_id.as_bytes());
                out.extend_from_slice(&price_micros.to_le_bytes());
                out.extend_from_slice(&timestamp_unix.to_le_bytes());
                push_bytes(out, sig65);
            }
            Self::LocalCurrencyPayment {
                tx_id,
                payer,
                payer_pubkey,
                recipient,
                feed_id,
                fiat_cents,
                max_xcr_spend,
                fee,
                salt,
                sig65,
            } => {
                out.push(57);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(payer.as_bytes());
                push_pubkey(out, payer_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                push_bytes(out, feed_id.as_bytes());
                out.extend_from_slice(&fiat_cents.to_le_bytes());
                out.extend_from_slice(&max_xcr_spend.bits().to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::FreeDailyTransfer {
                tx_id,
                sender,
                sender_pubkey,
                recipient,
                utc_day,
                slot_index,
                amount,
                sig65,
            } => {
                out.push(58);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&utc_day.to_le_bytes());
                out.push(*slot_index);
                out.extend_from_slice(&amount.bits().to_le_bytes());
                push_bytes(out, sig65);
            }
            Self::CreateHeldPayment {
                claim_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                expiry_unix,
                fee,
                salt,
                sig65,
            } => {
                out.push(59);
                out.extend_from_slice(claim_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::ClaimOrReclaimHeldPayment {
                claim_id,
                actor,
                actor_pubkey,
                sig65,
            } => {
                out.push(60);
                out.extend_from_slice(claim_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                push_bytes(out, sig65);
            }
            Self::CreateDrop {
                drop_id,
                creator,
                creator_pubkey,
                each_amount,
                max_claims,
                secret_hash,
                expiry_unix,
                fee,
                sig65,
            } => {
                out.push(61);
                out.extend_from_slice(drop_id.as_bytes());
                out.extend_from_slice(creator.as_bytes());
                push_pubkey(out, creator_pubkey);
                out.extend_from_slice(&each_amount.bits().to_le_bytes());
                out.extend_from_slice(&max_claims.to_le_bytes());
                out.extend_from_slice(secret_hash.as_bytes());
                out.extend_from_slice(&expiry_unix.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                push_bytes(out, sig65);
            }
            Self::ClaimOrReclaimDrop {
                drop_id,
                actor,
                actor_pubkey,
                drop_secret,
            } => {
                out.push(62);
                out.extend_from_slice(drop_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                push_pubkey(out, actor_pubkey);
                out.extend_from_slice(drop_secret);
            }
            Self::BurnWithReceipt {
                burn_id,
                burner,
                burner_pubkey,
                asset_id,
                amount_bits_or_units,
                memo,
                fee,
                salt,
                sig65,
            } => {
                out.push(63);
                out.extend_from_slice(burn_id.as_bytes());
                out.extend_from_slice(burner.as_bytes());
                push_pubkey(out, burner_pubkey);
                match asset_id {
                    Some(aid) => {
                        out.push(1);
                        out.extend_from_slice(aid.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&amount_bits_or_units.to_le_bytes());
                push_bytes(out, memo.as_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::BindOrUseRestrictedKey {
                is_execute,
                tx_id,
                owner,
                actor_pubkey,
                proxy_pubkey,
                role,
                target_id,
                vote_choice_or_side,
                units,
                price_bits,
                fee,
                salt,
                sig65,
            } => {
                out.push(64);
                out.push(*is_execute as u8);
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(owner.as_bytes());
                push_pubkey(out, actor_pubkey);
                push_pubkey(out, proxy_pubkey);
                out.push(*role);
                out.extend_from_slice(target_id.as_bytes());
                out.push(*vote_choice_or_side);
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&price_bits.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig65);
            }
            Self::GetLimitedKeyStates { session_ids } => {
                out.push(101);
                out.push(session_ids.len() as u8);
                session_ids
                    .iter()
                    .for_each(|id| out.extend_from_slice(id.as_bytes()));
            }
            Self::GetPeers { limit } => {
                out.push(170);
                out.extend_from_slice(&limit.to_le_bytes());
            }
            Self::GetMiningJob => out.push(160),
            Self::SubmitEarnOnlyShare {
                epoch,
                nonce,
                signal_bits,
                author_pubkey,
            } => {
                out.push(161);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(&signal_bits.to_le_bytes());
                push_pubkey(out, author_pubkey);
            }
            Self::LookupDeedOrEndorsement { id } => {
                out.push(90);
                out.extend_from_slice(id.as_bytes());
            }
            Self::GetDepositFilter { owner } => {
                out.push(91);
                out.extend_from_slice(owner.as_bytes());
            }
            Self::OpenOfflineAllowance { .. }
            | Self::ClaimOfflinePayment { .. }
            | Self::CloseOfflineAllowance { .. }
            | Self::GetOfflineAllowances { .. }
            | Self::ListOfflineAllowances { .. } => offline_wire::encode_request(self, out),
            Self::RegisterGuardianKey(_)
            | Self::GetGuardianKey { .. }
            | Self::AdjustLimitedKey(_)
            | Self::GetFamilyPocket { .. } => crate::rpc_family_guardian::encode_request(self, out),
            Self::CreateCancellableSend {
                send_id,
                sender,
                sender_pubkey,
                recipient,
                amount,
                cancel_until_unix,
                fee,
                salt,
                sig,
            } => {
                out.push(150);
                out.extend_from_slice(send_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                out.extend_from_slice(recipient.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
                out.extend_from_slice(&cancel_until_unix.to_le_bytes());
                out.extend_from_slice(&fee.bits().to_le_bytes());
                out.extend_from_slice(salt);
                push_bytes(out, sig);
            }
            Self::CancelCancellableSend {
                send_id,
                sender,
                sender_pubkey,
                sig,
            } => {
                out.push(151);
                out.extend_from_slice(send_id.as_bytes());
                out.extend_from_slice(sender.as_bytes());
                push_pubkey(out, sender_pubkey);
                push_bytes(out, sig);
            }
            Self::GetCancellableSends { address } => {
                out.push(152);
                out.extend_from_slice(address.as_bytes());
            }
            Self::GetContractReceipt { op_id } => {
                out.push(153);
                out.extend_from_slice(op_id.as_bytes());
            }
            Self::WithCookie { .. }
            | Self::VaultDeposit(_)
            | Self::VaultQueueWithdrawal(_)
            | Self::VaultEmergencyCancel(_)
            | Self::GetVaultState { .. }
            | Self::SetLegacySplitPolicy(_)
            | Self::HeartbeatPing(_)
            | Self::BeginLegacyClaim { .. }
            | Self::CancelLegacyClaim(_)
            | Self::FinalizeLegacyDistribution { .. }
            | Self::GetLegacyStatus { .. }
            | Self::UnlockGenesisWithHeaders { .. } => {
                crate::rpc_vault_and_legacy::encode_request(self, out)
            }
            Self::SeedNodeReleaseChunk(_) | Self::GetNodeUpdateStatus => {
                crate::rpc_node_update::encode_request(self, out)
            }
            Self::WithAdminToken { token, inner } => {
                out.push(193);
                out.extend_from_slice(token);
                let inner_bytes = inner.encode();
                push_bytes(out, &inner_bytes);
            }
        }
    }
}
