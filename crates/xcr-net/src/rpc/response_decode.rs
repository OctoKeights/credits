// SPDX-License-Identifier: Apache-2.0

//! Decoding of node RPC responses.

use xcr_crypto::{PublicKey, STEALTH_META_ADDRESS_BYTES, SignatureScheme};
use xcr_types::{Address, Amount, EpochId, Hash32};

use super::wire::{
    MAX_CANCELLABLE_SENDS_REPLY, MAX_LIMITED_KEY_QUERY, MAX_PEERS_IN_REPLY, MAX_PQ_NOTE_WIRE_BYTES,
    MAX_PQ_NULLIFIER_QUERY, PQ_POOL_NOTES_PER_PAGE, take_bytes_bounded, take_kem_ciphertext,
    take_str_bounded, take_u32, take_u64, take32,
};
use super::{NodeRpcResponse, offline_wire};

impl NodeRpcResponse {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let mut pos = 1usize;
        match tag {
            1 => {
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let circulating_supply = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let total_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let finalized_tx_count = take_u64(bytes, &mut pos)?;
                let state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let validator_address = Address::from_bytes(take32(bytes, &mut pos)?);
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::Status {
                    epoch,
                    circulating_supply,
                    total_burned,
                    finalized_tx_count,
                    state_root,
                    validator_address,
                })
            }
            2 => {
                let found = *bytes.get(pos)? != 0;
                pos += 1;
                let balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let nonce = take_u64(bytes, &mut pos)?;
                let daily_limit = Amount::from_bits(take_u64(bytes, &mut pos)?);
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::PocketInfo {
                    found,
                    balance,
                    nonce,
                    daily_limit,
                })
            }
            3 => {
                let accepted = *bytes.get(pos)? != 0;
                pos += 1;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let finality_latency_ms =
                    u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
                pos += 2;
                let fee_worker = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let new_state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let message = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::FastPayReceipt {
                    accepted,
                    tx_id,
                    finality_latency_ms,
                    fee_worker,
                    fee_burned,
                    new_state_root,
                    message,
                })
            }
            4 if bytes.len() == 1 => Some(Self::AckShutdown),
            5 => {
                let msg = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::Error(msg))
            }
            6 => {
                let found = *bytes.get(pos)? != 0;
                pos += 1;
                let authenticated_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let nonce = take_u64(bytes, &mut pos)?;
                let inclusion_proof_bytes = take_bytes_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::LightAccountProof {
                    found,
                    authenticated_root,
                    balance,
                    nonce,
                    inclusion_proof_bytes,
                })
            }
            7 => {
                let unlocked = *bytes.get(pos)? != 0;
                pos += 1;
                let active_epoch = EpochId(take_u64(bytes, &mut pos)?);
                let epoch0_seed = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let message = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::GenesisUnlocked {
                    unlocked,
                    active_epoch,
                    epoch0_seed,
                    message,
                })
            }
            8 if bytes.len() == 1 => Some(Self::AckStealthAnnounce),
            9 => {
                let count_slice = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_slice.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut outputs = Vec::with_capacity(count);
                for _ in 0..count {
                    let addr = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amt = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let eph = take32(bytes, &mut pos)?;
                    let vt = *bytes.get(pos)?;
                    pos += 1;
                    let kem_ct = take_kem_ciphertext(bytes, &mut pos)?;
                    outputs.push((addr, amt, eph, vt, kem_ct));
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::StealthOutputs { outputs })
            }
            10 => {
                let accepted = *bytes.get(pos)? != 0;
                pos += 1;
                let claimed_amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let new_pocket_balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let new_state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let message = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::StealthClaimReceipt {
                    accepted,
                    claimed_amount,
                    fee_burned,
                    new_pocket_balance,
                    new_state_root,
                    message,
                })
            }
            11 => {
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let circulating_supply = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let total_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let finalized_tx_count = take_u64(bytes, &mut pos)?;
                let state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let validator_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let cp_slice = bytes.get(pos..pos + 4)?;
                pos += 4;
                let am_slice = bytes.get(pos..pos + 4)?;
                pos += 4;
                let connected_peers = u32::from_le_bytes(cp_slice.try_into().ok()?);
                let active_miners = u32::from_le_bytes(am_slice.try_into().ok()?);
                // Added later: absent from older nodes' replies.
                let peers_seen_24h = if pos == bytes.len() {
                    connected_peers
                } else {
                    let s = bytes.get(pos..pos + 4)?;
                    pos += 4;
                    u32::from_le_bytes(s.try_into().ok()?)
                };
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::NetworkTelemetry {
                    epoch,
                    circulating_supply,
                    total_burned,
                    finalized_tx_count,
                    state_root,
                    validator_address,
                    connected_peers,
                    active_miners,
                    peers_seen_24h,
                })
            }
            12 => {
                let count_slice = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_slice.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut outputs = Vec::with_capacity(count);
                for _ in 0..count {
                    let addr = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amt = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let eph = take32(bytes, &mut pos)?;
                    let vt = *bytes.get(pos)?;
                    pos += 1;
                    let memo = take_bytes_bounded(bytes, &mut pos, 80)?;
                    let kem_ct = take_kem_ciphertext(bytes, &mut pos)?;
                    outputs.push((addr, amt, eph, vt, memo, kem_ct));
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::StealthOutputsV2 { outputs })
            }
            13 => {
                let kind = *bytes.get(pos)?;
                pos += 1;
                let target_hex = take_str_bounded(bytes, &mut pos, 160)?;
                let address = Address::from_bytes(take32(bytes, &mut pos)?);
                let balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let nonce = take_u64(bytes, &mut pos)?;
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let authenticated_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let inclusion_proof_bytes = take_bytes_bounded(bytes, &mut pos, 1024)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::InspectResult {
                    kind,
                    target_hex,
                    address,
                    balance,
                    nonce,
                    epoch,
                    authenticated_root,
                    inclusion_proof_bytes,
                })
            }
            14 => {
                let accepted = *bytes.get(pos)? != 0;
                pos += 1;
                let contract_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let new_state_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let message = take_str_bounded(bytes, &mut pos, 65_535)?;
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::ContractReceipt {
                    accepted,
                    contract_id,
                    amount,
                    new_state_root,
                    message,
                })
            }
            15 => {
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut escrows = Vec::with_capacity(count);
                for _ in 0..count {
                    let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let snd = Address::from_bytes(take32(bytes, &mut pos)?);
                    let rcv = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amt = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let hl = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let exp = take_u64(bytes, &mut pos)?;
                    let st = *bytes.get(pos)?;
                    pos += 1;
                    let has_pre = *bytes.get(pos)?;
                    pos += 1;
                    let pre = if has_pre == 1 {
                        Some(take32(bytes, &mut pos)?)
                    } else if has_pre == 0 {
                        None
                    } else {
                        return None;
                    };
                    escrows.push((id, snd, rcv, amt, hl, exp, st, pre));
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::HtlcList { escrows })
            }
            16 => {
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut channels = Vec::with_capacity(count);
                for _ in 0..count {
                    let cid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let payer = Address::from_bytes(take32(bytes, &mut pos)?);
                    let scheme = SignatureScheme::from_u8(*bytes.get(pos)?)?;
                    pos += 1;
                    let merkle_root = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let payee = Address::from_bytes(take32(bytes, &mut pos)?);
                    let dep = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let exp = take_u64(bytes, &mut pos)?;
                    let closed = *bytes.get(pos)? != 0;
                    pos += 1;
                    let settled = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    channels.push((
                        cid,
                        payer,
                        PublicKey {
                            scheme,
                            merkle_root,
                        },
                        payee,
                        dep,
                        exp,
                        closed,
                        settled,
                    ));
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::PayChannelList { channels })
            }
            17 => {
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut offers = Vec::with_capacity(count);
                for _ in 0..count {
                    let raw = take_bytes_bounded(bytes, &mut pos, 360)?;
                    offers.push(raw);
                }
                if pos != bytes.len() {
                    return None;
                }
                Some(Self::SwapOfferList { offers })
            }
            18 => {
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut assets = Vec::with_capacity(count);
                for _ in 0..count {
                    let aid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let ticker = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let sup = take_u64(bytes, &mut pos)?;
                    let dec = *bytes.get(pos)?;
                    pos += 1;
                    let bal = take_u64(bytes, &mut pos)?;
                    assets.push((aid, ticker, sup, dec, bal));
                }
                (pos == bytes.len()).then_some(Self::AssetPortfolio { assets })
            }
            19 => {
                let pockets_total = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let stealth_utxos_total = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let locked_contracts_total = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let circulating_supply = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let total_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let delta_conserved = *bytes.get(pos)? != 0;
                pos += 1;
                let sv_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let open_script_vaults = u32::from_le_bytes(sv_s.try_into().ok()?);
                let count_s = bytes.get(pos..pos + 4)?;
                pos += 4;
                let count = u32::from_le_bytes(count_s.try_into().ok()?) as usize;
                if count > 64 {
                    return None;
                }
                let mut group_pledges = Vec::with_capacity(count);
                for _ in 0..count {
                    let cid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let title = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let pledged = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let goal = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let dl = take_u64(bytes, &mut pos)?;
                    let st = *bytes.get(pos)?;
                    pos += 1;
                    group_pledges.push((cid, title, pledged, goal, dl, st));
                }
                (pos == bytes.len()).then_some(Self::SupplyAndContractsSummary {
                    pockets_total,
                    stealth_utxos_total,
                    locked_contracts_total,
                    circulating_supply,
                    total_burned,
                    delta_conserved,
                    open_script_vaults,
                    group_pledges,
                })
            }
            20 => {
                let count = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if count > 64 {
                    return None;
                }
                let mut orders = Vec::with_capacity(count);
                for _ in 0..count {
                    let oid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let maker = Address::from_bytes(take32(bytes, &mut pos)?);
                    let aid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let is_sell = *bytes.get(pos)? != 0;
                    pos += 1;
                    let rem = take_u64(bytes, &mut pos)?;
                    let price = take_u64(bytes, &mut pos)?;
                    let esc = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    orders.push((oid, maker, aid, is_sell, rem, price, esc));
                }
                (pos == bytes.len()).then_some(Self::OrderBookSnapshot { orders })
            }
            21 => {
                let found = *bytes.get(pos)? != 0;
                pos += 1;
                let normalized_name = take_str_bounded(bytes, &mut pos, 65_535)?;
                let owner = Address::from_bytes(take32(bytes, &mut pos)?);
                let stealth_uri = take_str_bounded(bytes, &mut pos, 65_535)?;
                let registered_epoch = take_u64(bytes, &mut pos)?;
                (pos == bytes.len()).then_some(Self::HandleResolution {
                    found,
                    normalized_name,
                    owner,
                    stealth_uri,
                    registered_epoch,
                })
            }
            22 => {
                let next_lane_seq = take_u64(bytes, &mut pos)?;
                let ac = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if ac > 64 {
                    return None;
                }
                let mut deeds = Vec::with_capacity(ac);
                for _ in 0..ac {
                    let aid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let iss = Address::from_bytes(take32(bytes, &mut pos)?);
                    let own = Address::from_bytes(take32(bytes, &mut pos)?);
                    let col = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let title = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let chash = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    deeds.push((aid, iss, own, col, title, chash));
                }
                let tc = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if tc > 64 {
                    return None;
                }
                let mut endorsements = Vec::with_capacity(tc);
                for _ in 0..tc {
                    let att_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let endorser = Address::from_bytes(take32(bytes, &mut pos)?);
                    let subj = Address::from_bytes(take32(bytes, &mut pos)?);
                    let schema = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let comm = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let exp = take_u64(bytes, &mut pos)?;
                    let rev = *bytes.get(pos)? != 0;
                    pos += 1;
                    endorsements.push((att_id, endorser, subj, schema, comm, exp, rev));
                }
                (pos == bytes.len()).then_some(Self::LaneAndDeedSnapshot {
                    next_lane_seq,
                    deeds,
                    endorsements,
                })
            }
            23 => {
                let total_delegates = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
                pos += 4;
                let pc = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if pc > 64 {
                    return None;
                }
                let mut polls = Vec::with_capacity(pc);
                for _ in 0..pc {
                    let pid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let title = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let pkey = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let pval = take_u64(bytes, &mut pos)?;
                    let yes_b = take_u64(bytes, &mut pos)?;
                    let no_b = take_u64(bytes, &mut pos)?;
                    let abs_b = take_u64(bytes, &mut pos)?;
                    let dl = take_u64(bytes, &mut pos)?;
                    polls.push((pid, title, pkey, pval, yes_b, no_b, abs_b, dl));
                }
                (pos == bytes.len()).then_some(Self::PollSnapshot {
                    polls,
                    total_delegates,
                })
            }
            // 24 is retired (`RETIRED_RESPONSE_TAGS`) and decodes as unknown.
            26 => {
                let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                (pos == bytes.len()).then_some(Self::StealthAddressPublished { id })
            }
            27 => {
                let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let meta_bytes = take_bytes_bounded(bytes, &mut pos, STEALTH_META_ADDRESS_BYTES)?;
                (pos == bytes.len()).then_some(Self::StealthAddressLookup { id, meta_bytes })
            }
            28 => {
                let u32_at = |pos: &mut usize| -> Option<u32> {
                    let v = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
                    *pos += 4;
                    Some(v)
                };
                let total_notes = u32_at(&mut pos)?;
                let start_index = u32_at(&mut pos)?;
                let pool_balance = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let root = take32(bytes, &mut pos)?;
                let n = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                pos += 2;
                if n > PQ_POOL_NOTES_PER_PAGE {
                    return None;
                }
                let mut notes = Vec::with_capacity(n);
                for _ in 0..n {
                    let len =
                        u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                    pos += 2;
                    if len > MAX_PQ_NOTE_WIRE_BYTES {
                        return None;
                    }
                    notes.push(bytes.get(pos..pos + len)?.to_vec());
                    pos += len;
                }
                (pos == bytes.len()).then_some(Self::PqPoolNotes {
                    total_notes,
                    start_index,
                    pool_balance,
                    root,
                    notes,
                })
            }
            29 => {
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                if n > MAX_PQ_NULLIFIER_QUERY {
                    return None;
                }
                let spent = bytes
                    .get(pos..pos + n)?
                    .iter()
                    .map(|&b| match b {
                        0 => Some(false),
                        1 => Some(true),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?;
                pos += n;
                (pos == bytes.len()).then_some(Self::PqNullifierStatus { spent })
            }
            25 => {
                let pc = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if pc > 64 {
                    return None;
                }
                let mut pools = Vec::with_capacity(pc);
                for _ in 0..pc {
                    let aid = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let ticker = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let rxcr = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let rasset = take_u64(bytes, &mut pos)?;
                    let lp = take_u64(bytes, &mut pos)?;
                    pools.push((aid, ticker, rxcr, rasset, lp));
                }
                let fc = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?) as usize;
                pos += 4;
                if fc > 64 {
                    return None;
                }
                let mut feeds = Vec::with_capacity(fc);
                for _ in 0..fc {
                    let fid = take_str_bounded(bytes, &mut pos, 65_535)?;
                    let med = take_u64(bytes, &mut pos)?;
                    let cnt = u32::from_le_bytes(bytes.get(pos..pos + 4)?.try_into().ok()?);
                    pos += 4;
                    let ts = take_u64(bytes, &mut pos)?;
                    feeds.push((fid, med, cnt, ts));
                }
                (pos == bytes.len()).then_some(Self::PoolsAndPricesSnapshot { pools, feeds })
            }
            61 => {
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                if n > MAX_LIMITED_KEY_QUERY {
                    return None;
                }
                let mut states = Vec::with_capacity(n);
                for _ in 0..n {
                    let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let spent = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let revoked = match *bytes.get(pos)? {
                        0 => false,
                        1 => true,
                        _ => return None,
                    };
                    pos += 1;
                    states.push((id, spent, revoked));
                }
                (pos == bytes.len()).then_some(Self::LimitedKeyStates { states })
            }
            80 => offline_wire::decode_states(bytes),
            95 => {
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let epoch_seed = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let min_cpu_zero_bits = take_u32(bytes, &mut pos)?;
                let scratchpad_words = take_u32(bytes, &mut pos)?;
                let rounds = take_u32(bytes, &mut pos)?;
                let ms_left_in_epoch = take_u32(bytes, &mut pos)?;
                let mining_open = match *bytes.get(pos)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                pos += 1;
                (pos == bytes.len()).then_some(Self::MiningJob {
                    epoch,
                    epoch_seed,
                    min_cpu_zero_bits,
                    scratchpad_words,
                    rounds,
                    ms_left_in_epoch,
                    mining_open,
                })
            }
            100 => {
                let n = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?) as usize;
                pos += 2;
                if n > MAX_PEERS_IN_REPLY {
                    return None;
                }
                let mut peers = Vec::with_capacity(n);
                for _ in 0..n {
                    peers.push(crate::dht::decode_socket_addr(bytes, &mut pos)?);
                }
                (pos == bytes.len()).then_some(Self::Peers { peers })
            }
            40 => {
                let owner = Address::from_bytes(take32(bytes, &mut pos)?);
                let active = match *bytes.get(pos)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                pos += 1;
                let min_deposit = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let strict_allowlist_only = match *bytes.get(pos)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                pos += 1;
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                // The node keeps at most 16 (`sign_deposit_filter`).
                if n > 16 {
                    return None;
                }
                let mut allowlist = Vec::with_capacity(n);
                for _ in 0..n {
                    allowlist.push(Address::from_bytes(take32(bytes, &mut pos)?));
                }
                (pos == bytes.len()).then_some(Self::DepositFilterRecord {
                    owner,
                    active,
                    min_deposit,
                    strict_allowlist_only,
                    allowlist,
                })
            }
            75 | 76 => crate::rpc_family_guardian::decode_response(tag, bytes),
            90 => {
                let now_unix = take_u64(bytes, &mut pos)?;
                let settle_grace_secs = take_u64(bytes, &mut pos)?;
                let n = *bytes.get(pos)? as usize;
                pos += 1;
                if n > MAX_CANCELLABLE_SENDS_REPLY {
                    return None;
                }
                let mut sends = Vec::with_capacity(n);
                for _ in 0..n {
                    let id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                    let from = Address::from_bytes(take32(bytes, &mut pos)?);
                    let to = Address::from_bytes(take32(bytes, &mut pos)?);
                    let amount = Amount::from_bits(take_u64(bytes, &mut pos)?);
                    let until = take_u64(bytes, &mut pos)?;
                    sends.push((id, from, to, amount, until));
                }
                (pos == bytes.len()).then_some(Self::CancellableSends {
                    now_unix,
                    settle_grace_secs,
                    sends,
                })
            }
            105 | 106 | 110..=112 => crate::rpc_vault_and_legacy::decode_response(tag, bytes),
            113 => crate::rpc_node_update::decode_response(tag, bytes),
            _ => None,
        }
    }
}
