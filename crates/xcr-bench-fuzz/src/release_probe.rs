//! Accept and refuse for the decoders the fuzz campaign calls, on one input each.
//!
//! The campaign itself is one iteration, not a loop over a budget. The Byzantine
//! simulation runs once. Nothing here opens a socket.

use xcr_crypto::{
    EdwardsPoint, HandshakeAuth, HandshakeInit, HandshakeResp, InitiatorHandshake, Keypair,
    PeerIdentity, Scalar, SessionCipher, Signature, SignatureScheme, HANDSHAKE_VERSION,
};
use xcr_net::{
    ChannelTag, NodeRpcRequest, NodeRpcResponse, P2pHandshakePacket, P2pMessage, QuicPacket,
    WireFrame,
};
use xcr_types::{Address, Amount, EpochId, Hash32};
use xcr_zk::{BulletproofRange64, EpochStateHeader, StateInclusionProof};

use crate::{DeterministicRng, run_all_decoder_fuzz_campaigns, run_byzantine_adversary_simulation};

/// The bench-fuzz pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let rng = rng_lines()?;
    let decoders = decoder_lines()?;
    let campaign = campaign_lines()?;
    let byzantine = byzantine_lines()?;
    Ok(vec![
        "component xcr-bench-fuzz rng decoders campaign byzantine".to_owned(),
        rng,
        decoders,
        campaign,
        byzantine,
    ])
}

fn fail<T>(what: &str) -> Result<T, String> {
    Err(what.to_owned())
}

fn rng_lines() -> Result<String, String> {
    let mut a = DeterministicRng::new(1);
    let mut b = DeterministicRng::new(1);
    let mut c = DeterministicRng::new(2);
    let mut same = true;
    let mut distinct = false;
    for _ in 0..4 {
        let n = a.next_u64();
        if n != b.next_u64() {
            same = false;
        }
        if n != c.next_u64() {
            distinct = true;
        }
    }
    if !same {
        return fail("xcr-bench-fuzz.rng one seed gave two sequences");
    }
    if !distinct {
        return fail("xcr-bench-fuzz.rng two seeds gave one sequence");
    }
    let mut empty = DeterministicRng::new(0);
    let mut buf = [];
    empty.fill_bytes(&mut buf);
    if !empty.random_vec(0).is_empty() {
        return fail("xcr-bench-fuzz.rng a zero length bound produced bytes");
    }
    let drawn = empty.random_vec(1);
    if drawn.len() > 1 {
        return fail("xcr-bench-fuzz.rng a draw was longer than its bound");
    }
    Ok("xcr-bench-fuzz.rng same_seed_agrees seeds_differ empty_draw_stays_empty".to_owned())
}

fn decoder_lines() -> Result<String, String> {
    wire()?;
    rpc()?;
    handshake()?;
    crypto()?;
    zk()?;
    Ok(
        "xcr-bench-fuzz.decoders wire_rpc_handshake_crypto_zk valid_accepted malformed_refused"
            .to_owned(),
    )
}

fn wire() -> Result<(), String> {
    let frame = WireFrame {
        channel: ChannelTag::ClientRpcRequest,
        payload: b"ok".to_vec(),
    };
    let raw = frame.encode();
    if WireFrame::decode(&raw) != Some(frame) {
        return fail("xcr-bench-fuzz.wire a frame this probe encoded was refused");
    }
    if WireFrame::decode(&[]).is_some() || WireFrame::decode(&raw[..raw.len() - 1]).is_some() {
        return fail("xcr-bench-fuzz.wire an empty or truncated frame was accepted");
    }
    let mut flipped = raw.clone();
    flipped[10] ^= 1;
    if WireFrame::decode(&flipped).is_some() {
        return fail("xcr-bench-fuzz.wire a frame with a flipped bit was accepted");
    }

    let packet = QuicPacket {
        connection_id: 7,
        packet_number: 1,
        frame: WireFrame {
            channel: ChannelTag::ClientRpcRequest,
            payload: b"ok".to_vec(),
        },
    };
    let encoded = packet.encode();
    if QuicPacket::decode(&encoded) != Some(packet) {
        return fail("xcr-bench-fuzz.wire a packet this probe encoded was refused");
    }
    if QuicPacket::decode(&[]).is_some() || QuicPacket::decode(&[0]).is_some() {
        return fail("xcr-bench-fuzz.wire an empty packet was accepted");
    }
    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 1;
    if QuicPacket::decode(&bad_magic).is_some() {
        return fail("xcr-bench-fuzz.wire a packet with the wrong magic was accepted");
    }

    let ping = P2pMessage::DiscoverPing {
        target: Address::from_bytes([9; 32]),
    };
    let ping_raw = ping.encode();
    match P2pMessage::decode(&ping_raw) {
        Some(P2pMessage::DiscoverPing { target }) if target == Address::from_bytes([9; 32]) => {}
        _ => return fail("xcr-bench-fuzz.wire a ping this probe encoded was refused"),
    }
    if P2pMessage::decode(&[]).is_some() || P2pMessage::decode(&[6]).is_some() {
        return fail("xcr-bench-fuzz.wire an empty message or a retired tag was accepted");
    }
    Ok(())
}

fn rpc() -> Result<(), String> {
    let raw = NodeRpcRequest::GetStatus.encode();
    if NodeRpcRequest::decode(&raw) != Some(NodeRpcRequest::GetStatus) {
        return fail("xcr-bench-fuzz.rpc a status request was refused");
    }
    if NodeRpcRequest::decode(&[]).is_some() || NodeRpcRequest::decode(&raw[..raw.len() - 1]).is_some()
    {
        return fail("xcr-bench-fuzz.rpc an empty or truncated request was accepted");
    }
    let status = NodeRpcResponse::Status {
        epoch: EpochId(0),
        circulating_supply: Amount::ZERO,
        total_burned: Amount::ZERO,
        finalized_tx_count: 0,
        state_root: Hash32::ZERO,
        validator_address: Address::from_bytes([1; 32]),
    };
    let encoded = status.encode();
    if NodeRpcResponse::decode(&encoded) != Some(status) {
        return fail("xcr-bench-fuzz.rpc a status response was refused");
    }
    if NodeRpcResponse::decode(&[]).is_some() {
        return fail("xcr-bench-fuzz.rpc an empty response was accepted");
    }
    Ok(())
}

fn handshake() -> Result<(), String> {
    let who = PeerIdentity::from_seed([3; 32]);
    let network = Hash32::from_bytes([4; 32]);
    let (_, init) = InitiatorHandshake::start(&who, &network, &[5; 32]);
    let init_raw = init.to_bytes();
    if HandshakeInit::from_bytes(&init_raw) != Some(init) {
        return fail("xcr-bench-fuzz.handshake a flight this probe built was refused");
    }
    if HandshakeInit::from_bytes(&init_raw[..init_raw.len() - 1]).is_some() {
        return fail("xcr-bench-fuzz.handshake a short flight was accepted");
    }
    let mut wrong_version = init_raw.clone();
    wrong_version[0] = 0;
    if HandshakeInit::from_bytes(&wrong_version).is_some() {
        return fail("xcr-bench-fuzz.handshake a flight of the wrong version was accepted");
    }
    // A zero key is already reduced, so it is a legal encapsulation key. 0xff is not:
    // those coefficients sit above the field modulus and the flight must be refused.
    let mut unreduced = vec![0xff; HandshakeInit::WIRE_LEN];
    unreduced[0] = HANDSHAKE_VERSION;
    if HandshakeInit::from_bytes(&unreduced).is_some() {
        return fail("xcr-bench-fuzz.handshake an unreduced encapsulation key was accepted");
    }

    let mut resp = vec![0u8; HandshakeResp::WIRE_LEN];
    resp[0] = HANDSHAKE_VERSION;
    if HandshakeResp::from_bytes(&resp).is_none() {
        return fail("xcr-bench-fuzz.handshake a flight of the right length was refused");
    }
    resp[0] = 0;
    if HandshakeResp::from_bytes(&resp).is_some() || HandshakeResp::from_bytes(&resp[..1]).is_some()
    {
        return fail("xcr-bench-fuzz.handshake a bad response flight was accepted");
    }

    let mut auth = vec![0u8; HandshakeAuth::WIRE_LEN];
    auth[0] = HANDSHAKE_VERSION;
    if HandshakeAuth::from_bytes(&auth).is_none() {
        return fail("xcr-bench-fuzz.handshake an auth flight of the right length was refused");
    }
    auth[0] = 0;
    if HandshakeAuth::from_bytes(&auth).is_some() {
        return fail("xcr-bench-fuzz.handshake an auth flight of the wrong version was accepted");
    }

    let probe = P2pHandshakePacket::HolePunchProbe {
        sender: Address::from_bytes([6; 32]),
    };
    let tagged = probe.encode();
    match P2pHandshakePacket::decode(&tagged) {
        Some(P2pHandshakePacket::HolePunchProbe { sender })
            if sender == Address::from_bytes([6; 32]) => {}
        _ => return fail("xcr-bench-fuzz.handshake a hole-punch probe was refused"),
    }
    if P2pHandshakePacket::decode(&[]).is_some() || P2pHandshakePacket::decode(&[1, 0]).is_some() {
        return fail("xcr-bench-fuzz.handshake an empty or retired handshake tag was accepted");
    }
    Ok(())
}

fn crypto() -> Result<(), String> {
    let mut key = Keypair::from_seed(SignatureScheme::Ed25519, [7; 32]);
    let sig = key.sign(b"probe");
    let bytes = sig.to_bytes();
    let back = Signature::from_bytes(&bytes)
        .ok_or("xcr-bench-fuzz.crypto a signature this probe made was refused")?;
    if back.to_bytes() != bytes {
        return fail("xcr-bench-fuzz.crypto a signature did not survive its own bytes");
    }
    if Signature::from_bytes(&[]).is_some()
        || Signature::from_bytes(&[2u8; 64]).is_some()
        || Signature::from_bytes(&[9u8; 65]).is_some()
    {
        return fail("xcr-bench-fuzz.crypto a short or unknown signature was accepted");
    }

    let point = EdwardsPoint::basepoint_b();
    let packed = point.to_bytes();
    if EdwardsPoint::from_bytes(&packed) != Some(point) {
        return fail("xcr-bench-fuzz.crypto the base point was refused");
    }
    let identity = EdwardsPoint::identity().to_bytes();
    if EdwardsPoint::from_bytes(&identity).is_none() {
        return fail("xcr-bench-fuzz.crypto the identity point was refused");
    }
    if EdwardsPoint::from_bytes(&[0xff; 32]).is_some() {
        return fail("xcr-bench-fuzz.crypto a non-point was accepted");
    }

    let scalar = Scalar::from_u64(1);
    if Scalar::from_canonical_bytes(scalar.as_bytes()) != Some(scalar) {
        return fail("xcr-bench-fuzz.crypto a small scalar was refused");
    }
    if Scalar::from_canonical_bytes(&[0xff; 32]).is_some() {
        return fail("xcr-bench-fuzz.crypto a scalar above the group order was accepted");
    }

    let session = Hash32::from_bytes([9; 32]);
    let mut send = SessionCipher::new(session, [1; 32], [2; 32]);
    let mut recv = SessionCipher::new(session, [2; 32], [1; 32]);
    let packet = send.seal(b"ok");
    match recv.open(&packet) {
        Some(plain) if plain == b"ok" => {}
        _ => return fail("xcr-bench-fuzz.crypto a sealed packet was refused"),
    }
    if recv.open(&packet).is_some() {
        return fail("xcr-bench-fuzz.crypto a replayed packet was accepted");
    }
    let mut torn = packet.clone();
    *torn.last_mut().unwrap() ^= 1;
    if SessionCipher::new(session, [2; 32], [1; 32])
        .open(&torn)
        .is_some()
        || SessionCipher::new(session, [2; 32], [1; 32])
            .open(&[])
            .is_some()
        || SessionCipher::new(Hash32::from_bytes([8; 32]), [2; 32], [1; 32])
            .open(&packet)
            .is_some()
    {
        return fail("xcr-bench-fuzz.crypto a torn, empty, or misdirected packet was accepted");
    }
    Ok(())
}

fn zk() -> Result<(), String> {
    let header = EpochStateHeader {
        epoch: EpochId(1),
        prev_header_hash: Hash32::ZERO,
        prev_state_root: Hash32::from_bytes([2; 32]),
        new_state_root: Hash32::from_bytes([3; 32]),
        shard_roots_merkle: Hash32::ZERO,
        circulating_supply: Amount::from_bits(1),
        total_burned: Amount::ZERO,
        verified_tx_count: 0,
        next_committee_root: Hash32::ZERO,
    };
    let header_raw = header.to_bytes();
    if EpochStateHeader::from_bytes(&header_raw) != Some(header) {
        return fail("xcr-bench-fuzz.zk an epoch header was refused");
    }
    if EpochStateHeader::from_bytes(&header_raw[..header_raw.len() - 1]).is_some()
        || EpochStateHeader::from_bytes(&[]).is_some()
    {
        return fail("xcr-bench-fuzz.zk a short epoch header was accepted");
    }

    let proof = StateInclusionProof {
        leaf_index: 0,
        siblings: vec![Hash32::from_bytes([4; 32])],
    };
    let proof_raw = proof.to_bytes();
    if StateInclusionProof::from_bytes(&proof_raw) != Some(proof) {
        return fail("xcr-bench-fuzz.zk an inclusion proof was refused");
    }
    if StateInclusionProof::from_bytes(&[]).is_some()
        || StateInclusionProof::from_bytes(&proof_raw[..proof_raw.len() - 1]).is_some()
    {
        return fail("xcr-bench-fuzz.zk a short inclusion proof was accepted");
    }
    let mut too_deep = Vec::with_capacity(8 + 33 * 32);
    too_deep.extend_from_slice(&0u32.to_le_bytes());
    too_deep.extend_from_slice(&33u32.to_le_bytes());
    too_deep.extend(std::iter::repeat_n(0u8, 33 * 32));
    if StateInclusionProof::from_bytes(&too_deep).is_some() {
        return fail("xcr-bench-fuzz.zk an inclusion proof past the tree depth was accepted");
    }

    let seed = [8u8; 32];
    let gamma = Scalar::from_u64(3);
    let (commit, proof) = BulletproofRange64::prove(Amount::from_bits(255), gamma, 8, &seed)
        .ok_or("xcr-bench-fuzz.zk an 8-bit proof of 255 was refused")?;
    let raw = proof.to_bytes();
    let back = BulletproofRange64::from_bytes(&raw, 8)
        .ok_or("xcr-bench-fuzz.zk an 8-bit proof's bytes were refused")?;
    if !back.verify(&commit, 8) {
        return fail("xcr-bench-fuzz.zk an 8-bit proof did not verify");
    }
    if BulletproofRange64::prove(Amount::from_bits(256), gamma, 8, &seed).is_some() {
        return fail("xcr-bench-fuzz.zk 256 was proved in 8 bits");
    }
    if BulletproofRange64::prove(Amount::from_bits(1), gamma, 7, &seed).is_some()
        || BulletproofRange64::prove(Amount::from_bits(1), gamma, 128, &seed).is_some()
    {
        return fail("xcr-bench-fuzz.zk a width outside 8 to 64 was proved");
    }
    if BulletproofRange64::from_bytes(&[], 64).is_some()
        || BulletproofRange64::from_bytes(&[0u8; 671], 64).is_some()
    {
        return fail("xcr-bench-fuzz.zk a short 64-bit proof was accepted");
    }
    if let Some(zeros) = BulletproofRange64::from_bytes(&[0u8; 672], 64)
        && zeros.verify(&commit, 64)
    {
        return fail("xcr-bench-fuzz.zk a zero 64-bit proof verified");
    }
    Ok(())
}

fn campaign_lines() -> Result<String, String> {
    match std::panic::catch_unwind(|| run_all_decoder_fuzz_campaigns(1, 1)) {
        Ok(1) => Ok("xcr-bench-fuzz.campaign one_iteration_accepted".to_owned()),
        Ok(n) => Err(format!(
            "xcr-bench-fuzz.campaign one iteration counted {n}"
        )),
        Err(_) => fail("xcr-bench-fuzz.campaign one iteration panicked on a malformed frame"),
    }
}

fn byzantine_lines() -> Result<String, String> {
    let report = std::panic::catch_unwind(run_byzantine_adversary_simulation)
        .map_err(|_| "xcr-bench-fuzz.byzantine the simulation panicked".to_owned())?;
    if !report.minority_collusion_blocked {
        return fail("xcr-bench-fuzz.byzantine a minority quorum was accepted");
    }
    if !report.double_spend_blocked {
        return fail("xcr-bench-fuzz.byzantine a double spend was accepted");
    }
    if !report.split_brain_dag_blocked {
        return fail("xcr-bench-fuzz.byzantine a split history was accepted");
    }
    if !report.sybil_share_flood_blocked {
        return fail("xcr-bench-fuzz.byzantine a forged share was accepted");
    }
    if !report.rate_spike_clamped {
        return fail("xcr-bench-fuzz.byzantine a work spike moved the rate by more than 1%");
    }
    Ok("xcr-bench-fuzz.byzantine minority_refused double_spend_refused split_refused sybil_refused spike_clamped".to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
