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

//! What a Mainnet node does with a Bitcoin genesis proof (`xcr_consensus::btc_genesis`).
//!
//! A node in genesis standby unlocks `Epoch 0` from the first proof that verifies. From then on
//! its seed is fixed: a later proof is compared with what the node already has and never
//! replaces it. Since every proof that verifies selects the same Bitcoin block, the first one a
//! node sees is as good as any other.

use xcr_consensus::{BitcoinGenesisChainProof, GenesisCrossing, VerifiableGenesisBeacon};
use xcr_types::Hash32;

/// The proof a node unlocked `Epoch 0` with, kept to hand to peers still in standby.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GenesisUnlock {
    /// The proof in its shortest form (`BitcoinGenesisChainProof::canonical`).
    pub(crate) proof: BitcoinGenesisChainProof,
    /// Hash of the Bitcoin block the proof selects.
    pub(crate) crossing_hash: Hash32,
}

/// What a verified genesis proof means for the node it was given to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GenesisProofVerdict {
    /// The node was in standby: start `Epoch 0` from `beacon` and keep `unlock`.
    Unlock {
        beacon: VerifiableGenesisBeacon,
        crossing: GenesisCrossing,
        unlock: GenesisUnlock,
    },
    /// The node had already left standby, so the proof changes nothing. `same_block` is `false`
    /// when the node knows which Bitcoin block it started from and the proof selects another.
    AlreadyUnlocked { same_block: bool },
}

/// Verifies `proof` and decides what it does to a node.
///
/// `verify` is `VerifiableGenesisBeacon::from_mainnet_bitcoin_chain` in the node, which has no
/// other verifier; tests pass one built on a synthetic checkpoint. A proof that fails to verify
/// is an error whether or not the node is in standby, so the caller can say why.
pub(crate) fn judge_genesis_proof(
    standby_locked: bool,
    unlocked: Option<&GenesisUnlock>,
    proof: &BitcoinGenesisChainProof,
    verify: impl FnOnce(
        &BitcoinGenesisChainProof,
    ) -> Result<(VerifiableGenesisBeacon, GenesisCrossing), &'static str>,
) -> Result<GenesisProofVerdict, &'static str> {
    let (beacon, crossing) = verify(proof)?;
    if !standby_locked {
        return Ok(GenesisProofVerdict::AlreadyUnlocked {
            same_block: unlocked.is_none_or(|u| u.crossing_hash == crossing.block_hash),
        });
    }
    Ok(GenesisProofVerdict::Unlock {
        beacon,
        crossing,
        unlock: GenesisUnlock {
            proof: proof.canonical(&crossing),
            crossing_hash: crossing.block_hash,
        },
    })
}

/// Reads a Bitcoin P2P variable-length integer.
fn read_btc_varint(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let b = *bytes.get(*pos)?;
    *pos += 1;
    match b {
        0..=0xfc => Some(b as usize),
        0xfd => {
            let v = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
            *pos += 2;
            Some(v as usize)
        }
        0xfe => {
            let v = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
            *pos += 4;
            Some(v as usize)
        }
        0xff => None,
    }
}

/// Cuts a candidate genesis proof out of a Bitcoin P2P `headers` reply to a `getheaders` that
/// named the pinned checkpoint: every header from the first one in the reply up to the sixth
/// after the first header dated at or after `target_unix`.
///
/// `None` when the reply is malformed, does not reach that depth yet, or would need more
/// headers than a proof may hold. Nothing here is trusted: the candidate still has to pass the
/// full verifier, which is where a reply from a peer on another chain is thrown out.
pub(crate) fn genesis_chain_candidate_from_headers_reply(
    headers_payload: &[u8],
    target_unix: u64,
) -> Option<BitcoinGenesisChainProof> {
    let mut pos = 0usize;
    let count = read_btc_varint(headers_payload, &mut pos)?;
    let mut headers: Vec<[u8; 80]> = Vec::new();
    let mut crossing_at: Option<usize> = None;
    for index in 0..count.min(xcr_consensus::MAX_GENESIS_CHAIN_HEADERS) {
        let hdr: [u8; 80] = headers_payload.get(pos..pos + 80)?.try_into().ok()?;
        pos += 80;
        // Each entry ends with a transaction count, always zero in a `headers` message.
        let _tx_count = read_btc_varint(headers_payload, &mut pos)?;
        if crossing_at.is_none()
            && u64::from(xcr_consensus::bitcoin_header_time(&hdr)) >= target_unix
        {
            crossing_at = Some(index);
        }
        headers.push(hdr);
        if crossing_at.is_some_and(|at| index == at + xcr_consensus::GENESIS_CROSSING_CONFIRMATIONS)
        {
            return BitcoinGenesisChainProof::new(headers).ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{
        BitcoinCheckpoint, BitcoinHeaderRules, GENESIS_CROSSING_CONFIRMATIONS,
        MAINNET_GENESIS_UNIX, MAX_GENESIS_CHAIN_HEADERS, bitcoin_sha256d,
    };

    const G: u64 = MAINNET_GENESIS_UNIX;
    const NOW: u64 = G + 3 * 3_600;
    const RULES: BitcoinHeaderRules = BitcoinHeaderRules {
        pow_limit_bits: 0x207f_ffff,
        min_zero_bits: 0,
    };

    fn t(offset: i64) -> u32 {
        (G as i64 + offset) as u32
    }

    fn checkpoint() -> BitcoinCheckpoint {
        BitcoinCheckpoint::mine_for_test(
            967_000,
            t(-86_400),
            t(-86_400 - 300_000),
            0x2000_ffff,
            0,
            1,
        )
    }

    /// `before` blocks dated before genesis, the crossing block, then `after` more.
    fn times(before: usize, after: usize) -> Vec<u32> {
        let mut out: Vec<u32> = (0..before).map(|i| t(-600 * (before - i) as i64)).collect();
        out.push(t(45));
        out.extend((0..after).map(|i| t(600 * (i as i64 + 1))));
        out
    }

    fn verifier(
        cp: BitcoinCheckpoint,
    ) -> impl Fn(
        &BitcoinGenesisChainProof,
    ) -> Result<(VerifiableGenesisBeacon, GenesisCrossing), &'static str> {
        move |p| VerifiableGenesisBeacon::from_bitcoin_header_chain(NOW, p, &cp, &RULES)
    }

    #[test]
    fn standby_node_unlocks_and_an_unlocked_node_never_changes() {
        let cp = checkpoint();
        let common = BitcoinGenesisChainProof::mine_for_test(&cp, &RULES, &times(2, 0)[..2], 2);
        let first = BitcoinGenesisChainProof::mine_onto_for_test(
            &cp,
            &RULES,
            &common.headers,
            &times(0, 9),
            0xa0,
        );

        // In standby: the proof unlocks, and what is kept is its shortest form.
        let Ok(GenesisProofVerdict::Unlock {
            beacon,
            crossing,
            unlock,
        }) = judge_genesis_proof(true, None, &first, verifier(cp))
        else {
            panic!("a valid proof must unlock a node in standby");
        };
        assert_eq!(crossing.index, 2);
        assert_eq!(unlock.crossing_hash, crossing.block_hash);
        assert_eq!(unlock.proof.len(), 3 + GENESIS_CROSSING_CONFIRMATIONS);
        assert_eq!(unlock.proof.headers, first.headers[..unlock.proof.len()]);
        let seed = beacon.derive_epoch0_seed();

        // A longer proof for the same block, and the kept short one: already unlocked, same.
        for again in [&first, &unlock.proof] {
            assert_eq!(
                judge_genesis_proof(false, Some(&unlock), again, verifier(cp)),
                Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: true })
            );
        }

        // A valid proof for another block (seven blocks mined on a competing branch): the node
        // is told it differs, and gets nothing it could change its seed with.
        let rival = BitcoinGenesisChainProof::mine_onto_for_test(
            &cp,
            &RULES,
            &common.headers,
            &times(0, 6),
            0xb0,
        );
        let (rival_beacon, _) = verifier(cp)(&rival).unwrap();
        assert_ne!(rival_beacon.derive_epoch0_seed(), seed);
        assert_eq!(
            judge_genesis_proof(false, Some(&unlock), &rival, verifier(cp)),
            Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: false })
        );
        // A node past standby that kept no proof (restarted without its file) changes nothing
        // either.
        assert_eq!(
            judge_genesis_proof(false, None, &rival, verifier(cp)),
            Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: true })
        );

        // A proof that does not verify is refused in both states.
        let mut broken = first.clone();
        broken.headers[1][5] ^= 1;
        assert!(judge_genesis_proof(true, None, &broken, verifier(cp)).is_err());
        assert!(judge_genesis_proof(false, Some(&unlock), &broken, verifier(cp)).is_err());

        // And the node's real verifier refuses a synthetic chain outright.
        assert!(
            judge_genesis_proof(true, None, &first, |p| {
                VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(NOW, p)
            })
            .is_err()
        );
    }

    /// A Bitcoin P2P `headers` payload: a count, then each header followed by a zero byte.
    fn headers_reply(headers: &[[u8; 80]]) -> Vec<u8> {
        let mut out = Vec::new();
        if headers.len() < 0xfd {
            out.push(headers.len() as u8);
        } else {
            out.push(0xfd);
            out.extend_from_slice(&(headers.len() as u16).to_le_bytes());
        }
        for hdr in headers {
            out.extend_from_slice(hdr);
            out.push(0);
        }
        out
    }

    #[test]
    fn candidate_is_cut_at_the_sixth_confirmation_of_the_first_crossing() {
        let cp = checkpoint();
        let chain = BitcoinGenesisChainProof::mine_for_test(&cp, &RULES, &times(3, 20), 2);
        assert_eq!(chain.headers[0][4..36], bitcoin_sha256d(&cp.header));

        // A peer far past the crossing: the candidate stops at the sixth confirmation.
        let candidate =
            genesis_chain_candidate_from_headers_reply(&headers_reply(&chain.headers), G).unwrap();
        assert_eq!(candidate.len(), 4 + GENESIS_CROSSING_CONFIRMATIONS);
        assert_eq!(candidate.headers, chain.headers[..candidate.len()]);
        let (_, crossing) = verifier(cp)(&candidate).unwrap();
        assert_eq!(crossing.index, 3);
        assert_eq!(candidate.canonical(&crossing), candidate);

        // A peer that has not seen six blocks on top yet: no candidate, the node asks again later.
        for shown in 0..4 + GENESIS_CROSSING_CONFIRMATIONS {
            let reply = headers_reply(&chain.headers[..shown]);
            assert!(
                genesis_chain_candidate_from_headers_reply(&reply, G).is_none(),
                "{shown} headers"
            );
        }

        // A reply that ends in the middle of a header the candidate needs, or is empty.
        let reply = headers_reply(&chain.headers);
        assert!(genesis_chain_candidate_from_headers_reply(&reply[..1 + 81 * 5 + 40], G).is_none());
        assert!(genesis_chain_candidate_from_headers_reply(&[], G).is_none());
        assert!(genesis_chain_candidate_from_headers_reply(&[0xff], G).is_none());

        // A reply whose crossing lies beyond what a proof may hold gives nothing.
        let mut early = [0u8; 80];
        early[68..72].copy_from_slice(&t(-600).to_le_bytes());
        let mut late = [0u8; 80];
        late[68..72].copy_from_slice(&t(600).to_le_bytes());
        let mut too_far = vec![early; MAX_GENESIS_CHAIN_HEADERS - GENESIS_CROSSING_CONFIRMATIONS];
        too_far.extend(vec![late; 20]);
        assert!(genesis_chain_candidate_from_headers_reply(&headers_reply(&too_far), G).is_none());
        // One header sooner and it fits exactly.
        let fits = &too_far[1..];
        let exact = genesis_chain_candidate_from_headers_reply(&headers_reply(fits), G).unwrap();
        assert_eq!(exact.len(), MAX_GENESIS_CHAIN_HEADERS);
    }

    /// A `headers` reply comes from any Bitcoin peer the node dials. Hostile replies (cut
    /// short, bytes changed, huge counts, random bytes) give `None` or a candidate, never a
    /// panic.
    #[test]
    fn hostile_headers_replies_never_panic() {
        let cp = checkpoint();
        let chain = BitcoinGenesisChainProof::mine_for_test(&cp, &RULES, &times(3, 20), 2);
        let valid = headers_reply(&chain.headers);
        let mut state = 0x4845_4144_0001u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let mut inputs = Vec::new();
        for _ in 0..20_000 {
            let mut m = valid.clone();
            let r = next();
            match r % 4 {
                0 => m.truncate((next() as usize) % (valid.len() + 1)),
                1 => {
                    let i = (next() as usize) % valid.len();
                    m[i] = next() as u8;
                }
                2 => {
                    // A count prefix of each width, claiming more headers than follow.
                    let prefix: &[u8] = match next() % 4 {
                        0 => &[0xfc],
                        1 => &[0xfd, 0xff, 0xff],
                        2 => &[0xfe, 0xff, 0xff, 0xff, 0xff],
                        _ => &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                    };
                    m.splice(..1, prefix.iter().copied());
                }
                _ => {
                    m = (0..(next() as usize) % 2_000)
                        .map(|_| next() as u8)
                        .collect()
                }
            }
            inputs.push(m);
        }
        for input in inputs {
            let shown = input.len();
            let result =
                std::panic::catch_unwind(|| genesis_chain_candidate_from_headers_reply(&input, G));
            assert!(result.is_ok(), "a {shown}-byte headers reply panicked");
        }
    }
}
