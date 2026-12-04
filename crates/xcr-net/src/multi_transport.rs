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

//! **Transport-Agnostic Multi-Locator Descriptors, Off-World Locality Bridges & Partition Mode**
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #7 & #26).
//!
//! Ensures Credits (`XCR`) survives IPv4 retirement, BGP/ICANN fragmentation, subsea cable cuts,
//! local disaster radio meshes, and high-latency lunar/interplanetary links (`2.6s` Moon RTT,
//! `6–44 min` Mars RTT):
//! 1. **[`TransportLocator`]:** Encodes IPv4, IPv6, cryptographic overlay public-key routes,
//!    sub-GHz LoRa radio slots, Bluetooth LE proximity relays, and RFC 9171 Delay-Tolerant
//!    Networking (`DTN`) bundle endpoints in one compact extensible wire format.
//! 2. **[`LocalityBridgeCommit`]:** Enforces exact supply conservation (`outbound_burned == inbound_minted`)
//!    across asynchronous STARK-bridged locality zones when speed-of-light RTT exceeds terrestrial
//!    `250 ms` 1-RTT quorum bounds.
//! 3. **[`PartitionModeController`]:** Automatically switches nodes from global 1-RTT quorum mode
//!    into bounded commutative `StoredOfflineAllowance` settlement when `< 2/3` of global committee
//!    weight is reachable across a continental split.

use xcr_crypto::domain_hash;
use xcr_types::{Address, Amount, EpochId, Hash32};

pub const MAX_DTN_ENDPOINT_LEN: usize = 128;
pub const MAX_LOCATORS_PER_PEER: usize = 8;

/// Multi-century physical or overlay transport endpoint (`docs/LONG_TERM_SUSTAINABILITY.md` #7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportLocator {
    UdpIpv4 {
        ip: [u8; 4],
        port: u16,
    },
    UdpIpv6 {
        ip: [u8; 16],
        port: u16,
    },
    /// DNS/BGP-free cryptographic overlay route (e.g. Yggdrasil / mesh public-key address).
    OverlayPubkeyRoute([u8; 32]),
    /// Off-grid sub-GHz LoRa disaster / regional radio relay slot.
    SubGhzLoRa {
        freq_khz: u32,
        slot: u16,
    },
    /// Short-range phone-to-phone Bluetooth LE mesh relay MAC/ephemeral tag.
    BleLocalMesh([u8; 6]),
    /// High-latency satellite, lunar, or interplanetary Delay-Tolerant Bundle endpoint (`dtn://...`).
    DelayTolerantBundle {
        endpoint_id: String,
        one_way_light_secs: u32,
    },
}

impl TransportLocator {
    pub fn encode_into(&self, out: &mut Vec<u8>) -> bool {
        match self {
            Self::UdpIpv4 { ip, port } => {
                out.push(1);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_le_bytes());
            }
            Self::UdpIpv6 { ip, port } => {
                out.push(2);
                out.extend_from_slice(ip);
                out.extend_from_slice(&port.to_le_bytes());
            }
            Self::OverlayPubkeyRoute(pk) => {
                out.push(3);
                out.extend_from_slice(pk);
            }
            Self::SubGhzLoRa { freq_khz, slot } => {
                out.push(4);
                out.extend_from_slice(&freq_khz.to_le_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
            }
            Self::BleLocalMesh(tag) => {
                out.push(5);
                out.extend_from_slice(tag);
            }
            Self::DelayTolerantBundle {
                endpoint_id,
                one_way_light_secs,
            } => {
                if endpoint_id.is_empty() || endpoint_id.len() > MAX_DTN_ENDPOINT_LEN {
                    return false;
                }
                out.push(6);
                out.push(endpoint_id.len() as u8);
                out.extend_from_slice(endpoint_id.as_bytes());
                out.extend_from_slice(&one_way_light_secs.to_le_bytes());
            }
        }
        true
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let tag = *bytes.get(*pos)?;
        *pos += 1;
        match tag {
            1 => {
                let ip: [u8; 4] = bytes.get(*pos..*pos + 4)?.try_into().ok()?;
                *pos += 4;
                let port = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
                *pos += 2;
                Some(Self::UdpIpv4 { ip, port })
            }
            2 => {
                let ip: [u8; 16] = bytes.get(*pos..*pos + 16)?.try_into().ok()?;
                *pos += 16;
                let port = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
                *pos += 2;
                Some(Self::UdpIpv6 { ip, port })
            }
            3 => {
                let pk: [u8; 32] = bytes.get(*pos..*pos + 32)?.try_into().ok()?;
                *pos += 32;
                Some(Self::OverlayPubkeyRoute(pk))
            }
            4 => {
                let freq_khz = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
                *pos += 4;
                let slot = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
                *pos += 2;
                Some(Self::SubGhzLoRa { freq_khz, slot })
            }
            5 => {
                let mac: [u8; 6] = bytes.get(*pos..*pos + 6)?.try_into().ok()?;
                *pos += 6;
                Some(Self::BleLocalMesh(mac))
            }
            6 => {
                let len = *bytes.get(*pos)? as usize;
                *pos += 1;
                if len == 0 || len > MAX_DTN_ENDPOINT_LEN {
                    return None;
                }
                let ep = core::str::from_utf8(bytes.get(*pos..*pos + len)?)
                    .ok()?
                    .to_owned();
                *pos += len;
                let one_way_light_secs =
                    u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
                *pos += 4;
                Some(Self::DelayTolerantBundle {
                    endpoint_id: ep,
                    one_way_light_secs,
                })
            }
            _ => None,
        }
    }
}

/// Multi-locator peer record surviving IPv4 retirement and supporting hybrid terrestrial/radio/DTN routing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiTransportPeerRecord {
    pub node_address: Address,
    pub locators: Vec<TransportLocator>,
}

impl MultiTransportPeerRecord {
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        if self.locators.is_empty() || self.locators.len() > MAX_LOCATORS_PER_PEER {
            return None;
        }
        let mut out = Vec::with_capacity(33 + self.locators.len() * 20);
        out.extend_from_slice(self.node_address.as_bytes());
        out.push(self.locators.len() as u8);
        for loc in &self.locators {
            if !loc.encode_into(&mut out) {
                return None;
            }
        }
        Some(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 34 {
            return None;
        }
        let node_address = Address::from_bytes(bytes[..32].try_into().ok()?);
        let count = bytes[32] as usize;
        if count == 0 || count > MAX_LOCATORS_PER_PEER {
            return None;
        }
        let mut pos = 33usize;
        let mut locators = Vec::with_capacity(count);
        for _ in 0..count {
            locators.push(TransportLocator::decode_from(bytes, &mut pos)?);
        }
        (pos == bytes.len()).then_some(Self {
            node_address,
            locators,
        })
    }
}

/// Asynchronous conservation-checked locality bridge bundle between two latency-isolated meshes
/// (e.g. Earth <-> Lunar / Mars habitats or severed continents, `docs/LONG_TERM_SUSTAINABILITY.md` #7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalityBridgeCommit {
    pub source_zone_id: u32,
    pub target_zone_id: u32,
    pub source_epoch: EpochId,
    pub burned_on_source: Amount,
    pub claimable_on_target: Amount,
    pub stark_state_root: Hash32,
}

impl LocalityBridgeCommit {
    pub fn is_conservation_valid(&self) -> bool {
        self.source_zone_id != self.target_zone_id
            && !self.burned_on_source.is_zero()
            && self.burned_on_source == self.claimable_on_target
            && self.stark_state_root != Hash32::ZERO
    }

    pub fn bridge_nullifier(&self) -> Hash32 {
        domain_hash(
            "XCR.NET.LOCALITY_BRIDGE_NULLIFIER.V1",
            &[
                &self.source_zone_id.to_le_bytes(),
                &self.target_zone_id.to_le_bytes(),
                &self.source_epoch.0.to_le_bytes(),
                &self.burned_on_source.bits().to_le_bytes(),
                self.stark_state_root.as_bytes(),
            ],
        )
    }
}

/// Settlement regime selected automatically according to reachable global committee weight (#26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementConnectivityMode {
    /// `> 2/3` (`>= 6_667 bps`) of global committee weight reachable: normal 1-RTT L1 finality.
    GlobalFastQuorum,
    /// `< 2/3` reachable for `>= partition_grace_epochs`: restrict new local commerce to pre-escrowed
    /// `StoredOfflineAllowance` claims so partitioned continents merge with zero chain reorgs on heal.
    PartitionOfflineAllowance,
}

/// Tracks reachable quorum weight and switches deterministically into `PartitionOfflineAllowance`
/// mode during multi-epoch submarine cable cuts or geomagnetic storms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionModeController {
    pub degraded_epochs: u32,
    pub partition_grace_epochs: u32,
    pub mode: SettlementConnectivityMode,
}

impl PartitionModeController {
    pub const fn new(partition_grace_epochs: u32) -> Self {
        Self {
            degraded_epochs: 0,
            partition_grace_epochs: if partition_grace_epochs == 0 {
                3
            } else {
                partition_grace_epochs
            },
            mode: SettlementConnectivityMode::GlobalFastQuorum,
        }
    }

    pub fn observe_reachable_quorum_bps(
        &mut self,
        reachable_bps: u32,
    ) -> SettlementConnectivityMode {
        if reachable_bps >= 6_667 {
            self.degraded_epochs = 0;
            self.mode = SettlementConnectivityMode::GlobalFastQuorum;
        } else {
            self.degraded_epochs = self.degraded_epochs.saturating_add(1);
            if self.degraded_epochs >= self.partition_grace_epochs {
                self.mode = SettlementConnectivityMode::PartitionOfflineAllowance;
            }
        }
        self.mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_transport_locators_locality_bridge_and_partition_controller_work() {
        let rec = MultiTransportPeerRecord {
            node_address: Address::from_bytes([0x55; 32]),
            locators: vec![
                TransportLocator::UdpIpv6 {
                    ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    port: 9500,
                },
                TransportLocator::OverlayPubkeyRoute([0xab; 32]),
                TransportLocator::SubGhzLoRa {
                    freq_khz: 915_000,
                    slot: 7,
                },
                TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]),
                TransportLocator::DelayTolerantBundle {
                    endpoint_id: "dtn://mars-olympus.xcr/relay0".to_owned(),
                    one_way_light_secs: 740,
                },
            ],
        };
        let wire = rec.to_bytes().unwrap();
        assert_eq!(MultiTransportPeerRecord::from_bytes(&wire), Some(rec));

        let bridge = LocalityBridgeCommit {
            source_zone_id: 1, // Earth
            target_zone_id: 2, // Lunar / Mars habitat
            source_epoch: EpochId(1_000),
            burned_on_source: Amount::from_credits(250).unwrap(),
            claimable_on_target: Amount::from_credits(250).unwrap(),
            stark_state_root: Hash32::from_bytes([0x99; 32]),
        };
        assert!(bridge.is_conservation_valid());

        let mut ctrl = PartitionModeController::new(3);
        assert_eq!(
            ctrl.observe_reachable_quorum_bps(4_500),
            SettlementConnectivityMode::GlobalFastQuorum
        );
        let _ = ctrl.observe_reachable_quorum_bps(4_500);
        assert_eq!(
            ctrl.observe_reachable_quorum_bps(4_500),
            SettlementConnectivityMode::PartitionOfflineAllowance
        );
        assert_eq!(
            ctrl.observe_reachable_quorum_bps(8_000),
            SettlementConnectivityMode::GlobalFastQuorum
        );
    }
}
