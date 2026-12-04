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

//! **Estate seal**: an owner's inheritance kit as `K-of-N` guardian cards
//! ([`xcr_sdk::estate_seal`]), and the heirs' side of it.
//!
//! The owner, with a Legacy Split plan already saved on chain, runs
//! [`cli_estate_seal_split`] and hands one card to each guardian. After the owner's death the
//! heirs bring `K` cards together and run [`claim_estate_seal`]. The chain itself begins the
//! claim once the inactivity window has passed and finalizes the plan once the grace window
//! has, at the epoch seal on every node; once the plan has finalized, the heirs sweep the
//! shielded pool notes into the plan's recipients. Nothing here adds a rule: the chain alone
//! decides, and it refuses a sweep until the plan has finalized. Until then the heirs learn
//! nothing about the plan: a node tells only the owner how a living plan stands.
//!
//! What the cards protect is the legacy sweep key. That key cannot spend, but it holds the
//! owner's full viewing key, so it must not sit whole with any one person while the owner is
//! alive. `K` guardians who combine their cards early can view the owner's shielded notes;
//! they still cannot move anything.

use crate::wallet_file::WalletFile;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_crypto::{domain_hash, os_random_32};
use xcr_net::{LegacyOwnerStatusWire, NodeRpcResponse};
use xcr_sdk::estate_seal::{
    EstateCard, EstateKit, combine_estate_cards, read_estate_cards, split_estate_kit,
};
use xcr_stark::pool::LegacySweepKey;
use xcr_types::{Address, Amount};

use crate::load_wallet_seed;
use crate::pq_wallet::pool_spending_key;
use crate::vault_and_legacy_cli::{fetch_finalized_legacy_epoch, sweep_legacy_pool};

fn refused(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
}

/// Seals `seed`'s legacy sweep key, its account address and `letter` into `total_cards` cards,
/// any `threshold` of which open them. `entropy` must be fresh secret randomness.
pub fn split_estate_seal_with_seed(
    seed: &[u8; 32],
    threshold: u8,
    total_cards: u8,
    letter: &str,
    entropy: &[u8; 32],
) -> io::Result<Vec<EstateCard>> {
    let kit = EstateKit {
        owner: xcr_sdk::pocket_keypair(seed).address(),
        legacy_key: pool_spending_key(seed).legacy_sweep_key().to_bytes(),
        letter: letter.trim().to_owned(),
    };
    split_estate_kit(&kit, threshold, total_cards, entropy).map_err(refused)
}

/// Splits the wallet's estate kit into guardian cards with fresh randomness. Returns the
/// owner's account address and the cards.
pub fn cli_estate_seal_split(
    wallet_path: &WalletFile,
    threshold: u8,
    total_cards: u8,
    letter: &str,
) -> io::Result<(Address, Vec<EstateCard>)> {
    let seed = load_wallet_seed(wallet_path)?;
    let entropy = domain_hash("XCR.WALLET.ESTATE_SEAL.ENTROPY.V1", &[&os_random_32()]).0;
    let cards = split_estate_seal_with_seed(&seed, threshold, total_cards, letter, &entropy)?;
    Ok((xcr_sdk::pocket_keypair(&seed).address(), cards))
}

/// File name of one card: `estate-<estate id>-card-<i>-of-<n>.txt`.
pub fn estate_card_file_name(card: &EstateCard) -> String {
    format!(
        "estate-{}-card-{}-of-{}.txt",
        card.estate_id_hex(),
        card.index(),
        card.total_cards()
    )
}

/// Writes each card as its own printable file in `dir` (created if missing), so each can be
/// handed to its guardian by itself. Returns the paths, in card order.
pub fn write_estate_card_files(dir: &Path, cards: &[EstateCard]) -> io::Result<Vec<PathBuf>> {
    fs::create_dir_all(dir)?;
    let mut paths = Vec::with_capacity(cards.len());
    for card in cards {
        let path = dir.join(estate_card_file_name(card));
        fs::write(&path, card.format_guardian_card())?;
        paths.push(path);
    }
    Ok(paths)
}

/// Reads the cards of a `--cards` argument: items separated by commas, each a card's text, some
/// of its `xcrpart1_` parts, or `@path` for a card file. Parts of one card may be spread over
/// several items.
pub fn read_estate_cards_argument(arg: &str) -> io::Result<Vec<EstateCard>> {
    let mut text = String::new();
    for item in arg.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match item.strip_prefix('@') {
            Some(path) => text.push_str(
                &fs::read_to_string(path)
                    .map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?,
            ),
            None => text.push_str(item),
        }
        text.push('\n');
    }
    read_estate_cards(&text).map_err(refused)
}

/// An estate kit opened from its cards.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedEstate {
    /// The estate id printed on the cards.
    pub estate_id: String,
    /// The owner's account: the account of the Legacy Split plan.
    pub owner: Address,
    /// The restricted `xcrlegacy1_` sweep key for the owner's shielded pool notes.
    pub legacy_key_uri: String,
    /// The owner's letter to the heirs; empty if none.
    pub letter: String,
}

impl std::fmt::Debug for OpenedEstate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedEstate")
            .field("estate_id", &self.estate_id)
            .field("owner", &self.owner)
            .field("legacy_key_uri", &"<redacted>")
            .field("letter", &"<redacted>")
            .finish()
    }
}

/// Opens the kit from at least `threshold` cards of one estate, and checks that the key inside
/// is a well-formed legacy sweep key.
pub fn open_estate_seal(cards: &[EstateCard]) -> io::Result<OpenedEstate> {
    let kit = combine_estate_cards(cards).map_err(refused)?;
    let key = LegacySweepKey::from_bytes(&kit.legacy_key)
        .ok_or_else(|| refused("the estate cards opened, but hold no valid legacy sweep key"))?;
    Ok(OpenedEstate {
        estate_id: cards[0].estate_id_hex(),
        owner: kit.owner,
        legacy_key_uri: key.to_uri(),
        letter: kit.letter.clone(),
    })
}

/// Where an owner's Legacy Split plan stands on chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EstateStage {
    /// The account has no Legacy Split plan: there is nothing the cards can claim.
    NoPlan,
    /// The owner is counted as active: a claim cannot begin for `epochs_left` more epochs.
    OwnerActive { epochs_left: u64 },
    /// The inactivity window has passed: the claim begins at the next epoch seal.
    ClaimCanBegin,
    /// A claim has begun; the owner may still veto it for `epochs_left` more epochs.
    InGrace { epochs_left: u64 },
    /// The grace window has passed unchallenged: the plan finalizes at the next epoch seal.
    CanFinalize,
    /// Seen from outside (by the heirs): the plan has not finalized, or there is none. While
    /// the owner may be alive the chain tells nobody but the owner more than that.
    NotFinalized,
    /// The plan finalized at `epoch`: shielded notes can be swept.
    Finalized { epoch: u64 },
}

/// Reads the stage from the node's status for the owner (only the owner can fetch it:
/// [`crate::vault_and_legacy_cli::fetch_legacy_owner_status_with_seed`]).
pub fn estate_stage(st: &LegacyOwnerStatusWire) -> EstateStage {
    if !st.has_policy {
        return EstateStage::NoPlan;
    }
    if let Some(epoch) = st.finalized_epoch {
        return EstateStage::Finalized { epoch };
    }
    if let Some(started) = st.claim_started_epoch {
        let left = started
            .saturating_add(st.grace_epochs)
            .saturating_sub(st.active_epoch);
        return if left == 0 {
            EstateStage::CanFinalize
        } else {
            EstateStage::InGrace { epochs_left: left }
        };
    }
    let left = st
        .last_active_epoch
        .saturating_add(st.inactivity_epochs)
        .saturating_sub(st.active_epoch);
    if left == 0 {
        EstateStage::ClaimCanBegin
    } else {
        EstateStage::OwnerActive { epochs_left: left }
    }
}

/// The stage of the plan of `owner` as anyone but the owner can see it: finalized (from the
/// public list of finalized plans) or [`EstateStage::NotFinalized`].
pub fn fetch_estate_stage(owner: &Address, node: SocketAddr) -> io::Result<EstateStage> {
    Ok(match fetch_finalized_legacy_epoch(owner, node)? {
        Some(epoch) => EstateStage::Finalized { epoch },
        None => EstateStage::NotFinalized,
    })
}

/// What one run of [`claim_estate_seal`] found and did.
#[derive(Clone, Debug, PartialEq)]
pub struct EstateClaimReport {
    pub estate_id: String,
    pub owner: Address,
    pub letter: String,
    /// The stage before this run did anything.
    pub stage_before: EstateStage,
    /// One entry per sweep of shielded notes: the amount routed to the plan's recipients and
    /// the node's answer. Empty before the plan has finalized, or if no notes are left.
    pub sweeps: Vec<(Amount, NodeRpcResponse)>,
    /// The stage after this run.
    pub stage_after: EstateStage,
}

impl EstateClaimReport {
    /// Total swept from the shielded pool into the plan's recipients by this run.
    pub fn swept_total(&self) -> Amount {
        self.sweeps
            .iter()
            .filter(|(_, r)| matches!(r, NodeRpcResponse::ContractReceipt { accepted: true, .. }))
            .fold(Amount::ZERO, |sum, (a, _)| sum.saturating_add(*a))
    }
}

/// Opens the estate from `cards` and, once the owner's plan has finalized, sweeps every unspent
/// shielded note into the plan's recipients. Before that nothing is sent: the chain begins the
/// claim and finalizes the plan by itself, at the epoch seals, and pays out anything that
/// reaches the owner's account later the same way.
///
/// Run it again later if the plan has not finalized yet. A sweep is only ever attempted on a
/// finalized plan; the chain would refuse it earlier, and attempting it would show the node
/// which notes are the owner's.
pub fn claim_estate_seal(cards: &[EstateCard], node: SocketAddr) -> io::Result<EstateClaimReport> {
    let opened = open_estate_seal(cards)?;
    let stage_before = fetch_estate_stage(&opened.owner, node)?;
    let sweeps = if matches!(stage_before, EstateStage::Finalized { .. }) {
        sweep_legacy_pool(&opened.legacy_key_uri, opened.owner, node)?
    } else {
        Vec::new()
    };
    let stage_after = fetch_estate_stage(&opened.owner, node)?;
    Ok(EstateClaimReport {
        estate_id: opened.estate_id.clone(),
        owner: opened.owner,
        letter: opened.letter.clone(),
        stage_before,
        sweeps,
        stage_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_wallet::export_legacy_sweep_key_with_seed;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xcr_estate_seal_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cards_open_to_the_same_executor_card_the_wallet_exports() {
        let seed = [0x61; 32];
        let cards =
            split_estate_seal_with_seed(&seed, 2, 3, "  Ask for Mr Hale.  ", &[1; 32]).unwrap();
        assert_eq!(cards.len(), 3);
        let (owner, key_uri) = export_legacy_sweep_key_with_seed(&seed);
        for pick in [[0, 1], [1, 2], [2, 0]] {
            let opened =
                open_estate_seal(&[cards[pick[0]].clone(), cards[pick[1]].clone()]).unwrap();
            assert_eq!(opened.owner, owner);
            assert_eq!(opened.legacy_key_uri, key_uri);
            assert_eq!(opened.letter, "Ask for Mr Hale.");
            assert_eq!(opened.estate_id, cards[0].estate_id_hex());
        }
        // One card is refused, by the count alone.
        let err = open_estate_seal(&cards[..1]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("need at least 2"), "{err}");
        // No card carries the owner's address or the key's text.
        for card in &cards {
            let text = card.format_guardian_card();
            assert!(!text.contains(&owner.to_string()));
            assert!(!text.contains("xcrlegacy1_"));
        }
        // Another wallet's cards do not mix in.
        let other = split_estate_seal_with_seed(&[0x62; 32], 2, 3, "", &[2; 32]).unwrap();
        let err = open_estate_seal(&[cards[0].clone(), other[1].clone()]).unwrap_err();
        assert!(err.to_string().contains("different estates"), "{err}");
    }

    #[test]
    fn card_files_and_the_cards_argument_round_trip() {
        let dir = temp_dir("files");
        let seed = [0x63; 32];
        let cards = split_estate_seal_with_seed(&seed, 2, 3, "", &[3; 32]).unwrap();
        let paths = write_estate_card_files(&dir.join("cards"), &cards).unwrap();
        assert_eq!(paths.len(), 3);
        assert!(
            paths[1]
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-card-2-of-3.txt")
        );
        // A file, a whole card on the command line, and a card as loose parts.
        let arg = format!(
            "@{}, {} ,{}",
            paths[0].display(),
            cards[1].to_text(),
            cards[2].to_qr_parts().join(",")
        );
        assert_eq!(read_estate_cards_argument(&arg).unwrap(), cards);
        let (owner, key_uri) = export_legacy_sweep_key_with_seed(&seed);
        let two_files = format!("@{},@{}", paths[2].display(), paths[0].display());
        let opened = open_estate_seal(&read_estate_cards_argument(&two_files).unwrap()).unwrap();
        assert_eq!((opened.owner, opened.legacy_key_uri), (owner, key_uri));

        // A missing file, an empty argument, and a file damaged on disk.
        let missing = read_estate_cards_argument("@/nonexistent/estate-card.txt").unwrap_err();
        assert!(missing.to_string().contains("/nonexistent/estate-card.txt"));
        assert!(read_estate_cards_argument(" , ").is_err());
        let mut text = fs::read_to_string(&paths[1]).unwrap();
        let at = text.rfind("xcrpart1_").unwrap() + 40;
        let was = text.as_bytes()[at];
        text.replace_range(at..at + 1, if was == b'A' { "B" } else { "A" });
        fs::write(&paths[1], text).unwrap();
        let err = read_estate_cards_argument(&format!("@{}", paths[1].display())).unwrap_err();
        assert!(err.to_string().contains("checksum"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_stage_follows_the_chain_status() {
        let owner = Address::from_bytes([7; 32]);
        let st = |has_policy, last_active, started, finalized, now| LegacyOwnerStatusWire {
            owner,
            has_policy,
            recipient_count: 2,
            inactivity_epochs: 100,
            grace_epochs: 10,
            last_active_epoch: last_active,
            claim_started_epoch: started,
            finalized_epoch: finalized,
            active_epoch: now,
        };
        assert_eq!(
            estate_stage(&st(false, 0, None, None, 500)),
            EstateStage::NoPlan
        );
        assert_eq!(
            estate_stage(&st(true, 50, None, None, 60)),
            EstateStage::OwnerActive { epochs_left: 90 }
        );
        assert_eq!(
            estate_stage(&st(true, 50, None, None, 149)),
            EstateStage::OwnerActive { epochs_left: 1 }
        );
        assert_eq!(
            estate_stage(&st(true, 50, None, None, 150)),
            EstateStage::ClaimCanBegin
        );
        assert_eq!(
            estate_stage(&st(true, 50, Some(150), None, 153)),
            EstateStage::InGrace { epochs_left: 7 }
        );
        assert_eq!(
            estate_stage(&st(true, 50, Some(150), None, 160)),
            EstateStage::CanFinalize
        );
        assert_eq!(
            estate_stage(&st(true, 50, Some(150), Some(160), 900)),
            EstateStage::Finalized { epoch: 160 }
        );
    }
}
