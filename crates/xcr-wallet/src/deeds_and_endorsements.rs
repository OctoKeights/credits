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

//! Deeds and endorsements from a wallet seed, shared by the command line, Credits Desktop and
//! Credits Mobile.
//!
//! - A **deed** is a one-of-a-kind item (a ticket, a warranty, a licence, a bill of lading) with
//!   a fixed content hash. Only its holder can send it on.
//! - An **endorsement** is an issuer's signed claim about someone. Only a commitment goes
//!   on-chain; the claim itself travels off-chain in an [`EndorsementProof`] the issuer gives
//!   the subject, who shows it to whoever needs to check.

use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{DeedWireRecord, EndorsementWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    EndorsementProof, EndorsementVerdict, MAX_CLAIM_BYTES, check_endorsement_proof,
    compute_claim_commitment, deed_content_hash, sign_deed_issue, sign_deed_transfer,
    sign_endorsement_issue, sign_endorsement_revoke,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::{DEFAULT_RPC_TIMEOUT, cli_resolve_pocket_address};

/// A deed as the chain holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeedView {
    pub id: Hash32,
    pub issuer: Address,
    pub holder: Address,
    pub collection: String,
    pub title: String,
    pub content_hash: Hash32,
}

impl From<DeedWireRecord> for DeedView {
    fn from((id, issuer, holder, collection, title, content_hash): DeedWireRecord) -> Self {
        Self {
            id,
            issuer,
            holder,
            collection,
            title,
            content_hash,
        }
    }
}

impl DeedView {
    /// Whether `content` is the text this deed was issued for.
    pub fn content_matches(&self, content: &str) -> bool {
        deed_content_hash(content) == self.content_hash
    }
}

/// An endorsement as the chain holds it: no claim text, only its commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndorsementView {
    pub id: Hash32,
    pub endorser: Address,
    pub subject: Address,
    pub schema: String,
    pub claim_commitment: Hash32,
    /// `0` means no end date.
    pub expiry_unix: u64,
    pub revoked: bool,
}

impl From<EndorsementWireRecord> for EndorsementView {
    fn from(
        (id, endorser, subject, schema, claim_commitment, expiry_unix, revoked): EndorsementWireRecord,
    ) -> Self {
        Self {
            id,
            endorser,
            subject,
            schema,
            claim_commitment,
            expiry_unix,
            revoked,
        }
    }
}

impl EndorsementView {
    /// In force: not revoked and not past its end date.
    pub fn in_force(&self, now_unix: u64) -> bool {
        !self.revoked && (self.expiry_unix == 0 || now_unix < self.expiry_unix)
    }
}

/// The network fee for a deed or endorsement.
pub fn deed_fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

/// Checks a new deed's fields the way the node will, so the app can say what's wrong before
/// anything is signed.
pub fn check_deed_fields(collection: &str, title: &str, content: &str) -> Result<(), String> {
    if !(1..=24).contains(&collection.trim().len()) {
        return Err("Give the deed a collection of 1 to 24 characters (e.g. EXPO-2027).".into());
    }
    if !(1..=48).contains(&title.trim().len()) {
        return Err("Give the deed a title of 1 to 48 characters (e.g. Row A, Seat 12).".into());
    }
    if content.trim().is_empty() {
        return Err(
            "Describe what the deed stands for. Only its fingerprint goes on-chain.".into(),
        );
    }
    Ok(())
}

/// Checks a new endorsement's fields before anything is signed.
pub fn check_endorsement_fields(schema: &str, claim: &str) -> Result<(), String> {
    if !(1..=32).contains(&schema.trim().len()) {
        return Err("Give the endorsement a type of 1 to 32 characters (e.g. AUDIT-PASS).".into());
    }
    if claim.trim().is_empty() {
        return Err("Write the claim you're endorsing.".into());
    }
    if claim.len() > MAX_CLAIM_BYTES {
        return Err(format!(
            "Keep the claim under {MAX_CLAIM_BYTES} characters."
        ));
    }
    Ok(())
}

/// Reads a 64-hex deed or endorsement id.
pub fn parse_id(text: &str) -> Result<Hash32, String> {
    xcr_types::decode_hex_array::<32>(text.trim())
        .map(Hash32::from_bytes)
        .ok_or_else(|| String::from("An id is 64 characters of 0-9 and a-f."))
}

/// Issues a deed to `recipient` (an `@handle` or a 64-hex address; your own address to keep
/// it). `content` is the text the deed stands for; only its hash goes on-chain.
pub fn issue_deed_with_seed(
    seed: &[u8; 32],
    recipient: &str,
    collection: &str,
    title: &str,
    content: &str,
    salt: [u8; 16],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_pocket_address(recipient, node)?;
    let content_hash = deed_content_hash(content);
    let fee = deed_fee();
    let (actor, actor_pubkey, deed_id, sig65) = sign_deed_issue(
        &crate::cli_chain(),
        seed,
        &recipient,
        collection,
        title,
        content_hash,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node,
        &NodeRpcRequest::IssueOrTransferDeed {
            is_transfer: false,
            tx_id: deed_id,
            deed_id,
            actor,
            actor_pubkey,
            recipient,
            collection: collection.trim().to_owned(),
            title: title.trim().to_owned(),
            content_hash,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Sends a deed this wallet holds to `recipient`.
pub fn send_deed_with_seed(
    seed: &[u8; 32],
    deed_id: Hash32,
    recipient: &str,
    salt: [u8; 16],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_pocket_address(recipient, node)?;
    let fee = deed_fee();
    let (actor, actor_pubkey, tx_id, sig65) =
        sign_deed_transfer(&crate::cli_chain(), seed, &deed_id, &recipient, fee, salt);
    rpc_call(
        node,
        &NodeRpcRequest::IssueOrTransferDeed {
            is_transfer: true,
            tx_id,
            deed_id,
            actor,
            actor_pubkey,
            recipient,
            collection: String::new(),
            title: String::new(),
            content_hash: Hash32::ZERO,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Endorses `claim` about `subject`, in force until `expiry_unix` (`0` for no end date).
/// Returns the proof to give the subject, which is the only copy of the claim text.
pub fn issue_endorsement_with_seed(
    seed: &[u8; 32],
    subject: &str,
    schema: &str,
    claim: &str,
    expiry_unix: u64,
    salt: [u8; 16],
    node: SocketAddr,
) -> io::Result<(EndorsementProof, NodeRpcResponse)> {
    let subject = cli_resolve_pocket_address(subject, node)?;
    let claim_commitment = compute_claim_commitment(claim, &salt);
    let fee = deed_fee();
    let (endorser, endorser_pubkey, endorsement_id, sig65) = sign_endorsement_issue(
        &crate::cli_chain(),
        seed,
        &subject,
        schema,
        claim_commitment,
        expiry_unix,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::IssueOrRevokeEndorsement {
            is_revoke: false,
            tx_id: endorsement_id,
            endorsement_id,
            endorser,
            endorser_pubkey,
            subject,
            schema: schema.trim().to_owned(),
            claim_commitment,
            expiry_unix,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let proof = EndorsementProof {
        endorsement_id,
        claim_salt: salt,
        claim: claim.to_owned(),
    };
    Ok((proof, resp))
}

/// Withdraws an endorsement this wallet issued.
pub fn revoke_endorsement_with_seed(
    seed: &[u8; 32],
    endorsement_id: Hash32,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (endorser, endorser_pubkey, tx_id, sig65) =
        sign_endorsement_revoke(&crate::cli_chain(), seed, &endorsement_id);
    rpc_call(
        node,
        &NodeRpcRequest::IssueOrRevokeEndorsement {
            is_revoke: true,
            tx_id,
            endorsement_id,
            endorser,
            endorser_pubkey,
            subject: Address::default(),
            schema: String::new(),
            claim_commitment: Hash32::ZERO,
            expiry_unix: 0,
            fee: Amount::ZERO,
            salt: [0u8; 16],
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Deeds held by `owner`, and endorsements it issued or is the subject of. With `None`, a
/// sample of everything on the network.
pub fn list_deeds_and_endorsements(
    owner: Option<Address>,
    node: SocketAddr,
) -> io::Result<(Vec<DeedView>, Vec<EndorsementView>)> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: owner,
            lane_id: 1,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LaneAndDeedSnapshot {
            deeds,
            endorsements,
            ..
        } => Ok((
            deeds.into_iter().map(DeedView::from).collect(),
            endorsements
                .into_iter()
                .map(EndorsementView::from)
                .collect(),
        )),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// Looks up one deed or endorsement by id.
pub fn lookup_deed_or_endorsement(
    id: Hash32,
    node: SocketAddr,
) -> io::Result<(Option<DeedView>, Option<EndorsementView>)> {
    match rpc_call(
        node,
        &NodeRpcRequest::LookupDeedOrEndorsement { id },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LaneAndDeedSnapshot {
            deeds,
            endorsements,
            ..
        } => Ok((
            deeds.into_iter().next().map(DeedView::from),
            endorsements.into_iter().next().map(EndorsementView::from),
        )),
        NodeRpcResponse::Error(e) => Err(io::Error::other(format!(
            "this node can't look up deeds yet ({e}); try another node"
        ))),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// What checking an endorsement proof found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedEndorsement {
    pub endorsement: EndorsementView,
    pub claim: String,
    pub verdict: EndorsementVerdict,
}

/// Checks an endorsement proof someone shows you against the chain. `Ok(Err(why))` means the
/// proof can't be checked (damaged, or no such endorsement); `Err` is a network problem.
pub fn check_endorsement_proof_text(
    proof_text: &str,
    now_unix: u64,
    node: SocketAddr,
) -> io::Result<Result<CheckedEndorsement, String>> {
    let proof = match EndorsementProof::parse(proof_text) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e.to_owned())),
    };
    let (_, found) = lookup_deed_or_endorsement(proof.endorsement_id, node)?;
    let Some(endorsement) = found else {
        return Ok(Err(String::from(
            "No endorsement with this id is on the network. Don't rely on this proof.",
        )));
    };
    let verdict = check_endorsement_proof(
        &proof,
        &endorsement.claim_commitment,
        endorsement.expiry_unix,
        endorsement.revoked,
        now_unix,
    );
    Ok(Ok(CheckedEndorsement {
        endorsement,
        claim: proof.claim,
        verdict,
    }))
}

/// What a wallet holds and has issued, for the apps' deeds and endorsements screens.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletHoldings {
    /// Deeds this wallet holds now.
    pub deeds: Vec<DeedView>,
    /// Endorsements about this wallet.
    pub about_me: Vec<EndorsementView>,
    /// Endorsements this wallet issued, with the proof if this wallet still has it.
    pub issued: Vec<(EndorsementView, Option<String>)>,
}

/// Loads a wallet's deeds and endorsements, and notes newly arrived deeds in its journal
/// (`journal`, encrypted with `seed`).
pub fn load_wallet_holdings(
    seed: &[u8; 32],
    journal: &std::path::Path,
    node: SocketAddr,
) -> io::Result<WalletHoldings> {
    let me = xcr_sdk::pocket_keypair(seed).address();
    let (deeds, endorsements) = list_deeds_and_endorsements(Some(me), node)?;
    let deeds: Vec<DeedView> = deeds.into_iter().filter(|d| d.holder == me).collect();
    let held: Vec<Hash32> = deeds.iter().map(|d| d.id).collect();
    xcr_sdk::journal_note_held(journal, seed, &held);
    let log = xcr_sdk::EncryptedActivityLog::load(journal, seed);
    let proof_for = |id: &Hash32| {
        let hex = id.to_hex();
        log.entries()
            .iter()
            .rev()
            .find(|e| e.kind == xcr_sdk::ENDORSEMENT_ISSUED && e.reference == hex)
            .map(|e| e.memo.clone())
    };
    let mut out = WalletHoldings {
        deeds,
        ..WalletHoldings::default()
    };
    for e in endorsements {
        if e.endorser == me {
            let proof = proof_for(&e.id);
            if e.subject == me {
                out.about_me.push(e.clone());
            }
            out.issued.push((e, proof));
        } else if e.subject == me {
            out.about_me.push(e);
        }
    }
    Ok(out)
}

/// Writes an issued endorsement's proof to the wallet's journal, so the issuer can copy it
/// again later. The journal is encrypted with the wallet's key.
pub fn remember_issued_proof(seed: &[u8; 32], journal: &std::path::Path, proof: &EndorsementProof) {
    xcr_sdk::journal_record(
        journal,
        seed,
        xcr_sdk::ENDORSEMENT_ISSUED,
        &proof.endorsement_id,
        &proof.to_text(),
    );
}

/// A one-line description of a journal entry about a deed, for its history list.
pub fn describe_deed_event(e: &xcr_sdk::ActivityEntry) -> String {
    let what = match e.kind.as_str() {
        xcr_sdk::DEED_ISSUED => "You issued it",
        xcr_sdk::DEED_SENT => "You sent it",
        xcr_sdk::DEED_RECEIVED => "It came to you",
        _ => "Noted",
    };
    if e.memo.is_empty() {
        what.to_owned()
    } else {
        format!("{what}: {}", e.memo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_checked_like_the_node_does() {
        assert!(check_deed_fields("EXPO-2027", "Row A, Seat 12", "seat A12").is_ok());
        assert!(check_deed_fields("", "Row A", "x").is_err());
        assert!(check_deed_fields(&"C".repeat(25), "Row A", "x").is_err());
        assert!(check_deed_fields("EXPO", &"T".repeat(49), "x").is_err());
        assert!(check_deed_fields("EXPO", "Row A", "  ").is_err());
        assert!(check_endorsement_fields("AUDIT-PASS", "passed").is_ok());
        assert!(check_endorsement_fields(&"S".repeat(33), "passed").is_err());
        assert!(check_endorsement_fields("AUDIT", &"c".repeat(MAX_CLAIM_BYTES + 1)).is_err());
        assert!(parse_id(&"ab".repeat(32)).is_ok());
        assert!(parse_id("abc").is_err());
    }

    #[test]
    fn deed_content_and_endorsement_end_dates() {
        let d = DeedView {
            id: Hash32::ZERO,
            issuer: Address::default(),
            holder: Address::default(),
            collection: "C".into(),
            title: "T".into(),
            content_hash: deed_content_hash("seat A12"),
        };
        assert!(d.content_matches("seat A12"));
        assert!(!d.content_matches("seat A13"));
        let mut e = EndorsementView {
            id: Hash32::ZERO,
            endorser: Address::default(),
            subject: Address::default(),
            schema: "S".into(),
            claim_commitment: Hash32::ZERO,
            expiry_unix: 0,
            revoked: false,
        };
        assert!(e.in_force(u64::MAX - 1));
        e.expiry_unix = 10;
        assert!(e.in_force(9) && !e.in_force(10));
        e.expiry_unix = 0;
        e.revoked = true;
        assert!(!e.in_force(0));
    }
}
