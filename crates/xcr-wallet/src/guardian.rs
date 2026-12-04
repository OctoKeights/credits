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

//! Wallet-side logic for the vault guardian key, shared by Credits Desktop and Credits Mobile
//! (`docs/QUANTUM_READINESS.md` item 12).
//!
//! The guardian key signs vault recovery authorizations with one-time (WOTS+) keys, so each
//! device keeps a durable counter of the ones it used. A wallet restored from its 24 words has
//! no counter and so can't sign with a key made elsewhere. Here it registers a **fresh** key
//! instead, signed by the account key ([`GuardianAction::RegisterFresh`]).
//!
//! Files, per account and network, under the app's data folder:
//! `guardian/<account>-<network>/gen-<n>/guardian-key.txt` (no secret: the key is rebuilt from
//! the seed) and `guardian/<account>-<network>/leaves/` (the one-time key counters).

use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_crypto::Signature;
use xcr_net::{GuardianRegistrationWire, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::FileLeafStore;
use xcr_sdk::guardian_keys::{DeviceGuardianKey, GuardianRecord, sign_guardian_registration};
use xcr_types::Address;

use crate::payments::PaymentsCtx;

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// One action from the apps' guardian card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardianAction {
    /// Ask the network for the account's guardian key and check this device's.
    Refresh,
    /// Make a fresh guardian key on this device and register it, signed by the account key.
    RegisterFresh,
}

impl GuardianAction {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh => None,
            Self::RegisterFresh => Some("Registering a fresh guardian key…"),
        }
    }

    pub fn is_background(&self) -> bool {
        matches!(self, Self::Refresh)
    }
}

/// Where the guardian key stands, from this device's point of view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GuardianStatus {
    /// Not asked the network yet.
    #[default]
    Unknown,
    /// The account has no guardian key on the network.
    NoneRegistered,
    /// This device holds the key in force and can sign with it.
    Ready {
        generation: u32,
        signatures_left: u32,
    },
    /// This device's key is registered and takes over at `active_from_unix`.
    WaitingForThisDevice {
        generation: u32,
        active_from_unix: u64,
    },
    /// A key this device didn't make is registered and takes over at `active_from_unix`. If
    /// the owner didn't do this on another device, someone else has the 24 words.
    WaitingFromElsewhere {
        generation: u32,
        active_from_unix: u64,
    },
    /// The key in force was made on another device (or before this wallet was restored), so
    /// this device can't sign with it. Register a fresh one.
    NotOnThisDevice { generation: u32 },
    /// This device's key has used all its one-time signatures. Register a fresh one.
    UsedUp { generation: u32 },
}

impl GuardianStatus {
    /// True when the app should offer to register a fresh key.
    pub fn can_register(&self) -> bool {
        !matches!(
            self,
            Self::Unknown | Self::Ready { .. } | Self::WaitingForThisDevice { .. }
        )
    }
}

/// What the guardian card shows. Plain data, cloned into each UI snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardianView {
    pub status: GuardianStatus,
    /// The network's record, when it has one.
    pub record: Option<GuardianRecord>,
}

/// Runs `action`, updating `view`. Talks to the node, so call it off the UI thread.
pub fn run(
    action: GuardianAction,
    ctx: &PaymentsCtx<'_>,
    view: &mut GuardianView,
) -> Result<String, String> {
    let seed = ctx
        .seed
        .ok_or_else(|| String::from("Unlock your wallet first."))?;
    let owner = xcr_sdk::pocket_keypair(&seed).address();
    match action {
        GuardianAction::Refresh => {
            let record = fetch_record(ctx.node, &owner)?;
            *view = describe(ctx, &owner, record);
            Ok(String::new())
        }
        GuardianAction::RegisterFresh => {
            let msg = register_fresh(ctx, &seed, &owner)?;
            if let Ok(record) = fetch_record(ctx.node, &owner) {
                *view = describe(ctx, &owner, record);
            }
            Ok(msg)
        }
    }
}

fn account_dir(ctx: &PaymentsCtx<'_>, owner: &Address) -> PathBuf {
    ctx.dir
        .join("guardian")
        .join(format!("{}-{}", owner.short_hex(), ctx.network))
}

fn leaves_dir(ctx: &PaymentsCtx<'_>, owner: &Address) -> PathBuf {
    account_dir(ctx, owner).join("leaves")
}

fn generation_dir(ctx: &PaymentsCtx<'_>, owner: &Address, generation: u32) -> PathBuf {
    account_dir(ctx, owner).join(format!("gen-{generation}"))
}

/// Every guardian key this device made for `owner`, any generation.
pub fn device_keys(ctx: &PaymentsCtx<'_>, owner: &Address) -> Vec<DeviceGuardianKey> {
    let Ok(entries) = fs::read_dir(account_dir(ctx, owner)) else {
        return Vec::new();
    };
    let mut keys: Vec<DeviceGuardianKey> = entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("gen-"))
        .filter_map(|e| DeviceGuardianKey::load(&e.path()).ok().flatten())
        .collect();
    keys.sort_by_key(|k| k.generation);
    keys
}

fn net_err(e: &io::Error) -> String {
    format!("Couldn't reach the network ({e}). Try again.")
}

/// The account's guardian record on the network (`None`: it has none).
pub fn fetch_record(
    node: std::net::SocketAddr,
    owner: &Address,
) -> Result<Option<GuardianRecord>, String> {
    match rpc_call(
        node,
        &NodeRpcRequest::GetGuardianKey { owner: *owner },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::GuardianKeyRecord(g)) => Ok(g.registered.then_some(GuardianRecord {
            generation: g.generation,
            root: g.root,
            active_from_unix: g.active_from_unix,
            previous_root: g.previous_root,
        })),
        Ok(NodeRpcResponse::Error(m)) => Err(format!(
            "This network doesn't know guardian keys yet ({m})."
        )),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

fn signatures_left(ctx: &PaymentsCtx<'_>, owner: &Address, key: &DeviceGuardianKey) -> Option<u32> {
    FileLeafStore::open(leaves_dir(ctx, owner))
        .ok()?
        .remaining_signatures(&key.root)
        .ok()
}

fn describe(
    ctx: &PaymentsCtx<'_>,
    owner: &Address,
    record: Option<GuardianRecord>,
) -> GuardianView {
    let Some(r) = record else {
        return GuardianView {
            status: GuardianStatus::NoneRegistered,
            record: None,
        };
    };
    let keys = device_keys(ctx, owner);
    let mine = |root| keys.iter().find(|k| k.root == root);
    let now = ctx.now_unix;
    let in_force = r.key_in_force(now);
    let status = if r.is_waiting(now) {
        if mine(r.root).is_some() {
            GuardianStatus::WaitingForThisDevice {
                generation: r.generation,
                active_from_unix: r.active_from_unix,
            }
        } else {
            GuardianStatus::WaitingFromElsewhere {
                generation: r.generation,
                active_from_unix: r.active_from_unix,
            }
        }
    } else {
        match in_force.and_then(mine) {
            Some(k) => match signatures_left(ctx, owner, k) {
                Some(0) => GuardianStatus::UsedUp {
                    generation: r.generation,
                },
                Some(left) => GuardianStatus::Ready {
                    generation: r.generation,
                    signatures_left: left,
                },
                None => GuardianStatus::NotOnThisDevice {
                    generation: r.generation,
                },
            },
            None => GuardianStatus::NotOnThisDevice {
                generation: r.generation,
            },
        }
    };
    GuardianView {
        status,
        record: Some(r),
    }
}

fn register_fresh(
    ctx: &PaymentsCtx<'_>,
    seed: &[u8; 32],
    owner: &Address,
) -> Result<String, String> {
    let record = fetch_record(ctx.node, owner)?;
    let generation = GuardianRecord::next_generation(record.as_ref());
    let dir = generation_dir(ctx, owner, generation);
    let leaves = FileLeafStore::open(leaves_dir(ctx, owner)).map_err(|e| e.to_string())?;

    // A key this device already made for this generation but never got registered (the
    // network didn't answer, say) is sent again rather than replaced. It has never signed.
    // A key file a newer version wrote is never replaced: that version may have registered it.
    let existing = match DeviceGuardianKey::load(&dir) {
        Err(e) if xcr_sdk::key_file::is_newer_format_error(&e) => return Err(e.to_string()),
        loaded => loaded.ok().flatten(),
    }
    .filter(|k| k.generation == generation && leaves.next_unused_leaf(&k.root).ok() == Some(0));
    let key = match existing {
        Some(k) => k,
        None => {
            let k = DeviceGuardianKey::create(seed, owner, generation);
            // Durably remember the key and start its counter before the network hears of it,
            // so a key the network knows is never one this device has forgotten.
            k.save(&dir)
                .map_err(|e| format!("Couldn't save the guardian key: {e}"))?;
            leaves
                .register_new_key(&k.root)
                .map_err(|e| format!("Couldn't save the guardian key: {e}"))?;
            k
        }
    };

    let start = GuardianRecord::start_time_for(record.as_ref(), ctx.now_unix);
    let reg = sign_guardian_registration(&crate::cli_chain(), seed, generation, key.root, start);
    let req = NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
        tx_id: reg.tx_id,
        owner: reg.owner,
        owner_pubkey: reg.owner_pubkey,
        generation: reg.generation,
        new_root: reg.new_root,
        active_from_unix: reg.active_from_unix,
        sig: reg.sig,
    });
    match rpc_call(ctx.node, &req, RPC_TIMEOUT) {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => Ok(if record.is_none() {
            String::from("Guardian key registered. This device can sign vault recoveries again.")
        } else {
            format!(
                "Fresh guardian key registered. It takes over on {}; until then the old one stays in force.",
                xcr_sdk::format_utc_minute(start)
            )
        }),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(NodeRpcResponse::Error(m)) => Err(m),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(net_err(&e)),
    }
}

/// Signs a vault recovery or emergency cancel authorization with the guardian key in force,
/// returning `(guardian_public_key, wots_signature)`. Reserves one WOTS+ leaf durably first.
pub fn authorize_vault_recovery_with_pubkey(
    ctx: &PaymentsCtx<'_>,
    message: &[u8],
) -> Result<(xcr_crypto::PublicKey, Signature), String> {
    let seed = ctx
        .seed
        .ok_or_else(|| String::from("Unlock your wallet first."))?;
    let owner = xcr_sdk::pocket_keypair(&seed).address();
    let record = fetch_record(ctx.node, &owner)?
        .ok_or_else(|| String::from("This wallet has no guardian key on the network."))?;
    let root = record
        .key_in_force(ctx.now_unix)
        .ok_or_else(|| String::from("No guardian key is in force yet."))?;
    let key = device_keys(ctx, &owner)
        .into_iter()
        .find(|k| k.root == root)
        .ok_or_else(|| {
            String::from(
                "The guardian key in force was made on another device. Register a fresh one here.",
            )
        })?;
    let mut leaves = FileLeafStore::open(leaves_dir(ctx, &owner)).map_err(|e| e.to_string())?;
    let sig = key
        .authorize(&seed, &owner, message, &mut leaves)
        .map_err(|e| format!("The guardian key can't sign: {e:?}"))?;
    let pk = xcr_crypto::PublicKey {
        scheme: xcr_crypto::SignatureScheme::WotsPlusMerkle,
        merkle_root: key.root,
    };
    Ok((pk, sig))
}

/// Signs a vault recovery authorization with the guardian key in force, if this device holds
/// it. Uses one of the key's one-time signatures, reserved durably first.
pub fn authorize_vault_recovery(
    ctx: &PaymentsCtx<'_>,
    message: &[u8],
) -> Result<Signature, String> {
    authorize_vault_recovery_with_pubkey(ctx, message).map(|(_, sig)| sig)
}
