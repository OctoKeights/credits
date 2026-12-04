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

//! CredScript vaults, limited keys, tokens and group pledges.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_net::{AssetWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    CredScript, CredWitnessItem, LimitedKeyGrant, TokenIssue, encode_witness_stack,
    script_vault_spend_digest, sign_covered_fee, sign_group_pledge_create, sign_group_pledge_join,
    sign_limited_key_revoke, sign_script_vault_lock, sign_token_send,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::cold_signing::parse_watch_pubkey_hex;
use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_build_inheritance_script(
    owner_wallet: &WalletFile,
    heir_pubkey_hex66: &str,
    unlock_unix: u64,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(owner_wallet)?;
    let owner_pk = xcr_sdk::pocket_keypair(&seed).public_key();
    let heir_pk = parse_watch_pubkey_hex(heir_pubkey_hex66)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex heir pubkey"))?;
    let script = CredScript::inheritance_vault(owner_pk, heir_pk, unlock_unix);
    Ok((script.script_hash(), script.to_uri()))
}

pub fn cli_lock_script_vault(
    wallet_path: &WalletFile,
    script_uri: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let script = CredScript::from_uri(script_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrscript1_ URI"))?;
    // Whoever satisfies the script collects: the shield can't know who that is.
    crate::co_pilot::gate(&seed, &crate::co_pilot::ShieldTo::nobody(), amount)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (depositor, depositor_pubkey, vault_id, sig65) = sign_script_vault_lock(
        &crate::cli_chain(),
        &seed,
        &script.script_hash(),
        amount,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash: script.script_hash(),
            amount,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_spend_inheritance_vault(
    signer_wallet: &WalletFile,
    vault_hex: &str,
    script_uri: &str,
    recipient_str: &str,
    amount: Amount,
    is_heir: bool,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(signer_wallet)?;
    let vault_id = Hash32::from_bytes(decode_hex32_cli(vault_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "vault-id must be 64 hex chars")
    })?);
    let script = CredScript::from_uri(script_uri)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid xcrscript1_ URI"))?;
    let dest = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let payouts = vec![(dest, amount)];
    let digest = script_vault_spend_digest(&crate::cli_chain(), &vault_id, &payouts);
    let mut kp = xcr_sdk::pocket_keypair(&seed);
    let sig65 = xcr_sdk::sign_self_contained(&mut kp, digest.as_bytes());
    let witness = if is_heir {
        vec![
            CredWitnessItem::Signature65(vec![0u8; 65]),
            CredWitnessItem::Signature65(sig65),
        ]
    } else {
        vec![
            CredWitnessItem::Signature65(sig65),
            CredWitnessItem::Signature65(vec![0u8; 65]),
        ]
    };
    rpc_call(
        node_addr,
        &NodeRpcRequest::SpendScriptVault {
            vault_id,
            script_bytes: script.to_bytes(),
            witness_bytes: encode_witness_stack(&witness),
            payouts,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_issue_limited_key(
    wallet_path: &WalletFile,
    max_spend: Amount,
    allowed_recipient_opt: Option<&str>,
    expiry_unix: u64,
    entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let allowed = match allowed_recipient_opt {
        Some(s) if !s.trim().is_empty() && s != "merchant-default" => {
            Some(cli_resolve_pocket_address(s, node_addr)?)
        }
        _ => None,
    };
    // A limited key lets its holder spend up to the cap: the shield judges it as a payment
    // of the cap to the one recipient it allows, or to nobody in particular.
    let shield_to = allowed.map_or_else(
        crate::co_pilot::ShieldTo::nobody,
        crate::co_pilot::ShieldTo::address,
    );
    crate::co_pilot::gate(&seed, &shield_to, max_spend)?;
    let grant = LimitedKeyGrant::issue(
        &crate::cli_chain(),
        &seed,
        max_spend,
        allowed,
        expiry_unix,
        entropy,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok((grant.session_id, grant.to_uri()))
}

pub fn cli_session_spend(
    session_uri: &str,
    recipient_str: &str,
    amount: Amount,
    sponsor_wallet: Option<&WalletFile>,
    spend_salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let grant = LimitedKeyGrant::from_uri(&crate::cli_chain(), session_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid xcrlimitkey1_ limited key URI",
        )
    })?;
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let (spend_id, actor_sig65) = grant
        .sign_session_spend(&crate::cli_chain(), recipient, amount, spend_salt)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let sponsor = if let Some(sp_path) = sponsor_wallet {
        let sp_seed = load_wallet_seed(sp_path)?;
        Some(sign_covered_fee(
            &crate::cli_chain(),
            &sp_seed,
            &spend_id,
            fee,
        ))
    } else {
        None
    };
    rpc_call(
        node_addr,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: grant.public_grant().to_bytes(),
            session_id: grant.session_id,
            spend_id,
            recipient,
            amount,
            fee,
            spend_salt,
            actor_pubkey: grant.session_pubkey,
            actor_sig65,
            sponsor,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_session_revoke(
    owner_wallet: &WalletFile,
    session_uri: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(owner_wallet)?;
    let grant = LimitedKeyGrant::from_uri(&crate::cli_chain(), session_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid xcrlimitkey1_ limited key URI",
        )
    })?;
    let (_, actor_pubkey, actor_sig65) =
        sign_limited_key_revoke(&crate::cli_chain(), &seed, &grant.session_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: true,
            grant_bytes: grant.public_grant().to_bytes(),
            session_id: grant.session_id,
            spend_id: Hash32::ZERO,
            recipient: Address::default(),
            amount: Amount::ZERO,
            fee: Amount::ZERO,
            spend_salt: [0u8; 16],
            actor_pubkey,
            actor_sig65,
            sponsor: None,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_issue_token(
    wallet_path: &WalletFile,
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_issue_token_with_seed(&seed, ticker, total_supply, salt, node_addr)
}

pub fn cli_issue_token_with_seed(
    seed: &[u8; 32],
    ticker: &str,
    total_supply: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mint = TokenIssue::sign_new(
        &crate::cli_chain(),
        seed,
        ticker,
        total_supply,
        0,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::IssueToken {
            asset_id: mint.asset_id,
            issuer: mint.issuer,
            issuer_pubkey: mint.issuer_pubkey,
            ticker: mint.ticker,
            total_supply: mint.total_supply,
            decimals: mint.decimals,
            fee: mint.fee,
            salt: mint.salt,
            sig65: mint.sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_send_token(
    wallet_path: &WalletFile,
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_send_token_with_seed(&seed, asset_hex, recipient_str, units, salt, node_addr)
}

pub fn cli_send_token_with_seed(
    seed: &[u8; 32],
    asset_hex: &str,
    recipient_str: &str,
    units: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let recipient = cli_resolve_pocket_address(recipient_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (sender, sender_pubkey, xfer_id, sig65) = sign_token_send(
        &crate::cli_chain(),
        seed,
        &asset_id,
        &recipient,
        units,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::SendToken {
            xfer_id,
            asset_id,
            sender,
            sender_pubkey,
            recipient,
            units,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_list_tokens(
    wallet_opt: Option<&WalletFile>,
    node_addr: SocketAddr,
) -> io::Result<Vec<AssetWireRecord>> {
    let owner = wallet_opt.and_then(|p| {
        load_wallet_seed(p)
            .ok()
            .map(|s| xcr_sdk::pocket_keypair(&s).address())
    });
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetTokenBalances { owner },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::AssetPortfolio { assets } => Ok(assets),
        other => Err(io::Error::other(format!(
            "unexpected Asset reply: {other:?}"
        ))),
    }
}

pub fn cli_create_group_pledge(
    wallet_path: &WalletFile,
    beneficiary_str: &str,
    title: &str,
    goal_amount: Amount,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let beneficiary = cli_resolve_pocket_address(beneficiary_str, node_addr)?;
    let (creator, creator_pubkey, group_pledge_id, sig65) = sign_group_pledge_create(
        &crate::cli_chain(),
        &seed,
        &beneficiary,
        title,
        goal_amount,
        deadline_unix,
        Amount::from_bits(MIN_BASE_FEE_BITS),
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CreateGroupPledge {
            group_pledge_id,
            creator,
            creator_pubkey,
            beneficiary,
            title: title.trim().to_owned(),
            goal_amount,
            deadline_unix,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_join_group_pledge(
    wallet_path: &WalletFile,
    group_pledge_hex: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let group_pledge_id =
        Hash32::from_bytes(decode_hex32_cli(group_pledge_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "group_pledge-id must be 64 hex chars",
            )
        })?);
    crate::co_pilot::gate(&seed, &crate::co_pilot::ShieldTo::nobody(), amount)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (backer, backer_pubkey, pledge_id, sig65) = sign_group_pledge_join(
        &crate::cli_chain(),
        &seed,
        &group_pledge_id,
        amount,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::JoinGroupPledge {
            pledge_id,
            group_pledge_id,
            backer,
            backer_pubkey,
            amount,
            fee,
            salt,
            sig65,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_finalize_group_pledge(
    group_pledge_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let group_pledge_id =
        Hash32::from_bytes(decode_hex32_cli(group_pledge_hex).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "group_pledge-id must be 64 hex chars",
            )
        })?);
    rpc_call(
        node_addr,
        &NodeRpcRequest::FinalizeGroupPledge { group_pledge_id },
        DEFAULT_RPC_TIMEOUT,
    )
}
