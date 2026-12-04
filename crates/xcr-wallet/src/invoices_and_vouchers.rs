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

//! Payment request QR codes and bearer vouchers.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_crypto::{Scalar, domain_hash, seal_stealth_memo};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{BearerVoucher, EncryptedActivityLog, PaymentRequestUri};
use xcr_types::{Address, Amount, Transaction, TransactionKind};
use xcr_zk::BulletproofRange64;

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::stealth::{cli_publish_stealth_address, cli_stealth_address};
use crate::wallet_file::{cli_keys_seed, cli_sidecar_path, load_wallet_seed, save_wallet_seed};

/// Builds a scannable `xcr:` merchant/peer Payment Request URI and terminal QR code for `wallet_path`.
///
/// The wallet's stealth address is published to `node_addr` and the request names its short
/// code (`xcrsid1_`), giving a small QR code any phone reads instantly. If no node can be
/// reached, the request carries the full address instead (a much denser code).
pub fn cli_create_invoice_qr(
    wallet_path: &WalletFile,
    amount: Amount,
    invoice: &str,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, String)> {
    let target = match cli_publish_stealth_address(wallet_path, node_addr) {
        Ok(short_code) => short_code,
        Err(_) => cli_stealth_address(wallet_path)?.1,
    };
    let req = PaymentRequestUri::new(target)
        .with_amount(amount)
        .with_invoice(invoice)
        .with_memo(memo);
    let uri = req.to_uri();
    let qr = req
        .to_qr_code()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok((uri, qr.to_terminal_unicode()))
}

/// Locks `amount` from `wallet_path` into a shareable `xcr://claim#<64-hex>` Bearer Cash Voucher
/// and returns `(voucher_uri, terminal_qr_string, FastPayReceipt)`.
pub fn cli_create_bearer_voucher(
    wallet_path: &WalletFile,
    voucher_entropy: [u8; 32],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, String, NodeRpcResponse)> {
    let master = load_wallet_seed(wallet_path)?;
    // A voucher pays whoever holds its link.
    crate::co_pilot::gate(&master, &crate::co_pilot::ShieldTo::nobody(), amount)?;
    let mut kp = xcr_sdk::pocket_keypair(&master);
    let from = kp.address();

    let NodeRpcResponse::PocketInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket is not registered on target node",
        ));
    };

    let voucher_secret = domain_hash(
        "XCR.CLI.VOUCHER_SK.V1",
        &[&master, &nonce.to_le_bytes(), &voucher_entropy],
    )
    .0;
    let memo_opt = if memo.trim().is_empty() {
        None
    } else {
        Some(memo.trim().to_owned())
    };
    let voucher = BearerVoucher::new(voucher_secret, Some(amount), memo_opt);
    let (stealth_out, _kdf, _, _) = voucher.derive_claim_material();
    // Not from `kdf`: the claim publishes it (XCR-07).
    let memo_key = voucher.claim_memo_key();

    let gamma = Scalar::hash_from_parts(
        "XCR.CLI.VOUCHER_GAMMA.V2",
        &[&memo_key, &nonce.to_le_bytes()],
    );
    let bp_seed = domain_hash("XCR.CLI.VOUCHER_BP.V2", &[&memo_key, &nonce.to_le_bytes()]).0;
    let (v_commit, bp_proof) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Bulletproof prove failed"))?;
    let bp_bytes = bp_proof.to_bytes();

    let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount,
        fee,
        nonce,
        commitment: commitment_hash,
        innocence_nullifier: None,
    };
    let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&crate::cli_chain(), &mut kp, &kind);

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction {
                id: tx_id,
                kind,
                signature_bytes: sig_bytes,
            },
            value_commitment: v_commit.to_bytes(),
            bulletproof_672: bp_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let uri = voucher.to_uri();
    if matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. }) {
        let encrypted_memo = seal_stealth_memo(&memo_key, memo);
        let _ = rpc_call(
            node_addr,
            &NodeRpcRequest::AnnounceStealthOutputV2 {
                one_time_address: stealth_out.one_time_address,
                ephemeral_pub: stealth_out.ephemeral_pub,
                view_tag: stealth_out.view_tag,
                encrypted_memo,
                kem_ciphertext: stealth_out.kem_ciphertext.clone(),
            },
            Duration::from_millis(2_500),
        );
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wallet_path, "history"),
            &master,
            "voucher_out",
            amount,
            &uri,
            memo,
        );
    }
    let qr_str = xcr_sdk::qr::QrCode::encode_str(&voucher.to_uri())
        .map(|q| q.to_terminal_unicode())
        .unwrap_or_default();
    Ok((uri, qr_str, resp))
}

/// Redeems a shareable `xcr://claim#<64-hex>` Bearer Cash Voucher into `wallet_path` (auto-creating
/// `wallet_path` if the recipient doesn't even have a wallet yet!).
pub fn cli_claim_bearer_voucher(
    wallet_path: &WalletFile,
    voucher_uri: &str,
    fallback_new_wallet_seed: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Address, Option<String>, NodeRpcResponse)> {
    let voucher = BearerVoucher::parse(voucher_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcr://claim#<64-hex>` voucher URI",
        )
    })?;
    let master = if wallet_path.exists() {
        load_wallet_seed(wallet_path)?
    } else {
        save_wallet_seed(wallet_path, &fallback_new_wallet_seed)?;
        cli_keys_seed(&fallback_new_wallet_seed)
    };
    let pocket_kp = xcr_sdk::pocket_keypair(&master);
    let pocket_addr = pocket_kp.address();

    let (one_time_address, spend_pub, kdf, claim_signature) =
        voucher.sign_claim_for(&crate::cli_chain(), &pocket_addr);
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimStealthUtxo {
            one_time_address,
            claimant_pocket: pocket_addr,
            claimant_pubkey: pocket_kp.public_key(),
            spend_pub,
            kdf,
            claim_signature,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if let NodeRpcResponse::StealthClaimReceipt {
        accepted: true,
        claimed_amount,
        ..
    } = &resp
    {
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wallet_path, "history"),
            &master,
            "voucher_in",
            *claimed_amount,
            one_time_address.short_hex(),
            voucher.memo.as_deref().unwrap_or(""),
        );
    }
    Ok((pocket_addr, voucher.memo, resp))
}
