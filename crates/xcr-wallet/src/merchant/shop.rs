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

//! The shop's side: taking a receipt once its payment is final, and refunding one.

use super::*;

/// Whether a transaction is final, by id.
pub(super) fn is_final(tx_id: &Hash32, node: SocketAddr) -> Result<bool, String> {
    match rpc_call(
        node,
        &NodeRpcRequest::InspectQuery {
            query: tx_id.to_hex(),
        },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::InspectResult {
            kind: 2,
            target_hex,
            ..
        }) => Ok(target_hex == tx_id.to_hex()),
        Ok(_) => Ok(false),
        Err(e) => Err(net_err(&e)),
    }
}

/// Opens a receipt with this wallet's keys, checks the payment it describes, and saves it in
/// the book at `book_path`. A private payment must be to this wallet and final on the network;
/// a public transfer must be to this wallet's pocket (the shop matches it to the deposit).
pub fn accept_receipt(
    seed: &[u8; 32],
    code: &str,
    book_path: &Path,
    now_unix: u64,
    node: SocketAddr,
) -> Result<ReceiptRow, String> {
    let keys = xcr_sdk::stealth_keypair(seed);
    let receipt = PaymentReceipt::open(code, &keys).map_err(|e| e.to_string())?;
    let tx_id = receipt
        .check_paid_to(&crate::cli_chain(), &keys)
        .map_err(|e| e.to_string())?;
    let confirmed = match &receipt.payment {
        PaymentEvidence::Private { .. } => {
            // A just-sent payment may still be settling; give it a moment.
            let mut final_now = false;
            for attempt in 0..6 {
                if attempt > 0 {
                    std::thread::sleep(Duration::from_millis(500));
                }
                if is_final(&tx_id, node)? {
                    final_now = true;
                    break;
                }
            }
            if !final_now {
                return Err(String::from(
                    "The network doesn't show this payment as final yet. Try again in a minute.",
                ));
            }
            true
        }
        PaymentEvidence::Public { to, .. } => {
            if *to != xcr_sdk::pocket_keypair(seed).address() {
                return Err(String::from(
                    "The transfer this receipt describes wasn't to this wallet.",
                ));
            }
            false
        }
    };
    let mut book = ReceiptBook::load(book_path, seed);
    if let Some(existing) = book.find(&tx_id) {
        return Ok(existing.row());
    }
    let record = ReceiptRecord {
        receipt,
        received_unix: now_unix,
        confirmed,
        refunded: Amount::ZERO,
        refund_tx: None,
    };
    let row = record.row();
    book.records.push(record);
    book.save(book_path, seed)
        .map_err(|e| format!("Couldn't save the receipt: {e}"))?;
    Ok(row)
}

/// Refunds up to the paid amount to a receipt's one-time return address. Each receipt can be
/// refunded once: the return address is a single private output.
pub fn refund_receipt(
    seed: &[u8; 32],
    book_path: &Path,
    receipt_id: &Hash32,
    amount: Amount,
    _now_unix: u64,
    node: SocketAddr,
) -> Result<String, String> {
    let mut book = ReceiptBook::load(book_path, seed);
    let idx = book
        .records
        .iter()
        .position(|r| r.receipt.id(&crate::cli_chain()) == *receipt_id)
        .ok_or("That receipt isn't in this wallet's book.")?;
    let rec = &book.records[idx];
    let ra = rec
        .receipt
        .return_address
        .clone()
        .ok_or("The customer didn't include a return address, so this can't be refunded privately. Ask them for one.")?;
    if !rec.refunded.is_zero() {
        return Err(format!(
            "Already refunded {}. A return address takes one refund.",
            rec.refunded.format_display()
        ));
    }
    let paid = rec.receipt.payment.amount();
    if amount.is_zero() || amount > paid {
        return Err(format!(
            "Refund between 0 and the {} paid.",
            paid.format_display()
        ));
    }
    let evidence = submit_private(seed, &ra.output, ra.sealed_memo.clone(), amount, node)?;
    let rec = &mut book.records[idx];
    rec.refunded = amount;
    rec.refund_tx = Some(evidence.tx_id(&crate::cli_chain()));
    book.save(book_path, seed)
        .map_err(|e| format!("Refunded, but couldn't update the receipt book: {e}"))?;
    Ok(format!(
        "Refunded {} privately. The customer's wallet will find it.",
        amount.format_display()
    ))
}
