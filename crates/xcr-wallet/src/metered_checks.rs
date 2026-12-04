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

//! Metered cheques (`xcr_sdk::metered_checks`): writing one, signing its readings, cashing it
//! and cancelling it.
//!
//! The wallet that writes a metered cheque makes a fresh **meter key** for it and keeps the
//! key's secret in its own encrypted file beside the wallet (`<wallet>.meters`, with the
//! network in the name off Mainnet). While the service runs, the same wallet signs readings
//! with that key: each is the running total owed so far. The file also remembers the last
//! total signed for each cheque, so the wallet never signs a lower one.
//!
//! What to tell the people using it. Nothing is locked for a cheque, so it can bounce if the
//! Pocket is empty when the payee cashes it, or be cancelled first; the payee decides how much
//! service to give against that. The payer's device has to be there to sign readings: if it
//! stops, the payee can cash the last total it holds and no more. Signing readings needs no
//! network. A cheque is cashed once, at the end.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_crypto::{os_random_16, os_random_32};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::hex::{hex_decode_array, hex_encode};
use xcr_sdk::history::EncryptedActivityLog;
use xcr_sdk::metered_checks::{
    MeterReading, MeteredCheck, meter_keypair, sign_metered_cancel, sign_metered_cash,
};
use xcr_types::{Address, Amount, Hash32};

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::transfers::cli_resolve_pocket_address;
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed};

const KIND_WRITTEN: &str = "metered_check";
const KIND_READING: &str = "meter_reading";

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// A metered cheque this wallet wrote, with the secret of its meter key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrittenMeteredCheck {
    pub check_id: Hash32,
    pub payee: Address,
    pub max_amount: Amount,
    pub expiry_unix: u64,
    pub salt: [u8; 16],
    pub meter_secret: [u8; 32],
    /// The highest running total this wallet has signed for the cheque.
    pub last_reading: Option<Amount>,
}

impl WrittenMeteredCheck {
    /// Signs the cheque again from what the book holds. The id it gets is compared with the
    /// one stored, so a damaged entry is refused and never signed for.
    pub fn rebuild(&self, seed: &[u8; 32]) -> io::Result<MeteredCheck> {
        let check = MeteredCheck::issue(
            &crate::cli_chain(),
            seed,
            self.payee,
            self.max_amount,
            self.expiry_unix,
            meter_keypair(&self.meter_secret).public_key(),
            self.salt,
        )
        .map_err(|e| invalid(e.to_string()))?;
        if check.check_id != self.check_id {
            return Err(invalid(
                "this wallet's record of that metered cheque is damaged",
            ));
        }
        Ok(check)
    }
}

/// The file in which a wallet keeps its meter keys and the readings it signed.
pub fn meter_book_path(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, "meters")
}

/// The metered cheques a wallet wrote, read from its encrypted file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeterBook {
    pub written: Vec<WrittenMeteredCheck>,
}

impl MeterBook {
    pub fn load(path: &Path, seed: &[u8; 32]) -> Self {
        let mut book = Self::default();
        for e in EncryptedActivityLog::load(path, seed).entries() {
            match e.kind.as_str() {
                KIND_WRITTEN => {
                    let mut it = e.reference.split(':');
                    let (Some(id), Some(payee), Some(expiry), Some(salt), Some(secret)) =
                        (it.next(), it.next(), it.next(), it.next(), it.next())
                    else {
                        continue;
                    };
                    let (Some(id), Some(payee), Ok(expiry_unix), Some(salt), Some(meter_secret)) = (
                        hex_decode_array::<32>(id),
                        hex_decode_array::<32>(payee),
                        expiry.parse::<u64>(),
                        hex_decode_array::<16>(salt),
                        hex_decode_array::<32>(secret),
                    ) else {
                        continue;
                    };
                    book.written.push(WrittenMeteredCheck {
                        check_id: Hash32::from_bytes(id),
                        payee: Address::from_bytes(payee),
                        max_amount: e.amount,
                        expiry_unix,
                        salt,
                        meter_secret,
                        last_reading: None,
                    });
                }
                KIND_READING => {
                    let Some(id) = hex_decode_array::<32>(&e.reference).map(Hash32::from_bytes)
                    else {
                        continue;
                    };
                    if let Some(written) = book.written.iter_mut().find(|w| w.check_id == id) {
                        written.last_reading = written.last_reading.max(Some(e.amount));
                    }
                }
                _ => {}
            }
        }
        book
    }

    /// The cheque `reference` names: its `xcrmeter1_` text or its 64-hex id.
    pub fn find(&self, reference: &str) -> Option<&WrittenMeteredCheck> {
        let id = metered_check_id_of(reference)?;
        self.written.iter().find(|w| w.check_id == id)
    }
}

/// The id of the cheque `reference` names: its `xcrmeter1_` text or its 64-hex id.
pub fn metered_check_id_of(reference: &str) -> Option<Hash32> {
    let text = reference.trim();
    if text.starts_with(MeteredCheck::PREFIX) {
        return MeteredCheck::from_uri(&crate::cli_chain(), text).map(|c| c.check_id);
    }
    hex_decode_array::<32>(text).map(Hash32::from_bytes)
}

/// Adds one entry to the book and waits for it to be written. Unlike the activity history,
/// a failure here is an error: a meter key that was not saved cannot sign readings later.
fn append(
    path: &Path,
    seed: &[u8; 32],
    kind: &str,
    amount: Amount,
    reference: String,
) -> io::Result<()> {
    let mut log = EncryptedActivityLog::load(path, seed);
    let nonce = u64::from_le_bytes(
        os_random_32()[..8]
            .try_into()
            .expect("eight of thirty-two bytes"),
    );
    log.record_now(kind, amount, reference, "");
    log.save(path, seed, nonce)
}

/// Writes a metered cheque to `payee_str` for up to `max_amount`, good until `expiry_unix`.
/// Makes the cheque's meter key and saves it in the wallet's meter book before returning the
/// cheque's id and its `xcrmeter1_` text. Nothing is sent to the network and nothing is locked.
pub fn cli_metered_check_issue(
    wallet_path: &WalletFile,
    payee_str: &str,
    max_amount: Amount,
    expiry_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<(Hash32, String)> {
    let seed = load_wallet_seed(wallet_path)?;
    let payee = cli_resolve_pocket_address(payee_str, node_addr)?;
    crate::co_pilot::gate(
        &seed,
        &crate::co_pilot::ShieldTo::both(payee_str, payee),
        max_amount,
    )?;
    let meter_secret = os_random_32();
    let salt = os_random_16();
    let check = MeteredCheck::issue(
        &crate::cli_chain(),
        &seed,
        payee,
        max_amount,
        expiry_unix,
        meter_keypair(&meter_secret).public_key(),
        salt,
    )
    .map_err(|e| invalid(e.to_string()))?;
    let reference = format!(
        "{}:{}:{}:{}:{}",
        check.check_id.to_hex(),
        hex_encode(payee.as_bytes()),
        expiry_unix,
        hex_encode(&salt),
        hex_encode(&meter_secret),
    );
    append(
        &meter_book_path(wallet_path),
        &seed,
        KIND_WRITTEN,
        max_amount,
        reference,
    )?;
    Ok((check.check_id, check.to_uri()))
}

/// The cheque `reference` names in this wallet's meter book, signed again in full.
fn written_check(
    wallet_path: &Path,
    seed: &[u8; 32],
    reference: &str,
) -> io::Result<(WrittenMeteredCheck, MeteredCheck)> {
    let book = MeterBook::load(&meter_book_path(wallet_path), seed);
    let written = book.find(reference).cloned().ok_or_else(|| {
        invalid(
            "this wallet did not write that metered cheque (give its xcrmeter1_ text or its id \
             with --check, and use the wallet and the device that wrote it)",
        )
    })?;
    let check = written.rebuild(seed)?;
    Ok((written, check))
}

/// Signs the next reading for a cheque this wallet wrote: `total` is everything owed so far.
/// A total below the last one signed is refused, and so is one above the cheque's ceiling.
/// Needs no network. Returns the reading and the total signed before it, if any.
pub fn cli_metered_check_reading(
    wallet_path: &WalletFile,
    check_reference: &str,
    total: Amount,
) -> io::Result<(MeterReading, Option<Amount>)> {
    let seed = load_wallet_seed(wallet_path)?;
    let (written, check) = written_check(wallet_path, &seed, check_reference)?;
    let reading = MeterReading::sign(
        &crate::cli_chain(),
        &written.meter_secret,
        &check,
        total,
        written.last_reading,
    )
    .map_err(|e| invalid(e.to_string()))?;
    // The total is on record before the reading leaves the wallet.
    if written.last_reading != Some(total) {
        append(
            &meter_book_path(wallet_path),
            &seed,
            KIND_READING,
            total,
            check.check_id.to_hex(),
        )?;
    }
    Ok((reading, written.last_reading))
}

/// Cashes a metered cheque as its payee, against the reading given (the latest one the payee
/// holds). `amount` is what to take; without it the payee takes the reading's whole total.
pub fn cli_metered_check_cash(
    payee_wallet: &WalletFile,
    check_uri: &str,
    reading_uri: &str,
    amount: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(payee_wallet)?;
    let check = MeteredCheck::from_uri(&crate::cli_chain(), check_uri)
        .ok_or_else(|| invalid("that is not a valid xcrmeter1_ metered cheque"))?;
    let reading = MeterReading::from_uri(reading_uri)
        .ok_or_else(|| invalid("that is not a valid xcrreading1_ meter reading"))?;
    let amount = amount.unwrap_or(reading.cumulative_amount);
    let (actor_pubkey, actor_sig) =
        sign_metered_cash(&crate::cli_chain(), &seed, &check, &reading, amount)
            .map_err(|e| invalid(e.to_string()))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::CashOrCancelMeteredCheck {
            is_cancel: false,
            check_bytes: check.to_bytes(),
            check_id: check.check_id,
            actor_pubkey,
            actual_amount: amount,
            reading_amount: reading.cumulative_amount,
            reading_sig: reading.meter_sig,
            actor_sig,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Cancels a metered cheque as its drawer. `check_reference` is the cheque's `xcrmeter1_` text,
/// or the id of a cheque in this wallet's meter book.
pub fn cli_metered_check_cancel(
    drawer_wallet: &WalletFile,
    check_reference: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(drawer_wallet)?;
    let check = match MeteredCheck::from_uri(&crate::cli_chain(), check_reference) {
        Some(check) => check,
        None => written_check(drawer_wallet, &seed, check_reference)?.1,
    };
    let (actor_pubkey, actor_sig) =
        sign_metered_cancel(&crate::cli_chain(), &seed, &check.check_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::CashOrCancelMeteredCheck {
            is_cancel: true,
            check_bytes: check.to_bytes(),
            check_id: check.check_id,
            actor_pubkey,
            actual_amount: Amount::ZERO,
            reading_amount: Amount::ZERO,
            reading_sig: Vec::new(),
            actor_sig,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xcr(credits: u64) -> Amount {
        Amount::from_credits(credits).unwrap()
    }

    #[test]
    fn the_book_keeps_meter_keys_and_the_last_reading_of_each_cheque() {
        let dir = std::env::temp_dir().join(format!("xcr_meter_book_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("alice.meters");
        let seed = [0x42; 32];
        let payee = xcr_sdk::pocket_keypair(&[0x43; 32]).address();
        assert_eq!(MeterBook::load(&path, &seed), MeterBook::default());

        let mut cheques = Vec::new();
        for n in 1..=2u8 {
            let (secret, salt) = ([n; 32], [n; 16]);
            let check = MeteredCheck::issue(
                &crate::cli_chain(),
                &seed,
                payee,
                xcr(300),
                1_900_000_000,
                meter_keypair(&secret).public_key(),
                salt,
            )
            .unwrap();
            let reference = format!(
                "{}:{}:{}:{}:{}",
                check.check_id.to_hex(),
                hex_encode(payee.as_bytes()),
                check.expiry_unix,
                hex_encode(&salt),
                hex_encode(&secret),
            );
            append(&path, &seed, KIND_WRITTEN, xcr(300), reference).unwrap();
            cheques.push(check);
        }
        for (cheque, total) in [(0, 12), (1, 5), (0, 40), (0, 31)] {
            let id = cheques[cheque].check_id.to_hex();
            append(&path, &seed, KIND_READING, xcr(total), id).unwrap();
        }

        let book = MeterBook::load(&path, &seed);
        assert_eq!(book.written.len(), 2);
        // The highest total counts, whatever order the entries are in.
        assert_eq!(book.written[0].last_reading, Some(xcr(40)));
        assert_eq!(book.written[1].last_reading, Some(xcr(5)));
        // A cheque is found by its text or by its id, and signs again to the same id.
        let by_uri = book.find(&cheques[0].to_uri()).unwrap();
        let by_id = book.find(&cheques[0].check_id.to_hex()).unwrap();
        assert_eq!(by_uri, by_id);
        let rebuilt = by_id.rebuild(&seed).unwrap();
        assert_eq!(rebuilt.check_id, cheques[0].check_id);
        assert_eq!(rebuilt.verify(&crate::cli_chain()), Ok(()));
        // The stored secret signs readings the cheque accepts.
        let reading = MeterReading::sign(
            &crate::cli_chain(),
            &by_id.meter_secret,
            &rebuilt,
            xcr(41),
            by_id.last_reading,
        )
        .unwrap();
        assert_eq!(reading.verify_for(&crate::cli_chain(), &cheques[0]), Ok(()));
        assert!(
            MeterReading::sign(
                &crate::cli_chain(),
                &by_id.meter_secret,
                &rebuilt,
                xcr(39),
                by_id.last_reading
            )
            .is_err()
        );
        assert!(book.find("xcrmeter1_00").is_none());
        // Another wallet's seed opens nothing, and cannot rebuild the cheque.
        assert_eq!(MeterBook::load(&path, &[0x44; 32]), MeterBook::default());
        assert!(by_id.rebuild(&[0x44; 32]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
