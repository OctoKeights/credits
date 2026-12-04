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

//! The contract records a client or peer hands a node as bytes (checks, limited-key grants,
//! CredScripts and their witnesses, swap offers, bundles, metered checks and readings,
//! offline payments, trade-key bands, co-pilot changes) and the text codes a wallet reads,
//! fed hostile input: random bytes, cut short, changed, and with every 2 and 4-byte field set
//! to all ones. Each decoder returns `None` or a value; none panics.

use std::panic::{AssertUnwindSafe, catch_unwind};

use xcr_contracts::cancel_copilot::{CopilotChange, parse_copilot_key_code};
use xcr_contracts::checks::DigitalCheck;
use xcr_contracts::credscript::{
    CredOp, CredScript, CredWitnessItem, decode_witness_stack, encode_witness_stack,
};
use xcr_contracts::deeds_and_endorsements::EndorsementProof;
use xcr_contracts::held_payments_and_drops::decode_drop_uri;
use xcr_contracts::htlc_offers::AtomicSwapOffer;
use xcr_contracts::lanes_and_bundles::{BundleOp, decode_bundle_ops, encode_bundle_ops};
use xcr_contracts::limited_keys::LimitedKeyGrant;
use xcr_contracts::metered_checks::{MeterReading, MeteredCheck};
use xcr_contracts::offline_allowance::{OfflineAllowanceTerms, OfflinePayment};
use xcr_contracts::restricted_keys::TradeKeyBand;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_types::{Address, Amount, Hash32};

/// Any network will do: decoding must never panic, whatever network it is checked against.
const CHAIN: xcr_types::ChainDomain =
    xcr_types::ChainDomain::new("xcr-hostile-input-test", xcr_types::Hash32([0x48; 32]));

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn hostile(rng: &mut XorShift, valid: &[u8]) -> Vec<Vec<u8>> {
    let len = valid.len();
    let mut out = Vec::new();
    for _ in 0..3_000 {
        let mut m = valid.to_vec();
        match rng.below(6) {
            0 => m.truncate(rng.below(len + 1)),
            1 => {
                for _ in 0..=rng.below(4) {
                    let i = rng.below(len);
                    if let Some(b) = m.get_mut(i) {
                        *b = rng.next() as u8;
                    }
                }
            }
            2 if len >= 4 => {
                let i = rng.below(len - 3);
                m[i..i + 4].fill(0xff);
            }
            3 if len > 0 => {
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(32));
                m.drain(i..i + n);
            }
            4 => {
                let i = rng.below(len + 1);
                let n = 1 + rng.below(32);
                let extra = rng.bytes(n);
                m.splice(i..i, extra);
            }
            _ => {
                let n = rng.below(len.max(64) + 1);
                m = rng.bytes(n);
            }
        }
        out.push(m);
    }
    for width in [1, 2, 4] {
        for i in 0..len.saturating_sub(width - 1) {
            let mut m = valid.to_vec();
            m[i..i + width].fill(0xff);
            out.push(m);
        }
    }
    out
}

fn never_panics<T>(what: &str, rng: &mut XorShift, valid: &[u8], decode: impl Fn(&[u8]) -> T) {
    assert!(
        catch_unwind(AssertUnwindSafe(|| drop(decode(valid)))).is_ok(),
        "{what}: the valid sample panicked"
    );
    for input in hostile(rng, valid) {
        let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            catch_unwind(AssertUnwindSafe(|| drop(decode(&input)))).is_ok(),
            "{what} panicked on {hex}"
        );
    }
}

fn key(b: u8) -> PublicKey {
    PublicKey {
        scheme: SignatureScheme::PocketSchnorr25519,
        merkle_root: Hash32::from_bytes([b; 32]),
    }
}

fn addr(b: u8) -> Address {
    Address::from_bytes([b; 32])
}

fn id(b: u8) -> Hash32 {
    Hash32::from_bytes([b; 32])
}

#[test]
fn hostile_contract_records_never_panic() {
    let mut rng = XorShift(0x434f_4e54_0001);

    let check = DigitalCheck {
        check_id: id(1),
        drawer: addr(2),
        drawer_pubkey: key(3),
        payee: addr(4),
        max_amount: Amount::from_bits(500),
        expiry_unix: 1_900_000_000,
        salt: [5; 16],
        drawer_sig65: vec![6; 65],
    };
    never_panics("check", &mut rng, &check.to_bytes(), |b: &[u8]| {
        DigitalCheck::from_bytes(&CHAIN, b)
    });

    for session_secret in [None, Some([9; 32])] {
        let grant = LimitedKeyGrant {
            session_id: id(1),
            owner: addr(2),
            owner_pubkey: key(3),
            session_pubkey: key(4),
            max_spend: Amount::from_bits(10),
            allowed_recipient: Some(addr(5)),
            expiry_unix: 7,
            salt: [8; 16],
            owner_sig65: vec![1; 65],
            session_secret,
        };
        never_panics("limited key", &mut rng, &grant.to_bytes(), |b: &[u8]| {
            LimitedKeyGrant::from_bytes(&CHAIN, b)
        });
    }

    let script = CredScript {
        ops: vec![
            CredOp::PushTrue,
            CredOp::CheckSig(key(1)),
            CredOp::CheckThreshold {
                k: 2,
                keys: vec![key(2), key(3), key(4)],
            },
            CredOp::Sha256Eq(id(5)),
            CredOp::AfterUnix(9),
            CredOp::BeforeUnix(10),
            CredOp::RequireRecipient(addr(6)),
            CredOp::Not,
            CredOp::And,
            CredOp::Or,
            CredOp::PushFalse,
        ],
    };
    never_panics(
        "CredScript",
        &mut rng,
        &script.to_bytes(),
        CredScript::from_bytes,
    );
    let witness = encode_witness_stack(&[
        CredWitnessItem::Signature65(vec![1; 65]),
        CredWitnessItem::ThresholdSigs(vec![(0, vec![2; 65]), (2, vec![3; 65])]),
        CredWitnessItem::Preimage32([4; 32]),
    ]);
    never_panics("witness stack", &mut rng, &witness, decode_witness_stack);

    let offer = AtomicSwapOffer {
        offer_id: id(1),
        maker_address: addr(2),
        maker_pubkey: key(3),
        xcr_amount: Amount::from_bits(4),
        counter_asset: "BTC".to_owned(),
        counter_amount: "0.001".to_owned(),
        hashlock: id(5),
        timelock_secs: 3_600,
        expiry_unix: 6,
        signature_65: vec![7; 65],
    };
    never_panics("swap offer", &mut rng, &offer.to_bytes(), |b: &[u8]| {
        AtomicSwapOffer::from_bytes(&CHAIN, b)
    });

    let ops = encode_bundle_ops(&[
        BundleOp::TransferXcr {
            to: addr(1),
            amount: Amount::from_bits(2),
        },
        BundleOp::TransferAsset {
            asset_id: id(3),
            to: addr(4),
            units: 5,
        },
        BundleOp::BuyToken {
            asset_id: id(6),
            units: 7,
            max_price_bits: 8,
        },
        BundleOp::SellToken {
            asset_id: id(9),
            units: 10,
            min_price_bits: 11,
        },
    ]);
    never_panics("bundle", &mut rng, &ops, decode_bundle_ops);

    let metered = MeteredCheck {
        check_id: id(1),
        drawer: addr(2),
        drawer_pubkey: key(3),
        payee: addr(4),
        max_amount: Amount::from_bits(5),
        expiry_unix: 6,
        meter_pubkey: key(7),
        salt: [8; 16],
        drawer_sig: vec![9; 65],
    };
    let bytes = metered.to_bytes();
    never_panics(
        "metered check",
        &mut rng,
        &bytes,
        MeteredCheck::decode_unverified,
    );
    never_panics("metered check", &mut rng, &bytes, |b: &[u8]| {
        MeteredCheck::from_bytes(&CHAIN, b)
    });
    let reading = MeterReading {
        check_id: id(1),
        cumulative_amount: Amount::from_bits(2),
        meter_sig: vec![3; 65],
    };
    never_panics(
        "meter reading",
        &mut rng,
        &reading.to_bytes(),
        MeterReading::from_bytes,
    );

    let terms = OfflineAllowanceTerms {
        owner: addr(1),
        owner_pubkey: key(2),
        amount: Amount::from_bits(3),
        pay_until_unix: 4,
        fee: Amount::from_bits(5),
        salt: [6; 16],
    };
    let mut bytes = Vec::new();
    terms.encode_into(&mut bytes);
    never_panics("offline terms", &mut rng, &bytes, |b| {
        let mut pos = 0;
        OfflineAllowanceTerms::decode_at(b, &mut pos)
    });
    let payment = OfflinePayment {
        terms,
        counter: 1,
        slice_start: Amount::from_bits(0),
        amount: Amount::from_bits(1),
        recipient: addr(7),
        made_unix: 8,
        sig: vec![9; 65],
    };
    never_panics(
        "offline payment",
        &mut rng,
        &payment.encode(),
        OfflinePayment::decode,
    );

    let band = TradeKeyBand {
        asset_id: id(1),
        min_sell_price_bits: 10,
        max_buy_price_bits: 5,
        max_units_per_order: Some(3),
        max_units_per_day: 9,
        max_fee_bits_per_order: 2,
        max_fee_bits_per_day: 4,
    };
    never_panics("trade band", &mut rng, &band.encode(), TradeKeyBand::decode);
    for change in [CopilotChange::Set(key(1)), CopilotChange::Remove] {
        never_panics(
            "co-pilot change",
            &mut rng,
            &change.encode(),
            CopilotChange::decode,
        );
    }
}

#[test]
fn hostile_wallet_text_never_panics() {
    let mut rng = XorShift(0x5445_5854_0002);
    const PREFIXES: [&str; 5] = ["xcrdrop1_", "xcrcopilot1_", "xcrclaim1_", " ", ""];
    const LENGTHS: [usize; 6] = [128, 66, 96, 98, 130, 0];
    for _ in 0..40_000 {
        let mut text = String::from(PREFIXES[rng.below(PREFIXES.len())]);
        let n = if rng.below(2) == 0 {
            LENGTHS[rng.below(LENGTHS.len())]
        } else {
            rng.below(300)
        };
        for _ in 0..n {
            let r = rng.below(40);
            if r < 34 {
                text.push(char::from(b"0123456789abcdef0123456789ABCDEF:_"[r]));
            } else {
                text.push(['é', '\u{1f600}', ' ', '\n', 'g', '\0'][r - 34]);
            }
        }
        let shown = text.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = decode_drop_uri(&text);
            let _ = parse_copilot_key_code(&text);
            let _ = EndorsementProof::parse(&text);
        }));
        assert!(result.is_ok(), "a text decoder panicked on {shown:?}");
    }
}
