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

//! Frozen golden vectors: one fixed, public test recovery phrase and every key and address the
//! wallet derives from it on Mainnet and on the practice network (`docs/UPGRADES.md` §8, "The
//! same rule for wallets").
//!
//! **These values must never change.** A recovery phrase is the only backup most people have.
//! If a patch changes a derivation (a domain string, a path, the word list, the order of hash
//! inputs, the network's chain id), the same 24 words open a different, empty wallet, and funds
//! on the old addresses can't be found. If one of these tests fails, the change would lose
//! users' funds: undo it, and add a new versioned derivation (a new domain string such as
//! `...V2`) next to the old one instead.
//!
//! The phrase below is public test data from the seed `01 02 … 20`. Never send money to it.
//! The other-chain addresses for the same phrase (Bitcoin, Litecoin, Ethereum, Base, Arbitrum,
//! Solana, XRP Ledger) are frozen in `xcr-ui` (`crates/xcr-multichain/tests/frozen_seed_derivation.rs`).

use xcr_consensus::NetworkProfile;
use xcr_crypto::sha256;
use xcr_sdk::key_rotation::{ESCAPE_KEY_TAG, escape_keypair};
use xcr_sdk::{
    CreditWallet, NETWORK_SEED_TAG, POCKET_KEY_TAG, PQ_GUARDIAN_TAG, STEALTH_KEY_TAG,
    decode_mnemonic_24, encode_mnemonic_24, legacy_pocket_keypair, network_seed, pocket_keypair,
    stealth_keypair, stealth_view_key, view_key_to_uri, word_at,
};
use xcr_types::{Amount, hex_encode};
use xcr_wallet::pq_wallet::{POOL_KEYS_TAG, pool_spending_key};

const LOSES_FUNDS: &str = "this would lose users' funds; add a new versioned derivation instead";

/// The public test phrase (seed `01 02 … 20`). Never use it for real money.
const TEST_PHRASE: &str = "amberborn april grainborn apexedge chalkbeam crown atlasarc berrycove \
                           apple cliffbeam crestline aspenarc aprilcast apexdale breezebay \
                           fieldgate arborgold grainbolt birchfold badgefall graindrop dunegold \
                           coralbell arbordrop";

fn test_seed() -> [u8; 32] {
    core::array::from_fn(|i| i as u8 + 1)
}

fn sha(text: &str) -> String {
    hex_encode(&sha256(text.as_bytes()))
}

/// Every key and address the wallet derives on `network`, by name. Long strings (the stealth
/// meta-address, the view key, the shielded pool's viewing keys) are pinned by their SHA-256.
fn derive_all(master: &[u8; 32], network: NetworkProfile) -> Vec<(&'static str, String)> {
    let keys = network_seed(master, network);
    let pocket = pocket_keypair(&keys);
    let stealth = stealth_keypair(&keys).meta_address();
    let view = stealth_view_key(&keys);
    let wallet = CreditWallet::from_master_seed(keys, Amount::ZERO, Amount::ZERO, Amount::ZERO, 0);
    let pool = pool_spending_key(&keys);
    vec![
        ("network seed", hex_encode(&keys)),
        (
            "pocket address",
            format!("xcr1_{}", hex_encode(pocket.address().as_bytes())),
        ),
        (
            "pocket key commitment",
            hex_encode(pocket.public_key().merkle_root.as_bytes()),
        ),
        (
            "legacy pocket address",
            format!(
                "xcr1_{}",
                hex_encode(legacy_pocket_keypair(&keys).address().as_bytes())
            ),
        ),
        ("stealth scan key", hex_encode(&stealth.scan_pub)),
        ("stealth spend key", hex_encode(&stealth.spend_pub)),
        ("stealth URI sha256", sha(&stealth.to_uri())),
        ("stealth view key URI sha256", sha(&view_key_to_uri(&view))),
        (
            "guardian (WOTS+) root",
            hex_encode(wallet.pq_guardian_public_key().merkle_root.as_bytes()),
        ),
        (
            "escape (FORS) root",
            hex_encode(escape_keypair(&keys).public_key().root.as_bytes()),
        ),
        (
            "shielded address sha256",
            sha(&xcr_stark::pool_tx::address_to_uri(&pool.address())),
        ),
        (
            "shielded incoming viewing key sha256",
            hex_encode(&sha256(&pool.incoming_viewing_key().to_bytes())),
        ),
        (
            "shielded full viewing key sha256",
            hex_encode(&sha256(&pool.full_viewing_key().to_bytes())),
        ),
    ]
}

/// Mainnet. Cross-checked by an independent Python script (hashlib, pure-Python Edwards25519,
/// `cryptography`'s X25519, dilithium-py's ML-DSA-65, kyber-py's ML-KEM-768): the network seed,
/// both pocket addresses, the hybrid key commitment and the stealth keys and URI. The view key,
/// the guardian and escape roots and the shielded-pool keys are Credits' own constructions and
/// are pinned from this code only.
const MAINNET: [(&str, &str); 13] = [
    (
        "network seed",
        "1f39617e0482d86445d96c3272359bfbdd4c2d288941e880fb7ab1e9275f8f81",
    ),
    (
        "pocket address",
        "xcr1_0c7d9e8581a8cdba1db4825c9b15498128aaf5ced57494210d048be45b7c3c9e",
    ),
    (
        "pocket key commitment",
        "983951b9164dd8c9ccb39549e8f76896251b7c95b99c4f43fb5eb12b0d1481d2",
    ),
    (
        "legacy pocket address",
        "xcr1_73ca76113a6f9cac74ba986da83d29ea66dc90bc74fe664e198065a15886fff7",
    ),
    (
        "stealth scan key",
        "d5b9dbd037b363ed1e46fba6df460a1b5826ad52d38dac1caf7028537f67a973",
    ),
    (
        "stealth spend key",
        "90ac502974887efcab67bd3d7d7026b6398fcdcb22003be0a25af52a63d1dbf5",
    ),
    (
        "stealth URI sha256",
        "d4b90c82a4274e3e41a513c344611c0a3f52082734d007beaf06eee1624e6331",
    ),
    (
        "stealth view key URI sha256",
        "48b63bfd4043bf79d63045ce99544a6f50f5e1b71809e1ec04d1c0a5e01483ec",
    ),
    (
        "guardian (WOTS+) root",
        "e8fd805515ad1f91e2cdf97afb87d26577d4daa8b9b4188eacf1dc3f62492184",
    ),
    (
        "escape (FORS) root",
        "6b924d2d6d3412feeee41d432e22361694247c3e6cf89e1ff6c0a986965302db",
    ),
    (
        "shielded address sha256",
        "15f5f1e72573729c7cf789b334ab9e58cecd72c1dca66a75c8b4ca3b560d77ae",
    ),
    (
        "shielded incoming viewing key sha256",
        "5b41c70f6536a491420cc28657615bf441a5489d65996b520734b9565d0ab740",
    ),
    (
        "shielded full viewing key sha256",
        "0203df7f046c258db2d2b7b2126f4c6f9352c1a420b3d9a0aae6cb3010b0a3af",
    ),
];

/// The practice network (`TestnetBeta`), cross-checked the same way as [`MAINNET`].
const PRACTICE: [(&str, &str); 13] = [
    (
        "network seed",
        "ad4f71f1564d0754ebfd3d116462d91defe4a5614327385895fa5007320d29e5",
    ),
    (
        "pocket address",
        "xcr1_3f42256ac6d7e8b9516035ef697261c4063ef9fe70c6afd38074ba9b4946b153",
    ),
    (
        "pocket key commitment",
        "a4cbb768b101079083e22233f110bf6b21f8d1764eea62cc0271f0e4fbf9cb06",
    ),
    (
        "legacy pocket address",
        "xcr1_aad31f0e9859099b08089db409f4080bb19401a6f17c4c59901e49b40b1c853e",
    ),
    (
        "stealth scan key",
        "b64d7b62841e4174d42fd595ac6603ec246e110fbe98c0e47269c20af0475f27",
    ),
    (
        "stealth spend key",
        "99b74fbca88a805f7b23a36037586d34c3ed55482aa499adc9332dd5daf3a23a",
    ),
    (
        "stealth URI sha256",
        "fe6f9ee414f8784e90dd46cd1704eb61d51e1e902025b32920746a6889a5b75a",
    ),
    (
        "stealth view key URI sha256",
        "24542a39174f5eee1a65a783351f8b66c94b684bfe453805d9e839831bd64aa0",
    ),
    (
        "guardian (WOTS+) root",
        "ac12730fdb5686aa8997d256f2b80ed74ac93ce9ff86332c2d898af7940bc4fc",
    ),
    (
        "escape (FORS) root",
        "349234a4af16321a371d1a805154d02b6c82138591b1e5df16f5c9ee04e152a8",
    ),
    (
        "shielded address sha256",
        "fa8bf7f41e78c8a1d54b4a4a75283ef279d81996ec8bc525db5643a503fd10ca",
    ),
    (
        "shielded incoming viewing key sha256",
        "d57ce7138aacbd9e191b7fc89ef583d804047efbd914670efbcb09d93fca0216",
    ),
    (
        "shielded full viewing key sha256",
        "5876dd1148843aa35e87f910d17d3e54599a2cc37f9b0fd8a0e7da44f6a2cc1d",
    ),
];

/// SHA-256 of the 2,048 recovery words, one per line, in index order.
const WORD_LIST_SHA256: &str = "0887591c89120375a595a090ced5242e0f3bdb489bb3a96a4905851497e8c313";

fn check(network: NetworkProfile, expected: &[(&str, &str)]) {
    let master = decode_mnemonic_24(TEST_PHRASE).expect("the test phrase is valid");
    let got = derive_all(&master, network);
    assert_eq!(got.len(), expected.len(), "every derivation is pinned");
    for ((name, value), (want_name, want)) in got.iter().zip(expected) {
        assert_eq!(name, want_name);
        assert_eq!(
            value, want,
            "{network:?} {name} changed for the frozen test phrase: {LOSES_FUNDS}"
        );
    }
}

/// The test phrase and the recovery word list.
///
/// Proves CLAIM-REL-07.
#[test]
fn the_test_phrase_and_the_word_list_are_frozen() {
    assert_eq!(
        decode_mnemonic_24(TEST_PHRASE).unwrap(),
        test_seed(),
        "the phrase no longer opens the same seed: {LOSES_FUNDS}"
    );
    assert_eq!(
        encode_mnemonic_24(&test_seed()),
        TEST_PHRASE,
        "{LOSES_FUNDS}"
    );
    let words: String = (0..2048u16).map(|i| word_at(i) + "\n").collect();
    assert_eq!(
        sha(&words),
        WORD_LIST_SHA256,
        "the recovery word list changed: {LOSES_FUNDS}"
    );
}

/// Proves CLAIM-REL-07.
#[test]
fn mainnet_keys_and_addresses_are_frozen() {
    check(NetworkProfile::Mainnet, &MAINNET);
}

/// Proves CLAIM-REL-07.
#[test]
fn practice_network_keys_and_addresses_are_frozen() {
    check(NetworkProfile::TestnetBeta, &PRACTICE);
}

/// Every domain string and network id a wallet key comes from. Renaming one moves every
/// wallet to new, empty addresses.
///
/// Proves CLAIM-REL-07.
#[test]
fn derivation_domain_strings_are_frozen() {
    let pinned = [
        (NETWORK_SEED_TAG, "XCR.WALLET.NETWORK_SEED.V1"),
        (POCKET_KEY_TAG, "XCR.WALLET.POCKET_KEY.V1"),
        (STEALTH_KEY_TAG, "XCR.WALLET.STEALTH_KEY.V1"),
        (PQ_GUARDIAN_TAG, "XCR.WALLET.PQ_GUARDIAN.V1"),
        (ESCAPE_KEY_TAG, "XCR.WALLET.ESCAPE_KEY.V1"),
        (POOL_KEYS_TAG, "XCR.WALLET.POOL_KEYS.V1"),
        (NetworkProfile::Mainnet.chain_id(), "xcr-mainnet-2027"),
        (
            NetworkProfile::TestnetBeta.chain_id(),
            "xcr-testnet-beta-2027",
        ),
        (NetworkProfile::LocalDevnet.chain_id(), "xcr-devnet-local"),
    ];
    for (now, frozen) in pinned {
        assert_eq!(now, frozen, "derivation input renamed: {LOSES_FUNDS}");
    }
    // The tags inside `xcr-crypto` (hybrid key, stealth, WOTS+, FORS) are private; the golden
    // vectors above change if any of them does.
}
