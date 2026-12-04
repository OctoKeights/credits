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

//! A Pocket whose daily limit has gone stale (below what it must move, even below the minimum
//! fee) can still sweep its money into its owner's own Safety Vault at a seal, and only there.

use super::*;
use std::fs;

use xcr_contracts::free_transfers::sign_free_transfer;
use xcr_contracts::legacy_and_vault::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, sign_vault_or_legacy_owner, vault_deposit_digest,
};
use xcr_net::VaultDepositWire;

const ALICE: [u8; 32] = [0xA5; 32];
const BOB: [u8; 32] = [0xB5; 32];
const DAY: u64 = 20_600;
const SEAL_TIME: u64 = DAY * 86_400 + 600;
const SEAL_EPOCH: EpochId = EpochId(9);

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn keypair(seed: &[u8; 32]) -> Keypair {
    xcr_contracts::keys::pocket_keypair(seed)
}

/// Alice holds 100 XCR under a daily limit of one bit, set long ago: less than any fee.
fn world(name: &str) -> (PersistentLedger, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("xcr_stale_limit_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(8),
            minted_emission: xcr(300),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
    for (seed, balance) in [(&ALICE, xcr(100)), (&BOB, xcr(200))] {
        let kp = keypair(seed);
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(balance, Amount::from_bits(1)),
            })
            .unwrap();
    }
    ledger
        .append(WalRecord::OpenSeal {
            epoch: SEAL_EPOCH,
            time_unix: SEAL_TIME,
        })
        .unwrap();
    (ledger, dir)
}

/// A deposit of `amount` into `vault_owner`'s Safety Vault, signed with `signer`'s key.
fn deposit(signer: &[u8; 32], vault_owner: Address, amount: Amount) -> NodeRpcRequest {
    let mut kp = keypair(signer);
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    let salt = [0x5A; 16];
    let tx_id = vault_deposit_digest(
        &crate::test_chain(),
        &vault_owner,
        amount,
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        &salt,
    );
    NodeRpcRequest::VaultDeposit(VaultDepositWire {
        tx_id,
        owner: vault_owner,
        owner_pubkey: kp.public_key(),
        amount,
        timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        salt,
        sig: sign_vault_or_legacy_owner(&mut kp, &tx_id),
    })
}

/// Runs `req` as an operation of the seal opened in [`world`], at the seal's time.
fn run_op(ledger: &mut PersistentLedger, req: &NodeRpcRequest) -> io::Result<bool> {
    run_contract_request(
        &crate::test_chain(),
        req,
        ledger,
        &mut BTreeMap::new(),
        None,
        &mut 0,
        &mut BTreeMap::new(),
        SEAL_EPOCH,
        &crate::test_genesis_rules(),
        NetworkProfile::LocalDevnet,
        None,
        SEAL_TIME,
    )
    .map(|(_, mutated, _)| mutated)
}

/// Proves CLAIM-SAFE-25: a Pocket whose daily limit (one bit) is below any fee sweeps 99 XCR
/// into its owner's own Safety Vault at a seal; the same stale limit still refuses a payment to
/// anyone else, and a deposit into anyone else's vault is refused.
#[test]
fn a_stale_daily_limit_sweeps_to_the_owners_own_vault_and_nowhere_else() {
    let (mut ledger, dir) = world("rescue");
    let alice = keypair(&ALICE).address();
    let bob = keypair(&BOB).address();

    // Refused: a payment to Bob is over the stale limit, and nothing moves.
    let (sender, sender_pubkey, tx_id, sig65) =
        sign_free_transfer(&crate::test_chain(), &ALICE, &bob, DAY, 0, xcr(1)).unwrap();
    let to_bob = NodeRpcRequest::FreeDailyTransfer {
        tx_id,
        sender,
        sender_pubkey,
        recipient: bob,
        utc_day: DAY,
        slot_index: 0,
        amount: xcr(1),
        sig65,
    };
    let refused = run_op(&mut ledger, &to_bob).unwrap_err();
    assert_eq!(xcr_storage::over_daily_limit(&refused), Some(alice));
    assert_eq!(ledger.pockets[&alice].state.balance, xcr(100));

    // Refused: Alice cannot put her money in Bob's vault.
    assert!(!run_op(&mut ledger, &deposit(&ALICE, bob, xcr(50))).unwrap());
    assert!(!ledger.vaults.contains_key(&bob));
    assert_eq!(ledger.pockets[&alice].state.balance, xcr(100));

    // Allowed: she sweeps 99 XCR into her own vault, whatever her limit says.
    assert!(run_op(&mut ledger, &deposit(&ALICE, alice, xcr(99))).unwrap());
    assert_eq!(ledger.vaults[&alice].balance, xcr(99));
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    assert_eq!(
        ledger.pockets[&alice].state.balance,
        xcr(1).checked_sub(fee).unwrap()
    );
    let _ = fs::remove_dir_all(dir);
}
