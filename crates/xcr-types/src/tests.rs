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

use super::*;

#[test]
fn display_amounts_read_like_money() {
    let a = |bits| Amount::from_bits(bits).format_display();
    assert_eq!(a(1_284_520_000), "1,284.52 XCR");
    assert_eq!(a(5_000_000), "5.00 XCR");
    assert_eq!(a(1_234_567), "1.234567 XCR");
    assert_eq!(a(0), "0.00 XCR");
    assert_eq!(a(1_000_000_000_000), "1,000,000.00 XCR");
    assert_eq!(group_thousands(250_000), "250,000");
    assert_eq!(group_thousands(999), "999");
}

#[test]
fn denominations_and_fee_split_conserve_every_bit() {
    let one_credit = Amount::from_credits(1).unwrap();
    let hundred_chips = Amount::from_chips(100).unwrap();
    assert_eq!(one_credit, hundred_chips);
    assert_eq!(one_credit.bits(), 1_000_000);
    assert_eq!(one_credit.format_symbolic(), "∀ 1.000000 XCR");

    for raw_fee in [10u64, 17, 99, 100, 1_000, 999_999] {
        let split = FeeSplit::compute(Amount::from_bits(raw_fee));
        assert_eq!(
            split
                .worker_reward
                .checked_add(split.endurance_deposit)
                .unwrap()
                .checked_add(split.burned)
                .unwrap(),
            split.total
        );
    }

    let mut endurance = SecurityEndurancePool::new();
    endurance.deposit(Amount::from_credits(525_600).unwrap());
    let drip = endurance.drip_for_epoch();
    assert_eq!(drip, Amount::from_credits(1).unwrap());
}

/// Checks one fee against everything [`FeeSplit::compute`] promises: the three parts add up to
/// the fee exactly (with checked arithmetic, so an overflow fails), the worker and endurance
/// parts are the exact 70% and 15% rounded down, and the rounding remainder (under 2 bits) goes
/// to the burn, which is therefore never below an exact 15%. The supply-guarded split conserves
/// the fee the same way and pays the worker the same.
fn assert_fee_split_exact(bits: u64) {
    let fee = Amount::from_bits(bits);
    let s = FeeSplit::compute(fee);
    assert_eq!(s.total, fee);
    let sum = s
        .worker_reward
        .bits()
        .checked_add(s.endurance_deposit.bits())
        .and_then(|x| x.checked_add(s.burned.bits()));
    assert_eq!(sum, Some(bits), "fee {bits}: parts must sum to the fee");

    let b = bits as u128;
    let (w, e, burn) = (
        s.worker_reward.bits() as u128,
        s.endurance_deposit.bits() as u128,
        s.burned.bits() as u128,
    );
    assert_eq!(
        w,
        b * 7_000 / 10_000,
        "fee {bits}: worker is 70% rounded down"
    );
    assert_eq!(
        e,
        b * 1_500 / 10_000,
        "fee {bits}: endurance is 15% rounded down"
    );
    // burn·10_000 - fee·1_500 is the remainder in units of 1/10_000 bit: in [0, 2 bits).
    let excess = burn * 10_000 - b * 1_500;
    assert!(
        excess < 20_000,
        "fee {bits}: burn takes under 2 bits of rounding"
    );
    assert!(
        burn >= e,
        "fee {bits}: burn is never below the endurance part"
    );

    for below_floor in [false, true] {
        let supply = Amount::from_bits(if below_floor { 0 } else { u64::MAX });
        let g = FeeSplit::compute_with_supply_guard(fee, supply, Amount::from_bits(1));
        assert_eq!(g.worker_reward, s.worker_reward);
        let sum = g
            .worker_reward
            .bits()
            .checked_add(g.endurance_deposit.bits())
            .and_then(|x| x.checked_add(g.burned.bits()));
        assert_eq!(
            sum,
            Some(bits),
            "fee {bits}: guarded parts must sum to the fee"
        );
        if below_floor {
            assert!(g.burned.is_zero());
        } else {
            assert_eq!(g, s);
        }
    }
}

/// The fee split loses and creates no bit for any fee a `u64` amount can hold (there is no
/// supply cap below `u64::MAX`: emission has a perpetual tail), checked at the edges and on two
/// million deterministic pseudo-random fees spread over every magnitude.
#[test]
fn fee_split_conserves_every_bit_across_the_whole_u64_range() {
    let mut edges: Vec<u64> = (0..=1_000).collect();
    for k in 0..64 {
        let p = 1u64 << k;
        edges.extend([p - 1, p, p.saturating_add(1)]);
    }
    for m in [20u64, 10_000, BITS_PER_CREDIT] {
        let top = u64::MAX / m;
        edges.extend([top * m - 1, top * m, (top * m).saturating_add(1)]);
    }
    // Where `fee · 7_000` first overflows a u64, which the u128 arithmetic must survive.
    let wrap = u64::MAX / FEE_WORKER_SHARE_BPS;
    edges.extend([wrap - 1, wrap, wrap + 1, u64::MAX - 1, u64::MAX]);
    for bits in edges {
        assert_fee_split_exact(bits);
    }

    let mut state = 0x243f_6a88_85a3_08d3u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2_000_000 {
        let r = next();
        // A random magnitude, so small fees are sampled as densely as huge ones.
        let bits = r >> (next() % 64);
        assert_fee_split_exact(bits);
    }
}

#[test]
fn pocket_limit_and_vault_emergency_cancel() {
    let mut pocket = PocketState::new(
        Amount::from_credits(500).unwrap(),
        Amount::from_credits(100).unwrap(),
    );
    pocket
        .spend_fast(Amount::from_credits(60).unwrap(), 0, 1)
        .unwrap();
    assert_eq!(
        pocket.spend_fast(Amount::from_credits(50).unwrap(), 1, 1),
        Err(AccountError::DailyPocketLimitExceeded {
            remaining_today: Amount::from_credits(40).unwrap(),
            requested: Amount::from_credits(50).unwrap(),
        })
    );

    let mut vault = VaultState::new(
        Amount::from_credits(10_000).unwrap(),
        86_400_000,
        2,
        Hash32::from_bytes([7u8; 32]),
    );
    let dest = Address::from_bytes([9u8; 32]);
    let wid = vault
        .queue_withdrawal(dest, Amount::from_credits(5_000).unwrap(), 1_000)
        .unwrap();
    assert_eq!(vault.balance, Amount::from_credits(5_000).unwrap());
    assert!(vault.release_matured(50_000).is_empty());

    let restored = vault.emergency_cancel(wid).unwrap();
    assert_eq!(restored, Amount::from_credits(5_000).unwrap());
    assert_eq!(vault.balance, Amount::from_credits(10_000).unwrap());
}

#[test]
fn fast_hex_encode_and_decode_roundtrip() {
    let sample: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ 0xa5);
    let hex = hex_encode(&sample);
    assert_eq!(hex, Hash32(sample).to_hex());
    assert_eq!(decode_hex_array::<32>(&hex), Some(sample));
    assert_eq!(decode_hex_array::<32>(&hex.to_uppercase()), Some(sample));
    assert_eq!(decode_hex_vec(&hex).as_deref(), Some(&sample[..]));

    assert_eq!(
        decode_hex_array::<4>("deadbeef"),
        Some([0xde, 0xad, 0xbe, 0xef])
    );
    assert_eq!(decode_hex_array::<4>("deadbee"), None);
    assert_eq!(decode_hex_array::<4>("deadbeeg"), None);
    assert_eq!(decode_hex_vec("abc"), None);
    assert_eq!(decode_hex_vec("zz"), None);
}

#[test]
fn build_number_and_short_git_hash_version_format() {
    assert_eq!(SEMVER_VERSION, "0.5");
    let expected = format!("{SEMVER_VERSION}.{BUILD_NUMBER}.{GIT_SHORT_SHA}");
    assert_eq!(FULL_VERSION, expected);
    const { assert!(BUILD_NUMBER >= 113) };
    assert_eq!(GIT_SHORT_SHA.len(), 7);
    assert!(
        GIT_SHORT_SHA
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
}

#[test]
fn legacy_split_policy_conserves_every_bit_across_people_and_charities() {
    let mk_alloc = |b: u8, bps: u16| LegacyAllocation {
        destination: Address::from_bytes([b; 32]),
        share_bps: bps,
        ephemeral_pub: [0; 32],
        view_tag: 0,
        kem_ciphertext: Vec::new(),
        sealed_note: [0u8; LEGACY_NOTE_SEALED_BYTES],
    };
    // 50.00% partner, 20.00% child, 15.00% best friend, 15.00% charity = 10,000 bps:
    let policy = LegacySplitPolicy {
        owner: Address::from_bytes([1; 32]),
        allocations: vec![
            mk_alloc(2, 5_000),
            mk_alloc(3, 2_000),
            mk_alloc(4, 1_500),
            mk_alloc(5, 1_500),
        ],
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    assert_eq!(policy.validate(43_200, 2_628_000, 43_200, 129_600), Ok(()));

    for raw_bits in [0u64, 1, 3, 7, 9_999, 1_000_000_003, u64::MAX / 2] {
        let splits = policy.split_amount(Amount::from_bits(raw_bits)).unwrap();
        let sum: u64 = splits.iter().map(|(_, a)| a.bits()).sum();
        assert_eq!(sum, raw_bits);
    }

    // Sums != 10,000 bps are rejected:
    let mut bad = policy.clone();
    bad.allocations[3].share_bps = 1_499;
    assert_eq!(
        bad.validate(43_200, 2_628_000, 43_200, 129_600),
        Err(LegacyPolicyError::ShareBpsSumMismatch { actual_sum: 9_999 })
    );
}

#[test]
fn large_fee_split_dynamic_fee_saturation_and_vault_pending_cap() {
    // Above 2.63B XCR (`u64::MAX / 7_000`), u128 FeeSplit preserves exact 70% / 15% / 15% shares:
    let ten_billion_xcr = Amount::from_bits(10_000_000_000 * BITS_PER_CREDIT);
    let split = FeeSplit::compute(ten_billion_xcr);
    assert_eq!(
        split.worker_reward,
        Amount::from_bits(7_000_000_000 * BITS_PER_CREDIT)
    );
    assert_eq!(
        split.endurance_deposit,
        Amount::from_bits(1_500_000_000 * BITS_PER_CREDIT)
    );
    assert_eq!(
        split.burned,
        Amount::from_bits(1_500_000_000 * BITS_PER_CREDIT)
    );

    let max_split = FeeSplit::compute(Amount::from_bits(u64::MAX));
    assert_eq!(
        max_split
            .worker_reward
            .checked_add(max_split.endurance_deposit)
            .unwrap()
            .checked_add(max_split.burned)
            .unwrap(),
        Amount::from_bits(u64::MAX)
    );
    assert_eq!(
        max_split.worker_reward.bits(),
        ((u64::MAX as u128 * 7_000) / 10_000) as u64
    );

    // VaultState rejects 0-bit withdrawals and caps pending queue at MAX_PENDING_VAULT_WITHDRAWALS:
    let mut vault = VaultState::new(
        Amount::from_credits(1_000).unwrap(),
        60_000,
        1,
        Hash32::from_bytes([3u8; 32]),
    );
    let dest = Address::from_bytes([4u8; 32]);
    assert_eq!(
        vault.queue_withdrawal(dest, Amount::ZERO, 100),
        Err(AccountError::ZeroWithdrawalAmount)
    );
    for _ in 0..MAX_PENDING_VAULT_WITHDRAWALS {
        vault
            .queue_withdrawal(dest, Amount::from_bits(1), 100)
            .unwrap();
    }
    assert_eq!(vault.pending.len(), MAX_PENDING_VAULT_WITHDRAWALS);
    assert_eq!(
        vault.queue_withdrawal(dest, Amount::from_bits(1), 100),
        Err(AccountError::PendingWithdrawalLimitExceeded {
            max_pending: MAX_PENDING_VAULT_WITHDRAWALS,
        })
    );
    // Once matured and released, new withdrawals can be queued again:
    assert_eq!(
        vault.release_matured(60_100).len(),
        MAX_PENDING_VAULT_WITHDRAWALS
    );
    assert!(
        vault
            .queue_withdrawal(dest, Amount::from_bits(1), 60_200)
            .is_ok()
    );
}

#[test]
fn supply_floor_burn_guard_and_pocket_self_rescue_to_vault() {
    let fee = Amount::from_bits(1_000);
    let floor = Amount::from_credits(100_000_000).unwrap();

    // Above floor: standard 700 / 150 / 150 split:
    let normal =
        FeeSplit::compute_with_supply_guard(fee, Amount::from_credits(150_000_000).unwrap(), floor);
    assert_eq!(normal.worker_reward.bits(), 700);
    assert_eq!(normal.endurance_deposit.bits(), 150);
    assert_eq!(normal.burned.bits(), 150);

    // Below floor: worker still gets 700 (30% anti-spam haircut intact), burn recycles to endurance:
    let guarded =
        FeeSplit::compute_with_supply_guard(fee, Amount::from_credits(80_000_000).unwrap(), floor);
    assert_eq!(guarded.worker_reward.bits(), 700);
    assert_eq!(guarded.endurance_deposit.bits(), 300);
    assert_eq!(guarded.burned.bits(), 0);

    // Pocket with tiny historical `daily_limit` (5 bits < 100-bit future fee) cannot `spend_fast`
    // externally, yet CAN `rescue_to_own_vault` without bricking:
    let mut pocket = PocketState::new(Amount::from_bits(50_000), Amount::from_bits(5));
    assert!(matches!(
        pocket.spend_fast(Amount::from_bits(1_000), 0, 1),
        Err(AccountError::DailyPocketLimitExceeded { .. })
    ));
    pocket
        .rescue_to_own_vault(Amount::from_bits(49_900), Amount::from_bits(100), 0)
        .expect("self-rescue to own vault bypasses stale daily_limit");
    assert_eq!(pocket.balance, Amount::ZERO);
    assert_eq!(pocket.nonce, 1);

    // Elastic 1-bit fee floor (#5) decays smoothly all the way to 1 bit when utilization < 25%:
    let mut elastic = DynamicFeeController::new_elastic_1bit_floor();
    for _ in 0..120 {
        elastic.on_window_utilization(500);
    }
    assert_eq!(elastic.base_fee(), Amount::from_bits(1));

    // Versioned StateCommitment envelopes (#14) roundtrip cleanly at 256, 384, and 512 bits:
    for env in [
        StateCommitment::V1_256(Hash32::from_bytes([0x11; 32])),
        StateCommitment::V2_384([0x22; 48]),
        StateCommitment::V3_512([0x33; 64]),
    ] {
        assert_eq!(StateCommitment::from_bytes(&env.to_bytes()), Some(env));
    }
    assert_eq!(StateCommitment::from_bytes(&[99, 0]), None);
}

/// The byte and hex decoders here read what peers and clients send: random input, every
/// length and every byte value give `None` or a value, never a panic.
#[test]
fn hostile_type_decoders_never_panic() {
    use std::panic::catch_unwind;
    let mut state = 0x5459_5045_0001u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for round in 0..50_000usize {
        let len = (next() % 140) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if round % 3 == 0
            && let Some(first) = bytes.first_mut()
        {
            *first = (round % 5) as u8;
        }
        // Text mostly made of hex digits, so the decoders get past the length check.
        let text: String = (0..len)
            .map(|_| {
                let r = next();
                if r.is_multiple_of(8) {
                    char::from_u32((r >> 8) as u32 % 0x11_0000).unwrap_or('\u{fffd}')
                } else {
                    char::from(b"0123456789abcdefABCDEFgx"[(r >> 8) as usize % 24])
                }
            })
            .collect();
        let shown = format!("{bytes:?} / {text:?}");
        let result = catch_unwind(|| {
            let _ = StateCommitment::from_bytes(&bytes);
            let _ = decode_hex_vec(&text);
            let _ = decode_hex_array::<32>(&text);
            let _ = decode_hex_array::<0>(&text);
            let _ = decode_hex_array::<65>(&text);
        });
        assert!(result.is_ok(), "a decoder panicked on {shown}");
    }
}
