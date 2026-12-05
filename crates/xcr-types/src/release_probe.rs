//! Every amount, fee, account, and identity decision, on fixed inputs, before a release.
//!
//! Boundaries are empty, zero, one, and the maximum. The report names the decisions that held.
//! It does not carry a build number or a commit hash.

use super::*;

fn fail(what: &str) -> Result<(), String> {
    Err(what.to_owned())
}

/// The types pre-sign report.
pub fn release_probe() -> Result<Vec<String>, String> {
    constants()?;
    amounts()?;
    fees()?;
    endurance()?;
    fee_controller()?;
    accounts()?;
    legacy()?;
    identity()?;
    Ok(vec![
        "component xcr-types amounts_0_1_overflow fee_conserved settle_unburned charged_for_seal supply_guard endurance_drip".to_owned(),
        "types.amount checked_arith saturating_max display_keeps_one_bit".to_owned(),
        "types.fee 0_1_max guard_below guard_at_floor guard_above".to_owned(),
        "types.endurance empty_zero nonempty_at_least_one".to_owned(),
        "types.accounts pocket_vault_both_sides".to_owned(),
        "types.legacy conserves refuses".to_owned(),
        "types.ids commitment_round_trip".to_owned(),
    ])
}

fn constants() -> Result<(), String> {
    if TICKER != "XCR" || SYMBOL_FALLBACK != '∀' {
        return fail("the ticker or the symbol changed");
    }
    if BITS_PER_CREDIT != 1_000_000 || BITS_PER_CHIP != 10_000 || MIN_BASE_FEE_BITS != 10 {
        return fail("a denomination changed");
    }
    if FEE_WORKER_SHARE_BPS != 7_000
        || FEE_ENDURANCE_SHARE_BPS != 1_500
        || FEE_WORKER_SHARE_BPS + FEE_ENDURANCE_SHARE_BPS + 1_500 != 10_000
    {
        return fail("the fee shares no longer add to the whole fee");
    }
    if ENDURANCE_EPOCH_DRIP_DIVISOR != 525_600 {
        return fail("the endurance drip divisor changed");
    }
    if !DEPOSIT_FILTER_BELOW_MINIMUM.starts_with(DEPOSIT_FILTER_REFUSAL)
        || !DEPOSIT_FILTER_NOT_APPROVED.starts_with(DEPOSIT_FILTER_REFUSAL)
    {
        return fail("a deposit-filter refusal lost its common opening");
    }
    if DEFAULT_POCKET_DAILY_LIMIT.bits() != 250 * BITS_PER_CREDIT {
        return fail("the default pocket limit changed");
    }
    if MAX_PENDING_VAULT_WITHDRAWALS != 64 {
        return fail("the pending-withdrawal cap changed");
    }
    if MAX_LEGACY_RECIPIENTS != 32
        || LEGACY_BPS_TOTAL != 10_000
        || LEGACY_NOTE_PLAIN_BYTES != 512
        || LEGACY_NOTE_SEALED_BYTES != 540
        || LEGACY_KEM_CT_BYTES != 1_088
    {
        return fail("a legacy-policy limit changed");
    }
    if !SEMVER_VERSION.contains('.')
        || GIT_SHORT_SHA.len() != 7
        || !GIT_SHORT_SHA.bytes().all(|b| b.is_ascii_hexdigit())
        || FULL_VERSION != format!("{SEMVER_VERSION}.{BUILD_NUMBER}.{GIT_SHORT_SHA}")
    {
        return fail("the version text was not series, build, and a 7-character hash");
    }
    Ok(())
}

fn amounts() -> Result<(), String> {
    if Amount::from_bits(0) != Amount::ZERO
        || !Amount::from_bits(0).is_zero()
        || Amount::from_bits(0).bits() != 0
    {
        return fail("zero bits was not a zero amount");
    }
    if Amount::from_bits(1).bits() != 1
        || Amount::from_bits(1).is_zero()
        || Amount::from_bits(u64::MAX).bits() != u64::MAX
    {
        return fail("from_bits changed 1 or the maximum");
    }
    let max_credits = u64::MAX / BITS_PER_CREDIT;
    if Amount::from_credits(0) != Some(Amount::ZERO)
        || Amount::from_credits(1) != Some(Amount::from_bits(BITS_PER_CREDIT))
        || Amount::from_credits(max_credits)
            != Some(Amount::from_bits(max_credits * BITS_PER_CREDIT))
        || Amount::from_credits(max_credits + 1).is_some()
        || Amount::from_credits(u64::MAX).is_some()
    {
        return fail("from_credits took the wrong decision at 0, 1, or overflow");
    }
    let max_chips = u64::MAX / BITS_PER_CHIP;
    if Amount::from_chips(0) != Some(Amount::ZERO)
        || Amount::from_chips(1) != Some(Amount::from_bits(BITS_PER_CHIP))
        || Amount::from_chips(max_chips) != Some(Amount::from_bits(max_chips * BITS_PER_CHIP))
        || Amount::from_chips(max_chips + 1).is_some()
        || Amount::from_chips(u64::MAX).is_some()
    {
        return fail("from_chips took the wrong decision at 0, 1, or overflow");
    }
    if Amount::from_chips(100) != Amount::from_credits(1) {
        return fail("100 chips was not one credit");
    }

    let zero = Amount::ZERO;
    let one = Amount::from_bits(1);
    let max = Amount::from_bits(u64::MAX);
    if zero.checked_add(zero) != Some(zero)
        || zero.checked_add(one) != Some(one)
        || one.checked_add(one) != Some(Amount::from_bits(2))
        || max.checked_add(zero) != Some(max)
        || Amount::from_bits(u64::MAX - 1).checked_add(one) != Some(max)
    {
        return fail("checked_add refused a sum that fits");
    }
    if max.checked_add(one).is_some() || max.checked_add(max).is_some() {
        return fail("checked_add accepted an overflow");
    }
    if zero.checked_sub(zero) != Some(zero)
        || one.checked_sub(zero) != Some(one)
        || one.checked_sub(one) != Some(zero)
        || max.checked_sub(max) != Some(zero)
        || max.checked_sub(one) != Some(Amount::from_bits(u64::MAX - 1))
    {
        return fail("checked_sub refused a difference that fits");
    }
    if zero.checked_sub(one).is_some() || one.checked_sub(Amount::from_bits(2)).is_some() {
        return fail("checked_sub accepted an underflow");
    }
    if max.saturating_add(zero) != max
        || max.saturating_add(one) != max
        || max.saturating_add(max) != max
        || one.saturating_add(one) != Amount::from_bits(2)
    {
        return fail("saturating_add took the wrong decision at the maximum");
    }

    let cases = [
        (0u64, "0", ".00"),
        (1, "0", ".000001"),
        (10, "0", ".00001"),
        (100_000, "0", ".10"),
        (999_999, "0", ".999999"),
        (1_000_000, "1", ".00"),
        (1_000_001, "1", ".000001"),
        (5_000_000, "5", ".00"),
        (1_284_520_000, "1,284", ".52"),
    ];
    for (bits, whole, frac) in cases {
        let amount = Amount::from_bits(bits);
        let (got_whole, got_frac) = amount.display_parts();
        if got_whole != whole || got_frac != frac {
            return fail("display_parts rounded a bit or dropped a fractional digit");
        }
        if got_frac.len() < 3 {
            return fail("display_parts kept fewer than two fractional digits");
        }
        if amount.format_display() != format!("{got_whole}{got_frac} {TICKER}") {
            return fail("format_display did not use the display parts");
        }
    }
    if Amount::from_bits(1).to_decimal_string() != "0.000001"
        || Amount::ZERO.to_decimal_string() != "0.000000"
        || Amount::from_credits(1).unwrap().to_decimal_string() != "1.000000"
    {
        return fail("the exact decimal form rounded or dropped a digit");
    }
    if Amount::from_bits(1).to_string() != "0.000001 XCR"
        || Amount::from_bits(1_284_520_000).to_string() != "1284.520000 XCR"
    {
        return fail("Display grouped or trimmed an amount");
    }
    if Amount::from_credits(1).unwrap().format_symbolic() != "∀ 1.000000 XCR"
        || Amount::ZERO.format_symbolic() != "∀ 0.000000 XCR"
    {
        return fail("the symbolic form changed");
    }
    for n in [0u64, 1, 999, 1_000, 1_000_000, u64::MAX] {
        let grouped = group_thousands(n);
        let digits: String = grouped.chars().filter(|c| *c != ',').collect();
        if digits != n.to_string()
            || grouped.starts_with(',')
            || grouped.ends_with(',')
            || grouped.contains(",,")
        {
            return fail("thousands grouping changed the digits or the commas");
        }
        let text = n.to_string();
        let mut expect = String::new();
        for (i, c) in text.chars().enumerate() {
            if i > 0 && (text.len() - i).is_multiple_of(3) {
                expect.push(',');
            }
            expect.push(c);
        }
        if grouped != expect {
            return fail("thousands grouping was not every three digits from the right");
        }
    }
    Ok(())
}

fn part_sum(split: FeeSplit) -> Option<u64> {
    split
        .worker_reward
        .bits()
        .checked_add(split.endurance_deposit.bits())
        .and_then(|sum| sum.checked_add(split.burned.bits()))
}

fn fees() -> Result<(), String> {
    for bits in [0u64, 1, 10_000, u64::MAX] {
        let fee = Amount::from_bits(bits);
        let split = FeeSplit::compute(fee);
        let worker = ((bits as u128) * 7_000 / 10_000) as u64;
        let endurance = ((bits as u128) * 1_500 / 10_000) as u64;
        if split.total != fee
            || split.worker_reward.bits() != worker
            || split.endurance_deposit.bits() != endurance
            || split.burned.bits() != bits - worker - endurance
            || part_sum(split) != Some(bits)
            || split.unburned().bits() != worker + endurance
        {
            return fail("a fee split did not conserve every bit");
        }

        let settled = FeeSplit::settle_unburned(split.unburned());
        let unburned = split.unburned().bits();
        let settled_worker = ((unburned as u128) * 7_000 / 8_500) as u64;
        if !settled.burned.is_zero()
            || settled.total != split.unburned()
            || settled.worker_reward.bits() != settled_worker
            || settled.endurance_deposit.bits() != unburned - settled_worker
            || part_sum(settled) != Some(unburned)
        {
            return fail("settling the unburned part burned something or dropped a bit");
        }
        let whole = FeeSplit::settle_unburned(fee);
        let whole_worker = ((bits as u128) * 7_000 / 8_500) as u64;
        if !whole.burned.is_zero()
            || whole.worker_reward.bits() != whole_worker
            || whole.endurance_deposit.bits() != bits - whole_worker
        {
            return fail("settling a whole fee burned something or dropped a bit");
        }

        let charged = FeeSplit::charged_for_seal(fee);
        if !charged.burned.is_zero()
            || charged.unburned() != fee
            || charged.worker_reward != split.worker_reward
            || charged.endurance_deposit.bits() != bits - worker
        {
            return fail("a fee charged for the seal burned something");
        }

        let floor = Amount::from_bits(5);
        let below = FeeSplit::compute_with_supply_guard(fee, Amount::from_bits(4), floor);
        if !below.burned.is_zero()
            || below.worker_reward != split.worker_reward
            || below.endurance_deposit.bits() != endurance + (bits - worker - endurance)
            || part_sum(below) != Some(bits)
        {
            return fail("a supply below the floor did not redirect the burn");
        }
        let at = FeeSplit::compute_with_supply_guard(fee, floor, floor);
        let above = FeeSplit::compute_with_supply_guard(fee, Amount::from_bits(6), floor);
        let zero_floor = FeeSplit::compute_with_supply_guard(fee, Amount::ZERO, Amount::ZERO);
        if at != split || above != split || zero_floor != split {
            return fail("a supply at or above the floor did not keep the burn");
        }
    }
    Ok(())
}

fn endurance() -> Result<(), String> {
    if SecurityEndurancePool::default() != SecurityEndurancePool::new() {
        return fail("a new endurance pool was not empty");
    }
    let mut pool = SecurityEndurancePool::new();
    if !pool.drip_for_epoch().is_zero() || !pool.balance.is_zero() {
        return fail("an empty endurance pool dripped");
    }
    pool.deposit(Amount::from_bits(1));
    let drip = pool.drip_for_epoch();
    if drip != Amount::from_bits(1) || !pool.balance.is_zero() {
        return fail("a one-bit pool did not drip that bit");
    }
    pool.deposit(Amount::from_bits(ENDURANCE_EPOCH_DRIP_DIVISOR));
    let drip = pool.drip_for_epoch();
    if drip != Amount::from_bits(1)
        || pool.balance != Amount::from_bits(ENDURANCE_EPOCH_DRIP_DIVISOR - 1)
    {
        return fail("a pool of one divisor did not drip one bit");
    }
    pool.deposit(Amount::ZERO);
    if pool.balance != Amount::from_bits(ENDURANCE_EPOCH_DRIP_DIVISOR - 1) {
        return fail("a zero deposit changed the pool");
    }

    let mut small = SecurityEndurancePool::new();
    small.deposit(Amount::from_bits(ENDURANCE_EPOCH_DRIP_DIVISOR - 1));
    let before = small.balance.bits();
    let drip = small.drip_for_epoch();
    if drip.bits() < 1 || small.balance.bits() >= before || small.balance.bits() + drip.bits() != before
    {
        return fail("a non-empty pool dripped nothing or did not conserve the balance");
    }

    let mut full = SecurityEndurancePool {
        balance: Amount::from_bits(u64::MAX),
    };
    full.deposit(Amount::from_bits(1));
    if full.balance != Amount::from_bits(u64::MAX) {
        return fail("a full pool grew past the maximum");
    }
    let drip = full.drip_for_epoch();
    if drip.bits() < 1 || full.balance.bits() != u64::MAX - drip.bits() {
        return fail("a full pool's drip did not reduce the balance");
    }
    Ok(())
}

fn expected_base(base: u64, min_fee: u64, utilization_bps: u32) -> u64 {
    let target = 5_000u32;
    let capped = utilization_bps.min(10_000);
    let denom = u128::from(target).saturating_mul(8);
    if capped > target {
        let excess = u128::from(capped - target);
        let delta = (u128::from(base) * excess).checked_div(denom).unwrap_or(0);
        let next = u128::from(base).saturating_add(delta.max(1));
        next.min(u128::from(u64::MAX)) as u64
    } else if capped < target {
        let slack = u128::from(target - capped);
        let mut delta = (u128::from(base) * slack)
            .checked_div(denom)
            .unwrap_or(0)
            .min(u128::from(u64::MAX)) as u64;
        if capped < 2_500 && delta == 0 && base > min_fee {
            delta = 1;
        }
        base.saturating_sub(delta).max(min_fee)
    } else {
        base
    }
}

fn fee_controller() -> Result<(), String> {
    if DynamicFeeController::new_default().base_fee() != Amount::from_bits(100)
        || DynamicFeeController::new_elastic_1bit_floor().base_fee() != Amount::from_bits(100)
    {
        return fail("a fee controller did not start at its base fee");
    }
    for util in [0u32, 2_499, 2_500, 4_999, 5_000, 5_001, 10_000, 10_001, u32::MAX] {
        let mut ctrl = DynamicFeeController::new_default();
        ctrl.on_window_utilization(util);
        if ctrl.base_fee().bits() != expected_base(100, MIN_BASE_FEE_BITS, util) {
            return fail("the fee controller took the wrong step for a window");
        }
    }

    let mut ctrl = DynamicFeeController::new_default();
    let mut base = 100u64;
    for _ in 0..100 {
        if base == MIN_BASE_FEE_BITS {
            break;
        }
        ctrl.on_window_utilization(0);
        base = expected_base(base, MIN_BASE_FEE_BITS, 0);
        if ctrl.base_fee().bits() != base {
            return fail("the default fee diverged on the way to its floor");
        }
    }
    if base != MIN_BASE_FEE_BITS {
        return fail("the default fee did not reach its floor");
    }
    ctrl.on_window_utilization(0);
    if ctrl.base_fee().bits() != MIN_BASE_FEE_BITS {
        return fail("the default fee fell through its floor");
    }

    let mut elastic = DynamicFeeController::new_elastic_1bit_floor();
    let mut base = 100u64;
    for _ in 0..200 {
        if base == 1 {
            break;
        }
        elastic.on_window_utilization(0);
        base = expected_base(base, 1, 0);
        if elastic.base_fee().bits() != base {
            return fail("the elastic fee diverged on the way to one bit");
        }
    }
    if base != 1 {
        return fail("the elastic fee did not reach one bit");
    }
    elastic.on_window_utilization(0);
    if elastic.base_fee().bits() != 1 {
        return fail("the elastic fee fell through one bit");
    }

    let mut rising = DynamicFeeController::new_default();
    let mut base = 100u64;
    for _ in 0..500 {
        if base == u64::MAX {
            break;
        }
        rising.on_window_utilization(10_000);
        base = expected_base(base, MIN_BASE_FEE_BITS, 10_000);
        if rising.base_fee().bits() != base {
            return fail("the fee controller diverged while rising");
        }
    }
    if base != u64::MAX {
        return fail("the fee controller did not reach the maximum base fee");
    }
    rising.on_window_utilization(10_000);
    if rising.base_fee().bits() != u64::MAX {
        return fail("the fee controller left the maximum while utilization stayed full");
    }
    rising.on_window_utilization(0);
    if rising.base_fee().bits() >= u64::MAX || rising.base_fee().bits() < MIN_BASE_FEE_BITS {
        return fail("the fee controller stayed at the maximum when utilization was zero");
    }
    Ok(())
}

fn pocket_same(before: &PocketState, after: &PocketState, what: &str) -> Result<(), String> {
    if before != after {
        return fail(what);
    }
    Ok(())
}

fn accounts() -> Result<(), String> {
    let texts = [
        (
            AccountError::InsufficientBalance {
                available: Amount::ZERO,
                requested: Amount::from_bits(1),
            },
            "insufficient",
        ),
        (
            AccountError::DailyPocketLimitExceeded {
                remaining_today: Amount::ZERO,
                requested: Amount::from_bits(1),
            },
            "daily",
        ),
        (
            AccountError::InvalidNonce {
                expected: 0,
                actual: 1,
            },
            "nonce",
        ),
        (AccountError::AmountOverflow, "overflow"),
        (AccountError::WithdrawalNotFound(1), "not found"),
        (AccountError::ZeroWithdrawalAmount, "zero"),
        (
            AccountError::PendingWithdrawalLimitExceeded { max_pending: 64 },
            "pending",
        ),
    ];
    for (err, word) in texts {
        if !err.to_string().to_ascii_lowercase().contains(word) {
            return fail("an account error described the wrong decision");
        }
    }

    let mut pocket = PocketState::new(Amount::from_bits(10), Amount::from_bits(4));
    if pocket.aux_commitment != Hash32::ZERO || pocket.nonce != 0 {
        return fail("a new pocket was not at nonce zero with an empty spare commitment");
    }
    let before = pocket.clone();
    if pocket.spend_fast(Amount::from_bits(1), 1, 0) != Err(AccountError::InvalidNonce { expected: 0, actual: 1 })
    {
        return fail("a pocket accepted the wrong nonce");
    }
    pocket_same(&before, &pocket, "a bad nonce changed the pocket")?;

    pocket
        .spend_fast(Amount::from_bits(4), 0, 0)
        .map_err(|_| "a pocket refused a debit of exactly the remaining daily limit".to_owned())?;
    if pocket.balance != Amount::from_bits(6)
        || pocket.daily_spent != Amount::from_bits(4)
        || pocket.nonce != 1
        || pocket.current_day != 0
    {
        return fail("a pocket debit did not move the balance, the daily total, and the nonce");
    }
    let before = pocket.clone();
    if !matches!(
        pocket.spend_fast(Amount::from_bits(1), 1, 0),
        Err(AccountError::DailyPocketLimitExceeded { .. })
    ) {
        return fail("a pocket accepted a debit past the daily limit");
    }
    pocket_same(&before, &pocket, "a daily-limit refusal changed the pocket")?;

    pocket
        .spend_fast(Amount::ZERO, 1, 0)
        .map_err(|_| "a pocket refused a zero debit on a full day".to_owned())?;
    if pocket.daily_spent != Amount::from_bits(4) || pocket.nonce != 2 {
        return fail("a zero debit changed the daily total or skipped the nonce");
    }
    pocket
        .spend_fast(Amount::from_bits(4), 2, 1)
        .map_err(|_| "a pocket refused a debit on a new day".to_owned())?;
    if pocket.current_day != 1 || pocket.daily_spent != Amount::from_bits(4) || pocket.balance != Amount::from_bits(2)
    {
        return fail("a new day did not reset the daily total");
    }
    let before = pocket.clone();
    if !matches!(
        pocket.spend_fast(Amount::from_bits(1), 3, 0),
        Err(AccountError::DailyPocketLimitExceeded { .. })
    ) {
        return fail("an earlier day reset the daily total");
    }
    pocket_same(&before, &pocket, "an earlier day changed the pocket")?;

    let mut tight = PocketState::new(Amount::from_bits(1), Amount::from_bits(100));
    let before = tight.clone();
    if !matches!(
        tight.spend_fast(Amount::from_bits(2), 0, 0),
        Err(AccountError::InsufficientBalance { .. })
    ) {
        return fail("a pocket accepted a debit larger than its balance");
    }
    pocket_same(&before, &tight, "an insufficient debit changed the pocket")?;

    let mut odd = PocketState::new(Amount::from_bits(10), Amount::from_bits(4));
    odd.daily_spent = Amount::from_bits(5);
    if !matches!(
        odd.spend_fast(Amount::from_bits(1), 0, 0),
        Err(AccountError::DailyPocketLimitExceeded {
            remaining_today,
            ..
        }) if remaining_today.is_zero()
    ) {
        return fail("a pocket with spent above its limit still had room today");
    }
    odd.spend_fast(Amount::ZERO, 0, 0)
        .map_err(|_| "a pocket refused a zero debit when spent was already above the limit".to_owned())?;

    let mut rich = PocketState::new(Amount::from_bits(u64::MAX), Amount::ZERO);
    let before = rich.clone();
    if rich.credit(Amount::from_bits(1)) != Err(AccountError::AmountOverflow) {
        return fail("a pocket accepted a credit that overflows");
    }
    pocket_same(&before, &rich, "a credit overflow changed the pocket")?;
    rich.balance = Amount::from_bits(1);
    rich.credit(Amount::ZERO)
        .map_err(|_| "a pocket refused a zero credit".to_owned())?;
    rich.credit(Amount::from_bits(1))
        .map_err(|_| "a pocket refused a one-bit credit".to_owned())?;
    if rich.balance != Amount::from_bits(2) {
        return fail("a credit did not add");
    }

    let mut rescue = PocketState::new(Amount::from_bits(5), Amount::ZERO);
    let before = rescue.clone();
    if rescue.rescue_to_own_vault(Amount::from_bits(1), Amount::ZERO, 1)
        != Err(AccountError::InvalidNonce { expected: 0, actual: 1 })
    {
        return fail("a rescue accepted the wrong nonce");
    }
    pocket_same(&before, &rescue, "a bad rescue nonce changed the pocket")?;
    if rescue.rescue_to_own_vault(Amount::ZERO, Amount::ZERO, 0) != Err(AccountError::ZeroWithdrawalAmount)
    {
        return fail("a rescue accepted a zero amount");
    }
    pocket_same(&before, &rescue, "a zero rescue changed the pocket")?;
    if rescue.rescue_to_own_vault(Amount::from_bits(u64::MAX), Amount::from_bits(1), 0)
        != Err(AccountError::AmountOverflow)
    {
        return fail("a rescue accepted an amount that overflows the fee");
    }
    pocket_same(&before, &rescue, "an overflowing rescue changed the pocket")?;
    let mut rescue = PocketState::new(Amount::from_bits(5), Amount::ZERO);
    let before = rescue.clone();
    if !matches!(
        rescue.rescue_to_own_vault(Amount::from_bits(4), Amount::from_bits(2), 0),
        Err(AccountError::InsufficientBalance { .. })
    ) {
        return fail("a rescue of more than the balance was accepted");
    }
    pocket_same(&before, &rescue, "an insufficient rescue changed the pocket")?;
    if rescue.spend_fast(Amount::from_bits(1), 0, 0).is_ok() {
        return fail("a pocket with a zero daily limit accepted a spend");
    }
    rescue
        .rescue_to_own_vault(Amount::from_bits(3), Amount::from_bits(1), 0)
        .map_err(|_| "a rescue was blocked by a zero daily limit".to_owned())?;
    if rescue.balance != Amount::from_bits(1) || rescue.nonce != 1 || !rescue.daily_spent.is_zero() {
        return fail("a rescue did not bypass the daily limit");
    }

    let mut contract = PocketState::new(Amount::from_bits(10), Amount::from_bits(4));
    contract.nonce = 7;
    contract
        .debit_contract(Amount::from_bits(4), 0)
        .map_err(|_| "a contract debit of the daily limit was refused".to_owned())?;
    if contract.nonce != 7 || contract.balance != Amount::from_bits(6) {
        return fail("a contract debit changed the nonce or the wrong balance");
    }
    let before = contract.clone();
    if !matches!(
        contract.debit_contract(Amount::from_bits(1), 0),
        Err(AccountError::DailyPocketLimitExceeded { .. })
    ) {
        return fail("a contract debit passed the daily limit");
    }
    pocket_same(&before, &contract, "a refused contract debit changed the pocket")?;
    contract
        .debit_contract(Amount::from_bits(4), 2)
        .map_err(|_| "a contract debit on a new day was refused".to_owned())?;
    if contract.current_day != 2 || contract.nonce != 7 || contract.daily_spent != Amount::from_bits(4)
    {
        return fail("a contract debit on a new day did not reset the daily total");
    }
    let mut contract = PocketState::new(Amount::from_bits(1), Amount::from_bits(100));
    if !matches!(
        contract.debit_contract(Amount::from_bits(2), 0),
        Err(AccountError::InsufficientBalance { .. })
    ) {
        return fail("a contract debit larger than the balance was accepted");
    }

    vaults()?;
    Ok(())
}

fn vault_same(before: &VaultState, after: &VaultState, what: &str) -> Result<(), String> {
    if before != after {
        return fail(what);
    }
    Ok(())
}

fn vaults() -> Result<(), String> {
    let root = Hash32::from_bytes([9; 32]);
    let dest = Address::from_bytes([4; 32]);
    let vault = VaultState::new(Amount::from_bits(10), 10, 2, root);
    if vault.balance != Amount::from_bits(10)
        || vault.timelock_ms != 10
        || vault.guardian_threshold != 2
        || vault.pq_guardian_root != root
        || vault.next_withdrawal_id != 1
        || !vault.pending.is_empty()
    {
        return fail("a new vault did not keep the values it was given");
    }

    let mut vault = VaultState::new(Amount::from_bits(10), 10, 1, root);
    let before = vault.clone();
    if vault.queue_withdrawal(dest, Amount::ZERO, 0) != Err(AccountError::ZeroWithdrawalAmount) {
        return fail("a vault accepted a zero withdrawal");
    }
    vault_same(&before, &vault, "a zero withdrawal changed the vault")?;
    if !matches!(
        vault.queue_withdrawal(dest, Amount::from_bits(11), 0),
        Err(AccountError::InsufficientBalance { .. })
    ) {
        return fail("a vault accepted a withdrawal larger than its balance");
    }
    vault_same(&before, &vault, "an insufficient withdrawal changed the vault")?;

    let mut vault = VaultState::new(Amount::from_bits(10), 1, 1, root);
    let before = vault.clone();
    if vault.queue_withdrawal(dest, Amount::from_bits(1), u64::MAX) != Err(AccountError::AmountOverflow)
    {
        return fail("a vault accepted an unlock time that overflows");
    }
    vault_same(&before, &vault, "an overflowing unlock time changed the vault")?;
    vault.next_withdrawal_id = u64::MAX;
    let before = vault.clone();
    if vault.queue_withdrawal(dest, Amount::from_bits(1), 0) != Err(AccountError::AmountOverflow) {
        return fail("a vault accepted a withdrawal id that overflows");
    }
    vault_same(&before, &vault, "an overflowing withdrawal id changed the vault")?;

    let mut vault = VaultState::new(Amount::from_bits(64), 1, 1, root);
    let first = vault
        .queue_withdrawal(dest, Amount::from_bits(1), 0)
        .map_err(|_| "the first withdrawal was refused".to_owned())?;
    let second = vault
        .queue_withdrawal(dest, Amount::from_bits(1), 10)
        .map_err(|_| "the second withdrawal was refused".to_owned())?;
    if first != 1 || second != 2 || vault.next_withdrawal_id != 3 || vault.balance != Amount::from_bits(62)
    {
        return fail("withdrawal ids did not start at 1");
    }
    if vault.pending[0].unlock_at_ms != 1 || vault.pending[1].unlock_at_ms != 11 {
        return fail("a withdrawal did not unlock at now plus the timelock");
    }
    if !vault.release_matured(0).is_empty() || vault.pending.len() != 2 {
        return fail("a vault released a withdrawal before its unlock time");
    }
    let matured = vault.release_matured(1);
    if matured.len() != 1 || matured[0].id != 1 || vault.pending.len() != 1 || vault.pending[0].id != 2 {
        return fail("a vault did not release exactly the withdrawals whose unlock time had arrived");
    }
    if vault.balance != Amount::from_bits(62) {
        return fail("releasing a withdrawal returned its amount to the vault");
    }
    let rest = vault.release_matured(11);
    if rest.len() != 1 || !vault.pending.is_empty() {
        return fail("a vault kept a withdrawal whose unlock time had arrived");
    }
    if !vault.release_matured(11).is_empty() {
        return fail("an empty vault released a withdrawal");
    }

    let mut vault = VaultState::new(Amount::from_bits(3), 0, 1, root);
    let id = vault
        .queue_withdrawal(dest, Amount::from_bits(2), 5)
        .map_err(|_| "a zero-timelock withdrawal was refused".to_owned())?;
    if vault.pending[0].unlock_at_ms != 5 {
        return fail("a zero timelock did not unlock at the current time");
    }
    let restored = vault
        .emergency_cancel(id)
        .map_err(|_| "cancelling a withdrawal was refused".to_owned())?;
    if restored != Amount::from_bits(2) || vault.balance != Amount::from_bits(3) || !vault.pending.is_empty()
    {
        return fail("cancelling a withdrawal did not restore its amount");
    }
    if vault.emergency_cancel(id) != Err(AccountError::WithdrawalNotFound(id)) {
        return fail("cancelling a missing withdrawal succeeded");
    }
    if vault.emergency_cancel(0) != Err(AccountError::WithdrawalNotFound(0)) {
        return fail("cancelling id zero succeeded on an empty vault");
    }

    let mut vault = VaultState::new(Amount::from_bits(4), 0, 1, root);
    let id = vault
        .queue_withdrawal(dest, Amount::from_bits(4), 0)
        .map_err(|_| "queueing the whole balance was refused".to_owned())?;
    vault.balance = Amount::from_bits(u64::MAX);
    let before_balance = vault.balance;
    let before_pending = vault.pending.clone();
    if vault.emergency_cancel(id) != Err(AccountError::AmountOverflow)
        || vault.balance != before_balance
        || vault.pending != before_pending
    {
        return fail("vault cancel overflow did not keep both the balance and the withdrawal");
    }

    let mut vault = VaultState::new(
        Amount::from_bits(MAX_PENDING_VAULT_WITHDRAWALS as u64 + 1),
        1,
        1,
        root,
    );
    for _ in 0..MAX_PENDING_VAULT_WITHDRAWALS {
        vault
            .queue_withdrawal(dest, Amount::from_bits(1), 0)
            .map_err(|_| "a withdrawal under the cap was refused".to_owned())?;
    }
    let before = vault.clone();
    if vault.queue_withdrawal(dest, Amount::from_bits(1), 0)
        != Err(AccountError::PendingWithdrawalLimitExceeded {
            max_pending: MAX_PENDING_VAULT_WITHDRAWALS,
        })
    {
        return fail("a vault accepted a withdrawal past the pending cap");
    }
    vault_same(&before, &vault, "a cap refusal changed the vault")?;
    if vault.release_matured(1).len() != MAX_PENDING_VAULT_WITHDRAWALS || !vault.pending.is_empty() {
        return fail("a vault did not release every matured withdrawal at the cap");
    }
    vault
        .queue_withdrawal(dest, Amount::from_bits(1), 2)
        .map_err(|_| "a vault refused a withdrawal after the queue had emptied".to_owned())?;
    Ok(())
}

fn allocation(byte: u8, bps: u16, kem: usize) -> LegacyAllocation {
    LegacyAllocation {
        destination: Address::from_bytes([byte; 32]),
        share_bps: bps,
        ephemeral_pub: [0; 32],
        view_tag: 0,
        kem_ciphertext: vec![0; kem],
        sealed_note: [0; LEGACY_NOTE_SEALED_BYTES],
    }
}

fn policy(
    allocations: Vec<LegacyAllocation>,
    deeds: u8,
    inactivity: u64,
    grace: u64,
) -> LegacySplitPolicy {
    LegacySplitPolicy {
        owner: Address::from_bytes([1; 32]),
        allocations,
        inactivity_epochs: inactivity,
        grace_epochs: grace,
        deeds_recipient_index: deeds,
        pool_owner_commitment: Hash32::ZERO,
    }
}

fn legacy_text(err: LegacyPolicyError, word: &str) -> Result<(), String> {
    if !err.to_string().contains(word) {
        fail("a legacy-policy error described the wrong decision")
    } else {
        Ok(())
    }
}

fn conserved(parts: &[(Address, Amount)], total: u64) -> bool {
    parts.iter().map(|(_, amount)| amount.bits() as u128).sum::<u128>() == u128::from(total)
}

fn legacy() -> Result<(), String> {
    legacy_text(LegacyPolicyError::EmptyRecipients, "at least 1")?;
    legacy_text(LegacyPolicyError::TooManyRecipients, "at most")?;
    legacy_text(LegacyPolicyError::ZeroShareBps, "at least 1 bps")?;
    legacy_text(
        LegacyPolicyError::ShareBpsSumMismatch { actual_sum: 2 },
        "2",
    )?;
    legacy_text(LegacyPolicyError::InvalidDeedsRecipientIndex, "deeds")?;
    legacy_text(LegacyPolicyError::InvalidKemCiphertextLen, "kem")?;
    legacy_text(LegacyPolicyError::InactivityWindowOutOfBounds, "inactivity")?;
    legacy_text(LegacyPolicyError::GraceWindowOutOfBounds, "grace")?;

    let window = |p: &LegacySplitPolicy| p.validate(1, 2, 0, 0);
    if window(&policy(Vec::new(), 0, 1, 0)) != Err(LegacyPolicyError::EmptyRecipients) {
        return fail("an empty legacy policy was accepted");
    }
    let too_many = vec![allocation(2, 1, 0); 33];
    if window(&policy(too_many, 0, 1, 0)) != Err(LegacyPolicyError::TooManyRecipients) {
        return fail("a legacy policy accepted more than 32 recipients");
    }
    if window(&policy(vec![allocation(2, 10_000, 0)], 1, 1, 0))
        != Err(LegacyPolicyError::InvalidDeedsRecipientIndex)
    {
        return fail("a legacy policy accepted a deeds index past the recipients");
    }
    if window(&policy(vec![allocation(2, 10_000, 0)], 0, 0, 0))
        != Err(LegacyPolicyError::InactivityWindowOutOfBounds)
        || window(&policy(vec![allocation(2, 10_000, 0)], 0, 3, 0))
            != Err(LegacyPolicyError::InactivityWindowOutOfBounds)
    {
        return fail("a legacy policy accepted an inactivity window outside its bounds");
    }
    if window(&policy(vec![allocation(2, 10_000, 0)], 0, 1, 1))
        != Err(LegacyPolicyError::GraceWindowOutOfBounds)
    {
        return fail("a legacy policy accepted a grace window outside its bounds");
    }
    if window(&policy(vec![allocation(2, 0, 0)], 0, 1, 0)) != Err(LegacyPolicyError::ZeroShareBps) {
        return fail("a legacy policy accepted a zero share");
    }
    for kem in [1usize, LEGACY_KEM_CT_BYTES - 1, LEGACY_KEM_CT_BYTES + 1] {
        if window(&policy(vec![allocation(2, 10_000, kem)], 0, 1, 0))
            != Err(LegacyPolicyError::InvalidKemCiphertextLen)
        {
            return fail("a legacy policy accepted a kem ciphertext of the wrong length");
        }
    }
    if window(&policy(vec![allocation(2, 1, 0), allocation(3, 1, 0)], 0, 1, 0))
        != Err(LegacyPolicyError::ShareBpsSumMismatch { actual_sum: 2 })
    {
        return fail("a legacy policy accepted shares that do not total 100%");
    }

    let one = policy(vec![allocation(2, 10_000, 0)], 0, 1, 0);
    let two = policy(
        vec![
            allocation(2, 6_000, 0),
            allocation(3, 4_000, LEGACY_KEM_CT_BYTES),
        ],
        1,
        2,
        0,
    );
    if window(&one).is_err() || window(&two).is_err() {
        return fail("a legacy policy at the window boundary was refused");
    }
    if one.validate(1, 1, 0, 0).is_err() || one.validate(0, u64::MAX, 0, u64::MAX).is_err() {
        return fail("a legacy policy inside an inclusive window was refused");
    }
    for bits in [0u64, 1, u64::MAX] {
        let parts = one
            .split_amount(Amount::from_bits(bits))
            .ok_or_else(|| "a one-recipient split was refused".to_owned())?;
        if parts.len() != 1 || parts[0].1.bits() != bits || !conserved(&parts, bits) {
            return fail("a one-recipient split did not pay the whole amount");
        }
        let parts = two
            .split_amount(Amount::from_bits(bits))
            .ok_or_else(|| "a two-recipient split was refused".to_owned())?;
        if !conserved(&parts, bits) {
            return fail("a two-recipient split did not conserve the amount");
        }
    }
    let uneven = policy(vec![allocation(2, 1, 0), allocation(3, 9_999, 0)], 0, 1, 0);
    let parts = uneven
        .split_amount(Amount::from_bits(1))
        .ok_or_else(|| "a one-bit split was refused".to_owned())?;
    if parts[0].1.bits() != 1 || !parts[1].1.is_zero() {
        return fail("a one-bit remainder did not go to the first recipient");
    }
    if policy(Vec::new(), 0, 1, 0)
        .split_amount(Amount::from_bits(1))
        .is_some()
    {
        return fail("an empty legacy policy produced a split");
    }

    if split_bits_by_bps(1, &[]).is_some()
        || split_bits_by_bps(1, &[1u16; 33]).is_some()
        || split_bits_by_bps(1, &[0, 10_000]).is_some()
        || split_bits_by_bps(1, &[9_999]).is_some()
        || split_bits_by_bps(1, &[10_001]).is_some()
    {
        return fail("split_bits_by_bps accepted an empty, oversized, zero, or uneven list");
    }
    for bits in [0u64, 1, 2, u64::MAX] {
        let parts = split_bits_by_bps(bits, &[10_000]).ok_or_else(|| "a whole-share split was refused".to_owned())?;
        if parts != [bits] {
            return fail("a 100% share did not receive the whole amount");
        }
        let parts = split_bits_by_bps(bits, &[5_000, 5_000])
            .ok_or_else(|| "an even split was refused".to_owned())?;
        if parts.iter().map(|p| *p as u128).sum::<u128>() != u128::from(bits) {
            return fail("an even split did not conserve the amount");
        }
    }
    if split_bits_by_bps(1, &[1, 9_999]) != Some(vec![1, 0]) {
        return fail("split_bits_by_bps did not give a one-bit remainder to the first share");
    }
    Ok(())
}

fn identity() -> Result<(), String> {
    if Hash32::default() != Hash32::ZERO || Hash32::ZERO.leading_zeros() != 256 {
        return fail("the zero hash did not have 256 leading zero bits");
    }
    if Hash32::from_bytes([0x80; 32]).leading_zeros() != 0
        || Hash32::from_bytes({
            let mut b = [0u8; 32];
            b[0] = 0x01;
            b
        })
        .leading_zeros()
            != 7
        || Hash32::from_bytes({
            let mut b = [0u8; 32];
            b[1] = 0x0f;
            b
        })
        .leading_zeros()
            != 12
        || Hash32::from_bytes({
            let mut b = [0u8; 32];
            b[1] = 0x80;
            b
        })
        .leading_zeros()
            != 8
    {
        return fail("leading zero bits were counted in the wrong byte");
    }
    let bytes = [0xabu8; 32];
    let hash = Hash32::from_bytes(bytes);
    if hash.as_bytes() != &bytes || hash.to_hex() != hex_encode(&bytes) || hash.to_string() != hash.to_hex()
    {
        return fail("a hash hex form did not match the bytes");
    }
    if format!("{hash:?}") != "Hash32(abababababababab)" {
        return fail("a hash debug form was not the first eight bytes");
    }

    if Address::default() != Address::from_bytes([0; 32]) {
        return fail("the default address was not zero");
    }
    let address = Address::from_bytes(bytes);
    if address.as_bytes() != &bytes
        || address.short_hex() != "abababababab"
        || address.short_hex().len() != 12
        || address.to_hex() != hex_encode(&bytes)
        || address.to_string() != address.to_hex()
        || format!("{address:?}") != "Address(abababababab)"
    {
        return fail("an address hex form did not match its first or its full bytes");
    }
    if Address::from_bytes([0; 32]).short_hex() != "0".repeat(12) {
        return fail("the zero address did not shorten to zeros");
    }

    if EpochId::default() != EpochId(0) || !(EpochId(0) < EpochId(1)) || !(EpochId(1) < EpochId(u64::MAX))
    {
        return fail("epoch order did not put zero before one before the maximum");
    }

    let genesis = Hash32::from_bytes([1; 32]);
    let domain = ChainDomain::new("xcr-mainnet-2027", genesis);
    if domain != ChainDomain::new("xcr-mainnet-2027", genesis)
        || domain == ChainDomain::new("xcr-devnet-local", genesis)
        || domain == ChainDomain::new("xcr-mainnet-2027", Hash32::ZERO)
    {
        return fail("chain-domain equality ignored the chain id or the genesis");
    }

    let commitments = [
        StateCommitment::V1_256(Hash32::ZERO),
        StateCommitment::V1_256(Hash32::from_bytes([0x11; 32])),
        StateCommitment::V2_384([0; 48]),
        StateCommitment::V2_384([0x22; 48]),
        StateCommitment::V3_512([0; 64]),
        StateCommitment::V3_512([0x33; 64]),
    ];
    for commitment in commitments {
        let bytes = commitment.to_bytes();
        let width = match commitment {
            StateCommitment::V1_256(_) => (StateCommitment::TAG_V1_256, 33usize, 256u16),
            StateCommitment::V2_384(_) => (StateCommitment::TAG_V2_384, 49, 384),
            StateCommitment::V3_512(_) => (StateCommitment::TAG_V3_512, 65, 512),
        };
        if bytes.len() != width.1 || bytes.first() != Some(&width.0) || commitment.bit_width() != width.2
        {
            return fail("a state commitment wrote the wrong tag or width");
        }
        if StateCommitment::from_bytes(&bytes) != Some(commitment) {
            return fail("a state commitment did not round-trip");
        }
        if StateCommitment::from_bytes(&bytes[..bytes.len() - 1]).is_some()
            || StateCommitment::from_bytes(&{
                let mut extra = bytes.clone();
                extra.push(0);
                extra
            })
            .is_some()
        {
            return fail("a state commitment accepted a short or a long body");
        }
    }
    if StateCommitment::from_bytes(&[]).is_some()
        || StateCommitment::from_bytes(&[0]).is_some()
        || StateCommitment::from_bytes(&[4, 0]).is_some()
        || StateCommitment::from_bytes(&[99, 0]).is_some()
        || StateCommitment::from_bytes(&[StateCommitment::TAG_V1_256]).is_some()
    {
        return fail("a state commitment accepted an empty buffer or a bad tag");
    }

    let none = CredchipStatus::default();
    if none.active_dots() != 0 {
        return fail("a blank credchip had an active dot");
    }
    for status in [
        CredchipStatus {
            pocket_active: true,
            ..none
        },
        CredchipStatus {
            vault_shielded: true,
            ..none
        },
        CredchipStatus {
            zk_proof_synced: true,
            ..none
        },
        CredchipStatus {
            node_earning: true,
            ..none
        },
    ] {
        if status.active_dots() != 1 {
            return fail("one credchip flag did not count as one dot");
        }
    }
    let all = CredchipStatus {
        pocket_active: true,
        vault_shielded: true,
        zk_proof_synced: true,
        node_earning: true,
    };
    if all.active_dots() != 4 {
        return fail("four credchip flags did not count as four dots");
    }

    let fast = Transaction {
        id: Hash32::from_bytes([2; 32]),
        kind: TransactionKind::FastTransfer {
            from: Address::from_bytes([3; 32]),
            to_stealth: Address::from_bytes([4; 32]),
            stealth_view_tag: 1,
            amount: Amount::from_bits(1),
            fee: Amount::from_bits(10),
            nonce: 0,
            commitment: Hash32::ZERO,
            innocence_nullifier: None,
        },
        signature_bytes: Vec::new(),
    };
    if !fast.is_single_owner_fast_path() || fast.fee() != Amount::from_bits(10) {
        return fail("a fast transfer was not a fast path or hid its fee");
    }
    let mut with_null = fast.clone();
    if let TransactionKind::FastTransfer {
        innocence_nullifier,
        fee,
        ..
    } = &mut with_null.kind
    {
        *innocence_nullifier = Some(Hash32::from_bytes([5; 32]));
        *fee = Amount::ZERO;
    }
    if !with_null.is_single_owner_fast_path() || !with_null.fee().is_zero() {
        return fail("a fast transfer with a nullifier changed path");
    }
    let queued = Transaction {
        id: Hash32::ZERO,
        kind: TransactionKind::VaultQueueWithdrawal {
            vault_owner: Address::from_bytes([6; 32]),
            destination: Address::from_bytes([7; 32]),
            amount: Amount::from_bits(1),
            fee: Amount::from_bits(1),
            nonce: 0,
        },
        signature_bytes: vec![1],
    };
    let cancelled = Transaction {
        id: Hash32::ZERO,
        kind: TransactionKind::VaultEmergencyCancel {
            vault_owner: Address::from_bytes([6; 32]),
            withdrawal_id: 1,
            fee: Amount::ZERO,
            nonce: 1,
        },
        signature_bytes: Vec::new(),
    };
    if queued.is_single_owner_fast_path()
        || cancelled.is_single_owner_fast_path()
        || queued.fee() != Amount::from_bits(1)
        || !cancelled.fee().is_zero()
    {
        return fail("a vault transaction was treated as a fast path or hid its fee");
    }
    let phase = MonetaryPhase::Phase1Bootstrap {
        epoch: EpochId(0),
        circulating_supply: Amount::ZERO,
        total_burned: Amount::from_bits(1),
    };
    if !matches!(
        phase,
        MonetaryPhase::Phase1Bootstrap {
            epoch: EpochId(0),
            ..
        }
    ) {
        return fail("the monetary phase was not the bootstrap phase");
    }

    let sample = [0xdeu8, 0xad, 0xbe, 0xef];
    if hex_encode(&sample) != "deadbeef" || decode_hex_array::<4>("deadbeef") != Some(sample) {
        return fail("type hex did not round-trip lowercase");
    }
    if decode_hex_array::<4>("DEADBEEF") != Some(sample)
        || decode_hex_array::<4>("DeadBeef") != Some(sample)
        || decode_hex_vec("DEADBEEF").as_deref() != Some(&sample[..])
        || decode_hex_vec("DeadBeef").as_deref() != Some(&sample[..])
    {
        return fail("type hex refused uppercase or mixed case");
    }
    if decode_hex_vec("").as_deref() != Some(&[][..]) || decode_hex_array::<0>("") != Some([]) {
        return fail("type hex refused an empty string");
    }
    if decode_hex_vec("abc").is_some()
        || decode_hex_array::<4>("deadbee").is_some()
        || decode_hex_array::<0>("00").is_some()
    {
        return fail("type hex accepted an odd length or a length mismatch");
    }
    if decode_hex_vec("zz").is_some()
        || decode_hex_vec("0g").is_some()
        || decode_hex_vec("g0").is_some()
        || decode_hex_array::<4>("deadbeeg").is_some()
    {
        return fail("type hex accepted a bad digit");
    }
    if decode_hex_vec("0123456789abcdef")
        != Some(vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
        || decode_hex_vec("0123456789ABCDEF")
            != Some(vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
    {
        return fail("type hex refused a digit in 0-9 or a-f or A-F");
    }
    let mut appended = String::from("x");
    hex_encode_into(&mut appended, &sample);
    if appended != "xdeadbeef" {
        return fail("type hex_encode_into did not append");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
