<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Supply management: the network-set supply line

**Applies to:** `core-0.5.5` · **Last updated:** 4 December 2026 · **Decided by Sam, 2026-12-04**

Credits keeps the whitepaper's money rules unchanged: the issuance curve (100 XCR an epoch, its bonus above a 5 XCR tail halving every 525,600 epochs) and the `70 / 15 / 15` fee split ([WHITEPAPER.md](WHITEPAPER.md) §5.1, [CONSENSUS_PONC.md](CONSENSUS_PONC.md) §5). This document specifies the one rule added on top of them, the **supply line**. The line stops the 15% fee burn from shrinking supply below one year of the fees the network actually pays. It replaces the earlier fixed supply floor (a share of everything ever issued), and it comes only from state every node agrees on at a seal. No person picks or tunes it.

The rule is safeguard 16 in [LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md) and claim CLAIM-SAFE-16 in [CLAIMS.md](CLAIMS.md).

## 1. The problem

Every fee burns 15%. Issuance settles at a tail of 5 XCR an epoch. So once fees pass about 33.33 XCR an epoch, the burn outruns issuance and supply shrinks. Without a guard, the long-horizon simulator shows supply falling to about 2.7 M XCR within 30 years under 100 XCR of fees an epoch, with only about 33,000 XCR still circulating outside the Security Endurance Pool.

The guard that came before was a fixed floor: no burning while supply was below half of everything ever issued (`supply_floor_bps = 5,000`). Its level was a number someone picked, it did not depend on how the network is used, and it switched the burn off all at once.

## 2. The rule

A seal settles the fees `U` of its epoch. Every node that applies it agrees on three values:
- `S`, the supply the seal finds before its own operations run: everything issued less everything burned, with the pool and the unsettled fees included (`SupplyBeforeSeal`, `crates/xcr-kernel/src/seal.rs`);
- `M`, the seal's own issuance;
- `A`, the fee year, which the ledger keeps.

The rule uses only these values.

1. **The line is one year of fees.** The ledger keeps `A`, an exponential moving sum of the fees each seal settles, updated at every seal:

   $$A' = A - \lfloor A / Y \rfloor + U, \qquad Y = 525{,}600 \text{ epochs}.$$

   Under steady fees `f` an epoch, `A` settles at `f · Y`, the fees the network pays in a year. The line is `L = A` as the seal finds it, before its own update. A new network starts with `A = 0`.

2. **The burn tapers as supply nears the line** (`FeeSplit::compute_with_supply_line`, `crates/xcr-types/src/fees.rs`). The seal splits `U` by `FeeSplit::compute`: workers `U_w`, the pool `U_p`, and the burn share `B = U − U_w − U_p`. Workers always keep `U_w` (70%) and the pool always keeps `U_p` (15%). Of the burn share `B`:
   - the part that offsets this epoch's issuance, `O = min(B, M)`, **always burns**;
   - the part beyond it, which would shrink supply, burns in proportion to how far supply stands above the line:

     $$\text{burned} = O + \left\lfloor \frac{(B - O)\cdot \max(0,\ S - L)}{S} \right\rfloor \quad (\text{and } O \text{ when } S = 0);$$
   - whatever does not burn, `B − burned`, goes to the Security Endurance Pool.

   Far above the line (`S ≫ L`), the full 15% burns. At or below it, fees offset issuance and never shrink supply. In between, the burn changes continuously, with no switch.

3. **Integer arithmetic.** `A` and the product `(B − O)·(S − L)` are `u128`. `A` peaks at a year of the largest possible fees: fees can't exceed what circulates, so `A < S · Y < 2^{64} · 2^{20}`, which fits easily. Money is conserved to the bit: `U_w + U_p + (B − burned) + burned = U`.

4. **Agreed at the seal.** The seal of epoch `E` commits to the fee year after it, `A'`. Its body digest appends `A'` as 16 little-endian bytes (`XCR.MESH.SEAL_BODY.V2`), so the seal's id and certificate commit to it. Every validator derives `A'` again from the `A` the seal before left and the fees this seal settles, and votes only for a seal that names the same value. A node applying the seal records `A'` in its ledger (`SetFeeYear`, WAL tag 58). A node that syncs a snapshot receives `A` with the contract state and checks it against the body of the seal the snapshot follows.

5. **Where fees burn.** As with the floor before it, on a network with the line, fees burn at the seal, never when they are charged. Every handler and sealed operation charges a fee whole (`charge_split`, `crates/xcr-ops/src/lib.rs`), and the seal splits the epoch's fees with the line. So supply changes only at seals, and every node that has applied the same seals compares the same `S` with the same `L`.

6. **Where it applies.** Mainnet from Epoch 0. The practice network from epoch 1,000,000 (`PRACTICE_SUPPLY_FLOOR_EPOCH`, its rule version 2); every practice node must run a release that knows it before then. The local development network burns the full 15% when fees are charged, as the whitepaper states. The rule table holds a flag for it (`supply_line: bool`) with no value to tune.

## 3. Why one year of fees, and why `Y`

- **A year of fees is what the network spends to use itself.** If supply fell below it, the whole money stock would turn over into fees within a year. A fee load of 1 a year is a dimensionless bound: it comes from the ratio of two agreed quantities, not from a chosen share.
- **`Y` is the protocol's own clock, not a new number.** The issuance bonus halves every 525,600 epochs, and the Security Endurance Pool releases 1/525,600 of its balance each epoch (`ENDURANCE_EPOCH_DRIP_DIVISOR`). Measuring the line over the same year keeps all three on one time constant.
- **Settled fees are the agreed record of use.** Instant payments are final by committee certificate and aren't ordered by seals, so nodes don't agree on a count of payments, accounts or volume at a seal. A line built on those would split consensus. Every payment that counts pays a fee, and every node agrees on the fees a seal settles. Free transfers pay none, so they can't move the line.
- **The pool is not an input.** It already receives everything the line keeps from burning. Making the line depend on the pool as well would add a second feedback loop and no protection.

## 4. Proofs

**It never overshoots.** Above the line (`S > L`), the burn beyond issuance is at most `(B − O)(S − L)/S`. Supply after the seal is therefore at least

$$S + M - O - (B - O)\frac{S - L}{S} \;\ge\; S - (S - L) = L,$$

because `M ≥ O` and `B − O ≤ S` (fees never exceed what circulates). So supply approaches the line from above monotonically, like a first-order system, and never crosses it. At or below the line, the burn is at most `M`, so supply never falls. The line itself is a one-year moving sum and moves smoothly. Supply and line can swap sides only when demand changes (a surge lifts the line, a collapse lowers it), never back and forth on their own.

**It never oscillates on its own.** Under constant demand, the yearly change in supply keeps one sign for the whole run. Every sign change in the simulations below comes from demand switching, and the same changes happen with no guard at all.

**Spam can't stop the burn.** Raising fees raises the line, but the most a higher line can do is stop the *net* shrinking of supply. The burn that offsets issuance, `min(B, M)`, burns whatever the line is, and every fee a spammer pays carries its own 15% burn share up to that offset. To lift the line by `X`, a spammer pays about `X` more in fees over a year, and at least 30% of that leaves the spammer even when they are the only worker: 15% to the pool, which drips to every worker over years, and 15% burned or pooled. Workers keep exactly 70%, so spamming your own fees never pays. Lowering the line to force a bigger burn would mean stopping other people from paying fees, which no one can do.

The simulator checks every epoch, over 525.6 M epochs a run, that:
- the burn is between `min(B, M)` and `B`;
- supply never falls below `min(S, L)`;
- money is conserved to the bit;
- nothing overflows.

None of these checks failed in any scenario.

## 5. Simulation: 1,000 years under the line

`crates/xcr-sim` steps every epoch with the node's own functions (the issuance curve, `FeeSplit::compute_with_supply_line`, the pool's drip) and checks conservation every epoch. Supply is everything issued less everything burned, the pool included. The fixed floor it replaces is shown for comparison.

| Scenario | Guard | Supply y30 | y100 | y300 | y1000 | Lowest supply | Line at y1000 | Taper first engages | Lowest supply / line |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: |
| Silent | none / floor / line | 178.7 M | 362.7 M | 888.3 M | 2,727.9 M | 52.6 M | 0 | never | n/a |
| Steady (1 XCR an epoch) | none / floor / line | 176.3 M | 354.8 M | 864.6 M | 2,649.0 M | 52.5 M | 0.5 M | never | 158 |
| Growth (0.1 XCR doubling every decade to 1,000 XCR) | none | 178.2 M | 282.0 M | 2.7 M | 2.7 M | 2.7 M | n/a | n/a | n/a |
| | floor (50%) | 178.2 M | 282.0 M | 444.1 M | 1,363.9 M | 52.6 M | 1,363.9 M | year 113 | 1.000 |
| | **line** | 178.2 M | 283.3 M | 169.3 M | 169.3 M | 52.6 M | 525.6 M | year 91 | 0.322 (line above supply: burn = issuance, supply flat) |
| Boom and bust (decades of 50 XCR, then none) | none | 99.9 M | 165.6 M | 297.0 M | 756.9 M | 48.6 M | n/a | n/a | n/a |
| | floor (50%) | 99.9 M | 194.5 M | 457.3 M | 1,377.1 M | 48.6 M | 1,363.9 M | year 50 | 1.000 |
| | **line** | 103.9 M | 176.3 M | 321.3 M | 802.4 M | 48.6 M | 0 (quiet decade) | year 7 | 2.93 |
| Burn outruns issuance (100 XCR an epoch for ever) | none | 2.7 M | 2.7 M | 2.7 M | 2.7 M | 2.7 M | n/a | n/a | n/a |
| | floor (50%) | 89.4 M | 181.3 M | 444.1 M | 1,363.9 M | 44.7 M | 1,363.9 M | year 8 | 1.000 |
| | **line** | 54.9 M | 52.6 M | 52.6 M | 52.6 M | 44.7 M | 52.6 M | year 5 | 1.000 |
| Collapse and recovery (100 XCR for a century, none for the next, then 100 XCR) | none | 2.7 M | 2.7 M | 2.7 M | 2.7 M | 2.7 M | n/a | n/a | n/a |
| | floor (50%) | 89.4 M | 181.3 M | 444.1 M | 1,363.9 M | 44.7 M | 1,363.9 M | year 8 | 1.000 |
| | **line** | 54.9 M | 52.6 M | 54.2 M | 52.6 M | 44.7 M | 52.6 M | year 5 | 1.000 |
| Spam to stop the burn (as above, plus 1,000 XCR an epoch one year in ten) | none | 2.7 M | 2.7 M | 2.7 M | 2.7 M | 2.7 M | n/a | n/a | n/a |
| | floor (50%) | 89.4 M | 181.3 M | 444.1 M | 1,363.9 M | 44.7 M | 1,363.9 M | year 8 | 1.000 |
| | **line** | 58.5 M | 53.1 M | 52.6 M | 52.6 M | 44.7 M | 182.9 M | year 5 | 0.288 (line lifted by spam: burn = issuance) |

- **Ordinary demand is untouched.** Silent and steady are bit-identical with and without the line.
- **Collapse and recovery.** During the quiet century the line decays and supply grows by the tail. When demand returns, the line climbs back to a year of fees within a few years, and supply comes down to it smoothly over the following decades (54.2 M at year 300, 52.6 M by year 1,000), never below it.
- **Spam.** A spammer paying an extra 1,000 XCR an epoch for one year in ten (about 525 M XCR of fees each time) held supply only about 3.6 M XCR higher at year 30 than without the spam, and made no difference after that.
- **The trade-off accepted.** Under demand that never stops outrunning issuance, the line holds supply at one year of fees (52.6 M XCR at 100 XCR an epoch), with the burn exactly offsetting issuance. The fixed floor kept more supply in absolute terms, but at a level nobody could justify from how the network is used.

## 6. The designs compared

Five ways of managing supply were compared over 1,000 years before this rule was chosen:

| Design | What it does | Changes the whitepaper? |
| :--- | :--- | :--- |
| **A (chosen)** | The whitepaper's issuance and 70/15/15 split, plus the supply line above | No. It only sends part of the 15% burn to the pool while supply is at or below a year of fees |
| B | A congestion-tracking burn, like EIP-1559's base fee: the burn share is `15% × min(1, u / u*)`, with `u` the sealed load as a share of capacity and `u* = 1/2` | Yes: the burn share |
| C | Security-driven issuance: mint `max(0, N − 0.7U − drip)` with need `N = max(curve(E), 0.7 · A/Y)`, the worker pay recent fees have funded and never less than the whitepaper curve | Yes: the issuance schedule |
| D | B and C together, with A's line as a last-resort brake | Yes: issuance and the burn |
| E | A smooth controller on the ratio of fees to supply: the burn share is `15% / (1 + r)`, `r = A / S` | No (same kind of change as A) |

Results come from a separate model that steps an hour at a time. The same demand is used for every design. Load is `0.3 ×` fees in XCR, at most 100%. The security budget is worker pay per epoch: issuance plus the 70% fee share plus the pool's drip.

| Design | Supply y1000: steady / extreme / crash-recover (M XCR) | Security budget under extreme demand (XCR an epoch) | Largest yearly supply swing, crash-recover | Fee stuffing: worker pay back per XCR stuffed | Smallest miner share for which stuffing pays |
| :--- | ---: | ---: | ---: | ---: | :--- |
| A0, the whitepaper with no guard | 2,649 / 3 / 3 | 33 | 99% | 0.85 | none (would need 118%) |
| **A, with the line** | 2,649 / 53 / 53 | **100** | **5%** | 0.85 | none (117%) |
| B | 2,681 / 3 / 3 | 33 | 99% | 0.91 | none (110%) |
| C | 2,202 / 0 / 0 | 5 | 596% | 1.01 | 99% |
| D | 2,202 / 5 / 53 | 32 | 84% | 1.03 | 97% |
| E | 2,649 / 26 / 26 | 100 | 10% | 0.85 | none (117%) |

Full results, supply in M XCR. "Budget" is the lowest yearly average and the average over years 900–1,000. "Max yoy" is the largest yearly change in supply after year 10. "Flips" counts sign changes in the yearly supply change after year 10.

| Design | Scenario | y30 | y100 | y300 | y1000 | Budget min / tail | Max yoy % | Flips |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- | ---: | ---: |
| A | steady | 176 | 355 | 865 | 2,649 | 5.85 / 5.85 | 2.1 | 0 |
| A | growth | 178 | 283 | 169 | 169 | 5.17 / 1,000 | 3.9 | 1 |
| A | extreme | 55 | 53 | 53 | 53 | 96.0 / 100 | 1.6 | 0 |
| A | crash and recovery | 55 | 53 | 54 | 53 | 5.00 / 100 | 5.0 | 2 |
| A | boom and bust | 104 | 176 | 321 | 802 | 5.00 / 26.3 | 3.1 | 98 |
| A | silent | 179 | 363 | 888 | 2,728 | 5.00 / 5.00 | 2.1 | 0 |
| B | steady | 177 | 358 | 874 | 2,681 | 5.91 / 5.91 | 2.1 | 0 |
| B | growth | 179 | 283 | 3 | 3 | 5.20 / 33.3 | 46.7 | 1 |
| B | extreme | 3 | 3 | 3 | 3 | 33.3 / 33.3 | 35.7 | 0 |
| B | crash and recovery | 3 | 3 | 3 | 3 | 5.00 / 33.3 | 98.8 | 2 |
| B | boom and bust | 100 | 166 | 297 | 757 | 5.00 / 26.3 | 3.1 | 98 |
| C | steady | 163 | 310 | 731 | 2,202 | 5.00 / 5.00 | 1.8 | 0 |
| C | growth | 175 | 149 | 0 | 0 | 5.00 / 5.00 | 44.9 | 1 |
| C | extreme | 0 | 0 | 0 | 0 | 5.00 / 5.00 | 8.2 | 0 |
| C | crash and recovery | 0 | 0 | 0 | 0 | 5.00 / 5.00 | 595.9 | 2 |
| C | boom and bust | 2 | 27 | 27 | 27 | 5.00 / 18.8 | 238.6 | 98 |
| D | steady | 163 | 310 | 731 | 2,202 | 5.00 / 5.00 | 1.8 | 0 |
| D | growth | 175 | 157 | 102 | 102 | 5.00 / 643 | 4.5 | 1 |
| D | extreme | 5 | 5 | 5 | 5 | 32.0 / 32.0 | 0.0 | 0 |
| D | crash and recovery | 5 | 5 | 53 | 53 | 5.00 / 100 | 83.8 | 1 |
| D | boom and bust | 38 | 89 | 119 | 142 | 5.00 / 25.0 | 24.5 | 98 |
| E | steady | 176 | 355 | 865 | 2,649 | 5.85 / 5.85 | 2.1 | 0 |
| E | growth | 178 | 286 | 22 | 22 | 5.17 / 157 | 9.6 | 1 |
| E | extreme | 47 | 27 | 26 | 26 | 96.1 / 100 | 2.6 | 0 |
| E | crash and recovery | 47 | 27 | 35 | 26 | 5.00 / 100 | 9.9 | 2 |
| E | boom and bust | 115 | 197 | 361 | 876 | 5.00 / 26.4 | 2.8 | 98 |

Silent is the same for every design (179 / 363 / 888 / 2,728 M, budget 5.00).

Manipulation, measured against the steady run:
- **Congestion spam** fills the network with minimum-fee payments one year in ten (0.42 XCR an epoch).
  - Under B and D each XCR the spammer pays burns 0.29 XCR. Under A, C and E it burns 0.15.
  - It never pays the spammer back.
- **Fee stuffing**: a miner pays 100 XCR an epoch of fees to itself one year in ten.
  - Under A, B and E, workers receive 0.85–0.91 XCR for each XCR stuffed, so no miner share profits.
  - Under C and D, workers receive 1.01 and 1.03 XCR, and all of the extra is new money. A miner with 99% (C) or 97% (D) of the work comes out ahead, and every holder pays through inflation: supply at year 1,000 is 2.6% and 8.3% higher.

## 7. Why B, C, D and E were rejected

- **B (congestion burn).**
  - It burns less only when the network is quiet, which is when fees are tiny anyway.
  - It needs a capacity to measure load against. The chain records demand but not capacity, so that would be a picked number.
  - It doesn't stop the collapse: under extreme demand supply still falls to 3 M XCR and worker pay is capped at 33 XCR an epoch.
  - It doubles what a spammer burns per XCR, and it changes the split the whitepaper states.
- **C (security-driven issuance).**
  - Once fees cover the need, issuance stops while the burn carries on. Supply reaches zero under extreme demand and in crash and recovery, and swings by up to 596% a year.
  - Fee stuffing returns more than it costs.
  - Nothing on chain measures a security need in a silent network, so it still needs the whitepaper curve as its minimum.
  - Alternatives fail too. A need based on supply needs a picked multiplier. A need based on work chases itself, because work follows pay. Value moved isn't agreed at a seal.
  - It rewrites the issuance schedule the whitepaper promises.
- **D (B + C + line).**
  - The line stops the collapse, but issuance has already stopped, so supply freezes at whatever the bootstrap left (5 M XCR under extreme demand), and the money piles up in the pool.
  - Fee stuffing pays from a 97% share.
  - It changes both issuance and the split.
- **E (smooth fee-to-supply burn).** E was the runner-up. It has no line to cross and resists manipulation as well as A. But it settles supply at half a year of fees instead of a full year (26 M XCR against 53 M under extreme demand), and it swings more during growth (up to 9.6% a year against 3.9%). Its equilibrium also depends on the ratio of the burn to the tail (`r = 2` where `15%/(1 + r)` meets 5 XCR), so it doesn't come from network state alone.

**Decided by Sam, 2026-12-04:** design A, the whitepaper's issuance and `70 / 15 / 15` split plus the network-set supply line.

## 8. What the line does not cover

- **Coins lost with their keys.** The ledger can't see them, so the line counts them as supply.
- **Demand that responds to price or to the fee level.** The simulations take demand from outside the model.
- **The five-way comparison** uses a model that steps an hour at a time in floating point. The bit-exact, per-epoch evidence for the chosen rule is §5, from `crates/xcr-sim`.
