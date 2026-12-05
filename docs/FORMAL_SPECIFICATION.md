<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits (`XCR`) formal mathematical specification

**Version:** 1.0 (`core-0.5.5`, December 2026) · **Chain ID:** `xcr-mainnet-2027` · **Genesis time:** `2027-01-01T00:00:00Z` (`MAINNET_GENESIS_UNIX = 1,798,761,600`)

This specification defines the equations, byte layouts, finite fields, domain-separated hashes and pinned test vectors that a second implementation of a Credits (`XCR`) client needs in order to agree with this one. It does not depend on Rust or on any toolchain ([LONG_TERM_SUSTAINABILITY.md](LONG_TERM_SUSTAINABILITY.md), item 15). It is not yet complete: it covers the primitives in §1 to §7 and the contract rules in §8, and where it is silent the source code is the reference.

The genesis time above is the official Mainnet launch. If Mainnet launches earlier because the network is ready, the launch release moves it together with the Bitcoin checkpoint ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §5).

---

## 1. Byte order, units and issuance

1. **Integer endianness.** Unless explicitly stated otherwise (notably big-endian leading-zero counting on 32-byte digests), multi-byte integers are serialized in **unsigned two's-complement little-endian**:
   - $\text{LE}_{16}(x)$, $\text{LE}_{32}(x)$, $\text{LE}_{64}(x)$, $\text{LE}_{128}(x)$ denote 2-, 4-, 8-, and 16-byte little-endian encodings.
2. **Base monetary unit (`Amount`).**
   - $1\text{ XCR} = 100\text{ Chips} = 1{,}000{,}000\text{ bits}$ ($u \in [0, 2^{64}-1]$).
   - Off-chain `SubBitPayChanVoucher` precision: $1\text{ bit} = 1{,}000{,}000\text{ pico-XCR}$ ($10^{-12}\text{ XCR}$).
3. **Epoch issuance ($E_k$, nominally one epoch every 60 seconds).** One schedule, from epoch 0.
   Let $I_0 = 100{,}000{,}000\text{ bits}$ (`100 XCR`) and $I_{\text{tail}} = 5{,}000{,}000\text{ bits}$ (`5 XCR`). With $h = \min(\lfloor k / 525{,}600 \rfloor, 63)$:

$$M(E_k) = I_{\text{tail}} + \left\lfloor \frac{I_0 - I_{\text{tail}}}{2^h} \right\rfloor$$

4. **The 70 / 15 / 15 fee split (`FeeSplit`).**
   For total fee $f \in \mathbb{N}_0$:
   - $f_{\text{worker}} = \lfloor 7{,}000 f / 10{,}000 \rfloor$
   - $f_{\text{endurance}} = \lfloor 1{,}500 f / 10{,}000 \rfloor$
   - $f_{\text{burn}} = f - f_{\text{worker}} - f_{\text{endurance}}$. (`FeeSplit::compute_with_supply_line` sends part of it to $f_{\text{endurance}}$ instead when supply is near the supply line; below.)
   - **Supply line** ([SUPPLY_MANAGEMENT.md](SUPPLY_MANAGEMENT.md)). A network's rules set the flag `supply_line`. With $B_{\text{tot}}$ the total ever burned and $S_{\text{circ}}$ circulating supply (pool and unsettled fees included) as a seal finds them before its own operations, supply is $S = S_{\text{circ}}$ and everything issued is $I = S_{\text{circ}} + B_{\text{tot}}$. The ledger keeps the fee year $A \in \mathbb{N}_0$ ($A = 0$ at genesis), and the line is $L = A$. Mainnet sets the flag from Epoch 0; the practice network from its rule version 2.
   - **When, with the line.** A record that charges $f$ burns nothing, and all of $f$ waits for the seal (`FeeSplit::charged_for_seal`). A seal of epoch $E_k$ settling fees $U = \sum f$ with issuance $M = M(E_k)$ splits $U$ by `FeeSplit::compute` into $U_{\text{worker}}$, $U_{\text{endurance}}$ and $U_{\text{burn}}$, then with $O = \min(U_{\text{burn}}, M)$:
     $$U'_{\text{burn}} = O + \left\lfloor \frac{(U_{\text{burn}} - O)\,\max(0, S - L)}{S} \right\rfloor \ (\text{or } O \text{ if } S = 0), \qquad U'_{\text{endurance}} = U_{\text{endurance}} + U_{\text{burn}} - U'_{\text{burn}}$$
     (`FeeSplit::compute_with_supply_line`, in `u128`). The seal gives $\Delta H = \Delta S_{\text{circ}} = M - U'_{\text{burn}}$ and a fee step $\Delta H = \Delta S_{\text{circ}} = 0$. The next fee year is $A' = A - \lfloor A / 525{,}600 \rfloor + U$ (`next_fee_year_bits`); the seal's body digest commits to it (`XCR.MESH.SEAL_BODY.V2`). If $S > L$ then $S + M - U'_{\text{burn}} \ge L$; if $S \le L$ then $U'_{\text{burn}} \le M$.
   - **When, without the line.** $f_{\text{burn}}$ leaves circulating supply in the record that charges $f$. The unburned part $u = f_{\text{worker}} + f_{\text{endurance}}$ waits for the seal. A seal settling unburned fees $U = \sum u$ pays workers $U_{\text{worker}} = \lfloor 7{,}000\, U / 8{,}500 \rfloor$ and the pool $U - U_{\text{worker}}$, and burns nothing (`FeeSplit::settle_unburned`). With no work the pool receives all of $U$, and the release $D(P)$ it made for the workers goes back into it, so an epoch with no work leaves $H$ unchanged. Hence for every fee $f_{\text{burn}} + U_{\text{worker}} + U_{\text{pool}}$ sums to the fees charged, and with $H$ = live ledger money + unsettled fees + pool, a fee step gives $\Delta H = \Delta S_{\text{circ}} = -f_{\text{burn}}$ and a seal gives $\Delta H = \Delta S_{\text{circ}} = M(E_k)$.
   - Endurance pool release per epoch: $D(P) = \max(\lfloor P / 525{,}600 \rfloor, 1)$ when $P > 0$, else $0$.

---

## 2. Hash primitives and finite fields

### 2.1 Domain-separated `SHA-256` (`domain_hash`)
Given an ASCII domain string $D$ of $|D|$ bytes and an ordered tuple of $n$ byte slices $(P_0, \dots, P_{n-1})$, `domain_hash` feeds RFC 6234 `SHA-256` the exact byte stream:

$$\text{domain\_hash}(D, [P_0, \dots, P_{n-1}]) = \text{SHA256}\Big( \text{LE}_{32}(|D|) \,\|\, D \,\|\, \text{LE}_{32}(n) \,\|\, \text{LE}_{64}(|P_0|) \,\|\, P_0 \,\|\, \cdots \,\|\, \text{LE}_{64}(|P_{n-1}|) \,\|\, P_{n-1} \Big)$$

The length framing makes the encoding of $(D, [P_0, \dots, P_{n-1}])$ injective, so two different inputs give the same digest only if SHA-256 collides.

**Signatures name their network (`chain_domain_hash`).** Every digest a key signs, and every id a signature covers, is hashed with the network it is meant for in front of its parts:

$$\text{chain\_domain\_hash}(D, \text{chain}, [P_0, \dots, P_{n-1}]) = \text{domain\_hash}(D, [\text{chain\_id}, \text{genesis\_hash}, P_0, \dots, P_{n-1}])$$

where $\text{chain} = (\text{chain\_id}, \text{genesis\_hash})$ is the network's `ChainDomain` (`NetworkProfile::chain_domain`) and

$$\text{genesis\_hash} = \text{domain\_hash}(\texttt{"XCR.GENESIS.V1"}, [\text{chain\_id}, \text{LE}_{32}(\text{run}), \text{LE}_{64}(\text{launch\_unix}), \text{checkpoint}])$$

with `launch_unix` the Mainnet genesis time (0 on the practice networks) and `checkpoint` the pinned Bitcoin block hash of Mainnet's genesis checkpoint (32 zero bytes when none is pinned, and on the practice networks). A signature made for the practice network never verifies on Mainnet, and one made for an earlier run of a network never verifies after it restarts with a new run number. The payment digest is $\text{chain\_domain\_hash}(\texttt{"XCR.TX.FAST\_TRANSFER.V3"}, \text{chain}, [\dots])$ (and `XCR.TX.VAULT_QUEUE.V3`, `XCR.TX.VAULT_CANCEL.V3`), and committee batch votes sign $\text{chain\_domain\_hash}(\texttt{"XCR.CONSENSUS.BATCH\_VOTE.V2"}, \text{chain}, [\text{LE}_{64}(\text{epoch}), \text{root}])$. There is no form without the network. Every formula below written with `chain_domain_hash` takes the network the node runs; `crates/xcr-sdk/tests/signing_digest_vectors.rs` checks that every signed digest differs between networks and between runs.

### 2.2 Goldilocks field and the `RPO-256` sponge (`xcr-stark`)
- **Base field:** $\mathbb{F}_p$ with prime $p = 2^{64} - 2^{32} + 1 = 18{,}446{,}744{,}069{,}414{,}584{,}321$.
- **Cubic extension:** $\mathbb{F}_{p^3} = \mathbb{F}_p[X] / (X^3 - X - 1)$ (challenges of about 192 bits).
- **RPO-256 permutation:** 12-element state ($8$ rate + $4$ capacity), $7$ rounds of $(\text{MDS} \to +\text{ARK}_1 \to x^7 \to \text{MDS} \to +\text{ARK}_2 \to x^{1/7})$ with $7 \cdot \text{INV\_ALPHA} \equiv 1 \pmod{p-1}$.

---

## 3. Hybrid and hash-only signatures

### 3.1 Hybrid account keys (`SignatureScheme = 4`)
From a 32-byte master seed $S$ (carrying the V2 version mark $\text{domain\_hash}(\texttt{"XCR.SEED.VERSION\_MARK.V2"}, [S])[0..2] = \texttt{5e ed}$):
1. **Classical half (`Edwards25519` Schnorr).**
   - Curve $E(\mathbb{F}_{2^{255}-19}): -x^2 + y^2 = 1 + d x^2 y^2$, prime subgroup order $\ell = 2^{252} + 27742317777372353535851937790883648493$.
   - Verifiers reject any point $P$ failing $[8]P \neq \mathcal{O} \land [\ell]P = \mathcal{O}$ (`is_prime_order()`).
   - Verification equation over $m' = C_{\text{bundle}} \,\|\, m$: $[s]B - [e]\text{PK}_{\text{schnorr}} = R$ where $e = H_{\ell}(\texttt{"XCR.SCHNORR.CHAL.V1"}, [R, \text{PK}_{\text{schnorr}}, m'])$.
2. **Post-quantum half (`FIPS 204 ML-DSA-65`).**
   - Module-LWE parameters $(k, \ell) = (6, 5)$ over $\mathbb{Z}_q[X]/(X^{256}+1)$, $q = 8{,}380{,}417$, context string $\texttt{"XCR.HYBRID.ACCOUNT.V1"}$, over the same $m'$.
3. **Bundle commitment and account address.**
   - $\text{bundle} = \text{PK}_{\text{schnorr}}\,(32\text{ B}) \,\|\, \text{PK}_{\text{mldsa65}}\,(1{,}952\text{ B})$ (`1,984` bytes).
   - $C_{\text{bundle}} = \text{domain\_hash}(\texttt{"XCR.HYBRID.KEY\_BUNDLE.V1"}, [\text{PK}_{\text{schnorr}}, \text{PK}_{\text{mldsa65}}]).$
   - $\text{Address} = \text{domain\_hash}(\texttt{"XCR.ACCOUNT.ADDR.V1"}, [[\text{scheme}], C_{\text{bundle}}])$, where $[\text{scheme}]$ is the one-byte scheme number (`0x04`).
   - A spend is valid **if and only if both** the Schnorr signature and the `ML-DSA-65` signature verify over $m'$.

### 3.2 Hash-only escape key (`FORS-SHA256-32x8`)

This key signs a key rotation when the account's ordinary signature algorithms can no longer be trusted (§8.5). Key rotation is built and dormant until a signalled upgrade switches it on, so no node accepts a signature of this kind today.

- $K = 32$ binary Merkle trees of height $A = 8$ ($256$ leaves/tree).
- Public seed $P_s = \text{domain\_hash}(\texttt{"XCR.FORS.PUB\_SEED.V1"}, [S])$.
- Leaf secret $s_{t,i} = \text{domain\_hash}(\texttt{"XCR.FORS.SK\_LEAF.V1"}, [S, P_s, [t, i]])$, leaf digest $L_{t,i} = \text{domain\_hash}(\texttt{"XCR.FORS.LEAF.V1"}, [P_s, [t, i], s_{t,i}])$.
- Message indices $(i_0, \dots, i_{31}) \in \{0..255\}^{32}$ squeezed from $\text{SHAKE256}(\text{LE}_{32}(21) \,\|\, \texttt{"XCR.FORS.MSG\_INDEX.V1"} \,\|\, R_{\text{pk}} \,\|\, P_s \,\|\, \text{LE}_{64}(|m|) \,\|\, m)$.

---

## 4. Proof of Network Compute (`PoNC`) and `Q8.8` share weight

### 4.1 CPU scratchpad recurrence (`execute_ponc_vm_core`)
Given epoch seed $E \in \{0,1\}^{256}$, worker address $W \in \{0,1\}^{256}$, nonce $\nu \in [0, 2^{64}-1]$, signal bits $\sigma \in [0, 2^{32}-1]$, word count $M = 2^m$ (`262,144` words = `2 MiB` on Mainnet; `4,096` words on the practice network and on a local devnet), and round count $R$ (`4,096` on Mainnet; `256` on the other two):
1. $I = \text{domain\_hash}(\texttt{"XCR.PONC.SCRATCH.V2"}, [E, W, \text{LE}_{64}(\nu), \text{LE}_{32}(\sigma)])$.
2. $(s_0, s_1, s_2, s_3) = (\text{LE}_{64}^{-1}(I_{0..8}),\; \text{LE}_{64}^{-1}(I_{8..16}) \mid 1,\; \text{LE}_{64}^{-1}(I_{16..24}),\; \text{LE}_{64}^{-1}(I_{24..32}) \mid 1)$.
3. For $j = 0 \dots M-1$ (modulo $2^{64}$):
   - $s_0 \leftarrow s_0 \cdot \texttt{0x9e3779b97f4a7c15} + s_1$
   - $s_1 \leftarrow \text{rotl}_{64}(s_1, 17) \oplus s_2$
   - $s_2 \leftarrow \text{rotl}_{64}(s_2 + s_3, 31)$
   - $s_3 \leftarrow (s_3 \cdot \texttt{0xbf58476d1ce4e5b9}) \oplus s_0$
   - $\text{pad}[j] \leftarrow s_0 \oplus s_2$
4. Set $a = s_0 \oplus \nu$, $b = s_1 + \nu$. For $r = 0 \dots R-1$:
   - $i_a = a \bmod M$, $m_a = \text{pad}[i_a]$
   - $\Delta = \text{rotl}_{64}(b, 13) \cdot \texttt{0x94d049bb133111eb}$ if $(m_a \mathbin{\&} 5) = 5$, else $b + (m_a \oplus r)$
   - $a \leftarrow \text{rotl}_{64}(a \cdot (m_a \mid 1), 23) \oplus \Delta$
   - $i_b = \text{rotr}_{64}(a, 11) \bmod M$, $m_b = \text{pad}[i_b]$
   - $b \leftarrow (b + m_b) \oplus a$; $\text{pad}[i_b] \leftarrow m_b + a$; $\text{pad}[i_a] \leftarrow m_a \oplus b$
5. Output digest $D = \text{domain\_hash}(\texttt{"XCR.PONC.FINAL.V2"}, [E, W, \text{LE}_{64}(\nu), \text{LE}_{32}(\sigma), \text{LE}_{64}(a), \text{LE}_{64}(b), \text{LE}_{64}(\text{pad}[a \bmod M]), \text{LE}_{64}(\text{pad}[b \bmod M])])$.

### 4.2 `Q8.8` fractional difficulty and baseline-relative share weight
Let $z \in [0, 256]$ be the count of big-endian leading zero bits of $D$, and $f_8 \in [0, 255]$ be the 8 bits immediately following the first `1` bit at index $z$ (zero-padded beyond bit 255):
- **`Q8.8` score:** $Q_8(D) = 256 z + (255 - f_8)$.
- **Baseline-relative weight ($Q_8(D) \ge Q_{\min}$):** With $z_{\text{base}} = \max(\lfloor Q_{\min} / 256 \rfloor - 10, 0)$ and $z_{\text{rel}} = \min(z - z_{\text{base}}, 36)$:

$$w(D, Q_{\min}) = \max\left( \left\lfloor \frac{25{,}600 \cdot 2^{z_{\text{rel}}}}{256 + f_8} \right\rfloor,\; 1 \right)$$

---

## 5. Ledger framing (`XCRWAL01`) and the compressed radix Merkle state root

1. **Write-ahead log (`XCRWAL01`).**
   - File header: 8 ASCII bytes `XCRWAL01`.
   - Record frame: $\text{LE}_{64}(\text{seq}) \,\|\, \text{LE}_{32}(|\text{payload}|) \,\|\, [\text{tag}] \,\|\, \text{payload} \,\|\, \text{MAC}_{16}$, where $\text{MAC}_{16}$ is the first 16 bytes of $\text{domain\_hash}(\texttt{"XCR.STORAGE.WAL\_MAC.V1"}, [\text{LE}_{64}(\text{seq}), [\text{tag}], \text{payload}])$.
2. **Compressed binary radix Merkle set (`RadixMerkleSet`).**
   For finite leaf digest set $S \subset \{0,1\}^{256}$:
   - $\text{Root}(\emptyset) = 0^{256}$.
   - $\text{Root}(\{k\}) = \text{domain\_hash}(\texttt{"XCR.SMT.LEAF.V1"}, [k])$.
   - For $|S| \ge 2$, let $b \in [0, 255]$ be the smallest MSB-first bit index on which keys in $S$ differ ($S_0 = \{k \in S : k_b = 0\}$, $S_1 = \{k \in S : k_b = 1\}$):

$$\text{Root}(S) = \text{domain\_hash}\big(\texttt{"XCR.SMT.BRANCH.V1"},\; [[b],\; \text{Root}(S_0),\; \text{Root}(S_1)]\big)$$
3. **Pocket leaf.** A Pocket at address $a$ with state $(\beta, n, L, \sigma, d, x)$ (balance, nonce, daily limit, amount spent on day $d$, current day, spare commitment) puts this digest in $S$:

$$\text{domain\_hash}\big(\texttt{"XCR.STATE.POCKET\_LEAF.V4"},\; [a,\; \text{LE}_{64}(\beta),\; \text{LE}_{64}(n),\; \text{LE}_{64}(L),\; \text{LE}_{64}(\sigma),\; \text{LE}_{64}(d),\; x]\big)$$

   Every field a ledger rule reads is in the leaf, so two nodes that disagree on what a Pocket may still spend today ($\max(L - \sigma, 0)$ on day $d$) have different roots. The public key is not in the leaf: $a$ is the key's hash, so the address pins the key until accounts can rotate keys ($x$ is reserved for that). The light-client tree (`xcr_zk::StateLeaf`, `XCR.LIGHT.ACCOUNT_LEAF.V2`) commits to $(a, \beta, n, L, \sigma, d)$ the same way.

---

## 6. `GF(256)` Reed–Solomon `RS(44, 36)` backup equations

- **Field:** $\mathbb{F}_{2^8} = \mathbb{F}_2[x] / (x^8 + x^4 + x^3 + x^2 + 1)$ (`0x11D`), primitive element $g = 2$.
- **Systematic payload ($36$ bytes):** $D_{0..32} = \text{seed}_{32}$, $D_{32..36} = \text{domain\_hash}(\texttt{"XCR.CENTURY.BACKUP.V1"}, [\text{seed}_{32}])[0..4]$.
- **Evaluation points:** $x_i = i + 1 \in \mathbb{F}_{2^8}^\times$ for $i \in \{0, \dots, 43\}$.
- Let $P(x)$ of degree $< 36$ satisfy $P(x_i) = D_i$ for $0 \le i < 36$; parity bytes are $C_i = P(x_i)$ for $36 \le i < 44$.
- **Welch–Berlekamp recovery ($2e + s \le 8$, for $e$ wrong bytes and $s$ unreadable ones):** Given $M = 44 - s \ge 36$ readable pairs $(x_j, y_j)$, solve $Q(x_j) + y_j E(x_j) = 0$ over $\mathbb{F}_{2^8}$ for $\deg(Q) < 36 + t$ and monic $\deg(E) = t \le \lfloor (M - 36)/2 \rfloor$, recover $P(x) = Q(x) / E(x)$, and verify $D_{32..36}$.

---

## 7. Pinned test vectors

The test [`crates/xcr-cli/tests/canonical_century_vectors.rs`](../crates/xcr-cli/tests/canonical_century_vectors.rs) checks every row below, using the seed `S = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`:

| Primitive | Input | Expected output (hex or integer) |
| :--- | :--- | :--- |
| `domain_hash` | `("XCR.SPEC.VECTOR.V1", ["alpha", "beta"])` | `813ad590f63edef9d9278bad3c34fe620665313d67c353e8b0e7abe8547f13d7` |
| `HybridKeyBundle` root | `HybridSchnorr25519MlDsa65` from `S` | `a1d9b3e27bcd9381f13aae9b1cd658f50e3af6b8d78f9966b1abd5155d54ee39` |
| `Hybrid` `Address` | `PublicKey::to_address()` from `S` | `8a4da1decd343bc18707b53146452f4b591a4b9467dde9e18f3da9141a92e07b` |
| `ForsStateless` root | `FORS-SHA256-32x8` from `S` | `6ac507d162fdd6d6081036478a7d780efa6ac50b10231c8129d9cad7f7d21351` |
| `execute_ponc_vm` | `seed=[0xaa;32]`, `worker=[0x01;32]`, `nonce=7`, `sig=0`, `devnet_profile` | `b418a829ed7d86fd7d564f482fb88a02f296ed858d0718dec7e9766c9df3de7f` |
| `Q8.8` score & weight | `digest_difficulty_q8(ponc_out)`, `weight_at_q8(ponc_out, 0)` | `q8 = 151`, `weight = 71` |
| `RadixMerkleSet` root | `{ [0x00; 32], [0x80; 32] }` | `d06e898a332569ff4416214bde8f1185243363e97a07b855c00923fbd32d5d0e` |
| `RS(44, 36)` tag + parity | `encode_century_bytes(S)[32..44]` (`4B tag + 8B parity`) | `afe0f6a9aea4e39597159a18` |

---

## 8. Contract rules added before genesis

The rules in this section are written and tested in `xcr-contracts` (and, for wallet helpers, `xcr-sdk`), and their digests are pinned in `crates/xcr-sdk/tests/vectors/signing_digests.txt`. The node enforces all of them; key rotation (§8.5) is built into every node and dormant until a signalled upgrade switches it on. Each is a pure function of plain inputs: a handler passes it what the ledger holds and the time or epoch of the seal that runs the operation (`CONSENSUS_PONC.md` §4.2.1), never a node's own clock.

### 8.1 Lane payments with an earliest time, and subscriptions (`xcr_contracts::lanes_and_bundles`)

The first form of lane payment (`XCR.LANE.PAY.V3`) is valid as soon as its lane reaches its sequence number. The second form adds a time before which no node accepts it:

$$\text{id}_{\text{V2}} = \text{chain\_domain\_hash}(\texttt{"XCR.LANE.PAY.V4"}, \text{chain}, [\text{sender}, \text{recipient}, \text{LE}_{32}(\text{lane}), \text{LE}_{64}(\text{seq}), \text{LE}_{64}(\text{amount}), \text{LE}_{64}(\text{fee}), \text{LE}_{64}(\text{not\_before})])$$

- `check_lane_pay_not_before(not_before_unix, seal_time_unix)` accepts the payment iff $\text{seal\_time} \ge \text{not\_before}$, where `seal_time_unix` is the time carried by the seal that runs the payment.
- $\text{not\_before} = 0$ is allowed and means "at once". It is still a different digest from the V1 payment with the same fields (different domain, one more part), so a signature for one form never verifies for the other.
- Both forms share one sequence counter per `(sender, lane)`. Everything else about a V2 payment is as for V1: lanes `1..=10000`, amount above zero, the fee at least the network minimum, the sender's signature over the id.
- The text form is `xcrpresigned2_<200 hex>`: the 92 bytes of `xcrpresigned1_` followed by $\text{LE}_{64}(\text{not\_before})$. A signed code appends `:<pubkey66>:<signature>` as before.

**Subscriptions.** `xcr_sdk::presign_subscription_schedule` signs $N \le 120$ V2 payments to one recipient on one lane used for nothing else, with sequence numbers $s, s+1, \dots, s+N-1$ and earliest times $t, t+\Delta, \dots, t+(N-1)\Delta$. The recipient holds the signed codes and sends each when its time has come. Because a lane takes its payments strictly in order and each waits for its time, the recipient can never take a payment early, out of order, twice, or more than $N$ of them. A payment the recipient did not send when it fell due does not expire: it can be sent later, followed at once by every later payment whose time has also come. A payer who wants an end date signs fewer payments.

**In the node.** `ParallelLanePayV2` (request tag 194) carries a V2 payment and `LaneAdvance` (request tag 195) moves a lane forward. Both are contract operations and are handled in `crates/xcr-ops/src/lanes_and_bundles.rs`. A lane's next sequence number is stored by `WalRecord::UpsertLaneOrBundle` (`crates/xcr-state/src/ledger_apply.rs`).

**Why a payment alone cannot cancel a schedule.** The lane payment operation (`xcr_ops::lanes_and_bundles::lane_pay`) stores `expected_seq + 1` after a payment and moves the lane in no other way:

- The payer can void the *next* scheduled payment by making any other payment at its sequence number (for example 1 bit to themselves, plus the fee). That number is then used, and the signed payment is refused from then on.
- The lane then expects the following number, which is the number of the following scheduled payment. That payment stays valid. To cancel a schedule with $k$ payments left this way, the payer must make $k$ payments, one for each remaining number, each with its own fee.
- Emptying the Pocket only delays the payments: they are refused while the balance is short and accepted again once it is not.

**Moving a lane forward.** One operation cancels the rest of a schedule:

$$\text{id}_{\text{advance}} = \text{chain\_domain\_hash}(\texttt{"XCR.LANE.ADVANCE.V2"}, \text{chain}, [\text{sender}, \text{LE}_{32}(\text{lane}), \text{LE}_{64}(\text{new\_seq}), \text{LE}_{64}(\text{fee})])$$

`check_lane_advance(lane_id, current_seq, new_seq)` accepts iff the lane is in `1..=10000` and $\text{current\_seq} < \text{new\_seq} \le 2^{62}$. The handler checks the sender's signature over the id and that the fee is at least the network minimum, stores `new_seq` as the lane's next number and charges the fee. Every payment signed on that lane below `new_seq` can then never be made, because a lane's number only goes up. A wallet cancels a subscription by moving the lane to one past the schedule's last number (`SubscriptionSchedule::cancel_seq`): one signature and one fee, whatever the number of payments left. The bound $2^{62}$ keeps `expected_seq + 1` in the payment handler from ever reaching $2^{64}$. A cancel and a due payment that reach the same seal run in the seal's order: whichever is listed first wins, on every node alike.

### 8.2 Trade-only keys with an owner-set price band (`xcr_contracts::restricted_keys`)

A trade-only key places orders on the order book for its owner. Bound the first way (`XCR.RESTRICTED_KEY.BIND.V3`) it may place any order: any token, any price, any size, any fee. Whoever holds such a key can empty the owner's Pocket without ever making a transfer, by selling the owner's tokens to themselves for 1 bit each, by buying a token they issued themselves at any price, or by attaching the whole balance as the fee. The second form binds the key together with limits the owner chooses:

$$\text{id}_{\text{bind2}} = \text{chain\_domain\_hash}(\texttt{"XCR.RESTRICTED\_KEY.BIND.V4"}, \text{chain}, [\text{owner}, \text{scheme}, \text{key root}, \texttt{0x02}, \text{band}_{81}, \text{salt}_{16}])$$

and the owner signs $\text{chain\_domain\_hash}(\texttt{"XCR.RESTRICTED\_KEY.FEE\_SIGN.V3"}, \text{chain}, [\text{id}, \text{LE}_{64}(\text{fee})])$ as for the first form. The 81-byte band is: `asset_id` (32) ‖ $\text{LE}_{64}$(`min_sell_price_bits`) ‖ $\text{LE}_{64}$(`max_buy_price_bits`) ‖ flag byte and $\text{LE}_{64}$(`max_units_per_order`) (flag 0 and eight zero bytes when there is none) ‖ $\text{LE}_{64}$(`max_units_per_day`) ‖ $\text{LE}_{64}$(`max_fee_bits_per_order`) ‖ $\text{LE}_{64}$(`max_fee_bits_per_day`).

Write $S$ for `min_sell_price_bits` and $B$ for `max_buy_price_bits`, both in bits per unit like an order's `price_bits`.

- **At the bind** (`TradeKeyBand::validate`, `verify_trade_key_bind`): $S > 0$; $B \le S$; the daily unit cap above zero and not below the per-order cap; the per-order fee cap above zero and not above the daily fee cap; the key is not the owner's own. $B = 0$ means the key cannot buy.
- **At each order** (`check_trade_key_order_with_caps`, which runs `check_trade_key_order` first): the token is the band's; units and price above zero and their product fits 64 bits; a sell has price $\ge S$, a buy has price $\le B$; units within the per-order cap; fee within the per-order fee cap; and the day's units (buys and sells added) and the day's fees stay within the daily caps. The day is $\lfloor \text{seal\_time} / 86{,}400 \rfloor$; the function returns the counters the ledger stores for the key. Units count when an order is placed, whether or not it is ever filled, and cancelling an order does not give them back.
- **No price feed is consulted.** The band is the owner's own statement. The on-chain price feed can be moved by whoever reports to it, so a rule that read it would hand the key's limits to them.

**What a thief who holds the key, and is the other side of every trade, can still take.** A resting order trades at exactly its own price, so the checked price is the price paid. Let $p$ be the token's real price.

- A unit sold at $S$ costs the owner $p - S$ when $p > S$. A unit bought at $B$ costs the owner $B - p$ when $p < B$. Since $B \le S$, at any one price at most one side loses.
- Buying and then selling the same units can never take XCR out: the owner pays at most $B$ a unit and receives at least $S \ge B$.
- **Why $B \le S$ is a rule and not advice.** With $B > S$ a thief buys $u$ units for the owner at $B$ from themselves and sells them back at $S$: the owner's tokens are unchanged and $u(B - S)$ bits have moved to the thief. Repeating it drains the Pocket: at most $\lfloor U/2 \rfloor (B - S)$ a day under a daily cap of $U$ units, and without limit under no cap.
- So in one day the owner can lose at most

$$U \cdot \max(p - S,\; B - p,\; 0) + F$$

where $U$ is `max_units_per_day` and $F$ is `max_fee_bits_per_day`, and never more than the Pocket holds. Days are cut at 00:00 UTC, so up to $2U$ units can be placed within a few minutes around midnight.
- **What the band does not do.** It does not know $p$. If the market leaves the band ($p$ well above $S$, or well below $B$), every unit the caps allow can be traded at the stale edge, by a thief or by anyone who fills the key's own honest orders. The caps are then the only limit; the owner must move the band or revoke the key. A thief can also tie up the owner's money in orders that never fill (up to $U$ units a day on the sell side, $U \cdot B$ bits a day on the buy side) until the owner cancels them, and spend $F$ a day in fees.

**In the node.** `BindTradeKey` (request tag 196) binds a trade-only key with its band (`crates/xcr-ops/src/restricted_keys.rs`). The node refuses a first-form bind for the trade-only role, and a trade-only key with no band on record can place no order. Otherwise the limits could be sidestepped with the owner's signature on an older, unlimited bind for the same key that was never sent.

**Every use commits to the bind in force.** A bind stores, with the key, the bind's own id (`bind_id`, its bind generation); it is part of the key's state leaf (`XCR.STATE.RESTRICTED_KEY.V2`, and `XCR.STATE.TRADE_KEY.V2` for the band). A poll vote or an order signed by the key is

$$\text{id}_{\text{use}} = \text{chain\_domain\_hash}(\texttt{"XCR.RESTRICTED\_KEY.USE.V3"}, \text{chain}, [\text{owner}, \text{bind\_id}, \text{role}, \text{target}, \text{choice or side}, \text{LE}_{64}(\text{units}), \text{LE}_{64}(\text{price}), \text{salt}_{16}])$$

signed with the fee as for a bind. Every bind has a different id, so a use signed under one bind, held back, and sent after the owner has revoked the key and bound it again (even with the same limits) is another id and is refused. There is no other signature form: a use (or a bind) signed over the id alone, without the fee, is refused. A key's holder learns the bind in force with `GetRestrictedKey` (request tag 74, answered by `RestrictedKeyInfo`, response tag 124): the role, the key, `bind_id`, the band, the day and what the key has used of its daily caps that day (zero if its last order was on an earlier day). `xcr-cli restricted-key-show --owner <owner>` prints it.

### 8.3 Closing a payment channel with a sub-bit voucher (`xcr_contracts::paychan`)

A payer streams value over a channel by signing a growing running total. There are two kinds of voucher, each with its own digest:

$$\text{tick} = \text{chain\_domain\_hash}(\texttt{"XCR.PAYCHAN.TICK.V2"}, \text{chain}, [\text{channel}, \text{LE}_{64}(\text{bits})]) \qquad \text{subtick} = \text{chain\_domain\_hash}(\texttt{"XCR.PAYCHAN.SUBBIT\_TICK.V2"}, \text{chain}, [\text{channel}, \text{LE}_{128}(\text{pico})])$$

The domains differ and so do the lengths of the amount part (8 and 16 bytes), and `domain_hash` frames both (§2.1), so the two digests differ for every channel and every pair of amounts. A signature over a sub-bit total of 5,000,000 pico-XCR (5 bits) can therefore never be presented as a whole-bit voucher for 5,000,000 bits (5 XCR), nor the reverse. Both digests are pinned.

**The rule for either kind** is `ChannelCloseProof::{WholeBit, SubBit}` with one function, `settle_amount_bits(channel_id, payer_pubkey, deposit, already_settled)`, which returns the channel's new settled total in bits. Both closes, `ClosePayChannel` (request tag 20, whole-bit) and `ClosePayChannelSubBit` (tag 201), run it and then pay out alike (`crates/xcr-ops/src/paychan.rs`):

1. The voucher names this channel, or it is refused.
2. $C = \text{deposit} + \text{already\_settled}$ is everything the channel ever held (refused if it does not fit 64 bits).
3. A whole-bit voucher for more than $C$ is refused. A sub-bit voucher is worth $\min(\lfloor \text{pico} / 10^6 \rfloor, C)$ bits: the fraction of a bit is never paid and stays with the payer, and a total above $C$ pays the payee everything the channel held and no more.
4. The signature is the stored payer key's, over the digest of the voucher's own kind. There is no close without a signed voucher.
5. A voucher worth zero bits, or worth no more than `already_settled`, is refused, before expiry and after it. A close always pays the payee more than before.

The node pays the payee the result minus `already_settled`, and closes the channel and refunds the payer when the channel has expired, is used up, or pays its own payer. Anyone may send a close.

**Reclaim.** Because no close may pay the payee nothing, nobody can end a channel at its expiry with a zero or stale voucher and cut off the payee's newer one. The payer gets back what a channel still holds only through `ReclaimPayChannel` (request tag 72): the stored payer key's signature over $\text{chain\_domain\_hash}(\texttt{"XCR.PAYCHAN.RECLAIM.V1"}, \text{chain}, [\text{channel}])$, accepted only at a seal time $t \ge \text{expiry} + 259{,}200$ (`PAYCHAN_RECLAIM_GRACE_SECS`, three days). Until then the payee's voucher close wins; after it, whichever comes first. The reclaim pays the payee nothing more and closes the channel.

Both kinds state the same running total. A payer who signs both must count them as one total, and a payee may close with whichever voucher is worth more.

### 8.4 A co-pilot who may cancel, and never spend (`xcr_contracts::cancel_copilot`)

**In the node.** A node runs these rules: `RegisterCopilot` (request tag 202) stores the record under WAL tag 51 with a leaf in the state root, a cancellable send stores `copilot_at_creation` when it is created, and `CopilotCancelSend` (request tag 203) cancels through the same refund code as the sender's own cancel. `change_delay` is the network's longest cancel window.

Before this, only the sender's own key could cancel a cancellable send. An owner may register one other key, their **co-pilot**, who may also cancel the owner's cancellable sends while their window is open. A cancelled send is paid back to its sender and nowhere else, so a co-pilot can stop a payment but can never direct money.

**Registering.** The owner signs

$$\text{id}_{\text{reg}} = \text{chain\_domain\_hash}(\texttt{"XCR.CANCELLABLE\_SEND.COPILOT\_REGISTER.V2"}, \text{chain}, [\text{owner}, \text{change}_{34}, \text{LE}_{64}(\text{effective\_from}), \text{LE}_{64}(\text{fee}), \text{salt}_{16}])$$

where the change is a flag byte (1 = set, 0 = remove), the co-pilot key's scheme byte and its 32-byte root, all zero for a removal. The co-pilot key is named by its public key, as restricted keys are; it must be a hybrid account key and not the owner's own. A co-pilot gives the owner their key as `xcrcopilot1_<66 hex>`.

**The stored record** is `{current, pending, pending_effective_unix}`. The co-pilot in force at a seal dated $t$ (`effective_copilot`) is the pending change's if $t \ge$ `pending_effective_unix`, otherwise `current`. `check_copilot_registration(owner, record, change, effective_from, seal_time, change_delay)` gives the record to store:

- **Adding** a co-pilot where none is in force takes effect at `effective_from`, or at once if that time has passed.
- **Removing or replacing** the co-pilot in force takes effect at $\max(\text{effective\_from},\ \text{seal\_time} + \text{change\_delay})$, and the co-pilot in force stays in force until then. `change_delay` is the network's longest cancel window (`CancelWindowRules::max_secs`, 24 hours on the public networks); the handler passes it in. The wait counts from the seal that accepts the change, so signing an early time, or holding a signed removal back and sending it later, does not shorten it.
- Asking for the co-pilot already in force while a change is pending drops the pending change at once: an owner takes back a removal without waiting. A new registration replaces a pending one and its wait starts again. A registration that would change nothing is refused.

**The snapshot.** When a cancellable send is created, the ledger stores on it the sender's co-pilot in force at that seal: a new field `copilot_at_creation: Option<PublicKey>` on the stored send. Only that key can cancel the send as co-pilot. A co-pilot registered after the send was made has no say over it, and removing the co-pilot afterwards does not take the say away.

**Cancelling.** The co-pilot signs

$$\text{id}_{\text{cc}} = \text{chain\_domain\_hash}(\texttt{"XCR.CANCELLABLE\_SEND.COPILOT\_CANCEL.V2"}, \text{chain}, [\text{send\_id}, \text{sender}, \text{co-pilot address}])$$

and `check_copilot_cancel` accepts iff the presented key equals the send's `copilot_at_creation`; the signature is that key's over $\text{id}_{\text{cc}}$; the send is still pending; and the seal is dated before `cancel_until_unix` (the same deadline as for the sender). It returns the one Pocket the amount may be paid to, the sender's, and the id to record the cancel under. Like the sender's cancel it carries no fee.

**The co-pilot key is good for nothing else.** Its signature covers a digest under a domain no other operation hashes (`crates/xcr-contracts/tests/new_domains.rs` fails if a second use appears anywhere in the workspace), and that digest names the send, its sender and the co-pilot. It is not the sender's cancel id (`XCR.CANCELLABLE_SEND.CANCEL.V2`) for any send. Every other operation on the owner's Pocket requires a key that is the owner's own. The same key may of course be the co-pilot's ordinary account key for their own Pocket.

**What a co-pilot can do against the owner's wishes** is cancel sends the owner meant. The owner can always pay without a cancel window, which no co-pilot can touch, and remove the co-pilot. A recipient is not worse off than today: a cancellable send was never theirs until its window ended.

### 8.5 Changing an account's key (`xcr_contracts::key_rotation`)

**Status: built, dormant until a signalled upgrade; not available on any network until then.** Every node carries the rule below, the ledger record it writes and the requests that run it, and every handler asks the ledger who may act for an account. All of it is switched off by `ProtocolRules::key_rotation` (`KeyRotationRules::OFF` in every network's rule table), and a node refuses both requests with `xcr_ops::key_rotation::NOT_ACTIVE` until a signalled upgrade ([UPGRADES.md](UPGRADES.md) §3) adds a rule-table entry that switches it on. Until then no account has a key record, so the ledger, its state root and every message are byte for byte what they were before the feature was built: `aux_commitment` is zero on every Pocket. [KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md) gives the switch, the inventory and the questions still open.

An address is the hash of the key the account was opened with (`XCR.ACCOUNT.ADDR.V1`). A rotation keeps the address and changes the key, so "this key hashes to this address" stops being the test of who may act. Under the rule the ledger keeps, for an account that has rotated or registered an escape root,

`KeyRecord { generation: u32, active_pubkey: PublicKey (33 bytes), escape_root: Option<Hash32>, escape_signed_only: bool }`

and one predicate replaces the hash comparison in every handler:

`authorised_spend_key(account, key_record, presented_pubkey)` is true iff there is no record and the key hashes to the account, or there is a record and the key is its `active_pubkey`. Once a record exists, the key that hashes to the address no longer counts (unless it is the active key again).

A rotation is a `KeyRotationCert` (`xcr-crypto`, §3.2) whose digest is

$$\text{chain\_domain\_hash}(\texttt{"XCR.ACCOUNT.KEY\_ROTATION.V2"}, \text{chain}, [\text{account}, \text{LE}_{32}(\text{generation}), \text{scheme}_{\text{old}}, \text{root}_{\text{old}}, \text{scheme}_{\text{new}}, \text{root}_{\text{new}}, \text{LE}_{64}(\text{effective\_epoch})])$$

`check_key_rotation(account, current_key_record, cert, seal_epoch, limits)` returns the new record iff, in this order:

1. the certificate names this account;
2. its generation is exactly the stored generation plus one (1 with no record);
3. its outgoing key is the active key (with no record: the key that hashes to the address);
4. the incoming key differs from the outgoing key and has a scheme the network accepts for accounts;
5. $\text{effective\_epoch} - \text{max\_future\_epochs} \le \text{seal\_epoch} \le \text{effective\_epoch} + \text{max\_age\_epochs}$;
6. the incoming key signed the digest (proof of possession);
7. the outgoing key signed the digest, or the escape key whose root the account registered did. The outgoing-key form is refused while the network's rule (`KeyRotationRules::escape_signed_only`, `limits.escape_signed_only`) or the account's record (`escape_signed_only`) accepts only escape-signed changes (`OutgoingKeyNotAccepted`).

The rotation takes effect in the seal that runs it; `effective_epoch` only bounds when that may be. **Replay is impossible** because accepting a certificate raises the stored generation, so the same certificate (and any other for that generation) is refused afterwards, including after the account rotates back to an earlier key. A certificate signed and never sent stops being usable `max_age_epochs` after the epoch it names. The limits come from the network's rule table; the handler passes them in.

**Escape root.** `escape_root_register_digest` is $\text{chain\_domain\_hash}(\texttt{"XCR.ACCOUNT.ESCAPE\_ROOT\_REGISTER.V2"}, \text{chain}, [\text{account}, \text{scheme}, \text{root}_{\text{active}}, \text{escape root}, \text{LE}_{64}(\text{fee})])$, signed by the active key. A registration that also opts the account into escape-signed changes only signs the same fields under $\texttt{"XCR.ACCOUNT.ESCAPE\_ROOT\_REGISTER\_ESCAPE\_ONLY.V1"}$ (`escape_root_register_digest_for`), so the opt-in cannot be added to or stripped from a signature. `check_escape_root_registration` accepts it once per account: the root is never replaced. An account that registers a root before it has ever rotated gets a record with generation 0.

**The record in the ledger.** The ledger keeps `key_records: Address → KeyRecord`, written by one write-ahead-log record, `SetKeyRecord { tx_id, address, record, fee_burned, pocket_updates }` (tag 57). Applying it stores the record, sets the Pocket's key to `active_pubkey`, drops a published key bundle that is not the new key's (the new key publishes its own on its first payment), and rewrites `owner_pubkey` on the account's handles. The record goes everywhere the Pocket goes: catch-up sync carries it, and archiving keeps it, so a revived Pocket answers to the record's key and never to its first key again.

**The commitment.** A Pocket's reserved slot commits to its key record:

$$\text{aux\_commitment} = \begin{cases} 0^{32} & \text{no record} \\ \text{domain\_hash}(\texttt{"XCR.ACCOUNT.KEY\_RECORD.V1"}, [\text{account}, \text{LE}_{32}(\text{generation}), \text{scheme}, \text{root}_{\text{active}}, \text{escape}, \text{flag}]) & \text{a record} \end{cases}$$

where escape is the byte $0$ and 32 zero bytes for no root, or the byte $1$ and the root, and flag is one byte, $1$ for escape-signed only (`key_record_commitment`). The Pocket leaf (`XCR.STATE.POCKET_LEAF.V4`) already commits to the slot, so two nodes that disagree on who may spend for an account disagree on the state root. Catch-up sync checks each Pocket against the synced records with `authorised_spend_key` and this commitment.

**The requests.** `RotateAccountKey` (RPC tag 213) carries a certificate; `RegisterEscapeKey` (214) a registration; `GetKeyRecord` (215) asks for a record, answered by `KeyRecordInfo` (126). The two changes run in the seal of their epoch (the epoch of item 5). Each charges the base fee from the Pocket and writes one `SetKeyRecord`; a key change also counts as a sign of life for the account's inheritance plan. Both are refused for an account whose key is a multisig policy (`HybridMultisig`) and for an account with no live Pocket (an archived one is revived first). A key change is a record that spends from the Pocket (`spenders_of`), so the seal reserves the Pocket ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.2): no payment signed by the old key is voted on across it, votes already locked on old-key payments are dropped, and the payment path takes the sender's key from the record (`SenderKey::of`).

**Who may act.** Every handler decides who may act for an account with `may_act(ledger, account, key)` (`authorised_spend_key` with the ledger's record) or the ledger-aware `_in` form of each signature helper. The stateless forms stay for wallets and say "valid if the account has not rotated its key". The only places that still match a key by its hash are opening an account (an address is born from its first key), delegated keys (limited, restricted and trade keys, co-pilots) and node identities; a test lists them with their reasons and fails on any other (`key_rotation_inventory_tests.rs` in `xcr-node`).

**What is not supported.** Rotations take effect in the seal that runs them; there is no scheduled rotation. The escape root is set once. Multisig accounts cannot rotate.

[KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md) gives the activation switch, the inventory of places that decide who may act, and the questions to settle before activation.

### 8.6 Metered cheques (`xcr_contracts::metered_checks`)

A plain cheque (`xcrcheck1_`, `XCR.CHECK.ID.V2`) lets its payee take any amount up to its ceiling, once, before it expires. A metered cheque (`xcrmeter1_`) adds a second key, the **meter key**, made by the payer's device for this one cheque. The payee can take at most the latest running total that key has signed.

**The cheque.** Its id covers every field, under its own domain:

$$\text{id}_{\text{m}} = \text{chain\_domain\_hash}(\texttt{"XCR.CHECK.METERED.V2"}, \text{chain}, [\text{drawer}, \text{scheme}_d, \text{root}_d, \text{payee}, \text{LE}_{64}(\text{max}), \text{LE}_{64}(\text{expiry}), \text{scheme}_m, \text{root}_m, \text{salt}_{16}])$$

where $(\text{scheme}_d, \text{root}_d)$ is the drawer's key and $(\text{scheme}_m, \text{root}_m)$ the meter key. The drawer signs $\text{id}_{\text{m}}$. The encoded cheque is a 194-byte body (id 32, drawer 32, drawer key 33, payee 32, max 8, expiry 8, meter key 33, salt 16) followed by the drawer's signature with its key bundle.

**A reading** (`xcrreading1_`: id 32, total 8, signature) is the meter key's signature over

$$\text{chain\_domain\_hash}(\texttt{"XCR.CHECK.METER\_READING.V2"}, \text{chain}, [\text{id}_{\text{m}}, \text{LE}_{64}(\text{total})])$$

The total is cumulative: everything owed so far. The payee keeps the latest reading and may drop the others.

**Cashing.** The payee signs $\text{chain\_domain\_hash}(\texttt{"XCR.CHECK.METERED\_CASH.V2"}, \text{chain}, [\text{id}_{\text{m}}, \text{LE}_{64}(\text{amount}), \text{LE}_{64}(\text{total})])$, which names the amount taken and the reading relied on. `check_metered_cash(cash, seal_time)` returns the amount iff, in this order:

1. the cheque verifies: $\text{max} > 0$, the drawer's key hashes to the drawer, the id is the hash above, and the drawer signed it;
2. $\text{seal\_time} \le \text{expiry}$ (the same boundary as the plain cheque);
3. the presented key hashes to the payee;
4. the reading names this cheque;
5. $0 < \text{amount} \le \text{total}$ and $\text{amount} \le \text{max}$;
6. the meter key signed the reading;
7. the payee signed the cash digest.

A reading above the ceiling does not raise the ceiling. **Cancelling**: the drawer signs $\text{chain\_domain\_hash}(\texttt{"XCR.CHECK.METERED\_CANCEL.V2"}, \text{chain}, [\text{id}_{\text{m}}])$; `check_metered_cancel` requires the cheque to verify and the drawer's key and signature. A cancel is allowed at any time.

**Never a plain cheque, nor the reverse.** The two ids are hashed under different domains over a different number of parts, so the drawer's signature on one kind never verifies for the other, whatever the fields. The cash and cancel digests have their own domains too, so a payee's or drawer's signature for one kind is worthless for the other. Each of the four domains above, and `XCR.CHECK.METER_KEY.V1` (which derives the meter key from the device's secret), is hashed in exactly one place (`crates/xcr-contracts/tests/new_domains.rs`).

**In the node.** `CashOrCancelMeteredCheck` (request tag 205) decodes the cheque, runs the rule at the seal's time, and then does what the plain cheque's handler does: the drawer pays the amount and the network's minimum fee on top, a cancel costs the drawer the minimum fee (as a plain cheque's cancel does), and one `SettleCheck` record (WAL tag unchanged) applies the balances and puts $\text{id}_{\text{m}}$ among the spent ids, so a cheque is cashed or cancelled once. On the wire the reading travels as its total and signature; the node reads them as a reading for the cheque being cashed, so one signed for another cheque fails step 6. Two things differ from the plain cheque's handler. A payee with no Pocket is refused (the plain handler opens one in the same record), so a cash is always one record whose first entry debits the drawer, the Pocket its seal reserved (`CONSENSUS_PONC.md` §4.2.2). And where `hybrid_accounts_only` holds, the meter key must be a quantum-safe key.

**What it does not do.** Nothing is locked. If the drawer's Pocket does not hold the amount and the fee when the cash runs, the cash is refused and the cheque stays uncashed; if the drawer cancelled first, it is dead. The payee decides how much service to give against that risk. The payer's device must be present to sign readings: if it stops, the payee can cash the last total it holds and no more. The rule does not know which reading is the latest: a payee may cash against an older, lower reading, which only costs the payee. A cheque is cashed once, so a payee who cashes early cannot come back with a later reading. A drawer who gives the meter key's secret to the payee, or names the payee's own key as the meter (the wallet refuses to write that), has written a plain cheque.

### 8.7 Milestone pledges with a backer veto (`xcr_contracts::milestone_pledges`)

A plain group pledge (`XCR.GROUP_PLEDGE.CREATE.V3`) pays its whole pot to the beneficiary when its goal is met. A milestone pledge releases the pot in $n$ scheduled **tranches**, $2 \le n \le 4$, and its backers can cancel the tranches not yet released. The plain pledge, its requests, its record (WAL tag 12) and its leaf are unchanged.

**The schedule.** Tranche $i$ ($1 \le i \le n$) is a share $s_i$ in basis points and an unlock time $u_i$. `validate_schedule(tranches, deadline)` accepts it iff:

1. $2 \le n \le 4$;
2. every $s_i \ge 1$ and $\sum_i s_i = 10{,}000$ exactly;
3. $u_1 = 0$, meaning the first tranche unlocks when the pledge is funded;
4. for $i \ge 2$: $u_i > \text{deadline}$, $u_i > u_{i-1}$, and $u_i \le \text{deadline} + 63{,}072{,}000$ (two years of 365 days; `MAX_TRANCHE_HORIZON_SECS`).

The pledge's id is the digest its creator signs, which binds the whole schedule:

$$\text{id} = \text{chain\_domain\_hash}(\texttt{"XCR.GROUP\_PLEDGE.MILESTONE\_CREATE.V2"}, \text{chain}, [\text{creator}, \text{beneficiary}, \text{LE}_{32}(|\text{title}|), \text{title}, \text{LE}_{64}(\text{goal}), \text{LE}_{64}(\text{deadline}), \text{schedule}, \text{salt}_{16}])$$

where $\text{schedule}$ is one byte $n$ followed by $\text{LE}_{16}(s_i) \,\|\, \text{LE}_{64}(u_i)$ for each tranche.

**Backers and the pot.** A backer joins with the plain pledge's join (`XCR.GROUP_PLEDGE.JOIN.V2`, request tag 32) at a seal whose time is before the deadline. The pledge keeps one entry a backer, the sum of their joins, in strictly increasing address order; it takes at most 500 backers. The join that brings the total to the goal or above **funds** the pledge: from then on it takes no more money, and the **pot** $P$ is the total pledged, fixed.

**Tranche amounts** (`tranche_amounts`). With integer division rounding down,

$$a_i = \left\lfloor \frac{P \cdot s_i}{10{,}000} \right\rfloor \ (i < n), \qquad a_n = P - \sum_{i<n} a_i$$

so $\sum_i a_i = P$ to the bit. At a seal of time $t$ a funded pledge's tranche 1 is due, and tranche $i \ge 2$ is due iff $u_i \le t$ (`tranches_due`).

**The veto threshold** (`veto_passes`). A backer's weight is what they pledged, $p_b$; $\sum_b p_b = P$. Let $V$ be the set of backers whose veto stands. The veto passes iff

$$2 \cdot \sum_{b \in V} p_b > P$$

computed in 128-bit integers. Exactly half does not pass; one bit more does. Heads are not counted. A veto is the backer's signature over $\text{chain\_domain\_hash}(\texttt{"XCR.GROUP\_PLEDGE.VETO.V2"}, \text{chain}, [\text{id}, \text{backer}, \text{LE}_{64}(\text{fee}), \text{salt}_{16}])$; a withdrawal is the same parts under `XCR.GROUP_PLEDGE.VETO_WITHDRAW.V2`. Each signed digest is a spent id once accepted, so neither can be replayed, also after the pledge has been cleared away. A veto is accepted only on a funded pledge, from a backer with no veto standing; a withdrawal only from a backer whose veto stands. Once the threshold is crossed the pledge has ended and no veto can be withdrawn.

**The refund** (`pro_rata_refund`). Let $R$ be the number of tranches released when the veto passes and $U = P - \sum_{i \le R} a_i$ the unreleased money. Every tranche not yet released is cancelled, including one that was due and had not been paid. With the backers $b_1 < b_2 < \dots < b_m$ in increasing address order (addresses compared as 32-byte strings),

$$r_j = \left\lfloor \frac{U \cdot p_{b_j}}{P} \right\rfloor, \qquad k = U - \sum_j r_j \ (0 \le k < m), \qquad \text{refund}(b_j) = r_j + [\,j \le k\,]$$

that is, the $k$ leftover bits go one each to the $k$ lowest addresses. $\sum_j \text{refund}(b_j) = U$ exactly, and no backer gets more than they pledged.

**In the node.** `CreateMilestonePledge` (request tag 206) is free and requires the beneficiary to hold a Pocket and the deadline to be after the seal's time and at most 365 days after it (`validate_deadline`). `VetoGroupPledge` (tag 207) costs the backer at least the minimum fee. Create, join and veto are contract operations; each is one `UpsertMilestonePledge` record (WAL tag 53) carrying the whole pledge, and the only Pocket it lowers is the one that pays (`CONSENSUS_PONC.md` §4.2.2). A veto that passes stores the refunds as **owed** and pays nobody in that record.

Money leaves a milestone pledge only in seal-time settlement, which every node runs after a seal's operations at the seal's time $t$ and which only credits:

- an open pledge with $t \ge \text{deadline}$ is refunded: each backer is owed exactly what they pledged;
- a funded pledge's due, unreleased tranches are paid to the beneficiary in one credit; after tranche $n$ the pledge is completed;
- every owed refund is paid to its backer.

A credit to an address that holds no Pocket at that seal (it may have been archived), or that would overflow one, is not made: the tranche stays unreleased, or that refund stays owed, and the next seal tries again. One backer without a Pocket does not delay the others.

**Supply check.** The pledge holds, and the ledger counts as locked: while open, everything pledged; while funded, $P - \sum_{i \le R} a_i$; after a refund or a veto, the sum of the refunds still owed. Its leaf (`XCR.STATE.MILESTONE_PLEDGE.V1` over the stored layout) is in the state root for as long as it is open, funded or owes a refund. A pledge that has ended and owes nothing has no leaf and is cleared away 30 days after the seal at which it ended; its id and every accepted join, veto and withdrawal stay among the spent ids.

**What it does not do.** A veto cannot take back a tranche already released. Weight is money pledged, so whoever pledges more than half of the pot decides alone, and nothing stops the beneficiary or the creator from being that backer. The network does not know whether a milestone was met: a tranche is released at its time unless the backers have stopped it.

### 8.8 Pockets: who opens one, and what it may spend

**Opening.** A Pocket at address $a$ with key $K$ ($\text{addr}(K) = a$) is opened by `RegisterPocket` (request tag 2) only with $K$'s signature over

$$\text{id}_{\text{open}} = \text{chain\_domain\_hash}(\texttt{"XCR.POCKET.REGISTER.V1"}, \text{chain}, [a, \text{LE}_{64}(\text{daily\_limit}), \text{LE}_{64}(\text{grant})])$$

(`xcr_contracts::pocket_registration`). The grant is clamped by the network (zero on Mainnet). Registering a Pocket that exists changes nothing. A Pocket opened while its owner claims money into it (a stealth output, a held payment, a drop, a cheque; each signed by the new owner) gets $\text{daily\_limit} = $ `DEFAULT_POCKET_DAILY_LIMIT` $= 250 \cdot 10^6$ bits, as does a miner's reward Pocket opened by a seal. A cheque cashed to a payee with no Pocket is one `SettleCheck` record (WAL tag 8) that debits the drawer and carries the payee's new Pocket holding the amount.

**Free transfers.** A `FreeDailyTransfer` of $x$ from a Pocket of balance $b$ is accepted only if $b - x \ge 10^6$ bits (`FREE_TRANSFER_MIN_BALANCE_BITS`), at most three a day.

**Daily limits for contract spends** (`xcr_storage::pocket_spending`). A node writes `OpenSeal` $(E, t)$ (WAL tag 54) before the operations of the seal of epoch $E$ dated $t$; the seal's day is $d = \lfloor t / 86{,}400 \rfloor$. For every contract record and every Pocket $p$ whose balance it lowers from $b$ to $b' < b$, except a Pocket lowered by an `UpsertVaultState` of its own owner's vault, let $x = b - b'$. With $(s, d_p, L)$ the Pocket's daily spend, current day and daily limit: if $d > d_p$ then $s \leftarrow 0$, $d_p \leftarrow d$; the record is refused if $s + x > L$; otherwise $s \leftarrow s + x$. The same rule, applied when the record is read back from the log, gives the same $(s, d_p)$.

**Liveness.** A contract spend from $p$ records owner activity at $E$; a payment (`RecordFastFinality`, which carries its certified epoch $e$) at $e$. Activity at $a$ sets $\text{last\_active} \leftarrow \max(\text{last\_active}, a)$ and cancels a claim started at $s$ iff $\text{last\_active} + \text{inactivity\_epochs} > s$.

### 8.9 Drops: a claim is signed, not a revealed secret (`xcr_contracts::held_payments_and_drops`)

A drop link `xcrdrop1_` carries $(\text{id}, \sigma)$ with a 32-byte secret $\sigma$. The secret derives the claim keypair $K_\sigma = \text{Keypair::from\_seed}(\text{hybrid}, \text{domain\_hash}(\texttt{"XCR.DROP.CLAIM\_KEY.V1"}, [\sigma]))$, and `CreateDrop` (request tag 61) commits to $r = \text{addr}(K_\sigma)$ (`claim_key_root`) inside

$$\text{id} = \text{chain\_domain\_hash}(\texttt{"XCR.DROP.CREATE.V3"}, \text{chain}, [\text{creator}, \text{LE}_{64}(\text{each}), \text{LE}_{16}(n), r, \text{LE}_{64}(\text{expiry}), \text{LE}_{64}(\text{fee})])$$

signed by the creator; $\text{expiry}$ must be later than the seal's time. `ClaimDrop` (tag 62) pays one share to $c$ only if, with $m = \text{chain\_domain\_hash}(\texttt{"XCR.DROP.CLAIM.V2"}, \text{chain}, [\text{id}, c])$, a key $K$ with $\text{addr}(K) = r$ and $c$'s own key both sign $m$, the seal's time is before $\text{expiry}$, a share is left and $c$ has not claimed this drop. The secret never reaches the network, and a claim copied in transit and given another claimant fails both signatures. `ReclaimDrop` (tag 71) returns $\text{each} \cdot \text{remaining}$ to the creator, once, only at or after $\text{expiry}$ and only with the creator's signature over $\text{chain\_domain\_hash}(\texttt{"XCR.DROP.RECLAIM.V1"}, \text{chain}, [\text{id}, \text{creator}])$.

### 8.10 Creating a group pledge (`xcr_contracts::group_pledges`)

Creating a plain pledge (`CreateGroupPledge`, request tag 31) or a milestone pledge (`CreateMilestonePledge`, tag 206) costs the creator a signed `fee` of at least the network minimum: the create digests (`XCR.GROUP_PLEDGE.CREATE.V3`, `XCR.GROUP_PLEDGE.MILESTONE_CREATE.V3`) carry $\text{LE}_{64}(\text{fee})$ before the salt, and the one record that stores the pledge takes the fee from the creator's Pocket. A plain pledge created at seal time $t$ needs $t < \text{deadline} \le t + 31{,}536{,}000$ (`MAX_GROUP_PLEDGE_SPAN_SECS`, 365 days), as a milestone pledge already did. The total pledged, $\sum a_i$, is computed with checked addition (`group_pledge_total`); a join that would overflow it is refused, and so is a payout or refund that would overflow a Pocket.

`ListMilestonePledges` (request tag 75) answers `MilestonePledgeList` (response tag 125): every milestone pledge the node holds in which the address is the creator (relation bit 1), the beneficiary (bit 2) or a backer (bit 4), as `(id, title, status, relation)`, open pledges first, then funded, then ended ones, at most 64 with `truncated` set if more were left out. It reads the state and changes nothing; `xcr-cli milestone-pledge-list` prints it.

### 8.11 A cheque's fate on chain (`xcr_contracts::checks`)

Cashing or cancelling a plain or metered cheque puts its id among the spent ids. A cancel, which costs the drawer the network's minimum fee, also records $\text{domain\_hash}(\texttt{"XCR.CHECK.CANCELLED.V1"}, [\text{id}])$ (`check_cancelled_marker`) in the same operation, so the state tells the two apart: `GetCheckStatus` (request tag 73) answers `CheckStatus` (response tag 123) with 0 when the id is not spent, 2 when the marker is, and 1 otherwise (`check_status`).
