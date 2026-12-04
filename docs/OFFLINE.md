<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Paying without a connection

**Status:** built and tested on a local network, not yet on the practice network or audited ·
**Last updated:** 4 December 2026

Two features for people with little or no internet:

1. **Offline payments.** Two people pay each other in person, phone to phone, with no internet
   at all, like handing over cash. The payer sets money aside beforehand, while online.
2. **Relayed payments.** A wallet with a poor connection signs a complete payment and hands it
   to anyone who can reach the network: a nearby phone running Credits, or a Credits gateway
   reached by text message or any other store-and-forward channel.

This page states what each feature guarantees and what it does not. For how to use them, see
[Getting started, section 18](GETTING_STARTED.md#18-paying-without-a-connection).

---

## 1. Offline payments

### How it works

1. **Set money aside (online).** The payer locks an **offline allowance** on-chain: an amount,
   up to the network's cap (100 XCR at launch), and a last day for paying offline, up to 30
   days ahead. The money can now be spent only by offline payments the owner signs. Nobody can
   take it back early, including the owner.
2. **Pay (offline).** The payer's phone signs an **offline payment**: an amount, the
   recipient's full address, a **counter** (1, 2, 3...) and a **slice** of the allowance
   (`[start, start + amount)`, where `start` is everything the wallet already paid from it). The
   phone saves the new counter and slice position to disk **before** it shows the payment, so a
   crash can never make it sign the same slice twice. The payment travels to the other phone as
   a sequence of QR codes.
3. **Accept (offline).** The receiver's phone checks everything it can (below) and keeps the
   payment.
4. **Settle (online).** The next time either phone is online, the payment is handed in. Anyone
   may hand it in; it can only ever pay the recipient it names. A recipient with no account yet
   gets one. Like every contract operation, the claim is paid when the epoch it was handed in
   during is sealed: within a minute on the public networks
   ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.1).
5. **Leftover returns.** Seven days after the allowance's last day (the claim window), plus an
   hour, anyone may close it. Whatever wasn't paid out goes back to the owner. The payer's
   wallet does this by itself the next time it's online.

### What the receiver checks offline

`check_offline_payment` runs with no network. The rules live in
`xcr_contracts::offline_allowance` and are re-exported as `xcr_sdk::offline_allowance`:

| Check | What it rules out |
| :--- | :--- |
| The payer's signature, which covers every byte of the payment and of the allowance's terms | A forged payment, or one changed by anyone after signing |
| The payment names this wallet | A payment meant for someone else |
| The slice fits inside the allowance, and the counter is between 1 and 100 | A payment for more than the allowance holds |
| The allowance is no bigger than the network's cap | An allowance the network would never have accepted |
| The amount is within the receiver's own offline limit (25 XCR unless changed) | A payment bigger than the receiver is willing to risk |
| The allowance's last day hasn't passed (allowing 10 minutes of clock difference) | A payment against an allowance that has run out of time |
| It doesn't reuse a counter or slice of a payment this phone already holds from the same allowance | The payer paying the same receiver twice with the same money |

What the receiver **cannot** check offline:

- **That the allowance was really funded.** The allowance's terms and the payer's signature
  travel with the payment, but proof that the network accepted it would need either a
  connection or a certificate signed by the network's current validators, which change every
  minute and can't be checked offline. A payment against an allowance that was never set
  aside is refused when it's handed in, and the receiver gets nothing.
- **That the payer hasn't given the same slice to someone else.** Without trusted hardware no
  offline scheme can prevent this: two receivers who never meet can't compare notes. The
  network detects it afterwards (below).

The apps say both of these on the review screen, every time, before the receiver accepts.

### What the network guarantees

- **It never pays out more than the allowance.** Each payment is paid from the allowance
  only, never from the payer's other money.
- **Each payment is paid at most once.** Handing the same payment in again changes nothing.
- **Nobody can redirect a payment.** It pays only the recipient it names, whoever hands it in.
- **Honest payments all settle, in any order.** A wallet that pays honestly gives every payment
  its own counter and slice. Those never conflict, so each is paid in full at the seal that
  follows its hand-in, whatever order they arrive in at whichever node.
- **Every receiver is paid in full as long as the payer signed no more than the allowance in
  total**, even if slices were reused by mistake (a phone restored from a backup, say).
- **Nobody can take the allowance back while a receiver may still be on the way.** It stays
  locked for the whole claim window.

### Conflicting payments

Two payments **conflict** when they share a counter or their slices overlap: the owner signed
the same money twice. When the network sees a payment that conflicts with one it already has:

1. The new payment is recorded but **held**, not paid. The allowance is marked
   **double-spent**, publicly, and every later payment from it is held too.
2. Payments already paid stay paid.
3. When the allowance closes, the held payments are paid from what's left of it: in full if
   it covers them all, otherwise **in proportion to their amounts** (the few bits lost to
   rounding are burned). Only then does anything go back to the owner, and after a real double
   spend nothing does.

So a reused slice costs the person who was paid second, not the network, and the owner never
gets back money that a held payment is owed.

### The most a cheating payer can gain

A payer who cheats can take, from **each person they pay offline**, at most what that person
accepted: never more than the allowance, which is capped at 100 XCR, and never more than that
receiver's own offline limit. They can't take anything from people whose payments were handed
in first, and they can't take anything that has settled.

What they **can** do is give the same allowance to several people before any of them gets
online, or pay against an allowance they never funded. The total they could take that way grows
with the number of people they fool. That is the honest limit of paying offline, and it is why:

- allowances are small and capped by the network;
- each receiver sets how much they accept offline;
- the app tells the receiver, every time, what it couldn't check;
- a double spend is public and permanent on-chain: the allowance is marked, with the payer's
  address and both signed payments in the record. The network doesn't freeze, block or take
  anything from anyone because of it; Credits has no such powers.

For larger amounts, wait until either side is online.

### Order of arrival

Claims are contract operations, so every node runs them in the one order the epoch's seal
gives them ([CONSENSUS_PONC.md](CONSENSUS_PONC.md) §4.2.1). While the payer signs nothing
twice, every payment is paid, whatever that order is. When the payer has signed two
**conflicting** payments, the one the seal lists first is paid and the other is held, and
every node agrees which is which. A claim counts if the seal that lists it is dated inside the
claim window, so the window ends at the same moment on every node. The allowance cannot close
for another hour after that, so the close itself doesn't race.

### Several devices, one wallet

Each device keeps its own record of what it paid from an allowance. Only the device that set
an allowance aside can pay from it. Another device with the same wallet (or the same device
restored from backup words) finds the allowance on the network, shows it, and closes it when
it's due, but won't pay from it, because it can't know which slices were already used.

### Quantum safety and size

Offline payments are signed with the wallet's hybrid Schnorr + ML-DSA-65 key and carry its
public key material, so they check with no network: about 5.5 KB, or 7,400 characters of
text. That is too long for one QR code a camera can read off a phone screen, so the payer's
phone shows it as about 10 numbered QR codes in turn (`xcrpart1_…`), and the receiver's camera
keeps reading until it has them all, in any order.

### Bluetooth and NFC

Not in this release. The shared phone layer (`xcr-mobile`, in the `xcr-ui` repository) has the
camera and the secure keystore, but no Bluetooth or NFC access yet. Adding them safely means new Android and
iOS permission prompts, pairing that can't be spoofed by a nearby attacker, and testing on real
devices; none of that is done. Nothing in the payment format depends on QR codes: the same
`xcroffline1_…` text can later go over any link, and it is safe over an untrusted one, because
the signature covers everything.

---

## 2. Relayed payments

### How it works

1. With no connection, the sender's wallet signs an ordinary payment on its own **payment
   lane**: a fresh lane picked at random, so it settles whatever else the wallet pays
   meanwhile, and in whatever order relayed payments arrive. The code is `xcrrelay1_…`.
2. The sender hands the code to anyone who can reach the network:
   - **a nearby phone** running Credits (Offline → Pass on), which scans it and sends it. A phone
     that can't reach the network either keeps the code in its own outbox and sends it by
     itself once it can;
   - **a Credits gateway**, by text message or any channel that can post text
     (`POST /api/relay`). The code splits into about 57 messages of 160 characters; the gateway
     joins them in any order, and SMS gateways' form posts (a `Body` field) work as they are.
     `xcr-gateway --relay --node <ip:port>` runs a relay with no wallet.
3. The sender's outbox shows each payment as **waiting**, **settled**, **refused** (with the
   reason), **cancelled** or **not sent** (below), updated whenever the sender's phone is
   online.

### The outbox

The outbox holds the wallet's own payments signed to send later, and codes other people gave
this phone to pass on. Each time the phone reaches the network it first asks whether each
waiting payment has settled (by its transaction id; an offline payment is looked up in its
allowance's record), so nothing is ever sent twice, then sends each one that is due, once. A
try that can't reach the network waits 2 minutes before the next, then 10 minutes, then an
hour; after 4 such tries the phone stops and the payment shows as **not sent** until the
person sends it again or removes it. While a payment hasn't settled, the sender can send it
themselves or cancel it.

**Removing** an item only takes it off this phone's list. Removing your own payment that
hasn't settled does **not** cancel it: the code is complete and signed, so anyone who has it can
still send it. To stop it, cancel it first. A phone keeps at most 200 codes from other people.

### What's guaranteed

- **Nobody can change it in transit.** The payment is signed in full: amount, recipient, fee,
  lane. A relay or anyone else who changes a byte makes the signature fail, and every relay
  checks the signature before forwarding, so a changed code isn't even passed on.
- **It settles at most once.** Passing it on twice, by two different people, pays once.
- **A relay can't spend anything else.** The code authorises one payment, to one address.
- **A relay that can't reach the network keeps the code** (on disk) and sends it later: store
  and forward. A phone does so as described under "The outbox"; a gateway relay retries every
  30 seconds.
- **Cancelling works until it settles.** Cancelling uses up the payment's lane with the
  smallest payment to yourself, so the relayed payment can never settle after that. If someone
  passes it on first, it has settled and can't be cancelled.

### What isn't

- **Privacy.** Relayed payments are public payments: the relay, and anyone watching the
  network, sees the sender, the recipient and the amount. Private payments need the network to
  build, so they can't be signed offline.
- **Timing.** It settles when someone passes it on. The sender learns that only when their own
  phone next reaches the network (or the relay tells them some other way).
- **Text messages are long.** At about 57 messages per payment, SMS works but is slow and may
  cost money; a gateway that accepts long messages takes it in one.
- **Lane collisions.** If another device with the same wallet used the same lane first, the
  payment is refused ("its payment lane was used"), and the outbox says to sign it again.
  Nothing is lost.

---

## 3. The consensus change

Added before genesis, and additive ([UPGRADES.md](UPGRADES.md) §8): new tags only, one new rule-table
field, and no existing message, record or rule changes meaning. A node without it refuses the
new messages as malformed.

| Kind | Tag | Name | Notes |
| :--- | ---: | :--- | :--- |
| RPC request | 130 | `OpenOfflineAllowance` | Owner signs the allowance id, which commits to every term |
| RPC request | 131 | `ClaimOfflinePayment` | Anyone may hand in a payment; pays only its recipient |
| RPC request | 132 | `CloseOfflineAllowance` | Anyone, from an hour after the claim window |
| RPC request | 133 | `GetOfflineAllowances` | Read-only, up to 4 by id |
| RPC request | 134 | `ListOfflineAllowances` | Read-only, an owner's allowances (for restored wallets) |
| RPC response | 80 | `OfflineAllowanceStates` | Each allowance and every payment recorded against it |
| WAL record | 36 | `UpsertOfflineAllowance` | The whole allowance after each change, with its balance changes |
| Rule-table field | – | `max_offline_allowance_bits` | 100 XCR on every network at genesis; `0` turns the feature off |

Domain-separation tags: `XCR.OFFLINE.ALLOWANCE.V2` (allowance id), `XCR.OFFLINE.PAYMENT.V2`
(payment id), `XCR.OFFLINE.CLOSE.V1` (close record id), `XCR.STATE.OFFLINE_ALLOWANCE.V1` (state
leaf), `XCR.TEXT.PARTS.V1` (part ids).

An open allowance is one leaf of the state root, committing to every payment recorded against
it in payment-id order, so the root doesn't depend on arrival order. Its unpaid amount counts
towards the locked-contracts total in the supply check; a closed one counts for neither. Relayed
payments need no consensus change: they are ordinary lane payments.

### Tests

- `xcr-ops`, `offline_allowance_tests` (the rules as pure functions): honest payments settle in
  any order; replaying the records gives the same state root; nobody can close early; late
  payments are refused; **a double spend never pays out more than the allowance** (held, then
  shared in proportion at close, nothing back to the cheat); a partial reuse is made whole from
  what's left; bad opens and tampered payments are refused; a claim counts only if its seal is
  dated inside the claim window.
- `xcr-storage`: the record round-trips, and compaction and replay keep open allowances and
  the state root.
- `xcr-cli/tests/offline_daemon.rs` (real daemon): payments made and accepted with no network
  settle later; a recipient with no account gets one; **a double-spend attempt** against the
  allowance is held and never paid twice; a payment against an allowance never set aside isn't
  paid; a payment signed offline is passed on by a nearby phone, a changed copy is refused, and
  a cancelled one can never settle; a phone with no connection keeps a code and passes it on,
  once, when it's back online; an offline payment kept by a passer-by settles when it's handed
  in later, and one from a double-spent allowance is reported as held.
- `xcr-wallet`, `offline::tests`: a kept code survives a restart; a refresh sends each waiting
  payment once, never one the network already has, and waits 2 minutes, 10 minutes and an hour
  between tries before it stops; removing your own payment says it isn't cancelled; whether a
  payment was refused, is already there or is held comes from the kind of reply and from the
  network's record, never from its words; records written before tries were kept still read.
- `crates/xcr-gateway/tests/relay_daemon.rs` in the `xcr-gateway` repository (real daemon): a
  payment texted to a relay in SMS-sized parts, out of order, settles; a relay whose node is down queues it on disk and sends it later.
- App tests: the receiver's review shows what can't be checked offline; a code that doesn't
  check out can't be passed on.

### Not done yet

- Not run on the practice network, and not audited. The practice network's nodes must upgrade
  before wallets use it (they refuse the new tags until then).
- Bluetooth and NFC (above).
- No CLI commands; the apps and the shared `xcr_wallet::offline` module are the interface.
