# Getting Started with Credits

Welcome to Credits. This guide walks you through installing Credits Desktop, setting up your wallet, sending and receiving, trading, protecting your savings, and earning by taking part in the network.

---

## 1. Install Credits Desktop

On Windows, run the installer in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-desktop.ps1
```

This installs `xcr-desktop.exe` in `%LOCALAPPDATA%\Programs\Credits` and adds a **Credits Wallet & Miner** shortcut to your desktop and Start menu.

On macOS and Linux, you can run the same app from source:

```bash
cargo run --release -p xcr-desktop
```

---

## 2. First launch

The first time you open Credits Wallet & Miner, a short three-step guide sets up your wallet:

1. **Create your wallet.** You can set a password, which encrypts the wallet file and locks spending on a shared computer. Earning carries on in the background while the wallet is locked.
2. **Save your 24 recovery words.** Write them down, or keep the backup card somewhere safe and offline. Credits has no account server, so these words are the only way to restore your wallet on a new device. Please never share them with anyone.
3. **Choose whether to take part in the network.** Leave **Join the network & earn Credits automatically in the background** and **Auto-start earning real Mainnet XCR on Jan 1, 2027 (00:00 UTC)** selected if you'd like your computer to earn rewards.

---

## 3. Your wallet

The **Wallet** tab shows everything you hold:

- **XCR**, split into your spendable **Pocket**, your protected **Safety Vault**, and any **shielded** (private pool) balance.
- **Other tokens** issued on Credits, with reference prices, their value in XCR, and **Send** and **Trade** buttons.
- **Hide Figures**, in the top bar, masks every amount in the app, which is useful in public or when sharing your screen.

**"Move to a New Wallet Before Mainnet."** Wallets made before 29 November 2026 got their key from the clock, so it could be worked out. If you see this card, make a new wallet from it: write down the 24 new words, review, and move. Your money goes to the new wallet privately in a few seconds, and the old wallet file is kept in the app folder. Empty your Safety Vault and private balance first; the card tells you if anything is still in them. Until you move, the app won't use mainnet with the old wallet.

---

## 4. Send and receive

- **Free daily transfers.** Your first three transfers each UTC day have no network fee. After that, a transfer usually costs a fraction of a cent, and it settles in about 200 ms.
- **Readable names.** Register a name such as `@alice.xcr` on the Home tab, so people can pay you without copying a long address.
- **Drops.** On the **Send & Receive** tab, you can create a drop (`xcrdrop1_…`) for someone who doesn't have Credits yet. When they install the app and open the link, the funds go straight into their wallet.
- **Check before you send.** Every payment opens a review screen with the full recipient address, the fee and the total. Please check the whole address, not just the first and last few characters.

---

## 5. The Exchange tab

You can trade from your own wallet, without depositing funds with anyone:

- **Swap or place orders.** Swaps are routed across the on-chain order book and the liquidity pools for the best price. You can also place limit orders, including immediate-or-cancel.
- **Automated market making (optional).** The app can quote buy and sell prices for you using a restricted key that can trade but can't withdraw.
- **Swaps with other coins.** Trade XCR directly with Bitcoin (on-chain or Lightning), ETH, USDT or USDC through atomic swaps. Either both sides of the trade complete, or both are refunded, and nobody holds your funds in between.
- **Cash trades.** Buy or sell XCR for a bank transfer through a two-of-three escrow with a security deposit. You and the other trader choose an arbiter you both trust.

---

## 6. The Safety Vault

We suggest keeping everyday spending money in your Pocket and moving larger savings into the **Safety Vault**:

- Every Vault withdrawal waits **24 hours**, with a countdown on the Home and Safety Vault screens.
- Vault funds are never used for exchange orders or automated trading.
- If a withdrawal you didn't make ever appears, click **Emergency Undo** within the 24 hours. The withdrawal is cancelled and your Vault balance is restored.

---

## 7. Earning and updates

- **Choose how much of your computer to use.** On the **Home & Earnings** tab you can switch at any time between **Eco** (one CPU core), **Balanced** (half your cores) and **Max** (all cores). Your graphics card stays idle when the network is quiet, and only helps with proofs when there are transactions to prove.
- **Practice network, then mainnet.** Until launch, the app connects to the public practice network (`xcr-testnet-beta-2027`). Mainnet (`xcr-mainnet-2027`) starts automatically on **Friday 1 January 2027 at 00:00 UTC**, with the first Bitcoin block mined in 2027.
- **Signed updates.** Every update is checked against a pinned release signing key (`5209f3b37291…`, which replaced `7c597663533b…` on 30 November 2026) and a SHA-256 checksum before the **Update Ready — Restart** button appears.

---

## 8. Deeds and endorsements

Both live under the **Wallet** tab, in Credits Desktop and Credits Mobile.

- **Deeds** are one-of-a-kind items: a ticket, a warranty, a licence, a bill of lading. A deed has a collection (`EXPO-2027`), a title (`Row A, Seat 12`) and a fixed fingerprint of the text it stands for. Only the holder can send it on; nobody can move it for them.
  - **Issue one** with **Issue a new deed**. Keep the exact text it stands for: anyone checking the deed needs it, and only its fingerprint goes on-chain.
  - **Send one** from its **Details**. The review shows the full address of the new holder.
  - **Check one** someone offers you: paste its id under **Look up**, see who issued it and who holds it, and paste the text it should stand for to check it matches. **Your record of this deed** lists when this wallet issued, received or sent it.
- **Endorsements** are signed claims one person makes about another, such as "passed our safety audit". Only a fingerprint of the claim goes on-chain.
  - **Endorse someone** with their `@handle` or address, a type (`AUDIT-PASS`), the claim and how long it stays in force. You then get a proof (`xcrclaim1_…`): send it to them, since it's the only copy of the claim. **Copy Proof** gives it to you again later.
  - **About you** lists endorsements others made about you; ask the endorser for the proof.
  - **Check an endorsement** someone shows you by pasting their proof. The app says whether it's valid, revoked, expired, or doesn't match what the endorser signed, and shows the endorser's full address so you can compare it with one you trust.
  - **Revoke** one you issued at any time. Revoking is permanent.
- On the command line: `deed-issue`, `deed-send`, `deed-list`, `deed-show --deed-id <id> [--memo <text>]`, `endorse`, `endorse-revoke` and `endorse-verify --proof <xcrclaim1_…>`.

---

## 9. Refusing tiny payments (deposit filter)

If strangers send your address or `@handle` tiny amounts ("dust"), you can turn them away. The filter is your own choice: only you can set, change or turn it off, and it never takes anything from anyone.

- **Set it** under **Advanced → Deposit Filter** in Credits Desktop, or **Settings → Deposit filter** in Credits Mobile. Choose a minimum payment, and optionally a list of approved senders (`@handles` or addresses, up to 16) whose payments you always accept. You can also accept payments **only** from approved senders.
- **Turn it off** with **Turn Off**. You then accept payments of any size from anyone.
- **When you're the sender.** If someone's filter refuses your payment, nothing is sent and the app tells you why: for example, "@maya doesn't accept payments under 1.00 XCR (their deposit filter)". The network enforces the filter on public payments; private payments hide who they're for, so Credits wallets check the filter before paying an `@handle` or address.
- On the command line: `deposit-filter --amount <minimum, e.g. 1.00> [--strict] [--allowlist <@a,@b>]`, `deposit-filter-show [--to <@handle>]` and `deposit-filter-clear`.

---

Thank you for trying Credits. If you have questions or suggestions, we'd be glad to hear from you on GitHub.
