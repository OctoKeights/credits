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
- **Pay in one token, they receive another.** When you send a token (the **Send** form under your tokens on the Wallet tab, or **Send** on Credits Mobile), choose what they receive under **They receive**: XCR, or a different token. Enter what they should get. The app reads the order book and shows the rate, the most you can pay (with the price room you choose: 0.5%, 1% or 3%) and any XCR that comes back to you. The conversion happens in the same step as the payment: they get exactly that much XCR (or at least that many tokens), or the payment is refused and nothing is spent. The network fee is paid in XCR. Payments go to an `@handle` or `xcr1_` address.
- **Check before you send.** Every payment opens a review screen with the full recipient address, the fee and the total. Please check the whole address, not just the first and last few characters.

---

## 5. The Exchange tab

You can trade from your own wallet, without depositing funds with anyone:

- **Swap or place orders.** Swaps are routed across the on-chain order book and the liquidity pools for the best price. You can also place limit orders, including immediate-or-cancel.
- **Bundles: several steps, all or nothing.** On the **Bundle** tab (Desktop: Exchange; Mobile: Trade), add up to 16 steps: pay XCR, send a token, buy or sell a token. For example, sell a token, pay two people from the proceeds and send a third some of what's left, in one go. Buys and sells get a price limit from the order book when you add them, plus the price room you pick. Steps run in the order shown (on Desktop you can move a step up). The app checks each step against what you'll have at that point, then the review lists every step and the most XCR the bundle can take, which is signed into it. Either every step happens or none do, and nothing is spent.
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

## 8. Together: held payments, group pledges, burns and polls

These live on the **Together** tab on the desktop, and behind the **Together** row on the phone's Wallet screen. Each one opens the usual review screen before anything is signed.

- **Held payments.** Pay someone who may not have a wallet yet. Enter their full address (`xcr1_…`) or @handle, the amount, and how long they have to claim it, then send them the **claim ID** yourself. They paste it under **Claim one sent to you** (it works even in a brand-new wallet). If they haven't claimed it by the deadline, **Take back** returns it to you. Your held payments show whether each is waiting, claimed or taken back. The same claim box on the phone also takes drop links (`xcrdrop1_…`).
- **Group pledges.** People pool money towards a goal. Start one with a title, the @handle or address that receives it, a goal and a deadline, then share its ID. Backers paste the ID (or tap **Back this**) and pledge an amount; it's held until the pledge closes. Once the goal is met, or the deadline passes, anyone can **Close it**: if the goal was reached everything goes to the receiver, otherwise every backer gets their money back. Nobody can stop a pledge or send the money anywhere else.
- **Burn receipts.** Burning destroys XCR, or some of a token you hold, for good, with a public memo. Tick **I understand** first; the review says plainly that it can't be undone. You get an `xcrburn1_…` receipt to keep or share. Anyone can paste a receipt (or a bare burn ID) under **Check a receipt** to see whether that exact burn is on chain: a receipt with any detail changed won't match.
- **Polls (practice network only).** Polls ask what people think. **A poll changes no rule, and its result is never applied**: Credits' rules change only through upgrades miners signal for ([how upgrades work](UPGRADES.md)). Polls appear only on networks whose rules allow them, so you won't see them on mainnet. You can open a poll, vote Yes, No or Abstain (weighted by your balance), or let someone you trust vote for you; they can't touch your money.

---

Thank you for trying Credits. If you have questions or suggestions, we'd be glad to hear from you on GitHub.
