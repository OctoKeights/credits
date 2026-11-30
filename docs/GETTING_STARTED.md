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

## 8. More ways to pay

These are under **More ways to pay** at the bottom of the **Send & Receive** tab on the desktop, and under **Send** on your phone. Each one opens a review screen before anything is signed.

- **Limited keys.** Give an app, a game or a script its own key (`xcrlimitkey1_…`) instead of your wallet's. You choose a spending limit, the one address or `@handle` it may pay (or anyone), and how long it lasts. Copy the key into the app straight away: it is shown once and never saved. Your list of issued keys shows how much each has spent (network fees count toward the limit), and **Revoke** stops one immediately.
- **Fee covered by someone else.** A shop or a friend can pay your network fee, so you pay exactly the price. Paste a shop's payment link that offers to cover the fee (it has `cover=` in it) and review the payment: your wallet signs it and sends it to the shop, which adds the fee. To ask a friend, make a request (`xcrfeecover1_…`, valid for an hour) and send it to them; they paste it under **Cover someone's fee**. Either way, if nobody covers the fee, nothing is spent. Shops running the Credits gateway get a covered link from `/api/invoice-uri?…&cover=1`.
- **Pre-signed transfers.** Sign a payment now and send it later, for example from a wallet kept on an offline computer. **1. Prepare** it on an online device (leave **From** empty for this wallet, or enter a cold wallet's address); it gets its own payment lane, so it stays valid while you keep paying as usual. **2. Sign** it on the device with the key: scan the QR code or paste the `xcrpresigned1_…` text. The signed transfer is too long for a QR code, so copy it or, on the desktop, save it to a file. **3. Send** it from any online device when you're ready. A signed transfer doesn't expire; until it's sent, its wallet can **Cancel** it.
- **Pay buttons.** Under **Open a pay button**, paste a website's pay button address (`…/api/pay-button?…`), its code, or an `xcr:` link. The app shows each choice the button offers, and paying one opens the usual review with the full recipient address. The app opens `http://` addresses (for example a shop's gateway on your own network); for an `https://` site, copy the button's code or payment link instead. **Make a pay button** gives you a payment link with a QR code, the code to put on your website, and, if you run the Credits gateway, the two lines of HTML that show the button on any page.
- **Invoices in dollars or euros.** An invoice can be priced in a local currency (`xcr:…?price=15.00&currency=USD`) and paid in XCR at the network's reference price, the middle of the prices independent reporters submit. Paste or scan it under **Pay an invoice** and tap **Check the price**: the review shows the price, about how much XCR that is, who reports the price and when, and the most it can take (2% above, in case the price moves before it settles; if it moves further, nothing is paid). **Make an invoice** gives you a link and QR code in USD or EUR. On the practice network nobody reports dollar or euro prices yet, so these invoices can't be paid there; the app says so rather than guessing a price.

---

Thank you for trying Credits. If you have questions or suggestions, we'd be glad to hear from you on GitHub.
