<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Getting started with Credits

Welcome to Credits. At launch the published apps are the node and a small command-line wallet for Linux and Windows: make or restore a wallet, see the balance, send, receive, and talk to a node. This guide then walks through the windowed desktop, which is released after that, Linux first and then Windows, and through sending, receiving, trading, protecting your savings, and earning. Android follows the desktop apps. Mac, iPhone and iPad are last. Each of those releases waits until the one before it has been out long enough to see how people use it.

Credits Desktop groups its screens in a sidebar: **Home**, **Activity**, **Pay**, **Trade**, **Grow**, **Other assets**, **Together**, **Ownership**, **Mining and proving**, **Node**, **Security and recovery**, **Settings** and **Advanced**. Credits Mobile (coming soon) has five tabs: **Home**, **Pay**, **Trade**, **Grow** and **You**. Some features are available only in the command-line wallet, `xcr-cli`; this guide says so where that is the case. Give `xcr-cli` the network with `--testnet` (or `--devnet` for a local development network); without one it uses mainnet's keys and signs for mainnet. Every signature names the network it was made for, so use the same network as the node you send to: a node refuses anything signed for another network.

**`xcr-cli` and your wallet passphrase.** `xcr-cli` never takes a passphrase on the command line or from an environment variable, where other programs on the computer can read it. When a command opens an encrypted wallet it asks for the passphrase without showing what you type. For scripts, add `--password-stdin` and pipe it in: the first line of standard input is the `--wallet` file's passphrase (it also encrypts a wallet the command creates, such as `init-wallet` or `recover`), and a command that sets a new passphrase reads that from the second line. `xcr-cli encrypt-wallet` gives an unencrypted wallet a passphrase, or changes it (a duress PIN set in the apps stays as it was). `xcr-cli decrypt-wallet --out <new file>` writes an unencrypted copy to a new file and leaves the encrypted wallet as it is; anyone who can read that copy can spend, so delete it when you're done. Every encrypted wallet file, from the apps or `xcr-cli`, has the same two-slot shape (`XCRENC06`, Argon2id), so a file with a duress decoy looks like any other.

---

## 1. Install Credits Desktop

Each release of Credits Desktop has its own installer, which installs that release and no other. Replace `<tag>` with a tag from the [releases page of `xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop/releases).

Download the installer, check it, read it, then run it. The installer attached to a release is listed in that release's `SHA256SUMS.txt`, and the release workflow's build-provenance attestation covers it, so `gh attestation verify` (the [GitHub CLI](https://cli.github.com), signed in) shows it is the file `xcr-org/xcr-desktop`'s release workflow published for that tag.

On Windows (64-bit x86), in PowerShell:

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/xcr-org/xcr-desktop/releases/download/<tag>/install-desktop.ps1 -OutFile install-desktop.ps1
gh attestation verify install-desktop.ps1 --repo xcr-org/xcr-desktop
notepad install-desktop.ps1          # read it
powershell -ExecutionPolicy Bypass -File .\install-desktop.ps1 -RequireAttestation
```

This installs `xcr-desktop.exe` in `%LOCALAPPDATA%\Programs\Credits` and adds a **Credits Wallet & Miner** shortcut to your desktop and Start menu.

On Linux (x86-64):

```bash
curl --proto '=https' --tlsv1.2 -fsSLO \
  https://github.com/xcr-org/xcr-desktop/releases/download/<tag>/install-desktop.sh
gh attestation verify install-desktop.sh --repo xcr-org/xcr-desktop
less install-desktop.sh              # read it
XCR_REQUIRE_ATTESTATION=1 bash install-desktop.sh
```

With `XCR_REQUIRE_ATTESTATION=1` (Linux) or `-RequireAttestation` (Windows) the installer refuses to install the app unless its attestation verifies too. Without the GitHub CLI, leave out the `gh` line and the setting: the installer then checks the app only against `SHA256SUMS.txt` from the same release.

This installs `xcr-desktop` in `~/.local/bin`. The [`xcr-org/xcr-desktop` README](https://github.com/xcr-org/xcr-desktop#readme) lists what the installers check. To build from source instead, you need Rust 1.88 or later and a checkout of `xcr-org/xcr-desktop`:

```bash
cargo run --release -p xcr-desktop
```

The installers above are for the windowed desktop, which is not the launch release. Linux is published first, then Windows, with a gap between them. Android follows those. Mac, iPhone and iPad are last. Each step waits until the one before it has been out long enough to see how people use it. Their code stays in the open in [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop), [`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios) and [`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android), and the phone apps share the interface and light-client engine in [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui).

---

## 2. First launch

The first time you open Credits Desktop, three steps set up your wallet:

1. **Set up your wallet.** Choose **Create a new wallet** or **Restore from 24 words**. You can set a password, which encrypts the wallet file and locks spending on a shared computer. Earning carries on in the background while the wallet is locked. If you skip it, you can add or change the password later under **Security and recovery → Checkup → Password on this computer**.
2. **Save your recovery phrase.** Write the 24 words down on paper, or keep them in an offline password manager. Credits has no account server, so these words are the only way to restore your wallet on a new device. Never share them with anyone.
3. **Start earning.** Leave **Earn in the background** on if you would like your computer to earn rewards, and **Move to mainnet when it opens** on if you would like earning to switch to mainnet by itself. You can enter a drop code from a friend here too.

**A backup on metal.** Paper burns and fades. Both apps can show your recovery secret as a **metal plate backup**: the same secret as the 24 words, written as 44 three-digit groups in 11 rows, to stamp or engrave on steel or titanium. Either the words or the plate restores the wallet, and the wallet can still be rebuilt if up to 8 groups are scratched or worn away. Find it under **Security and recovery → Checkup** on the desktop, and under **You → Security → Metal plate backup** on Credits Mobile. The app shows the plate only when you ask, never saves it, and asks you to check three groups when you have finished. Anyone with the plate can take your money, so keep it as safe as your words.

**Restoring from a damaged backup.** When you restore a wallet, choose **Restore from a metal plate** to type the groups row by row, marking any you can't read, or **Some words are missing or hard to read** to rebuild a phrase from the words and letters you can still make out. With one word missing, the app offers the few phrases that fit, each with its address. With two words missing, it needs your wallet's address to find the right phrase. All of this is worked out on your own device; nothing is sent to the network. The apps cannot read a plate with the camera; type the groups in.

**When mainnet starts.** Mainnet launches on 1 January 2027 at 00:00 UTC, or earlier if the network is ready. Until then, the app earns on the public practice network.

---

## 3. Your wallet

The **Home** screen shows what you hold:

- **XCR**, split into what is **Available** to spend (your Pocket) and what is in your **Safety Vault**.
- **Holdings**, which also lists other tokens issued on Credits and, under **Other assets**, coins on other chains held by the same recovery phrase.
- **Hide balances**, in the top bar of Credits Desktop (Ctrl+Shift+H) and under **Settings** in both apps, masks every amount in the app. This is useful in public or when you share your screen.

**One set of words, one address per network.** Your 24 recovery words give your wallet a different address on the practice network and on mainnet, and every payment and signed request also names the network it was signed for, so practice payments can never be replayed with real money. Switching networks switches the address the app shows; the words stay the same.

**Wallet files from other versions.** Every wallet file starts with its format version. When Credits opens a wallet file an earlier version wrote, it moves the file to the current format once your passphrase has opened it, and keeps the old file beside it as `<file>.v<old>.bak` (for example `wallet.dat.v03.bak`, readable only by you) until the wallet next opens. A wallet file written by a newer version of Credits is never opened or changed: you are asked to upgrade instead.

**Tax report.** Under **Activity → Tax report** on the desktop, and **You → Advanced → Tax report** (or **Activity**) on the phone. It covers one calendar year (UTC) of XCR received, sent and paid in fees, valued in USD, EUR, AUD, GBP, NZD or CAD, with the gain or loss worked out by first in, first out or by average cost. It is worked out on your device and nothing is sent. The network keeps no price history, so the app records the price beside each payment only from this version on; you can price or correct any payment by hand. Moving money into or out of your own Safety Vault is not counted as income. You can save the report as a spreadsheet (CSV). It is a record to help you, not tax advice.

**Move to a new wallet.** (If you think someone else has seen your key, see [If your wallet's key may have been exposed](#if-your-wallets-key-may-have-been-exposed): keys can't be changed yet.) Wallets made before 29 November 2026 got their key from the clock, so it could be worked out. If you see the **Move to a new wallet** card (on **Home** under **Needs you**, and under **Security and recovery**), follow its steps: make the new wallet, write down the 24 new words, and move your money. Your money goes to the new wallet in one private payment, which takes about a minute, and the old wallet file is kept in the app folder. Empty your Safety Vault first; the card tells you if anything is still in it. Until you move, the app does not use mainnet with the old wallet.

---

## 4. Send and receive

Sending and receiving are on the **Pay** screen in both apps.

- **Free daily transfers.** Your first three transfers each UTC day have no network fee. After that, a transfer usually costs a fraction of a cent, and it settles in about 200 ms.
- **Payment links.** A payment request is an `xcr:` link. On Windows and Linux, clicking one (in an email, or **Open in Credits** on a `xcr-credits.com/pay` page) opens Credits Desktop on **Pay → Send** with the recipient, amount and note filled in. Nothing is paid until you review and confirm it. If Credits is already open, the link goes to the open window. macOS doesn't open payment links yet; copy the request into **Send** instead.
- **What takes longer.** An ordinary payment is final in a fraction of a second. Everything else that changes shared records confirms when the current 60-second epoch closes, so allow up to a minute. This includes registering a name, a swap or an order, a Safety Vault move, claiming a drop or a private payment, and a new wallet's first appearance on the network.
- **Readable names.** Register a name such as `@alice.xcr` under **Pay → Receive** (**Your @handle**), so people can pay you without copying a long address. Your handle stays with your wallet until you give it up (`xcr-cli handle-release`), including in cold storage. The network frees a handle by itself only when its wallet holds no XCR and has signed nothing for five years, plus a 30-day grace period.
- **Drops.** Under **Pay → Send**, you can create a drop (`xcrdrop1_…`) for someone who does not have Credits yet. When they install the app and claim it, the funds go into their wallet.
- **Pay in one token, they receive another.** When you send a token (**Send another token** under **Pay → Send** on the desktop, or **Send** on Credits Mobile), choose what they receive under **They receive**: XCR, or a different token. Enter what they should get. The app reads the order book and shows the rate, the most you can pay (with the price room you choose: 0.5%, 1% or 3%) and any XCR that comes back to you. The conversion happens in the same step as the payment: they get exactly that much XCR (or at least that many tokens), or the payment is refused and nothing is spent. The network fee is paid in XCR. Payments go to an `@handle` or `address:` address.
- **Check before you send.** Every payment opens a review screen with the full recipient address, the fee and the total. Check the whole address, not only the first and last few characters.

---

## 5. Trading

On the **Trade** screen you trade from your own wallet, without depositing funds with anyone. Credits Desktop divides it into **Swap**, **Orders**, **Other coins** and **Cash**.

- **Swap or place orders.** Swaps are routed across the on-chain order book and the liquidity pools for the best price. You can also place limit orders, including immediate-or-cancel.
- **Bundles: several steps, all or nothing.** Under **Several trades at once** (desktop: **Trade → Swap**) or **Bundle** (mobile: **Trade**), add up to 16 steps: pay XCR, send a token, buy or sell a token. For example, sell a token, pay two people from the proceeds and send a third some of what's left, in one go. Buys and sells get a price limit from the order book when you add them, plus the price room you pick. Steps run in the order shown (on Desktop you can move a step up). The app checks each step against what you'll have at that point, then the review lists every step and the most XCR the bundle can take, which is signed into it. Either every step happens or none do, and nothing is spent.
- **Automated market making (optional).** Under **Trade → Orders**, Credits Desktop can quote buy and sell prices for you using a restricted key that can trade but cannot withdraw.
- **Trade-only keys have limits you set.** A key that can trade for you is bound to one token, a lowest price it may sell at, a highest price it may buy at (never above the sell price), and how many units and how much in fees it may use in one order and in one day. The network refuses any order outside those limits, so whoever holds the key can't sell your tokens for nothing, buy at any price or spend your balance on fees. The network no longer accepts a trade-only key without limits. From the command line: `xcr-cli restricted-key-bind --role trade --pubkey <key> --asset <token id> --min-sell-bits <N> --max-buy-bits <N> --max-units-day <N>` (optionally `--max-units-order`, `--max-fee-bits`, `--max-fee-bits-day`); the key's holder places orders with `xcr-cli restricted-key-trade --owner <you> --asset <token id> --sell|--buy --units <N> --price-bits <N>`; `--role revoke` removes the key and its limits, and every order or vote it signed before then stays refused even if you bind it again. `xcr-cli restricted-key-show --owner <you>` shows the key's holder its limits and what it has used today. If the market moves far from your limits, change them or revoke the key: the limits are yours, and no price feed adjusts them.
- **Swaps with other coins.** Trade XCR directly with Bitcoin (on-chain or Lightning), ETH, USDT or USDC through atomic swaps. Either both sides of the trade complete, or both are refunded, and nobody holds your funds in between.
- **Cash trades.** Buy or sell XCR for a bank transfer through a two-of-three escrow with a security deposit. You and the other trader choose an arbiter you both trust.

---

## 6. The Safety Vault

We suggest keeping everyday spending money in your Pocket and moving larger savings into the **Safety Vault**, which is on the **Grow** screen in both apps:

- Every Vault withdrawal waits **24 hours**. It is listed under **Withdrawals on their way**, and on **Home** under **Needs you**.
- Vault funds are never used for exchange orders or automated trading.
- If a withdrawal you did not make ever appears, choose **Cancel withdrawal** within the 24 hours. The withdrawal is cancelled and your Vault balance is restored.

### If your wallet's key may have been exposed

> **Key rotation is built but not active yet.** A wallet's address is tied to the key it was made with. Changing that key while keeping the address is built into every node and the command line (`key-change`), but it stays dormant until a signalled network upgrade switches it on, and no network accepts a key change until then: a node refuses one and says so ([KEY_ROTATION_PLAN.md](KEY_ROTATION_PLAN.md)). Until then, nobody can make an exposed key safe again, and the Safety Vault's 24-hour wait slows a thief down but does not stop one: whoever holds your key can queue Vault withdrawals, and cancel yours, just as you can.

If your 24 words, your wallet file and its passphrase, or a device that held them may have been seen by someone else, **move your money to a new wallet now**:

1. Make a new wallet on a device you trust and write down its 24 new words.
2. Pay your Pocket balance to the new wallet's private address (`address/private:…`) as a private payment, which takes about a minute. Do this first.
3. Queue a Safety Vault withdrawal for everything at once. Watch **Withdrawals on their way** for the 24 hours and cancel any withdrawal you did not make. When yours arrives, pay it on to the new wallet the same way.
4. Register a new `@handle` from the new wallet, and tell the people who pay you to stop using the old one.

**What moving tells other people.** The old Pocket emptying at that moment is public, and so is the Vault withdrawal. Anyone watching can see that you moved everything at once, which suggests something happened. A public payment would also show where the money went and how much. A private payment hides the new wallet and the amount, but the timing remains. If the new wallet then spends or publishes a similar amount soon after, an observer can link the two wallets. The same happens if you register the same `@handle` again.

**How to reveal less.** Use private payments, never a public one. Leave the money in the new wallet for a while before spending it from a public Pocket, and spend it in amounts that don't match the old balance. Don't move several old wallets in the same minute. Choose a different `@handle` if linking the two wallets matters to you. Speed comes first, though: if the key is likely in someone else's hands, move at once and accept the link.

---

## 7. Earning and updates

- **Choose how much of your computer to use.** On the **Mining and proving** screen of Credits Desktop you can switch at any time between **Eco**, **Balanced** and **Max**; the screen shows how many processor threads each uses. Eco keeps the computer quiet, and Max earns most. Your graphics card stays idle when the network is quiet, and only helps with proofs when there are transactions to prove.
- **Practice network, then mainnet.** Until launch, the app connects to the public practice network (`xcr-testnet-beta-2027`). The mainnet (`xcr-mainnet-2027`) genesis time is 00:00 UTC on 1 January 2027. Mainnet starts with the first Bitcoin block dated at or after that time, once six more blocks are built on it (about an hour later).
- **Updates.** A button, a screen, or a new desktop build does not need the release keys and does not go through the node install rule ([UPGRADES.md](UPGRADES.md) §10). You install those when you choose. A new node program does need the keys. Nodes share that program in 32 KiB chunks. Credits Desktop on Windows and Linux (x86-64) can still offer a build that was signed with the pinned keys: it shows **A new update is available.** with **Update now** and **Later**, and it installs nothing until you choose **Update now** (also under **Settings → Updates**). **Later** reminds you again after 24 hours. Only a node started as `xcr-node` may update on its own. The node inside Credits Desktop does not: a new node program reaches the app when you install a new desktop build.
- **Mining stays on computers.** Credits Mobile is a wallet; see [section 14](#14-phones-dont-mine).

---

## 8. Together: held payments, group pledges, burns and polls

These are on the **Together** screen on the desktop (**Pledges and more**), and under **You → Together** on the phone (**Held**, **Pledges** and **Burn**). Cash links are on **Pay**. Each one opens the usual review screen before anything is signed.

- **Held payments.** Pay someone who may not have a wallet yet. Enter their full address (`address:…`) or @handle, the amount, and how long they have to claim it, then send them the **claim ID** yourself. They paste it into the claim box (**Claim a drop or held payment** under **Pay → Receive** on the desktop, **Claim one sent to you** on the phone); it works even in a brand-new wallet. If they haven't claimed it by the deadline, **Take back** returns it to you. Your held payments show whether each is waiting, claimed or taken back. The same claim box on the phone also takes drop links (`xcrdrop1_…`).
- **Cash links.** Send money as a link in a chat message to someone who has no wallet yet. They are under **Pay → More → Cash links** on the desktop and **Pay → More ways to pay → Cash links** on the phone.
  - **Make a link.** Enter what they receive, choose a PIN (**Make one for me** gives you a 6-digit PIN, **My own** takes a PIN or passphrase of at least 4 characters, **No PIN**) and how long it can be claimed (1, 3, 7 or 30 days), then review. The review shows their fee to collect it as well as yours. **Copy link** gives a web link (`https://…/claim#k=…`) and **Copy as code** the same link as `xcrcash1_…` text. The secret sits after the `#`, which is never sent to a website, so link-preview bots cannot take the money. Send the link now: it isn't shown again or saved. Tell them the PIN another way, never in the same chat.
  - **Claim a link.** Paste the link (or scan it on the phone), enter the PIN and review. It works in any wallet, even a brand-new one. A wrong PIN takes nothing, and you can try again.
  - **My links** shows whether each link was claimed. An unclaimed link comes back to you by itself when it expires; on the desktop an expired link can also be taken back with a click.
  - A short PIN stops bots and passers-by, not someone who has the link and tries every PIN: use a long passphrase for larger amounts. A link without a PIN belongs to whoever opens it first.
  - On the command line: `cash-link-create --amount 5 --pin <PIN> [--expires-in <time>]`, `cash-link-show`, `cash-link-claim --link <link> --pin <PIN>`, `cash-link-take-back` and `cash-link-list`.
- **Group pledges.** People pool money towards a goal. Start one with a title, the @handle or address that receives it, a goal and a deadline, then share its ID. Backers paste the ID (or tap **Back this**) and pledge an amount; it's held until the pledge closes. Once the goal is met, or the deadline passes, anyone can **Close it**: if the goal was reached everything goes to the receiver, otherwise every backer gets their money back. Nobody can stop a pledge or send the money anywhere else.
- **Pledges paid in stages.** A group pledge that pays the receiver in stages, and that its backers can stop. Start one like any group pledge and choose **Pays out: In stages** (desktop) or **In stages** (phone). Stage 1 is paid when the goal is reached; for each later stage you choose its share of the pot and when it is due. There are two to four stages, their shares must add up to 100%, and they can't be changed once the pledge is open. Backers pledge before the deadline. Nobody closes a pledge paid in stages: the network pays the first stage the moment the goal is met, pays each later stage at its time, and refunds every backer if the goal is missed by the deadline. Until a stage is paid, its money is held by the network, not by the receiver.
  - **Pledges paid in stages** (below **Group pledges**) lists the ones you started, backed or looked up: the network doesn't list them, so the app keeps them. **Look one up** with a pledge ID someone shared, then **Back this**. Each shows its stages, what has been paid, and how much of the pot is against it.
  - If the project goes wrong, a backer taps **Veto** (it costs the smallest network fee), and **Withdraw my veto** takes it back. Once the backers who vetoed have pledged **more than half** of the pot, counted by what each pledged and not by head, the stages not yet paid are cancelled and that money goes back to all backers in proportion to what each pledged; a veto that has passed cannot be withdrawn. What was already paid to the receiver stays paid. A receiver who also pledges counts as a backer like any other, so look at who the backers are before trusting the veto to protect you.
  - On the command line: `xcr-cli milestone-pledge-create --to <receiver> --label "Bridge repair" --amount 500 --timelock-secs 2592000 --tranche 2500@funded --tranche 3500@+30d --tranche 4000@+90d` opens one with a goal of 500 XCR and a deadline in 30 days (at most a year away). Each `--tranche` is a share in basis points (adding up to exactly 10000) and when it is released: `funded` for the first, then times counted from the deadline (`+30d`, `+12h`, `+90s`) or a Unix time, each later than the one before and at most two years after the deadline. Backers pledge with `group-pledge-join --group-pledge-id <ID> --amount <XCR>`. `milestone-pledge-veto`, `milestone-pledge-unveto` and `milestone-pledge-show --group-pledge-id <ID>` veto, withdraw a veto, and show the schedule, what has been released, how much weight has vetoed and what a veto would send back to you.
- **Burn receipts.** Burning destroys XCR, or some of a token you hold, for good, with a public memo. Tick **I understand** first; the review says plainly that it can't be undone. You get an `xcrburn1_…` receipt to keep or share. Anyone can paste a receipt (or a bare burn ID) under **Check a receipt** to see whether that exact burn is on chain: a receipt with any detail changed won't match.
- **Polls (practice network only).** Polls ask what people think. **A poll changes no rule, and its result is never applied**: Credits' rules change only through upgrades miners signal for ([how upgrades work](UPGRADES.md)). Polls appear only on networks whose rules allow them, so you won't see them on mainnet. You can open a poll, vote Yes, No or Abstain (weighted by your balance), or let someone you trust vote for you; they can't touch your money.

---

## 9. Deeds and endorsements

Both are on the **Ownership** screen of Credits Desktop, and under **You → Ownership** in Credits Mobile.

- **Deeds** are one-of-a-kind items: a ticket, a warranty, a licence, a bill of lading. A deed has a collection (`EXPO-2027`), a title (`Row A, Seat 12`) and a fixed fingerprint of the text it stands for. Only the holder can send it on; nobody can move it for them.
  - **Issue one** with **Issue a new deed**. Keep the exact text it stands for: anyone checking the deed needs it, and only its fingerprint goes on-chain.
  - **Send one** from its **Details**. The review shows the full address of the new holder.
  - **Check one** someone offers you: paste its id under **Look up**, see who issued it and who holds it, and paste the text it should stand for to check it matches. **Your record of this deed** lists when this wallet issued, received or sent it.
- **Warranty cards** are deeds a shop issues for a sale, in the `WARRANTY` collection, to the customer's `@handle` or address. The shop fills in the item, an optional serial or order number, the date bought, how long the warranty lasts and short terms, under **Pay → Request → Warranty cards** on the desktop or **Pay → Merchant tools → Warranties** on the phone. The app shows the card's exact text before the review, then hands it to the customer as a QR code or text. The customer keeps their cards under **Activity → Warranties** on the desktop or **You → Warranties** on the phone, sees which are still in warranty, and shows a card at the shop. Anyone can check a card against the network. A deed can't be revoked and doesn't expire on the network, so a shop's **Mark void** is a note on its own device only.
- **Endorsements** are signed claims one person makes about another, such as "passed our safety audit". Only a fingerprint of the claim goes on-chain.
  - **Endorse someone** with their `@handle` or address, a type (`AUDIT-PASS`), the claim and how long it stays in force. You then get a proof (`xcrclaim1_…`): send it to them, since it's the only copy of the claim. **Copy Proof** gives it to you again later.
  - **About you** lists endorsements others made about you; ask the endorser for the proof.
  - **Check an endorsement** someone shows you by pasting their proof. The app says whether it's valid, revoked, expired, or doesn't match what the endorser signed, and shows the endorser's full address so you can compare it with one you trust.
  - **Revoke** one you issued at any time. Revoking is permanent.
- On the command line: `deed-issue`, `deed-send`, `deed-list`, `deed-show --deed-id <id> [--memo <text>]`, `endorse`, `endorse-revoke` and `endorse-verify --proof <xcrclaim1_…>`.

---

## 10. Refusing tiny payments (deposit filter)

If strangers send your address or `@handle` tiny amounts ("dust"), you can turn them away. The filter is your own choice: only you can set, change or turn it off, and it never takes anything from anyone.

- **Set it** under **Ownership → Who can pay you** in Credits Desktop, or **You → Ownership → Deposit filter** in Credits Mobile. Choose a minimum payment, and optionally a list of approved senders (`@handles` or addresses, up to 16) whose payments you always accept. You can also accept payments **only** from approved senders.
- **Turn it off** with **Turn Off**. You then accept payments of any size from anyone.
- **When you're the sender.** If someone's filter refuses your payment, nothing is sent and the app tells you why: for example, "@maya doesn't accept payments under 1.00 XCR (their deposit filter)". The network enforces the filter on public payments; private payments hide who they're for, so Credits wallets check the filter before paying an `@handle` or address.
- On the command line: `deposit-filter --amount <minimum, e.g. 1.00> [--strict] [--allowlist <@a,@b>]`, `deposit-filter-show [--to <@handle>]` and `deposit-filter-clear`.

---

## 11. More ways to pay

On the desktop these are under **Pay → More** (pre-signed transfers, cash links, limited keys, metered cheques, covered fees) and **Pay → Request** (invoices and pay buttons). On the phone they are under **More ways to pay** on the **Pay** tab. Each one opens a review screen before anything is signed.

- **Limited keys.** Give an app, a game or a script its own key (`xcrlimitkey1_…`) instead of your wallet's. You choose a spending limit, the one address or `@handle` it may pay (or anyone), and how long it lasts. Copy the key into the app straight away: it is shown once and never saved. Your list of issued keys shows how much each has spent (network fees count toward the limit), and **Revoke** stops one immediately.
- **Fee covered by someone else.** A shop or a friend can pay your network fee, so you pay exactly the price. Paste a shop's payment link that offers to cover the fee (it has `cover=` in it) and review the payment: your wallet signs it and sends it to the shop, which adds the fee. To ask a friend, make a request (`xcrfeecover1_…`, valid for an hour) and send it to them; they paste it under **Cover someone's fee**. Either way, if nobody covers the fee, nothing is spent. Shops running the Credits gateway get a covered link from `/api/invoice-uri?…&cover=1`.
- **Pre-signed transfers.** Sign a payment now and send it later, for example from a wallet kept on an offline computer. **1. Prepare** it on an online device (leave **From** empty for this wallet, or enter a cold wallet's address); it gets its own payment lane, so it stays valid while you keep paying as usual. **2. Sign** it on the device with the key: scan the QR code or paste the `xcrpresigned1_…` text. The signed transfer is too long for a QR code, so copy it or, on the desktop, save it to a file. **3. Send** it from any online device when you're ready. A signed transfer doesn't expire; until it's sent, its wallet can **Cancel** it. From the command line, `xcr-cli presigned-prepare --not-before <unix time>` prepares a transfer (`xcrpresigned2_…`) that the network refuses until that time and accepts afterwards; `presigned-sign` and `presigned-broadcast` take either kind. `xcr-cli lane-advance --lane <N> --to <SEQ>` moves a payment lane forward for the minimum fee, which cancels every transfer pre-signed on that lane with a lower sequence number in one step, for example the rest of a subscription.
- **Payment channels (command line).** For many tiny payments to one payee, lock a deposit once with `xcr-cli channel-open`, then sign a running total for each payment with `xcr-cli channel-tick`; nothing goes to the network until the payee runs `xcr-cli channel-close --voucher <the latest voucher>`. A voucher can count in whole bits (`xcrchan1_…`) or, with `channel-tick --pico <total>`, in millionths of a bit (`xcrchanp1_…`). Closing with either kind pays the payee the total rounded down to whole bits, never more than the deposit, and the rest of the deposit goes back to the payer when the channel ends.
- **Metered cheques.** For a fuel pump, a car charger or a hotel that wants a ceiling ("up to 300 XCR") before it starts. They are under **Metered cheques**, which has a side for each party: **Pay** and **Get paid**.
  - **Write a cheque** (on **Pay**). Enter the payee (`@handle` or `address:` address), the most they can take, and how long it is good for (1 hour, 6 hours, 1 day or 7 days), then review. Hand the payee the cheque (`xcrmeter1_…`, **Copy cheque**). Your device makes a meter key for that cheque and keeps it.
  - **Sign a reading.** While the service runs, open the cheque under **Cheques you've written**, tap **Sign a reading** and enter the total owed so far. Send the payee the reading (`xcrreading1_…`, **Copy reading**). A reading is the running total, not the step since the last one, and the app refuses a lower total than before. Signing needs no connection.
  - **Get paid.** The payee pastes the cheque, then the latest reading, and taps **Cash** once the service is over. They are paid that total; the payer pays it and the ordinary fee. They can't take more than the latest reading signed, nor more than the ceiling, and a cheque is cashed once.
  - **Cancel cheque** cancels one that hasn't been cashed, for the network's minimum fee.
  - What to know: nothing is locked, so the money stays yours until the cheque is cashed, and the cheque bounces if your Pocket doesn't hold the amount and the fee by then or if you cancelled it first. The payee decides how much service to give against that risk. Your device has to be there to sign readings: if it stops, the payee can cash the last total you signed and no more. The payee must already have a Pocket.
  - On the command line: `metered-check-issue --to <payee> --amount 300 [--timelock-secs <N>]`, `metered-check-reading --check <cheque or its id> --amount <total so far>`, `metered-check-cash --check <cheque> --reading <the latest reading>` and `metered-check-cancel --check <cheque or its id>`.
- **Pay buttons.** Under **Open a pay button**, paste a website's pay button address (`…/api/pay-button?…`), its code, or an `xcr:` link. The app shows each choice the button offers, and paying one opens the usual review with the full recipient address. The app opens `http://` addresses (for example a shop's gateway on your own network); for an `https://` site, copy the button's code or payment link instead. **Make a pay button** gives you a payment link with a QR code, the code to put on your website, and, if you run the Credits gateway, the two lines of HTML that show the button on any page.
- **Invoices in dollars or euros.** An invoice can be priced in a local currency (`xcr:…?price=15.00&currency=USD`) and paid in XCR at the network's reference price, the middle of the prices independent reporters submit. Paste or scan it under **Pay an invoice** and tap **Check the price**: the review shows the price, about how much XCR that is, who reports the price and when, and the most it can take (2% above, in case the price moves before it settles; if it moves further, nothing is paid). **Make an invoice** gives you a link and QR code in USD or EUR. On the practice network nobody reports dollar or euro prices yet, so these invoices can't be paid there; the app says so rather than guessing a price.
- **Paying a Lightning invoice.** Under **Pay → More → Lightning invoices** on the desktop and **Pay → Lightning invoices** on the phone (scanning an invoice opens it too). You pay a shop's Lightning invoice with XCR through someone you know who has Lightning. Agree an amount with them first. Your wallet locks that XCR to the invoice's payment hash for them, with a time limit inside the invoice's expiry and at most 24 hours, and gives you an `xcrlnpay1_` code to send them. They pay the invoice from their own Lightning wallet and paste the proof to claim the XCR; if they don't in time, the XCR comes back to you automatically. What to know: the app doesn't find someone with Lightning for you, agree the rate, or connect to Lightning itself; you arrange it between you. The lock is public on chain, and its payment hash links the Lightning payment to your wallet. Credits doesn't check the invoice's signature or who it pays, so make sure it is the shop's real invoice.

## 12. Receipts, refunds and reserves

These are under **Pay → Request** on the desktop, and under **Pay → Merchant tools** on the phone. Nothing here goes on chain except the payments themselves.

- **Pay with a receipt.** Paste a shop's or exchange's payment link, or an address, and review the payment. Your wallet pays, then hands them an encrypted receipt (`xcrreceipt1_…`) that only they can open. When the link has `receipt=` in it, the receipt goes straight to them; otherwise the app shows it for you to copy and send.
- **Private refunds.** Leave **one-time return address** on and the receipt carries an address made for this payment only. If the shop refunds you, the money arrives like any private payment, labelled with the invoice, and the shop never learns an address you use again. A return address takes one refund.
- **Sender details.** Exchanges must record who sends them money (the "travel rule"). When an exchange's deposit link asks (it has `tr=1` in it), or when you turn on **Add my sender details**, fill in your name, plus your town and country, an id number, or your date and place of birth, and your account at the exchange. They travel only inside the encrypted receipt, to that exchange, in the standard IVMS101 format. **Remember my details** keeps them on this device, encrypted with your wallet, so you don't type them again.
- **For shops: receipts and refunds.** Paste a customer's receipt under **Customers' receipts** (receipts posted to the gateway arrive by themselves). The app checks the payment it describes was made to you and is final, shows any sender details (**Copy IVMS101** for your compliance system), and offers **Refund** when the customer included a return address.
- **Check an exchange's reserves.** An exchange can prove it holds at least what it owes all its customers without showing anyone's balance. Paste its report address (for example `http://exchange.example/api/reserves`), a report file, or the report itself. The app checks every customer balance is a real, non-negative amount, that the exchange controls the pockets it counts, that they still hold what the report says, and that they cover the total owed. To check your own balance is counted, also add the entry the exchange gave you (`xcrreserve1_…`), your customer id exactly as the exchange has it (your account email or number), and the balance you expect. The id and the balance come from you, not from the entry: the check fails if the entry was made for another customer or counts less than you expect, so one entry can't be handed to many customers.
- **Tills for shops.** Under **Pay → Request → Tills** on the desktop and **Pay → Merchant tools → Tills** on the phone. **Ask for a payment** makes a QR code and link with a till's or an order's label (up to 32 characters) and an optional amount. The label travels inside the private payment, so each labelled payment gets its own line in **Activity**, for example "Received 4.95 XCR for Front counter". The payer can change a label, so the app cleans it before showing it. **Refund** pays back a listed payment (never more than is left) or any amount, to an address or `@handle` the customer gives, after a review. If several devices refund from one wallet, give each till its own number: refunds to a public address then use that till's own payment lane, so two tills never clash. Lane refunds, and payments converted from another token, go to a public, registered address that anyone can see. A customer can't pay with no XCR at all: they need a little XCR for the fee, or the shop accepts a token and the fee is paid in that token.

For shops running the Credits gateway: add `&receipt=1` to `/api/invoice-uri` (the point of sale's **Ask for a receipt** box does this), and use `pocket=1&receipt=1&tr=1&vasp=<your name>` for an exchange deposit link. Receipts and refunds are in card 18 of the gateway page; card 19 builds and publishes a reserves report at `/api/reserves`. From the command line: `xcr-cli pay-with-receipt`, `receipt-accept`, `receipts`, `refund`, `reserves-build` and `reserves-verify`. A customer checks their own entry with `xcr-cli reserves-verify --report FILE|http://… --entry CODE|FILE --customer-id ID --balance X`; `--entry` needs both `--customer-id` and `--balance`.

---

## 13. Cancellable sends

For a large payment, or the first one to someone new, you can give yourself a short window to change your mind. Ordinary payments are unchanged: final in about 200 ms.

- **Turn it on in the review.** On the review screen, switch on **Let me cancel this payment for a while** (desktop) or **Let me cancel for a while** (phone), and choose 10 minutes, 30 minutes, 1 hour, 6 hours or 24 hours. It starts switched on for your first payment to someone new above 100 XCR. Change that amount under **Pay → Send → Pending payments → Cancel window default** on the desktop, or **You → Settings → Cancel window** on the phone. It works for `@handle` and `address:` addresses, not private `address/private:` addresses: the network has to know who the payment goes to, so a cancellable send is public.
- **While it's pending.** The money leaves your wallet straight away. Under **Pending payments** (on **Pay → Send** on the desktop, on **Pay** on the phone) it shows with a countdown and a **Cancel** button. Cancel within the window and all of it comes back to you.
- **What the recipient sees.** "Not yet yours", with when your window ends and when the money becomes theirs. It isn't in their balance and they can't spend it. If you're the one being paid, don't hand anything over until it says it's yours.
- **The recipient can't accept early.** If they could, someone tricking you would accept at once and the window would protect nothing. If you want a payment final sooner, choose a shorter window, or send without one.
- **When it becomes final.** Every node settles the payment by itself when the network closes the first epoch dated five minutes or more after the window ends; nobody has to do anything. From then on it is final, like any payment, and both apps tell you.
- **Cancel and settle can never both happen.** A cancel takes effect when the network closes the current epoch, which happens every 60 seconds, and it must be dated before the window ends. Settlement also happens when an epoch closes. Every node applies the same epochs in the same order, so each payment ends exactly one way on every node. Do not leave a cancel to the last minute of the window: it may be too late.
- **Fees.** The same network fee as an ordinary payment, paid when you send. Cancelling costs nothing, and the fee isn't refunded when you cancel. Free daily transfers don't apply to cancellable sends.
- **Only you can cancel, or a co-pilot you chose.** Nobody else can cancel, hold or reverse your payment: not the recipient, not a node, not Credits' developers. If you registered a co-pilot ([section 22](#22-the-new-recipient-shield-and-a-co-pilot)) before you made the send, their key can cancel it too, and the money still comes back only to you. After the window, the payment is final.
- **Command line:** `xcr-cli send-cancellable --to <@handle or address: address> --amount <XCR> --window 1h`, then `xcr-cli cancel-send --send-id <id>` to cancel, and `xcr-cli pending-sends` to see what's pending either way.

---

## 14. Phones don't mine

Credits Mobile is a wallet. It does not mine, and no phone can: mining is only for nodes, in Credits Desktop and `xcr-node`. The network counts only work done by a node, on mainnet and the practice network alike, and no node hands out mining work to a wallet or takes work from one.

**Use your own computer as your phone's node.** On the computer, open **Node → Use this computer from your phone**. It shows a code (`xcrhome1_…`, as a QR code and as text) with the network and the computer's addresses on your local network. On the phone, open **You → Settings → Your computer** and scan or paste it. While the computer answers on the same network, the phone asks it first and checks its answers against another node; away from home it uses other nodes. The phone talks to the computer unencrypted over the local network, so use this only on a network you trust. Neither device can control the other: you can't turn earning on or off from the phone.

**Send your computer's rewards to your phone wallet.** The **Your computer** screen on the phone also shows the phone wallet's key. Paste it into **Send rewards to a phone** on the computer, check the short address it shows against your phone, and confirm. The computer earns into the phone wallet and can't spend what it earns there. **Keep rewards on this computer** switches back. The phone still does no mining: the computer does the work.

---

## 15. Duress PIN

A duress PIN is a second PIN that opens a **decoy**: a separate, real wallet with a small balance and its own 24 recovery words. If someone forces you to unlock your wallet, type the duress PIN instead of your password. They see the decoy and nothing else: no screen, setting or file shows that a second wallet exists.

- **Turn it on** under **Security and recovery → Family and emergencies → Duress PIN** on the desktop, or **You → Security → Duress PIN** on your phone. Enter your wallet password, then the duress PIN twice (at least 4 characters, and not your password). The app makes a new decoy, or uses one you already have if you paste its recovery words.
- **Make the decoy believable.** Write down the decoy's recovery words, separately from your real ones. Send it a small amount and use it now and then, so it has a balance and some history of its own.
- **Turn it off** with your wallet password. The decoy's slot in the wallet file goes back to random bytes; the decoy wallet itself still exists, and its words still open it.
- **How the wallet file hides it.** Every wallet file the apps save has two sealed slots. Without a duress PIN, the second slot is random bytes; with one, it holds the decoy. A sealed slot looks like random bytes too, and the wallet goes in a random slot, so a file with a decoy looks exactly like one without. Older wallet files are converted the first time you unlock them.
- **While the decoy is open**, the app shows only the decoy: its balance, address and recovery words. Anything it would save (history, settings, contacts) goes to a temporary folder that's deleted when it locks, so the app's own folder never gains a second wallet's files. Your real wallet keeps earning in the background.
- **Restoring from recovery words** restores one wallet. On a new device, restore your real wallet, then set the duress PIN again and paste the decoy's words to keep the same decoy.

Limits to know about:

- **Forensic access to the device.** Someone with a copy of your disk can try PINs offline as fast as any password. Each guess costs a 64 MiB Argon2id run (about 0.15 s on a desktop core), but a 4-digit PIN has only 10,000 values, so a short PIN is still found within the hour, and then they know there are two wallets. Use a PIN as long as you can remember under stress. A disk copy can also show when files were changed, and may hold traces of the decoy's deleted temporary folder.
- **The decoy keeps no history on the device** between unlocks: each time it opens, its list starts from its current balance. Its network history is real, so use it now and then.
- **Biometric unlock** (on the phone) opens your real wallet. If you might be forced to unlock, turn biometric unlock off.
- **The decoy can't make its own decoy.** If someone opens the duress PIN's wallet and sets a "duress PIN" there, it appears to work but is forgotten when it locks.
- **Anyone who knows Credits** knows duress PINs exist. The protection is that they can't tell whether *your* wallet has one.
- The decoy and your real wallet are separate wallets. Payments between them are ordinary payments, visible like any other on a public address; prefer private payments to fund the decoy.

---

## 16. Look-alike address protection

Scammers make an address that starts and ends like one you've paid, then slip it into your history or clipboard, hoping you check only the ends. Credits checks every recipient before you send.

- **On the review screen**, the **Recipient** line says who it is: a contact's name, "Paid before", or "New". A first payment to an address gets a warning to check all of it with the person.
- **A look-alike** of a contact or of anyone you've paid (same first and last characters, different middle, or an `@handle` that differs only by look-alike letters such as `0`/`o` or `rn`/`m`) gets a loud warning naming whose address it resembles, and the button changes to **Send anyway**. Don't send unless you've checked every character with them.
- **Contacts.** Save people under **Security and recovery → Everyday payments → Contacts** (desktop) or **You → Security → Contacts and check words** (phone). On the send form, **Pay a contact** fills in their address. Every address you pay is remembered too, so the checks get better as you use the wallet.
- **Check words.** To confirm each other's address without reading it out, both of you open **Check words**, pick the address you gave the other person, and enter theirs exactly as they gave it. If both addresses are right, both apps show the same four words; read them aloud or compare screens. If they match, mark the contact **confirmed**; the review then says so. If the words differ, one of you has the wrong address: don't pay it.
- Contacts and the addresses you've paid stay on your device, encrypted with your wallet. Check words carry 44 bits, so making a different address that gives the same words takes trillions of tries.

---

## 17. Envelopes and alerts

**Envelopes** are budget categories for what you send: Food, Rent, Fun. **Alerts** tell you when money comes in or goes out.

- **Make an envelope** under **Security and recovery → Everyday payments → Budgets** (desktop) or **You → Security → Budgets** (phone), with an optional monthly limit in XCR.
- **Put a send in an envelope** by choosing it on the send form before you review. Sends you didn't sort show under **This month's sends without an envelope**, where you can put each one in an envelope later.
- **Limits.** Each envelope shows what went in it this month (UTC calendar month) against its limit. The review screen warns when a send would take an envelope to 80% of its limit or more, and you get an alert when it does. Practice-network sends are counted separately from mainnet ones.
- **Alerts** appear while the app is open: money received (payments, private payments, rewards), money you sent, money that left the wallet without a payment from this app (for example from another device holding the same wallet: if that wasn't you, move your money to a new wallet), and envelopes nearing their limits. Choose which you want under **Alerts**.
- Everything stays on your device, encrypted with your wallet: nothing about your budget is sent anywhere. Alerts come from the app itself, not the phone's notification system, so they appear only while the app is open; money that arrives while it's closed shows the next time you unlock.
- Envelopes count sends made from the Send form. Swaps, drops, held payments and other actions aren't put in envelopes.

---

## 18. Paying without a connection

On the phone these are under **Pay → Offline payments**. On the desktop they are under **Without a connection** on the **Node** screen. What each one guarantees, and what it can't, is in [Paying without a connection](OFFLINE.md).

- **Pay offline.** While you're online, open **Pay** and **set money aside**: up to 100 XCR, usable for 1 to 30 days. Later, with no internet at all, enter the other person's full address (or scan the code on their **Get paid** screen) and the amount, and review it. Your phone shows a series of QR codes; hold it up to their camera until their phone says it has the payment. Whatever you don't spend comes back to you seven days after the last day (the app collects it the next time you're online). Nobody can take it back earlier, not even you: someone you paid may still be on their way to a connection. Pay only from the device that set the money aside.
- **Get paid offline.** Open **Get paid**, show the payer **your code**, then tap **Scan their payment**. Your phone checks the payer's signature, that the payment is for you, that it fits what they set aside and that it's within **your offline limit** (25 XCR unless you change it), and tells you what it can't check without a connection: that they really set the money aside, and that they haven't given the same money to someone else. Accept or turn it down. It's handed in the next time either phone is online, and **Received offline** shows when it's paid. If the payer did spend the same money twice, your payment is **held** and paid from what's left of their allowance when it closes, which may not be all of it. Keep offline payments small.
- **Send later.** With a poor connection or none, open **Send later**, enter the full address and amount, and review. You get a code to hand to anyone who can reach the network: a nearby phone running Credits can scan it (**Pass on**), or you can **copy it as text messages** for a Credits gateway's number. It's signed in full, so nobody can change it on the way, and it can only be sent once. **Waiting to send** shows whether it has settled; while it hasn't, you can **Send it now** or **Cancel** it when you're back online. These payments are public, not private.
- **Pass on someone's payment.** If someone without a connection shows you a payment code, open **Pass on** and scan or paste it. You'll see who it pays and how much before you send it. It costs you nothing. If your phone can't reach the network either, it keeps the code and sends it by itself once it can (after 4 tries without a connection it stops and asks you). Removing your own payment from the list doesn't cancel it: anyone with its code can still send it.
- **The outbox.** Payments you signed to send later, and codes you kept to pass on for someone else, wait in the **Outbox** (**Pay → Offline payments → Outbox** on the phone, **Node → Outbox** on the desktop). Each one says who it pays, how much and where it stands. When the app is online again it sends each one once, checking first whether the network already has it, so nothing is sent twice. After a failed try it waits longer each time, and after 4 tries it stops and offers **Try again** or **Remove**. There is no radio or mesh networking: codes travel by camera, copy and paste, or text message.
- **Run a relay.** `xcr-gateway --relay --node <ip:port>` accepts codes, or their parts as text messages (point your SMS provider's webhook at `POST /api/relay`), forwards them, keeps them while the node can't be reached, and answers `GET /api/relay-status?id=<payment id>`. It needs no wallet. A gateway running your wallet (`--wallet`) answers the same routes.

---

## 19. Family Pockets

A Family Pocket lets a child or teen spend from your wallet with **their own key**, up to a cap and until an end date that you set. You see what they spend, approve anything bigger, and can change or end it at any time. Their key stays on their phone, and the money stays in your wallet until they spend it. It is under **Security and recovery → Family and emergencies** on the desktop, and under **You → Family and recovery** on the phone. Setting up, changing or ending a pocket, paying from one and approving a request each open a review screen first.

- **Joining (on the child's phone or computer).** Under **My pocket** (phone) or **Join a parent's Family Pocket** (desktop), enter a name and tap **Make join code**. Send the join code (`xcrfamilyjoin1_…`) to your parent. It shows four groups of characters, such as `3F2A-91C0-7B44-E812`: read them out to each other.
- **Setting up (on your phone or computer).** Under **Set up a pocket**, paste the join code. Check that the four groups match the ones on your child's screen, so you know the code came from them. Choose the cap (the most they may spend in total, network fees included) and how long it lasts, from a day to a year, then review. You get the pocket text (`xcrlimitkey1_…`) to give your child; it holds no secret, since only their phone can spend with it. They paste it under **Pocket text from your parent** and tap **Add pocket**.
- **Spending.** Your child pays an `@handle` or an `address:` address from **Pay**. Each payment costs the usual network fee, which counts toward the cap. The network refuses anything past the cap or the end date, whatever app is used.
- **Seeing the spending.** Each child's pocket shows how much is spent and left, when it ends, and the latest payments: when, how much and to whom.
- **Something bigger.** Under **Ask for something bigger**, your child enters who it's for, the amount and what it's for, and sends you the request (`xcrfamilyask1_…`). Paste it under **Approve a request**: the app checks it was signed by your child's key and shows what it is. **Review payment** pays it from your own wallet; **Decline** closes it. A request can only be paid once.
- **Changing the cap or end date.** **Change the cap or end date** sets a new cap and end date. Your child keeps the same key, so there's nothing to share again. The cap counts everything spent since you set the pocket up: lowering it below that stops further spending until you raise it.
- **Ending it.** **End pocket** stops your child's key at once. To give them a pocket again, set up a new one.

---

## 20. The vault guardian key

The guardian key is a quantum-safe key that signs vault recoveries. It has 1,024 signatures, and each may be used only once, so the device that holds it keeps count. It is on the **Grow** screen with the Safety Vault on the desktop, and under **You → Family and recovery** on the phone.

- **After restoring your wallet from its 24 words,** the new device has no count for the old key, so it won't sign with it: reusing one of its signatures could let someone forge new ones. The card says so. Tap **Register a fresh guardian key** and review: your wallet's own key (from your 24 words) registers a new guardian key made on this device.
- **When it takes over.** A wallet's first guardian key is in force at once. A replacement takes over **24 hours** after you register it, and the old key stays in force until then. The wait means someone who has stolen your 24 words can't quietly swap your guardian: if a key you didn't make is waiting to take over, the card warns you, and you should move your money to a new wallet.
- **A stolen guardian key** can't register a replacement, or stop yours: only your wallet's own key can register one.
- **If you lose the device** that holds the guardian key, register a fresh one wherever you restore your wallet.

---

## 21. Group tabs: splitting costs with friends

A group tab keeps track of who paid for what on a trip, in a flat or at a dinner, and at the end tells everyone the fewest payments that square it all up. There is no server: the members pass codes to each other (a message, a file, a QR code), and it all works without a connection until someone pays. It is under **Together → Split costs** on the desktop and **You → Together → Split** on the phone. The apps and `xcr-cli` each keep a wallet's groups in an encrypted file next to the wallet. Recording a cost, agreeing to a share, confirming a payment and settling up each open a review screen first.

- **Start a group and invite people.** **Start a group** with a name for it and your name in it, then **Invite** and send the invitation to your friends. Each friend chooses **Join with an invitation**, pastes it (or scans it on the phone) and sends back what their app gives them, which you add under **Add what others sent**, so the others learn of them. Anyone holding an invitation can join; being in a group never makes you owe anything. On the command line: `group-tab-create --name "Lisbon" --as Alice`, `group-tab-join --code <invitation> --as Bob` and `group-tab-import --code <code>`.
- **Record what you paid for.** **Add a cost you paid** with the amount and what it was for, and choose who shares it: **Evenly** between the people you tick, or **Custom amounts**, which must add up to the amount exactly. Send the entry to everyone who shares the cost. On the command line: `group-tab-add --amount 9 --memo dinner [--split "Bob,Carol" | --split "Bob:1,Carol:2"]`.
- **Nobody owes anything until they agree.** Each person who shares a cost checks the entry and taps **Agree** on their own device, and sends their agreement back to the payer, who adds it under **Add what others sent**. An entry counts only when the payer and everyone who owes a share of it have agreed. Nobody can put a debt on you without your signature, and a signed entry can't be altered. On the command line: `group-tab-sign --code <entry>`.
- **Splits are exact.** Amounts are whole bits (millionths of an XCR). When an equal split leaves a few bits over, they go one each to members in turn, so the shares always add up to the amount and the turn moves on with each entry.
- **See where everyone stands.** Each group shows whether you owe, are owed or are settled up, **Who pays whom**, and entries still waiting for someone to agree. **Send everything** gives the members and every entry, to bring someone's device up to date. Every device with the same entries shows the same balances and the same payments. On the command line: `group-tab-balances`, `group-tab-export --out tab.txt` and `group-tab-import --code @tab.txt`.
- **Settle up.** **Settle up** pays everything you owe in the group in one all-or-nothing payment: either everyone you owe is paid or nobody is. Each member pays their own share this way; one member's payment can't be held up by another's. For up to 16 people with something to settle, the payments shown are the fewest possible. Larger groups still settle, sometimes with a few more payments than the minimum, and the app says so. On the command line: `group-tab-settle`.
- **A payment is confirmed by whoever received it.** Once the money has arrived, each person you paid taps **Confirm** on their device, and the debt leaves the tab. Before it signs, the receiver's wallet checks that the payment the entry names pays it exactly the amount the entry says, and asks the network that the payment went through; an entry that claims more than its payment paid is refused, and one whose payment isn't on chain yet is kept unsigned until it is (`group-tab-sign` says so). Until then, settling again only checks, so you can't pay the same debt twice by mistake.
- **Fees.** One ordinary network fee for each settlement payment you send. Recording, signing and sharing entries costs nothing.
- **Long codes.** A signed entry is long, because quantum-safe signatures are about 5 KB each. The apps show long codes as a series of QR codes, or let you copy them into a message. Give any `xcr-cli` command `--out <file>` to write its codes to a file, and `--code @file` to read them from one.

---

## 22. The new-recipient shield and a co-pilot

Much theft from ordinary people starts with a phone call: someone talks you into paying a stranger, right now. The shield takes "right now" away, and a co-pilot gives someone you trust the chance to notice. You keep your keys; nobody else gets any. It is under **Security and recovery → Everyday payments** on the desktop (the **Scam shield settings**, **Your co-pilot**, **Let them cancel by themselves**, **Trusted recipients** and **Payments the shield held** cards), and under **You → Security → Scam shield and co-pilot** on the phone. The co-pilot's side is under **Security and recovery → Family and emergencies** on the desktop and **You → Family and recovery → I look after** on the phone. The apps and `xcr-cli` keep the settings in an encrypted file next to the wallet (`<wallet>.copilot`).

- **Turn the shield on.** Switch on **Hold large payments to new recipients**, choose the amount it starts from and how long you can cancel for, and tap **Turn on**. From then on a payment of that amount or more to someone this wallet doesn't know yet leaves as a cancellable send ([section 13](#13-cancellable-sends)) that you can undo for that long, instead of an instant payment. So does any payment, of any size, to a look-alike of someone you know ([section 16](#16-look-alike-address-protection)). People you know and small amounts stay instant. The window can be anything the network accepts: 10 minutes to 24 hours.
- **Knowing someone takes time.** A recipient counts as known once this wallet first paid them, or you added them under **Trusted recipients** (**Trust this recipient**), at least one window ago. Paying a stranger one coin and then everything, or adding them as trusted while they're still on the phone, changes nothing until the window has passed. A payment you undid doesn't count.
- **It can't be switched off in a hurry.** Turning the shield off, a higher amount or a shorter window only take effect one window after you ask (the button says **Turn off in …** or **Loosen in …**); a lower amount or a longer window apply at once. While a change waits, **Keep the shield as it is** withdraws it.
- **Every way of paying goes through it.** An ordinary payment the shield holds leaves as a cancellable send by itself. Ways of paying that can't be undone (a private `address/private:` address, a batch, a payment lane, a cash link, a voucher, a check, a held payment, a limited key, a pre-signed or cold-signed transfer) refuse a payment the shield would stop and say so, rather than let it through.
- **Name a co-pilot.** Under **Your co-pilot**, enter their name and their private address or `@handle`, and tap **Name co-pilot**. Each time the shield makes a send cancellable, their wallet gets an encrypted note saying who you're paying, how much, until when it can be undone, and the send's id. Replacing or removing a co-pilot waits one window, like switching the shield off, and **Keep my co-pilot** withdraws the change.
- **What the co-pilot does.** On their device, under **People you are co-pilot for** (desktop) or **People you look after** (phone), they add you once with your name, `@handle` or address, and your private address if you have no `@handle`, and tap **Look after them**. Their app then checks each payment your shield holds with the network before showing it, and tells them. **Ask them to cancel** sends you a request on a tiny private payment. It shows on your **Payments the shield held** list, where **Cancel this payment** undoes it. **Be someone's co-pilot** shows the codes they give you to name them.
- **Let your co-pilot cancel by themselves.** Asking only works if you listen. To give your co-pilot the power to cancel, register their key with the network: they send you their co-pilot code (`xcrcopilot1_…`, under **Be someone's co-pilot → Show my codes**), and you paste it under **Let them cancel by themselves** and **Register** it (the ordinary fee). Every cancellable send you make from then on carries that key, and their **Cancel this payment** cancels it while its window is open, with no step on your side. The money comes back to your wallet and nowhere else. A send keeps the co-pilot it was made with: sends you made earlier aren't affected, and a co-pilot you add later has no say over them. **Remove from the network**, or registering someone else, only takes effect after the network's longest cancel window (24 hours), so nobody can talk you into dropping your co-pilot and paying unprotected at once.
- **A cancel code.** Without a registered co-pilot, the network takes a cancel only from the sender's own key. What you can also do is sign the cancel for one send yourself, in advance: **Cancel code for my co-pilot** on a held payment, then **Copy cancel code** (`xcrundo1_…`). Whoever you give it to pastes it under **Cancel with a code** while the window is open, and the money comes back to you. The code undoes that one send and can do nothing else.
- **On the command line.** `shield-set --amount 100 --window 4h`, `shield-trust --to <address or @handle> --name Mum`, `shield-off`, `shield-keep` and `shield-status`; `copilot-set --to <their address/private: address or @handle> --name Carol`; on the co-pilot's wallet `copilot-watch --to <your address: address> --address <your address/private: address> --name Dad`, then `copilot-check` and `copilot-ask-undo --send-id <id>`; `cancel-send --send-id <id>`; `copilot-key`, `copilot-register --code <code>`, `copilot-cancel --send-id <id>`, `copilot-unregister` and `copilot-status`; `copilot-undo-code --send-id <id> --out undo.txt` and `copilot-undo --code undo.txt`.
- **What a co-pilot can never do.** Spend, redirect, approve or hold your money, or see anything but the sends the shield made cancellable. A note costs you two tiny private payments (a few bits each, plus the ordinary fee).

---

## 23. Silent SOS: guardians who cancel a forced withdrawal

If someone forces you to move money, you type your duress PIN ([section 15](#15-duress-pin)) and do what they say. The decoy wallet really does it: a Safety Vault withdrawal is really queued, a payment is really sent. At the same moment, unseen, it tells the people you chose beforehand. Their wallets cancel the forced vault withdrawal while it is still cooling, and the money goes back into the decoy's vault.

- **Who can cancel.** The network cancels a queued withdrawal only for the vault owner's own signature. So when you enrol a guardian, your wallet signs, ahead of time, a cancellation for each of the decoy vault's next few withdrawal numbers and hands those to the guardian. A guardian holds no key of yours: each cancellation cancels one withdrawal number of one vault and can do nothing else. Cancelling is free, and it uses up nothing.
- **Where it is.** Under **Security and recovery → Family and emergencies → Silent SOS** on the desktop, and **You → Security → Silent SOS** on the phone. **Open SOS settings** takes your wallet password (your passcode on the phone) and your duress PIN together, so nobody who has only one of them can see or change them. Set a duress PIN first.
- **Add a guardian** from your real wallet: their `@handle` or private address, their name, your name as they know them, and how many withdrawals they can cancel (4, 8 or 16), then **Enrol**. Up to 5 guardians. The app gives you a pack for them (**Copy pack**): send it by any message app, as it is sealed to their private address. Their cancellations start at the decoy vault's next withdrawal number, which the app reads from the network.
- **The guardian** adds the pack under **People you guard**, in **Security and recovery → Family and emergencies** on the desktop or **You → Family and recovery → I look after** on the phone, and taps **Guard them**. Their app watches for an SOS while it is running. **When an SOS comes, cancel** chooses **At once**, **After 30 min** or **After 2 h**: holding a cancellation back means whoever is standing over you doesn't see the withdrawal vanish at once; it is cancelled sooner if less than an hour of cooling time is left. An SOS shows at the top of the screen.
- **Try it.** **Send a test**; each guardian's app reports a test and cancels nothing.
- **Everything that moves money.** A payment made with the duress PIN can't be taken back, but your guardians are told, whichever command made it: `pay`, `pay-free`, `pay-multi`, `split-bill`, `send-cancellable`, held payments, cash links, token sends, group tab settlement, payouts and subscriptions, swaps, orders, pools, channels, pledges and the rest. The wallet watches the one place every request to the network passes through, not each command. Payments are announced at most once a minute, so one command that makes many payments sends one SOS. **What raises the alarm** (or `xcr-cli sos-threshold --amount <XCR> --duress-pin <PIN>`) sets how large a payment must be to tell them (any payment, unless you say); where the wallet can't read an amount from the request, guardians are told whatever the threshold.
- **What carries the SOS.** A private payment of 0.01 XCR to each guardian, with the SOS as its note, sent the way every private payment is. It is not paid from the decoy's balance, which is on the screen, but from a separate *courier* account that you fill from your real wallet (`sos-enrol` on the command line fills it with 0.30 XCR). Under **Paying for alarms**, **Fill the courier** tops it up and shows how many alarms it can pay for, and **Bring the rest back** returns whatever is left in it to your real wallet, less two fees. The decoy's balance and history move exactly as they would with no guardians.
- **What the device keeps.** One file beside the wallet file, always 8,192 bytes, sealed with the decoy's seed. Every wallet has that file from the first time it is opened; with no guardians it holds random bytes. Sending an SOS writes nothing: no history entry, no log, no changed file. Opened with the duress PIN, the apps and every `sos-` command answer exactly as they do for a wallet with no decoy.
- **A forged SOS does nothing.** Each SOS is authenticated with a secret you share with that one guardian, so a stranger who knows a guardian's address can't make one, an old one can't be sent again, and one more than a week old is ignored. A guardian's wallet reports a refused note once and remembers it (the last 512), so the same forgery is not reported on every `sos-watch`.

Limits to know about:

- **The note's length shows.** Notes on payments are encrypted but not padded, and most payments carry a short note or none. An SOS is a small private payment with the longest note there is: an ordinary thing to send, not the most common one. Someone watching the whole network who knows this feature can see that such payments were made just after your decoy queued a withdrawal. They can't read them, can't see who they went to, and nothing on the network connects the paying account to the decoy.
- **The courier can run dry.** Then the SOS is paid from the decoy's own balance, 0.01001 XCR per guardian, which someone comparing the numbers on the screen could notice. Keep the courier filled.
- **The courier was filled by your real wallet,** and the network's records show that. They don't connect either to the decoy.
- **Forensic access to the device.** Someone who has the duress PIN, a copy of the disk and this software's source can open the 8,192-byte file and see that guardians are enrolled. Nothing can prevent that: the decoy has to be able to raise the alarm knowing only the PIN.
- **With the new-recipient shield (section 22).** If the decoy's shield is on, a forced payment it makes cancellable still tells your guardians, once. The SOS itself is not a payment anyone chose: it goes past the shield, is not remembered as someone the wallet paid, and the notes a co-pilot is sent never raise an SOS of their own. A wallet file with a duress PIN keeps two shield books, one for each wallet, in two files beside it; someone who knows this software can tell from the second file that the wallet file holds two wallets.
- **What is signed away from the network isn't seen.** A check, a pre-signed or cold-signed payment handed over as a file, an offline payment, a channel voucher or a multisig signature is made without talking to the network, so writing one raises no alarm. Broadcasting a pre-signed or cold-signed payment from this wallet does.
- **A guardian must be watching.** The withdrawal is cancelled only if a guardian's app is running, or their `xcr-cli` runs `sos-watch`, before the cooling time ends (a day, unless you chose otherwise).
- **A guardian can cancel without an SOS.** The cancellations you signed work whenever those withdrawal numbers are queued. The worst a guardian can do is cancel a withdrawal you wanted; you queue it again. Removing a guardian (**Remove**, or `sos-remove`) stops telling them, but the cancellations they hold stay valid until the decoy vault has passed those numbers. Choose people you trust.
- **When the numbers run out** (the app and `sos-status` warn), remove the guardian and enrol them again.
- **On the command line.** `sos-enrol --to <their private address or @handle> --name Ana --as <your name> --duress-pin <PIN> --out ana.txt [--tickets <1-32>] [--first-id <N>]`, `sos-drill`, `sos-fund`, `sos-status` and `sos-sweep` (each with `--duress-pin <PIN>`), `sos-remove`; on the guardian's wallet `sos-guard-add --code @ana.txt`, `sos-watch [--delay-secs <N>]` on a timer, and `sos-guard-list`.
- **The command line waits** a moment longer before returning while the SOS goes out: what it prints is not held up, but the prompt comes back later. A program that stays open sends it in the background.

---

## 24. Estate seal: an inheritance kit shared among guardians

An estate seal lets your heirs claim what your Legacy plan leaves them, without any one person holding the key while you are alive. It is under **Security and recovery → Savings and heirs → Estate cards** on the desktop and **You → Security → Estate cards** on the phone. It adds no rule to the network: the network alone decides when each step of a legacy claim is allowed.

- **Save a plan first.** The cards claim nothing until a Legacy plan is saved on the network (the **Legacy plan** card, under **Security and recovery → Savings and heirs** on the desktop). The app tells you if there is none.
- **Make the cards.** Under **Make estate cards**, choose how many cards and how many are needed to open the estate, add a letter to your heirs if you like, and review. **Hand over the cards** then shows each card (`xcrestate1_…`) as QR codes to scan, with **Copy card as text**; tick **Handed over** once each keeper has it. Give each card to a different person. One card alone opens nothing and shows no address, balance or key.
- **Claim.** Under **Claim an estate**, the heirs paste (or scan) enough cards, one at a time with **Add card**. The app shows whose estate it is, their letter, and where the claim stands with the network, then **Review the claim**. It takes the legacy claim as far as the network allows that day: it begins the claim once the owner's inactivity period has passed, and once the grace period has passed it pays the estate out to the people in the owner's plan, their public balance first and then their private funds. **Check again** later for the next step. While the grace period runs, the owner can still cancel the claim.
- **On the command line.** `estate-seal-split --threshold 3 --shares 5 --memo "<a letter to your heirs>" --out <folder>` writes the cards (2 to 16 of them), `estate-seal-inspect --cards <card>,<card>` shows which estate each card belongs to and how many are needed without opening anything, and `estate-seal-claim --cards <card>,<card>,<card>` (each item a card's text, or `@file` for a card file) takes the claim one step further each time it runs. A plan is saved with `legacy-set`.
- **What the cards protect.** The cards hold your account address, your letter and the legacy sweep key. That key cannot spend, but it can view your shielded-pool notes. Guardians who combine enough cards early can view those notes; they cannot move anything until the plan has finalised. Choose people you trust.

---

Thank you for trying Credits. If you have questions or suggestions, please open an issue on [GitHub](https://github.com/xcr-org/xcr-core/issues).
