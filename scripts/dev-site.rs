//! Builds the generated parts of xcr-credits.dev (`web/dev/`) from the source code, and serves
//! `web/` for local previews. One file, standard library only, no network.
//!
//! From the repository root:
//!
//! ```text
//! rustc --edition 2024 -O scripts/dev-site.rs -o target/dev-site
//! target/dev-site build        # regenerate the pages' generated blocks, SDK pages, search index
//! target/dev-site check        # exit 1 if anything generated is out of date
//! target/dev-site serve 8000   # preview at http://127.0.0.1:8000/dev/
//! ```
//!
//! Hand-written pages keep their prose; the parts that must match the code are generated between
//! `<!-- gen:NAME -->` and `<!-- /gen:NAME -->` markers: the shared header, sidebar and footer,
//! and the reference tables (CLI commands and options, JSON-RPC methods, gateway endpoints, node
//! RPC messages, SDK modules and items). Plain-language descriptions live in the tables below;
//! the build fails if a command, method or endpoint in the code has none, or if one listed here
//! no longer exists, so the site can't silently drift from the code.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process;

const SITE: &str = "web/dev";
const SITE_NAME: &str = "Credits for developers";

// ---------------------------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------------------------

struct Page {
    /// Directory under `web/dev/` ("" for the home page).
    dir: &'static str,
    title: &'static str,
    /// Short label for the header.
    nav: &'static str,
    /// Sidebar group.
    group: &'static str,
    description: &'static str,
}

const PAGES: &[Page] = &[
    Page {
        dir: "",
        title: "Build with Credits",
        nav: "Home",
        group: "",
        description: "Accept XCR payments, build with the Credits SDK, or run a node. Guides and references that match the code.",
    },
    Page {
        dir: "how-it-works",
        title: "How it works",
        nav: "How it works",
        group: "Get started",
        description: "Pictures of how Credits fits together: accounts and addresses, a payment's path to finality, contracts, the gateway and RPC, and how upgrades start.",
    },
    Page {
        dir: "quick-start",
        title: "Quick start",
        nav: "Quick start",
        group: "Get started",
        description: "Install the Credits command-line tools, make two practice wallets and send your first payment on the practice network.",
    },
    Page {
        dir: "building-safely",
        title: "Building safely",
        nav: "Safety",
        group: "Get started",
        description: "Handling keys, quantum-safe accounts, testing on the practice network first, and reporting a vulnerability.",
    },
    Page {
        dir: "accept-payments",
        title: "Accept payments",
        nav: "Payments",
        group: "Build",
        description: "Pay buttons, payment requests and QR codes, invoices priced in dollars or euros and paid in XCR, webhooks and merchant records.",
    },
    Page {
        dir: "sdk",
        title: "SDK reference",
        nav: "Reference",
        group: "Reference",
        description: "The xcr-sdk Rust crate: modules, types and functions, generated from the source.",
    },
    Page {
        dir: "rpc",
        title: "RPC reference",
        nav: "",
        group: "Reference",
        description: "The gateway's JSON-RPC and HTTP endpoints, and the node's UDP RPC messages, generated from the source.",
    },
    Page {
        dir: "cli",
        title: "CLI reference",
        nav: "",
        group: "Reference",
        description: "Every xcr-cli command and option, generated from the source.",
    },
    Page {
        dir: "run-a-node",
        title: "Run a node",
        nav: "Run a node",
        group: "Operate",
        description: "What a Credits node needs, how to install, configure and upgrade it, on the practice network today and mainnet from 1 January 2027.",
    },
];

const SIDEBAR_GROUPS: &[&str] = &["Get started", "Build", "Reference", "Operate"];

// ---------------------------------------------------------------------------------------------
// Plain-language descriptions (the code supplies names, flags, fields and signatures)
// ---------------------------------------------------------------------------------------------

const CLI_GROUPS: &[(&str, &str, &str)] = &[
    ("wallet", "Wallet and backups", "Create, protect, back up and move a wallet file."),
    ("pay", "Send and receive", "Payments, payment requests and claim links."),
    ("records", "History, proofs and reports", "What a wallet has done, and proof of it for someone else."),
    ("private", "Private balances", "The private pools: shielding, private transfers and read-only keys."),
    ("trade", "Trade", "The order book, liquidity pools, converting payments and bundles."),
    ("assets", "Tokens, names, deeds and endorsements", "Things issued and held on Credits."),
    ("together", "Together", "Held payments, drops, group pledges, burns and polls."),
    ("keys", "Keys, checks and contracts", "Limited and restricted keys, pre-signed and cold transfers, checks, subscriptions, channels and scripts."),
    ("chains", "Other chains", "Atomic swaps with Bitcoin, Lightning and other coins."),
    ("node", "Network and node", "Ask a node about the network, or control your own node."),
    ("maint", "Maintainers and testing", "Release signing and tools for testing your own network."),
];

/// (command, group, description, practice network only)
const CLI_DOCS: &[(&str, &str, &str, bool)] = &[
    ("status", "node", "Shows the node's epoch, circulating supply, burned fees, finalized transactions, miners and peers.", false),
    ("init-wallet", "wallet", "Creates a wallet file, registers it with the node and prints its 24 recovery words. On the practice network a new wallet starts with up to 20 practice XCR; on mainnet every wallet starts empty.", false),
    ("encrypt-wallet", "wallet", "Encrypts a wallet file with the password given in <code>--password</code>.", false),
    ("decrypt-wallet", "wallet", "Removes the password from a wallet file, after checking it.", false),
    ("backup", "wallet", "Prints the wallet's 24 recovery words. Anyone with them controls the wallet.", false),
    ("recover", "wallet", "Rebuilds a wallet file from its 24 recovery words (<code>--words</code>).", false),
    ("split-backup", "wallet", "Splits the wallet's seed into guardian shares: any <code>--threshold</code> of the <code>--shares</code> can restore it, fewer reveal nothing.", false),
    ("combine-backup", "wallet", "Rebuilds a wallet from enough guardian shares (<code>--shares-list</code>, comma-separated).", false),
    ("check-seed", "wallet", "Says whether the wallet was made by this version or by an earlier build whose seed could be guessed.", false),
    ("move-wallet", "wallet", "Moves everything to a new wallet with new recovery words (<code>--new-wallet</code>). Safe to run again if it stops part-way.", false),
    ("export-pubkey", "wallet", "Prints the wallet's public key, for a watch-only device that prepares cold transfers.", false),
    ("pocket-id", "wallet", "Prints the wallet's public key and address, for setting up restricted keys and held payments.", false),
    ("balance", "pay", "Shows the wallet's spendable balance, daily limit and nonce, as the node reports them.", false),
    ("pay", "pay", "Sends a private payment to a payment request (<code>xcr:</code> link), <code>@handle</code> or private receiving address (<code>--to</code>).", false),
    ("pay-free", "pay", "Sends a public payment to an <code>xcr1_</code> address, using one of the wallet's free transfers for the day when it has one.", false),
    ("pay-multi", "pay", "Pays several recipients in one go (<code>--batch</code>).", false),
    ("send-cancellable", "pay", "Sends an amount to an address or <code>@handle</code> (<code>--to</code>) with a window in which only you can cancel it (<code>--window</code>: 10 minutes to 24 hours, e.g. <code>10m</code>, <code>1h</code>, <code>24h</code>). Prints the send ID to cancel it with; after the window it settles and is final.", false),
    ("cancel-send", "pay", "Cancels one of your cancellable sends (<code>--send-id</code>) while its window is still open, so the money comes back to you.", false),
    ("pending-sends", "pay", "Lists the cancellable sends to or from this wallet that aren't final yet, and how this wallet's earlier ones ended.", false),
    ("split-bill", "pay", "Splits an amount into equal payment requests, one per person (<code>--ways</code>).", false),
    ("invoice", "pay", "Makes a payment request link and QR code for this wallet, with an optional amount, invoice reference and memo.", false),
    ("stealth-address", "pay", "Prints the wallet's address and its private receiving address (<code>xcrstealth2_…</code>).", false),
    ("scan", "pay", "Lists payments waiting for this wallet, with their memos, without claiming them.", false),
    ("claim-stealth", "pay", "Claims the payments waiting for this wallet into its spendable balance.", false),
    ("watch", "pay", "Keeps checking for payments to this wallet every few seconds and claims them as they arrive. Stop it with Ctrl+C.", false),
    ("voucher-create", "pay", "Locks an amount into a claim link (<code>xcr://claim#…</code>). Whoever holds the link can redeem it, so share it like cash.", false),
    ("voucher-claim", "pay", "Redeems a claim link (<code>--voucher</code>) into this wallet, creating the wallet file if it doesn't exist yet.", false),
    ("alias-set", "pay", "Saves a contact name for a recipient in the wallet's local address book.", false),
    ("resolve", "pay", "Looks up a contact name, <code>@handle</code> or <code>name@host</code> address and prints where a payment to it would go.", false),
    ("history", "records", "Lists the wallet's payments from its encrypted history file. Reads only local files.", false),
    ("tax-export", "records", "Writes the wallet's payments to a CSV file, optionally for one UTC year (<code>--year</code>). Built on this computer; nothing is sent anywhere.", false),
    ("prove-address", "records", "Signs a proof (<code>xcrown1_…</code>) that this wallet controls its address, answering a challenge from an exchange.", false),
    ("verify-address-proof", "records", "Checks an address proof against the challenge it should answer.", false),
    ("inspect", "records", "Looks up an address or transaction on the node and checks the proof it returns.", false),
    ("light-verify", "records", "Checks the wallet's balance against a Merkle proof from the node, instead of trusting the number it reports.", false),
    ("supply-check", "records", "Asks the node to account for every coin and token: balances, waiting payments, locked contracts and burns.", false),
    ("pool-keys", "private", "Prints the wallet's keys for the quantum-safe private pool.", false),
    ("pool-balance", "private", "Shows the wallet's balance in the quantum-safe private pool.", false),
    ("pool-audit", "private", "Shows the quantum-safe pool balance using only the read-only key, as an auditor would see it.", false),
    ("pool-shield", "private", "Moves XCR into the quantum-safe private pool.", false),
    ("pool-send", "private", "Sends XCR privately inside the quantum-safe pool.", false),
    ("pool-unshield", "private", "Moves XCR out of the quantum-safe pool to a public address.", false),
    ("order-place", "trade", "Places a limit order on the order book: <code>--sell</code> or <code>--buy</code> a token for XCR at <code>--price-bits</code> per unit, optionally immediate-or-cancel (<code>--ioc</code>).", false),
    ("order-cancel", "trade", "Cancels one of this wallet's open orders and returns what it held.", false),
    ("order-book", "trade", "Lists the open orders for a token.", false),
    ("swap", "trade", "Swaps at the best price across the order book and the liquidity pools, or not at all.", false),
    ("liquidity-add", "trade", "Adds XCR and a token to a liquidity pool.", false),
    ("liquidity-remove", "trade", "Takes liquidity back out of a pool.", false),
    ("liquidity-list", "trade", "Lists the liquidity pools and the network's reference prices.", false),
    ("price-list", "trade", "Same as <code>liquidity-list</code>.", false),
    ("price-report", "trade", "Submits a signed reference price for a feed such as <code>USD/XCR</code> (<code>--feed</code>). The network uses the middle of independent reporters' prices.", false),
    ("pay-converting", "trade", "Pays with one token while the recipient gets exact XCR or at least an amount of another token, converted through the order book in the same step, or nothing happens.", false),
    ("token-send-fee-in-token", "trade", "Sends a token and pays the network fee in that token.", false),
    ("bundle", "trade", "Runs several steps as one: either every step happens or none do.", false),
    ("lane-pay", "trade", "Pays on a separate payment lane (<code>--lane</code>), so several registers or scripts can pay from one wallet at once.", false),
    ("pay-local-currency", "pay", "Pays an amount priced in a local currency (<code>--cents</code> on <code>--feed</code>, e.g. <code>USD/XCR</code>) in XCR at the network's reference price, never more than <code>--amount</code>.", false),
    ("token-issue", "assets", "Issues a fixed-supply token (<code>--ticker</code>, <code>--supply</code>).", false),
    ("token-send", "assets", "Sends units of a token.", false),
    ("token-list", "assets", "Lists the tokens on the network and this wallet's balance of each.", false),
    ("handle-register", "assets", "Registers an <code>@name.xcr</code> handle for this wallet, so people can pay the name.", false),
    ("handle-transfer", "assets", "Hands an <code>@name.xcr</code> handle to another wallet.", false),
    ("handle-resolve", "assets", "Looks up who an <code>@name.xcr</code> handle belongs to.", false),
    ("deed-issue", "assets", "Issues a deed: a one-of-a-kind item with a collection, a title and a fingerprint of the text it stands for.", false),
    ("deed-send", "assets", "Sends a deed this wallet holds to a new holder.", false),
    ("deed-list", "assets", "Lists the deeds and endorsements this wallet issued, holds or is the subject of.", false),
    ("deed-show", "assets", "Shows one deed, and this wallet's own record of it.", false),
    ("endorse", "assets", "Signs an endorsement about someone and prints the proof (<code>xcrclaim1_…</code>) to send them. Only a fingerprint goes on chain.", false),
    ("endorse-revoke", "assets", "Revokes an endorsement this wallet issued. Revoking is permanent.", false),
    ("endorse-verify", "assets", "Checks an endorsement proof: valid, revoked, expired, or not what the endorser signed.", false),
    ("held-payment-create", "together", "Holds a payment for someone who may not have a wallet yet, until they claim it or the deadline passes.", false),
    ("held-payment-claim", "together", "Claims a held payment sent to you, or takes back your own after its deadline (<code>--claim-id</code>).", false),
    ("drop-create", "together", "Makes a drop (<code>xcrdrop1_…</code>) for someone who doesn't have Credits yet.", false),
    ("drop-claim", "together", "Claims a drop, or takes back your own unclaimed one.", false),
    ("group-pledge-create", "together", "Starts a group pledge towards a goal and a deadline. It pays out only if the goal is reached; otherwise every backer is refunded.", false),
    ("group-pledge-join", "together", "Backs a group pledge with an amount, held until it closes.", false),
    ("group-pledge-finalize", "together", "Closes a group pledge once its goal is met or its deadline has passed.", false),
    ("burn-xcr", "together", "Destroys XCR for good with a public memo and prints a burn receipt. It can't be undone.", false),
    ("burn-token", "together", "Destroys units of a token for good, with a burn receipt. It can't be undone.", false),
    ("poll-create", "together", "Opens an advisory poll. A poll changes no rule and its result is never applied.", true),
    ("poll-vote", "together", "Votes yes, no or abstain on a poll, weighted by balance (<code>--choice</code>).", true),
    ("poll-delegate", "together", "Lets someone you trust vote for you. They can't touch your money.", true),
    ("poll-list", "together", "Lists polls and their tallies.", true),
    ("deposit-filter", "together", "Turns away payments below a minimum (<code>--amount</code>), optionally accepting approved senders only (<code>--strict</code>, <code>--allowlist</code>).", false),
    ("deposit-filter-show", "together", "Shows a wallet's deposit filter, or another account's (<code>--to</code>).", false),
    ("deposit-filter-clear", "together", "Turns the deposit filter off.", false),
    ("limited-key-issue", "keys", "Issues a limited key (<code>xcrlimitkey1_…</code>) for an app or script: a spending limit, one allowed recipient or anyone, and an expiry. It's shown once.", false),
    ("limited-key-pay", "keys", "Pays with a limited key (<code>--session-key</code>) instead of the wallet's own key.", false),
    ("limited-key-revoke", "keys", "Stops a limited key immediately.", false),
    ("restricted-key-bind", "keys", "Binds or revokes a restricted key that can trade or vote but never withdraw (<code>--role</code>).", false),
    ("restricted-key-poll-vote", "keys", "Votes on a poll with a restricted key.", true),
    ("presigned-prepare", "keys", "Prepares a transfer to be signed elsewhere, on its own payment lane so it stays valid while the wallet keeps paying.", false),
    ("presigned-sign", "keys", "Signs a prepared transfer (<code>--unsigned</code>) on the device that holds the key, which can be offline.", false),
    ("presigned-broadcast", "keys", "Sends a signed pre-signed transfer (<code>--signed</code>) from any online device.", false),
    ("cold-prepare", "keys", "On an online, watch-only device: prepares an unsigned transfer as a QR code, using only the cold wallet's public key.", false),
    ("cold-sign", "keys", "On the offline device: signs a prepared cold transfer.", false),
    ("cold-broadcast", "keys", "Back online: sends the signed cold transfer.", false),
    ("multisig-create", "keys", "Creates a k-of-n multisig policy from members' public keys (<code>--threshold</code>, <code>--members</code>).", false),
    ("multisig-sign", "keys", "Adds one member's signature to a multisig transfer.", false),
    ("multisig-combine", "keys", "Combines enough members' signatures and sends the transfer.", false),
    ("check-issue", "keys", "Signs a check (<code>xcrcheck1_…</code>) that lets a payee take up to an amount, for deposits and pre-authorisations.", false),
    ("check-cash", "keys", "Cashes a check for the amount actually owed, up to its maximum.", false),
    ("check-cancel", "keys", "Cancels a check you issued before it's cashed.", false),
    ("sub-add", "keys", "Adds a recurring payment this wallet makes (<code>--label</code>, <code>--interval-secs</code>). Nothing can pull money from it.", false),
    ("sub-list", "keys", "Lists this wallet's recurring payments.", false),
    ("sub-cancel", "keys", "Cancels a recurring payment (<code>--id</code>).", false),
    ("sub-run", "keys", "Pays every recurring payment that is due now.", false),
    ("channel-open", "keys", "Opens a payment channel: locks an amount for many tiny payments to one recipient off chain.", false),
    ("channel-tick", "keys", "Signs the next payment in a channel offline, as a voucher for the recipient.", false),
    ("channel-close", "keys", "Closes a channel, paying the recipient the latest voucher and returning the rest.", false),
    ("channel-list", "keys", "Lists the payment channels this wallet is part of.", false),
    ("script-inheritance", "keys", "Builds an inheritance script: the owner can spend at any time, an heir only after a waiting period.", false),
    ("script-lock", "keys", "Locks XCR under a script (<code>--script</code>).", false),
    ("script-spend", "keys", "Spends from a script-locked vault, as the owner or, with <code>--heir</code>, as the heir.", false),
    ("vault-deposit", "wallet", "Moves XCR from the wallet's spending pocket into its on-chain 24-hour Safety Vault.", false),
    ("vault-withdraw", "wallet", "Queues a time-locked withdrawal from the wallet's Safety Vault (24 hours by default before it settles).", false),
    ("vault-cancel", "wallet", "Cancels a queued Safety Vault withdrawal immediately with zero fee (<code>--id</code>), signed by the account key or the device's WOTS+ guardian key (<code>--guardian</code>).", false),
    ("vault-status", "wallet", "Shows the wallet's on-chain Safety Vault balance, cooling window, guardian status and any queued withdrawals.", false),
    ("legacy-set", "wallet", "Saves a stealth-blinded Heartbeat Legacy Split plan across up to 32 beneficiaries (family, friends, charities or foundations) with exact percentages summing to 100% and optional 512-byte encrypted personal messages (<code>--to &lt;recipient&gt;:&lt;percent&gt;[:&lt;note&gt;]</code>). Beneficiaries cannot see or detect the plan while you are alive.", false),
    ("legacy-clear", "wallet", "Clears the wallet's Heartbeat Legacy Split plan while you are alive.", false),
    ("legacy-ping", "wallet", "Sends a zero-fee signed heartbeat check-in that resets your inactivity timer and cancels any pending legacy claim.", false),
    ("legacy-begin-claim", "wallet", "Opens the 30-day live-veto grace window once an account's inactivity period has elapsed (<code>--owner</code>).", false),
    ("legacy-cancel-claim", "wallet", "Vetoes and cancels a pending legacy claim in one step with zero fee, signed by your account key or WOTS+ guardian key (<code>--guardian</code>).", false),
    ("legacy-finalize", "wallet", "Finalizes a legacy distribution after its grace period has elapsed unchallenged (<code>--owner</code>), splitting public balances and tokens by exact basis points.", false),
    ("legacy-status", "wallet", "Shows metadata-only status for this wallet's Heartbeat Legacy Split plan (recipient count, timers and whether a claim is in grace).", false),
    ("legacy-export-executor-card", "private", "Exports a restricted <code>xcrlegacy1_…</code> executor card with zero spend authority while you are alive; after legacy finalization it sweeps private shielded pool notes strictly into your on-chain beneficiary percentages.", false),
    ("legacy-sweep-pool", "private", "Uses an <code>xcrlegacy1_…</code> executor card (<code>--executor-key</code>) to sweep a finalized account's private shielded pool notes (<code>--owner</code>) into its on-chain beneficiary split.", false),
    ("legacy-scan", "wallet", "Scans finalized legacy distributions for stealth shares addressed to this wallet, decrypts any personal message left for you and claims your share.", false),
    ("htlc-secret", "chains", "Makes a secret and its hash for an atomic swap.", false),
    ("htlc-lock", "chains", "Locks XCR that the other side can claim with the secret before the time limit, or that comes back to you after it.", false),
    ("htlc-claim", "chains", "Claims locked XCR by revealing the secret (<code>--preimage</code>).", false),
    ("htlc-refund", "chains", "Takes back locked XCR after the time limit.", false),
    ("htlc-list", "chains", "Lists swap locks on the network.", false),
    ("offer-post", "chains", "Posts a swap offer: XCR for another coin (<code>--asset</code>, <code>--counter-amount</code>).", false),
    ("offer-list", "chains", "Lists open swap offers.", false),
    ("btc-htlc-script", "chains", "Builds the Bitcoin side of a swap: a P2WSH address locked to the same secret.", false),
    ("ln-gen-invoice", "chains", "Makes a Lightning invoice for the Lightning side of a swap.", false),
    ("ln-decode", "chains", "Decodes a Lightning invoice and shows its amount and payment hash.", false),
    ("ln-swap-lock", "chains", "Locks XCR against a Lightning invoice's payment hash.", false),
    ("raw-lane-hex", "node", "Signs a payment and prints it as hex, for <code>xcr_sendRawTransaction</code> on the gateway's JSON-RPC.", false),
    ("node-update-status", "node", "Shows a node's running build, protocol version, <code>--auto-update</code> mode, canary wave, staged self-checked release, peers on newer builds and live 85% compute-signalling tallies.", false),
    ("shutdown", "node", "Asks a node to shut down cleanly. Only for a node you run.", false),
    ("unlock-genesis", "node", "Operator tool: unlocks mainnet epoch 0 with the agreed Bitcoin block hash (<code>--beacon</code>).", false),
    ("unlock-genesis-headers", "node", "Unlocks mainnet epoch 0 trustlessly on any peer using the 160-byte Bitcoin parent and child block headers (<code>--headers</code> or <code>--parent-header</code> and <code>--child-header</code>), verifying SHA-256d Proof-of-Work and timestamp crossing without trusting any server.", false),
    ("release-keygen", "maint", "Makes a release-signing key in the wallet file. For maintainers.", false),
    ("release-sign", "maint", "Signs a desktop update manifest. For maintainers.", false),
    ("node-release-sign", "maint", "Signs a multi-platform post-quantum <code>XCR_NODE_RELEASE_V1</code> manifest with <code>32 KiB</code> binary Merkle roots for P2P swarm self-updates. For maintainers.", false),
    ("node-release-seed", "maint", "Verifies a local <code>xcr-node</code> binary against a signed <code>XCR_NODE_RELEASE_V1</code> manifest (<code>--manifest</code>, <code>--bundle</code>) and seeds its <code>32 KiB</code> Merkle-proved chunks into one or more nodes so the P2P swarm distributes the update without a central server.", false),
    ("bench", "maint", "Measures payment throughput against your own test nodes (<code>--nodes</code>, <code>--txs</code>, <code>--streams</code>). Don't point it at public nodes.", false),
    ("attack-audit", "maint", "Sends deliberately invalid transactions to your own test nodes and checks every one is refused. Don't point it at public nodes.", false),
];

/// Where several flags set the same value, the ones each command actually means.
const CLI_FLAG_HINTS: &[(&str, &[&str])] = &[
    ("htlc-lock", &["--hashlock"]),
    ("btc-htlc-script", &["--hashlock"]),
    ("unlock-genesis", &["--beacon"]),
    ("htlc-claim", &["--escrow-id"]),
    ("htlc-refund", &["--escrow-id"]),
    ("channel-tick", &["--channel-id"]),
    ("script-spend", &["--vault-id"]),
    ("token-send", &["--asset-id"]),
    ("token-send-fee-in-token", &["--asset-id"]),
    ("order-place", &["--asset-id"]),
    ("order-book", &["--asset-id"]),
    ("order-cancel", &["--order-id"]),
    ("swap", &["--asset-id"]),
    ("liquidity-add", &["--asset-id"]),
    ("liquidity-remove", &["--asset-id"]),
    ("pay-converting", &["--asset-id"]),
    ("burn-token", &["--asset-id"]),
    ("group-pledge-join", &["--group-pledge-id"]),
    ("group-pledge-finalize", &["--group-pledge-id"]),
    ("deed-send", &["--deed-id"]),
    ("deed-show", &["--deed-id"]),
    ("endorse-revoke", &["--endorsement-id"]),
    ("poll-vote", &["--poll-id"]),
    ("restricted-key-poll-vote", &["--poll-id"]),
    ("held-payment-claim", &["--claim-id"]),
    ("endorse-verify", &["--proof"]),
    ("check-cash", &["--check"]),
    ("check-cancel", &["--check"]),
    ("limited-key-revoke", &["--session-key"]),
    ("limited-key-pay", &["--session-key"]),
];

/// Flags a shared handler reads only for its sibling command.
const CLI_FLAG_SKIP: &[(&str, &[&str])] = &[("burn-xcr", &["--escrow-id", "--supply"])];

/// Plain summaries of the SDK modules.
const SDK_MODULES: &[(&str, &str)] = &[
    ("address_check", "Look-alike address protection: is a recipient known, new, or made to look like one the wallet knows?"),
    ("bolt11_swap", "Lightning invoices and Bitcoin P2WSH scripts for swaps between XCR and Bitcoin."),
    ("bundle_plans", "Plans a bundle (up to 16 steps that all happen or none do) in the wallet, before anything is signed."),
    ("cancellable_sends", "Payments with a short cancel window, during which only the sender can take them back."),
    ("checkout", "What a shop hands a wallet: covered-fee requests, pay buttons and invoices priced in a local currency, plus a small HTTP client."),
    ("checks", "Checks (<code>xcrcheck1_</code>): the payee takes up to a signed maximum."),
    ("cold_sign", "Unsigned and signed cold transfers (<code>xcrunsigned1_</code>, <code>xcrsigned1_</code>) for a key kept on an offline device."),
    ("credscript", "Scripts that lock XCR under simple, bounded conditions, such as an inheritance with a waiting period."),
    ("deeds_and_endorsements", "Deeds (one-of-a-kind items) and endorsements (signed claims about someone)."),
    ("duress", "The two-slot wallet file behind the duress PIN: one slot holds the wallet, the other random bytes or a decoy wallet."),
    ("desktop_update", "The signed update manifest Credits Desktop checks before installing an update."),
    ("free_transfers", "The free daily transfers every funded wallet gets."),
    ("family_pockets", "Family Pockets: a young person's wallet spends within a cap and end date a parent sets, and asks the parent for anything larger."),
    ("group_pledges", "Group pledges: all-or-nothing funding towards a goal."),
    ("guardian_keys", "Registering a fresh Safety Vault guardian key, a quantum-safe key whose one-time signatures can each be used once."),
    ("handles", "Paying a readable name: <code>.well-known/xcr-pay.json</code> lookups and the local address book."),
    ("held_payments_and_drops", "Held payments, drops and burn receipts."),
    ("hex", "Hex encoding and decoding."),
    ("history", "The wallet's encrypted activity log, and the tax CSV built from it."),
    ("htlc_offers", "Hash-locked escrows and swap offers for atomic swaps with other coins."),
    ("keystore", "Password-encrypted wallet files (<code>XCRENC03</code> / <code>XCRENC01</code>) and seeds that wipe themselves from memory."),
    ("lanes_and_bundles", "Payment lanes (several payers from one wallet at once) and bundles."),
    ("legacy_and_vault", "On-chain Safety Vault digests, multi-recipient stealth-blinded Heartbeat Legacy Splits and ML-KEM-768 512-byte encrypted personal messages."),
    ("light_client", "A light client that follows the network's certified state with very little memory."),
    ("limited_keys", "Limited keys (<code>xcrlimitkey1_</code>) for apps and scripts, and covered fees."),
    ("liquidity_pools", "Liquidity pools and best-price swaps."),
    ("mnemonic", "The 24 recovery words."),
    ("multisig", "k-of-n multisig wallets over the cold-transfer flow."),
    ("node_update", "Post-quantum signed multi-platform node release manifests (<code>XCR_NODE_RELEASE_V1</code>), <code>32 KiB</code> binary Merkle chunk proofs for P2P swarm distribution and deterministic canary rollout schedules."),
    ("onchain_names", "On-chain <code>@name.xcr</code> handles."),
    ("order_book", "The order book, converting payments and fees paid in tokens."),
    ("offline_allowance", "Offline allowances: a small amount set aside while online that a phone can spend in person with no internet."),
    ("ownership", "Proof that a wallet controls an address (<code>xcrown1_</code>), for exchanges."),
    ("paychan", "Payment channels for many tiny payments to one recipient."),
    ("payment_plans", "Plans a converting payment in the wallet, before anything is signed."),
    ("payment_receipts", "Receipts that travel from wallet to shop, never on chain: what a payment was for, with optional invoice details."),
    ("payment_uri", "<code>xcr:</code> payment requests and <code>xcr://claim#</code> claim links."),
    ("polls_and_deposit_filter", "Advisory polls (practice network only) and deposit filters."),
    ("presigned_and_restricted_keys", "Pre-signed transfers, restricted keys and the pay button JSON."),
    ("price_feeds", "Reference prices and converting a local-currency amount to XCR."),
    ("qr", "A QR code encoder, with SVG and terminal output."),
    ("recipient", "Strict parsing of whatever someone pastes as a recipient."),
    ("reserves", "Private proof of reserves: show you hold at least what you owe customers, without showing any customer's balance."),
    ("seed_version", "Telling current seeds from guessable ones made by earlier builds."),
    ("shamir", "Splitting a seed into guardian shares, any k of n of which restore it."),
    ("text_parts", "Long codes, such as quantum-safe signed payments, in numbered parts that fit QR codes and text messages."),
    ("subscriptions", "Recurring payments the payer runs; nothing can pull money."),
    ("tokens", "Fixed-supply tokens anyone can issue."),
    ("vault_ledger", "The on-device Safety Vault ledger shared by Credits Desktop and Credits Mobile."),
    ("wallet_keys", "How a wallet's keys are derived from its seed."),
    ("wallet_notebook", "The wallet's private notebook on the device: contacts, paid addresses, envelopes and alert settings."),
    ("wots_leaf_store", "Crash-safe storage for one-time signature keys, so none is ever used twice."),
];

/// Gateway JSON-RPC methods.
const JSONRPC_DOCS: &[(&str, &str)] = &[
    ("xcr_chainInfo", "Live figures from the gateway's node: epoch, supply, burned fees, finalized transactions, miners and peers."),
    ("xcr_getBalance", "An account's balance and nonce, with the Merkle proof the gateway checked them against."),
    ("xcr_getMerkleProof", "The same answer as <code>xcr_getBalance</code>, for when you want the raw proof."),
    ("xcr_supplyCheck", "Accounts for every coin: balances, waiting payments, locked contracts and burns, and lists group pledges."),
    ("xcr_getTokens", "The tokens issued on the network."),
    ("xcr_simulateScript", "Evaluates a script against a witness without sending anything or paying a fee."),
    ("xcr_resolveName", "Looks up an <code>@name.xcr</code> handle."),
    ("xcr_getOrderbook", "The open orders on the order book."),
    ("xcr_getDeeds", "Deeds and endorsements."),
    ("xcr_getPolls", "Advisory polls and their tallies. Practice network only: mainnet has no polls."),
    ("xcr_getLiquidityPools", "Liquidity pools and reference prices."),
    ("xcr_getPrices", "The same answer as <code>xcr_getLiquidityPools</code>."),
    ("xcr_sendRawTransaction", "Submits a signed transaction given as hex, for example from <code>xcr-cli raw-lane-hex</code>."),
];

/// Gateway HTTP endpoints (live wallet mode). Endpoints for integrations get a description;
/// the rest serve the gateway's own wallet page.
const HTTP_DOCS: &[(&str, &str, &str)] = &[
    ("GET", "/embed/xcr-checkout.js", "The pay button script. Put it on a page with a <code>.xcr-pay-button</code> element."),
    ("GET", "/api/invoice-uri", "A payment request to this wallet: <code>{\"uri\",\"invoice\"}</code>. <code>cover=1</code> offers to pay the customer's network fee."),
    ("GET", "/api/qr.svg", "A QR code (SVG) for <code>data</code>, or for this wallet's receiving code if it's left out."),
    ("GET", "/api/checkout-status", "Whether a payment for the reference <code>inv</code> has arrived (its memo is the reference, or starts with it and <code>: </code>): <code>{\"paid\":true,\"amount\",\"memo\"}</code> or <code>{\"paid\":false}</code>."),
    ("GET", "/api/pay-button", "A pay button (<code>xcr-pay-button-v1</code> JSON) that pays <code>amount</code> to <code>to</code> with <code>label</code> as the note, plus a 1.00 XCR tip choice."),
    ("GET", "/.well-known/xcr-pay.json", "This wallet's receiving address, so wallets can pay <code>user@your-host</code>."),
    ("POST", "/rpc", "JSON-RPC 2.0. See the methods above."),
    ("POST", "/api/cover-fee", "Takes a customer's <code>xcrfeecover1_…</code> request (the request body), adds the shop's fee and submits the payment. Only payments to this wallet are covered."),
];

// ---------------------------------------------------------------------------------------------
// Small text helpers
// ---------------------------------------------------------------------------------------------

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            _ => o.push(c),
        }
    }
    o
}

/// Doc-comment Markdown to inline HTML: `code`, **bold** (dropped), [links](…) (text kept),
/// [`Item`] intra-doc links (kept as code).
fn md_inline(s: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '`' {
            if let Some(end) = chars[i + 1..].iter().position(|&x| x == '`') {
                let code: String = chars[i + 1..i + 1 + end].iter().collect();
                out.push_str("<code>");
                out.push_str(&esc(&code));
                out.push_str("</code>");
                i += end + 2;
                continue;
            }
        }
        if c == '*' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            continue;
        }
        if c == '[' {
            // [text](url) or [text]
            if let Some(close) = chars[i + 1..].iter().position(|&x| x == ']') {
                let inner: String = chars[i + 1..i + 1 + close].iter().collect();
                let after = i + 1 + close + 1;
                let mut next = after;
                if chars.get(after) == Some(&'(') {
                    if let Some(pc) = chars[after..].iter().position(|&x| x == ')') {
                        next = after + pc + 1;
                    }
                }
                out.push_str(&md_inline(&inner));
                i = next;
                continue;
            }
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

/// The first paragraph of a doc comment, joined into one line.
fn first_paragraph(doc: &[String]) -> String {
    let mut parts = Vec::new();
    for l in doc {
        let t = l.trim();
        if t.is_empty() {
            if parts.is_empty() {
                continue;
            }
            break;
        }
        if t.starts_with("```") || t.starts_with('#') {
            break;
        }
        parts.push(t.to_owned());
    }
    parts.join(" ")
}

/// Strips HTML tags (for the search index and meta text).
fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn slug(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            o.push(c.to_ascii_lowercase());
        } else if !o.ends_with('-') && !o.is_empty() {
            o.push('-');
        }
    }
    o.trim_end_matches('-').to_owned()
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| die(&format!("can't read {path}: {e}")))
}

fn die(msg: &str) -> ! {
    eprintln!("dev-site: {msg}");
    process::exit(1);
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Whole-word search for an identifier.
fn has_ident(text: &str, ident: &str) -> bool {
    let b = text.as_bytes();
    let mut start = 0;
    while let Some(pos) = text[start..].find(ident) {
        let i = start + pos;
        let j = i + ident.len();
        let before_ok = i == 0 || !is_ident_char(b[i - 1]);
        let after_ok = j >= b.len() || !is_ident_char(b[j]);
        if before_ok && after_ok {
            return true;
        }
        start = i + 1;
    }
    false
}

/// All quoted strings matching `prefix…` in `text`, in order.
fn quoted_with_prefix(text: &str, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    let pat = format!("\"{prefix}");
    let mut start = 0;
    while let Some(pos) = text[start..].find(&pat) {
        let i = start + pos + 1;
        if let Some(end) = text[i..].find('"') {
            out.push(text[i..i + end].to_owned());
            start = i + end + 1;
        } else {
            break;
        }
    }
    out
}

/// Index of the `}` matching the `{` at `open`, skipping strings, chars and comments.
fn block_end(src: &str, open: usize) -> usize {
    let b = src.as_bytes();
    assert_eq!(b[open], b'{');
    let mut depth = 0i32;
    let mut i = open;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'r' if (b.get(i + 1) == Some(&b'#') || b.get(i + 1) == Some(&b'"'))
                && (i == 0 || !is_ident_char(b[i - 1])) =>
            {
                let mut hashes = 0;
                let mut j = i + 1;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) == Some(&b'"') {
                    let closing: String = std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
                    let rest = &src[j + 1..];
                    i = j + 1 + rest.find(&closing).unwrap_or(rest.len()) + closing.len() - 1;
                }
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'\'' => {
                // char literal ('x', '\n', '{') or a lifetime ('a)
                if b.get(i + 1) == Some(&b'\\') {
                    i += 2;
                    while i < b.len() && b[i] != b'\'' {
                        i += 1;
                    }
                } else if b.get(i + 2) == Some(&b'\'') {
                    i += 2;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    die("unbalanced braces");
}

/// The body of `fn name(` (from `{` to the matching `}`).
fn fn_body<'a>(src: &'a str, header: &str) -> Option<&'a str> {
    let at = src.find(header)?;
    let open = at + src[at..].find('{')?;
    Some(&src[open..=block_end(src, open)])
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

struct CliOpt {
    flags: Vec<String>,
    var: String,
    takes_value: bool,
}

struct CliCmd {
    name: String,
    vars: BTreeSet<String>,
    /// Text of the handler (for flag hints that appear in messages).
    text: String,
}

struct Cli {
    opts: Vec<CliOpt>,
    defaults: BTreeMap<String, String>,
    cmds: Vec<CliCmd>,
}

fn simplify_default(raw: &str) -> Option<String> {
    let r = raw.trim();
    for (pre, post) in [("PathBuf::from(\"", "\")"), ("String::from(\"", "\")"), ("\"", "\".parse().unwrap()")] {
        if let Some(x) = r.strip_prefix(pre).and_then(|x| x.strip_suffix(post)) {
            return Some(x.to_owned());
        }
    }
    if r == "String::new()" || r == "None" || r == "Vec::new()" || r == "false" {
        return None;
    }
    if r.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return Some(r.replace('_', ""));
    }
    None
}

fn parse_cli() -> Cli {
    let src = read("crates/xcr-cli/src/main.rs");
    let main_at = src.find("fn main()").unwrap_or_else(|| die("xcr-cli: no fn main"));
    let opts_at = main_at + src[main_at..].find("let opts = CliOpts {").unwrap_or_else(|| die("xcr-cli: no CliOpts"));
    let pre = &src[main_at..opts_at];

    let mut defaults = BTreeMap::new();
    let mut known = BTreeSet::new();
    for line in pre.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("let mut ") {
            let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            if let Some(eq) = rest.find(" = ") {
                let val = rest[eq + 3..].trim_end_matches(';');
                known.insert(name.clone());
                if let Some(d) = simplify_default(val) {
                    defaults.insert(name, d);
                }
            }
        }
    }

    // The option loop.
    let loop_at = pre.find("while i < args.len() {").unwrap_or_else(|| die("xcr-cli: no option loop"));
    let loop_open = loop_at + pre[loop_at..].find('{').unwrap();
    let loop_body = &pre[loop_open..=block_end(pre, loop_open)];
    let lines: Vec<&str> = loop_body.lines().collect();
    let mut opts: Vec<CliOpt> = Vec::new();
    let mut k = 0;
    let is_arm_start = |t: &str| t.starts_with("\"--");
    while k < lines.len() {
        let t = lines[k].trim();
        if is_arm_start(t) {
            let mut header = String::new();
            while k < lines.len() {
                let l = lines[k].trim();
                header.push(' ');
                header.push_str(l);
                k += 1;
                if l.contains("=>") {
                    break;
                }
            }
            let flags = quoted_with_prefix(&header, "--");
            let takes_value = header.contains("args.len()");
            let mut var = String::new();
            while k < lines.len() {
                let l = lines[k].trim();
                if is_arm_start(l) || l.starts_with("other =>") {
                    break;
                }
                if var.is_empty() {
                    // The first known variable this arm assigns or pushes to, anywhere on the line
                    // (`x = …`, `Ok(y) => x = Some(y)`, `x.push(…)`), including an assignment
                    // rustfmt has split after the `=` (`x =` at the end of the line).
                    let b = l.as_bytes();
                    let mut j = 0;
                    while j < b.len() && var.is_empty() {
                        if is_ident_char(b[j]) && (j == 0 || !is_ident_char(b[j - 1])) {
                            let ident: String = l[j..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                            let rest = &l[j + ident.len()..];
                            if known.contains(&ident)
                                && (rest.starts_with(" = ") || rest == " =" || rest.starts_with(".push("))
                            {
                                var = ident.clone();
                            }
                            j += ident.len().max(1);
                        } else {
                            j += 1;
                        }
                    }
                }
                k += 1;
            }
            // `--devnet` and `--mainnet` are read before the loop (`network_from_args`), which
            // only steps over them; like `--testnet`, they choose the network.
            if var.is_empty() && flags.iter().all(|f| f == "--devnet" || f == "--mainnet") {
                var = "use_testnet".into();
            }
            if var.is_empty() {
                die(&format!("xcr-cli: can't tell what {flags:?} sets"));
            }
            opts.push(CliOpt { flags, var, takes_value });
        } else {
            k += 1;
        }
    }

    // The command dispatch.
    let rest = &src[opts_at..];
    let m_at = rest.find("match cmd {").unwrap_or_else(|| die("xcr-cli: no dispatch"));
    let m_open = m_at + rest[m_at..].find('{').unwrap();
    let dispatch = &rest[m_open..=block_end(rest, m_open)];
    let dl: Vec<&str> = dispatch.lines().collect();
    let mut arms: Vec<(Vec<String>, String)> = Vec::new();
    for line in &dl[1..] {
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if indent == 8 && t.starts_with('"') {
            let head = t.split("=>").next().unwrap_or("");
            let names: Vec<String> = quoted_with_prefix(head, "").into_iter().collect();
            arms.push((names, format!("{t}\n")));
        } else if indent == 8 && t.starts_with("_ =>") {
            break;
        } else if let Some(last) = arms.last_mut() {
            last.1.push_str(line);
            last.1.push('\n');
        }
    }

    // Command functions can also live in the modules main.rs declares (`mod x;` → src/x.rs), and
    // the dispatch may name them by path (`x::cmd_y`).
    let mut all_src = src.clone();
    for line in src.lines() {
        if let Some(m) = line.trim().strip_prefix("mod ").and_then(|r| r.strip_suffix(';')) {
            all_src.push('\n');
            all_src.push_str(&read(&format!("crates/xcr-cli/src/{m}.rs")));
        }
    }

    let mut cmds = Vec::new();
    for (names, text) in arms {
        let (body, vars) = if let Some(i) = text.find("cmd_") {
            let fname: String = text[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            let body = fn_body(&all_src, &format!("fn {fname}(opts: &CliOpts)"))
                .or_else(|| fn_body(&all_src, &format!("fn {fname}(_opts: &CliOpts)")))
                .unwrap_or_else(|| die(&format!("xcr-cli: no {fname}")))
                .to_owned();
            let mut vars = BTreeSet::new();
            if let Some(d) = body.find("let CliOpts {") {
                let end = d + body[d..].find('}').unwrap();
                for tok in body[d + 13..end].split(',') {
                    let f = tok.trim().split(':').next().unwrap_or("").trim();
                    if !f.is_empty() && f != ".." {
                        vars.insert(f.to_owned());
                    }
                }
            }
            let mut s = 0;
            while let Some(p) = body[s..].find("opts.") {
                let f: String = body[s + p + 5..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                vars.insert(f);
                s += p + 5;
            }
            (body, vars)
        } else {
            let vars = known.iter().filter(|v| has_ident(&text, v)).cloned().collect();
            (text.clone(), vars)
        };
        let mut vars: BTreeSet<String> = vars;
        if vars.contains("node_addr") {
            vars.insert("use_testnet".into());
        }
        if vars.contains("node_list") {
            vars.insert("use_testnet".into());
        }
        for n in names {
            cmds.push(CliCmd { name: n, vars: vars.clone(), text: body.clone() });
        }
    }
    Cli { opts, defaults, cmds }
}

fn value_hint(flag: &str, var: &str) -> &'static str {
    match var {
        "node_addr" => "ip:port",
        "node_list" => "ip:port,…",
        "wallet_path" | "bundle_path" | "out_path" | "new_wallet_path" | "sponsor_wallet"
        | "manifest_path" => "file",
        "amount_override" => "XCR",
        "recipient" => "recipient",
        "tax_year" => "year",
        "words_phrase" => "24 words",
        "hashlock_hex" | "preimage_hex" | "pubkey_hex" | "parent_header_hex"
        | "child_header_hex" => "hex",
        "unsigned_uri" | "signed_uri" | "multisig_policy_uri" | "check_uri" | "voucher_uri"
        | "script_uri" | "limited_key_uri" | "view_key_uri" | "executor_key_uri" => "code",
        _ if flag.ends_with("-id") => "id",
        _ if flag.ends_with("-secs") => "seconds",
        _ if flag.ends_with("-days") => "days",
        "chips" | "threshold" | "total_shares" | "split_ways" | "sub_id" | "bench_txs"
        | "bench_streams" | "asset_supply" | "price_bits" | "fee_token_units" | "min_out_units"
        | "lane_id" | "param_value" | "fiat_cents" | "inactivity_epochs" | "grace_epochs"
        | "deeds_recipient_index" | "protocol_version_arg" | "required_by_epoch_arg" => "number",
        "target_arg" => "platform",
        _ => "text",
    }
}

fn cli_flags_for(cli: &Cli, cmd: &CliCmd) -> Vec<(String, String)> {
    let hints: &[&str] = CLI_FLAG_HINTS.iter().find(|(c, _)| *c == cmd.name).map(|(_, h)| *h).unwrap_or(&[]);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut done: BTreeSet<&str> = BTreeSet::new();
    for o in &cli.opts {
        if !cmd.vars.contains(&o.var) || !done.insert(o.var.as_str()) {
            continue;
        }
        // Every flag that sets this value, across all option arms.
        let all: Vec<(&String, bool)> = cli
            .opts
            .iter()
            .filter(|x| x.var == o.var)
            .flat_map(|x| x.flags.iter().map(move |f| (f, x.takes_value)))
            .collect();
        let chosen: Vec<(&String, bool)> = if all.len() == 1 || o.var == "dex_sell" {
            all.clone()
        } else {
            let hinted: Vec<_> = all.iter().copied().filter(|(f, _)| hints.contains(&f.as_str())).collect();
            let mentioned: Vec<_> = all.iter().copied().filter(|(f, _)| cmd.text.contains(&format!("{f} ")) || cmd.text.contains(&format!("{f}`"))).collect();
            if !hinted.is_empty() {
                hinted
            } else if !mentioned.is_empty() {
                mentioned
            } else {
                vec![all[0]]
            }
        };
        for (f, takes) in chosen {
            if CLI_FLAG_SKIP.iter().any(|(c, s)| *c == cmd.name && s.contains(&f.as_str())) {
                continue;
            }
            let v = if takes { value_hint(f, &o.var).to_owned() } else { String::new() };
            if !out.iter().any(|(x, _)| x == f) {
                out.push((f.clone(), v));
            }
        }
    }
    out
}

fn gen_cli(cli: &Cli, search: &mut Vec<SearchEntry>) -> (String, String) {
    let names: BTreeSet<&str> = cli.cmds.iter().map(|c| c.name.as_str()).collect();
    let documented: BTreeSet<&str> = CLI_DOCS.iter().map(|d| d.0).collect();
    let missing: Vec<_> = names.difference(&documented).collect();
    let extra: Vec<_> = documented.difference(&names).collect();
    if !missing.is_empty() || !extra.is_empty() {
        die(&format!("CLI_DOCS out of date: undocumented {missing:?}, no longer in xcr-cli {extra:?}"));
    }
    for (c, hs) in CLI_FLAG_HINTS {
        let cmd = cli.cmds.iter().find(|x| x.name == *c).unwrap_or_else(|| die(&format!("flag hint for unknown command {c}")));
        for h in *hs {
            let ok = cli.opts.iter().any(|o| o.flags.iter().any(|f| f == h) && cmd.vars.contains(&o.var));
            if !ok {
                die(&format!("flag hint {h} doesn't apply to {c}"));
            }
        }
    }

    let mut html = String::new();
    let _ = writeln!(html, "<p class=\"ref-count\">{} commands, {} options. Generated from <code>crates/xcr-cli/src/main.rs</code>.</p>", cli.cmds.len(), cli.opts.iter().map(|o| o.flags.len()).sum::<usize>());
    for (gid, gtitle, gdesc) in CLI_GROUPS {
        let _ = writeln!(html, "<h2 id=\"{gid}\">{}</h2>\n<p>{}</p>", esc(gtitle), esc(gdesc));
        search.push(SearchEntry::new(gtitle, &format!("cli/#{gid}"), "CLI reference", gdesc));
        for (name, group, desc, practice) in CLI_DOCS {
            if group != gid {
                continue;
            }
            let cmd = cli.cmds.iter().find(|c| c.name == *name).unwrap();
            let flags = cli_flags_for(cli, cmd);
            let needs_node = cmd.vars.contains("node_addr") || cmd.vars.contains("node_list");
            let _ = writeln!(html, "<article class=\"ref-item\" id=\"cmd-{name}\">");
            let _ = write!(html, "<h3><code>{name}</code></h3>");
            html.push_str("<p class=\"ref-meta\">");
            if needs_node {
                html.push_str("<span class=\"chip\">Talks to a node</span>");
            } else {
                html.push_str("<span class=\"chip\">Works offline</span>");
            }
            if *practice {
                html.push_str(" <span class=\"chip warning\">Practice network only</span>");
            }
            html.push_str("</p>\n");
            let _ = writeln!(html, "<p>{desc}</p>");
            if !flags.is_empty() {
                html.push_str("<p class=\"ref-opts\"><span class=\"label\">Options</span> ");
                let parts: Vec<String> = flags
                    .iter()
                    .map(|(f, v)| if v.is_empty() { format!("<code>{f}</code>") } else { format!("<code>{f} &lt;{v}&gt;</code>") })
                    .collect();
                html.push_str(&parts.join(" "));
                html.push_str("</p>\n");
            }
            html.push_str("</article>\n");
            search.push(SearchEntry::new(&format!("xcr-cli {name}"), &format!("cli/#cmd-{name}"), "CLI command", &strip_tags(desc)));
        }
    }

    // All options with their defaults.
    let mut t = String::new();
    t.push_str("<div class=\"table-scroll\"><table>\n<thead><tr><th scope=\"col\">Option</th><th scope=\"col\">Takes</th><th scope=\"col\">Default</th><th scope=\"col\">Used by</th></tr></thead>\n<tbody>\n");
    for o in &cli.opts {
        let users = cli.cmds.iter().filter(|c| c.vars.contains(&o.var)).count();
        let takes = if o.takes_value { value_hint(&o.flags[0], &o.var) } else { "nothing (a switch)" };
        let default = match o.var.as_str() {
            "use_testnet" => "mainnet; <code>--testnet</code> or <code>--devnet</code> picks another network, and its keys. On a public network, nodes come from the wallet's own list, saved beside it (the built-in nodes only introduce it)".to_owned(),
            "node_list" => "the <code>--node</code> address, or the practice network's seed nodes with <code>--testnet</code>".to_owned(),
            "amount_override" => "the value of <code>--chips</code>".to_owned(),
            "dex_sell" => if o.flags[0] == "--sell" { "on".to_owned() } else { "off".to_owned() },
            v => cli.defaults.get(v).map(|d| format!("<code>{}</code>", esc(d))).unwrap_or_else(|| "none".into()),
        };
        let flags: Vec<String> = o.flags.iter().map(|f| format!("<code>{f}</code>")).collect();
        let _ = writeln!(t, "<tr><td>{}</td><td>{takes}</td><td>{default}</td><td class=\"num\">{users}</td></tr>", flags.join("<br>"));
    }
    t.push_str("</tbody>\n</table></div>\n");
    (html, t)
}

// ---------------------------------------------------------------------------------------------
// Gateway JSON-RPC and HTTP, node RPC
// ---------------------------------------------------------------------------------------------

/// Arms of a `match` at the given indentation whose pattern starts with `start`.
fn match_arms(block: &str, indent: usize, start: &str) -> Vec<(String, String)> {
    let mut arms: Vec<(String, String)> = Vec::new();
    for line in block.lines() {
        let ind = line.len() - line.trim_start().len();
        let t = line.trim();
        if ind == indent && t.starts_with(start) {
            arms.push((t.split("=>").next().unwrap_or("").to_owned(), String::new()));
        } else if ind == indent && t.starts_with("_ =>") {
            break;
        }
        if let Some(a) = arms.last_mut() {
            a.1.push_str(line);
            a.1.push('\n');
        }
    }
    arms
}

/// JSON keys written by raw-string format templates in `text`.
fn json_keys(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut s = 0;
    while let Some(p) = text[s..].find("r#\"") {
        let i = s + p + 3;
        let end = i + text[i..].find("\"#").unwrap_or(0);
        let tpl = &text[i..end];
        let b = tpl.as_bytes();
        let mut j = 0;
        while j < b.len() {
            if b[j] == b'"' {
                if let Some(e) = tpl[j + 1..].find('"') {
                    let key = &tpl[j + 1..j + 1 + e];
                    let after = j + 1 + e + 1;
                    if b.get(after) == Some(&b':') && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !key.is_empty() {
                        if !out.iter().any(|k| k == key) {
                            out.push(key.to_owned());
                        }
                    }
                    j = after;
                    continue;
                }
            }
            j += 1;
        }
        s = end + 2;
    }
    out
}

fn gen_jsonrpc(search: &mut Vec<SearchEntry>) -> String {
    let src = read("crates/xcr-gateway/src/jsonrpc.rs");
    let at = src.find("match method.as_str() {").unwrap_or_else(|| die("jsonrpc: no method match"));
    let open = at + src[at..].find('{').unwrap();
    let block = &src[open..=block_end(&src, open)];
    let arms = match_arms(block, 8, "\"xcr_");
    let mut methods: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    for (head, body) in &arms {
        let mut params: Vec<String> = Vec::new();
        for f in ["extract_json_str(body, \"", "extract_json_u64(body, \""] {
            let mut s = 0;
            while let Some(p) = body[s..].find(f) {
                let i = s + p + f.len();
                let e = i + body[i..].find('"').unwrap();
                let k = body[i..e].to_owned();
                if !params.contains(&k) {
                    params.push(k);
                }
                s = e;
            }
        }
        let results = json_keys(body);
        for name in quoted_with_prefix(head, "xcr_") {
            methods.push((name, params.clone(), results.clone()));
        }
    }
    let names: BTreeSet<&str> = methods.iter().map(|m| m.0.as_str()).collect();
    let documented: BTreeSet<&str> = JSONRPC_DOCS.iter().map(|d| d.0).collect();
    if names != documented {
        die(&format!(
            "JSONRPC_DOCS out of date: undocumented {:?}, gone {:?}",
            names.difference(&documented).collect::<Vec<_>>(),
            documented.difference(&names).collect::<Vec<_>>()
        ));
    }
    let mut html = String::new();
    for (name, params, results) in &methods {
        let desc = JSONRPC_DOCS.iter().find(|d| d.0 == name).unwrap().1;
        let _ = writeln!(html, "<article class=\"ref-item\" id=\"m-{name}\">\n<h3><code>{name}</code></h3>\n<p>{desc}</p>");
        if !params.is_empty() {
            let p: Vec<String> = params.iter().map(|p| format!("<code>{p}</code>")).collect();
            let _ = writeln!(html, "<p class=\"ref-opts\"><span class=\"label\">Params</span> {}</p>", p.join(" "));
        }
        if !results.is_empty() {
            let r: Vec<String> = results.iter().map(|p| format!("<code>{p}</code>")).collect();
            let _ = writeln!(html, "<p class=\"ref-opts\"><span class=\"label\">Result</span> {}</p>", r.join(" "));
        }
        html.push_str("</article>\n");
        search.push(SearchEntry::new(name, &format!("rpc/#m-{name}"), "JSON-RPC method", &strip_tags(desc)));
    }
    html
}

fn gen_http(search: &mut Vec<SearchEntry>) -> String {
    let src = read("crates/xcr-gateway/src/live_wallet.rs");
    let at = src.find("match (method, path) {").unwrap_or_else(|| die("live_wallet: no route match"));
    let open = at + src[at..].find('{').unwrap();
    let block = &src[open..=block_end(&src, open)];
    let arms = match_arms(block, 12, "(\"");
    let mut routes: Vec<(String, String, Vec<String>)> = Vec::new();
    for (head, body) in &arms {
        let q = quoted_with_prefix(head, "");
        if q.len() < 2 {
            continue;
        }
        let mut params = Vec::new();
        let f = "query_param(query, \"";
        let mut s = 0;
        while let Some(p) = body[s..].find(f) {
            let i = s + p + f.len();
            let e = i + body[i..].find('"').unwrap();
            let k = body[i..e].to_owned();
            if !params.contains(&k) {
                params.push(k);
            }
            s = e;
        }
        routes.push((q[0].clone(), q[1].clone(), params));
    }
    for (m, p, _) in HTTP_DOCS {
        if !routes.iter().any(|r| r.0 == *m && r.1 == *p) {
            die(&format!("HTTP_DOCS: {m} {p} is no longer served by the gateway"));
        }
    }
    let mut html = String::new();
    html.push_str("<div class=\"table-scroll\"><table>\n<thead><tr><th scope=\"col\">Endpoint</th><th scope=\"col\">Query</th><th scope=\"col\">What it's for</th></tr></thead>\n<tbody>\n");
    for (m, p, desc) in HTTP_DOCS {
        let r = routes.iter().find(|r| r.0 == *m && r.1 == *p).unwrap();
        let q: Vec<String> = r.2.iter().map(|x| format!("<code>{x}</code>")).collect();
        let id = format!("http-{}", slug(&format!("{m} {p}")));
        let _ = writeln!(html, "<tr id=\"{id}\"><td><code>{m}&nbsp;{p}</code></td><td>{}</td><td>{desc}</td></tr>", if q.is_empty() { "–".into() } else { q.join(" ") });
        search.push(SearchEntry::new(&format!("{m} {p}"), &format!("rpc/#{id}"), "Gateway endpoint", &strip_tags(desc)));
    }
    html.push_str("</tbody>\n</table></div>\n");
    let others: Vec<String> = routes
        .iter()
        .filter(|r| !HTTP_DOCS.iter().any(|d| d.0 == r.0 && d.1 == r.1) && r.0 != "OPTIONS")
        .map(|r| format!("<code>{}&nbsp;{}</code>", r.0, r.1))
        .collect();
    let _ = writeln!(
        html,
        "<p>The gateway also serves its own wallet page at <code>GET /</code> and these endpoints for it. They aren't an integration API and may change: {}.</p>",
        others.into_iter().filter(|x| x != "<code>GET&nbsp;/</code>").collect::<Vec<_>>().join(", ")
    );
    html
}

struct Variant {
    name: String,
    doc: String,
    fields: Vec<(String, String)>,
    opcode: Option<u32>,
}

fn parse_enum(src: &str, name: &str) -> Vec<Variant> {
    let at = src.find(&format!("pub enum {name} {{")).unwrap_or_else(|| die(&format!("no enum {name}")));
    let open = at + src[at..].find('{').unwrap();
    let body = &src[open + 1..block_end(src, open)];
    let mut out: Vec<Variant> = Vec::new();
    let mut doc: Vec<String> = Vec::new();
    let mut in_fields = false;
    let mut fdoc_skip = false;
    let mut pending = String::new();
    for line in body.lines() {
        let ind = line.len() - line.trim_start().len();
        let t = line.trim();
        if ind == 4 {
            if let Some(d) = t.strip_prefix("///") {
                doc.push(d.trim().to_owned());
                continue;
            }
            if t.starts_with("#[") {
                continue;
            }
            if t.starts_with('}') {
                in_fields = false;
                continue;
            }
            if t.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                let vname: String = t.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                let mut fields = Vec::new();
                if t.contains('(') && !t.contains('{') {
                    let inner = t[t.find('(').unwrap() + 1..t.rfind(')').unwrap_or(t.len())].trim();
                    fields.push((String::from("0"), inner.to_owned()));
                }
                out.push(Variant { name: vname, doc: first_paragraph(&doc), fields, opcode: None });
                doc.clear();
                in_fields = t.ends_with('{');
                continue;
            }
        } else if in_fields && ind >= 8 {
            if t.starts_with("///") || t.starts_with("#[") {
                fdoc_skip = true;
                continue;
            }
            let _ = fdoc_skip;
            pending.push_str(t);
            if t.ends_with(',') {
                let p = pending.trim_end_matches(',').to_owned();
                if let Some((n, ty)) = p.split_once(':') {
                    out.last_mut().unwrap().fields.push((n.trim().to_owned(), ty.trim().to_owned()));
                }
                pending.clear();
            }
        }
    }
    // Opcodes from `encode_into`.
    let impl_at = src.find(&format!("impl {name} {{")).unwrap_or_else(|| die(&format!("no impl {name}")));
    let enc = fn_body(&src[impl_at..], "pub fn encode_into(").unwrap_or_else(|| die("no encode_into"));
    for v in out.iter_mut() {
        let key = format!("Self::{}", v.name);
        let mut s = 0;
        while let Some(p) = enc[s..].find(&key) {
            let i = s + p + key.len();
            let next = enc.as_bytes()[i];
            if next == b' ' || next == b'{' || next == b'(' || next == b'=' || next == b'\n' || next == b',' {
                if let Some(pp) = enc[i..].find("out.push(") {
                    let j = i + pp + 9;
                    let num: String = enc[j..].chars().take_while(|c| c.is_ascii_digit()).collect();
                    if !num.is_empty() {
                        v.opcode = num.parse().ok();
                    }
                }
                break;
            }
            s = i;
        }
    }
    out
}

fn gen_node_rpc(search: &mut Vec<SearchEntry>) -> (String, String) {
    let src = read("crates/xcr-net/src/rpc.rs");
    let mut tables = Vec::new();
    for (name, label) in [("NodeRpcRequest", "request"), ("NodeRpcResponse", "response")] {
        let vs = parse_enum(&src, name);
        let mut html = String::new();
        let _ = writeln!(html, "<p class=\"ref-count\">{} {label} types in <code>xcr_net::{name}</code>.</p>", vs.len());
        html.push_str("<div class=\"table-scroll\"><table class=\"ref-table\">\n<thead><tr><th scope=\"col\">Tag</th><th scope=\"col\">Message</th><th scope=\"col\">Fields</th></tr></thead>\n<tbody>\n");
        for v in &vs {
            let fields: Vec<String> = v
                .fields
                .iter()
                .map(|(n, t)| if n == "0" { format!("<code>{}</code>", esc(t)) } else { format!("<code>{}: {}</code>", esc(n), esc(t)) })
                .collect();
            let id = format!("{}-{}", if label == "request" { "req" } else { "resp" }, v.name);
            let doc = if v.doc.is_empty() { String::new() } else { format!("<br><span class=\"muted\">{}</span>", md_inline(&v.doc)) };
            let _ = writeln!(
                html,
                "<tr id=\"{id}\"><td class=\"num\">{}</td><td><code>{}</code>{doc}</td><td>{}</td></tr>",
                v.opcode.map(|o| o.to_string()).unwrap_or_else(|| "–".into()),
                v.name,
                if fields.is_empty() { "–".to_owned() } else { fields.join(" ") }
            );
            search.push(SearchEntry::new(&v.name, &format!("rpc/#{id}"), &format!("Node RPC {label}"), &v.doc));
        }
        html.push_str("</tbody>\n</table></div>\n");
        tables.push(html);
    }
    let resp = tables.pop().unwrap();
    (tables.pop().unwrap(), resp)
}

// ---------------------------------------------------------------------------------------------
// SDK
// ---------------------------------------------------------------------------------------------

struct SdkItem {
    kind: &'static str,
    name: String,
    sig: String,
    doc: String,
    /// Public fields or variants (structs and enums), methods (impl blocks).
    members: Vec<(String, String)>,
}

struct SdkModule {
    name: String,
    summary: String,
    items: Vec<SdkItem>,
    reexported: BTreeSet<String>,
}

fn normalise_sig(s: &str) -> String {
    let mut out = String::new();
    let mut last_space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.push(c);
            last_space = false;
        }
    }
    out.replace("( ", "(").replace(", )", ")").replace(" )", ")").replace("< ", "<").replace(", >", ">").trim().to_owned()
}

fn item_kind(t: &str) -> Option<&'static str> {
    for (p, k) in [
        ("pub fn ", "fn"),
        ("pub const fn ", "fn"),
        ("pub struct ", "struct"),
        ("pub enum ", "enum"),
        ("pub const ", "const"),
        ("pub static ", "const"),
        ("pub trait ", "trait"),
        ("pub type ", "type"),
    ] {
        if t.starts_with(p) {
            return Some(k);
        }
    }
    None
}

fn item_name(t: &str) -> String {
    let after = ["fn ", "struct ", "enum ", "const ", "static ", "trait ", "type "]
        .iter()
        .filter_map(|k| t.find(k).map(|i| &t[i + k.len()..]))
        .next()
        .unwrap_or("");
    after.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect()
}

/// Signature from `lines[k]` up to the opening `{` or the `;`.
fn take_sig(lines: &[&str], k: &mut usize) -> String {
    let mut sig = String::new();
    while *k < lines.len() {
        let l = lines[*k];
        sig.push_str(l.trim());
        sig.push(' ');
        let t = l.trim_end();
        if t.ends_with('{') || t.ends_with(';') || t.ends_with('}') {
            break;
        }
        *k += 1;
    }
    let s = sig.trim();
    let s = if let Some(i) = s.find(" = ") {
        if s.starts_with("pub const") || s.starts_with("pub static") { &s[..i] } else { s }
    } else {
        s
    };
    normalise_sig(s.trim_end_matches('{').trim_end_matches(';').trim_end_matches('}').trim())
}

fn parse_sdk() -> Vec<SdkModule> {
    let lib = read("crates/xcr-sdk/src/lib.rs");
    let mut reexports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut s = 0;
    while let Some(p) = lib[s..].find("pub use ") {
        let i = s + p + 8;
        let end = i + lib[i..].find(';').unwrap();
        let stmt = &lib[i..end];
        if let Some((m, rest)) = stmt.split_once("::") {
            let names = rest.trim().trim_start_matches('{').trim_end_matches('}');
            for n in names.split(',') {
                let n = n.trim();
                if !n.is_empty() {
                    reexports.entry(m.trim().to_owned()).or_default().insert(n.to_owned());
                }
            }
        }
        s = end;
    }

    let mut files: Vec<PathBuf> = fs::read_dir("crates/xcr-sdk/src")
        .unwrap_or_else(|e| die(&format!("xcr-sdk: {e}")))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .collect();
    files.sort();
    let mut mods = Vec::new();
    for f in files {
        let name = f.file_stem().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&f).unwrap();
        let text = text.split("#[cfg(test)]").next().unwrap_or("");
        let lines: Vec<&str> = text.lines().collect();
        let mut items: Vec<SdkItem> = Vec::new();
        let mut doc: Vec<String> = Vec::new();
        let mut module_doc: Vec<String> = Vec::new();
        let mut impl_target: Option<String> = None;
        let mut k = 0;
        while k < lines.len() {
            let line = lines[k];
            let ind = line.len() - line.trim_start().len();
            let t = line.trim();
            if let Some(d) = t.strip_prefix("//!") {
                module_doc.push(d.trim().to_owned());
                k += 1;
                continue;
            }
            if let Some(d) = t.strip_prefix("///") {
                doc.push(d.trim().to_owned());
                k += 1;
                continue;
            }
            if t.starts_with("#[") {
                k += 1;
                continue;
            }
            if ind == 0 && t.starts_with("impl") && t.ends_with('{') {
                let head = t.trim_end_matches('{').trim();
                let target = head.rsplit(" for ").next().unwrap_or(head);
                let target = target.trim_start_matches("impl").trim();
                let target = if target.starts_with('<') {
                    let mut depth = 0;
                    let mut cut = 0;
                    for (i, c) in target.char_indices() {
                        if c == '<' {
                            depth += 1;
                        } else if c == '>' {
                            depth -= 1;
                            if depth == 0 {
                                cut = i + 1;
                                break;
                            }
                        }
                    }
                    target[cut..].trim()
                } else {
                    target
                };
                let tn: String = target.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                impl_target = if head.contains(" for ") { None } else { Some(tn) };
                if head.contains(" for ") {
                    // Skip trait impls entirely.
                    // Byte offset of this line (files may have CRLF endings).
                    let open = text.split_inclusive('\n').take(k).map(str::len).sum::<usize>() + line.rfind('{').unwrap();
                    let close = block_end(text, open);
                    let closing_line = text[..close].lines().count();
                    k = closing_line;
                    impl_target = None;
                    doc.clear();
                    continue;
                }
                doc.clear();
                k += 1;
                continue;
            }
            if ind == 0 && t == "}" {
                impl_target = None;
                doc.clear();
                k += 1;
                continue;
            }
            if let Some(kind) = item_kind(t) {
                if ind == 0 {
                    let name_i = item_name(t);
                    let sig = take_sig(&lines, &mut k);
                    let mut members = Vec::new();
                    if (kind == "struct" || kind == "enum") && lines[k].trim_end().ends_with('{') {
                        // fields / variants until the closing `}` at column 0
                        let mut j = k + 1;
                        let mut mdoc: Vec<String> = Vec::new();
                        while j < lines.len() && lines[j].trim_end() != "}" {
                            let l = lines[j];
                            let li = l.len() - l.trim_start().len();
                            let lt = l.trim();
                            if li == 4 {
                                if let Some(d) = lt.strip_prefix("///") {
                                    mdoc.push(d.trim().to_owned());
                                } else if lt.starts_with("#[") {
                                } else if kind == "struct" && lt.starts_with("pub ") {
                                    members.push((normalise_sig(lt.trim_end_matches(',')), first_paragraph(&mdoc)));
                                    mdoc.clear();
                                } else if kind == "enum" && lt.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                                    let v: String = lt.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                                    members.push((v, first_paragraph(&mdoc)));
                                    mdoc.clear();
                                } else {
                                    mdoc.clear();
                                }
                            }
                            j += 1;
                        }
                        k = j;
                    }
                    items.push(SdkItem { kind, name: name_i, sig, doc: first_paragraph(&doc), members });
                } else if ind == 4 && kind != "struct" && kind != "enum" {
                    if let Some(target) = impl_target.clone() {
                        let sig = take_sig(&lines, &mut k);
                        let d = first_paragraph(&doc);
                        if let Some(owner) = items.iter_mut().rev().find(|i| i.name == target) {
                            owner.members.push((format!("{sig}"), d));
                        } else {
                            items.push(SdkItem {
                                kind: "impl",
                                name: target.clone(),
                                sig: format!("impl {target}"),
                                doc: String::new(),
                                members: vec![(sig, d)],
                            });
                        }
                    }
                }
                doc.clear();
                k += 1;
                continue;
            }
            if !t.is_empty() {
                doc.clear();
            }
            k += 1;
        }
        if name == "lib" {
            continue;
        }
        let summary = SDK_MODULES.iter().find(|m| m.0 == name).map(|m| m.1.to_owned()).unwrap_or_else(|| {
            eprintln!("dev-site: warning: no summary for xcr_sdk::{name}; using its doc comment");
            md_inline(&first_paragraph(&module_doc))
        });
        let reexported = reexports.get(&name).cloned().unwrap_or_default();
        mods.push(SdkModule { name, summary, items, reexported });
    }
    for (m, _) in SDK_MODULES {
        if !mods.iter().any(|x| x.name == *m) {
            die(&format!("SDK_MODULES: xcr_sdk::{m} no longer exists"));
        }
    }
    mods
}

fn gen_sdk_index(mods: &[SdkModule], search: &mut Vec<SearchEntry>) -> String {
    let mut html = String::new();
    html.push_str("<div class=\"table-scroll\"><table>\n<thead><tr><th scope=\"col\">Module</th><th scope=\"col\">What's in it</th><th scope=\"col\">Items</th></tr></thead>\n<tbody>\n");
    for m in mods {
        let n = m.items.len();
        let _ = writeln!(html, "<tr><td><a href=\"{0}/\"><code>{0}</code></a></td><td>{1}</td><td class=\"num\">{n}</td></tr>", m.name, m.summary);
        search.push(SearchEntry::new(&format!("xcr_sdk::{}", m.name), &format!("sdk/{}/", m.name), "SDK module", &strip_tags(&m.summary)));
    }
    html.push_str("</tbody>\n</table></div>\n");
    html
}

fn gen_sdk_module(m: &SdkModule, search: &mut Vec<SearchEntry>) -> String {
    let mut html = String::new();
    let groups: [(&str, &[&str]); 4] = [
        ("Types", &["struct", "enum", "trait", "type", "impl"]),
        ("Functions", &["fn"]),
        ("Constants", &["const"]),
        ("", &[]),
    ];
    for (title, kinds) in groups.iter().filter(|g| !g.0.is_empty()) {
        let items: Vec<&SdkItem> = m.items.iter().filter(|i| kinds.contains(&i.kind)).collect();
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(html, "<h2 id=\"{}\">{title}</h2>", slug(title));
        for it in items {
            let path = if m.reexported.contains(&it.name) {
                format!("xcr_sdk::{}", it.name)
            } else {
                format!("xcr_sdk::{}::{}", m.name, it.name)
            };
            let _ = writeln!(html, "<article class=\"ref-item\" id=\"{}\">", esc(&it.name));
            let _ = writeln!(html, "<h3><code>{}</code> <span class=\"chip\">{}</span></h3>", esc(&path), it.kind);
            let _ = writeln!(html, "<pre class=\"sig\"><code>{}</code></pre>", esc(&it.sig));
            if !it.doc.is_empty() {
                let _ = writeln!(html, "<p>{}</p>", md_inline(&it.doc));
            }
            if !it.members.is_empty() {
                let label = match it.kind {
                    "struct" => "Public fields and methods",
                    "enum" => "Variants and methods",
                    _ => "Methods",
                };
                let _ = writeln!(html, "<details class=\"members\"><summary>{label} ({})</summary><ul>", it.members.len());
                for (sig, d) in &it.members {
                    let _ = write!(html, "<li><code>{}</code>", esc(sig));
                    if !d.is_empty() {
                        let _ = write!(html, "<br><span class=\"muted\">{}</span>", md_inline(d));
                    }
                    html.push_str("</li>\n");
                }
                html.push_str("</ul></details>\n");
            }
            html.push_str("</article>\n");
            search.push(SearchEntry::new(&path, &format!("sdk/{}/#{}", m.name, it.name), "SDK item", &strip_tags(&md_inline(&it.doc))));
        }
    }
    html
}

// ---------------------------------------------------------------------------------------------
// Shell: head, header, sidebar, footer
// ---------------------------------------------------------------------------------------------

/// Fills every `<svg data-icon="name">…</svg>` in a page with that Phosphor icon (idempotent).
fn expand_icons(page: &str) -> String {
    let mut out = String::with_capacity(page.len());
    let mut rest = page;
    while let Some(i) = rest.find("<svg data-icon=\"") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 16..];
        let q = after.find('"').unwrap_or_else(|| die("bad data-icon"));
        let name = &after[..q];
        let end = after.find("</svg>").unwrap_or_else(|| die("unclosed data-icon svg")) + 6;
        let path = ICONS.iter().find(|x| x.0 == name).unwrap_or_else(|| die(&format!("no icon {name}"))).1;
        // Keep the author's own attributes (position and size inside a diagram, a class), and
        // drop the ones this writes, so running it again changes nothing.
        let open_end = after.find('>').unwrap_or_else(|| die("bad data-icon svg"));
        let mut extra = after[q + 1..open_end].trim_end_matches('/').to_owned();
        for generated in [" viewBox=\"0 0 256 256\"", " fill=\"currentColor\"", " aria-hidden=\"true\"", " focusable=\"false\""] {
            extra = extra.replace(generated, "");
        }
        let _ = write!(out, "<svg data-icon=\"{name}\"{} viewBox=\"0 0 256 256\" fill=\"currentColor\" aria-hidden=\"true\" focusable=\"false\">{path}</svg>", extra.trim_end());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn icon(name: &str) -> String {
    let path = ICONS.iter().find(|i| i.0 == name).unwrap_or_else(|| die(&format!("no icon {name}"))).1;
    format!("<svg viewBox=\"0 0 256 256\" fill=\"currentColor\" aria-hidden=\"true\" focusable=\"false\">{path}</svg>")
}

/// `prefix` leads from the page's directory to the site root ("" or "../" or "../../").
fn gen_head(prefix: &str, title: &str, description: &str) -> String {
    let full = if title == PAGES[0].title { format!("{title} · {SITE_NAME}") } else { format!("{title} · {SITE_NAME}") };
    format!(
        r#"<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<title>{}</title>
<meta name="description" content="{}">
<link rel="icon" href="{prefix}../shared/logo.svg" type="image/svg+xml">
<link rel="stylesheet" href="{prefix}../shared/credits.css">
<link rel="stylesheet" href="{prefix}assets/dev.css">
<script src="{prefix}../shared/theme.js"></script>
<script src="{prefix}assets/dev.js" defer></script>
"#,
        esc(&full),
        esc(description)
    )
}

fn gen_header(prefix: &str, current: &str) -> String {
    let mut nav = String::new();
    let mut mnav = String::new();
    for p in PAGES.iter().skip(1) {
        let cur = if p.dir == current { " aria-current=\"page\"" } else { "" };
        let _ = write!(mnav, "<a href=\"{prefix}{}/\"{cur}>{}</a>", p.dir, p.title);
        if p.nav.is_empty() {
            continue;
        }
        // "Reference" stands for the SDK, RPC and CLI pages together.
        let in_reference = p.dir == "sdk" && matches!(current, "rpc" | "cli");
        let cur = if in_reference { " aria-current=\"true\"" } else { cur };
        let _ = write!(nav, "<a href=\"{prefix}{}/\"{cur}>{}</a>", p.dir, p.nav);
    }
    let home = if prefix.is_empty() { "./".to_owned() } else { prefix.to_owned() };
    format!(
        r##"<a class="skip-link" href="#main">Skip to content</a>
<nav class="site-switcher" aria-label="Credits sites">
  <div class="container">
    <a href="https://xcr-credits.com/">Product</a>
    <a href="https://xcr-credits.org/">Project</a>
    <a href="https://xcr-credits.dev/" aria-current="true">Developers</a>
    <a href="https://xcr-credits.net/">Network</a>
  </div>
</nav>
<header class="site-header">
  <div class="container">
    <a class="brand" href="{home}">
      <img src="{prefix}../shared/logo.svg" alt="" width="28" height="28">
      <span>Credits</span><span class="site-name">Developers</span>
    </a>
    <nav class="site-nav" aria-label="Main">{nav}</nav>
    <div class="header-actions">
      <button class="icon-btn" type="button" data-theme-toggle aria-label="Dark theme" title="Switch light or dark theme">{}</button>
      <details class="mobile-nav">
        <summary class="icon-btn" aria-label="Menu" title="Menu">{}</summary>
        <nav class="mobile-nav-panel" aria-label="Main">{mnav}</nav>
      </details>
      <a class="btn btn-primary btn-sm" href="{home}#hello">Start building</a>
    </div>
  </div>
</header>
"##,
        icon("circle-half"),
        icon("list")
    )
}

fn gen_sidebar(prefix: &str, current: &str, toc: &[(String, String)]) -> String {
    let mut h = String::new();
    let _ = write!(
        h,
        r#"<aside class="docs-nav" aria-label="Developer docs">
  <div class="docs-search" data-search hidden>
    <label for="docs-search-input" class="visually-hidden">Search the docs</label>
    <div class="search">{}<input id="docs-search-input" type="search" placeholder="Search the docs" autocomplete="off" spellcheck="false" aria-describedby="docs-search-status" aria-controls="docs-search-results"></div>
    <p id="docs-search-status" class="search-status" role="status" aria-live="polite"></p>
    <ul id="docs-search-results" class="search-results"></ul>
  </div>
  <details class="docs-menu" open>
    <summary>Contents</summary>
"#,
        icon("magnifying-glass")
    );
    for g in SIDEBAR_GROUPS {
        let _ = writeln!(h, "    <h4>{g}</h4>");
        for p in PAGES.iter().filter(|p| p.group == *g) {
            if p.dir == current {
                let _ = writeln!(h, "    <a href=\"{prefix}{}/\" aria-current=\"page\">{}</a>", p.dir, p.title);
                if !toc.is_empty() {
                    h.push_str("    <ul class=\"toc\">\n");
                    for (id, text) in toc {
                        let _ = writeln!(h, "      <li><a href=\"#{id}\">{text}</a></li>");
                    }
                    h.push_str("    </ul>\n");
                }
            } else {
                let _ = writeln!(h, "    <a href=\"{prefix}{}/\">{}</a>", p.dir, p.title);
            }
        }
    }
    let _ = writeln!(h, "    <h4>Elsewhere</h4>\n    <a href=\"https://xcr-credits.net/\">Network status</a>\n    <a href=\"https://github.com/xcr-org/xcr-credits\">Source code</a>");
    h.push_str("  </details>\n</aside>\n");
    h
}

fn gen_footer() -> String {
    r#"<footer class="site-footer">
  <div class="container">
    <div class="footer-grid">
      <div>
        <a class="brand" href="https://xcr-credits.com/"><img src="LOGO" alt="" width="28" height="28"><span>Credits</span></a>
        <p class="muted footer-blurb">Private, instant digital cash. Mainnet launches 1 January 2027.</p>
      </div>
      <div>
        <h4>Credits sites</h4>
        <ul>
          <li><a href="https://xcr-credits.com/">Product</a></li>
          <li><a href="https://xcr-credits.org/">Project</a></li>
          <li><a href="https://xcr-credits.dev/">Developers</a></li>
          <li><a href="https://xcr-credits.net/">Network</a></li>
        </ul>
      </div>
      <div>
        <h4>Trust</h4>
        <ul>
          <li><a href="https://xcr-credits.org/security/">Security</a></li>
          <li><a href="https://xcr-credits.org/licence/">Licence</a></li>
          <li><a href="https://xcr-credits.org/brand/">Brand</a></li>
        </ul>
      </div>
      <div>
        <h4>Help</h4>
        <ul>
          <li><a href="https://xcr-credits.com/help/">Help centre</a></li>
          <li><a href="https://github.com/xcr-org/xcr-credits">Source code</a></li>
        </ul>
      </div>
    </div>
    <p class="legal">© 2026 Credits contributors. Software under AGPL-3.0-or-later. No trackers, no cookies.</p>
  </div>
</footer>
"#
    .to_owned()
}

// ---------------------------------------------------------------------------------------------
// Marker replacement, pages, search index
// ---------------------------------------------------------------------------------------------

struct SearchEntry {
    title: String,
    url: String,
    kind: String,
    text: String,
}

impl SearchEntry {
    fn new(title: &str, url: &str, kind: &str, text: &str) -> Self {
        let mut text = text.trim().to_owned();
        if text.chars().count() > 140 {
            text = text.chars().take(137).collect::<String>() + "…";
        }
        Self { title: title.to_owned(), url: url.to_owned(), kind: kind.to_owned(), text }
    }
}

fn replace_block(page: &str, name: &str, content: &str) -> String {
    let open = format!("<!-- gen:{name} -->");
    let close = format!("<!-- /gen:{name} -->");
    let Some(a) = page.find(&open) else { return page.to_owned() };
    let b = page[a..].find(&close).map(|x| a + x).unwrap_or_else(|| die(&format!("unclosed gen:{name}")));
    format!("{}{open}\n{content}{close}{}", &page[..a], &page[b + close.len()..])
}

fn block_names(page: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut s = 0;
    while let Some(p) = page[s..].find("<!-- gen:") {
        let i = s + p + 9;
        let e = i + page[i..].find(" -->").unwrap();
        out.push(page[i..e].to_owned());
        s = e;
    }
    out
}

/// (id, text) of every `<h2 id=…>` in the page's main content.
fn headings(page: &str, tag: &str) -> Vec<(String, String)> {
    let main = page.find("<main").map(|i| &page[i..]).unwrap_or(page);
    let mut out = Vec::new();
    let pat = format!("<{tag} id=\"");
    let mut s = 0;
    while let Some(p) = main[s..].find(&pat) {
        let i = s + p + pat.len();
        let e = i + main[i..].find('"').unwrap();
        let id = main[i..e].to_owned();
        let gt = e + main[e..].find('>').unwrap() + 1;
        let close = gt + main[gt..].find(&format!("</{tag}>")).unwrap();
        out.push((id, strip_tags(&main[gt..close]).trim().to_owned()));
        s = close;
    }
    out
}

/// The text of the first `<p>` after `from` (for search snippets).
fn paragraph_after(page: &str, from: usize) -> String {
    page[from..]
        .find("<p>")
        .and_then(|i| {
            let a = from + i + 3;
            page[a..].find("</p>").map(|e| strip_tags(&page[a..a + e]))
        })
        .unwrap_or_default()
}

fn build(check_only: bool) {
    if !Path::new("crates/xcr-cli/src/main.rs").exists() {
        die("run this from the repository root");
    }
    let mut search: Vec<SearchEntry> = Vec::new();
    let cli = parse_cli();
    let (cli_cmds, cli_opts) = gen_cli(&cli, &mut search);
    let jsonrpc = gen_jsonrpc(&mut search);
    let http = gen_http(&mut search);
    let (node_req, node_resp) = gen_node_rpc(&mut search);
    let sdk = parse_sdk();
    let sdk_index = gen_sdk_index(&sdk, &mut search);

    let mut changed: Vec<String> = Vec::new();
    fn write_file(changed: &mut Vec<String>, check_only: bool, path: &Path, content: &str) {
        // Compare without line endings, so a CRLF checkout isn't "out of date".
        let old = fs::read_to_string(path).unwrap_or_default().replace("\r\n", "\n");
        if old != content.replace("\r\n", "\n") {
            changed.push(path.display().to_string());
            if !check_only {
                if let Some(d) = path.parent() {
                    fs::create_dir_all(d).unwrap();
                }
                fs::write(path, content).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
            }
        }
    }

    // Hand-written pages.
    for p in PAGES {
        let path = if p.dir.is_empty() { PathBuf::from(format!("{SITE}/index.html")) } else { PathBuf::from(format!("{SITE}/{}/index.html", p.dir)) };
        let prefix = if p.dir.is_empty() { "" } else { "../" };
        let mut page = fs::read_to_string(&path)
            .unwrap_or_else(|e| die(&format!("{}: {e}", path.display())))
            .replace("\r\n", "\n");
        for name in block_names(&page) {
            let content = match name.as_str() {
                "head" => gen_head(prefix, p.title, p.description),
                "header" => gen_header(prefix, p.dir),
                "footer" => gen_footer().replace("LOGO", &format!("{prefix}../shared/logo.svg")),
                "sidebar" => continue,
                "cli-commands" => cli_cmds.clone(),
                "cli-options" => cli_opts.clone(),
                "rpc-jsonrpc" => jsonrpc.clone(),
                "rpc-http" => http.clone(),
                "rpc-node-requests" => node_req.clone(),
                "rpc-node-responses" => node_resp.clone(),
                "sdk-modules" => sdk_index.clone(),
                other => die(&format!("{}: unknown block gen:{other}", path.display())),
            };
            page = replace_block(&page, &name, &content);
        }
        page = expand_icons(&page);
        // The sidebar's contents list comes from the page's own headings, so it runs last.
        let toc = headings(&page, "h2");
        if page.contains("<!-- gen:sidebar -->") {
            page = replace_block(&page, "sidebar", &gen_sidebar(prefix, p.dir, &toc));
        }
        // Search: the page and its sections.
        let url = if p.dir.is_empty() { String::new() } else { format!("{}/", p.dir) };
        search.push(SearchEntry::new(p.title, &url, "Page", p.description));
        if !matches!(p.dir, "cli") {
            for tag in ["h2", "h3"] {
                for (id, text) in headings(&page, tag) {
                    let at = page.find(&format!("id=\"{id}\"")).unwrap_or(0);
                    if id.starts_with("cmd-") || id.starts_with("m-") {
                        continue;
                    }
                    search.push(SearchEntry::new(&text, &format!("{url}#{id}"), p.title, &paragraph_after(&page, at)));
                }
            }
        }
        write_file(&mut changed, check_only, &path, &page);
    }

    // SDK module pages.
    let template = read(&format!("{SITE}/sdk/index.html"));
    let shell_end = template.find("<main").unwrap_or_else(|| die("sdk page has no <main>"));
    let _ = shell_end;
    for m in &sdk {
        let body = gen_sdk_module(m, &mut search);
        let mut page = String::new();
        let title = format!("xcr_sdk::{}", m.name);
        let prefix = "../../";
        let _ = write!(
            page,
            "<!doctype html>\n<html lang=\"en\">\n<head>\n<!-- gen:head -->\n{}<!-- /gen:head -->\n</head>\n<body data-root=\"{prefix}\">\n<!-- gen:header -->\n{}<!-- /gen:header -->\n<div class=\"container\">\n<div class=\"docs-layout\">\n<!-- gen:sidebar -->\nSIDEBAR<!-- /gen:sidebar -->\n<main id=\"main\" class=\"docs-main\" tabindex=\"-1\">\n<nav class=\"breadcrumb\" aria-label=\"Breadcrumb\"><a href=\"../\">SDK reference</a> <span aria-hidden=\"true\">/</span> <span aria-current=\"page\">{}</span></nav>\n<div class=\"prose wide\">\n<h1><code>{}</code></h1>\n<p class=\"lead\">{}</p>\n<p class=\"muted\">Generated from <code>crates/xcr-sdk/src/{}.rs</code>. Items re-exported at the crate root are shown with their short path.</p>\n{body}</div>\n</main>\n</div>\n</div>\n<!-- gen:footer -->\n{}<!-- /gen:footer -->\n</body>\n</html>\n",
            gen_head(prefix, &title, &strip_tags(&m.summary)),
            gen_header(prefix, "sdk").replace("href=\"../../sdk/\" aria-current=\"page\"", "href=\"../../sdk/\" aria-current=\"true\""),
            esc(&m.name),
            esc(&title),
            m.summary,
            m.name,
            gen_footer().replace("LOGO", &format!("{prefix}../shared/logo.svg")),
        );
        let toc = headings(&page, "h2");
        let mut sb = gen_sidebar(prefix, "sdk", &[]);
        // Under "SDK reference", list this module's sections.
        let mut toc_html = String::from("    <ul class=\"toc\">\n");
        let _ = writeln!(toc_html, "      <li><a href=\"#main\" aria-current=\"page\">{}</a></li>", esc(&m.name));
        for (id, t) in &toc {
            let _ = writeln!(toc_html, "      <li><a href=\"#{id}\">{t}</a></li>");
        }
        toc_html.push_str("    </ul>\n");
        sb = sb.replace(
            "<a href=\"../../sdk/\" aria-current=\"page\">SDK reference</a>\n",
            &format!("<a href=\"../../sdk/\" aria-current=\"true\">SDK reference</a>\n{toc_html}"),
        );
        page = page.replace("SIDEBAR", &sb);
        write_file(&mut changed, check_only, &PathBuf::from(format!("{SITE}/sdk/{}/index.html", m.name)), &page);
    }
    // Remove pages of modules that no longer exist.
    if let Ok(rd) = fs::read_dir(format!("{SITE}/sdk")) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                let n = p.file_name().unwrap().to_string_lossy().into_owned();
                if !sdk.iter().any(|m| m.name == n) {
                    changed.push(p.display().to_string());
                    if !check_only {
                        let _ = fs::remove_dir_all(&p);
                    }
                }
            }
        }
    }

    // Search index.
    let mut json = String::from("[\n");
    for (i, e) in search.iter().enumerate() {
        let _ = write!(json, "[{},{},{},{}]", json_str(&e.title), json_str(&e.url), json_str(&e.kind), json_str(&e.text));
        json.push_str(if i + 1 < search.len() { ",\n" } else { "\n" });
    }
    json.push_str("]\n");
    write_file(&mut changed, check_only, &PathBuf::from(format!("{SITE}/assets/search-index.json")), &json);

    // Check every page on disk.
    let mut lint_errs = Vec::new();
    let mut dirs = vec![PathBuf::from(SITE)];
    let mut pages_checked = 0;
    while let Some(d) = dirs.pop() {
        for ent in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = ent.path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.extension().is_some_and(|x| x == "html") {
                pages_checked += 1;
                lint_errs.extend(lint_html(&p.display().to_string(), &fs::read_to_string(&p).unwrap_or_default()));
            }
        }
    }
    if !lint_errs.is_empty() {
        for l in &lint_errs {
            eprintln!("{l}");
        }
        die(&format!("{} HTML problem(s)", lint_errs.len()));
    }
    println!("dev-site: {pages_checked} pages pass the HTML check");

    if check_only {
        if changed.is_empty() {
            println!("dev-site: up to date");
        } else {
            for c in &changed {
                eprintln!("out of date: {c}");
            }
            die("generated files are out of date; run `dev-site build`");
        }
    } else {
        println!("dev-site: {} file(s) updated, {} search entries", changed.len(), search.len());
    }
}

// ---------------------------------------------------------------------------------------------
// HTML check: a strict structural check of every page the build writes (balanced, correctly
// nested tags; content-model rules the pages could plausibly break; unique ids). It isn't the W3C
// Nu checker, but it catches the mistakes hand-written pages make.
// ---------------------------------------------------------------------------------------------

const VOID: &[&str] = &["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr", "path"];
const PHRASING_ONLY: &[&str] = &["p", "span", "code", "strong", "em", "small", "label", "h1", "h2", "h3", "h4", "h5", "h6", "summary", "button", "pre"];
const BLOCK: &[&str] = &["div", "p", "ul", "ol", "li", "table", "section", "article", "aside", "header", "footer", "nav", "main", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "details", "blockquote", "form", "hr", "dl"];

fn lint_html(name: &str, page: &str) -> Vec<String> {
    let mut errs = Vec::new();
    let mut e = |m: String| errs.push(format!("{name}: {m}"));
    if !page.starts_with("<!doctype html>") {
        e("missing <!doctype html>".into());
    }
    for need in ["<html lang=\"en\">", "<meta charset=\"utf-8\">", "<title>", "<meta name=\"viewport\""] {
        if !page.contains(need) {
            e(format!("missing {need}"));
        }
    }
    let mut stack: Vec<String> = Vec::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let b = page.as_bytes();
    let mut i = 0;
    let mut line = 1;
    while i < b.len() {
        if b[i] == b'\n' {
            line += 1;
        }
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        if page[i..].starts_with("<!--") {
            let end = page[i..].find("-->").map(|x| i + x + 3).unwrap_or(b.len());
            line += page[i..end].matches('\n').count();
            i = end;
            continue;
        }
        if page[i..].starts_with("<!") {
            i += page[i..].find('>').unwrap_or(0) + 1;
            continue;
        }
        let Some(close) = page[i..].find('>') else {
            e(format!("line {line}: unclosed tag"));
            break;
        };
        let tag = &page[i + 1..i + close];
        line += tag.matches('\n').count();
        i += close + 1;
        if let Some(n) = tag.strip_prefix('/') {
            let n = n.trim().to_ascii_lowercase();
            match stack.pop() {
                Some(open) if open == n => {}
                Some(open) => {
                    e(format!("line {line}: </{n}> closes <{open}>"));
                    stack.push(open);
                    if let Some(pos) = stack.iter().rposition(|t| *t == n) {
                        stack.truncate(pos);
                    }
                }
                None => e(format!("line {line}: stray </{n}>")),
            }
            continue;
        }
        let tname: String = tag.chars().take_while(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
        if tname.is_empty() {
            e(format!("line {line}: bad tag <{}", &tag[..tag.len().min(20)]));
            continue;
        }
        // Attributes: quoted values, no duplicates.
        let attrs = &tag[tname.len()..];
        let mut seen_attr: BTreeSet<String> = BTreeSet::new();
        let ab = attrs.as_bytes();
        let mut j = 0;
        while j < ab.len() {
            if ab[j].is_ascii_alphabetic() {
                let st = j;
                while j < ab.len() && (ab[j].is_ascii_alphanumeric() || ab[j] == b'-' || ab[j] == b':') {
                    j += 1;
                }
                let an = attrs[st..j].to_ascii_lowercase();
                if !seen_attr.insert(an.clone()) {
                    e(format!("line {line}: <{tname}> repeats {an}"));
                }
                if j < ab.len() && ab[j] == b'=' {
                    j += 1;
                    if j < ab.len() && ab[j] == b'"' {
                        let vend = attrs[j + 1..].find('"').map(|x| j + 1 + x).unwrap_or(ab.len());
                        if an == "id" {
                            let v = attrs[j + 1..vend].to_owned();
                            if !ids.insert(v.clone()) {
                                e(format!("line {line}: duplicate id {v}"));
                            }
                        }
                        j = vend + 1;
                    } else {
                        e(format!("line {line}: unquoted {an} on <{tname}>"));
                    }
                }
            } else {
                j += 1;
            }
        }
        // Content model checks against the open parent.
        let parent = stack.last().map(String::as_str).unwrap_or("");
        if BLOCK.contains(&tname.as_str()) && stack.iter().any(|t| PHRASING_ONLY.contains(&t.as_str())) && tname != "pre" {
            e(format!("line {line}: <{tname}> inside <{}>", stack.iter().rev().find(|t| PHRASING_ONLY.contains(&t.as_str())).unwrap()));
        }
        if tname == "li" && !matches!(parent, "ul" | "ol") {
            e(format!("line {line}: <li> in <{parent}>"));
        }
        if tname == "tr" && !matches!(parent, "thead" | "tbody" | "tfoot" | "table") {
            e(format!("line {line}: <tr> in <{parent}>"));
        }
        if matches!(tname.as_str(), "td" | "th") && parent != "tr" {
            e(format!("line {line}: <{tname}> in <{parent}>"));
        }
        if tname == "summary" && parent != "details" {
            e(format!("line {line}: <summary> in <{parent}>"));
        }
        if tname == "a" && stack.iter().any(|t| t == "a" || t == "button") {
            e(format!("line {line}: interactive content inside <a>/<button>"));
        }
        if tname == "main" && stack.iter().any(|t| t == "main") {
            e(format!("line {line}: nested <main>"));
        }
        if !VOID.contains(&tname.as_str()) && !tag.ends_with('/') {
            stack.push(tname);
        }
    }
    if !stack.is_empty() {
        e(format!("unclosed at end: {}", stack.join(" > ")));
    }
    if page.matches("<main").count() != 1 {
        e("needs exactly one <main>".into());
    }
    if page.matches("<h1").count() != 1 {
        e("needs exactly one <h1>".into());
    }
    errs
}

// ---------------------------------------------------------------------------------------------
// Local preview server
// ---------------------------------------------------------------------------------------------

fn serve(port: u16) {
    let root = PathBuf::from("web");
    if !root.join("dev/index.html").exists() {
        die("run this from the repository root");
    }
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| die(&format!("bind: {e}")));
    println!("Serving web/ at http://127.0.0.1:{port}/dev/ (Ctrl+C to stop)");
    for stream in listener.incoming().flatten() {
        let mut stream = stream;
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let target = req.split_whitespace().nth(1).unwrap_or("/");
        let path = target.split(['?', '#']).next().unwrap_or("/");
        let mut rel = String::new();
        for seg in path.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                continue;
            }
            rel.push('/');
            rel.push_str(seg);
        }
        let mut file = root.join(rel.trim_start_matches('/'));
        if file.is_dir() {
            if !path.ends_with('/') {
                let loc = format!("{path}/");
                let _ = write!(stream, "HTTP/1.1 301 Moved Permanently\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                continue;
            }
            file = file.join("index.html");
        }
        let (status, body, ctype) = match fs::read(&file) {
            Ok(b) => {
                let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
                let ct = match ext {
                    "html" => "text/html; charset=utf-8",
                    "css" => "text/css; charset=utf-8",
                    "js" => "text/javascript; charset=utf-8",
                    "json" => "application/json",
                    "svg" => "image/svg+xml",
                    "woff2" => "font/woff2",
                    "png" => "image/png",
                    _ => "application/octet-stream",
                };
                ("200 OK", b, ct)
            }
            Err(_) => ("404 Not Found", b"Not found".to_vec(), "text/plain"),
        };
        let csp = "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nContent-Security-Policy: {csp}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(&body);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str).unwrap_or("build") {
        "build" => build(false),
        "check" => build(true),
        "serve" => serve(args.get(1).and_then(|p| p.parse().ok()).unwrap_or(8000)),
        "dump-cli" => {
            let cli = parse_cli();
            for c in &cli.cmds {
                let f: Vec<String> = cli_flags_for(&cli, c).into_iter().map(|(f, v)| if v.is_empty() { f } else { format!("{f} <{v}>") }).collect();
                println!("{:<26} {}", c.name, f.join(" "));
            }
        }
        _ => die("usage: dev-site [build|check|serve [port]|dump-cli]"),
    }
}

// ---------------------------------------------------------------------------------------------
// Icons: Phosphor (https://phosphoricons.com), MIT licence, Copyright (c) 2023 Phosphor Icons.
// Regular weight, 256 × 256 view box.
// ---------------------------------------------------------------------------------------------

const ICONS: &[(&str, &str)] = &[
    ("circle-half", r##"<path d="M128,24A104,104,0,1,0,232,128,104.11,104.11,0,0,0,128,24Zm0,192V40a88,88,0,0,1,0,176Z"/>"##),
    ("arrow-right", r##"<path d="M221.66,133.66l-72,72a8,8,0,0,1-11.32-11.32L196.69,136H40a8,8,0,0,1,0-16H196.69L138.34,61.66a8,8,0,0,1,11.32-11.32l72,72A8,8,0,0,1,221.66,133.66Z"/>"##),
    ("arrows-clockwise", r##"<path d="M224,48V96a8,8,0,0,1-8,8H168a8,8,0,0,1,0-16h28.69L182.06,73.37a79.56,79.56,0,0,0-56.13-23.43h-.45A79.52,79.52,0,0,0,69.59,72.71,8,8,0,0,1,58.41,61.27a96,96,0,0,1,135,.79L208,76.69V48a8,8,0,0,1,16,0ZM186.41,183.29a80,80,0,0,1-112.47-.66L59.31,168H88a8,8,0,0,0,0-16H40a8,8,0,0,0-8,8v48a8,8,0,0,0,16,0V179.31l14.63,14.63A95.43,95.43,0,0,0,130,222.06h.53a95.36,95.36,0,0,0,67.07-27.33,8,8,0,0,0-11.18-11.44Z"/>"##),
    ("book-open-text", r##"<path d="M232,48H160a40,40,0,0,0-32,16A40,40,0,0,0,96,48H24a8,8,0,0,0-8,8V200a8,8,0,0,0,8,8H96a24,24,0,0,1,24,24,8,8,0,0,0,16,0,24,24,0,0,1,24-24h72a8,8,0,0,0,8-8V56A8,8,0,0,0,232,48ZM96,192H32V64H96a24,24,0,0,1,24,24V200A39.81,39.81,0,0,0,96,192Zm128,0H160a39.81,39.81,0,0,0-24,8V88a24,24,0,0,1,24-24h64ZM160,88h40a8,8,0,0,1,0,16H160a8,8,0,0,1,0-16Zm48,40a8,8,0,0,1-8,8H160a8,8,0,0,1,0-16h40A8,8,0,0,1,208,128Zm0,32a8,8,0,0,1-8,8H160a8,8,0,0,1,0-16h40A8,8,0,0,1,208,160Z"/>"##),
    ("check", r##"<path d="M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z"/>"##),
    ("code", r##"<path d="M69.12,94.15,28.5,128l40.62,33.85a8,8,0,1,1-10.24,12.29l-48-40a8,8,0,0,1,0-12.29l48-40a8,8,0,0,1,10.24,12.3Zm176,27.7-48-40a8,8,0,1,0-10.24,12.3L227.5,128l-40.62,33.85a8,8,0,1,0,10.24,12.29l48-40a8,8,0,0,0,0-12.29ZM162.73,32.48a8,8,0,0,0-10.25,4.79l-64,176a8,8,0,0,0,4.79,10.26A8.14,8.14,0,0,0,96,224a8,8,0,0,0,7.52-5.27l64-176A8,8,0,0,0,162.73,32.48Z"/>"##),
    ("copy", r##"<path d="M216,32H88a8,8,0,0,0-8,8V80H40a8,8,0,0,0-8,8V216a8,8,0,0,0,8,8H168a8,8,0,0,0,8-8V176h40a8,8,0,0,0,8-8V40A8,8,0,0,0,216,32ZM160,208H48V96H160Zm48-48H176V88a8,8,0,0,0-8-8H96V48H208Z"/>"##),
    ("cube", r##"<path d="M223.68,66.15,135.68,18h0a15.88,15.88,0,0,0-15.36,0l-88,48.17a16,16,0,0,0-8.32,14v95.64a16,16,0,0,0,8.32,14l88,48.17a15.88,15.88,0,0,0,15.36,0l88-48.17a16,16,0,0,0,8.32-14V80.18A16,16,0,0,0,223.68,66.15ZM128,32h0l80.34,44L128,120,47.66,76ZM40,90l80,43.78v85.79L40,175.82Zm96,129.57V133.82L216,90v85.78Z"/>"##),
    ("download-simple", r##"<path d="M224,144v64a8,8,0,0,1-8,8H40a8,8,0,0,1-8-8V144a8,8,0,0,1,16,0v56H208V144a8,8,0,0,1,16,0Zm-101.66,5.66a8,8,0,0,0,11.32,0l40-40a8,8,0,0,0-11.32-11.32L136,124.69V32a8,8,0,0,0-16,0v92.69L93.66,98.34a8,8,0,0,0-11.32,11.32Z"/>"##),
    ("flask", r##"<path d="M221.69,199.77,160,96.92V40h8a8,8,0,0,0,0-16H88a8,8,0,0,0,0,16h8V96.92L34.31,199.77A16,16,0,0,0,48,224H208a16,16,0,0,0,13.72-24.23ZM110.86,103.25A7.93,7.93,0,0,0,112,99.14V40h32V99.14a7.93,7.93,0,0,0,1.14,4.11L183.36,167c-12,2.37-29.07,1.37-51.75-10.11-15.91-8.05-31.05-12.32-45.22-12.81ZM48,208l28.54-47.58c14.25-1.74,30.31,1.85,47.82,10.72,19,9.61,35,12.88,48,12.88a69.89,69.89,0,0,0,19.55-2.7L208,208Z"/>"##),
    ("github-logo", r##"<path d="M208.31,75.68A59.78,59.78,0,0,0,202.93,28,8,8,0,0,0,196,24a59.75,59.75,0,0,0-48,24H124A59.75,59.75,0,0,0,76,24a8,8,0,0,0-6.93,4,59.78,59.78,0,0,0-5.38,47.68A58.14,58.14,0,0,0,56,104v8a56.06,56.06,0,0,0,48.44,55.47A39.8,39.8,0,0,0,96,192v8H72a24,24,0,0,1-24-24A40,40,0,0,0,8,136a8,8,0,0,0,0,16,24,24,0,0,1,24,24,40,40,0,0,0,40,40H96v16a8,8,0,0,0,16,0V192a24,24,0,0,1,48,0v40a8,8,0,0,0,16,0V192a39.8,39.8,0,0,0-8.44-24.53A56.06,56.06,0,0,0,216,112v-8A58.14,58.14,0,0,0,208.31,75.68ZM200,112a40,40,0,0,1-40,40H112a40,40,0,0,1-40-40v-8a41.74,41.74,0,0,1,6.9-22.48A8,8,0,0,0,80,73.83a43.81,43.81,0,0,1,.79-33.58,43.88,43.88,0,0,1,32.32,20.06A8,8,0,0,0,119.82,64h32.35a8,8,0,0,0,6.74-3.69,43.87,43.87,0,0,1,32.32-20.06A43.81,43.81,0,0,1,192,73.83a8.09,8.09,0,0,0,1,7.65A41.72,41.72,0,0,1,200,104Z"/>"##),
    ("hard-drives", r##"<path d="M208,136H48a16,16,0,0,0-16,16v48a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V152A16,16,0,0,0,208,136Zm0,64H48V152H208v48Zm0-160H48A16,16,0,0,0,32,56v48a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V56A16,16,0,0,0,208,40Zm0,64H48V56H208v48ZM192,80a12,12,0,1,1-12-12A12,12,0,0,1,192,80Zm0,96a12,12,0,1,1-12-12A12,12,0,0,1,192,176Z"/>"##),
    ("info", r##"<path d="M128,24A104,104,0,1,0,232,128,104.11,104.11,0,0,0,128,24Zm0,192a88,88,0,1,1,88-88A88.1,88.1,0,0,1,128,216Zm16-40a8,8,0,0,1-8,8,16,16,0,0,1-16-16V128a8,8,0,0,1,0-16,16,16,0,0,1,16,16v40A8,8,0,0,1,144,176ZM112,84a12,12,0,1,1,12,12A12,12,0,0,1,112,84Z"/>"##),
    ("list", r##"<path d="M224,128a8,8,0,0,1-8,8H40a8,8,0,0,1,0-16H216A8,8,0,0,1,224,128ZM40,72H216a8,8,0,0,0,0-16H40a8,8,0,0,0,0,16ZM216,184H40a8,8,0,0,0,0,16H216a8,8,0,0,0,0-16Z"/>"##),
    ("magnifying-glass", r##"<path d="M229.66,218.34l-50.07-50.06a88.11,88.11,0,1,0-11.31,11.31l50.06,50.07a8,8,0,0,0,11.32-11.32ZM40,112a72,72,0,1,1,72,72A72.08,72.08,0,0,1,40,112Z"/>"##),
    ("plugs-connected", r##"<path d="M237.66,18.34a8,8,0,0,0-11.32,0l-52.4,52.41-5.37-5.38a32.05,32.05,0,0,0-45.26,0L100,88.69l-6.34-6.35A8,8,0,0,0,82.34,93.66L88.69,100,65.37,123.31a32,32,0,0,0,0,45.26l5.38,5.37-52.41,52.4a8,8,0,0,0,11.32,11.32l52.4-52.41,5.37,5.38a32,32,0,0,0,45.26,0L156,167.31l6.34,6.35a8,8,0,0,0,11.32-11.32L167.31,156l23.32-23.31a32,32,0,0,0,0-45.26l-5.38-5.37,52.41-52.4A8,8,0,0,0,237.66,18.34Zm-116.29,161a16,16,0,0,1-22.62,0L76.69,157.25a16,16,0,0,1,0-22.62L100,111.31,144.69,156Zm57.94-57.94L156,144.69,111.31,100l23.32-23.31a16,16,0,0,1,22.62,0l22.06,22A16,16,0,0,1,179.31,121.37ZM88.57,35A8,8,0,0,1,103.43,29l8,20A8,8,0,0,1,96.57,55ZM24.57,93A8,8,0,0,1,35,88.57l20,8A8,8,0,0,1,49,111.43l-20-8A8,8,0,0,1,24.57,93ZM231.43,163a8,8,0,0,1-10.4,4.46l-20-8A8,8,0,1,1,207,144.57l20,8A8,8,0,0,1,231.43,163Zm-64,58.06A8,8,0,0,1,152.57,227l-8-20A8,8,0,0,1,159.43,201Z"/>"##),
    ("qr-code", r##"<path d="M104,40H56A16,16,0,0,0,40,56v48a16,16,0,0,0,16,16h48a16,16,0,0,0,16-16V56A16,16,0,0,0,104,40Zm0,64H56V56h48v48Zm0,32H56a16,16,0,0,0-16,16v48a16,16,0,0,0,16,16h48a16,16,0,0,0,16-16V152A16,16,0,0,0,104,136Zm0,64H56V152h48v48ZM200,40H152a16,16,0,0,0-16,16v48a16,16,0,0,0,16,16h48a16,16,0,0,0,16-16V56A16,16,0,0,0,200,40Zm0,64H152V56h48v48Zm-64,72V144a8,8,0,0,1,16,0v32a8,8,0,0,1-16,0Zm80-16a8,8,0,0,1-8,8H184v40a8,8,0,0,1-8,8H144a8,8,0,0,1,0-16h24V144a8,8,0,0,1,16,0v8h24A8,8,0,0,1,216,160Zm0,32v16a8,8,0,0,1-16,0V192a8,8,0,0,1,16,0Z"/>"##),
    ("receipt", r##"<path d="M72,104a8,8,0,0,1,8-8h96a8,8,0,0,1,0,16H80A8,8,0,0,1,72,104Zm8,40h96a8,8,0,0,0,0-16H80a8,8,0,0,0,0,16ZM232,56V208a8,8,0,0,1-11.58,7.15L192,200.94l-28.42,14.21a8,8,0,0,1-7.16,0L128,200.94,99.58,215.15a8,8,0,0,1-7.16,0L64,200.94,35.58,215.15A8,8,0,0,1,24,208V56A16,16,0,0,1,40,40H216A16,16,0,0,1,232,56Zm-16,0H40V195.06l20.42-10.22a8,8,0,0,1,7.16,0L96,199.06l28.42-14.22a8,8,0,0,1,7.16,0L160,199.06l28.42-14.22a8,8,0,0,1,7.16,0L216,195.06Z"/>"##),
    ("rocket-launch", r##"<path d="M223.85,47.12a16,16,0,0,0-15-15c-12.58-.75-44.73.4-71.41,27.07L132.69,64H74.36A15.91,15.91,0,0,0,63,68.68L28.7,103a16,16,0,0,0,9.07,27.16l38.47,5.37,44.21,44.21,5.37,38.49a15.94,15.94,0,0,0,10.78,12.92,16.11,16.11,0,0,0,5.1.83A15.91,15.91,0,0,0,153,227.3L187.32,193A15.91,15.91,0,0,0,192,181.64V123.31l4.77-4.77C223.45,91.86,224.6,59.71,223.85,47.12ZM74.36,80h42.33L77.16,119.52,40,114.34Zm74.41-9.45a76.65,76.65,0,0,1,59.11-22.47,76.46,76.46,0,0,1-22.42,59.16L128,164.68,91.32,128ZM176,181.64,141.67,216l-5.19-37.17L176,139.31Zm-74.16,9.5C97.34,201,82.29,224,40,224a8,8,0,0,1-8-8c0-42.29,23-57.34,32.86-61.85a8,8,0,0,1,6.64,14.56c-6.43,2.93-20.62,12.36-23.12,38.91,26.55-2.5,36-16.69,38.91-23.12a8,8,0,1,1,14.56,6.64Z"/>"##),
    ("shield-check", r##"<path d="M208,40H48A16,16,0,0,0,32,56v56c0,52.72,25.52,84.67,46.93,102.19,23.06,18.86,46,25.26,47,25.53a8,8,0,0,0,4.2,0c1-.27,23.91-6.67,47-25.53C198.48,196.67,224,164.72,224,112V56A16,16,0,0,0,208,40Zm0,72c0,37.07-13.66,67.16-40.6,89.42A129.3,129.3,0,0,1,128,223.62a128.25,128.25,0,0,1-38.92-21.81C61.82,179.51,48,149.3,48,112l0-56,160,0ZM82.34,141.66a8,8,0,0,1,11.32-11.32L112,148.69l50.34-50.35a8,8,0,0,1,11.32,11.32l-56,56a8,8,0,0,1-11.32,0Z"/>"##),
    ("storefront", r##"<path d="M232,96a7.89,7.89,0,0,0-.3-2.2L217.35,43.6A16.07,16.07,0,0,0,202,32H54A16.07,16.07,0,0,0,38.65,43.6L24.31,93.8A7.89,7.89,0,0,0,24,96h0v16a40,40,0,0,0,16,32v72a8,8,0,0,0,8,8H208a8,8,0,0,0,8-8V144a40,40,0,0,0,16-32V96ZM54,48H202l11.42,40H42.61Zm50,56h48v8a24,24,0,0,1-48,0Zm-16,0v8a24,24,0,0,1-35.12,21.26,7.88,7.88,0,0,0-1.82-1.06A24,24,0,0,1,40,112v-8ZM200,208H56V151.2a40.57,40.57,0,0,0,8,.8,40,40,0,0,0,32-16,40,40,0,0,0,64,0,40,40,0,0,0,32,16,40.57,40.57,0,0,0,8-.8Zm4.93-75.8a8.08,8.08,0,0,0-1.8,1.05A24,24,0,0,1,168,112v-8h48v8A24,24,0,0,1,204.93,132.2Z"/>"##),
    ("terminal-window", r##"<path d="M128,128a8,8,0,0,1-3,6.25l-40,32a8,8,0,1,1-10-12.5L107.19,128,75,102.25a8,8,0,1,1,10-12.5l40,32A8,8,0,0,1,128,128Zm48,24H136a8,8,0,0,0,0,16h40a8,8,0,0,0,0-16Zm56-96V200a16,16,0,0,1-16,16H40a16,16,0,0,1-16-16V56A16,16,0,0,1,40,40H216A16,16,0,0,1,232,56ZM216,200V56H40V200H216Z"/>"##),
    ("warning", r##"<path d="M236.8,188.09,149.35,36.22h0a24.76,24.76,0,0,0-42.7,0L19.2,188.09a23.51,23.51,0,0,0,0,23.72A24.35,24.35,0,0,0,40.55,224h174.9a24.35,24.35,0,0,0,21.33-12.19A23.51,23.51,0,0,0,236.8,188.09ZM222.93,203.8a8.5,8.5,0,0,1-7.48,4.2H40.55a8.5,8.5,0,0,1-7.48-4.2,7.59,7.59,0,0,1,0-7.72L120.52,44.21a8.75,8.75,0,0,1,15,0l87.45,151.87A7.59,7.59,0,0,1,222.93,203.8ZM120,144V104a8,8,0,0,1,16,0v40a8,8,0,0,1-16,0Zm20,36a12,12,0,1,1-12-12A12,12,0,0,1,140,180Z"/>"##),
    ("webhooks-logo", r##"<path d="M178.16,176H111.32A48,48,0,1,1,25.6,139.19a8,8,0,0,1,12.8,9.61A31.69,31.69,0,0,0,32,168a32,32,0,0,0,64,0,8,8,0,0,1,8-8h74.16a16,16,0,1,1,0,16ZM64,184a16,16,0,0,0,14.08-23.61l35.77-58.14a8,8,0,0,0-2.62-11,32,32,0,1,1,46.1-40.06A8,8,0,1,0,172,44.79a48,48,0,1,0-75.62,55.33L64.44,152c-.15,0-.29,0-.44,0a16,16,0,0,0,0,32Zm128-64a48.18,48.18,0,0,0-18,3.49L142.08,71.6A16,16,0,1,0,128,80l.44,0,35.78,58.15a8,8,0,0,0,11,2.61A32,32,0,1,1,192,200a8,8,0,0,0,0,16,48,48,0,0,0,0-96Z"/>"##),
    ("at", r##"<path d="M128,24a104,104,0,0,0,0,208c21.51,0,44.1-6.48,60.43-17.33a8,8,0,0,0-8.86-13.33C166,210.38,146.21,216,128,216a88,88,0,1,1,88-88c0,26.45-10.88,32-20,32s-20-5.55-20-32V88a8,8,0,0,0-16,0v4.26a48,48,0,1,0,5.93,65.1c6,12,16.35,18.64,30.07,18.64,22.54,0,36-17.94,36-48A104.11,104.11,0,0,0,128,24Zm0,136a32,32,0,1,1,32-32A32,32,0,0,1,128,160Z"/>"##),
    ("broadcast", r##"<path d="M128,88a40,40,0,1,0,40,40A40,40,0,0,0,128,88Zm0,64a24,24,0,1,1,24-24A24,24,0,0,1,128,152Zm73.71,7.14a80,80,0,0,1-14.08,22.2,8,8,0,0,1-11.92-10.67,63.95,63.95,0,0,0,0-85.33,8,8,0,1,1,11.92-10.67,80.08,80.08,0,0,1,14.08,84.47ZM69,103.09a64,64,0,0,0,11.26,67.58,8,8,0,0,1-11.92,10.67,79.93,79.93,0,0,1,0-106.67A8,8,0,1,1,80.29,85.34,63.77,63.77,0,0,0,69,103.09ZM248,128a119.58,119.58,0,0,1-34.29,84,8,8,0,1,1-11.42-11.2,103.9,103.9,0,0,0,0-145.56A8,8,0,1,1,213.71,44,119.58,119.58,0,0,1,248,128ZM53.71,200.78A8,8,0,1,1,42.29,212a119.87,119.87,0,0,1,0-168,8,8,0,1,1,11.42,11.2,103.9,103.9,0,0,0,0,145.56Z"/>"##),
    ("bug", r##"<path d="M144,92a12,12,0,1,1,12,12A12,12,0,0,1,144,92ZM100,80a12,12,0,1,0,12,12A12,12,0,0,0,100,80Zm116,64A87.76,87.76,0,0,1,213,167l22.24,9.72A8,8,0,0,1,232,192a7.89,7.89,0,0,1-3.2-.67L207.38,182a88,88,0,0,1-158.76,0L27.2,191.33A7.89,7.89,0,0,1,24,192a8,8,0,0,1-3.2-15.33L43,167A87.76,87.76,0,0,1,40,144v-8H16a8,8,0,0,1,0-16H40v-8a87.76,87.76,0,0,1,3-23L20.8,79.33a8,8,0,1,1,6.4-14.66L48.62,74a88,88,0,0,1,158.76,0l21.42-9.36a8,8,0,0,1,6.4,14.66L213,89.05a87.76,87.76,0,0,1,3,23v8h24a8,8,0,0,1,0,16H216ZM56,120H200v-8a72,72,0,0,0-144,0Zm64,95.54V136H56v8A72.08,72.08,0,0,0,120,215.54ZM200,144v-8H136v79.54A72.08,72.08,0,0,0,200,144Z"/>"##),
    ("clock", r##"<path d="M128,24A104,104,0,1,0,232,128,104.11,104.11,0,0,0,128,24Zm0,192a88,88,0,1,1,88-88A88.1,88.1,0,0,1,128,216Zm64-88a8,8,0,0,1-8,8H128a8,8,0,0,1-8-8V72a8,8,0,0,1,16,0v48h48A8,8,0,0,1,192,128Z"/>"##),
    ("eye-slash", r##"<path d="M53.92,34.62A8,8,0,1,0,42.08,45.38L61.32,66.55C25,88.84,9.38,123.2,8.69,124.76a8,8,0,0,0,0,6.5c.35.79,8.82,19.57,27.65,38.4C61.43,194.74,93.12,208,128,208a127.11,127.11,0,0,0,52.07-10.83l22,24.21a8,8,0,1,0,11.84-10.76Zm47.33,75.84,41.67,45.85a32,32,0,0,1-41.67-45.85ZM128,192c-30.78,0-57.67-11.19-79.93-33.25A133.16,133.16,0,0,1,25,128c4.69-8.79,19.66-33.39,47.35-49.38l18,19.75a48,48,0,0,0,63.66,70l14.73,16.2A112,112,0,0,1,128,192Zm6-95.43a8,8,0,0,1,3-15.72,48.16,48.16,0,0,1,38.77,42.64,8,8,0,0,1-7.22,8.71,6.39,6.39,0,0,1-.75,0,8,8,0,0,1-8-7.26A32.09,32.09,0,0,0,134,96.57Zm113.28,34.69c-.42.94-10.55,23.37-33.36,43.8a8,8,0,1,1-10.67-11.92A132.77,132.77,0,0,0,231.05,128a133.15,133.15,0,0,0-23.12-30.77C185.67,75.19,158.78,64,128,64a118.37,118.37,0,0,0-19.36,1.57A8,8,0,1,1,106,49.79,134,134,0,0,1,128,48c34.88,0,66.57,13.26,91.66,38.35,18.83,18.83,27.3,37.62,27.65,38.41A8,8,0,0,1,247.31,131.26Z"/>"##),
    ("fingerprint", r##"<path d="M72,128a134.63,134.63,0,0,1-14.16,60.47,8,8,0,1,1-14.32-7.12A118.8,118.8,0,0,0,56,128,71.73,71.73,0,0,1,83,71.8,8,8,0,1,1,93,84.29,55.76,55.76,0,0,0,72,128Zm56-8a8,8,0,0,0-8,8,184.12,184.12,0,0,1-23,89.1,8,8,0,0,0,14,7.76A200.19,200.19,0,0,0,136,128,8,8,0,0,0,128,120Zm0-32a40,40,0,0,0-40,40,8,8,0,0,0,16,0,24,24,0,0,1,48,0,214.09,214.09,0,0,1-20.51,92A8,8,0,1,0,146,226.83,230,230,0,0,0,168,128,40,40,0,0,0,128,88Zm0-64A104.11,104.11,0,0,0,24,128a87.76,87.76,0,0,1-5,29.33,8,8,0,0,0,15.09,5.33A103.9,103.9,0,0,0,40,128a88,88,0,0,1,176,0,282.24,282.24,0,0,1-5.29,54.45,8,8,0,0,0,6.3,9.4,8.22,8.22,0,0,0,1.55.15,8,8,0,0,0,7.84-6.45A298.37,298.37,0,0,0,232,128,104.12,104.12,0,0,0,128,24ZM94.4,152.17A8,8,0,0,0,85,158.42a151,151,0,0,1-17.21,45.44,8,8,0,0,0,13.86,8,166.67,166.67,0,0,0,19-50.25A8,8,0,0,0,94.4,152.17ZM128,56a72.85,72.85,0,0,0-9,.56,8,8,0,0,0,2,15.87A56.08,56.08,0,0,1,184,128a252.12,252.12,0,0,1-1.92,31A8,8,0,0,0,189,168a8.39,8.39,0,0,0,1,.06,8,8,0,0,0,7.92-7,266.48,266.48,0,0,0,2-33A72.08,72.08,0,0,0,128,56Zm57.93,128.25a8,8,0,0,0-9.75,5.75c-1.46,5.69-3.15,11.4-5,17a8,8,0,0,0,5,10.13,7.88,7.88,0,0,0,2.55.42,8,8,0,0,0,7.58-5.46c2-5.92,3.79-12,5.35-18.05A8,8,0,0,0,185.94,184.26Z"/>"##),
    ("handshake", r##"<path d="M254.3,107.91,228.78,56.85a16,16,0,0,0-21.47-7.15L182.44,62.13,130.05,48.27a8.14,8.14,0,0,0-4.1,0L73.56,62.13,48.69,49.7a16,16,0,0,0-21.47,7.15L1.7,107.9a16,16,0,0,0,7.15,21.47l27,13.51,55.49,39.63a8.06,8.06,0,0,0,2.71,1.25l64,16a8,8,0,0,0,7.6-2.1l55.07-55.08,26.42-13.21a16,16,0,0,0,7.15-21.46Zm-54.89,33.37L165,113.72a8,8,0,0,0-10.68.61C136.51,132.27,116.66,130,104,122L147.24,80h31.81l27.21,54.41ZM41.53,64,62,74.22,36.43,125.27,16,115.06Zm116,119.13L99.42,168.61l-49.2-35.14,28-56L128,64.28l9.8,2.59-45,43.68-.08.09a16,16,0,0,0,2.72,24.81c20.56,13.13,45.37,11,64.91-5L188,152.66Zm62-57.87-25.52-51L214.47,64,240,115.06Zm-87.75,92.67a8,8,0,0,1-7.75,6.06,8.13,8.13,0,0,1-1.95-.24L80.41,213.33a7.89,7.89,0,0,1-2.71-1.25L51.35,193.26a8,8,0,0,1,9.3-13l25.11,17.94L126,208.24A8,8,0,0,1,131.82,217.94Z"/>"##),
    ("key", r##"<path d="M216.57,39.43A80,80,0,0,0,83.91,120.78L28.69,176A15.86,15.86,0,0,0,24,187.31V216a16,16,0,0,0,16,16H72a8,8,0,0,0,8-8V208H96a8,8,0,0,0,8-8V184h16a8,8,0,0,0,5.66-2.34l9.56-9.57A79.73,79.73,0,0,0,160,176h.1A80,80,0,0,0,216.57,39.43ZM224,98.1c-1.09,34.09-29.75,61.86-63.89,61.9H160a63.7,63.7,0,0,1-23.65-4.51,8,8,0,0,0-8.84,1.68L116.69,168H96a8,8,0,0,0-8,8v16H72a8,8,0,0,0-8,8v16H40V187.31l58.83-58.82a8,8,0,0,0,1.68-8.84A63.72,63.72,0,0,1,96,95.92c0-34.14,27.81-62.8,61.9-63.89A64,64,0,0,1,224,98.1ZM192,76a12,12,0,1,1-12-12A12,12,0,0,1,192,76Z"/>"##),
    ("lock-key", r##"<path d="M128,112a28,28,0,0,0-8,54.83V184a8,8,0,0,0,16,0V166.83A28,28,0,0,0,128,112Zm0,40a12,12,0,1,1,12-12A12,12,0,0,1,128,152Zm80-72H176V56a48,48,0,0,0-96,0V80H48A16,16,0,0,0,32,96V208a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V96A16,16,0,0,0,208,80ZM96,56a32,32,0,0,1,64,0V80H96ZM208,208H48V96H208V208Z"/>"##),
    ("path", r##"<path d="M200,168a32.06,32.06,0,0,0-31,24H72a32,32,0,0,1,0-64h96a40,40,0,0,0,0-80H72a8,8,0,0,0,0,16h96a24,24,0,0,1,0,48H72a48,48,0,0,0,0,96h97a32,32,0,1,0,31-40Zm0,48a16,16,0,1,1,16-16A16,16,0,0,1,200,216Z"/>"##),
    ("seal-check", r##"<path d="M225.86,102.82c-3.77-3.94-7.67-8-9.14-11.57-1.36-3.27-1.44-8.69-1.52-13.94-.15-9.76-.31-20.82-8-28.51s-18.75-7.85-28.51-8c-5.25-.08-10.67-.16-13.94-1.52-3.56-1.47-7.63-5.37-11.57-9.14C146.28,23.51,138.44,16,128,16s-18.27,7.51-25.18,14.14c-3.94,3.77-8,7.67-11.57,9.14C88,40.64,82.56,40.72,77.31,40.8c-9.76.15-20.82.31-28.51,8S41,67.55,40.8,77.31c-.08,5.25-.16,10.67-1.52,13.94-1.47,3.56-5.37,7.63-9.14,11.57C23.51,109.72,16,117.56,16,128s7.51,18.27,14.14,25.18c3.77,3.94,7.67,8,9.14,11.57,1.36,3.27,1.44,8.69,1.52,13.94.15,9.76.31,20.82,8,28.51s18.75,7.85,28.51,8c5.25.08,10.67.16,13.94,1.52,3.56,1.47,7.63,5.37,11.57,9.14C109.72,232.49,117.56,240,128,240s18.27-7.51,25.18-14.14c3.94-3.77,8-7.67,11.57-9.14,3.27-1.36,8.69-1.44,13.94-1.52,9.76-.15,20.82-.31,28.51-8s7.85-18.75,8-28.51c.08-5.25.16-10.67,1.52-13.94,1.47-3.56,5.37-7.63,9.14-11.57C232.49,146.28,240,138.44,240,128S232.49,109.73,225.86,102.82Zm-11.55,39.29c-4.79,5-9.75,10.17-12.38,16.52-2.52,6.1-2.63,13.07-2.73,19.82-.1,7-.21,14.33-3.32,17.43s-10.39,3.22-17.43,3.32c-6.75.1-13.72.21-19.82,2.73-6.35,2.63-11.52,7.59-16.52,12.38S132,224,128,224s-9.15-4.92-14.11-9.69-10.17-9.75-16.52-12.38c-6.1-2.52-13.07-2.63-19.82-2.73-7-.1-14.33-.21-17.43-3.32s-3.22-10.39-3.32-17.43c-.1-6.75-.21-13.72-2.73-19.82-2.63-6.35-7.59-11.52-12.38-16.52S32,132,32,128s4.92-9.15,9.69-14.11,9.75-10.17,12.38-16.52c2.52-6.1,2.63-13.07,2.73-19.82.1-7,.21-14.33,3.32-17.43S70.51,56.9,77.55,56.8c6.75-.1,13.72-.21,19.82-2.73,6.35-2.63,11.52-7.59,16.52-12.38S124,32,128,32s9.15,4.92,14.11,9.69,10.17,9.75,16.52,12.38c6.1,2.52,13.07,2.63,19.82,2.73,7,.1,14.33.21,17.43,3.32s3.22,10.39,3.32,17.43c.1,6.75.21,13.72,2.73,19.82,2.63,6.35,7.59,11.52,12.38,16.52S224,124,224,128,219.08,137.15,214.31,142.11ZM173.66,98.34a8,8,0,0,1,0,11.32l-56,56a8,8,0,0,1-11.32,0l-24-24a8,8,0,0,1,11.32-11.32L112,148.69l50.34-50.35A8,8,0,0,1,173.66,98.34Z"/>"##),
    ("tree-structure", r##"<path d="M160,112h48a16,16,0,0,0,16-16V48a16,16,0,0,0-16-16H160a16,16,0,0,0-16,16V64H128a24,24,0,0,0-24,24v32H72v-8A16,16,0,0,0,56,96H24A16,16,0,0,0,8,112v32a16,16,0,0,0,16,16H56a16,16,0,0,0,16-16v-8h32v32a24,24,0,0,0,24,24h16v16a16,16,0,0,0,16,16h48a16,16,0,0,0,16-16V160a16,16,0,0,0-16-16H160a16,16,0,0,0-16,16v16H128a8,8,0,0,1-8-8V88a8,8,0,0,1,8-8h16V96A16,16,0,0,0,160,112ZM56,144H24V112H56v32Zm104,16h48v48H160Zm0-112h48V96H160Z"/>"##),
    ("vault", r##"<path d="M216,40H40A16,16,0,0,0,24,56V192a16,16,0,0,0,16,16H56v16a8,8,0,0,0,16,0V208H184v16a8,8,0,0,0,16,0V208h16a16,16,0,0,0,16-16V56A16,16,0,0,0,216,40Zm0,152H40V56H216v64H199.32a48,48,0,1,0,0,16H216v56Zm-50.16-72a16,16,0,1,0,0,16H183a32,32,0,1,1,0-16Z"/>"##),
    ("wallet", r##"<path d="M216,64H56a8,8,0,0,1,0-16H192a8,8,0,0,0,0-16H56A24,24,0,0,0,32,56V184a24,24,0,0,0,24,24H216a16,16,0,0,0,16-16V80A16,16,0,0,0,216,64Zm0,128H56a8,8,0,0,1-8-8V78.63A23.84,23.84,0,0,0,56,80H216Zm-48-60a12,12,0,1,1,12,12A12,12,0,0,1,168,132Z"/>"##),
];
