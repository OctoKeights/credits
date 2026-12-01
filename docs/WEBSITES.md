# Credits websites

Credits has four domains, each with one job. They share one look (see [`DESIGN.md`](DESIGN.md)) and one stylesheet, and link to each other from the same header and footer, so a visitor always knows which site they're on and where to go next.

| Domain | Who it's for | Job |
|---|---|---|
| **xcr-credits.com** | Everyday people | What Credits is, why it's safe, download the apps, get help |
| **xcr-credits.org** | Everyone who wants to know the project | Whitepaper, how it works, governance and upgrades, roadmap, security, licence, brand |
| **xcr-credits.dev** | Developers and merchants | Quick start, SDK and RPC reference, accepting payments, running a node |
| **xcr-credits.net** | Node operators and the curious | Block explorer, live network status, seed nodes and validators, node releases |

## Shared rules

- **Static and private.** Plain HTML and CSS with a little vanilla JavaScript where needed. No trackers, analytics, cookies, third-party scripts or third-party fonts. Inter and JetBrains Mono are self-hosted. A strict Content-Security-Policy (`default-src 'self'`).
- **One stylesheet.** `web/shared/credits.css` holds the tokens and components from `DESIGN.md`; each site adds only its own layout. Fonts, the logo and icons live in `web/shared/` and are copied into each site when it's built for deployment.
- **Shared header and footer.** Header: logo, the site's own sections, a "Credits sites" switcher (Product · Project · Developers · Network) and the primary action for that site. Footer: the four sites, licence, security contact, brand.
- **Fast.** Each page under 200 KB before images; images in AVIF/WebP with explicit sizes; no layout shift.
- **Accessible.** WCAG 2.2 AA (see `DESIGN.md` §11); works without JavaScript except the live explorer.
- **Light and dark.** Follow the system, with a toggle remembered per visitor.
- **Honest.** Mainnet launches 2027-01-01. Until then, anything live is labelled "Practice network". No price predictions, returns or investment language anywhere.

## Layout of the repository

```
web/
  shared/        credits.css, fonts/, icons/, logo files, header/footer snippets
  com/           xcr-credits.com
  org/           xcr-credits.org
  dev/           xcr-credits.dev
  net/           xcr-credits.net
```

The old one-page `index.html` at the repository root becomes `web/com/`, and `explorer/index.html` becomes the explorer on `web/net/`.

## xcr-credits.com: the product

Primary action: **Get Credits** (download).

- **Home:** hero on the brand gradient ("Digital cash that's private, instant and yours"), the three apps with real screenshots, what you can do (send and receive, swap, earn with your computer, the Safety Vault, pay and get paid, do things together), safety in plain words, a short "how it works", download again.
- **Download:** Android, iPhone and Desktop (Windows, macOS, Linux), with checksums and signature instructions, auto-detecting the visitor's platform.
- **Features:** one page per home in the app (Pay, Trade, Grow, Together, Ownership, Family and recovery, Security), written for people, not engineers.
- **Help:** getting started, backing up and restoring, fees, safety and scams, troubleshooting, contact.
- **Safety:** how the Safety Vault, review sheets and cancellable sends protect you; how to spot scams.

## xcr-credits.org: the project

Primary action: **Read the whitepaper**.

- **Home:** what Credits is trying to do and the principles behind it; the mainnet date; links to the other three sites.
- **Whitepaper** and **How it works** (consensus, privacy, quantum readiness), from `docs/WHITEPAPER.md`, `docs/CONSENSUS_PONC.md`, `docs/QUANTUM_READINESS.md`.
- **Upgrades and governance**, from `docs/UPGRADES.md`.
- **Roadmap and status.**
- **Security:** how to report a vulnerability, from `docs/SECURITY.md`.
- **Licence and trademark**, from `LICENSING.md` and `TRADEMARK.md`.
- **Brand kit:** logo files, colours, usage rules.

## xcr-credits.dev: developers

Primary action: **Start building**.

- **Home:** three paths: accept payments, build with the SDK, run a node.
- **Quick start:** install, create a practice wallet, send a first payment, in under ten minutes.
- **Accept payments:** pay buttons, invoices priced in dollars or euros and paid in XCR, payment requests (`xcr:` links and QR), merchant reports.
- **SDK reference** (`xcr-sdk`), **RPC reference** (`xcr-net`), **CLI reference** (`xcr-cli`).
- **Run a node:** requirements, install, configure, upgrade (links to `.net` for releases and status).
- Code blocks with copy buttons, a sidebar table of contents and search over the docs.

## xcr-credits.net: the network

Primary action: **Explore the network**.

- **Home:** live stat tiles (latest epoch, finality time, active nodes, circulating supply), network health, latest blocks and transactions.
- **Explorer:** search by transaction, address, `@handle` or epoch; detail pages that respect privacy (private payments show only what the chain shows).
- **Status:** seed nodes and their reachability, upgrade signalling progress, incidents.
- **Validators and nodes:** who runs them, versions, uptime.
- **Releases:** node and app releases with checksums and signatures.

The explorer reads the published `explorer.json` today; it switches to live RPC when public endpoints exist.
