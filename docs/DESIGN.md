# Credits design system

How Credits Mobile (Android and iPhone), Credits Desktop and the four Credits websites look and behave, and why. This is the brief for the 2026-12 redesign: the apps and sites should feel modern, crisp and calm, and every feature a person can use should have an obvious home.

The brand stays recognisable: the teal-to-blue banner gradient, the Credits mark and the action blue. Everything else (neutrals, type, icons, spacing, components, navigation) is redrawn here.

## 1. Principles

These come from the usability research in the sources (§12). Each one says what it means for Credits.

1. **Money is irreversible, so confirmation is deliberate.** Every action that signs something opens a review sheet first. The sheet says in plain words what will happen ("You send 25.00 XCR to @maria. She receives 25.00 XCR."), shows the **full** recipient address in readable groups (a defence against address poisoning, where scammers plant look-alike addresses that match the first and last few characters), the fee and the total. A first payment to a new recipient says so.
2. **Prevent errors before explaining them** (Nielsen heuristic 5). A primary button never just greys out: its label says what's missing ("Enter an amount", "Not enough XCR"). Inputs validate as you type, and paste is checked before you can continue.
3. **Show state, don't make people remember it** (heuristics 1 and 6). Network, sync, pending and final, vault withdrawals in progress and held payments are visible where they matter, with a word and an icon, never colour alone.
4. **One word per action, everywhere** (heuristic 4). Send, Receive, Swap, Invest, Request. The same word in the apps, on the websites and in help.
5. **Plain language first, detail one tap deeper** (progressive disclosure). The main path never shows protocol names. "Private payment", not the cryptography behind it. Advanced detail sits behind "Details" or in Advanced.
6. **Few choices at each level** (Hick's law). Five top-level destinations on a phone, a grouped sidebar on desktop. Features are grouped by what a person is trying to do, not by how they're built.
7. **Big, near, obvious primary actions** (Fitts's law). On phones the main action sits in the thumb zone at the bottom; destructive actions are never next to the primary button.
8. **Safety without fear.** Warnings are specific and rare, so they're read. Generic "be careful" banners are banned. A security checkup shows what's done and what's left instead of nagging.
9. **Respect the platform.** Android feels like Android (Material 3), iPhone like iPhone (Human Interface Guidelines), desktop like a desktop app (keyboard, hover, resizable panes).
10. **Ours, not borrowed.** We study other wallets and chains as research, but features, words and visuals are Credits' own.

## 2. Brand and colour

Tokens live in `crates/xcr-ui` (apps) and `web/shared/credits.css` (websites). Names and values match in both.

### Brand

| Token | Value | Use |
|---|---|---|
| `brand-teal` | `#1888b8` | gradient start: the top of the logo's outer shield |
| `brand-blue` | `#094d8e` | gradient end: the bottom of the logo's outer shield |
| `brand-gradient` | vertical, `brand-teal` at the top → `brand-blue` | balance card, website heroes, app icon. One gradient surface per screen at most |
| `accent-yellow` | `#ffffff` | the one call to action on a gradient, a white button with `#0b5eaa` text (the name is historical) |

### The mark

The Credits logo is the shield mark: a two-layer shield with the Credits symbol, the Double-Bar V, in white, and nothing behind it. The outer shield runs from `#1888b8` at the top to `#094d8e` at the bottom; the inner shield runs the other way, from `#0b5eaa` at the top to `#2090c1` at the bottom (`xcr_ui::MARK_OUTER` and `MARK_INNER`). The symbol's bars cross its arms by the same short amount, so the upper bar is longer. The mark is drawn full height and stretched 1.2025× sideways (`xcr_ui::MARK_STRETCH`), so it fills the same square as the circular coin icons beside it; the white symbol keeps at least 3.6:1 contrast everywhere on the inner shield. The same artwork is the app icon, the favicon and the ticker icon exchanges and wallets show for XCR. Sources and exports live in `assets/brand/` (see its README); the apps draw it with `xcr_ui::paint_mark` / `xcr_ui::mark`. Below 48 px use `credits-mark-small.svg`, whose shield fills more of its canvas. The symbol has one geometry everywhere (line width 10 units against a 62-unit-tall V, bars at 20 and 38 units below its top), so its lines and the gap above the V's point scale in proportion at every size. In the mark the symbol is drawn at 1.25× that geometry and centred vertically: the gap from its arms to the inner shield's top edge equals the gap from its point to the inner shield's point. Never recolour, outline or crop it, and don't put it on the brand gradient, where the shield disappears (use the white symbol there); the symbol alone (`credit-symbol.svg`) is for text and one-colour uses.

### Action blue

The brand colours come from the logo: gradients use its outer shield, buttons and links its inner shield. The original turquoise `#1bb6c3` and action blue `#0c83ff` are retired; white text on them fell below WCAG AA (2.5:1 and 3.7:1). Now:

| Token | Light | Dark | Contrast |
|---|---|---|---|
| `primary` (fills, links) | `#0b5eaa` | `#4aa8de` | 6.6:1 with white text; 6.6:1 on the dark surface |
| `primary-hover` | `#094d8e` | `#73bce6` | |
| `primary-soft` (tinted chip / icon tile) | `#e8f0f9` | `#12304d` | |
| `on-primary` (text and icons on a primary fill) | `#ffffff` | `#06121f` | dark mode's brighter blue needs dark text to pass AA |

### Neutrals

| Token | Light | Dark |
|---|---|---|
| `bg` (app canvas) | `#f4f6fa` | `#0b1220` |
| `surface` (cards, sheets) | `#ffffff` | `#121a2b` |
| `surface-raised` (menus, popovers) | `#ffffff` | `#18223a` |
| `surface-sunken` (inputs, wells) | `#eef2f8` | `#0e1626` |
| `border` | `#e3e8f0` | `#26324a` |
| `border-strong` (control outlines, 3:1) | `#808b9e` | `#616e89` |
| `text` | `#0f172a` | `#e7ecf5` |
| `text-muted` | `#5b6678` (5.8:1) | `#9ba7bd` (7.2:1) |
| `text-faint` (captions only, ≥ 4.5:1) | `#636d7f` | `#8794ab` |

### Status

Status always pairs colour with an icon and a word.

| Token | Light | Dark | Word and icon |
|---|---|---|---|
| `success` | `#0e7c4e` | `#34d399` | "Received", check |
| `warning` | `#a95500` | `#fbbf24` | "Pending", clock; "Check this", alert |
| `danger` | `#c8261b` | `#f87171` | "Failed", "Cancelled", x-circle |
| `info` | = `primary` | = `primary` | info |

Each also has a `-soft` background for chips (about 10% tint in light, 18% in dark).

Every pair promised here (text tones and status colours on every surface and on their own `-soft` tint, `on-primary` on `primary`, `border-strong` at 3:1, white on the balance card's dimmed gradient) is checked by a unit test in `crates/xcr-ui` (`every_promised_pair_meets_its_contrast`), so a token change that breaks AA fails the build.

### Appearance

Follows the device by default; Light and Dark are explicit choices in Settings. Dark is not an inverted light theme: surfaces get lighter as they rise, and shadows are replaced by borders.

## 3. Type

**Inter** (SIL Open Font Licence) everywhere, embedded in the apps and self-hosted on the websites, so a phone, a PC and a browser show the same letterforms. **JetBrains Mono** (OFL) for addresses, keys and hashes only.

| Role | Size / line | Weight | Use |
|---|---|---|---|
| Display | 40 / 44 | 650 | portfolio balance |
| Title 1 | 28 / 34 | 650 | screen titles on desktop and websites |
| Title 2 | 22 / 28 | 600 | screen titles on phones, sheet titles |
| Headline | 17 / 24 | 600 | card titles, list row titles |
| Body | 16 / 24 | 400 | text and inputs |
| Subhead | 14 / 20 | 400–500 | secondary lines |
| Caption | 12 / 16 | 500 | labels, footnotes, chips |

- **Amounts use tabular figures** so columns of numbers line up and balances don't jitter as they update. egui cannot switch OpenType features, so the apps embed an Inter build with tabular figures frozen in (allowed by the OFL as a renamed derivative, e.g. "Credits Inter").
- Amounts use thousands separators, keep every significant digit and show at least two decimals: `1,284.52 XCR`, never `1284.520000 XCR`. The balance shows the currency code smaller than the number.
- Text sizes follow the system setting (Dynamic Type on iPhone, font scale on Android, browser zoom on the web) up to 200% without clipping.

## 4. Space, shape, depth, motion

- **Spacing:** 4-point grid: 4, 8, 12, 16, 20, 24, 32, 40, 56. Phone screen margin 16 (20 on larger phones); card padding 16; 12 between cards; 24 between sections. Desktop content gutter 24–32.
- **Corner radius:** 8 for controls and chips, 14 for cards, 20 for sheets and the balance card, full pill for segmented controls and tags.
- **Depth:** light mode uses two soft shadows (`0 1px 2px rgba(15,23,42,.06)` for cards, `0 8px 24px rgba(15,23,42,.12)` for sheets and menus). Dark mode uses a 1 px `border` instead of shadows.
- **Motion:** 150–250 ms, ease-out in and ease-in out; sheets slide, lists don't bounce. Balances count to new values once, never loop. Everything honours the system "reduce motion" setting.
- **Touch targets:** at least 48 × 48 pt on phones with 8 pt between targets (meets iOS 44 pt, Android 48 dp and WCAG 2.5.8). Pointer targets on desktop at least 32 px tall.

## 5. Icons and imagery

- One outline icon set, **Phosphor** (MIT), at 20 and 24 px with a 1.5 px stroke, filled variant for the selected tab. Emoji are no longer used as icons: they render differently on every OS and look blurry next to text.
- Every icon-only control has a tooltip (desktop, web) and an accessible label (all platforms).
- Token avatars: the token's own icon when known, otherwise a coloured circle with its first letter (`xcr_ui::token_color`).
- People: an initial in a soft-tinted circle, or the `@handle`'s first letter. No stock photography in the apps.
- Illustrations (empty states, onboarding, websites): simple geometric shapes in brand colours, drawn for Credits.

## 6. Components

Built once in `xcr-ui` and once in `web/shared/credits.css`; screens use these instead of hand-drawing. The app versions are rendered in light and dark at phone and desktop density in `crates/xcr-ui/tests/snapshots/gallery_*.png` (`cargo run -p xcr-ui --example gallery` shows them live).

| Component | Rules |
|---|---|
| **Balance card** | Gradient surface. Total in XCR (Display), the fiat estimate under it, available vs. in vault, hide-balance eye. Quick actions below: Send, Receive, Swap, Scan, as labelled round buttons. |
| **Stat tile** | Label, value, optional change with arrow and words, optional sparkline; a tinted icon tile on the right. For desktop overview rows and the network site. |
| **Card** | `surface`, radius 14, padding 16, optional header with title and one text action ("See all"). |
| **List row** | Leading avatar or icon tile, title and subtitle, trailing value and status chip. The whole row is the target; a chevron only when it opens a new screen. |
| **Activity row** | Direction icon + words ("Received from @sam", "Swap XCR → USDC"), time, signed amount, status chip when not final. Grouped by day. |
| **Buttons** | Primary (filled), Secondary (tinted), Tertiary (text), Destructive (danger outline, filled only inside its own confirmation). Height 48 on phones, 36–40 on desktop. One primary per screen. |
| **Segmented control** | Pill track for 2–4 peer views (Swap / Orders / Other coins / Cash; Week / Month / Year). |
| **Inputs** | Label above, helper or error below, never placeholder-only. Amount input: big number, currency switch (XCR ⇄ fiat), "Max" chip, available balance under it. Recipient input: paste, scan, contacts; recognises `@handles`, addresses and payment requests. |
| **Review sheet** | Bottom sheet on phones (drag handle, medium and full detents), centred dialog on desktop. Plain-language summary, full address in groups, fee, total, "first time paying this address" note, hold-to-confirm or biometric on phones. |
| **Status chip** | Soft-tinted, icon + word: Pending, Confirmed, Held, Cancelled, Failed, Expires in 2 h. |
| **Banners** | Inline, inside the card they're about. Info, warning and danger variants, each with one action. |
| **Snackbar / toast** | Result of an action, 4 s, above the tab bar, with Undo where an undo exists (e.g. cancellable sends). |
| **Empty state** | Small illustration, one sentence on what goes here, one action. |
| **Loading** | Skeletons in the shape of the content; a spinner with words only while signing or proving. |
| **Steps** | For multi-step flows (cash trades, recovery setup, cross-chain swaps): a numbered stepper with the current step, what happens next and who acts. |
| **QR** | Quiet zone, rounded frame, Credits mark in the centre only when error correction allows it; copy and share buttons under it; address in groups under that. |

## 7. Information architecture

Features are grouped by what someone is trying to do. When a feature is added, it goes into one of these homes; it doesn't get a new tab.

| Home | What's there |
|---|---|
| **Home** | Balance card and quick actions; things that need you ("2 held payments to review", "Vault withdrawal ready on Thu", "Back up your phrase"); holdings; recent activity. |
| **Pay** | Send; Receive (QR, `@handle`, payment requests); Request and invoices (priced in dollars or euros, paid in XCR); pay buttons; pre-signed and cancellable sends; payment lanes; contacts and handles; merchant tools and compliance reports. |
| **Trade** | Swap (best of pool and order book); limit orders and the book; other coins (cross-chain swaps and their status); cash (P2P bank-transfer trades step by step); converting payments and bundles. |
| **Grow** | Pool liquidity; the 24-hour Safety Vault; on desktop, earnings from mining and proving. |
| **You** (phone) / sidebar groups (desktop) | Together (held payments, group pledges, polls, burn receipts); Ownership (deeds, endorsements, deposit filter); Family and recovery; Security checkup; Offline and connectivity; Settings (appearance, currency, network, lock, licences); Advanced (privacy controls, node). |

Every feature must be reachable in at most three taps or clicks from launch, and findable by search on desktop.

## 8. Phones (Android and iPhone)

One Rust codebase (`crates/xcr-mobile`), two platform feels.

- **Navigation:** a bottom bar with five labelled destinations: Home, Pay, Trade, Grow, You. Selected item: filled icon, accent colour and an indicator pill. Always visible on top-level screens; hidden in flows and sheets. A Scan button sits in the Home header.
- **Edge to edge:** content scrolls behind translucent system bars; nothing interactive sits under the status bar, notch, home indicator or gesture bar.
- **Back:** Android predictive back and iOS swipe-from-edge both close sheets and pop screens. Every flow can be left without losing typed input.
- **Sheets:** confirmations and pickers are bottom sheets with a scrim; Cancel, scrim tap and Back all close them.
- **Biometrics:** unlocking and confirming large payments use Face ID / Touch ID / Android BiometricPrompt, with the PIN as the fallback.
- **Haptics:** a light tick on selection changes, a success pattern after a confirmed send, a warning pattern on a refused action. Off when the system turns haptics off.
- **Onboarding:** three short screens (what Credits is, private by default, your phrase is your account), then create or restore. Backing up the phrase is nudged from Home until done, not forced before the first look; verifying it never relies on memory alone (WCAG 3.3.8).

## 9. Desktop

Same rules, adapted for a pointer, a keyboard and a large window. The layout takes inspiration from modern admin dashboards (left navigation, stat tiles across the top, cards in a grid), redrawn in Credits' own style.

- **Shell:** a left sidebar (240 px, collapsible to 72 px icons) with grouped sections: **Overview** (Home, Activity), **Money** (Pay, Trade, Grow), **Community** (Together, Ownership), **Earn** (Mining and proving, Node), **Account** (Security and recovery, Settings, Advanced). A top bar with search / command palette (Ctrl+K / ⌘K), the network and sync pill, hide balances and lock.
- **Home:** a row of stat tiles (portfolio, available, in vault, earned this week), then a two-column grid: activity and holdings on the left; things that need you, market and earnings chart on the right. Collapses to one column under 1100 px.
- **Keyboard:** every action reachable by keyboard with a visible focus ring; Enter submits, Escape closes, shortcuts listed in the command palette.
- **Hover:** hover states on everything clickable; tooltips on icon-only controls; tables have sticky headers and sortable columns.
- **Width:** text held to about 72 characters; forms to 560 px.

## 10. Websites

Four sites with one look, defined in [`docs/WEBSITES.md`](WEBSITES.md): **xcr-credits.com** (the product), **xcr-credits.org** (the project), **xcr-credits.dev** (developers), **xcr-credits.net** (the live network). Static HTML and one shared stylesheet, no trackers and no third-party scripts.

## 11. Accessibility checklist (WCAG 2.2 AA)

- Contrast: 4.5:1 for text, 3:1 for large text, icons and control outlines, in both themes.
- Target size 2.5.8; focus visible and never hidden behind sticky bars (2.4.11).
- No meaning by colour alone; status chips always have a word.
- Every control has an accessible name (egui AccessKit labels; `aria-label` on the web).
- No dragging-only actions (2.5.7): sliders have a text field or steppers.
- Accessible authentication (3.3.8): phrase verification can be done by choosing words, not only by recall, and paste is allowed into password and phrase fields.
- Consistent help (3.2.6): Help sits in the same place on every screen and every site.
- Text scales to 200%; reduce-motion honoured.

## 12. Sources

Research only. Credits takes the lessons, not the products' names or features.

- Usability: Nielsen Norman Group, [10 usability heuristics](https://www.nngroup.com/articles/ten-usability-heuristics/), [progressive disclosure](https://www.nngroup.com/articles/progressive-disclosure/), [Fitts's law](https://www.nngroup.com/articles/fitts-law/), [Hick's law](https://lawsofux.com/hicks-law/); IxDF, [progressive disclosure](https://ixdf.org/literature/topics/progressive-disclosure)
- Platforms: Apple [Human Interface Guidelines](https://developer.apple.com/design/human-interface-guidelines) (layout, tab bars, sheets, Dynamic Type); Google [Material 3](https://m3.material.io/) (navigation bar, bottom sheets, predictive back, edge-to-edge); [touch target size](https://support.google.com/accessibility/android/answer/7101858)
- Accessibility: W3C, [What's new in WCAG 2.2](https://www.w3.org/WAI/standards-guidelines/wcag/new-in-22/), [WCAG 2.2 for mobile](https://www.w3.org/TR/WCAG2Mobile)
- Fintech: Markswebb, [information overload in banking apps](https://markswebb.com/insights/information-overload-in-ux/) and [onboarding patterns](https://markswebb.com/insights/onboarding-ux/); LogRocket, [fintech UX examples](https://blog.logrocket.com/ux-design/great-examples-fintech-ux)
- Wallets: [ethereum.org DEX design best practice](https://ethereum.org/developers/docs/design-and-ux/dex-design-best-practice/), [WalletConnect wallet best practices](https://docs.walletconnect.com/wallets/more/best-practices), [Mercuryo: don't confuse non-web3 people](https://mercuryo.io/explore/learn/stop-confusing-non-web3-people-the-dos-amp-donts-for-crypto-wallets), [Turnkey: wallet design strategies](https://www.turnkey.com/blog/5-crypto-wallet-design-strategies)
- Visual inspiration: the W3CRM Tailwind admin template (DexignZone), for its sidebar, stat-tile and card-grid layout. Used as a reference only; no code or assets are copied.
