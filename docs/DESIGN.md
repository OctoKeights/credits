# Credits design guide

How Credits Mobile and Credits Desktop look and behave, and why. The colours (the Limitless teal-to-blue gradient, `#0c83ff` actions, the light and dark palettes) and the main page layout (gradient header, balance first, then holdings and activity) stay as they are. Everything else follows from the sources at the end.

## Principles

1. **Money is irreversible, so confirmation is deliberate.** Every action that signs something opens a review sheet first. The sheet shows exactly what will happen, the **full** recipient address in readable groups (a defence against address-poisoning, where scammers plant look-alike addresses that match the first and last few characters), the fee, and the total.
2. **Tell people why they can't continue.** A primary button never just greys out. Its label says what's missing: "Enter an amount", "Not enough XCR", "Not enough liquidity".
3. **One word per action, everywhere.** Send, Receive, Swap, Invest. Not "transfer", "withdraw" or "trade" in some places and "send" in others.
4. **Show state, don't make people remember it.** Network, sync status, the active tab and pending vault withdrawals are always visible where they matter.
5. **Plain language.** No jargon in the main path ("private payment", not "stealth Bulletproof FastPay"). Detail lives one tap deeper.

## Layout

- **Touch targets:** at least 48 × 48 pt (meets iOS 44 pt and Android 48 dp), with at least 8 pt between targets.
- **Spacing:** 4 pt grid. Screen margin 16, card padding 16, 12 between cards, 24 between sections.
- **Safe areas:** content never sits under the status bar, notch, home indicator or gesture bar; the header gradient extends behind the status bar.
- **Navigation:** a bottom tab bar with five labelled tabs that is always visible on top-level screens. The selected tab gets an indicator pill (Material 3) and the accent colour.
- **Sheets:** confirmations slide up from the bottom over a dimmed scrim, with a drag handle, dismissed by Cancel, tapping the scrim, or Back.

## Type

| Role | Size | Weight | Use |
|---|---|---|---|
| Display | 36 | semibold | portfolio balance |
| Title | 22 | semibold | screen titles |
| Headline | 17 | semibold | card titles, list row titles |
| Body | 16 | regular | text and inputs |
| Subhead | 14 | regular | secondary lines |
| Caption | 12 | regular | labels, footnotes |

Amounts use thousands separators and keep every significant digit, with at least two decimals: `1,284.52 XCR`, never `1284.520000 XCR`.

## Colour and contrast

- Text meets WCAG 2.2 AA: 4.5:1 for body text, 3:1 for large text (18 pt, or 14 pt bold) and for icons and control outlines.
- Green and red are never the only signal. Every status also has an icon and words: "↓ Received", "⚠ Failed".
- Appearance follows the phone by default, with Light and Dark as explicit choices.

## Components

- **Quick actions:** four circular buttons with labels under them, on the balance card (the pattern wallets have converged on).
- **List rows:** leading avatar or icon, title and subtitle, trailing value. The whole row is the touch target.
- **Swap:** "You pay" and "You receive" panels with a flip button between them; rate, route, minimum received and slippage in a details panel.
- **Settings:** an inset grouped list with switches for on/off options and segmented controls for choices.
- **Feedback:** short snackbars above the tab bar for results; a spinner with words while something is being signed.

## Desktop

The same rules adapted for a pointer and a larger window: hover states on everything clickable, tooltips for icon-only controls, Enter submits and Escape closes, the review step before sending, and content held to a readable width inside the 2/3 container.

## Sources

- Apple Human Interface Guidelines: [layout](https://developer.apple.com/design/human-interface-guidelines/layout.md), [tab bars](https://developer.apple.com/design/human-interface-guidelines/tab-bars.md), [formatting content](https://developer.apple.com/design/tips)
- Google: [touch target size](https://support.google.com/accessibility/android/answer/7101858), [Material density](https://material.io/design/layout/applying-density.html), [bottom sheets](https://m1.material.io/components/bottom-sheets.html)
- W3C: [What's new in WCAG 2.2](https://www.w3.org/WAI/standards-guidelines/wcag/new-in-22/), [WCAG 2.2 for mobile](https://www.w3.org/TR/WCAG2Mobile)
- Wallets: [ethereum.org DEX design best practice](https://ethereum.org/developers/docs/design-and-ux/dex-design-best-practice/), [Binance.US: before confirming an on-chain transaction](https://support.binance.us/en/articles/15428380-what-to-know-before-confirming-an-on-chain-transaction-in-your-binance-us-web3-wallet), [WalletConnect wallet best practices](https://docs.walletconnect.com/wallets/more/best-practices)
