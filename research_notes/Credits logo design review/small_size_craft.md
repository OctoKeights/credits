# Small-size craft: making the Credits (XCR) mark work at every size and in every context

Research date: 2026-12-01. Mark under review: two-layer shield (outer 135° gradient #1bb6c3 teal to #0d6ac3 blue; inner layer white at 16% opacity, inset) carrying a white "Double-Bar V" (square caps, sharp mitred point, stroke ~12.5 units in a 188-unit-tall shield). Contexts: iOS/Android app icon, favicon, exchange ticker icon (often circle-cropped, 16–32 px), tray icon, GitHub avatar on #0b1220.

Contrast figures below were computed locally with the WCAG 2.x relative-luminance formula (sRGB, (L1+0.05)/(L2+0.05)); they are calculations, not sourced figures. "Inner layer" colour = 16% white composited over the outer colour.

| Background point | Hex | White symbol on it | 16% inner layer colour | Inner vs outer | White on inner layer | Colour vs #0b1220 |
|---|---|---|---|---|---|---|
| Teal end | #1bb6c3 | 2.46:1 | #3fc2cd | 1.15:1 | 2.14:1 | 7.60:1 |
| Gradient midpoint | #1490c3 | 3.62:1 | #3aa2cd | 1.25:1 | 2.90:1 | 5.18:1 |
| Blue end | #0d6ac3 | 5.43:1 | #3482cd | 1.35:1 | 4.02:1 | 3.45:1 |

Relative luminance: teal Y = 0.376, blue Y = 0.143. White on #0b1220 = 18.72:1.

Geometry at small sizes (calculated, assuming the shield's 188-unit height fills the pixel height): 1 unit = 0.085 px at 16 px, 0.128 px at 24 px, 0.170 px at 32 px, 0.255 px at 48 px. So the 12.5-unit stroke is about 1.06 px at 16 px, 1.6 px at 24 px, 2.1 px at 32 px and 3.2 px at 48 px. A gap needs about 11.75 units to be 1 full pixel at 16 px, 5.9 units at 32 px and 3.9 units at 48 px. Since the triangular gap is already sub-pixel at 48 px, it is under about 4 units today. In circle-cropped ticker use the shield is smaller than the canvas, so these numbers get worse.

---

## 1. Responsive / size-specific logo practice (optical sizes)

### Takeaway
Optical sizing is a long-established type-design practice: small cuts get thicker thin strokes, less contrast, more open counters and apertures, wider spacing and simpler detail, while large cuts carry the fine refinements. Logo systems apply the same idea through tiered "full / compact / icon" variants with stated minimum sizes. I found few official brand documents that publish a separate small-size *drawing* of a symbol. Most publish a simplified *variant* plus a minimum size.

### Cited Findings
- Small (body) optical sizes "tend to have less stroke contrast, more open and wider spacing, and a taller x-height" than display sizes. Display designs "break up or clog" at small sizes. — [Google Fonts Knowledge: optical sizes](https://fonts.google.com/knowledge/glossary/optical_sizes); [Google Fonts: optical size axis](https://fonts.google.com/knowledge/glossary/optical_size_axis)
- Historically, punchcutters opened counters, thickened thin strokes, widened spacing and simplified fine detail for small sizes. Small type is "sturdier and simpler, with more consistent stroke widths, larger counters." — [Adobe Design: The old typography is new again](https://adobe.design/ideas/the-old-typography-is-new-again); [Type Network: Inside the fonts: optical sizes](https://typenetwork.com/articles/inside-the-fonts-optical-sizes)
- Digital fonts scale to any size, but "the shapes may not work optimally for every size." Variable fonts with an optical-size axis give a continuous range. — [Monotype: What is optical sizing](https://enterprise.monotype.com/resources/articles/what-is-optical-sizing-and-how-can-it-help-your-brand)
- Responsive-logo guidance: shrinking a complex logo makes small details unrecognisable and small type unreadable. Systems define full, compact and icon tiers, each with a minimum size found by testing on real screens and in print and then recorded in the guidelines. — [Smashing Magazine: Prepare your logo for responsive design](https://www.smashingmagazine.com/2016/04/logo-design-responsive-websites/); [JustCreative: designer's guide to responsive logos](https://justcreative.com/the-designers-guide-to-responsive-logos/); [Relevant Audience: responsive logo tiers](https://www.relevantaudience.com/web-design/responsive-logo/)
- Mozilla: the Mozilla icon comes as a two-colour black/white version, a one-colour black version and a one-colour white version. It is "bold enough to be legible at even small sizes" but has a stated minimum size. Assets must be used at recommended sizes and not recreated. — [Mozilla brand: Mozilla identity](https://www.mozilla.org/styleguide/identity/mozilla/branding/)
- Firefox (archived guideline): the logo should not appear on screen smaller than 24 px tall, "except for system icons that demand smaller sizes", nor smaller than 3/8" in print. The current guidelines say to avoid the stacked logo at small sizes. — [Mozilla archive: Firefox identity guidelines](https://www-archive.mozilla.org/foundation/identity-guidelines/firefox); [Mozilla: Firefox branding](https://www.mozilla.org/en-US/styleguide/identity/firefox/branding/)
- Firefox's logo moved to flatter, textureless versions over successive redesigns. The 2013 redesign was optimised to be crisper on small and low-resolution screens. — [Wikipedia: Firefox logo](https://wikipedia.com/wiki/Firefox_logo); [Creative Bloq: how the new Firefox logo was designed](https://creativebloq.com/web-design/new-firefox-logo-6133412)
- Instagram: the glyph has a minimum size of 29×29 px, clear space of half the glyph's size on all sides, and is offered as a gradient version and as black or white (or one solid colour). — [Meta brand resources: Instagram icons](https://about.meta.com/brand/resources/instagram/icons); [Meta: Instagram brand assets](https://www.meta.com/brand/resources/instagram/instagram-brand/)
- Favicon advice from a widely cited guide: shrink the 32×32 to 16×16 and check legibility. If it blurs, "ask your designer for a tailored tiny version of the logo" and include it as a second layer in the ICO. — [Evil Martians: How to Favicon (updated 2026-01-21)](https://evilmartians.com/chronicles/how-to-favicon-in-2021-six-files-that-fit-most-needs)

### Inferences
- The Credits small variant only crops tighter. By optical-size logic, a real small cut should also change the drawing: thicker V and bars relative to the shield, the gap either removed or opened, and the 16% inner layer dropped.
- A three-tier system fits the mark: (a) Display, at 128 px and up and in print (full two-layer shield, gradient, fine gap); (b) Text/UI, at about 32–96 px (no inner layer, heavier stroke, gap opened to at least 1 px or closed); (c) Micro, at 16–24 px (pixel-fitted, flat colour, simplest symbol), each with a stated minimum size as Mozilla and Instagram do.

### Gaps
- I could not reach official brand-centre pages that document small-size symbol redraws for Apple, Google, Mastercard, Slack, Stripe or Coinbase within the tool budget. Claims about those brands' optical variants are unsourced and left out. (The Mastercard result found only said its identity was "simplified and modernized"; no small-size spec.)
- No crypto project (BTC, ETH, etc.) small-size variant documentation was found.
- The Viget "Responsive Logos Part 1" article was rate-limited (HTTP 429) and not read.

---

## 2. Optical correction: weight compensation, gap opening, pixel-grid fitting

### Takeaway
At 16–32 px the renderer, not the designer, decides what survives. Edges that fall partway across a pixel become grey anti-aliased pixels, so thin strokes, diagonals and small gaps blur or fill in. Professional small icons are hand-fitted: straight edges snapped to whole pixels, stroke widths chosen as whole pixel counts, and detail removed rather than shrunk.

### Cited Findings
- Blurry small icons come from "anti-aliasing kicking in when the edge of the icon only partly covers a pixel". Designs built on very thin lines are "hard to align with pixel grid." — [Mozilla Bugzilla 1704274: Proton icons appear blurry](https://bugzilla.mozilla.org/show_bug.cgi?id=1704274)
- Small-resolution icon designers use "pixel hinting": every line is positioned on pixel boundaries, and anti-aliasing is used judiciously rather than automatically. — [GoWin Tools: the 16×16 favicon story](https://gowintools.pages.dev/blog/16x16-favicon-story/) (vendor blog; treat as practitioner opinion)
- Use whole-pixel stroke widths aligned to the grid. Even widths sit cleanly on grid lines, and odd widths work when centred on pixels. — [Icons8: make pixel-perfect icons](https://blog.icons8.com/articles/make-pixel-perfect-icons/amp)
- Illustrator's pixel snapping aligns straight edges but "curved lines and diagonal lines are not improved." — [Adobe: pixel perfect](https://helpx.adobe.com/ee/illustrator/how-to/pixel-perfect.html)
- Apple: "avoid extremely thin line weights and sharp corners, because they tend to lose detail and crispness in smaller icon sizes at lower resolutions." — [Apple HIG: App icons](https://developer.apple.com/design/human-interface-guidelines/app-icons.md)
- WCAG notes that anti-aliasing can make thin lines look fainter than their nominal colour. Contrast is judged on specified colours, which shows the perceived loss is real but not captured by the ratio. — [W3C Understanding 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)

### Inferences
- **Stroke weight.** At 16 px the 12.5-unit stroke is about 1.06 px, and on the V's diagonals it renders as a soft 1–2 px grey smear. A micro cut should make the bars exactly 2 px (horizontal, so they can be pixel-snapped) and make the V diagonals visually as heavy. Diagonals look lighter than horizontals of the same nominal width once anti-aliased, so give them about 10–20% extra. Equivalent in shield units at 16 px: bars ≈ 23.5 units, about double the current 12.5.
- **The triangular gap.** A gap needs at least one fully clear pixel at the rendered size to read as a gap. A sub-pixel gap renders as a lighter blur, which looks like a printing defect rather than a feature. Rule of thumb: 1 px minimum, 2 px preferred, at the smallest size where the gap is kept. For this mark: either (a) close it in the Text/Micro cuts, letting the lower bar merge into the V point as a solid, or (b) open it like an ink trap, moving the lower bar up or shortening the point so the gap is ≥ 6 units for 32 px use and ≥ 12 units for 16 px use. Option (a) is safer below 32 px.
- **Sharp mitred point.** Apple's guidance against sharp corners applies to it. At small sizes the long mitre spike thins to sub-pixel and visually shortens the V. Options: blunt the mitre (bevel or a small flat at the tip, as type designers do with "ink-trap"-style corrections) in the small cuts, or extend the point slightly as overshoot so it reads as reaching the same baseline as the bars.
- **Optical centring.** A V with bars is top-heavy: the mass sits high and the point is narrow. In a shield whose own mass narrows downward, the geometric centre will read as too high. Nudge the symbol down slightly (judge by eye, typically a few percent of height) and check at 16, 32 and 180 px separately.
- **Square caps.** Square caps on the bars help: horizontal ends can be pixel-snapped. Keep them.
- **Pixel-fit the 16 and 32 px masters by hand** as separate PNG layers inside favicon.ico, rather than letting the browser downscale an SVG.

### Gaps
- I found no authoritative published "minimum gap width" number (for example from a type foundry or OS icon team). The 1 px / 2 px rule above is an inference from how anti-aliasing works, not a sourced standard.

---

## 3. Gradients vs flat colour; one-colour, monochrome and knockout versions

### Takeaway
Major gradient marks (Instagram, Firefox lineage) always ship flat one-colour versions alongside the gradient, and app platforms now *require* single-colour artwork (Android's monochrome layer, Apple's mono, tinted and clear appearances). Gradients are acceptable as a background fill but should not carry meaning.

### Cited Findings
- Instagram ships the gradient glyph plus black and white versions, and allows recolouring to one solid colour if nothing else changes. — [Meta: Instagram icons](https://about.meta.com/brand/resources/instagram/icons)
- Mozilla's icon has two-colour, one-colour black and one-colour white versions. — [Mozilla identity](https://www.mozilla.org/styleguide/identity/mozilla/branding/)
- Apple: a gradient background is acceptable but must "respond well to system lighting effects". Icon Composer generates solid and gradient backgrounds itself. — [Apple HIG: App icons](https://developer.apple.com/design/human-interface-guidelines/app-icons.md)
- Android 13+ themed icons tint a single `monochrome` layer with wallpaper-derived colours. Since Android 16 QPR 2 the OS auto-themes apps that don't supply one, so the brand loses control unless it provides its own. — [Android: Adaptive icons](https://developer.android.com/develop/ui/views/launch/icon_design_adaptive)
- An SVG favicon can carry its own dark-mode variant via `@media (prefers-color-scheme: dark)` inside the SVG. — [Evil Martians: How to Favicon](https://evilmartians.com/chronicles/how-to-favicon-in-2021-six-files-that-fit-most-needs)

### Inferences
- Required set for Credits:
  1. Full colour (gradient shield + white symbol).
  2. Flat colour: shield in one solid blue, with the symbol on top meeting at least 3:1 (#0d6ac3 gives 5.43:1). This is the default for ≤ 32 px, print-cheap use and tray icons.
  3. One-colour positive: a single-ink shield with the symbol knocked out (black on light, brand blue on light).
  4. One-colour reversed: a white shield with the symbol knocked out, for dark backgrounds, GitHub avatars and photography.
  5. Symbol only, no shield: the Double-Bar V as a currency glyph for inline text, tickers and price UIs.
  6. Single-line, no-gradient artwork for embroidery, engraving and foil: no 16% layer, no gradient, and the gap closed or widened to suit the process minimums.
- The 16% inner layer cannot exist in any one-colour reproduction. In a single-ink version it must either disappear or become a drawn outline or inset. Decide this now so all variants stay consistent with each other.
- Because teal (Y 0.376) and blue (Y 0.143) differ strongly in luminance, a greyscale conversion turns the gradient into a noticeable light-to-dark ramp. The symbol's contrast then varies across its length, which is another reason to keep gradients out of small and mono variants.

### Gaps
- No official Firefox flat or monochrome icon specification was found. The Mozilla and Instagram examples stand in for it.

---

## 4. Low-contrast inner layer (white at 16% over the gradient)

### Takeaway
The inner layer is 1.15–1.35:1 against the outer shield, well under any perceptibility or accessibility threshold. It disappears at small sizes, under JPEG/WebP compression and in tinted or mono renderings. It also lowers the contrast of the white symbol (teal-end symbol contrast drops from 2.46 to 2.14:1). Trust Wallet explicitly asks projects to avoid transparency inside the logo.

### Cited Findings
- WCAG 1.4.11 sets 3:1 for graphical objects required to understand content. Decorative parts are exempt. — [W3C Understanding 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)
- Trust Wallet listing requirements: avoid transparency *inside* the logo, "as the color beneath the transparent layer is changing", and use transparency only outside it. — [Trust Wallet developer docs: listing requirements](https://developer.trustwallet.com/listing-new-assets/requirements) (via search snippet; the page redirected on direct fetch)
- Apple: "dark icons are more subdued, and clear and tinted icons are even more so." Icons must remain "visible, legible, and recognizable" in every appearance. — [Apple HIG: App icons](https://developer.apple.com/design/human-interface-guidelines/app-icons.md)
- Apple: when the system auto-segments a bitmap icon it applies Liquid Glass only to "large, simple shapes", not to "smaller, more complex elements … like text and thin lines". Designers should vary opacity on separate foreground layers in Icon Composer and avoid baking in effects. — [Apple HIG: App icons](https://developer.apple.com/design/human-interface-guidelines/app-icons.md)

### Inferences
- At 1.15–1.35:1 the inner layer is decoration. It cannot carry identity, and the identity must not depend on it. At about 16–32 px it will not be seen at all, or will appear as a muddy halo after compression.
- With a translucent layer, a 256×256 PNG for Trust Wallet would contain semi-transparent pixels *inside* the logo if exported with alpha. Flatten it to opaque colour before export.
- On Apple platforms, the 16% white layer is effectively a hand-made glass effect. Under iOS 26+ it competes with system specular and translucency. Better: supply the outer shield, inner shield and symbol as separate layers in Icon Composer and let the system's glass treatment do the work. Or drop the inner layer from the app-icon artwork.
- Recommendation: keep the inner layer for Display use only (≥ 128 px, marketing, print), drop it from every variant ≤ 96 px, and never bake it into exchange or wallet PNGs.

### Gaps
- No published research quantifies how JPEG/WebP quality settings erase low-contrast tonal layers. The compression claim is an inference from the 1.15–1.35:1 figures.

---

## 5. App icon platform rules (Apple, Android, favicons, PWA)

### Takeaway
Every major platform now masks the icon itself (squircle, circle, rounded square), adds its own lighting and shadow, and demands a single-colour or tinted rendering. Artwork must be supplied unmasked, full-bleed or keyline-placed, layered, and with no baked-in effects.

### Cited Findings
**Apple (HIG, last changed 28 Oct 2026; Liquid Glass guidance refined 8 Jun 2026)** — [Apple HIG: App icons](https://developer.apple.com/design/human-interface-guidelines/app-icons.md)
- iOS, iPadOS and macOS icons use a 1024×1024 px square layout. The system masks the rounded corners. watchOS uses 1088×1088, visionOS 1024×1024 (circular mask).
- Appearances: default, dark, clear light, clear dark, tinted light and tinted dark. The system auto-generates any you don't provide.
- Icons are a background layer plus one or more foreground layers, built in Icon Composer. Icon Composer annotates "default, dark, and mono appearance variants." Liquid Glass (specular, refraction, translucency) applies per layer or group.
- Supply "square layers"; "providing layers with pre-defined masking negatively impacts specular highlight effects and makes edges look jagged."
- Prefer clearly defined edges and vector (SVG/PDF) layers. Avoid soft or feathered edges.
- "Let the system handle blurring and other visual effects": no baked specular highlights, drop shadows, bevels or glows.
- "Embrace simplicity … a minimal number of shapes"; "fine visual features might look busy … details may be hard to discern at smaller sizes."
- "Keep your icon's features consistent across appearances." For dark mode, use the light icon as the basis, avoid excessively bright images; "color backgrounds generally offer the greatest contrast in dark icons."
- If you supply a flat bitmap, the system tries to segment it into two layers itself.
- A WWDC26 session summary (via search) recommends one grayscale "mono" annotation to drive the clear and tinted modes. — [WWDC26 session 8012](https://developer.apple.com/videos/play/wwdc2026/8012/); [Icon Composer](https://developer.apple.com/icon-composer/)

**Android adaptive and themed icons** — [Android: Adaptive icons](https://developer.android.com/develop/ui/views/launch/icon_design_adaptive)
- Foreground and background layers, each 108×108 dp. The inner 66×66 dp is the safe zone that is never clipped. The outer 18 dp per side is reserved for masks and parallax.
- The logo should be at least 48×48 dp and must not exceed 66×66 dp.
- An optional `monochrome` layer enables themed icons (Android 13+). From Android 16 QPR 2 the system auto-themes apps without one.
- No masks or background shadows in the layers. Vectors preferred.

**Google Play store icon** — [Google Play icon design specifications](https://developer.android.com/google-play/resources/icon-design-specifications)
- 512×512 px, 32-bit PNG, sRGB, max 1024 KB, full square. Play applies a corner radius equal to 30% of icon size and its own shadow.
- If the logo's shape is critical (as a shield is), place it on the keyline grid rather than forcing it full-bleed. Use an opaque brand background; transparency shows Play's UI colour.

**Favicons and PWA** — [Evil Martians: How to Favicon](https://evilmartians.com/chronicles/how-to-favicon-in-2021-six-files-that-fit-most-needs); [web.dev: Maskable icons](https://web.dev/articles/maskable-icon)
- Minimal set: `favicon.ico` (32×32, optional 16×16 layer, with `sizes="32x32"` to avoid a Chrome bug); `icon.svg` with a built-in dark-mode `@media` rule; `apple-touch-icon.png` 180×180 with about 20 px padding and an opaque background; manifest icons at 192, 512 and 512 maskable.
- Maskable safe zone: a centred circle of radius 40% of width (80% diameter). The outer 10% may be cropped.
- Do not mark one icon `"any maskable"`. Supply separate `any` (transparent, unpadded, favicon-like) and `maskable` (padded, full-bleed background) icons.

### Inferences
- The shield is a shape-critical logo. On every masked platform (iOS squircle, Android circle or squircle, Play's 30% radius, PWA maskable circle), place the shield inside the safe area on a full-bleed background. Do not let the mask cut the shield. Background candidate: a flat dark (#0b1220) or brand-blue square. White symbol on blue (5.43:1) or the full shield on dark (shield edge vs #0b1220 is 3.45:1 at the blue end) both work.
- An Android `monochrome` layer and Apple mono annotation should be a purpose-built silhouette: solid shield with the Double-Bar V knocked out, no inner layer, gap closed. Do not reuse the colour foreground. A white symbol over a gradient shield turns into an ambiguous blob when converted to alpha.
- Build the Apple icon in Icon Composer as background (gradient or solid), shield and symbol layers. The thin-line rule means the symbol stroke should be heavier in the app-icon cut than in the Display artwork.
- The tray icon (Windows and macOS menu bar) is effectively a monochrome 16–22 px use: use the micro one-colour cut. macOS template images are expected to be single-colour. That last point comes from general platform knowledge and was not verified in this session.

### Gaps
- The exact appearance list differs between 2025 materials (six variants) and some 2026 Icon Composer material (Default, Dark, Mono). The current HIG table still lists six appearances while Icon Composer annotates three. Both are reported here.
- Windows tray-icon and macOS menu-bar template-image specs were not fetched.

---

## 6. Exchange and wallet listing requirements

### Takeaway
Trust Wallet is the only listing venue with clearly documented logo rules: `logo.png`, 256×256, PNG, under 100 KB, no transparency inside the logo. CoinGecko's and CoinMarketCap's token-logo specs were not found in primary sources. All of these venues show the logo tiny and usually circle-cropped.

### Cited Findings
- Trust Wallet: file name `logo.png` (uppercase `.PNG` invalid), PNG, 256×256 px, under 100 KB. Background "preferably transparent", but avoid transparency inside the logo and use it only outside. Older forks also allowed 512×512, and the current docs specify 256×256. — [Trust Wallet developer docs: listing requirements](https://developer.trustwallet.com/listing-new-assets/requirements) (content via search snippets; the docs host redirected to trustwallet.com on direct fetch); [trustwallet/assets](https://github.com/trustwallet/assets)
- Trust Wallet does not accept brand-new tokens, and projects need "non-minimal circulation". — [trustwallet/assets README](https://github.com/trustwallet/assets)
- A third-party summary of Trust Wallet's agent skill says the logo should be "high contrast, recognizable at small sizes." — [skills.sh: trustwallet assets](https://skills.sh/trustwallet/tw-agent-skills/assets) (secondary)
- CoinMarketCap: a 200×200 PNG or SVG with transparent background is reported only by a low-quality third-party blog. CMC says its online form is the only route. — [openliquid blog (unverified)](https://openliquid-sah.pages.dev/blog/how-to-get-on-cmc-coingecko/); [Coinranking: how to list on CMC/CoinGecko](https://coinranking.com/blog/how-to-list-token-coinmarketcap-coingecko/)
- CoinGecko's brand site documents CoinGecko's *own* logo, not token-listing logos. — [CoinGecko brand guidelines](https://brand.coingecko.com/visual-identity/logo)

### Inferences
- Deliver a dedicated "ticker" asset: a 256×256 (and 512×512 master) opaque-interior PNG under 100 KB. Use the flat or Text cut (no 16% layer, no sub-pixel gap). Size the shield so that a circular crop of the square canvas does not clip the shield's shoulders or point. Taller than wide, the shield must fit inside the inscribed circle, so its corners set the limit.
- Because ticker icons appear at 16–32 px next to text, the symbol inside the shield ends up only about 10–20 px tall. The micro cut (heavier stroke, closed gap, blunted point) matters most here.
- Consider supplying the venue with a version where the shield fills the circle as much as the circle allows, rather than the cropped-frame small variant. The current small variant only crops tighter and does not address the circle crop.

### Gaps
- CoinGecko and CoinMarketCap token-logo specs (dimensions, format, background, file size) could not be confirmed from primary sources. Check the live submission forms before export.
- Exchange-specific (Binance, Coinbase, Kraken) logo submission specs were not researched.

---

## 7. Accessibility of graphical marks (WCAG 2.2 1.4.11, colour vision)

### Takeaway
Logos are exempt from WCAG 1.4.11, but the exemption is narrow: it does not cover logos used as controls, and it does not cover a low-contrast presentation the author chose. Measured against the 3:1 guideline anyway, the white symbol fails at the teal end (2.46:1, or 2.14:1 on the inner layer) and passes from the gradient midpoint (3.62:1) towards the blue end (5.43:1).

### Cited Findings
- "Logos are exempted from contrast requirements". This can be "problematic when logos act as user interface components", and a low-contrast presentation chosen by the author (for example greyed until hover) is not exempt. Focus indicators on logo links must still meet contrast. — [W3C Understanding SC 1.4.11 Non-text Contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)
- Only the parts of a graphic "required for a user to understand what the graphic is conveying" need 3:1. — [W3C Understanding 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)
- Gradients: the Understanding doc says to "take the central color of that area" in one place and to "choose the least contrasting area" in its testing principles. The guidance is not internally consistent. — [W3C Understanding 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)
- Ratios are thresholds and must not be rounded (2.999:1 fails). Measure specified colours, not anti-aliased rendering. — [W3C Understanding 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)

### Inferences
- The favicon, app icon and GitHub avatar are logos and are formally exempt. A ticker icon that is the only identifier of an asset in a price list, or a logo-as-home-link, comes closer to "required to understand" or a UI component, so meeting 3:1 there is good practice even if not strictly required.
- With the 135° gradient running teal (top-left) to blue (bottom-right), the upper-left arm of the V and the bars' left ends sit in the weakest contrast zone. Under the "least contrasting area" reading, the full-colour mark fails 3:1. Fixes, any one of which works: shift the gradient's light stop darker (a teal with luminance ≤ about 0.30, not the current 0.376, keeps white at ≥ 3:1), shorten the gradient so the symbol area sits in the blue half, or use flat blue (#0d6ac3, 5.43:1) for all small and functional uses.
- Colour vision: teal-to-blue is mostly a hue shift along the blue–green axis, which tritan (blue–yellow) deficiencies compress. The two ends are also 2.6× apart in luminance, so the gradient stays visible as a light-to-dark ramp for all common colour-vision types. Identity does not depend on hue, which is good. The weak points are luminance contrast at the teal end and the near-invisible 16% layer, not hue confusion. (Inference; no simulation was run.)
- On the GitHub dark canvas #0b1220, the teal end reads 7.6:1 but the blue end only 3.45:1. The lower-right edge of the shield is the weakest edge on dark, and it is still above 3:1.

### Gaps
- No colour-blindness simulation (for example Coblis, Sim Daltonism) was run on the actual artwork. Recommend simulating protan, deutan and tritan views at 32 px.

---

## 8. Concrete adjustments for this mark (16 px to billboard)

### Takeaway
Turn the single "crop tighter" small variant into a true optical-size system with three drawn cuts plus mono and knockout versions. Remove sub-pixel detail (the 16% layer, the sub-pixel gap, the long mitre spike) from everything below about 96 px. Thicken and pixel-fit the symbol. Make the light end of the gradient dark enough that the white symbol keeps at least 3:1.

### Cited Findings
(Supporting sources are cited in sections 1–7. This section combines them.)
- Platforms mask, light and tint icons themselves and want simple, filled, layered, unmasked artwork with no baked effects and no thin lines. — [Apple HIG](https://developer.apple.com/design/human-interface-guidelines/app-icons.md); [Android adaptive icons](https://developer.android.com/develop/ui/views/launch/icon_design_adaptive); [Google Play icon spec](https://developer.android.com/google-play/resources/icon-design-specifications)
- A tailored tiny favicon is recommended when a downscale blurs. — [Evil Martians](https://evilmartians.com/chronicles/how-to-favicon-in-2021-six-files-that-fit-most-needs)
- Optical-size principles: heavier strokes, lower contrast, more open counters and simpler detail at small sizes. — [Google Fonts: optical sizes](https://fonts.google.com/knowledge/glossary/optical_sizes); [Adobe Design](https://adobe.design/ideas/the-old-typography-is-new-again)
- No transparency inside wallet logos. — [Trust Wallet requirements](https://developer.trustwallet.com/listing-new-assets/requirements)

### Inferences (recommended spec)
1. **Display cut (≥ 128 px, print, billboard).** Current artwork. The gap and 16% inner layer are allowed. Check the gap at billboard viewing distance: it should still read as deliberate, so consider widening it modestly so it reads clearly at all sizes rather than appearing at large sizes only.
2. **Text/UI cut (about 32–96 px; app icons, avatars, 256 px ticker PNGs).** No inner layer, or the inner layer replaced by an opaque, flat lighter tone of at least about 1.5:1 if a two-tone shield is essential. Stroke about 15–17 units (+20–35%). Gap either closed or opened to ≥ 6 units. Mitre point slightly blunted or given overshoot. Symbol nudged down for optical centring. Flat or reduced-range gradient, so the white symbol is ≥ 3:1 everywhere.
3. **Micro cut (16–24 px; favicon.ico layers, tray, ticker list).** Hand-pixel-fitted 16×16 and 32×32 PNGs. Bars exactly 2 px tall at 16 px, snapped to whole pixels. V diagonals visually matched to the bars. Gap closed (bar meets the point). Shield in one flat colour (#0d6ac3 or darker) with a white symbol. On dark UIs, consider a white shield with the symbol knocked out.
4. **Mono and knockout set.** Solid shield with the symbol knocked out, in black, white and brand-blue. Use it for the Android `monochrome` layer, Apple mono/tinted annotation, macOS and Windows tray, embroidery, engraving, fax and one-colour print.
5. **Symbol-only glyph.** The Double-Bar V without the shield, for use as a currency sign in text and price UIs. Draw it with type-like optical sizes (text vs display weight).
6. **Platform exports.** iOS: Icon Composer file with background, shield and symbol layers, the system handling glass, and a mono annotation. Android: 108 dp foreground with the shield inside the 66 dp safe zone, a solid background, and a monochrome layer. Play: 512 PNG, opaque, shield on keylines. Web: favicon.ico (16+32 hand-fitted), icon.svg with dark-mode media query, 180 apple-touch-icon (opaque), 192/512 `any` plus a separate 512 `maskable` (shield within the central 80% circle). Trust Wallet: 256×256 `logo.png` under 100 KB, flattened, no inner transparency.
7. **Circle-crop safety.** For every square export likely to be circle-cropped (tickers, avatars, Android round icons), verify that the shield's widest shoulders and the point both sit inside the inscribed circle with about 5–10% margin.
8. **Testing protocol.** Render each cut at 16, 20, 24, 32, 48, 64 and 180 px on 1× and 2× displays, light and dark backgrounds, after JPEG/WebP at quality 75. Test circle-cropped and in greyscale, plus protan, deutan and tritan simulations. Record a minimum size per cut, as Mozilla (24 px screen minimum) and Instagram (29 px) do.

### Gaps
- The exact inset width of the inner layer and the exact gap width were not supplied. The numeric thresholds above are derived from the stated 188-unit height and 12.5-unit stroke only, and should be re-checked against the actual SVG geometry.
- The recommended stroke increases (+20–35%) and the diagonal compensation (10–20%) are craft rules of thumb, not sourced standards. Validate them visually.
