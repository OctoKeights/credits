# Credits Mobile

Credits Mobile is the phone wallet for Android and iOS. It does what the desktop app's wallet does: hold, send, receive, trade and invest XCR and native tokens. It doesn't mine, prove on the GPU or run a node; those stay in Credits Desktop. It's a light client: it keeps its own list of nodes (the built-in ones only introduce it to others), checks what one node tells it against another introduced by someone else, and signs everything on the phone.

## What it does

A bottom bar with five labelled destinations ([DESIGN.md](DESIGN.md) §7–§8). Deeper screens are pushed over them with Back, and the system Back gesture closes the scanner, then the review sheet, then the screen.

| Tab | Features |
|---|---|
| **Home** | The balance card (total, available vs. vault, hide-balance eye) with Send, Receive, Swap and Scan; money on its way that the sender can still cancel, shown apart as "On the way"; things that need you (you're offline, back up your phrase, a cash trade waiting, a vault withdrawal unlocking, money on its way, a held payment to take back, practice coins); holdings priced at market; activity grouped by day. Scan also sits in the header |
| **Pay** | **Send:** XCR or any held token, to an address you type, paste or scan from a QR code; private (stealth) or public payments; `xcr:` payment requests prefill amount and note; saved contacts and spending envelopes; a cancel window on payments to a public address or `@handle` (on by default for a first, large payment), and pending payments both ways until they're final. **Receive:** a QR code with copy and the address in groups, for your private stealth address (a short `xcrsid1_` code when a node is reachable, otherwise the full `xcrstealth2_` address) or your public Pocket, optionally with an amount; incoming private payments are claimed automatically. **More ways to pay:** requests in dollars or euros, pay buttons, pre-signed sends, covered fees, limited keys, **offline payments** (pay and get paid in person with no internet, send later, pass a payment on through someone else's connection) and **merchant tools** (pay with an encrypted receipt and travel-rule details, refunds, exchange reserve checks); your `@handle` |
| **Trade** | **Swap:** best-price swap (the better of the liquidity pool and the order book, with slippage limit and price impact), and bundles of several steps that all happen or none do. **Orders:** limit orders with a live book, your open orders with cancel. **Other coins:** cross-chain atomic swaps with Bitcoin, Lightning, Ethereum, USDT, USDC and Litecoin; incoming swaps are claimed automatically and expired ones can be refunded. **Cash:** P2P bank-transfer trades in a 2-of-3 escrow with a seller bond, step by step (ticket, "I've paid", release) |
| **Grow** | Add and withdraw pool liquidity (earns the 0.30% swap fee); the 24-hour Safety Vault; phone mining while charging (see Phone mining below) |
| **You** | Together (held payments, group pledges, burn receipts, polls where allowed); Ownership (deeds, endorsements, the deposit filter); Family and recovery (Family Pockets as parent and child, the vault guardian key); Security (a checkup of what's done, biometric unlock, lock now, the recovery phrase, then the safeguards: alerts, contacts, envelopes and a duress PIN); Offline and connectivity; Settings (appearance, hide balances, Practice / Mainnet, the cancel-window threshold, licences); Advanced (prove ownership to an exchange, tax records, your public address) |

First run is three short screens, then create or restore. Backing up the phrase is nudged from Home until it's done, and it's checked by choosing three of the words from four choices each, not by typing them from memory.

Everything that signs opens the review sheet first: a plain-language summary, the full address in groups, a first-payment note, the fee and the total. The confirm button must be held for 0.6 s, so a stray tap never signs; a keyboard press or a screen reader's activate gesture confirms at once.

Wallets use the same `XCRENC01` keystore and 24-word phrase as the desktop, so a phrase restores on either.

## How it's built

All of it is Rust, and Android and iOS share everything except a thin entry layer:

```
crates/xcr-mobile            shared: everything you see and everything it does
  src/core/                  wallet, light client, market maths, controller (no UI, unit tested)
  src/ui/                    touch-first egui screens
  src/runner.rs              winit + wgpu + egui loop, Suspended/Resumed surface handling
crates/xcr-mobile-platform   per-OS: entry point, data dir, safe area, clipboard
```

- **Windowing and lifecycle:** `winit` 0.30 (NativeActivity on Android, UIKit on iOS).
- **Rendering:** `wgpu` 24 (Vulkan with a GLES fallback on Android, Metal on iOS) through `egui-wgpu`.
- **Lifecycle:** the GPU surface is dropped on `Suspended` and recreated on `Resumed`. While the app is in the background, polling stops. If it stays there for 2 minutes, the wallet locks.
- **Unsafe code:** `xcr-mobile` is `#![forbid(unsafe_code)]`. The only `unsafe` is in `xcr-mobile-platform`: the exported `android_main`, JNI (clipboard, Keystore, camera permission), the NDK camera, and the UIKit pasteboard, LocalAuthentication and AVFoundation calls, each marked individually.

Both crates use the same egui / wgpu / winit versions as `xcr-desktop`, so the workspace builds a single graphics stack.

### Send safety

Recipient handling lives in one place, so a typo can never send funds to an address nobody can spend from: `xcr_sdk::parse_recipient` classifies input and `xcr_sdk::resolve_stealth_target` is the only resolver, with `xcr_cli::resolve_recipient_destination` adding the on-chain `@handle` lookup. The CLI, the gateway web wallet, Credits Desktop and this app all go through them (the apps via `xcr_cli::cli_send_to_recipient_with_seed`), so unrecognised text is refused everywhere before anything is signed.

### Keys and unlock

The wallet file is encrypted with your passcode *and* a random device key kept in the phone's secure storage (iOS Keychain, Android Keystore), so a copy of the file can't be opened, or brute-forced, anywhere else. Wallets made before this are bound the next time you unlock. If the secure storage is ever wiped, restore from the recovery phrase, as you would on a new phone. `xcr_mobile::core::secure` has the rules; each platform implements its `SecureStore` trait.

**Face ID / Touch ID (iOS).** Settings → Security → *Unlock with Face ID* asks for the passcode once, then keeps a copy of the seed in a Keychain item with `BiometryCurrentSet` access control. The unlock screen offers it straight away. iOS deletes the item if the enrolled face or fingers change; the app then asks for the passcode and turns the option off. `crates/xcr-mobile-platform/ios/Info.plist` has the `NSFaceIDUsageDescription` iOS requires; give it to your bundler.

**Android.** The device key is wrapped by a non-exportable AES-256-GCM Keystore key. Fingerprint unlock isn't offered yet: `BiometricPrompt` reports back through an abstract Java callback class, which JNI can't subclass, and this NativeActivity app has no Java code. It needs a small Kotlin/Java shim (for example a `GameActivity` build with Gradle). Until then the option doesn't appear and the passcode unlocks.

To try the Face ID screens in the desktop preview, set `XCR_MOBILE_FAKE_FACE_ID=1` with a throwaway `XCR_MOBILE_DATA_DIR`. The fake store lives in memory, so that wallet only reopens after a restart by restoring it from its recovery phrase.

### QR scanning

**Scan** in the Home header (or on the balance card, or **Scan QR code** on Send) opens a full-screen camera view. Whatever it reads goes into the *To* field, where the normal recipient checks run. A payment link also fills in the amount and note. Each platform only supplies greyscale camera frames (`xcr_mobile::core::Camera`). Decoding (`rqrr`, pure Rust) and the preview are shared:

- **iOS:** `AVCaptureVideoDataOutput`, the luma plane of its 4:2:0 buffers. It asks for access with `NSCameraUsageDescription` from `ios/Info.plist`.
- **Android:** NDK Camera2 (`libcamera2ndk`) into an `AImageReader`, with no Java. It asks for the `CAMERA` permission over JNI and polls for the answer, because NativeActivity can't receive the result.
- **Desktop preview:** `XCR_MOBILE_FAKE_CAMERA=<text>` points a pretend camera at a QR code of `<text>`.

The phone camera code is compile-checked for both targets but hasn't run on a device. The scan-to-Send flow is tested headlessly with the pretend camera.

## Run it on your computer

The same code runs in a phone-sized window on Windows, macOS and Linux. It keeps its own data directory, separate from Credits Desktop:

```powershell
cargo run -p xcr-mobile-platform --bin credits-mobile
```

Set `XCR_MOBILE_DATA_DIR` to use a throwaway wallet, or `XCR_MOBILE_DEMO=1` to open a demo wallet with tokens, pools, orders and activity that never touches the network.

### Screenshots

Every screen renders at iPhone size, in light and dark, from the same demo wallet. `cargo test` draws them all without a GPU (`every_screen_draws`). The top-level screens, the send review sheet, first run and unlock are also kept as PNGs in `crates/xcr-mobile/tests/snapshots/`; compare against them, or refresh them after a deliberate change, with the GPU:

```powershell
cargo test -p xcr-mobile --test screens screen_snapshots -- --ignored
```

```powershell
$env:UPDATE_SNAPSHOTS = "1"; cargo test -p xcr-mobile --test screens screen_snapshots -- --ignored
```

To write every screen, the deeper ones included, to a folder for review:

```powershell
$env:XCR_SCREENS_DIR = "target/screens"; cargo test -p xcr-mobile --test screens render_all_screens -- --ignored
```

The UI follows [DESIGN.md](DESIGN.md) and is built from the shared `xcr-ui` components.

### Accessibility and platform feel

- **Edge to edge.** The UI lays out under the system bars and pads itself with the platform's safe-area insets, so nothing interactive sits under the notch, status bar, home indicator or gesture bar.
- **Back.** The Android back button and the desktop preview's Escape close the scanner, then the review sheet, then pop a screen, then return to Home. Typed input stays where it was.
- **Text size and reduced motion.** `Platform::text_scale` (Dynamic Type, Android font scale) zooms the whole UI up to 2×, and `Platform::reduce_motion` stops sheet slides and skeleton pulses; both are read each time the app comes to the foreground. The desktop preview reads `XCR_MOBILE_TEXT_SCALE` (e.g. `1.5`) and `XCR_MOBILE_REDUCE_MOTION=1`. The phone builds don't read the system settings yet (see Not done yet).
- **Haptics.** The app asks for a light tick on a tab change or a confirmed review, a success pattern when something went through, and a warning pattern when it was refused (`Platform::haptic`). No phone plays them yet (see Not done yet).

### Phone mining

**Mining** (a segment of Grow) lets the phone mine while it charges. Phones mine earn-only work (`WorkProof::EarnOnlyCpu`): the same VM and the same reward per hash as a computer, but a phone is never drawn for a committee, never coordinates a seal and doesn't count toward the bootstrap quorum, because it can't stay online to vote. Its share's reward key must be its own author key, so the node it hands shares to can't redirect them (`docs/CONSENSUS_PONC.md` §2.4).

- **The path.** The phone asks a node for the epoch's job (`GetMiningJob`), tries nonces for its own Pocket address and hands in better shares (`SubmitEarnOnlyShare`). The node recomputes each share, so a phone can't claim more weight than its work gives. The miner is `xcr_cli::phone_mining::EarnOnlyMiner`.
- **When it runs** (`core::mining::decide`): mining on, charging, on an unmetered network unless the user allowed mobile data, battery at or above the user's level (50-100%), battery temperature at or below the limit (30-42 °C) and no heat stress, and the camera not open. Any reading the platform can't give means no mining.
- **The VM profile is a network rule**, so phones can't use a lighter one. The "phone profile" is the thread count and duty cycle: Gentle (one thread, half the time) or Full (two threads).

| Reading | Android | iOS | Desktop preview |
|---|---|---|---|
| Charging, battery level | Sticky `ACTION_BATTERY_CHANGED` broadcast | `UIDevice` battery monitoring, read on the main queue | `XCR_MOBILE_DEVICE` (default: charging, 95%) |
| Battery temperature | Same broadcast (tenths of °C) | Not available to apps | `temp=` |
| Heat stress | `PowerManager.getCurrentThermalStatus` ≥ moderate (Android 10+) | `NSProcessInfo.thermalState` ≥ serious | `heat=` |
| Unmetered network | `ConnectivityManager` `NOT_METERED` (`ACCESS_NETWORK_STATE`) | Reachability: reachable and not cellular | `wifi=` |

**Platform limits, honestly:**
- **iOS** suspends apps that aren't on screen, so mining runs only while Credits is open in front. iOS gives apps no battery temperature; the system heat state is used instead. A personal hotspot joined over Wi-Fi looks unmetered.
- **Android** keeps the app's threads running in the background for a while, but may stop them at any time, because Credits has no foreground service yet. Mining with the screen off isn't promised.
- The Android and iOS readings type-check and lint for their targets but haven't yet run on a real device.

Try it in the preview with, for example, `XCR_MOBILE_DEVICE="battery=60"` (paused: charging first) or `XCR_MOBILE_DEVICE="charging=0"`.

## Android

Prerequisites: Android SDK and NDK, `cargo install cargo-apk`, and the Rust targets:

```powershell
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

Build and install on a connected device:

```powershell
cargo apk run -p xcr-mobile-platform --lib --release
```

The manifest (package id, `INTERNET`, `CAMERA` and `ACCESS_NETWORK_STATE` permissions, portrait NativeActivity) is generated from `[package.metadata.android]` in `crates/xcr-mobile-platform/Cargo.toml`. `xbuild` (`x build --platform android`) works too.

## iOS

iOS builds need a Mac with Xcode, because Apple only signs on macOS.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo build -p xcr-mobile-platform --bin credits-mobile --target aarch64-apple-ios --release
```

The `credits-mobile` binary is the app executable: winit starts UIKit from `main`. Wrap it in an `.app` with `cargo-bundle` or `xbuild` (`x build --platform ios`), or link `libxcr_mobile_platform.a` into an Xcode project, then sign it with your team ID.

## Not done yet

- **Fingerprint unlock on Android** (see Keys and unlock above).
- **System text size, reduce motion and haptics on the phones.** The hooks are in `Platform`; the phone implementations aren't. Android needs `Configuration.fontScale`, `Settings.Global.ANIMATOR_DURATION_SCALE` and `View.performHapticFeedback` over JNI, the last on the UI thread, which this NativeActivity app doesn't run code on. iOS needs `UIApplication.preferredContentSizeCategory`, `UIAccessibility.isReduceMotionEnabled` and `UIImpactFeedbackGenerator` / `UINotificationFeedbackGenerator` from objc2 on the main thread. Each should be tried on a device before it ships.
- **Local time.** Activity is grouped by UTC day and older items show UTC times, because the app doesn't know the phone's time zone yet.
- **Biometric confirmation of large payments.** The review sheet uses hold-to-confirm; asking for Face ID or the fingerprint before a large send needs a controller command that doesn't exist yet.
- **Store packaging.** Icons, splash screen, signing configs and the App Store / Play Store listings.
- **Phone mining in the background.** An Android foreground service, and an iOS background task while charging, so mining can continue with the screen off. Testing the readings on real devices.
