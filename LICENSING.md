# Licensing

Everything in this repository is licensed to everyone under the
[GNU Affero General Public License, version 3 or any later version](LICENSE)
(`AGPL-3.0-or-later`).

Two exceptions follow. Each covers a set of crates defined by a rule, not by name. Whatever
crates fall under the rule in a given version are covered in that version: crates that are
added, split, merged or renamed are covered automatically.

## Official App Store builds

App stores such as Apple's add terms that the AGPL doesn't allow. So the copyright holder,
Sam Keightley, also licenses the official Credits Mobile apps published in those stores under
the [Apache License, Version 2.0](LICENSE-APACHE).

The **app crates** are every crate compiled into Credits for iOS (`xcr-ios` in
[`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios)) or Credits for Android (`xcr-android` in
[`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android)), including the core crates from
this repository (`xcr-cli`, `xcr-consensus`, `xcr-crypto`, `xcr-net`, `xcr-os-rng`, `xcr-ponc`,
`xcr-sdk`, `xcr-stark`, `xcr-types`, `xcr-zk`), the shared UI and mobile crates in
[`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) (`xcr-mobile`, `xcr-ui`), and the platform
crates (`xcr-ios`, `xcr-android`).

This second licence covers only the official builds. Anyone else who builds or changes this
code gets it under the AGPL only.

## Integration exception

*Additional permission under section 7 of the GNU AGPL, version 3.*

The **SDK crates** are `xcr-sdk` and every crate in this repository that it depends on to build.
Today they are:

<!-- sdk-crates:start -->
`xcr-consensus`, `xcr-crypto`, `xcr-os-rng`, `xcr-ponc`, `xcr-sdk`, `xcr-types`, `xcr-zk`
<!-- sdk-crates:end -->

An **integration** is software whose purpose is to work with the Credits (XCR) network and
the coins and tokens on it. Examples are an exchange, broker, custodian, wallet, payment
processor, merchant system, accounting or tax tool, or block explorer, which hold, send,
receive, list, trade, settle or account for XCR.

As a special exception, the copyright holder gives you permission to use, copy, modify and
distribute the SDK crates, and your changes to them, under the terms of the
[Apache License, Version 2.0](LICENSE-APACHE) instead of the AGPL,
as part of an integration. Your integration doesn't become subject to the AGPL by using them.

This permission doesn't cover:

- a node, validator, miner or any other implementation of the Credits protocol, or a network
  that forks or competes with Credits; or
- distributing the SDK crates on their own, other than as part of an integration.

For those, the AGPL applies as usual. Every other crate in this repository is AGPL only.

## Contributions

Every contribution to this repository, to any crate and in any form, is made on these terms:

1. You license it under `AGPL-3.0-or-later`.
2. You agree that both exceptions above apply to it, in whichever crates it is in at any time.
   That includes crates it is later moved, copied or split into, and crates that come under
   either rule later.
3. You give Sam Keightley a permanent, worldwide, royalty-free, irrevocable licence to use,
   modify and distribute it under the Apache License, Version 2.0. This is so the official
   app-store builds and the integration exception can keep covering it, however the crates
   change.

You confirm that you have the right to give these permissions for everything you contribute.
Don't contribute code you didn't write unless its licence allows all three. Third-party
libraries are fine as dependencies when their licences allow distribution under Apache-2.0;
CI checks this for the SDK crates (`cargo test -p xcr-sdk --test licensing`), and the core
workspace itself builds with zero external Rust dependencies.

## Third-party code

This core repository builds with zero external Rust crates (`Cargo.lock` contains only the 14
workspace crates). Files or test vectors copied from other projects keep their own licences, as
noted beside them. Third-party UI and platform libraries used by Credits Desktop and Credits Mobile are
documented in [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop),
[`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios),
[`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android), and
[`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui).
