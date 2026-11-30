# Licensing

Everything in this repository is licensed to everyone under the
[GNU Affero General Public License, version 3 or any later version](LICENSE)
(`AGPL-3.0-or-later`).

## Official App Store builds

App stores such as Apple's add terms that the AGPL doesn't allow. So the copyright holder,
Sam Keightley, also licenses the official Credits Mobile apps published in those stores under
the [Apache License, Version 2.0](crates/xcr-mobile/assets/APACHE-2.0.txt). That second licence
covers only those official builds, made from these crates:

`xcr-mobile`, `xcr-mobile-platform`, `xcr-ui`, `xcr-sdk`, `xcr-cli`, `xcr-consensus`,
`xcr-net`, `xcr-types`, `xcr-crypto`, `xcr-os-rng`, `xcr-stark`, `xcr-zk`, `xcr-ponc`

Anyone else who builds or changes this code gets it under the AGPL only.

## Integration exception

*Additional permission under section 7 of the GNU AGPL, version 3.*

The SDK crates are the crates `xcr-sdk` is built from:

`xcr-sdk`, `xcr-types`, `xcr-crypto`, `xcr-consensus`, `xcr-zk`, `xcr-ponc`, `xcr-os-rng`

An **integration** is software whose purpose is to work with the Credits (XCR) network and
the coins and tokens on it. Examples are an exchange, broker, custodian, wallet, payment
processor, merchant system, accounting or tax tool, or block explorer, which hold, send,
receive, list, trade, settle or account for XCR.

As a special exception, the copyright holder gives you permission to use, copy, modify and
distribute the SDK crates, and your changes to them, under the terms of the
[Apache License, Version 2.0](crates/xcr-mobile/assets/APACHE-2.0.txt) instead of the AGPL,
as part of an integration. Your integration doesn't become subject to the AGPL by using them.

This permission doesn't cover:

- a node, validator, miner or any other implementation of the Credits protocol, or a network
  that forks or competes with Credits; or
- distributing the SDK crates on their own, other than as part of an integration.

For those, the AGPL applies as usual. Every other crate in this repository is AGPL only.

## Contributions

By contributing, you license your contribution under `AGPL-3.0-or-later`. You also give
Sam Keightley a permanent, worldwide, royalty-free, irrevocable licence to distribute it
under the Apache License, Version 2.0, in the official app-store builds described above,
and you agree that the integration exception applies to it.

## Third-party code

The apps include open-source libraries under their own licences (MIT, Apache-2.0, BSD,
ISC, Zlib, Unicode and others). Credits Mobile lists them, with their licence texts, in
Settings under **Open-source licences**. Files copied from other projects keep their own
licences, as noted beside them.
