# XIP-NNNN: Title in a few words

| Field | Value |
| :--- | :--- |
| **Number** | NNNN (given by a maintainer) |
| **Author(s)** | Name, GitHub login |
| **Type** | Consensus · Format (message, RPC or log record) · Parameter · Process |
| **Tier** | 3 (see [UPGRADES.md](../UPGRADES.md) §10) |
| **Status** | Draft · Review · Accepted · Rejected · Implemented · Active · Failed · Withdrawn |
| **Created** | YYYY-MM-DD |
| **Discussion** | Link to the pull request |
| **Release and deployment** | Filled in when implemented: release tag, deployment name, signal bit, start epoch |

## Summary

Two or three sentences a node operator can read without the rest of the document.

## Motivation

What problem this solves, for whom, and why it can't be solved without a rule change.

## Specification

The exact change, precise enough for a second, independent implementation to agree with this one
byte for byte. Name every message, record, field and constant it adds. A rule change is a new
entry in `RuleSchedule`, never an edit to an existing one ([UPGRADES.md](../UPGRADES.md) §8).

## Activation

Signalled (85% compute over 30 days, then 30 days of grace, [UPGRADES.md](../UPGRADES.md) §3),
or fixed epoch (consensus-bug fixes only, §4 there). Say which, and why.

## Compatibility

What nodes, wallets, the gateway and other implementations that have not upgraded will see, and
what each of them must do. Old data must still check against the rules of its own epoch.

## Security

New attacks this makes possible or prevents, and how they were tested. Confirm that it does not
touch what [UPGRADES.md](../UPGRADES.md) §5 says can never change.

## Test vectors

Inputs and expected outputs, added to the relevant `crates/*/tests/vectors/` file in the
implementing pull request.

## Documents and claims

Which documents change, and which entries in [CLAIMS.md](../CLAIMS.md) are added or change
status.

## Alternatives

Other designs considered, and why this one was chosen.

## Reference implementation

Link to the pull request, once there is one.
