// SPDX-License-Identifier: Apache-2.0

//! How Credits nodes seal an epoch and pay for its work (`xcr-kernel`).
//!
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10): every node must compute the
//! same seal id, accept the same shares and judge a proposed seal the same way, or the committee
//! cannot agree. A change here is a network upgrade. It is sealed like `xcr-contracts`: it reads
//! no file, socket, clock or random generator. A node passes in its own clock reading and what
//! it has seen; the node itself (`xcr-node`) keeps the timers, the network and the ledger.

#![forbid(unsafe_code)]

pub mod epoch;
pub mod seal;
pub mod seal_chain;
pub mod seal_shares;

#[cfg(test)]
mod seal_chain_tests;
