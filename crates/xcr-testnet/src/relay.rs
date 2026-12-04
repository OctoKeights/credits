// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! The relay between the nodes of a test network: one UDP socket per node, through which every
//! packet between two nodes passes, so a test can delay, drop or cut it.
//!
//! Node `i` binds its own port `R_i` and is known to every other node only by its relay
//! address `P_i`. A packet that arrives at `P_x` from `R_y` (node `y` sending to node `x`) is
//! sent on to `R_x` from `P_y`, so node `x` sees it come from `P_y`, the one address every node
//! knows `y` by. Each node therefore sees every other node at a single address, gossips that
//! address to the rest, and never learns a real port. Packets from anywhere else (a wallet's
//! RPC, which goes to `R_x` directly) never pass through the relay.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Largest UDP payload.
const MAX_DATAGRAM: usize = 65_536;
/// How often blocked threads look up to see whether the relay is stopping.
const POLL: Duration = Duration::from_millis(50);

/// What the relay does to packets: the same for every link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkConditions {
    /// Added to every packet.
    pub latency: Duration,
    /// A further delay drawn evenly from zero to this, per packet (so packets may reorder).
    pub jitter: Duration,
    /// Packets dropped, in parts per million.
    pub loss_ppm: u32,
}

impl LinkConditions {
    /// No delay and no loss.
    pub const PERFECT: Self = Self {
        latency: Duration::ZERO,
        jitter: Duration::ZERO,
        loss_ppm: 0,
    };
}

/// Packets the relay has passed on and dropped since it started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayCounts {
    pub forwarded: u64,
    /// Dropped by a partition.
    pub cut: u64,
    /// Dropped by [`LinkConditions::loss_ppm`].
    pub lost: u64,
    /// From an address that is no node's (for example a node not started yet).
    pub unknown: u64,
}

struct State {
    /// Each node's own address, once it has one.
    real: Vec<Option<SocketAddr>>,
    /// Each node's side of the current partition: packets pass only within a side.
    side: Vec<u32>,
    conditions: LinkConditions,
    rng: u64,
}

impl State {
    /// xorshift64*: enough for drawing losses and jitter.
    fn next_random(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

struct Delayed {
    due: Instant,
    seq: u64,
    /// The relay socket to send from: the sender's.
    from: usize,
    to: SocketAddr,
    data: Vec<u8>,
}

impl PartialEq for Delayed {
    fn eq(&self, other: &Self) -> bool {
        (self.due, self.seq) == (other.due, other.seq)
    }
}
impl Eq for Delayed {}
impl PartialOrd for Delayed {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Delayed {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.due, self.seq).cmp(&(other.due, other.seq))
    }
}

struct Shared {
    sockets: Vec<UdpSocket>,
    state: Mutex<State>,
    queue: Mutex<BinaryHeap<Reverse<Delayed>>>,
    queued: Condvar,
    stop: AtomicBool,
    seq: AtomicU64,
    forwarded: AtomicU64,
    cut: AtomicU64,
    lost: AtomicU64,
    unknown: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The relay for a network of `n` nodes. Dropping it stops its threads.
pub struct Relay {
    shared: Arc<Shared>,
    addrs: Vec<SocketAddr>,
    threads: Vec<JoinHandle<()>>,
}

impl Relay {
    /// Binds one loopback socket per node and starts relaying, with perfect links and no
    /// partition. Nodes are added with [`Relay::set_node_address`].
    pub fn start(n: usize) -> io::Result<Self> {
        let mut sockets = Vec::with_capacity(n);
        for _ in 0..n {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            s.set_read_timeout(Some(POLL))?;
            sockets.push(s);
        }
        let addrs = sockets
            .iter()
            .map(UdpSocket::local_addr)
            .collect::<io::Result<Vec<_>>>()?;
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64)
            ^ u64::from(std::process::id()) << 32;
        let shared = Arc::new(Shared {
            sockets,
            state: Mutex::new(State {
                real: vec![None; n],
                side: vec![0; n],
                conditions: LinkConditions::PERFECT,
                rng: seed | 1,
            }),
            queue: Mutex::new(BinaryHeap::new()),
            queued: Condvar::new(),
            stop: AtomicBool::new(false),
            seq: AtomicU64::new(0),
            forwarded: AtomicU64::new(0),
            cut: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            unknown: AtomicU64::new(0),
        });
        let mut threads = Vec::with_capacity(n + 1);
        for x in 0..n {
            let shared = Arc::clone(&shared);
            threads.push(
                thread::Builder::new()
                    .name(format!("relay-{x}"))
                    .spawn(move || receive_loop(&shared, x))?,
            );
        }
        let delayed = Arc::clone(&shared);
        threads.push(
            thread::Builder::new()
                .name("relay-delay".into())
                .spawn(move || delay_loop(&delayed))?,
        );
        Ok(Self {
            shared,
            addrs,
            threads,
        })
    }

    /// The address every node knows node `i` by.
    pub fn addr(&self, i: usize) -> SocketAddr {
        self.addrs[i]
    }

    /// Node `i`'s own address, where the relay delivers its packets.
    pub fn set_node_address(&self, i: usize, real: SocketAddr) {
        lock(&self.shared.state).real[i] = Some(real);
    }

    /// Changes the delay and loss on every link.
    pub fn set_conditions(&self, conditions: LinkConditions) {
        lock(&self.shared.state).conditions = conditions;
    }

    /// Splits the nodes into sides: packets pass only between nodes on the same side. Nodes in
    /// no group form one more side together.
    pub fn partition(&self, groups: &[&[usize]]) {
        let mut state = lock(&self.shared.state);
        let rest = groups.len() as u32;
        for side in state.side.iter_mut() {
            *side = rest;
        }
        for (g, members) in groups.iter().enumerate() {
            for &i in *members {
                state.side[i] = g as u32;
            }
        }
    }

    /// Joins every side again.
    pub fn heal(&self) {
        let mut state = lock(&self.shared.state);
        for side in state.side.iter_mut() {
            *side = 0;
        }
    }

    pub fn counts(&self) -> RelayCounts {
        let s = &self.shared;
        RelayCounts {
            forwarded: s.forwarded.load(Ordering::Relaxed),
            cut: s.cut.load(Ordering::Relaxed),
            lost: s.lost.load(Ordering::Relaxed),
            unknown: s.unknown.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.queued.notify_all();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// Takes the packets that arrive at node `x`'s relay socket and passes on those that may go.
fn receive_loop(shared: &Shared, x: usize) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    while !shared.stop.load(Ordering::SeqCst) {
        // Errors include timeouts and, on Windows, a reset from a port that was closed (a node
        // that was stopped): neither stops the relay.
        let Ok((len, src)) = shared.sockets[x].recv_from(&mut buf) else {
            continue;
        };
        let (from, to, delay) = {
            let mut state = lock(&shared.state);
            let Some(y) = state.real.iter().position(|r| *r == Some(src)) else {
                shared.unknown.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let Some(to) = state.real[x] else {
                shared.unknown.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if state.side[x] != state.side[y] {
                shared.cut.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let c = state.conditions;
            if c.loss_ppm > 0 && state.next_random() % 1_000_000 < u64::from(c.loss_ppm) {
                shared.lost.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let jitter = if c.jitter.is_zero() {
                Duration::ZERO
            } else {
                let nanos = c.jitter.as_nanos().min(u128::from(u64::MAX)) as u64;
                Duration::from_nanos(state.next_random() % (nanos + 1))
            };
            (y, to, c.latency + jitter)
        };
        if delay.is_zero() {
            shared.forwarded.fetch_add(1, Ordering::Relaxed);
            let _ = shared.sockets[from].send_to(&buf[..len], to);
        } else {
            let seq = shared.seq.fetch_add(1, Ordering::Relaxed);
            lock(&shared.queue).push(Reverse(Delayed {
                due: Instant::now() + delay,
                seq,
                from,
                to,
                data: buf[..len].to_vec(),
            }));
            shared.queued.notify_one();
        }
    }
}

/// Sends delayed packets when they are due.
fn delay_loop(shared: &Shared) {
    let mut queue = lock(&shared.queue);
    while !shared.stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        let wait = match queue.peek() {
            Some(Reverse(next)) if next.due <= now => {
                let Some(Reverse(p)) = queue.pop() else {
                    continue;
                };
                drop(queue);
                shared.forwarded.fetch_add(1, Ordering::Relaxed);
                let _ = shared.sockets[p.from].send_to(&p.data, p.to);
                queue = lock(&shared.queue);
                continue;
            }
            Some(Reverse(next)) => (next.due - now).min(POLL),
            None => POLL,
        };
        queue = shared
            .queued
            .wait_timeout(queue, wait)
            .map(|(g, _)| g)
            .unwrap_or_else(|e| e.into_inner().0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bound() -> UdpSocket {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        s
    }

    fn recv(s: &UdpSocket) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buf = [0u8; 64];
        s.recv_from(&mut buf)
            .ok()
            .map(|(n, a)| (buf[..n].to_vec(), a))
    }

    #[test]
    fn packets_pass_with_each_nodes_relay_address_and_partitions_cut_them() {
        let relay = Relay::start(3).unwrap();
        let nodes = [bound(), bound(), bound()];
        for (i, s) in nodes.iter().enumerate() {
            relay.set_node_address(i, s.local_addr().unwrap());
        }
        // Node 0 sends to node 1's relay address: node 1 sees it come from node 0's.
        nodes[0].send_to(b"hello", relay.addr(1)).unwrap();
        assert_eq!(recv(&nodes[1]), Some((b"hello".to_vec(), relay.addr(0))));
        // The answer goes back the same way.
        nodes[1].send_to(b"back", relay.addr(0)).unwrap();
        assert_eq!(recv(&nodes[0]), Some((b"back".to_vec(), relay.addr(1))));
        // A stranger's packet goes nowhere.
        bound().send_to(b"spoof", relay.addr(1)).unwrap();
        assert_eq!(recv(&nodes[1]), None);

        relay.partition(&[&[0], &[1, 2]]);
        nodes[0].send_to(b"cut", relay.addr(1)).unwrap();
        nodes[2].send_to(b"same side", relay.addr(1)).unwrap();
        assert_eq!(
            recv(&nodes[1]),
            Some((b"same side".to_vec(), relay.addr(2)))
        );
        assert_eq!(recv(&nodes[1]), None);
        relay.heal();
        nodes[0].send_to(b"healed", relay.addr(1)).unwrap();
        assert_eq!(recv(&nodes[1]), Some((b"healed".to_vec(), relay.addr(0))));

        let counts = relay.counts();
        assert_eq!((counts.forwarded, counts.cut, counts.unknown), (4, 1, 1));
    }

    #[test]
    fn latency_delays_and_loss_drops() {
        let relay = Relay::start(2).unwrap();
        let nodes = [bound(), bound()];
        for (i, s) in nodes.iter().enumerate() {
            relay.set_node_address(i, s.local_addr().unwrap());
        }
        relay.set_conditions(LinkConditions {
            latency: Duration::from_millis(120),
            ..LinkConditions::PERFECT
        });
        let sent = Instant::now();
        nodes[0].send_to(b"slow", relay.addr(1)).unwrap();
        assert_eq!(recv(&nodes[1]).map(|(d, _)| d), Some(b"slow".to_vec()));
        assert!(sent.elapsed() >= Duration::from_millis(120));

        relay.set_conditions(LinkConditions {
            loss_ppm: 1_000_000,
            ..LinkConditions::PERFECT
        });
        nodes[0].send_to(b"lost", relay.addr(1)).unwrap();
        assert_eq!(recv(&nodes[1]), None);
        assert_eq!(relay.counts().lost, 1);
    }
}
