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

//! **The shadow run** (`docs/UPGRADES.md` §12 item 2): a release that passed its self-check and
//! the money-rule check runs beside the running node on the node's own live ledger before it may
//! install.
//!
//! The release runs as `<bin> --shadow-replay <wal> --network <name> --from-epoch <epoch>`, in
//! its own process. It replays the node's write-ahead log read-only, follows it as payments and
//! seals arrive, and just before each seal it prints a checkpoint: the ledger's state root and
//! its money totals ([`shadow_checkpoint_line`]). The running node takes the same checkpoint of
//! its own ledger as it opens each seal and compares. Until a release's new rules activate it
//! may change nothing that nodes compute (`docs/UPGRADES.md` §8), so they must be equal, every
//! time. A difference, a record the release cannot read, a money rule it says is broken, a crash
//! or ten minutes of silence rejects the release; enough agreeing seals in a row pass it.

use super::*;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};

use xcr_storage::{LedgerState, WalFollower, WalRecord};

/// Seals that must agree in a row for a release to pass (one day).
pub const SHADOW_SEALS: u64 = 1_440;
/// The fewest seals a release with a required-by epoch shadows.
pub const MIN_SHADOW_SEALS: u64 = 60;
/// A shadow that says nothing for this long is rejected.
pub const SHADOW_SILENCE: Duration = Duration::from_secs(600);
/// How often a shadow says it is still working while it has no checkpoint to report.
const ALIVE_EVERY: Duration = Duration::from_secs(30);
/// How often a shadow looks for new records.
const POLL_EVERY: Duration = Duration::from_millis(250);

const CHECKPOINT: &str = "SHADOW_CHECKPOINT";
const ALIVE: &str = "SHADOW_ALIVE";
const BROKEN: &str = "SHADOW_MONEY_RULE_BROKEN";
const FAILED: &str = "SHADOW_FAILED";

/// The checkpoint of `state` just before the seal of `epoch` opens: its state root and money
/// totals. Contracts are covered by the root; their locked total is left out because pruning
/// closed contracts changes it outside the log.
pub fn shadow_checkpoint_line(epoch: u64, state: &LedgerState) -> String {
    format!(
        "{CHECKPOINT} v1 epoch={epoch} root={} circulating={} burned={} pool={} pockets={} \
         stealth={} archived={}",
        state.state_merkle_root().to_hex(),
        state.circulating_supply.bits(),
        state.total_burned.bits(),
        state.pq_pool_balance.bits(),
        state.pockets_total_bits,
        state.stealth_utxos_total_bits,
        state.archived_total_bits,
    )
}

/// How many agreeing seals a release must shadow: [`SHADOW_SEALS`], or with a required-by epoch
/// half the epochs left before it, between [`MIN_SHADOW_SEALS`] and [`SHADOW_SEALS`].
pub fn required_shadow_seals(required_by_epoch: Option<u64>, active_epoch: u64) -> u64 {
    match required_by_epoch {
        None => SHADOW_SEALS,
        Some(by) => (by.saturating_sub(active_epoch) / 2).clamp(MIN_SHADOW_SEALS, SHADOW_SEALS),
    }
}

/// Checks a record against the money rules as the shadow replays it.
fn money_rule_broken(
    network: NetworkProfile,
    record: &WalRecord,
    state: &LedgerState,
) -> Option<String> {
    match record {
        WalRecord::RecordEpochSettlement {
            epoch,
            minted_emission,
            ..
        } => {
            let before = xcr_kernel::money::IssuedBefore {
                issued_bits: u128::from(state.circulating_supply.bits())
                    + u128::from(state.total_burned.bits()),
                latest_epoch: state.latest_epoch,
            };
            // On an empty ledger the first settlement restates a compacted or synced log.
            let checked = if before.is_empty() {
                xcr_kernel::money::check_restated_issuance(network, *epoch, *minted_emission)
            } else {
                xcr_kernel::money::check_settlement_mint(network, before, *epoch, *minted_emission)
            };
            checked.err().map(|e| e.to_string())
        }
        WalRecord::UpsertPqPool { .. } => state
            .check_pq_pool_record(record)
            .err()
            .map(|e| e.to_string()),
        _ => None,
    }
}

/// Runs `xcr-node --shadow-replay`: follows `wal` read-only and prints a checkpoint before every
/// seal of `from_epoch` or later, until the node that started it stops reading. Returns the
/// process exit status.
pub fn run_shadow_replay(wal: &Path, network: NetworkProfile, from_epoch: u64) -> i32 {
    let mut follower = WalFollower::new(wal);
    let mut stdout = io::stdout();
    let mut last_said = Instant::now();
    loop {
        let mut lines: Vec<String> = Vec::new();
        let polled = follower.poll(|_, record, state| {
            if let Some(why) = money_rule_broken(network, record, state) {
                return Err(io::Error::other(format!("{BROKEN} {why}")));
            }
            if let WalRecord::OpenSeal { epoch, .. } = record
                && epoch.0 >= from_epoch
            {
                lines.push(shadow_checkpoint_line(epoch.0, state));
            }
            Ok(())
        });
        if let Err(e) = &polled {
            let msg = e.to_string();
            lines.push(if msg.starts_with(BROKEN) {
                msg
            } else {
                format!("{FAILED} {msg}")
            });
        }
        if lines.is_empty() && last_said.elapsed() >= ALIVE_EVERY {
            lines.push(format!("{ALIVE} {}", follower.next_seq()));
        }
        for line in &lines {
            // The node stopped reading: nothing left to do.
            if writeln!(stdout, "{line}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return 0;
            }
            last_said = Instant::now();
        }
        if polled.is_err() {
            return 2;
        }
        std::thread::sleep(POLL_EVERY);
    }
}

/// `xcr-node shadow-replay <wal> --network <name> --from-epoch <n>`: parses the arguments and
/// runs [`run_shadow_replay`]. Returns the process exit status.
pub fn shadow_replay_command(args: &[String]) -> i32 {
    let mut wal = None;
    let mut network = None;
    let mut from_epoch = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--network" if i + 1 < args.len() => {
                network = network_from_name(&args[i + 1]);
                i += 1;
            }
            "--from-epoch" if i + 1 < args.len() => {
                from_epoch = args[i + 1].parse::<u64>().ok();
                i += 1;
            }
            other if wal.is_none() && !other.starts_with("--") => {
                wal = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("shadow-replay: unexpected argument {other}");
                return 2;
            }
        }
        i += 1;
    }
    match (wal, network, from_epoch) {
        (Some(wal), Some(network), Some(from_epoch)) => {
            run_shadow_replay(&wal, network, from_epoch)
        }
        _ => {
            eprintln!("shadow-replay: needs <wal> --network <name> --from-epoch <n>");
            2
        }
    }
}

/// The network named on the command line of a shadow run.
pub fn network_from_name(name: &str) -> Option<NetworkProfile> {
    xcr_kernel::constitution::NETWORKS
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(network, _)| *network)
}

fn network_name(network: NetworkProfile) -> &'static str {
    xcr_kernel::constitution::NETWORKS
        .iter()
        .find(|(n, _)| *n == network)
        .map_or("devnet", |(_, name)| name)
}

/// What a shadow run came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShadowVerdict {
    /// Still running: this many seals agreed so far, of the number required.
    Running { agreed: u64, required: u64 },
    /// Enough seals agreed in a row.
    Passed,
    /// The release is refused, for this reason.
    Rejected(String),
}

/// A shadow run of one build, as the running node drives it.
pub struct ShadowRun {
    pub(super) build: u64,
    child: Option<Child>,
    lines: Receiver<String>,
    stderr_tail: std::sync::Arc<Mutex<Vec<String>>>,
    /// This node's own checkpoints, by epoch, not yet answered.
    expected: BTreeMap<u64, String>,
    agreed: u64,
    required: u64,
    last_heard: Instant,
    from_epoch: u64,
    verdict: Option<ShadowVerdict>,
}

impl ShadowRun {
    /// Starts `staged_bin` shadowing the log at `wal` on `network`, checking seals from
    /// `from_epoch`, needing `required` of them to agree.
    pub fn start(
        build: u64,
        staged_bin: &Path,
        wal: &Path,
        network: NetworkProfile,
        from_epoch: u64,
        required: u64,
    ) -> io::Result<Self> {
        let args = [
            "--shadow-replay".to_owned(),
            wal.display().to_string(),
            "--network".to_owned(),
            network_name(network).to_owned(),
            "--from-epoch".to_owned(),
            from_epoch.to_string(),
        ];
        // Below the node in priority where the system has `nice`.
        let mut command = if cfg!(unix) && Path::new("/usr/bin/nice").exists() {
            let mut c = Command::new("/usr/bin/nice");
            c.args(["-n", "10"]).arg(staged_bin);
            c
        } else {
            Command::new(staged_bin)
        };
        super::trial::isolate(&mut command);
        let mut child = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (tx, rx) = mpsc::channel();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("no stdout"))?;
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr_tail = std::sync::Arc::new(Mutex::new(Vec::new()));
        if let Some(stderr) = child.stderr.take() {
            let tail = stderr_tail.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if let Ok(mut t) = tail.lock() {
                        t.push(line);
                        let excess = t.len().saturating_sub(8);
                        t.drain(..excess);
                    }
                }
            });
        }
        Ok(Self::with_parts(
            build,
            Some(child),
            rx,
            stderr_tail,
            from_epoch,
            required,
        ))
    }

    fn with_parts(
        build: u64,
        child: Option<Child>,
        lines: Receiver<String>,
        stderr_tail: std::sync::Arc<Mutex<Vec<String>>>,
        from_epoch: u64,
        required: u64,
    ) -> Self {
        Self {
            build,
            child,
            lines,
            stderr_tail,
            expected: BTreeMap::new(),
            agreed: 0,
            required: required.max(1),
            last_heard: Instant::now(),
            from_epoch,
            verdict: None,
        }
    }

    /// Seals agreed so far, and seals required.
    pub fn progress(&self) -> (u64, u64) {
        (self.agreed, self.required)
    }

    /// The first epoch whose seal this run checks.
    pub fn from_epoch(&self) -> u64 {
        self.from_epoch
    }

    /// Records this node's own checkpoint for the seal of `epoch` (see
    /// [`shadow_checkpoint_line`]).
    pub fn expect(&mut self, epoch: u64, line: String) {
        if epoch >= self.from_epoch && self.verdict.is_none() {
            self.expected.insert(epoch, line);
        }
    }

    fn reject(&mut self, why: String) -> ShadowVerdict {
        self.stop();
        let v = ShadowVerdict::Rejected(why);
        self.verdict = Some(v.clone());
        v
    }

    /// Reads what the shadow said since the last call and compares it.
    pub fn poll(&mut self) -> ShadowVerdict {
        if let Some(v) = &self.verdict {
            return v.clone();
        }
        loop {
            match self.lines.try_recv() {
                Ok(line) => {
                    self.last_heard = Instant::now();
                    if let Some(v) = self.take_line(&line) {
                        return v;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    let tail = self
                        .stderr_tail
                        .lock()
                        .map(|t| t.join(" | "))
                        .unwrap_or_default();
                    return self.reject(format!("the shadow run stopped: {tail}"));
                }
            }
        }
        if self.last_heard.elapsed() >= SHADOW_SILENCE {
            return self.reject("the shadow run said nothing for ten minutes".to_owned());
        }
        if let Some(why) = self.conduct_breach() {
            return self.reject(why);
        }
        ShadowVerdict::Running {
            agreed: self.agreed,
            required: self.required,
        }
    }

    /// A socket, or an open identity file, means the trial is doing more than replaying the log.
    fn conduct_breach(&self) -> Option<String> {
        let child = self.child.as_ref()?;
        let pid = child.id();
        if super::trial::process_has_socket(pid) {
            return Some("the shadow run opened a network connection".to_owned());
        }
        if super::trial::process_opened_secret(pid) {
            return Some("the shadow run opened the node identity or the miner wallet".to_owned());
        }
        None
    }

    fn take_line(&mut self, line: &str) -> Option<ShadowVerdict> {
        if line.starts_with(BROKEN) || line.starts_with(FAILED) {
            return Some(self.reject(line.to_owned()));
        }
        if line.starts_with(ALIVE) {
            return None;
        }
        if !line.starts_with(CHECKPOINT) {
            return Some(self.reject(format!(
                "the shadow run said something other than a checkpoint: {line}"
            )));
        }
        let epoch = line
            .strip_prefix(CHECKPOINT)?
            .split(' ')
            .find_map(|w| w.strip_prefix("epoch="))
            .and_then(|e| e.parse::<u64>().ok())?;
        // A later seal must not erase an earlier one that was never compared. The release
        // chooses what it prints, and 1,440 seals have to agree in a row (UPGRADES.md §12):
        // skipping a seal this node recorded, then matching a later one, would drop the
        // skipped comparison and could still pass.
        if let Some(&earlier) = self.expected.keys().next()
            && earlier < epoch
        {
            return Some(self.reject(format!(
                "the release skipped the seal of epoch {earlier} and reported epoch {epoch}"
            )));
        }
        // Seals before this node started recording, or replayed again after the log was
        // rewritten, have nothing to compare with.
        let expected = self.expected.remove(&epoch)?;
        if expected != line {
            return Some(self.reject(format!(
                "the release computes a different ledger at the seal of epoch {epoch}: it \
                 says `{line}`, this node holds `{expected}`"
            )));
        }
        self.agreed += 1;
        if self.agreed >= self.required {
            self.stop();
            self.verdict = Some(ShadowVerdict::Passed);
            return Some(ShadowVerdict::Passed);
        }
        None
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ShadowRun {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(required: u64) -> (ShadowRun, mpsc::Sender<String>) {
        let (tx, rx) = mpsc::channel();
        let shadow = ShadowRun::with_parts(
            9,
            None,
            rx,
            std::sync::Arc::new(Mutex::new(Vec::new())),
            10,
            required,
        );
        (shadow, tx)
    }

    fn line(epoch: u64, circulating: u64) -> String {
        let mut state = LedgerState::new();
        state.circulating_supply = Amount::from_bits(circulating);
        shadow_checkpoint_line(epoch, &state)
    }

    #[test]
    fn a_shadow_that_says_anything_but_a_checkpoint_is_rejected() {
        let (mut shadow, tx) = run(1);
        shadow.expect(10, line(10, 1));
        tx.send("dial 203.0.113.5:443".to_owned()).unwrap();
        assert!(matches!(
            shadow.poll(),
            ShadowVerdict::Rejected(why) if why.contains("other than a checkpoint")
        ));
    }

    /// Proves CLAIM-UPG-02.
    #[test]
    fn a_shadow_passes_on_agreeing_seals_and_is_rejected_on_one_difference() {
        let (mut agreeing, tx) = run(3);
        for epoch in 10..13 {
            agreeing.expect(epoch, line(epoch, 100 + epoch));
        }
        // Seals before the run began are not compared.
        tx.send(line(9, 1)).unwrap();
        tx.send(line(10, 110)).unwrap();
        tx.send(line(11, 111)).unwrap();
        assert_eq!(
            agreeing.poll(),
            ShadowVerdict::Running {
                agreed: 2,
                required: 3
            }
        );
        tx.send(line(12, 112)).unwrap();
        assert_eq!(agreeing.poll(), ShadowVerdict::Passed);

        // One bit of supply different at one seal rejects the release.
        let (mut differing, tx) = run(3);
        differing.expect(10, line(10, 110));
        differing.expect(11, line(11, 111));
        tx.send(line(10, 110)).unwrap();
        tx.send(line(11, 112)).unwrap();
        assert!(
            matches!(differing.poll(), ShadowVerdict::Rejected(why) if why.contains("epoch 11"))
        );

        // A money rule the release finds broken in the log rejects it too.
        let (mut broken, tx) = run(3);
        tx.send(format!("{BROKEN} money rule broken")).unwrap();
        assert!(matches!(broken.poll(), ShadowVerdict::Rejected(_)));

        // So does a shadow that stops.
        let (mut stopped, tx) = run(3);
        drop(tx);
        assert!(matches!(stopped.poll(), ShadowVerdict::Rejected(why) if why.contains("stopped")));
    }

    #[test]
    fn a_required_by_epoch_shortens_the_shadow_within_bounds() {
        assert_eq!(required_shadow_seals(None, 5), SHADOW_SEALS);
        assert_eq!(required_shadow_seals(Some(1_000), 0), 500);
        assert_eq!(required_shadow_seals(Some(10), 0), MIN_SHADOW_SEALS);
        assert_eq!(required_shadow_seals(Some(1_000_000), 0), SHADOW_SEALS);
    }

    /// A release that stays quiet on one seal and matches the next is rejected. Matching
    /// the later seal used to delete the earlier checkpoint before it was compared.
    #[test]
    fn a_shadow_that_skips_a_seal_is_rejected() {
        let (mut shadow, tx) = run(1);
        shadow.expect(10, line(10, 999));
        shadow.expect(11, line(11, 111));
        tx.send(line(11, 111)).unwrap();
        assert!(
            matches!(shadow.poll(), ShadowVerdict::Rejected(why) if why.contains("skipped") && why.contains("10"))
        );
    }

    /// The shadow replays a real log as the node writes it and checkpoints exactly what the node
    /// holds before each seal; a settlement that mints too much stops it.
    #[test]
    fn a_replayed_log_checkpoints_what_the_node_holds() {
        let dir = env::temp_dir().join(format!("xcr_shadow_replay_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal = dir.join("credit.wal");
        let mut node = xcr_storage::PersistentLedger::open(&wal).unwrap();
        let settle = |epoch: u64, minted: u64| WalRecord::RecordEpochSettlement {
            epoch: EpochId(epoch),
            minted_emission: Amount::from_bits(minted),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        };
        let emission = xcr_kernel::money::epoch_emission(EpochId(1)).bits();
        node.append(settle(1, emission)).unwrap();
        let expected = shadow_checkpoint_line(2, &node);
        node.append(WalRecord::OpenSeal {
            epoch: EpochId(2),
            time_unix: 120,
        })
        .unwrap();

        let mut follower = WalFollower::new(&wal);
        let mut seen = Vec::new();
        follower
            .poll(|_, record, state| {
                assert!(money_rule_broken(NetworkProfile::Mainnet, record, state).is_none());
                if let WalRecord::OpenSeal { epoch, .. } = record {
                    seen.push(shadow_checkpoint_line(epoch.0, state));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, vec![expected]);

        // Two epochs' emission in one settlement is a broken money rule on every network.
        let greedy = settle(2, 2 * emission);
        assert!(
            money_rule_broken(NetworkProfile::LocalDevnet, &greedy, follower.state()).is_some()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
