//! How a node runs a release it has not installed yet.
//!
//! The trial process gets a cleared environment, plus the few variables the operating system
//! needs to start a program. It is not given the node identity or the miner wallet. The shadow
//! run then refuses the release if that process opens a socket, opens either of those files,
//! or prints anything other than a checkpoint.

use std::process::Command;

/// Variables a freshly started program needs from the operating system. Nothing else is passed
/// through, so a release on trial cannot see the parent's secrets by inheriting them.
const KEPT_ENV: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
];

/// Clears `command`'s environment, then puts back [`KEPT_ENV`].
pub(super) fn isolate(command: &mut Command) {
    command.env_clear();
    for key in KEPT_ENV {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
}

/// `true` when `text`, as `netstat -ano` prints it, lists a TCP or UDP row owned by `pid`.
pub(super) fn netstat_lists_pid(text: &str, pid: u32) -> bool {
    let want = pid.to_string();
    text.lines().any(|line| {
        let mut cols = line.split_whitespace();
        let proto = cols.next().unwrap_or("");
        if !proto.eq_ignore_ascii_case("TCP") && !proto.eq_ignore_ascii_case("UDP") {
            return false;
        }
        cols.next_back() == Some(want.as_str())
    })
}

/// `true` when this process has a TCP or UDP socket. A failure to look is `false`: the shadow
/// run still compares the ledger, and an unexpected line is still refused.
pub(super) fn process_has_socket(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unix_has_socket(pid)
    }
    #[cfg(windows)]
    {
        windows_has_socket(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// `true` when this process has the node identity or the miner wallet open.
pub(super) fn process_opened_secret(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unix_opened_secret(pid)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[cfg(unix)]
fn unix_has_socket(pid: u32) -> bool {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    dir.flatten().any(|entry| {
        std::fs::read_link(entry.path())
            .ok()
            .is_some_and(|target| target.to_string_lossy().starts_with("socket:"))
    })
}

#[cfg(unix)]
fn unix_opened_secret(pid: u32) -> bool {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    dir.flatten().any(|entry| {
        std::fs::read_link(entry.path()).ok().is_some_and(|target| {
            let name = target.to_string_lossy();
            name.ends_with("node_identity.bin") || name.ends_with("miner.wallet")
        })
    })
}

#[cfg(windows)]
fn windows_has_socket(pid: u32) -> bool {
    let Ok(out) = Command::new("netstat").args(["-ano"]).output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    netstat_lists_pid(&text, pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netstat_rows_name_their_process() {
        let text = "\
Active Connections\n\
  Proto  Local Address          Foreign Address        State           PID\n\
  TCP    127.0.0.1:44000        127.0.0.1:9            ESTABLISHED     4242\n\
  UDP    0.0.0.0:9              *:*                                    7\n";
        assert!(netstat_lists_pid(text, 4242));
        assert!(netstat_lists_pid(text, 7));
        assert!(!netstat_lists_pid(text, 1));
    }
}
