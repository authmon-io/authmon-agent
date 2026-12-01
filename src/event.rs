//! One sshd log line, as sent to the server (see docs/PROTOCOL.md).

use serde::{Deserialize, Serialize};

/// Programs whose lines are forwarded: sshd, `sshd-session` (OpenSSH 9.8+),
/// `sshd-auth` (OpenSSH 10).
pub const PROGRAMS: [&str; 3] = ["sshd", "sshd-session", "sshd-auth"];

pub fn is_sshd(program: &str) -> bool {
    PROGRAMS.contains(&program)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Event {
    /// RFC 3339 timestamp; the server uses its own clock when missing.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ts: Option<String>,
    pub program: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pid: Option<u32>,
    pub message: String,
}

/// Where a source has read up to. Saved only after the events before it are
/// safely in the spool.
#[derive(Clone, Debug, PartialEq)]
pub enum Position {
    Journal(String),
    File { inode: u64, offset: u64 },
}

/// An event plus the position just after it.
pub type Item = (Event, Position);
