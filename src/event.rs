//! One sshd log line, as sent to the server (see docs/PROTOCOL.md).

use serde::{Deserialize, Serialize};

/// Programs whose lines are forwarded: sshd, `sshd-session` (OpenSSH 9.8+),
/// `sshd-auth` (OpenSSH 10).
pub const PROGRAMS: [&str; 3] = ["sshd", "sshd-session", "sshd-auth"];

pub fn is_sshd(program: &str) -> bool {
    PROGRAMS.contains(&program)
}

/// Longest message the server takes (bytes); longer lines are cut here, at a character boundary,
/// so one oversized line can never cost a whole batch.
pub const MAX_MESSAGE: usize = 8192;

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

impl Event {
    pub fn truncate_message(&mut self) {
        if self.message.len() > MAX_MESSAGE {
            let mut end = MAX_MESSAGE;
            while !self.message.is_char_boundary(end) {
                end -= 1;
            }
            self.message.truncate(end);
        }
    }

    /// Size of this event in the request body (its JSON plus a comma). The server limits the
    /// messages to 1 MiB and nginx the whole body to 1 MiB, and JSON escaping can make a message
    /// several times longer than its bytes, so batches are measured by this, not by the text.
    pub fn weight(&self) -> usize {
        serde_json::to_vec(self)
            .map(|v| v.len())
            .unwrap_or(self.message.len() * 6 + 128)
            + 1
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(message: String) -> Event {
        Event {
            ts: None,
            program: "sshd".into(),
            pid: None,
            message,
        }
    }

    #[test]
    fn weight_is_the_json_size_so_escaping_counts() {
        let plain = ev("abcd".into());
        let quoted = ev("\"\"\"\"".into()); // each quote becomes two bytes
        assert_eq!(quoted.weight(), plain.weight() + 4);
        let control = ev("\u{1}\u{1}".into()); // \u0001 is six bytes per character
        assert!(control.weight() >= plain.weight() + 10 - 2);
    }

    #[test]
    fn long_messages_are_cut_on_a_character_boundary() {
        let mut e = ev("é".repeat(6000)); // 12,000 bytes, 2 per character
        e.truncate_message();
        assert!(e.message.len() <= MAX_MESSAGE && e.message.len() > MAX_MESSAGE - 2);
        assert!(e.message.chars().all(|c| c == 'é'));

        let mut short = ev("x".repeat(MAX_MESSAGE));
        short.truncate_message();
        assert_eq!(short.message.len(), MAX_MESSAGE);
    }
}
