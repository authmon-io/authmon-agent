//! File source for systems without journald: tails a syslog file, follows
//! rotation (new inode) and truncation, forwards only sshd lines.

use crate::event::{Event, Item, Position, is_sshd};
use crate::timefmt::{bsd_to_rfc3339, now_micros};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

pub const CANDIDATES: [&str; 3] = ["/var/log/auth.log", "/var/log/secure", "/var/log/messages"];

pub fn default_path() -> Option<PathBuf> {
    CANDIDATES.iter().map(PathBuf::from).find(|p| p.exists())
}

/// Runs forever. `saved`: (inode, offset) from the last run. Same inode:
/// continue there. Different inode (rotated while we were stopped): read the
/// new file from the start. Nothing saved: start at the end (no history).
pub fn run(path: PathBuf, saved: Option<(u64, u64)>, utc_offset: i64, tx: Sender<Item>) {
    let mut first = true;
    loop {
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!(
                    "warning: can't open {}: {e}; retrying in 5 s",
                    path.display()
                );
                thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let inode = meta.ino();
        let mut offset = match (first, saved) {
            (true, Some((i, o))) if i == inode && o <= meta.len() => o,
            (true, Some(_)) => 0,
            (true, None) => meta.len(),
            (false, _) => 0,
        };
        first = false;
        if file.seek(SeekFrom::Start(offset)).is_err() {
            continue;
        }

        let mut pending = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => {
                    if rotated(&path, inode) {
                        // the old file is finished (we read to EOF); switch over
                        break;
                    }
                    if let Ok(m) = std::fs::metadata(&path) {
                        if m.len() < offset {
                            eprintln!(
                                "info: {} was truncated; reading from the start",
                                path.display()
                            );
                            offset = 0;
                            pending.clear();
                            let _ = file.seek(SeekFrom::Start(0));
                        }
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    // only complete lines; keep a partial last line for later
                    while let Some(nl) = pending.iter().position(|b| *b == b'\n') {
                        let line: Vec<u8> = pending.drain(..=nl).collect();
                        offset += line.len() as u64;
                        let text = String::from_utf8_lossy(&line[..line.len() - 1]);
                        if let Some(event) = parse_line(&text, utc_offset, now_micros()) {
                            if tx.send((event, Position::File { inode, offset })).is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("warning: reading {}: {e}", path.display());
                    thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }
}

fn rotated(path: &Path, inode: u64) -> bool {
    std::fs::metadata(path)
        .map(|m| m.ino() != inode)
        .unwrap_or(false)
}

/// A syslog line -> event, if it comes from sshd. Formats:
/// `Dec  1 21:04:05 host sshd[123]: msg` (classic, local time) and
/// `2026-12-01T21:04:05.123456+01:00 host sshd[123]: msg` (rsyslog/syslog-ng ISO).
pub fn parse_line(line: &str, utc_offset: i64, now_us: i64) -> Option<Event> {
    let (ts, rest) = if line.as_bytes().first()?.is_ascii_digit() {
        let (stamp, rest) = line.split_once(' ')?;
        if stamp.len() < 19 || stamp.as_bytes().get(10) != Some(&b'T') {
            return None;
        }
        (Some(stamp.to_string()), rest)
    } else {
        if line.len() < 16 || !line.is_char_boundary(15) {
            return None;
        }
        (
            bsd_to_rfc3339(&line[..15], utc_offset, now_us),
            line[15..].trim_start(),
        )
    };

    // host, then "program[pid]: message" or "program: message"
    let (_host, rest) = rest.split_once(' ')?;
    let (tag, message) = rest.split_once(": ")?;
    let (program, pid) = match tag.split_once('[') {
        Some((p, pid)) => (p, pid.trim_end_matches(']').parse().ok()),
        None => (tag, None),
    };
    if !is_sshd(program) {
        return None;
    }
    Some(Event {
        ts,
        program: program.to_string(),
        pid,
        message: message.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timefmt::days_from_civil;
    use std::io::Write;
    use std::sync::mpsc;

    fn now() -> i64 {
        (days_from_civil(2026, 12, 1) * 86_400 + 22 * 3600) * 1_000_000
    }

    #[test]
    fn classic_syslog_line() {
        let e = parse_line(
            "Dec  1 21:04:05 web-1 sshd[4242]: Failed password for root from 198.51.100.9 port 4711 ssh2",
            0,
            now(),
        )
        .unwrap();
        assert_eq!(e.program, "sshd");
        assert_eq!(e.pid, Some(4242));
        assert_eq!(e.ts.as_deref(), Some("2026-12-01T21:04:05.000000Z"));
        assert!(e.message.starts_with("Failed password for root"));
    }

    #[test]
    fn iso_line_and_filtering() {
        let e = parse_line(
            "2026-12-01T21:04:05.123456+01:00 web-1 sshd-session[9]: Accepted publickey for a from 1.2.3.4 port 5 ssh2",
            0,
            now(),
        )
        .unwrap();
        assert_eq!(e.ts.as_deref(), Some("2026-12-01T21:04:05.123456+01:00"));
        assert_eq!(e.program, "sshd-session");
        assert!(parse_line("Dec  1 21:04:05 web-1 CRON[1]: (root) CMD (x)", 0, now()).is_none());
        assert!(parse_line("Dec  1 21:04:05 web-1 sshd-evil[1]: x", 0, now()).is_none());
        assert!(parse_line("garbage", 0, now()).is_none());
    }

    #[test]
    fn tails_and_follows_rotation() {
        let dir = std::env::temp_dir().join(format!("authmon-agent-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("auth.log");
        std::fs::write(
            &path,
            "Dec  1 21:00:00 h sshd[1]: old line, before the agent\n",
        )
        .unwrap();

        let (tx, rx) = mpsc::channel();
        let p = path.clone();
        thread::spawn(move || run(p, None, 0, tx));
        thread::sleep(Duration::from_millis(300));

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(f, "Dec  1 21:00:01 h sshd[2]: first").unwrap();
        writeln!(f, "Dec  1 21:00:02 h cron[3]: ignored").unwrap();
        let (e, pos) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(e.message, "first");
        assert!(matches!(pos, Position::File { .. }));

        // rotate: rename + new file
        std::fs::rename(&path, dir.join("auth.log.1")).unwrap();
        std::fs::write(&path, "Dec  1 21:00:03 h sshd[4]: after rotation\n").unwrap();
        let (e, _) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(e.message, "after rotation");

        std::fs::remove_dir_all(dir).ok();
    }
}
