//! Wires sources, spool and sender together (`authmon-agent run`).

use crate::client::{Client, Outcome};
use crate::event::{Event, Item, Position};
use crate::spool::{MAX_BATCH_BYTES, MAX_EVENTS, Spool, batch_len};
use crate::state::State;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// While the spool can't be written (disk full), events wait in memory; past this many the oldest
/// are dropped, like the spool does at its size cap.
const MAX_BUFFERED: usize = 20_000;
pub const FLUSH_AFTER: Duration = Duration::from_secs(2);
pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(300);

/// Collects events and writes them to the spool at most every 2 s (or a full batch). The source
/// position is saved only after the spool write. When the write fails the events stay in memory
/// (bounded by `MAX_BUFFERED`) and the next try is 2 s later.
pub fn batcher(rx: Receiver<Item>, spool: Arc<Spool>, state: State) {
    let mut buf: Vec<Event> = Vec::new();
    let mut bytes = 0usize;
    let mut last_pos: Option<Position> = None;
    let mut flush_at: Option<Instant> = None; // when the buffer is written next
    let mut blocked_until = Instant::now(); // no spool write before this (after a failure)

    loop {
        let timeout = flush_at
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_secs(3600));
        match rx.recv_timeout(timeout) {
            Ok((mut event, pos)) => {
                event.truncate_message();
                bytes += event.weight();
                buf.push(event);
                last_pos = Some(pos);
                let now = Instant::now();
                flush_at.get_or_insert(now + FLUSH_AFTER);
                if buf.len() >= MAX_EVENTS || bytes >= MAX_BATCH_BYTES {
                    // a full batch goes out at once
                    flush_at = Some(now.max(blocked_until));
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                flush(&mut buf, &mut last_pos, &spool, &state);
                return;
            }
        }
        if flush_at.is_some_and(|t| Instant::now() >= t) {
            if flush(&mut buf, &mut last_pos, &spool, &state) {
                bytes = 0;
                flush_at = None;
            } else {
                // disk full or similar: keep the events, try again shortly
                blocked_until = Instant::now() + FLUSH_AFTER;
                flush_at = Some(blocked_until);
                if buf.len() > MAX_BUFFERED {
                    let drop = buf.len() - MAX_BUFFERED;
                    buf.drain(..drop);
                    bytes = buf.iter().map(Event::weight).sum();
                    eprintln!("warning: spool not writable, dropped the {drop} oldest events");
                }
            }
        }
    }
}

/// Writes everything in `buf` to the spool in batches that respect the server's limits. What could
/// not be written stays in `buf` (nothing is lost on a write error), and the read position is only
/// saved once all of it is on disk.
fn flush(buf: &mut Vec<Event>, pos: &mut Option<Position>, spool: &Spool, state: &State) -> bool {
    while !buf.is_empty() {
        let n = batch_len(buf);
        if let Err(e) = spool.write(&buf[..n]) {
            eprintln!("error: can't write to the spool: {e}");
            return false;
        }
        buf.drain(..n);
    }
    if let Some(p) = pos.take() {
        if let Err(e) = state.save(&p) {
            eprintln!("warning: can't save the read position: {e}");
        }
    }
    true
}

/// Uploads spooled batches, oldest first, forever.
pub fn sender(spool: Arc<Spool>, client: Arc<Client>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        spool.enforce_cap();
        let Some((path, segment)) = spool.oldest() else {
            thread::sleep(Duration::from_millis(500));
            continue;
        };
        match client.send(&segment) {
            Outcome::Accepted => {
                let _ = spool.remove(&path);
                backoff = Duration::from_secs(1);
            }
            Outcome::Rejected(why) => {
                eprintln!(
                    "error: server refused batch {}: {why}; dropping it",
                    segment.batch_id
                );
                let _ = spool.remove(&path);
            }
            Outcome::Unauthorized => {
                eprintln!(
                    "error: the server doesn't accept this host's token (revoked?). \
                     Run `authmon-agent enroll <group-token> --replace` and restart. Retrying in 5 min."
                );
                thread::sleep(MAX_BACKOFF);
            }
            Outcome::Retry(after) => {
                let wait = after.unwrap_or(backoff).min(MAX_BACKOFF);
                thread::sleep(jitter(wait));
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

pub fn heartbeat(client: Arc<Client>) {
    loop {
        if let Outcome::Unauthorized = client.heartbeat() {
            eprintln!("error: heartbeat refused: this host's token is not valid any more");
        }
        thread::sleep(HEARTBEAT_EVERY);
    }
}

// up to +25 % so many agents don't retry in lockstep
fn jitter(d: Duration) -> Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.subsec_nanos())
        .unwrap_or(0) as u64;
    d + Duration::from_millis(nanos % (d.as_millis() as u64 / 4 + 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn ev(m: &str) -> Event {
        Event {
            ts: None,
            program: "sshd".into(),
            pid: None,
            message: m.into(),
        }
    }

    #[test]
    fn a_failed_spool_write_loses_nothing() {
        let base = std::env::temp_dir().join(format!("authmon-agent-flush-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("state");
        let spool = Spool::open(&dir.join("spool"), 1 << 20).unwrap();
        let state = State::new(&dir);

        // the spool directory is gone (as if the disk misbehaved): writes fail
        fs::remove_dir_all(dir.join("spool")).unwrap();
        fs::write(dir.join("spool"), "in the way").unwrap();

        let mut buf = vec![ev("one"), ev("two")];
        let mut pos = Some(Position::File {
            inode: 1,
            offset: 9,
        });
        assert!(!flush(&mut buf, &mut pos, &spool, &state));
        assert_eq!(buf.len(), 2, "events must stay in memory");
        assert!(pos.is_some(), "the position must not move");

        // the disk is back: everything goes out, in order, and the position is saved
        fs::remove_file(dir.join("spool")).unwrap();
        fs::create_dir_all(dir.join("spool")).unwrap();
        assert!(flush(&mut buf, &mut pos, &spool, &state));
        assert!(buf.is_empty() && pos.is_none());
        let (_, seg) = spool.oldest().unwrap();
        assert_eq!(seg.events.len(), 2);
        assert_eq!(seg.events[0].message, "one");
        assert_eq!(state.file_offset(), Some((1, 9)));
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn big_buffers_are_split_into_acceptable_batches() {
        let base = std::env::temp_dir().join(format!("authmon-agent-split-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let spool = Spool::open(&base.join("spool"), 1 << 30).unwrap();
        let state = State::new(&base);
        let long = "z".repeat(8000);
        let mut buf: Vec<Event> = (0..400).map(|_| ev(&long)).collect(); // 3.2 MB
        let mut pos = None;
        assert!(flush(&mut buf, &mut pos, &spool, &state));
        let files = spool.segments();
        assert!(files.len() >= 4, "got {} batches", files.len());
        for f in files {
            assert!(fs::metadata(f).unwrap().len() < 1024 * 1024);
        }
        fs::remove_dir_all(base).ok();
    }
}
