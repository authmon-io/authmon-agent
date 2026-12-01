//! Wires sources, spool and sender together (`authmon-agent run`).

use crate::client::{Client, Outcome};
use crate::event::{Event, Item, Position};
use crate::spool::{MAX_EVENTS, Spool};
use crate::state::State;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

pub const FLUSH_AFTER: Duration = Duration::from_secs(2);
pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(300);

/// Collects events and writes them to the spool at most every 2 s (or 500
/// events). The source position is saved only after the spool write.
pub fn batcher(rx: Receiver<Item>, spool: Arc<Spool>, state: State) {
    let mut buf: Vec<Event> = Vec::new();
    let mut last_pos: Option<Position> = None;
    let mut first_at: Option<Instant> = None;

    loop {
        let timeout = first_at
            .map(|t| FLUSH_AFTER.saturating_sub(t.elapsed()))
            .unwrap_or(Duration::from_secs(3600));
        match rx.recv_timeout(timeout) {
            Ok((event, pos)) => {
                buf.push(event);
                last_pos = Some(pos);
                first_at.get_or_insert_with(Instant::now);
                if buf.len() < MAX_EVENTS {
                    continue;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                flush(&mut buf, &mut last_pos, &spool, &state);
                return;
            }
        }
        if first_at.is_some_and(|t| t.elapsed() >= FLUSH_AFTER) || buf.len() >= MAX_EVENTS {
            if flush(&mut buf, &mut last_pos, &spool, &state) {
                first_at = None;
            } else {
                // disk full or similar: keep the events, try again shortly
                first_at = Some(Instant::now());
            }
        }
    }
}

fn flush(buf: &mut Vec<Event>, pos: &mut Option<Position>, spool: &Spool, state: &State) -> bool {
    if buf.is_empty() {
        return true;
    }
    match spool.write(std::mem::take(buf)) {
        Ok(_) => {
            if let Some(p) = pos.take() {
                if let Err(e) = state.save(&p) {
                    eprintln!("warning: can't save the read position: {e}");
                }
            }
            true
        }
        Err(e) => {
            eprintln!("error: can't write to the spool: {e}");
            false
        }
    }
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
