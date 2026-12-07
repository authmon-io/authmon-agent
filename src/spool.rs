//! Disk spool: one JSON file per batch, written atomically and fsynced before
//! the source position is saved. The sender uploads the oldest file first and
//! deletes it after the server confirms it.

use crate::event::Event;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const MAX_EVENTS: usize = 500;
/// The server refuses a request with more than 1 MiB of messages; stay well below it.
pub const MAX_BATCH_BYTES: usize = 800 * 1024;
pub const DEFAULT_MAX_BYTES: u64 = 100 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Segment {
    pub batch_id: String,
    pub events: Vec<Event>,
}

/// What is written to disk; the same JSON as `Segment`, serialised from borrowed events so a failed
/// write leaves the caller's events where they were.
#[derive(Serialize)]
struct SegmentRef<'a> {
    batch_id: &'a str,
    events: &'a [Event],
}

/// How many of the leading events fit in one batch (at least one).
pub fn batch_len(events: &[Event]) -> usize {
    let mut bytes = 0;
    for (i, e) in events.iter().enumerate() {
        bytes += e.weight();
        if i >= MAX_EVENTS || (i > 0 && bytes > MAX_BATCH_BYTES) {
            return i;
        }
    }
    events.len()
}

pub struct Spool {
    dir: PathBuf,
    max_bytes: u64,
}

impl Spool {
    /// For `status`: looks at the spool without touching it (the running agent may be writing a
    /// file right now, so nothing is created or cleaned up).
    pub fn peek(dir: &Path, max_bytes: u64) -> Spool {
        Spool {
            dir: dir.to_path_buf(),
            max_bytes,
        }
    }

    /// For `run`: creates the directory and removes `.tmp` leftovers of a crash mid-write.
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Spool> {
        fs::create_dir_all(dir)?;
        for entry in fs::read_dir(dir)?.flatten() {
            if entry.path().extension().is_some_and(|e| e == "tmp") {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(Spool {
            dir: dir.to_path_buf(),
            max_bytes,
        })
    }

    /// Writes one segment durably (tmp file, fsync, rename, fsync dir).
    pub fn write(&self, events: &[Event]) -> io::Result<PathBuf> {
        let batch_id = random_hex16()?;
        let segment = SegmentRef {
            batch_id: &batch_id,
            events,
        };
        let name = format!("{:020}-{}.json", crate::timefmt::now_micros(), batch_id);
        let path = self.dir.join(&name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        let written = (|| -> io::Result<()> {
            let mut f = File::create(&tmp)?;
            f.write_all(&serde_json::to_vec(&segment)?)?;
            f.sync_all()?;
            fs::rename(&tmp, &path)?;
            File::open(&self.dir)?.sync_all()
        })();
        if let Err(e) = written {
            // don't leave half a file behind when the disk is full
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(path)
    }

    /// The oldest segment, if any. Unreadable files are moved aside.
    pub fn oldest(&self) -> Option<(PathBuf, Segment)> {
        for path in self.segments() {
            let mut text = String::new();
            let parsed = File::open(&path)
                .and_then(|mut f| f.read_to_string(&mut text))
                .ok()
                .and_then(|_| serde_json::from_str::<Segment>(&text).ok());
            match parsed {
                Some(seg) => return Some((path, seg)),
                None => {
                    eprintln!(
                        "warning: unreadable spool file {}, setting it aside",
                        path.display()
                    );
                    let _ = fs::rename(&path, path.with_extension("bad"));
                }
            }
        }
        None
    }

    pub fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    /// Spool files sorted oldest first (names start with a timestamp).
    pub fn segments(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(&self.dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|e| e == "json"))
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        files
    }

    pub fn size_bytes(&self) -> u64 {
        self.segments()
            .iter()
            .filter_map(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .sum()
    }

    /// Drops the oldest segments while the spool is over its cap.
    pub fn enforce_cap(&self) -> usize {
        let mut dropped = 0;
        let mut size = self.size_bytes();
        for path in self.segments() {
            if size <= self.max_bytes {
                break;
            }
            let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if fs::remove_file(&path).is_ok() {
                size -= len;
                dropped += 1;
            }
        }
        if dropped > 0 {
            eprintln!(
                "warning: spool over {} bytes, dropped the {dropped} oldest batches",
                self.max_bytes
            );
        }
        dropped
    }
}

/// 16 random bytes as 32 hex characters (the batch id).
pub fn random_hex16() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(msg: &str) -> Event {
        Event {
            ts: None,
            program: "sshd".into(),
            pid: Some(1),
            message: msg.into(),
        }
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("authmon-agent-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn fifo_and_remove() {
        let dir = tmpdir("spool");
        let spool = Spool::open(&dir, DEFAULT_MAX_BYTES).unwrap();
        assert!(spool.oldest().is_none());
        spool.write(&[ev("a")]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        spool.write(&[ev("b")]).unwrap();

        let (path, seg) = spool.oldest().unwrap();
        assert_eq!(seg.events[0].message, "a");
        assert_eq!(seg.batch_id.len(), 32);
        spool.remove(&path).unwrap();
        assert_eq!(spool.oldest().unwrap().1.events[0].message, "b");
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn batches_respect_the_count_and_byte_limits() {
        let many: Vec<Event> = (0..600).map(|_| ev("x")).collect();
        assert_eq!(batch_len(&many), MAX_EVENTS);

        let big: Vec<Event> = (0..300).map(|_| ev(&"y".repeat(8000))).collect();
        let n = batch_len(&big);
        assert!(n > 1 && n < big.len());
        assert!(big[..n].iter().map(Event::weight).sum::<usize>() <= MAX_BATCH_BYTES);

        // one event is always a batch of its own
        assert_eq!(batch_len(&big[..1]), 1);
        assert_eq!(batch_len(&[]), 0);
    }

    #[test]
    fn peek_leaves_the_directory_alone() {
        let dir = tmpdir("peek");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("0001-abc.json.tmp"), "half a batch").unwrap();
        let spool = Spool::peek(&dir, DEFAULT_MAX_BYTES);
        assert!(spool.segments().is_empty());
        assert!(dir.join("0001-abc.json.tmp").exists());
        // and a missing directory is just empty
        assert!(Spool::peek(&dir.join("nope"), 1).segments().is_empty());
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn cap_drops_oldest_and_bad_files_are_set_aside() {
        let dir = tmpdir("cap");
        let spool = Spool::open(&dir, 150).unwrap();
        for m in ["one", "two", "three"] {
            spool.write(&[ev(m)]).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(spool.enforce_cap() >= 1);
        assert_eq!(spool.oldest().unwrap().1.events[0].message, "three");

        fs::write(dir.join("00000000000000000000-bad.json"), "{nope").unwrap();
        assert_eq!(spool.oldest().unwrap().1.events[0].message, "three");
        assert!(dir.join("00000000000000000000-bad.bad").exists());
        fs::remove_dir_all(dir).ok();
    }
}
