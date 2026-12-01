//! Disk spool: one JSON file per batch, written atomically and fsynced before
//! the source position is saved. The sender uploads the oldest file first and
//! deletes it after the server confirms it.

use crate::event::Event;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const MAX_EVENTS: usize = 500;
pub const DEFAULT_MAX_BYTES: u64 = 100 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Segment {
    pub batch_id: String,
    pub events: Vec<Event>,
}

pub struct Spool {
    dir: PathBuf,
    max_bytes: u64,
}

impl Spool {
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Spool> {
        fs::create_dir_all(dir)?;
        // leftovers of a crash mid-write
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
    pub fn write(&self, events: Vec<Event>) -> io::Result<PathBuf> {
        let segment = Segment {
            batch_id: random_hex16()?,
            events,
        };
        let name = format!(
            "{:020}-{}.json",
            crate::timefmt::now_micros(),
            segment.batch_id
        );
        let path = self.dir.join(&name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&serde_json::to_vec(&segment)?)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        File::open(&self.dir)?.sync_all()?;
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
        spool.write(vec![ev("a")]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        spool.write(vec![ev("b")]).unwrap();

        let (path, seg) = spool.oldest().unwrap();
        assert_eq!(seg.events[0].message, "a");
        assert_eq!(seg.batch_id.len(), 32);
        spool.remove(&path).unwrap();
        assert_eq!(spool.oldest().unwrap().1.events[0].message, "b");
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn cap_drops_oldest_and_bad_files_are_set_aside() {
        let dir = tmpdir("cap");
        let spool = Spool::open(&dir, 150).unwrap();
        for m in ["one", "two", "three"] {
            spool.write(vec![ev(m)]).unwrap();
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
