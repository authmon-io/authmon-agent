//! Saved read positions in the state directory (`journal.cursor`, `file.offset`).

use crate::event::Position;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub struct State {
    dir: PathBuf,
}

impl State {
    pub fn new(dir: &Path) -> State {
        State {
            dir: dir.to_path_buf(),
        }
    }

    pub fn journal_cursor(&self) -> Option<String> {
        fs::read_to_string(self.dir.join("journal.cursor"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// (inode, offset)
    pub fn file_offset(&self) -> Option<(u64, u64)> {
        let text = fs::read_to_string(self.dir.join("file.offset")).ok()?;
        let (inode, offset) = text.trim().split_once(' ')?;
        Some((inode.parse().ok()?, offset.parse().ok()?))
    }

    pub fn save(&self, pos: &Position) -> io::Result<()> {
        let (name, text) = match pos {
            Position::Journal(c) => ("journal.cursor", c.clone()),
            Position::File { inode, offset } => ("file.offset", format!("{inode} {offset}")),
        };
        let path = self.dir.join(name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let dir = std::env::temp_dir().join(format!("authmon-agent-state-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let st = State::new(&dir);
        assert_eq!(st.journal_cursor(), None);
        st.save(&Position::Journal("s=1;i=2".into())).unwrap();
        st.save(&Position::File {
            inode: 7,
            offset: 1234,
        })
        .unwrap();
        assert_eq!(st.journal_cursor().as_deref(), Some("s=1;i=2"));
        assert_eq!(st.file_offset(), Some((7, 1234)));
        fs::remove_dir_all(dir).ok();
    }
}
