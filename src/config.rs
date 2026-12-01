//! `/etc/authmon-agent/agent.conf`: `key=value` lines, `#` comments.
//! Written by `authmon-agent enroll` with mode 0600 (it holds the host token).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const DEFAULT_PATH: &str = "/etc/authmon-agent/agent.conf";
pub const DEFAULT_URL: &str = "https://app.authmon.io";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/authmon-agent";

#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    /// journald via `journalctl`, or a log file when there is no journal
    Auto,
    Journal,
    File(PathBuf),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub url: String,
    pub host_token: String,
    pub hostname: String,
    pub source: Source,
    pub state_dir: PathBuf,
    /// PEM file with the CA(s) to trust instead of the built-in roots
    pub ca_file: Option<PathBuf>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = fs::read_to_string(path).map_err(|e| {
            format!(
                "can't read {}: {e} (run `authmon-agent enroll <group-token>` first)",
                path.display()
            )
        })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let map = parse_pairs(text);
        let get = |k: &str| map.get(k).cloned();

        let host_token = get("host_token").ok_or("host_token is missing")?;
        if !host_token.starts_with("amh_") {
            return Err("host_token must start with amh_".into());
        }

        let source = match get("source").as_deref() {
            None | Some("auto") => Source::Auto,
            Some("journal") => Source::Journal,
            Some(s) if s.starts_with("file:") => Source::File(PathBuf::from(&s[5..])),
            Some(other) => {
                return Err(format!(
                    "unknown source: {other} (auto, journal or file:/path)"
                ));
            }
        };

        Ok(Config {
            url: get("url")
                .unwrap_or_else(|| DEFAULT_URL.into())
                .trim_end_matches('/')
                .into(),
            host_token,
            hostname: get("hostname").ok_or("hostname is missing")?,
            source,
            state_dir: get("state_dir")
                .map(PathBuf::from)
                .unwrap_or_else(|| DEFAULT_STATE_DIR.into()),
            ca_file: get("ca_file").map(PathBuf::from),
        })
    }

    /// Writes the file atomically, readable by its owner only.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut text =
            String::from("# authmon-agent configuration, written by `authmon-agent enroll`.\n");
        text += "# Keep it private: host_token authenticates this server.\n";
        text += &format!(
            "url={}\nhostname={}\nhost_token={}\n",
            self.url, self.hostname, self.host_token
        );
        match &self.source {
            Source::Auto => {}
            Source::Journal => text += "source=journal\n",
            Source::File(p) => text += &format!("source=file:{}\n", p.display()),
        }
        if self.state_dir != Path::new(DEFAULT_STATE_DIR) {
            text += &format!("state_dir={}\n", self.state_dir.display());
        }
        if let Some(ca) = &self.ca_file {
            text += &format!("ca_file={}\n", ca.display());
        }

        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("conf.tmp");
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;

        // the service runs as user `authmon-agent`: let its group read the
        // file (0640 root:authmon-agent), still hidden from everyone else
        if let Some(gid) = group_id(SERVICE_GROUP) {
            if std::os::unix::fs::chown(path, None, Some(gid)).is_ok() {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o640))?;
            }
        }
        Ok(())
    }
}

pub const SERVICE_GROUP: &str = "authmon-agent";

/// gid of a group from /etc/group (no libc needed).
pub fn group_id(name: &str) -> Option<u32> {
    fs::read_to_string("/etc/group")
        .ok()?
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            (f.next()? == name).then(|| f.nth(1)?.parse().ok())?
        })
}

pub fn parse_pairs(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_defaults() {
        let c = Config::parse("# x\nhost_token=amh_abc\nhostname=web-1\n").unwrap();
        assert_eq!(c.url, DEFAULT_URL);
        assert_eq!(c.source, Source::Auto);
        assert_eq!(c.state_dir, PathBuf::from(DEFAULT_STATE_DIR));

        let c = Config::parse(
            "url=https://x.test/\nhost_token=amh_a\nhostname=h\nsource=file:/var/log/secure\n",
        )
        .unwrap();
        assert_eq!(c.url, "https://x.test");
        assert_eq!(c.source, Source::File("/var/log/secure".into()));
    }

    #[test]
    fn rejects_bad_config() {
        assert!(Config::parse("hostname=h").is_err());
        assert!(Config::parse("host_token=amt_group\nhostname=h").is_err());
        assert!(Config::parse("host_token=amh_a\nhostname=h\nsource=kafka").is_err());
    }

    #[test]
    fn save_roundtrip_is_private() {
        let dir = std::env::temp_dir().join(format!("authmon-agent-cfg-{}", std::process::id()));
        let path = dir.join("agent.conf");
        let c = Config::parse("host_token=amh_secret\nhostname=web-1\nsource=journal\n").unwrap();
        c.save(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let back = Config::load(&path).unwrap();
        assert_eq!(back.host_token, "amh_secret");
        assert_eq!(back.source, Source::Journal);
        fs::remove_dir_all(dir).ok();
    }
}
