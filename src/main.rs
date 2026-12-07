//! authmon-agent: sends sshd authentication events to Authmon.
//! See README.md and docs/PROTOCOL.md.

mod client;
mod config;
mod event;
mod filetail;
mod journal;
mod runner;
mod spool;
mod state;
mod timefmt;

use client::{Client, EnrollRequest, VERSION};
use config::{Config, Source};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, mpsc};
use std::thread;

const USAGE: &str = "\
authmon-agent: sends sshd authentication events to Authmon

USAGE:
    authmon-agent enroll <group-token> [--url URL] [--hostname NAME] [--replace] [--source auto|journal|file:PATH]
    authmon-agent run
    authmon-agent status
    authmon-agent --version

OPTIONS:
    --config PATH   configuration file (default /etc/authmon-agent/agent.conf,
                    or $AUTHMON_AGENT_CONFIG)

The group token is shown in the Authmon dashboard (group > Connect). It can
also be passed as $AUTHMON_GROUP_TOKEN, or as `-` to read it from stdin, so it
doesn't appear in the process list. Only the per-host token that enrollment
returns is stored on this machine.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("enroll") => enroll(&args[1..]),
        Some("run") => run(&args[1..]),
        Some("status") => status(&args[1..]),
        Some("--version" | "-V" | "version") => {
            println!("authmon-agent {VERSION}");
            Ok(())
        }
        Some("--help" | "-h" | "help") | None => {
            println!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(format!("unknown command: {other}\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--name value` from the arguments, and the remaining positional ones.
struct Opts {
    flags: Vec<(String, Option<String>)>,
    positional: Vec<String>,
}

impl Opts {
    fn parse(args: &[String], with_value: &[&str], switches: &[&str]) -> Result<Opts, String> {
        let mut opts = Opts {
            flags: vec![],
            positional: vec![],
        };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if with_value.contains(&a.as_str()) {
                let v = it.next().ok_or(format!("{a} needs a value"))?;
                opts.flags.push((a.clone(), Some(v.clone())));
            } else if switches.contains(&a.as_str()) {
                opts.flags.push((a.clone(), None));
            } else if a.starts_with("--") {
                return Err(format!("unknown option: {a}"));
            } else {
                opts.positional.push(a.clone());
            }
        }
        Ok(opts)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_deref())
    }

    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|(n, _)| n == name)
    }
}

fn config_path(opts: &Opts) -> PathBuf {
    opts.value("--config")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("AUTHMON_AGENT_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(config::DEFAULT_PATH))
}

fn enroll(args: &[String]) -> Result<(), String> {
    let opts = Opts::parse(
        args,
        &["--url", "--hostname", "--config", "--source", "--ca-file"],
        &["--replace"],
    )?;
    let token = match opts.positional.first().map(String::as_str) {
        Some("-") => {
            let mut s = String::new();
            std::io::stdin()
                .read_line(&mut s)
                .map_err(|e| e.to_string())?;
            s.trim().to_string()
        }
        Some(t) => t.to_string(),
        None => std::env::var("AUTHMON_GROUP_TOKEN")
            .map_err(|_| "the group token is missing\n\n".to_string() + USAGE)?,
    };
    if !token.starts_with("amt_") {
        return Err("that is not a group token (they start with amt_)".into());
    }

    // Enrolling again (a re-run of the installer, a new host token) keeps what was set by hand in
    // the existing file: server, log source, CA file, state directory. A flag overrides it.
    let path = config_path(&opts);
    let before = Config::load(&path).ok();

    let url = opts
        .value("--url")
        .map(str::to_string)
        .or_else(|| before.as_ref().map(|c| c.url.clone()))
        .unwrap_or_else(|| config::DEFAULT_URL.to_string())
        .trim_end_matches('/')
        .to_string();
    let hostname = opts
        .value("--hostname")
        .map(str::to_string)
        .unwrap_or_else(local_hostname);
    let source = match opts.value("--source") {
        None => before
            .as_ref()
            .map(|c| c.source.clone())
            .unwrap_or(Source::Auto),
        Some("auto") => Source::Auto,
        Some("journal") => Source::Journal,
        Some(s) if s.starts_with("file:") => Source::File(PathBuf::from(&s[5..])),
        Some(s) => return Err(format!("unknown source: {s}")),
    };
    let ca_file = opts
        .value("--ca-file")
        .map(PathBuf::from)
        .or_else(|| before.as_ref().and_then(|c| c.ca_file.clone()));
    let state_dir = before
        .as_ref()
        .map(|c| c.state_dir.clone())
        .unwrap_or_else(|| PathBuf::from(config::DEFAULT_STATE_DIR));

    let client = Client::new(&url, &token, ca_file.as_deref())?;
    let resp = client.enroll(&EnrollRequest {
        hostname: &hostname,
        agent_version: VERSION,
        os: &os_name(),
        replace: opts.has("--replace"),
    })?;

    Config {
        url,
        host_token: resp.host_token,
        hostname: resp.hostname.clone(),
        source,
        state_dir,
        ca_file,
    }
    .save(&path)
    .map_err(|e| format!("can't write {}: {e}", path.display()))?;

    println!(
        "Enrolled {} (host {} in group {}). Configuration: {}\nStart the agent: systemctl enable --now authmon-agent",
        resp.hostname,
        resp.host_id,
        resp.group_id,
        path.display()
    );
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    let opts = Opts::parse(args, &["--config"], &[])?;
    let cfg = Config::load(&config_path(&opts))?;
    let client = Arc::new(Client::new(
        &cfg.url,
        &cfg.host_token,
        cfg.ca_file.as_deref(),
    )?);
    let spool = Arc::new(
        spool::Spool::open(&cfg.state_dir.join("spool"), spool::DEFAULT_MAX_BYTES)
            .map_err(|e| format!("can't use {}: {e}", cfg.state_dir.display()))?,
    );
    let st = state::State::new(&cfg.state_dir);
    let (tx, rx) = mpsc::channel();

    let source = resolve_source(&cfg.source)?;
    match source {
        Source::Journal => {
            let cursor = st.journal_cursor();
            eprintln!(
                "authmon-agent {VERSION}: reading journald as {} -> {}",
                cfg.hostname, cfg.url
            );
            thread::spawn(move || journal::run(cursor, tx));
        }
        Source::File(path) => {
            let saved = st.file_offset();
            let offset = timefmt::local_utc_offset();
            eprintln!(
                "authmon-agent {VERSION}: reading {} as {} -> {}",
                path.display(),
                cfg.hostname,
                cfg.url
            );
            thread::spawn(move || filetail::run(path, saved, offset, tx));
        }
        Source::Auto => unreachable!(),
    }

    {
        let (spool, client) = (spool.clone(), client.clone());
        thread::spawn(move || runner::sender(spool, client));
    }
    {
        let client = client.clone();
        thread::spawn(move || runner::heartbeat(client));
    }
    runner::batcher(rx, spool, st);
    Err("the log source stopped".into())
}

fn resolve_source(source: &Source) -> Result<Source, String> {
    match source {
        Source::Auto if journal::available() => Ok(Source::Journal),
        Source::Auto => filetail::default_path()
            .map(Source::File)
            .ok_or_else(|| format!("no journald and none of {:?} exists", filetail::CANDIDATES)),
        other => Ok(other.clone()),
    }
}

fn status(args: &[String]) -> Result<(), String> {
    let opts = Opts::parse(args, &["--config"], &[])?;
    let path = config_path(&opts);
    let cfg = Config::load(&path)?;
    // read-only: the running agent may be writing a spool file this very moment
    let spool = spool::Spool::peek(&cfg.state_dir.join("spool"), spool::DEFAULT_MAX_BYTES);
    let st = state::State::new(&cfg.state_dir);
    println!("authmon-agent {VERSION}");
    println!("config:   {}", path.display());
    println!("server:   {}", cfg.url);
    println!("host:     {}", cfg.hostname);
    println!(
        "source:   {:?}",
        resolve_source(&cfg.source).unwrap_or(cfg.source.clone())
    );
    println!(
        "spool:    {} batches waiting ({} bytes)",
        spool.segments().len(),
        spool.size_bytes()
    );
    if let Some(c) = st.journal_cursor() {
        println!("journal:  cursor saved ({} chars)", c.len());
    }
    if let Some((inode, offset)) = st.file_offset() {
        println!("file:     inode {inode}, offset {offset}");
    }
    Ok(())
}

fn local_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

fn os_name() -> String {
    std::fs::read_to_string(Path::new("/etc/os-release"))
        .ok()
        .and_then(|t| config::parse_pairs(&t).get("PRETTY_NAME").cloned())
        .map(|s| s.trim_matches('"').to_string())
        .unwrap_or_else(|| "Linux".into())
}
