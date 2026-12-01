//! journald source: follows `journalctl --output=json` for the sshd programs.
//! Resumes after the saved cursor; on the very first start it begins at "now".

use crate::event::{Event, Item, PROGRAMS, Position};
use crate::timefmt::rfc3339_from_micros;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

/// True when journald runs here and `journalctl` can be started.
pub fn available() -> bool {
    std::path::Path::new("/run/systemd/journal").exists()
        && Command::new("journalctl")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
}

pub fn args(cursor: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--follow".into(),
        "--output=json".into(),
        "--no-pager".into(),
    ];
    match cursor {
        Some(c) => args.push(format!("--after-cursor={c}")),
        None => args.push("--lines=0".into()),
    }
    // several matches on one field are ORed by journalctl
    args.extend(PROGRAMS.iter().map(|p| format!("SYSLOG_IDENTIFIER={p}")));
    args
}

/// Runs forever: restarts journalctl (after the last cursor) if it exits.
pub fn run(mut cursor: Option<String>, tx: Sender<Item>) {
    loop {
        match Command::new("journalctl")
            .args(args(cursor.as_deref()))
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(mut child) => {
                let out = child.stdout.take().expect("piped stdout");
                for line in BufReader::new(out).lines() {
                    let Ok(line) = line else { break };
                    if let Some((event, c)) = parse_entry(&line) {
                        cursor = Some(c.clone());
                        if tx.send((event, Position::Journal(c))).is_err() {
                            let _ = child.kill();
                            return;
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("warning: journalctl stopped; restarting in 5 s");
            }
            Err(e) => eprintln!("error: can't start journalctl: {e}; retrying in 5 s"),
        }
        thread::sleep(Duration::from_secs(5));
    }
}

/// One `journalctl -o json` line -> (event, cursor). None for other programs.
pub fn parse_entry(line: &str) -> Option<(Event, String)> {
    let v: Value = serde_json::from_str(line).ok()?;
    let program = str_field(&v, "SYSLOG_IDENTIFIER")?;
    if !crate::event::is_sshd(&program) {
        return None;
    }
    let cursor = str_field(&v, "__CURSOR")?;
    let message = message_field(&v)?;
    let pid = str_field(&v, "SYSLOG_PID")
        .or_else(|| str_field(&v, "_PID"))
        .and_then(|p| p.parse().ok());
    let ts = str_field(&v, "__REALTIME_TIMESTAMP")
        .and_then(|t| t.parse::<i64>().ok())
        .map(rfc3339_from_micros);

    Some((
        Event {
            ts,
            program,
            pid,
            message,
        },
        cursor,
    ))
}

fn str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)?.as_str().map(str::to_string)
}

// MESSAGE is a string, or an array of bytes when it isn't valid UTF-8
fn message_field(v: &Value) -> Option<String> {
    match v.get("MESSAGE")? {
        Value::String(s) => Some(s.clone()),
        Value::Array(bytes) => {
            let raw: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().map(|b| b as u8))
                .collect();
            Some(String::from_utf8_lossy(&raw).into_owned())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_journal_json() {
        let line = r#"{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1796158645123456","SYSLOG_IDENTIFIER":"sshd-session","_PID":"4242","MESSAGE":"Accepted publickey for root from 203.0.113.7 port 51234 ssh2"}"#;
        let (e, c) = parse_entry(line).unwrap();
        assert_eq!(c, "s=abc;i=1");
        assert_eq!(e.program, "sshd-session");
        assert_eq!(e.pid, Some(4242));
        assert!(e.message.starts_with("Accepted publickey"));
        assert_eq!(e.ts.as_deref(), Some("2026-12-01T20:57:25.123456Z"));
    }

    #[test]
    fn binary_messages_and_other_programs() {
        let line = r#"{"__CURSOR":"c","SYSLOG_IDENTIFIER":"sshd","MESSAGE":[104,105,255]}"#;
        assert_eq!(parse_entry(line).unwrap().0.message, "hi\u{fffd}");
        assert!(
            parse_entry(r#"{"__CURSOR":"c","SYSLOG_IDENTIFIER":"cron","MESSAGE":"x"}"#).is_none()
        );
        assert!(parse_entry("not json").is_none());
    }

    #[test]
    fn resumes_after_the_cursor() {
        assert!(args(Some("s=1")).contains(&"--after-cursor=s=1".to_string()));
        assert!(args(None).contains(&"--lines=0".to_string()));
        assert!(args(None).contains(&"SYSLOG_IDENTIFIER=sshd-auth".to_string()));
    }
}
