//! End to end: the real binary against a fake Authmon API.
//! enroll -> config written; run (file source) -> sshd lines arrive as batches,
//! retried with the same batch_id after a server error; heartbeats are sent.

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Seen {
    requests: Vec<(String, String, Value)>, // (path, authorization, body)
    fail_next_events: u32,
}

fn serve(seen: Arc<Mutex<Seen>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let seen = seen.clone();
            thread::spawn(move || handle(stream, seen));
        }
    });
    format!("http://{addr}")
}

fn handle(stream: TcpStream, seen: Arc<Mutex<Seen>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut stream = stream;
    loop {
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let path = request_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        let (mut len, mut auth) = (0usize, String::new());
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).unwrap();
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            let (k, v) = h.split_once(':').unwrap();
            match k.to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap(),
                "authorization" => auth = v.trim().to_string(),
                _ => {}
            }
        }
        let mut body = vec![0; len];
        reader.read_exact(&mut body).unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

        let (status, reply) = {
            let mut s = seen.lock().unwrap();
            s.requests.push((path.clone(), auth.clone(), json));
            match path.as_str() {
                "/rest/agent/v1/enroll" if auth == "Bearer amt_grouptoken_0123456789" => (
                    "201 Created",
                    r#"{"host_id":7,"host_token":"amh_hosttoken","hostname":"test-host","group_id":3}"#.to_string(),
                ),
                "/rest/agent/v1/enroll" => ("401 Unauthorized", r#"{"message":"Unknown group token."}"#.into()),
                "/rest/agent/v1/events" if s.fail_next_events > 0 => {
                    s.fail_next_events -= 1;
                    ("503 Service Unavailable", r#"{"message":"later"}"#.into())
                }
                "/rest/agent/v1/events" => ("202 Accepted", r#"{"accepted":1}"#.into()),
                "/rest/agent/v1/heartbeat" => ("204 No Content", String::new()),
                _ => ("404 Not Found", "{}".into()),
            }
        };
        let extra = if status.starts_with("503") {
            "Retry-After: 1\r\n"
        } else {
            ""
        };
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{reply}",
            reply.len()
        );
        if stream.write_all(resp.as_bytes()).is_err() {
            return;
        }
    }
}

fn wait_for(seen: &Arc<Mutex<Seen>>, what: &str, pred: impl Fn(&Seen) -> bool) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        if pred(&seen.lock().unwrap()) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("authmon-agent-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn enroll_then_forward_sshd_lines() {
    let seen = Arc::new(Mutex::new(Seen {
        fail_next_events: 1,
        ..Default::default()
    }));
    let url = serve(seen.clone());
    let dir = tmp("main");
    let conf = dir.join("agent.conf");
    let log = dir.join("auth.log");
    std::fs::write(&log, "Dec  1 21:00:00 h sshd[1]: history is not sent\n").unwrap();
    let bin = env!("CARGO_BIN_EXE_authmon-agent");

    // wrong token: no config
    let out = Command::new(bin)
        .args([
            "enroll",
            "amt_wrong_token_xxxxxxxxx",
            "--url",
            &url,
            "--config",
        ])
        .arg(&conf)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Unknown group token"));
    assert!(!conf.exists());

    // enroll via stdin (token not in argv)
    let mut child = Command::new(bin)
        .args([
            "enroll",
            "-",
            "--url",
            &url,
            "--hostname",
            "test-host",
            "--source",
        ])
        .arg(format!("file:{}", log.display()))
        .arg("--config")
        .arg(&conf)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"amt_grouptoken_0123456789\n")
        .unwrap();
    assert!(child.wait().unwrap().success());

    let text = std::fs::read_to_string(&conf).unwrap();
    assert!(text.contains("host_token=amh_hosttoken"));
    assert!(
        !text.contains("amt_grouptoken"),
        "the group token must not be stored"
    );
    {
        let s = seen.lock().unwrap();
        let (_, _, body) = s
            .requests
            .iter()
            .find(|r| r.0 == "/rest/agent/v1/enroll" && r.1.contains("grouptoken"))
            .unwrap();
        assert_eq!(body["hostname"], "test-host");
    }

    // point the state dir into the temp dir and run
    std::fs::write(
        &conf,
        format!("{text}state_dir={}\n", dir.join("state").display()),
    )
    .unwrap();
    let mut agent = Command::new(bin)
        .arg("run")
        .arg("--config")
        .arg(&conf)
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(800));

    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    writeln!(
        f,
        "Dec  1 21:04:05 h sshd[4242]: Accepted publickey for root from 203.0.113.7 port 51234 ssh2"
    )
    .unwrap();
    writeln!(f, "Dec  1 21:04:06 h CRON[9]: not forwarded").unwrap();

    // the first upload gets a 503; the retry must carry the same batch_id
    wait_for(&seen, "two event uploads", |s| {
        s.requests
            .iter()
            .filter(|r| r.0 == "/rest/agent/v1/events")
            .count()
            >= 2
    });
    wait_for(&seen, "a heartbeat", |s| {
        s.requests.iter().any(|r| r.0 == "/rest/agent/v1/heartbeat")
    });
    agent.kill().unwrap();
    let _ = agent.wait();

    let s = seen.lock().unwrap();
    let uploads: Vec<&Value> = s
        .requests
        .iter()
        .filter(|r| r.0 == "/rest/agent/v1/events")
        .map(|r| &r.2)
        .collect();
    assert_eq!(uploads[0]["batch_id"], uploads[1]["batch_id"]);
    let events = uploads[1]["events"].as_array().unwrap();
    assert_eq!(
        events.len(),
        1,
        "history and non-sshd lines are not sent: {events:?}"
    );
    assert_eq!(events[0]["program"], "sshd");
    assert_eq!(events[0]["pid"], 4242);
    assert!(
        events[0]["message"]
            .as_str()
            .unwrap()
            .starts_with("Accepted publickey")
    );
    assert!(
        s.requests
            .iter()
            .filter(|r| r.0 != "/rest/agent/v1/enroll")
            .all(|r| r.1 == "Bearer amh_hosttoken")
    );

    // the spool is empty and the position is saved after the upload
    drop(s);
    let spool: Vec<_> = std::fs::read_dir(dir.join("state/spool"))
        .unwrap()
        .flatten()
        .collect();
    assert!(spool.is_empty(), "spool not empty: {spool:?}");
    assert!(dir.join("state/file.offset").exists());

    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn enrolling_again_keeps_what_was_set_by_hand() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let url = serve(seen.clone());
    let dir = tmp("again");
    let conf = dir.join("agent.conf");
    std::fs::write(
        &conf,
        format!(
            "url={url}\nhostname=old\nhost_token=amh_oldtoken\nsource=journal\nstate_dir={}\n",
            dir.join("custom-state").display()
        ),
    )
    .unwrap();

    // like a re-run of the installer: no --url, no --source
    let out = Command::new(env!("CARGO_BIN_EXE_authmon-agent"))
        .args([
            "enroll",
            "amt_grouptoken_0123456789",
            "--hostname",
            "test-host",
            "--replace",
        ])
        .arg("--config")
        .arg(&conf)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = std::fs::read_to_string(&conf).unwrap();
    assert!(text.contains("host_token=amh_hosttoken"), "{text}");
    assert!(text.contains("source=journal"), "{text}");
    assert!(text.contains(&format!("url={url}")), "{text}");
    assert!(text.contains("custom-state"), "{text}");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_remote_server_must_be_https() {
    let dir = tmp("http");
    let conf = dir.join("agent.conf");
    let out = Command::new(env!("CARGO_BIN_EXE_authmon-agent"))
        .args([
            "enroll",
            "amt_grouptoken_0123456789",
            "--url",
            "http://app.authmon.io",
        ])
        .arg("--config")
        .arg(&conf)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("https://"));
    assert!(!conf.exists());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn status_leaves_the_spool_alone() {
    let dir = tmp("status");
    let conf = dir.join("agent.conf");
    let spool = dir.join("state/spool");
    std::fs::create_dir_all(&spool).unwrap();
    // a batch the running agent is writing right now
    std::fs::write(spool.join("00000000000000000001-aa.json.tmp"), "{").unwrap();
    std::fs::write(
        &conf,
        format!(
            "hostname=h\nhost_token=amh_x\nsource=journal\nstate_dir={}\n",
            dir.join("state").display()
        ),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_authmon-agent"))
        .arg("status")
        .arg("--config")
        .arg(&conf)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(spool.join("00000000000000000001-aa.json.tmp").exists());
    std::fs::remove_dir_all(dir).ok();
}
