//! HTTPS client for the Authmon agent API (docs/PROTOCOL.md).

use crate::spool::Segment;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use ureq::http::StatusCode;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Client {
    agent: ureq::Agent,
    base: String,
    token: String,
}

/// What the sender should do with a batch after trying to upload it.
#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// stored (or already stored): delete it
    Accepted,
    /// the host token is unknown or revoked: stop until re-enrolled
    Unauthorized,
    /// try again later (after the server's Retry-After, if any)
    Retry(Option<Duration>),
    /// the server will never take this batch (bad request): drop it
    Rejected(String),
}

#[derive(Serialize)]
pub struct EnrollRequest<'a> {
    pub hostname: &'a str,
    pub agent_version: &'a str,
    pub os: &'a str,
    pub replace: bool,
}

#[derive(Deserialize, Debug)]
pub struct EnrollResponse {
    pub host_id: i64,
    pub host_token: String,
    pub hostname: String,
    pub group_id: i64,
}

#[derive(Serialize)]
struct EventsRequest<'a> {
    agent_version: &'a str,
    batch_id: &'a str,
    events: &'a [crate::event::Event],
}

impl Client {
    pub fn new(base: &str, token: &str, ca_file: Option<&Path>) -> Result<Client, String> {
        check_url(base)?;
        let mut config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .user_agent(format!("authmon-agent/{VERSION}"));

        if let Some(path) = ca_file {
            let pem =
                std::fs::read(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
            let certs: Vec<_> = ureq::tls::parse_pem(&pem)
                .filter_map(|item| match item {
                    Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                    _ => None,
                })
                .collect();
            if certs.is_empty() {
                return Err(format!("no certificate in {}", path.display()));
            }
            config = config.tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::new_with_certs(&certs))
                    .build(),
            );
        }

        Ok(Client {
            agent: config.build().into(),
            base: base.trim_end_matches('/').to_string(),
            token: token.to_string(),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/rest/agent/v1/{path}", self.base)
    }

    /// Enrollment uses the group token (passed as `token` to `new`).
    pub fn enroll(&self, req: &EnrollRequest) -> Result<EnrollResponse, String> {
        let mut resp = self
            .agent
            .post(self.url("enroll"))
            .header("Authorization", format!("Bearer {}", self.token))
            .send_json(req)
            .map_err(|e| format!("can't reach {}: {e}", self.base))?;

        let status = resp.status();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if status == StatusCode::CREATED {
            serde_json::from_str(&body)
                .map_err(|e| format!("unexpected answer from the server: {e}"))
        } else {
            Err(format!(
                "enrollment failed ({status}): {}",
                server_message(&body)
            ))
        }
    }

    pub fn send(&self, segment: &Segment) -> Outcome {
        let body = EventsRequest {
            agent_version: VERSION,
            batch_id: &segment.batch_id,
            events: &segment.events,
        };
        let result = self
            .agent
            .post(self.url("events"))
            .header("Authorization", format!("Bearer {}", self.token))
            .send_json(&body);
        classify(result)
    }

    pub fn heartbeat(&self) -> Outcome {
        let result = self
            .agent
            .post(self.url("heartbeat"))
            .header("Authorization", format!("Bearer {}", self.token))
            .send_json(serde_json::json!({ "agent_version": VERSION }));
        classify(result)
    }
}

/// The tokens travel in the `Authorization` header, so the server must be `https://`. Plain
/// `http://` is accepted only for a server on this machine (tests, a local proxy).
fn check_url(base: &str) -> Result<(), String> {
    if base.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = base.strip_prefix("http://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
        let name = if host.starts_with('[') {
            host.split(']').next().map_or(host, |h| &h[1..])
        } else {
            host.split(':').next().unwrap_or(host)
        };
        if matches!(name, "localhost" | "127.0.0.1" | "::1") {
            return Ok(());
        }
    }
    Err(format!(
        "the server URL must start with https:// (got {base}); the agent's tokens must not travel in clear text"
    ))
}

fn classify(result: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Outcome {
    let mut resp = match result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("warning: request failed: {e}");
            return Outcome::Retry(None);
        }
    };
    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs);

    match status {
        200..=299 => Outcome::Accepted,
        401 => Outcome::Unauthorized,
        403 => blocked(&mut resp),
        408 | 429 | 500..=599 => Outcome::Retry(retry_after),
        // the plan's host limit (402) or the group's "Allowed senders" (403 with a message):
        // nothing is wrong with the token, so keep the batch and try again in a while
        402 => blocked(&mut resp),
        _ => {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            Outcome::Rejected(format!("HTTP {status}: {}", server_message(&body)))
        }
    }
}

fn blocked(resp: &mut ureq::http::Response<ureq::Body>) -> Outcome {
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    eprintln!(
        "warning: the server won't take events now: {}; keeping them and trying again in 5 min",
        server_message(&body)
    );
    Outcome::Retry(Some(Duration::from_secs(300)))
}

fn server_message(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.chars().take(200).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_a_local_server() {
        assert!(check_url("https://app.authmon.io").is_ok());
        assert!(check_url("http://127.0.0.1:4000").is_ok());
        assert!(check_url("http://localhost").is_ok());
        assert!(check_url("http://[::1]:4000/x").is_ok());
        assert!(check_url("http://app.authmon.io").is_err());
        assert!(check_url("http://127.0.0.1.evil.test").is_err());
        assert!(check_url("http://localhost@evil.test").is_err());
        assert!(check_url("ftp://x").is_err());
        assert!(check_url("app.authmon.io").is_err());
    }
}
