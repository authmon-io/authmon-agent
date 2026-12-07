# Authmon agent: design and protocol (v1)

The agent is a small daemon that reads sshd authentication events on a Linux
server and sends them to Authmon over HTTPS. It is the authenticated, reliable
alternative to forwarding syslog (which stays fully supported).

## Goals and non-goals (v0.1)

- **Read** sshd events from journald, or from `/var/log/auth.log` / `/var/log/secure`
  / `/var/log/messages` where there is no journald.
- **Forward raw lines.** Parsing stays on the server, so syslog and agent users
  share one parser.
- **Never lose events** while the server or network is down: a disk spool with
  retry and backoff.
- **Small and auditable:** one static binary, few dependencies, no async runtime,
  runs as an unprivileged user.
- Not in v0.1: config push, auto-update, non-sshd sources, Windows/macOS.

## What the agent reads and sends

| Source | Selection |
|---|---|
| journald | `journalctl --follow --output=json` with `SYSLOG_IDENTIFIER=sshd`, `sshd-session` (OpenSSH 9.8+), `sshd-auth` (OpenSSH 10). The cursor is kept in `/var/lib/authmon-agent/journal.cursor`. |
| files | the first existing of `/var/log/auth.log`, `/var/log/secure`, `/var/log/messages`; only lines whose program is one of the above. Follows rotation (inode change or truncation); the offset is kept in `/var/lib/authmon-agent/file.offset`. |

Per event the agent sends: timestamp, program, PID and the message text. Nothing
else from the server leaves it. The agent also sends its version and the host
name it enrolled with.

## Identity and authentication

1. **Enrollment.** The admin copies the group's ingest token (the same `amt_…`
   token the syslog installer uses) and runs
   `authmon-agent enroll <group-token>`.
   The agent calls `POST /rest/agent/v1/enroll`; the server creates an
   *agent host* and returns a **host token** (`amh_…`). Only the host token is
   stored on the machine (`/etc/authmon-agent/agent.conf`, mode 0640, owner
   `root:authmon-agent` so the unprivileged service user can read it; mode 0600
   when that group doesn't exist). The group token is not kept.
2. **Every later request** carries `Authorization: Bearer amh_…`. The server
   stores only a SHA-256 hash of host tokens. A host can be revoked on its own,
   without touching the group token or other hosts.
3. **Host identity is assigned by the server** at enrollment: host name and
   the source address seen at enrollment. Events from the agent are attributed
   to that host even if the machine's IP changes later, and a client can't
   claim another host's name.

## HTTP API

Base URL: `https://app.authmon.io/rest/agent/v1` (configurable). JSON in and out,
TLS 1.2+ (rustls; an optional pinned CA file).

### `POST /enroll`
`Authorization: Bearer <group ingest token>`
```json
{ "hostname": "web-1", "agent_version": "0.1.0", "os": "Debian GNU/Linux 12" }
```
→ `201 {"host_id": 17, "host_token": "amh_…", "hostname": "web-1", "group_id": 3}`

Errors: `401` wrong token, `403` the request comes from an address that is not in
the group's **Allowed senders** (when that list is set), `422` invalid host name,
`409` the host name is already enrolled in this group. Pass `"replace": true` to
re-enroll the same machine: that revokes the old host token, but only when the old
host enrolled **from the same address**. From another address the answer is `409`
as well (use another `--hostname`, or revoke the old host in the dashboard). A group
token alone is therefore not enough to revoke another server's token and take over
its name.

### `POST /events`
`Authorization: Bearer amh_…`
```json
{
  "agent_version": "0.1.0",
  "batch_id": "3f1c0c8e6d2a4b7f9e0a1b2c3d4e5f60",
  "events": [
    { "ts": "2026-12-01T21:04:05.123456Z", "program": "sshd-session", "pid": 4242,
      "message": "Accepted publickey for root from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:…" }
  ]
}
```
→ `202 {"accepted": 1}` once the events are stored durably (RabbitMQ publisher
confirms). At most **500 events and 1 MiB** of messages per request (the agent stays
under 800 KiB). A message longer than **8,192 bytes** is cut to that length, at a
character boundary (the agent cuts it first). Events whose program isn't sshd, and
events that are not objects with a string `program` and `message`, are dropped and
counted in `"dropped"`; they never cost the rest of the batch.

`batch_id` (32 hex characters, unique per spool segment) makes retries safe: the
server remembers the batch ids it accepted from a host for 7 days and answers a
repeated one with `202 {"accepted": 0, "duplicate": true}` without publishing it
again. This matters because the server does **not** deduplicate events: a
repeated failed-login line would increase the attempt count and a repeated
login would show twice.

Errors: `401` unknown or revoked host token (the agent logs that it must be enrolled
again, keeps its spool and tries again every 5 minutes, so a restored token works
without a restart), `402` the account is at its hard host limit (twice the plan's
hosts) and this host has no server row yet, so its events would be discarded; `403`
the address is not in the group's Allowed senders. On `402` and `403` the agent keeps
the batch, logs the server's message and retries in 5 minutes. `413` too large,
`429` rate limited (honour `Retry-After`), `5xx` retry later. The same `401`, `402` and
`403` apply to `/heartbeat`.

### `POST /heartbeat`
`Authorization: Bearer amh_…`, body `{"agent_version": "0.1.0"}` → `204`.
Sent every 60 s. It updates the host's "last seen" and feeds silent-host
detection exactly like the syslog installer's heartbeat line.

## Retry and spool

- Events are collected for up to 2 s (or a full batch: 500 events or 800 KiB), then
  written as one or more segment files in `/var/lib/authmon-agent/spool/` (JSON, with its `batch_id`),
  fsynced, and only then is the reader position (journal cursor or file offset)
  saved. A crash between the two can repeat the events of one segment; that is
  the only duplicate case, and it needs a crash at exactly that moment.
- The sender uploads the oldest segment and deletes it after `202`.
- On failure it backs off exponentially (1 s doubling to 5 min, with jitter).
- The spool is capped at 100 MiB; beyond that the oldest segments are dropped
  with a warning.
- If the spool can't be written (disk full), the events stay in memory and the write
  is retried every 2 s; the read position does not move. Only past 20,000 buffered
  events are the oldest dropped, with a warning. `authmon-agent status` only reads
  the spool; it never creates or removes files there.
- The server URL must be `https://`; plain `http://` is accepted only for localhost.

## Server side

`AuthmonWeb.AgentController` validates the host token, then publishes each event
to RabbitMQ exchange `authmon.syslog` with routing key `syslog.group-<id>` and
the same AMQP headers syslog-ng produces: `HOST` (enrolled host name), `SOURCEIP`
(address seen at enrollment), `PROGRAM`, `PID`, `MESSAGE`, `datetime` (ISO 8601).
The processor needs no changes.

## Hardening (systemd unit)

Runs as user `authmon-agent` in the `systemd-journal` and `adm` groups (read
access to the journal and auth logs), with `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `StateDirectory=authmon-agent`
(mode 0700; the only writable place, `/var/lib/authmon-agent`), `CapabilityBoundingSet=`
(none) and a syscall filter.
