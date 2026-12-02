# authmon-agent

A small, open-source agent that sends **sshd authentication events** from your
Linux servers to [Authmon](https://www.authmon.io), which shows every SSH login
on a map and alerts you when one breaks your rules.

- **Reads only sshd:** journald entries of `sshd`, `sshd-session` and `sshd-auth`, or
  the matching lines of `/var/log/auth.log` / `/var/log/secure`.
- **Authenticated:** each server gets its own token, revocable on its own.
- **Doesn't lose events:** a disk spool with retries keeps them through
  network or server outages.
- **Small and sandboxed:** one static binary with no runtime dependencies. It runs as
  an unprivileged user under a strict systemd sandbox.

Prefer not to install anything? Authmon also accepts plain syslog forwarding.

## Install

In the Authmon dashboard, open your group and choose **Connect**. Copy the
group token (`amt_…`), then on the server:

```sh
curl -fsSL https://github.com/michaelb87/authmon-agent/releases/latest/download/install.sh \
  | sudo sh -s -- amt_your_group_token
```

The script:

1. downloads the static binary for your CPU and checks its SHA-256;
2. creates the `authmon-agent` system user;
3. installs the systemd unit;
4. enrolls the server and starts the agent.

Read it first if you like: [`packaging/install.sh`](packaging/install.sh).

Packages are available too: `.deb` and `.rpm` on the
[releases page](https://github.com/michaelb87/authmon-agent/releases). After installing a
package, enroll the server and start the service:

```sh
echo amt_your_group_token | sudo authmon-agent enroll -
sudo systemctl enable --now authmon-agent
```

## Usage

```
authmon-agent enroll <group-token|-> [--url URL] [--hostname NAME] [--replace] [--source auto|journal|file:PATH]
authmon-agent run        # what the service runs
authmon-agent status     # server, host, source, spooled batches
authmon-agent --version
```

The group token is used once, for enrollment. The agent stores only the per-host token it
gets back, in `/etc/authmon-agent/agent.conf` (mode 0640, `root:authmon-agent`).
`--replace` re-enrolls a reinstalled machine under the same name and revokes the old
token.

State lives in `/var/lib/authmon-agent`: the read position and the spool, which is
capped at 100 MiB.

## What it sends

For each sshd log line, the agent sends the timestamp, the program name, the PID and the message, for example
`Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:…`.
It also sends a heartbeat every 60 s and its version number. It sends nothing else:
no other logs, no process list, no files.

The server assigns this host's identity at enrollment, so a compromised machine
can't send events in another host's name.

## Threat model

| Concern | How it's handled |
|---|---|
| The agent reads more than it should | It only asks journald for the three sshd identifiers. The file source drops every non-sshd line before anything is queued. |
| Token theft from the server | The host token can only submit events for its own host. Revoke it in the dashboard. The group token is never stored. |
| Network attacker | HTTPS only, with rustls and the Mozilla root store, or a pinned CA (`ca_file=`). There is no plaintext fallback. |
| Compromised agent process | It runs as user `authmon-agent`: no capabilities, `ProtectSystem=strict`, `NoNewPrivileges`, a syscall filter, and write access to its state directory only. |
| Replayed or duplicated batches | Each batch has a random id, and the server ignores repeats for 7 days. |
| Server outage | Events wait in the disk spool, and retries back off with jitter. |

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Build

```sh
cargo build --release                      # target/release/authmon-agent
cargo test                                 # unit tests + end-to-end test against a fake server
cargo zigbuild --release --target x86_64-unknown-linux-musl   # static binary, as in releases
```

The wire protocol is documented in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
