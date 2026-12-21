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

> **Note:** the first release is not published yet, so the download links below do not work
> yet. Until then, [build from source](#build) or use the [NixOS](#nixos) flake.

In the Authmon dashboard, open your group and choose **Connect**. Copy the
group token (`amt_…`), then on the server:

```sh
curl -fsSL https://github.com/authmon-io/authmon-agent/releases/latest/download/install.sh \
  | sudo sh -s -- amt_your_group_token
```

The script:

1. downloads the static binary for your CPU and checks its SHA-256 (and, if `cosign` is installed, the Sigstore signature of the checksum file; set `AUTHMON_REQUIRE_SIGNATURE=1` to refuse to install without it);
2. creates the `authmon-agent` system user;
3. installs the systemd unit;
4. enrolls the server and starts the agent.

Read it first if you like: [`packaging/install.sh`](packaging/install.sh). Running it again is
safe: it updates the agent and enrolls the server again under the same name. If two servers
share a host name, give the second one `AUTHMON_HOSTNAME=<unique name>`.

To check a release by hand: download `SHA256SUMS` and `SHA256SUMS.sigstore.json` from it and run

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/authmon-io/authmon-agent/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

Packages are available too: `.deb` and `.rpm` on the
[releases page](https://github.com/authmon-io/authmon-agent/releases). After installing a
package, enroll the server and start the service:

```sh
echo amt_your_group_token | sudo authmon-agent enroll -
sudo systemctl enable --now authmon-agent
```

## NixOS

The repository is a flake with a package and a NixOS module:

```nix
{
  inputs.authmon-agent.url = "github:authmon-io/authmon-agent";

  outputs = { nixpkgs, authmon-agent, ... }: {
    nixosConfigurations.web-1 = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        authmon-agent.nixosModules.default
        { services.authmon-agent.enable = true; }
      ];
    };
  };
}
```

After `nixos-rebuild switch`, enroll the server once:

```sh
echo amt_your_group_token | sudo authmon-agent enroll -
sudo systemctl restart authmon-agent
```

To manage the per-host token as a secret instead (sops-nix, agenix), set
`services.authmon-agent.tokenFile` to a file that holds the `amh_...` token. The module then
writes the configuration at start, and `configFile` is ignored. The other options are
`url`, `hostname`, `source` and `caFile`; see [`nix/module.nix`](nix/module.nix).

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
token, but only from the address the old host enrolled from; from another address the
server answers 409 (pick another `--hostname`, or revoke the old host in the dashboard).
Enrolling again keeps what is already in `agent.conf` (`url`, `source`, `ca_file`,
`state_dir`) unless a flag says otherwise. The server URL must be `https://`.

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
| Group token leaked | It can enroll new hosts, but it cannot revoke or replace an existing host from another address, and the group's Allowed senders list applies to the agent API as well. |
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
