#!/bin/sh
# Installs authmon-agent from the GitHub release, enrolls this server and
# starts the service.
#
#   curl -fsSL https://github.com/michaelb87/authmon-agent/releases/latest/download/install.sh \
#     | sudo sh -s -- <group-token>
#
# Env: AUTHMON_URL (default https://app.authmon.io), AUTHMON_AGENT_VERSION
# (default: latest), AUTHMON_AGENT_BASE (download base URL), AUTHMON_HOSTNAME.
set -eu

TOKEN="${1:-${AUTHMON_GROUP_TOKEN:-}}"
URL="${AUTHMON_URL:-https://app.authmon.io}"
VERSION="${AUTHMON_AGENT_VERSION:-latest}"
if [ "$VERSION" = latest ]; then
  BASE="${AUTHMON_AGENT_BASE:-https://github.com/michaelb87/authmon-agent/releases/latest/download}"
else
  BASE="${AUTHMON_AGENT_BASE:-https://github.com/michaelb87/authmon-agent/releases/download/v$VERSION}"
fi

die() { echo "authmon-agent install: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root (sudo)"
case "$TOKEN" in amt_*) ;; *) die "usage: install.sh <group-token> (starts with amt_)";; esac
command -v systemctl >/dev/null 2>&1 || die "systemd is required (see the README for other init systems)"

case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

if command -v curl >/dev/null 2>&1; then fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then fetch() { wget -qO "$2" "$1"; }
else die "curl or wget is required"; fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
NAME="authmon-agent-$ARCH-linux-musl"
echo "Downloading $NAME ..."
fetch "$BASE/$NAME.tar.gz" "$TMP/agent.tar.gz"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS"
( cd "$TMP" && grep " $NAME.tar.gz\$" SHA256SUMS | sed "s/$NAME.tar.gz/agent.tar.gz/" | sha256sum -c - >/dev/null ) \
  || die "checksum mismatch, not installing"
tar -xzf "$TMP/agent.tar.gz" -C "$TMP"

install -m 0755 "$TMP/$NAME/authmon-agent" /usr/bin/authmon-agent
install -m 0644 "$TMP/$NAME/authmon-agent.service" /etc/systemd/system/authmon-agent.service

if ! getent passwd authmon-agent >/dev/null; then
  useradd --system --no-create-home --home-dir /var/lib/authmon-agent \
    --shell /usr/sbin/nologin --user-group authmon-agent 2>/dev/null \
    || adduser --system --no-create-home --group authmon-agent
fi

set -- --url "$URL" --replace
[ -n "${AUTHMON_HOSTNAME:-}" ] && set -- "$@" --hostname "$AUTHMON_HOSTNAME"
printf '%s\n' "$TOKEN" | /usr/bin/authmon-agent enroll - "$@"

systemctl daemon-reload
systemctl enable authmon-agent >/dev/null 2>&1
systemctl restart authmon-agent
sleep 2
systemctl is-active --quiet authmon-agent || die "the service didn't start: journalctl -u authmon-agent"
echo "authmon-agent is running. Log in over SSH and the login shows up in your dashboard."
