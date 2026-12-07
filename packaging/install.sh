#!/bin/sh
# Installs authmon-agent from the GitHub release, enrolls this server and
# starts the service.
#
#   curl -fsSL https://github.com/michaelb87/authmon-agent/releases/latest/download/install.sh \
#     | sudo sh -s -- <group-token>
#
# Env: AUTHMON_URL (default https://app.authmon.io), AUTHMON_AGENT_VERSION
# (default: latest), AUTHMON_AGENT_BASE (download base URL), AUTHMON_HOSTNAME,
# AUTHMON_REQUIRE_SIGNATURE=1 (refuse to install unless `cosign` verifies the release).
#
# Re-running is safe: the agent is updated and enrolled again under the same name (the server
# allows that from the same address only), and settings in /etc/authmon-agent/agent.conf
# (server, log source, CA file) are kept. Two machines with the same host name need
# AUTHMON_HOSTNAME=<unique name> on the second one.
set -eu

TOKEN="${1:-${AUTHMON_GROUP_TOKEN:-}}"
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

# The checksums only prove the archive matches the file next to it. The signature proves the
# file was made by this repository's release workflow (keyless, via Sigstore): needs `cosign`.
if command -v cosign >/dev/null 2>&1 && fetch "$BASE/SHA256SUMS.sigstore.json" "$TMP/SHA256SUMS.sigstore.json" 2>/dev/null; then
  cosign verify-blob --bundle "$TMP/SHA256SUMS.sigstore.json" \
    --certificate-identity-regexp '^https://github\.com/michaelb87/authmon-agent/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$TMP/SHA256SUMS" >/dev/null 2>&1 \
    || die "the release signature does not verify, not installing"
  echo "Release signature verified."
elif [ "${AUTHMON_REQUIRE_SIGNATURE:-0}" = 1 ]; then
  die "AUTHMON_REQUIRE_SIGNATURE=1 but cosign or the signature is not available"
else
  echo "Note: signature not checked (install cosign to verify releases; see the README)."
fi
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

# --replace: a re-run on this machine replaces its own earlier enrollment (the server only allows
# that from the same address). --url only when asked for, so a re-run keeps the configured server.
set -- --replace
[ -n "${AUTHMON_URL:-}" ] && set -- "$@" --url "$AUTHMON_URL"
[ -n "${AUTHMON_HOSTNAME:-}" ] && set -- "$@" --hostname "$AUTHMON_HOSTNAME"
printf '%s\n' "$TOKEN" | /usr/bin/authmon-agent enroll - "$@" \
  || die "enrollment failed (see above). If the name is taken by another server, run again with AUTHMON_HOSTNAME=<unique name>"

systemctl daemon-reload
systemctl enable authmon-agent >/dev/null 2>&1
systemctl restart authmon-agent
sleep 2
systemctl is-active --quiet authmon-agent || die "the service didn't start: journalctl -u authmon-agent"
echo "authmon-agent is running. Log in over SSH and the login shows up in your dashboard."
