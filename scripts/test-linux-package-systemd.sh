#!/usr/bin/env bash
# Install the agent's deb or rpm on a container running systemd as PID 1, and
# check the service side: registration, start, restart on upgrade, removal.
#
#   scripts/test-linux-package-systemd.sh ubuntu:24.04
#   scripts/test-linux-package-systemd.sh rockylinux:9
#
# Needs docker with --privileged (systemd needs it to manage cgroups) and the
# packages in dist/pkg (scripts/build-linux-packages.sh). Run by
# .github/workflows/install-matrix.yml.
#
# What this proves and what it does not. There is no control plane here, so
# enrolment is replaced by a stand-in identity: a self-signed certificate and
# a random bundle key written where enrolment would write them. With that in
# place the package's postinstall takes its upgrade path, which runs the
# agent's real `install` -> service.Install -> systemctl on a real systemd;
# the agent then starts under the packaged unit's sandboxing (ProtectSystem=
# strict), and stays up, failing only to reach a server. So: the Linux service
# registration and the maintainer scripts' service handling are exercised for
# real. Enrolment itself, and anything the agent does with a control plane,
# are not; scripts/test-linux-package.sh covers enrolment failing cleanly.
set -euo pipefail

cd "$(dirname "$0")/.."

IMAGE="${1:?usage: $0 <image, e.g. ubuntu:24.04 or rockylinux:9>}"
TAG="dssone-pkgtest-systemd:$(echo "$IMAGE" | tr ':/.' '---')"
NAME="dssone-pkgtest-$$"

ctx=$(mktemp -d)
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$ctx"' EXIT

case "$IMAGE" in
    ubuntu:* | debian:*)
        setup='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd openssl procps >/dev/null && rm -rf /var/lib/apt/lists/*'
        ;;
    rockylinux:* | almalinux:* | fedora:*)
        setup='dnf install -y -q systemd openssl procps-ng >/dev/null && dnf clean all >/dev/null'
        ;;
    *)
        echo "test-linux-package-systemd: no setup recipe for $IMAGE" >&2
        exit 1
        ;;
esac
cat >"$ctx/Dockerfile" <<EOF
FROM $IMAGE
RUN $setup
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
EOF
docker build -q -t "$TAG" "$ctx" >/dev/null

docker run -d --name "$NAME" --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock -v "$PWD:/src:ro" "$TAG" >/dev/null

state=
for _ in $(seq 1 60); do
    state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
    case "$state" in running | degraded) break ;; esac
    sleep 1
done
case "$state" in
    running | degraded) ;;
    *) echo "test-linux-package-systemd: systemd did not come up in $IMAGE (state '$state')" >&2; exit 1 ;;
esac

docker exec -i "$NAME" bash -s <<'INNER'
set -euo pipefail
cd /src
fail() { echo "FAIL: $*" >&2; journalctl -u dssone-agent --no-pager 2>/dev/null | tail -20 >&2 || true; exit 1; }
pass() { echo "ok   $*"; }

if command -v dpkg >/dev/null 2>&1 && ! command -v rpm >/dev/null 2>&1; then
    pkg=$(ls dist/pkg/dssone-agent_*_"$(dpkg --print-architecture)".deb | sort -V | tail -1)
    install_pkg() { dpkg -i "$pkg"; }
    remove_pkg() { dpkg -r dssone-agent; }
else
    pkg=$(ls dist/pkg/dssone-agent-*."$(uname -m)".rpm | sort -V | tail -1)
    install_pkg() { rpm -U --replacepkgs "$pkg"; }
    remove_pkg() { rpm -e dssone-agent; }
fi
echo "testing $pkg under systemd on $(. /etc/os-release && echo "$PRETTY_NAME")"
svc=dssone-agent
data=/var/lib/dssone

# journal_has: the service's journal contains the pattern, within ten seconds.
# The journal is read into a file first: `journalctl | grep -q` under
# pipefail fails on a match whenever grep exits before journalctl has
# written everything (SIGPIPE, exit 141), which a long journal makes likely.
journal_has() {
    for _ in $(seq 1 10); do
        journalctl -u "$svc" --no-pager >/tmp/dssone-journal.txt 2>/dev/null || true
        grep -q -- "$1" /tmp/dssone-journal.txt && return 0
        sleep 1
    done
    return 1
}

wait_active() {
    for _ in $(seq 1 30); do
        [ "$(systemctl is-active "$svc" || true)" = active ] && return 0
        sleep 1
    done
    return 1
}

# 1. No token: the unit is known to systemd and left alone.
install_pkg >/dev/null 2>&1 || fail "install without a token failed"
[ "$(systemctl is-enabled "$svc" 2>&1 || true)" = disabled ] || fail "unit is not 'disabled' after a tokenless install"
[ "$(systemctl is-active "$svc" || true)" = inactive ] || fail "the agent started without being enrolled"
pass "tokenless install: unit loaded by systemd, disabled, not running"

# 2. Stand-in for enrolment (see the header), then reinstall: the postinstall's
#    already-enrolled path registers the service through the agent itself.
mkdir -p "$data"; chmod 700 "$data"
tmp=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$tmp/k.pem" -out "$tmp/c.pem" -subj /CN=pkgtest -days 1 2>/dev/null
cat >"$data/identity.json" <<JSON
{"device_id":"00000000-0000-0000-0000-0000000057ed",
 "certificate_pem":"$(base64 -w0 "$tmp/c.pem")","key_pem":"$(base64 -w0 "$tmp/k.pem")",
 "ca_pem":"$(base64 -w0 "$tmp/c.pem")","bundle_signing_key":"$(head -c32 /dev/urandom | base64 -w0)",
 "machine_id":"pkgtest"}
JSON
printf '{"server_url":"https://127.0.0.1:9","data_dir":"%s"}' "$data" >"$data/config.json"
chmod 600 "$data"/*.json
rm -rf "$tmp"

out=$(install_pkg 2>&1) || { echo "$out"; fail "reinstall on an enrolled machine failed"; }
echo "$out" | grep -q "already enrolled; registering the service" || { echo "$out"; fail "postinstall did not take the upgrade path"; }
[ "$(systemctl is-enabled "$svc")" = enabled ] || fail "service not enabled by install"
[ "$(systemctl show -p FragmentPath --value "$svc")" = /etc/systemd/system/$svc.service ] || fail "service not registered at /etc/systemd/system"
wait_active || fail "service did not become active"
journal_has "agent starting" || fail "the agent did not log its start"
pid1=$(systemctl show -p MainPID --value "$svc")
pass "registered, enabled and running under systemd (pid $pid1), state in $data"

# 2b. The browser channel. The state directory is root's alone, so the agent
#     serves the browser host from /run/dssone, which the unit's
#     RuntimeDirectory= creates. Proved the way a browser would use it: the
#     packaged host, run as an ordinary user, sends a hello and gets an answer.
sock=/run/dssone/browser.sock
for _ in $(seq 1 15); do [ -S "$sock" ] && break; sleep 1; done
[ -S "$sock" ] || fail "no browser socket at $sock"
[ "$(stat -c '%U %a' /run/dssone)" = "root 755" ] || fail "/run/dssone is $(stat -c '%U %a' /run/dssone), want root 755"
[ "$(stat -c '%a' "$sock")" = 666 ] || fail "$sock has mode $(stat -c '%a' "$sock"), want 666"
journal_has "browser channel open.*endpoint=$sock" || fail "the agent did not log the browser channel at $sock"
as_nobody() {
    if command -v runuser >/dev/null 2>&1; then runuser -u nobody -- "$@"; else setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; fi
}
hello='{"id":1,"kind":"hello","browser":"chrome","extension_version":"0.0.0"}'
len=${#hello}
reply=$( { printf "\\$(printf %03o $((len & 255)))\\$(printf %03o $((len >> 8 & 255)))\\000\\000"; printf '%s' "$hello"; } |
    as_nobody /usr/bin/dssone-browser-host 2>/tmp/host.err | tail -c +5 | tr -d '\0')
echo "$reply" | grep -q '"reason":"acknowledged"' || { cat /tmp/host.err >&2; fail "the browser host, run as nobody, got no answer from the agent: $reply"; }
pass "browser channel at $sock (root 755 dir, 666 socket); the host as an ordinary user reaches the agent"

# 2c. The remote connect helper channel sits next to the browser channel's,
#     on the same rules: /run/dssone, 666, so a per-user helper can reach it
#     (docs/deploy/remote-connect.md).
rsock=/run/dssone/remote.sock
for _ in $(seq 1 15); do [ -S "$rsock" ] && break; sleep 1; done
[ -S "$rsock" ] || fail "no remote helper socket at $rsock"
[ "$(stat -c '%a' "$rsock")" = 666 ] || fail "$rsock has mode $(stat -c '%a' "$rsock"), want 666"
journal_has "remote connect helper channel open.*endpoint=$rsock" || fail "the agent did not log the remote helper channel at $rsock"
pass "remote helper channel at $rsock (666), open next to the browser channel"

# 3. Upgrade (a reinstall takes the same maintainer-script path): the running
#    agent is restarted onto the new binary, not left on the old one, and the
#    old package's pre-remove does not take the service down.
install_pkg >/dev/null 2>&1 || fail "upgrade failed"
wait_active || fail "service not active after upgrade"
pid2=$(systemctl show -p MainPID --value "$svc")
[ "$pid2" != "$pid1" ] || fail "upgrade did not restart the agent (pid still $pid1)"
[ -f "$data/identity.json" ] || fail "upgrade lost the identity"
pass "upgrade restarts the agent (pid $pid1 -> $pid2) and keeps the identity"

# 4. Removal: service stopped and gone, identity kept.
remove_pkg >/dev/null 2>&1 || fail "removal failed"
[ "$(systemctl is-active "$svc" || true)" = inactive ] || fail "service still active after removal"
[ ! -e /etc/systemd/system/$svc.service ] || fail "unit left in /etc/systemd/system"
[ ! -e /etc/systemd/system/multi-user.target.wants/$svc.service ] || fail "enablement symlink left behind"
! pgrep -x dssone-agent >/dev/null || fail "an agent process survived removal"
[ -f "$data/identity.json" ] || fail "removal deleted the identity"
pass "removal stops and unregisters the service and keeps the identity"
echo "PASS $pkg under systemd"
INNER
