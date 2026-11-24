#!/usr/bin/env bash
# Install, exercise and remove the agent's deb or rpm inside a throwaway
# container, and fail on anything that is not where it should be.
#
#   docker run --rm -v "$PWD:/src:ro" -w /src ubuntu:24.04 scripts/test-linux-package.sh
#   docker run --rm -v "$PWD:/src:ro" -w /src rockylinux:9 scripts/test-linux-package.sh
#
# Run by .github/workflows/install-matrix.yml on ubuntu 22.04 and 24.04,
# debian 12 and rocky 9, and by hand with the commands above. Needs the
# packages in dist/pkg (scripts/build-linux-packages.sh).
#
# A container has no systemd running as PID 1, so this checks everything that
# does not need one: the files and their modes, the unit's text, the
# maintainer scripts' decisions (no token; a token where systemd is not
# running; a token for a control plane that refuses the connection), that the
# token never reaches the output or the install log, and removal. With
# CHECK_UNIT=1 it also installs systemd from the distribution's repository and
# runs `systemd-analyze verify` on the unit, which needs network.
#
# What it cannot show: the service starting under a real systemd, and
# enrolment succeeding. Both need a machine with systemd as PID 1 and a
# control plane; see docs/deploy/linux.md.
set -euo pipefail

PKG_DIR="${PKG_DIR:-dist/pkg}"
TOKEN_VALUE="dsdlp_ent_pkgtest_DO_NOT_LEAK_0123456789"
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

if command -v dpkg >/dev/null 2>&1 && ! command -v rpm >/dev/null 2>&1; then
    kind=deb
elif command -v rpm >/dev/null 2>&1; then
    kind=rpm
else
    fail "neither dpkg nor rpm is available"
fi

case "$(uname -m)" in
    x86_64) deb_arch=amd64 rpm_arch=x86_64 ;;
    aarch64) deb_arch=arm64 rpm_arch=aarch64 ;;
    *) fail "no package for $(uname -m)" ;;
esac
if [ "$kind" = deb ]; then
    pkg=$(ls "$PKG_DIR"/dssone-agent_*_"$deb_arch".deb 2>/dev/null | sort -V | tail -1)
else
    pkg=$(ls "$PKG_DIR"/dssone-agent-*."$rpm_arch".rpm 2>/dev/null | sort -V | tail -1)
fi
[ -n "$pkg" ] || fail "no $kind for $(uname -m) in $PKG_DIR"
echo "testing $pkg on $(. /etc/os-release && echo "$PRETTY_NAME")"

install_pkg() {
    if [ "$kind" = deb ]; then dpkg -i "$pkg"; else rpm -i --replacepkgs "$pkg"; fi
}
remove_pkg() {
    if [ "$kind" = deb ]; then dpkg -r dssone-agent; else rpm -e dssone-agent; fi
}
installed() {
    if [ "$kind" = deb ]; then
        dpkg-query -W -f='${Status}' dssone-agent 2>/dev/null | grep -q "install ok installed"
    else
        rpm -q dssone-agent >/dev/null 2>&1
    fi
}
mode_of() { stat -c '%a' "$1"; }

LOG=/var/log/dssone-agent-install.log
UNIT=/usr/lib/systemd/system/DataspaceDLPAgent.service
rm -f "$LOG" /etc/dssone/agent.env

# --- 1. No env file: installs, enrols nothing, says how ---------------------
out=$(install_pkg 2>&1) || { echo "$out"; fail "install without a token failed"; }
echo "$out" | grep -q "installed, not enrolled" || { echo "$out"; fail "postinstall did not explain the missing TOKEN"; }
installed || fail "package not recorded as installed"
pass "installs without a token and says how to enrol"

[ -x /usr/bin/dssone-agent ] || fail "/usr/bin/dssone-agent missing or not executable"
[ "$(mode_of /usr/bin/dssone-agent)" = 755 ] || fail "binary mode is $(mode_of /usr/bin/dssone-agent)"
[ -f "$UNIT" ] || fail "$UNIT missing"
[ "$(mode_of "$UNIT")" = 644 ] || fail "unit mode is $(mode_of "$UNIT")"
grep -qx 'ExecStart=/usr/bin/dssone-agent run -data-dir /var/lib/dataspace-dlp' "$UNIT" || fail "unit ExecStart does not run the packaged binary"
grep -qx 'WantedBy=multi-user.target' "$UNIT" || fail "unit has no multi-user.target install section"
grep -qx 'RuntimeDirectory=dssone' "$UNIT" || fail "unit does not create /run/dssone, where the browser channel listens"
[ -f /usr/share/dssone-agent/agent.env.example ] || fail "agent.env.example missing"
# Remote connect's desktop-session helper and the autostart entry that runs
# it at sign-in (docs/deploy/remote-connect.md).
[ -x /usr/bin/dssone-remote-helper ] || fail "/usr/bin/dssone-remote-helper missing or not executable"
[ "$(mode_of /usr/bin/dssone-remote-helper)" = 755 ] || fail "helper mode is $(mode_of /usr/bin/dssone-remote-helper)"
grep -qx 'Exec=/usr/bin/dssone-remote-helper' /etc/xdg/autostart/dssone-remote-helper.desktop || fail "the autostart entry does not run the packaged helper"
[ ! -e /etc/systemd/system/DataspaceDLPAgent.service ] || fail "the unit was registered without enrolment"
[ ! -e /etc/systemd/system/multi-user.target.wants/DataspaceDLPAgent.service ] || fail "the unit was enabled without enrolment"
[ ! -e /etc/dssone/agent.env ] || fail "the package created /etc/dssone/agent.env"
pass "binary, unit, example env file and the remote helper's autostart entry in place; unit not enabled"

/usr/bin/dssone-agent status | grep -qx "not enrolled" || fail "status does not say 'not enrolled'"
pass "dssone-agent runs here and reports 'not enrolled'"

[ -f "$LOG" ] || fail "no install log at $LOG"
[ "$(mode_of "$LOG")" = 600 ] || fail "install log mode is $(mode_of "$LOG"), want 600"
pass "install log written, mode 600"

if [ "${CHECK_UNIT:-}" = 1 ]; then
    if [ "$kind" = deb ]; then
        apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd >/dev/null
    else
        dnf install -y -q systemd >/dev/null
    fi
    verify=$(systemd-analyze verify "$UNIT" 2>&1) || { echo "$verify"; fail "systemd-analyze verify rejected the unit"; }
    if echo "$verify" | grep -i "DataspaceDLPAgent" | grep -vi "Failed to connect\|bus" | grep -q .; then
        echo "$verify"
        fail "systemd-analyze verify warned about the unit"
    fi
    pass "systemd-analyze verify accepts the unit"
fi

# --- 2. A token, but systemd is not running: refuses to enrol ---------------
mkdir -p /etc/dssone
printf 'TOKEN=%s\nSERVER=https://127.0.0.1:9\nPROXY=none\n' "$TOKEN_VALUE" >/etc/dssone/agent.env
chmod 600 /etc/dssone/agent.env
out=$(install_pkg 2>&1) || { echo "$out"; fail "reinstall with a token failed"; }
echo "$out" | grep -q "systemd is not running here" || { echo "$out"; fail "postinstall did not refuse to enrol without systemd"; }
/usr/bin/dssone-agent status | grep -qx "not enrolled" || fail "enrolled although systemd is not running"
pass "a token without systemd running (image build, container): does not enrol"

# --- 3. A token file anyone can write is ignored -----------------------------
chmod 666 /etc/dssone/agent.env
out=$(DSSONE_SYSTEMD_DIR=/ install_pkg 2>&1) || { echo "$out"; fail "reinstall with a writable env file failed"; }
echo "$out" | grep -q "ignoring /etc/dssone/agent.env" || { echo "$out"; fail "a world-writable env file was not ignored"; }
chmod 600 /etc/dssone/agent.env
pass "a world-writable env file is ignored"

# --- 4. A token for a control plane that refuses: fails soft ---------------
# DSSONE_SYSTEMD_DIR=/ stands in for /run/systemd/system so the script takes
# the path a real machine would. Enrolment then fails on the connection, which
# is the point: the package must stay installed and say so.
out=$(DSSONE_SYSTEMD_DIR=/ install_pkg 2>&1) || { echo "$out"; fail "the package install failed when enrolment failed"; }
echo "$out" | grep -q "enrolling with the TOKEN" || { echo "$out"; fail "postinstall did not attempt enrolment"; }
echo "$out" | grep -q "enrolment FAILED" || { echo "$out"; fail "a failed enrolment was not reported"; }
installed || fail "package not installed after a failed enrolment"
/usr/bin/dssone-agent status | grep -qx "not enrolled" || fail "status claims enrolment"
pass "enrolment against a refusing control plane fails soft and says so"

if grep -q "$TOKEN_VALUE" "$LOG" || echo "$out" | grep -q "$TOKEN_VALUE"; then
    fail "the token appears in the install output or $LOG"
fi
pass "the token is not in the install output or log"

# --- 5. Removal ---------------------------------------------------------------
out=$(remove_pkg 2>&1) || { echo "$out"; fail "removal failed"; }
echo "$out" | grep -q "service removed" || { echo "$out"; fail "preremove did not run uninstall"; }
installed && fail "package still installed after removal"
[ ! -e /usr/bin/dssone-agent ] || fail "binary left behind"
[ ! -e /usr/bin/dssone-remote-helper ] || fail "the remote helper binary was left behind"
[ ! -e "$UNIT" ] || fail "unit left behind"
# The autostart entry is a conffile: a non-purged deb removal keeps it (the
# administrator's own), an rpm removal takes it. Check neither way.
[ -f /etc/dssone/agent.env ] || fail "removal deleted the administrator's env file"
pass "removes cleanly, runs uninstall, leaves the administrator's env file"

echo "PASS $pkg"
