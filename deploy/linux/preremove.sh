#!/bin/sh
# Pre-remove for the dssone-agent deb and rpm (deploy/linux/nfpm.yaml).
#
# Runs `dssone-agent uninstall`, which stops and disables the service and
# removes the unit it wrote to /etc/systemd/system, while the binary still
# exists to do it. Only on a real removal: an upgrade replaces the binary and
# the new package's postinstall re-registers the service, and taking it down
# here would leave the machine unprotected if that postinstall failed.
#
#   deb prerm:    remove | upgrade <new> | deconfigure ... | failed-upgrade ...
#   rpm %preun:   0 when the package is being erased, 1 when upgraded
#
# The enrolled identity in /var/lib/dssone is kept, the same as
# `uninstall` without -purge, so a reinstalled machine comes back as the same
# device rather than as a second one taking another licence seat. Retiring a
# device is done in the console.
#
# Tamper protection: while it is on, `uninstall` refuses without this
# device's uninstall code from the console. Give it in the environment of the
# removal (docs/deploy/linux.md):
#
#   sudo DSSONE_UNINSTALL_CODE=XXXX-XXXX-XXXX-XXXX apt-get remove dssone-agent
#   sudo DSSONE_UNINSTALL_CODE=XXXX-XXXX-XXXX-XXXX dnf remove dssone-agent
#
# or run `sudo dssone-agent uninstall -code ...` first, after which this
# script's own uninstall has nothing left to refuse.
#
# A refusal fails the removal, as the MSI's does: the package stays installed
# and the agent keeps running, which is what tamper protection is for --
# removing the files anyway would leave a registered service whose binary is
# gone, and a machine with no protection that still looks enrolled. dpkg and
# rpm keep the package as it was when a pre-remove script fails; the
# postinstall ignores the abort-remove that follows.
#
# Any other failure does not stop the removal: a package that cannot be
# removed is worse than one removed with a warning in the log.
#
# The agent's path is fixed, not taken from the environment: honouring a
# DSSONE_AGENT override let `sudo DSSONE_AGENT=/bin/true apt-get remove
# dssone-agent` answer for the agent and skip the code check altogether. The
# package tests substitute the two paths below in a copy of this script.
#
# A binary that is already gone when the package is removed means the agent
# was taken out around its own uninstall, so the code was never checked. The
# removal goes ahead (refusing it would only leave a package nobody can
# remove), but a tamper report is queued in the data directory, where the
# agent sends it to the console if it is ever reinstalled with the same
# identity, and the install log says so.
set -u
umask 077

case "${1:-}" in
    remove | purge | 0) ;;
    *) exit 0 ;;
esac

AGENT=/usr/bin/dssone-agent
# The DSSONE folder; an agent not yet upgraded past the rename kept the
# legacy one.
DATA_DIR=/var/lib/dssone
[ -d "$DATA_DIR" ] || [ ! -d /var/lib/dataspace-dlp ] || DATA_DIR=/var/lib/dataspace-dlp
LOG=${DSSONE_INSTALL_LOG:-/var/log/dssone-agent-install.log}

say() {
    printf 'dssone-agent: %s\n' "$*"
    { printf '%s preremove: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG"; } 2>/dev/null || true
}

# queue_tamper_report adds one report to the queue the agent's own
# uninstall uses (internal/agent/tamper/reports.go): a JSON array in
# tamper-reports.json, sent by the agent on its next heartbeat.
queue_tamper_report() {
    queue="$DATA_DIR/tamper-reports.json"
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    entry='{"kind":"service_tampered","detail":"'"$1"'","occurred_at":"'"$now"'"}'
    old=$(cat "$queue" 2>/dev/null || true)
    case "$old" in
        '[]' | 'null' | '') body="[$entry]" ;;
        '['*']') body="${old%]},$entry]" ;;
        *) body="[$entry]" ;; # unreadable: the agent would drop it anyway
    esac
    printf '%s' "$body" >"$queue.tmp" && mv -f "$queue.tmp" "$queue"
}

if [ ! -x "$AGENT" ]; then
    # Enrolled and the agent gone: someone removed it first.
    if [ -f "$DATA_DIR/identity.json" ]; then
        if queue_tamper_report "the agent binary was missing when the package was removed, so the uninstall code was not checked" 2>/dev/null; then
            say "the agent binary $AGENT is missing, so the uninstall code could not be checked;"
            say "this was recorded as tamper and reaches the console if the agent is reinstalled"
        else
            say "the agent binary $AGENT is missing, so the uninstall code could not be checked"
        fi
        say "if /etc/systemd/system/DataspaceDLPAgent.service is still there, remove it and run: systemctl daemon-reload"
    fi
    exit 0
fi

set -- uninstall
[ -n "${DSSONE_UNINSTALL_CODE:-}" ] && set -- "$@" -code "$DSSONE_UNINSTALL_CODE"

if out=$("$AGENT" "$@" 2>&1); then
    say "service removed, and the browser extension's policy and native host with it;"
    say "the enrolled identity is kept (normally in /var/lib/dssone)"
    say "delete it to make this machine enrol as a new device next time"
elif printf '%s\n' "$out" | grep -q "uninstall refused"; then
    say "tamper protection is on and the uninstall was refused; the package stays installed:"
    printf '%s\n' "$out" | while IFS= read -r l; do say "  $l"; done
    say "remove it with the device's uninstall code from the console:"
    say "  sudo DSSONE_UNINSTALL_CODE=<code> apt-get remove dssone-agent   (or dnf remove)"
    exit 1
else
    say "uninstall reported an error; removing the package anyway:"
    printf '%s\n' "$out" | while IFS= read -r l; do say "  $l"; done
    say "if /etc/systemd/system/DataspaceDLPAgent.service is still there, remove it and run: systemctl daemon-reload"
fi
exit 0
