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
# The enrolled identity in /var/lib/dataspace-dlp is kept, the same as
# `uninstall` without -purge, so a reinstalled machine comes back as the same
# device rather than as a second one taking another licence seat. Retiring a
# device is done in the console.
#
# Tamper protection is not built yet. When it ships, `uninstall` is expected to
# refuse without an uninstall code from the console, and this script will need
# to pass one (docs/deploy/linux.md). Today it needs nothing.
#
# Never fails: a package that cannot be removed is worse than one removed with
# a warning in the log.
set -u
umask 077

case "${1:-}" in
    remove | purge | 0) ;;
    *) exit 0 ;;
esac

AGENT=${DSSONE_AGENT:-/usr/bin/dssone-agent}
LOG=${DSSONE_INSTALL_LOG:-/var/log/dssone-agent-install.log}

say() {
    printf 'dssone-agent: %s\n' "$*"
    { printf '%s preremove: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG"; } 2>/dev/null || true
}

[ -x "$AGENT" ] || exit 0

if out=$("$AGENT" uninstall 2>&1); then
    say "service removed, and the browser extension's policy and native host with it;"
    say "the enrolled identity is kept (normally in /var/lib/dataspace-dlp)"
    say "delete it to make this machine enrol as a new device next time"
else
    say "uninstall reported an error; removing the package anyway:"
    printf '%s\n' "$out" | while IFS= read -r l; do say "  $l"; done
    say "if /etc/systemd/system/DataspaceDLPAgent.service is still there, remove it and run: systemctl daemon-reload"
fi
exit 0
