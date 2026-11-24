#!/bin/sh
# Jamf Pro policy script: remove the Dataspace One agent.
#
#   Parameter 4   "purge" to also delete the enrolled identity, so the Mac
#                 enrols as a new device if the agent is ever reinstalled.
#                 Leave empty to keep it (the default, and the safer one).
#   Parameter 5   The device's uninstall code, from the console (Devices, the
#                 device, Show uninstall code). Needed while tamper
#                 protection is on; DSSONE_UNINSTALL_CODE in the environment
#                 works too. Never echoed.
#
# Runs `dssone-agent uninstall` (unloads and removes the LaunchDaemon), then
# deletes the binary and the package receipt. Retiring the device is done
# separately, in the console under Devices.
#
# Tamper protection: while it is on, `uninstall` refuses without this
# device's code. A refusal fails the policy (exit 1) and leaves the agent
# installed and running: deleting the binary anyway would leave a
# LaunchDaemon with nothing to start and a Mac that still looks protected.
# The agent reports the refused attempt to the console itself. A code is
# per device, so a policy scoped to many Macs needs one run per Mac, or the
# code given by hand: `sudo /usr/local/bin/dssone-agent uninstall -code <code>`.
#
# Verification status: never run. There is no Mac or Jamf instance here.
set -u

AGENT=/usr/local/bin/dssone-agent

if [ "$(id -u)" -ne 0 ]; then
    echo "uninstall-agent: must run as root (Jamf policies do)" >&2
    exit 1
fi

PURGE=${4:-}
CODE=${5:-${DSSONE_UNINSTALL_CODE:-}}

if [ -x "$AGENT" ]; then
    set -- uninstall
    [ "$PURGE" = purge ] && set -- "$@" -purge
    [ -n "$CODE" ] && set -- "$@" -code "$CODE"
    if ! out=$("$AGENT" "$@" 2>&1); then
        printf '%s\n' "$out" >&2
        if printf '%s\n' "$out" | grep -q "uninstall refused"; then
            echo "uninstall-agent: tamper protection is on and the uninstall was refused; the agent stays installed." >&2
            echo "uninstall-agent: give this Mac's uninstall code from the console as parameter 5." >&2
        fi
        exit 1
    fi
    printf '%s\n' "$out"
    rm -f "$AGENT"
fi
pkgutil --forget com.dataspace.dlp.agent.pkg >/dev/null 2>&1 || true
echo "uninstall-agent: removed"
