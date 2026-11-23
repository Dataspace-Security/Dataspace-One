#!/bin/sh
# Jamf Pro policy script: remove the Dataspace One agent.
#
#   Parameter 4   "purge" to also delete the enrolled identity, so the Mac
#                 enrols as a new device if the agent is ever reinstalled.
#                 Leave empty to keep it (the default, and the safer one).
#
# Runs `dssone-agent uninstall` (unloads and removes the LaunchDaemon), then
# deletes the binary and the package receipt. Retiring the device is done
# separately, in the console under Devices.
#
# Tamper protection is not built yet. When it ships, `uninstall` is expected to
# refuse without an uninstall code from the console, and this script will take
# it as a parameter. Today it needs none.
#
# Verification status: never run. There is no Mac or Jamf instance here.
set -u

AGENT=/usr/local/bin/dssone-agent

if [ "$(id -u)" -ne 0 ]; then
    echo "uninstall-agent: must run as root (Jamf policies do)" >&2
    exit 1
fi

if [ -x "$AGENT" ]; then
    if [ "${4:-}" = purge ]; then
        "$AGENT" uninstall -purge || exit $?
    else
        "$AGENT" uninstall || exit $?
    fi
    rm -f "$AGENT"
fi
pkgutil --forget com.dataspace.dlp.agent.pkg >/dev/null 2>&1 || true
echo "uninstall-agent: removed"
