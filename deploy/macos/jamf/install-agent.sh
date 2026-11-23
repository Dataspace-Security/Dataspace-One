#!/bin/sh
# Jamf Pro policy script: enrol the Dataspace One agent.
#
# The agent does not read a managed-preferences profile (nothing in the agent
# looks at /Library/Managed Preferences), so the enrolment values come in as
# Jamf script parameters instead. Add this script to the same policy as the
# DataspaceOneAgent pkg, with priority "After", and set the labels in
# Settings > Computer management > Scripts:
#
#   Parameter 4   TOKEN    enrolment code (dsone1....), or a plain token with SERVER
#   Parameter 5   SERVER   optional with a code: https://dlp.bank.example:8443
#   Parameter 6   PROXY    optional: host:port or http://host:port; "none" for direct
#
# Jamf passes $1-$3 itself (mount point, computer name, user name).
#
# It runs `dssone-agent install`, which is re-runnable: on a machine that is
# already enrolled it keeps the identity and re-registers the LaunchDaemon, so
# the policy can be set to run more than once without minting new devices.
#
# Without the pkg, this script can also install the binary from the console
# with its one-line installer, see docs/deploy/jamf.md; it does not do that
# itself, so that one policy installs one known build.
#
# The token reaches the agent in DLP_ENROLLMENT_TOKEN, not on its command line.
# Jamf still hands script parameters to this script as arguments, so the value
# is visible to `ps` on the Mac for the second this runs, and Jamf stores it in
# the policy. Use an enrolment token with an expiry and a seat limit, and
# rotate it after the rollout.
#
# Verification status: never run. There is no Mac or Jamf instance here.
set -u

AGENT=/usr/local/bin/dssone-agent
TOKEN=${4:-}
SERVER=${5:-}
PROXY=${6:-}

if [ "$(id -u)" -ne 0 ]; then
    echo "install-agent: must run as root (Jamf policies do)" >&2
    exit 1
fi
if [ ! -x "$AGENT" ]; then
    echo "install-agent: $AGENT is missing; add the DataspaceOneAgent pkg to this policy, before this script" >&2
    exit 1
fi

if "$AGENT" status 2>/dev/null | grep -q '^device_id:'; then
    echo "install-agent: already enrolled; re-registering the service (identity kept)"
    set -- install
    [ -n "$PROXY" ] && set -- "$@" -proxy "$PROXY"
    exec "$AGENT" "$@"
fi

if [ -z "$TOKEN" ]; then
    echo "install-agent: parameter 4 (TOKEN) is empty; set it to the enrolment code from the console" >&2
    exit 1
fi

set -- install
[ -n "$SERVER" ] && set -- "$@" -server "$SERVER"
[ -n "$PROXY" ] && set -- "$@" -proxy "$PROXY"
DLP_ENROLLMENT_TOKEN=$TOKEN
export DLP_ENROLLMENT_TOKEN
"$AGENT" "$@"
rc=$?
unset DLP_ENROLLMENT_TOKEN
if [ $rc -ne 0 ]; then
    echo "install-agent: dssone-agent install failed (exit $rc); see the output above" >&2
    exit $rc
fi
"$AGENT" status
