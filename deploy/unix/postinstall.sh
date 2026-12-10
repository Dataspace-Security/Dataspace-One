#!/bin/sh
# Post-install for the DSS One Agent packages.
#
# One script for the Linux deb and rpm (nfpm, deploy/linux/nfpm.yaml) and the
# macOS pkg (scripts/build-macos-pkg.sh), so the rules are written once:
#
#   1. Already enrolled (an upgrade or a reinstall): run `dssone-agent install`
#      again with no token. That re-registers the service against this
#      version's binary and keeps the identity, so the machine stays the same
#      device in the console.
#   2. Not enrolled, and /etc/dssone/agent.env has a TOKEN: enrol, register
#      the service and start it.
#   3. Otherwise say how to enrol, and stop. The files are installed and
#      nothing runs.
#
# The registration itself is the agent's (`install`, cmd/dssone-agent). This
# script only finds the values and decides whether to call it.
#
# The env file holds KEY=value lines (see deploy/unix/agent.env.example):
#
#   TOKEN=dsone1....          enrolment code from the console, or a plain
#                             dsdlp_ent_ token together with SERVER
#   SERVER=https://...:8443   optional with a code; required with a plain token
#   PROXY=proxy.corp:3128     optional; "none" to connect directly
#
# The same names as the MSI's properties, so one runbook covers every platform.
# The file is read as data, not sourced: it is never executed, and a file that
# anyone but its owner can write is ignored, because this runs as root.
#
# The token reaches the agent in DLP_ENROLLMENT_TOKEN (which `install` reads
# when -token is not given) rather than on the command line, where any local
# user could read it with ps while enrolment runs.
#
# This never fails the package install. A failing postinst leaves dpkg with a
# half-configured package that blocks every later apt run on the machine until
# someone fixes it by hand, and across a fleet that is worse than a device
# missing from the console, which at least shows. Configuration management
# should check `dssone-agent status` afterwards (docs/deploy/linux.md).
#
# Verification status: the Linux paths without a token, with a token and no
# systemd, and with a token for a control plane that does not answer, were run
# in containers (docs/deploy/linux.md). Enrolment from a package against a
# real control plane has not been run, and the macOS path has never run.
set -u
umask 077

os=$(uname -s)
ENV_FILE=${DSSONE_ENV_FILE:-/etc/dssone/agent.env}
LOG=${DSSONE_INSTALL_LOG:-/var/log/dssone-agent-install.log}
SERVICE=dssone-agent
# What agents before the DSS One name registered as: the systemd unit and
# the launchd job. An upgrade stops and removes them (below) so that the
# old agent and the new one never both run on one machine.
LEGACY_SERVICE=DataspaceDLPAgent
LEGACY_LABEL=com.dataspace.dlp.agent
if [ "$os" = Darwin ]; then
    AGENT=${DSSONE_AGENT:-/usr/local/bin/dssone-agent}
else
    AGENT=${DSSONE_AGENT:-/usr/bin/dssone-agent}
fi

say() {
    printf 'dssone-agent: %s\n' "$*"
    { printf '%s postinstall: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG"; } 2>/dev/null || true
}

# The .dssenc file type (Linux desktops): refresh the MIME and application
# caches so a double-click on an encrypted file runs `dssone-agent open
# -launch`. In a subshell with umask 022: the caches must be readable by
# everyone, and this script otherwise creates files private to root.
if [ "$os" != Darwin ]; then
    (
        umask 022
        command -v update-mime-database >/dev/null 2>&1 && update-mime-database /usr/share/mime >/dev/null 2>&1
        command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications >/dev/null 2>&1
    ) || true
fi

# Which invocation this is.
if [ "$os" = Darwin ]; then
    # installer(8) passes: package path, destination, target volume. Only the
    # running system can register a LaunchDaemon; a pkg installed onto another
    # volume (a disk image being prepared) must not enrol anything.
    if [ "${3:-/}" != / ]; then
        say "installed onto ${3}, not the running system; not enrolling"
        exit 0
    fi
    # The Endpoint Security extension, in packages that carry the signed
    # host app: ask macOS to activate it, as the person at the screen (the
    # request comes from the app, and an MDM profile or the person approves
    # it in System Settings). Until it runs the Mac monitors but cannot
    # block file operations.
    SHIM_APP="${DSSONE_SHIM_APP:-/Applications/DSS ONE Shim.app}"
    if [ -x "$SHIM_APP/Contents/MacOS/DSS ONE Shim" ]; then
        console=$(stat -f%Su /dev/console 2>/dev/null || true)
        if [ -n "$console" ] && [ "$console" != root ] && [ "$console" != loginwindow ]; then
            uid=$(id -u "$console")
            if launchctl asuser "$uid" sudo -u "$console" "$SHIM_APP/Contents/MacOS/DSS ONE Shim" --activate >>"$LOG" 2>&1; then
                say "asked macOS to activate the enforcement extension; approve it in System Settings if your organisation's profile has not"
            else
                say "the enforcement extension was not activated yet (see $LOG); this Mac monitors but cannot block until it is"
            fi
        fi
    fi
else
    # deb: configure <old-version> | abort-upgrade | abort-remove | ...
    # rpm: 1 on a first install, 2 on an upgrade
    case "${1:-}" in
        abort-*) exit 0 ;;
    esac
fi

if [ ! -x "$AGENT" ]; then
    say "$AGENT is missing; the package did not install correctly"
    exit 0
fi

# --- Read the env file -------------------------------------------------------

TOKEN=
SERVER=
PROXY=
EXTENSION_UPDATE_URL=

owner_and_mode() {
    if [ "$os" = Darwin ]; then
        stat -f '%u %Lp' "$1"
    else
        stat -c '%u %a' "$1"
    fi
}

read_env() {
    while IFS= read -r line || [ -n "$line" ]; do
        # Tolerate a file written on Windows and stray whitespace.
        line=$(printf '%s' "$line" | tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        case $line in
            '' | '#'*) continue ;;
        esac
        line=${line#export }
        key=${line%%=*}
        [ "$key" = "$line" ] && continue
        val=${line#*=}
        case $val in
            \"*\") val=${val#\"}; val=${val%\"} ;;
            \'*\') val=${val#\'}; val=${val%\'} ;;
        esac
        case $key in
            TOKEN) TOKEN=$val ;;
            SERVER) SERVER=$val ;;
            PROXY) PROXY=$val ;;
            EXTENSION_UPDATE_URL) EXTENSION_UPDATE_URL=$val ;;
        esac
    done <"$1"
}

if [ -f "$ENV_FILE" ]; then
    meta=$(owner_and_mode "$ENV_FILE" 2>/dev/null || true)
    file_uid=${meta%% *}
    file_mode=${meta##* }
    [ -n "$meta" ] || file_mode=777
    if [ "$file_uid" != "$(id -u)" ] || [ $((0$file_mode & 022)) -ne 0 ]; then
        say "ignoring $ENV_FILE: it must be owned by root and writable by nobody else (chown root $ENV_FILE; chmod 600 $ENV_FILE)"
    else
        if [ $((0$file_mode & 044)) -ne 0 ]; then
            say "warning: $ENV_FILE is readable by other users and holds an enrolment token; chmod 600 it"
        fi
        read_env "$ENV_FILE"
    fi
fi

# --- Decide -------------------------------------------------------------------

# Runs the agent with its output shown and logged; returns the agent's status.
run_agent() {
    out=$("$@" 2>&1)
    rc=$?
    if [ -n "$out" ]; then
        printf '%s\n' "$out" | while IFS= read -r l; do say "  $l"; done
    fi
    return $rc
}

service_manager_running() {
    if [ "$os" = Darwin ]; then
        return 0
    fi
    # The test systemd itself uses (sd_booted): this directory exists only when
    # systemd is PID 1. It does not in a container, a chroot, or an image being
    # built.
    [ -d "${DSSONE_SYSTEMD_DIR:-/run/systemd/system}" ]
}

# An upgrade from an agent released before the DSS One name: stop, disable
# and remove its service first. The old agent holds files in its data
# folder, which the new agent moves to its DSSONE name (/var/lib/dssone,
# /Library/Application Support/DSSONE) the first time it runs below, keeping
# the device's identity, so the machine is not enrolled a second time. The
# agent's own `install` does the same; doing it here first means the move
# never races a running old agent.
remove_legacy_service() {
    if [ "$os" = Darwin ]; then
        launchctl bootout "system/$LEGACY_LABEL" >/dev/null 2>&1 || true
        if [ -f "/Library/LaunchDaemons/$LEGACY_LABEL.plist" ]; then
            rm -f "/Library/LaunchDaemons/$LEGACY_LABEL.plist"
            say "removed the previous agent's LaunchDaemon ($LEGACY_LABEL)"
        fi
        return 0
    fi
    unit=${DSSONE_SYSTEMD_UNIT_DIR:-/etc/systemd/system}/$LEGACY_SERVICE.service
    [ -f "$unit" ] || return 0
    if service_manager_running; then
        "${DSSONE_SYSTEMCTL:-systemctl}" disable --now "$LEGACY_SERVICE" >/dev/null 2>&1 || true
    fi
    rm -f "$unit"
    if service_manager_running; then
        "${DSSONE_SYSTEMCTL:-systemctl}" daemon-reload >/dev/null 2>&1 || true
    fi
    say "stopped and removed the previous agent's service ($LEGACY_SERVICE); $SERVICE replaces it"
}
remove_legacy_service

if "$AGENT" status 2>/dev/null | grep -q '^device_id:'; then
    if ! service_manager_running; then
        say "already enrolled, but systemd is not running here; the service was not re-registered"
        exit 0
    fi
    set -- install
    [ -n "$PROXY" ] && set -- "$@" -proxy "$PROXY"
    [ -n "$EXTENSION_UPDATE_URL" ] && set -- "$@" -extension-update-url "$EXTENSION_UPDATE_URL"
    say "already enrolled; registering the service against this version (the identity is kept)"
    if ! run_agent "$AGENT" "$@"; then
        say "re-registering the service failed (see above and $LOG); the previous registration is unchanged"
        exit 0
    fi
    if [ "$os" != Darwin ]; then
        # `install` enables and starts the unit but does not restart one that
        # is already running, which would keep the old binary in memory.
        "${DSSONE_SYSTEMCTL:-systemctl}" try-restart "$SERVICE" >/dev/null 2>&1 || true
    fi
    say "upgraded; the agent is running"
    exit 0
fi

# A package a person downloaded and double-clicked: no env file, no command
# line. The enrolment code came with the download (the link it was fetched
# from, which the browser recorded on the file, or the file's name). macOS
# passes the package's path as $1; a Linux software centre passes nothing,
# so the agent looks at recent downloads.
# A .deb downloaded from the console carries the code inside it.
CODE_FILE=${DSSONE_CODE_FILE:-/usr/share/dssone-agent/enrolment-code}
if [ -z "$TOKEN" ] && [ -s "$CODE_FILE" ]; then
    TOKEN=$(head -c 2048 "$CODE_FILE" | tr -d '[:space:]')
    say "using the enrolment code that came inside the downloaded package"
fi
# Kept no longer than this run: the code is a way in.
[ -f "$CODE_FILE" ] && : >"$CODE_FILE" 2>/dev/null

if [ -z "$TOKEN" ]; then
    if [ "$os" = Darwin ]; then
        found=$("$AGENT" find-download-code -package "${1:-}" 2>/dev/null) || found=
    else
        found=$("$AGENT" find-download-code 2>/dev/null) || found=
    fi
    if [ -n "$found" ]; then
        TOKEN=$found
        say "using the enrolment code that came with the downloaded installer"
    fi
fi

# Nothing came with the file (renamed and copied on, say): ask the person at
# the screen for their organisation's link. On Linux, if nobody can be asked
# now, the "Connect to your organisation" window opens at their next sign-in.
if [ -z "$TOKEN" ] && [ -z "${DSSONE_NO_PROMPT:-}" ]; then
    found=$("$AGENT" prompt-organisation-link 2>/dev/null) || found=
    if [ -n "$found" ]; then
        TOKEN=$found
        say "using the organisation link the person entered"
    fi
fi

if [ -z "$TOKEN" ]; then
    say "installed, not enrolled: no TOKEN in $ENV_FILE."
    say "to enrol this machine, either run:   sudo $AGENT install 'dsone1....'"
    say "or write TOKEN= (and SERVER=, PROXY= if needed) to $ENV_FILE, chmod 600, and reinstall the package"
    exit 0
fi

if ! service_manager_running; then
    # Enrolling here would be wrong, not merely premature: a machine image
    # enrolled once brings every clone up as the same device.
    say "systemd is not running here (a container, a chroot, or an image being built); not enrolling."
    say "enrol on the running machine with: sudo $AGENT install"
    exit 0
fi

set -- install
[ -n "$SERVER" ] && set -- "$@" -server "$SERVER"
[ -n "$PROXY" ] && set -- "$@" -proxy "$PROXY"
[ -n "$EXTENSION_UPDATE_URL" ] && set -- "$@" -extension-update-url "$EXTENSION_UPDATE_URL"
say "enrolling with the TOKEN in $ENV_FILE${SERVER:+ (server $SERVER)}${PROXY:+ (proxy set)}"
if (
    DLP_ENROLLMENT_TOKEN=$TOKEN
    export DLP_ENROLLMENT_TOKEN
    run_agent "$AGENT" "$@"
); then
    say "enrolled and running; the device should appear under Devices in the console within a minute"
else
    say "enrolment FAILED (see above and $LOG). The package is installed but this machine is not protected."
    say "fix the cause, then reinstall the package or run: sudo $AGENT install 'dsone1....'   (safe to re-run)"
fi
exit 0
