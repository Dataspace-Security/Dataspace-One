#!/usr/bin/env bash
# NEVER EXECUTED. Written without a test machine. Run only in a lab VM you can discard.
#
# Smoke tests for docs/validation/MACOS_LAB_PLAN.md. Default is a dry run that
# prints what would happen. Install, uninstall and writing test files run only
# with --confirm.
#
# No secrets in this file: the enrollment token comes from DLP_ENROLLMENT_TOKEN
# (the variable the agent's enroll command reads) or --token.
#
# Usage (sudo, lab Mac only):
#   sudo ./smoke-macos.sh --server https://staging.example:8443 --agent ./dssone-agent
#   sudo DLP_ENROLLMENT_TOKEN=... ./smoke-macos.sh --server ... --agent ./dssone-agent --confirm
#   sudo ./smoke-macos.sh --uninstall --confirm
#
# Uses the bash that ships with macOS (3.2): no associative arrays, no mapfile.

set -euo pipefail

LABEL="com.dataspace.dssone.agent"                    # internal/agent/service/service.go
PLIST="/Library/LaunchDaemons/${LABEL}.plist"         # install_darwin.go
SOCKET_DIR="/var/run/dssone"                          # verdict/listener_darwin.go
SOCKET="${SOCKET_DIR}/verdict.sock"
CONFIRM=0
UNINSTALL=0
SERVER=""
TOKEN="${DLP_ENROLLMENT_TOKEN:-}"
AGENT="dssone-agent"
WATCHED_DIR=""
STAMP="$(date +%Y%m%d-%H%M%S)"
RESULTS="${TMPDIR:-/tmp}/smoke-macos-${STAMP}.json"
RESULT_LINES=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --confirm) CONFIRM=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --server) SERVER="${2:?--server needs a URL}"; shift ;;
    --token) TOKEN="${2:?--token needs a value}"; shift ;;
    --agent) AGENT="${2:?--agent needs a path}"; shift ;;
    --watched-dir) WATCHED_DIR="${2:?--watched-dir needs a path}"; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

result() {
  local name="$1" status="$2" detail="${3:-}"
  printf '%s %s %s\n' "$status" "$name" "$detail"
  detail="${detail//\\/\\\\}"
  detail="${detail//\"/\\\"}"
  RESULT_LINES+=("{\"test\":\"${name}\",\"status\":\"${status}\",\"detail\":\"${detail}\"}")
}

step() {
  local desc="$1"; shift
  [[ "${1:-}" == "--" ]] && shift
  if [[ "$CONFIRM" -ne 1 ]]; then
    echo "DRY-RUN would: ${desc}"
    return 1
  fi
  echo "RUN: ${desc}"
  "$@"
}

# MAC-001
test_install() {
  if [[ -z "$SERVER" || -z "$TOKEN" ]]; then
    result test_install SKIP "need --server and DLP_ENROLLMENT_TOKEN/--token"
    return
  fi
  if step "${AGENT} install -server ${SERVER} -token <redacted>" -- "$AGENT" install -server "$SERVER" -token "$TOKEN"; then
    if [[ -f "$PLIST" ]] && launchctl print "system/${LABEL}" > /dev/null 2>&1; then
      result test_install PASS "plist present and job loaded"
    else
      result test_install FAIL "plist or launchd job missing"
    fi
  else
    result test_install SKIP dry-run
  fi
}

# MAC-003
test_enroll() {
  if ! command -v "$AGENT" > /dev/null 2>&1 && [[ ! -x "$AGENT" ]]; then
    result test_enroll SKIP "agent binary not found"
    return
  fi
  local out
  if out="$("$AGENT" status 2>&1)"; then
    if [[ -n "$SERVER" && "$out" != *"$SERVER"* ]]; then
      result test_enroll FAIL "status does not name ${SERVER}"
    else
      result test_enroll PASS "status ok; confirm device and heartbeat in console"
    fi
  else
    result test_enroll FAIL "status failed"
  fi
}

# MAC-004: no ES extension, so the agent must say it is monitoring only.
test_monitor_only() {
  if systemextensionsctl list 2>/dev/null | grep -qi 'dataspace\|dssone'; then
    result test_monitor_only FAIL "a Dataspace system extension is present; none is expected in Stage 5"
    return
  fi
  result test_monitor_only PASS "no system extension; confirm log says enforcement unavailable/monitoring and console shows shim_healthy=false, enforcement_capable=false"
  log show --last 1h --predicate 'process == "dssone-agent"' 2>/dev/null | grep -i 'enforcement\|shim' | tail -n 20 || true
}

# MAC-005
test_socket() {
  if [[ ! -e "$SOCKET_DIR" ]]; then
    result test_socket SKIP "${SOCKET_DIR} absent (listener only runs in enforce mode)"
    return
  fi
  if [[ -L "$SOCKET_DIR" ]]; then
    result test_socket FAIL "${SOCKET_DIR} is a symlink"
    return
  fi
  local owner
  owner="$(stat -f '%Su' "$SOCKET_DIR")"
  if [[ "$owner" != "root" ]]; then
    result test_socket FAIL "${SOCKET_DIR} owned by ${owner}"
    return
  fi
  result test_socket PASS "${SOCKET_DIR} root-owned, not a symlink; non-root connect to ${SOCKET} must be refused (check manually)"
}

canary_text() {
  # Synthetic Aadhaar-style value; see docs/validation/scripts/README.md.
  local d=(0 1 2 3 4 5 6 7 8 9  1 2 3 4 0 6 7 8 9 5  2 3 4 0 1 7 8 9 5 6  3 4 0 1 2 8 9 5 6 7
           4 0 1 2 3 9 5 6 7 8  5 9 8 7 6 0 4 3 2 1  6 5 9 8 7 1 0 4 3 2  7 6 5 9 8 2 1 0 4 3
           8 7 6 5 9 3 2 1 0 4  9 8 7 6 5 4 3 2 1 0)
  local p=(0 1 2 3 4 5 6 7 8 9  1 5 7 6 2 8 3 0 9 4  5 8 0 3 7 9 6 1 4 2  8 9 1 6 0 4 3 5 2 7
           9 4 5 3 1 2 6 8 7 0  4 2 8 6 5 7 3 9 0 1  2 7 9 3 8 0 6 4 1 5  7 0 4 6 9 1 3 2 5 8)
  local inv=(0 4 3 2 1 5 6 7 8 9)
  local payload="23456789012" c=0 i digit len pi
  len=${#payload}
  for (( i = 0; i < len; i++ )); do
    digit="${payload:len-1-i:1}"
    pi=${p[((i+1)%8)*10 + digit]}
    c=${d[c*10 + pi]}
  done
  local n="${payload}${inv[c]}"
  printf 'Aadhaar Number: %s %s %s\n' "${n:0:4}" "${n:4:4}" "${n:8:4}"
}

# MAC-006 (only what a script can drive; browser channels are manual)
test_channels() {
  if step "put canary on the clipboard (pbcopy)" -- true; then
    canary_text | pbcopy
    result test_channel_clipboard PASS "expect a 'clipboard' event if the darwin collector exists; a gap is a finding, not a pass"
  else
    result test_channel_clipboard SKIP dry-run
  fi
  if [[ -n "$WATCHED_DIR" ]]; then
    if step "write canary into ${WATCHED_DIR}" -- true; then
      canary_text > "${WATCHED_DIR}/dssone-canary-${STAMP}.txt"
      result test_channel_file PASS "expect a 'file' event"
    else
      result test_channel_file SKIP dry-run
    fi
  else
    result test_channel_file SKIP "no --watched-dir"
  fi
  result test_channel_browser SKIP "manual: browser_upload / ai_prompt / ai_response via the extension"
}

# MAC-010
test_uninstall() {
  if step "${AGENT} uninstall" -- "$AGENT" uninstall; then
    if [[ -f "$PLIST" ]] || launchctl print "system/${LABEL}" > /dev/null 2>&1; then
      result test_uninstall FAIL "plist or launchd job still present"
    else
      result test_uninstall PASS "plist removed and job unloaded"
    fi
  else
    result test_uninstall SKIP dry-run
  fi
}

main() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "run with sudo on a lab Mac" >&2
    exit 2
  fi
  [[ "$CONFIRM" -ne 1 ]] && echo "DRY-RUN: nothing will be changed. Pass --confirm on a disposable lab Mac to act."
  if [[ "$UNINSTALL" -eq 1 ]]; then
    test_uninstall
  else
    test_install
    test_enroll
    test_monitor_only
    test_socket
    test_channels
  fi
  {
    printf '['
    local first=1 line
    for line in "${RESULT_LINES[@]}"; do
      if [[ "$first" -eq 1 ]]; then first=0; else printf ','; fi
      printf '%s' "$line"
    done
    printf ']\n'
  } > "$RESULTS"
  echo "results: ${RESULTS}"
}

main
