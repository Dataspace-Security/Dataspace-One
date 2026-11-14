#!/usr/bin/env bash
# NEVER EXECUTED. Written without a test machine. Run only in a lab VM you can discard.
#
# Smoke tests for docs/validation/LINUX_ENFORCEMENT_LAB.md (fanotify enforcement,
# docs/ENFORCEMENT_LINUX.md). Default is a dry run that prints what would happen.
# Anything that mounts, writes to a mount, or signals the agent (SIGSTOP, SIGKILL)
# runs only with --confirm.
#
# Usage (root, lab VM only, agent installed and in enforce mode, a block policy
# on the canary published for the usb / network_share channel):
#   sudo ./smoke-fanotify.sh --usb-mount /media/lab/USBSTICK
#   sudo ./smoke-fanotify.sh --usb-mount /media/lab/USBSTICK --confirm
#   sudo ./smoke-fanotify.sh --share-mount /mnt/labnfs --confirm
#
# The loop/tmpfs fixture is a NEGATIVE control: the enforcer only marks
# removable or USB-attached block devices (sysfs removable==1 or a /usb sysfs
# path) and nfs/nfs4/cifs/smb3, so a loop device or tmpfs must NOT be gated. The
# deny/allow tests need a real USB stick or a network mount.
#
# No secrets: this script needs none.

set -euo pipefail

SERVICE="DataspaceDLPAgent"            # internal/agent/service/service.go
CONFIRM=0
USB_MOUNT=""
SHARE_MOUNT=""
FIXTURE_DIR=""
STAMP="$(date +%Y%m%d-%H%M%S)"
RESULTS="${TMPDIR:-/tmp}/smoke-fanotify-${STAMP}.json"
RESULT_LINES=()

usage() {
  sed -n '2,20p' "$0"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --confirm) CONFIRM=1 ;;
    --usb-mount) USB_MOUNT="${2:?--usb-mount needs a path}"; shift ;;
    --share-mount) SHARE_MOUNT="${2:?--share-mount needs a path}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

result() {
  # result NAME STATUS DETAIL
  local name="$1" status="$2" detail="${3:-}"
  printf '%s %s %s\n' "$status" "$name" "$detail"
  detail="${detail//\\/\\\\}"
  detail="${detail//\"/\\\"}"
  RESULT_LINES+=("{\"test\":\"${name}\",\"status\":\"${status}\",\"detail\":\"${detail}\"}")
}

# step DESCRIPTION -- CMD...: run CMD only with --confirm; returns 1 in dry-run.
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

agent_pid() {
  systemctl show -p MainPID --value "$SERVICE" 2>/dev/null || echo 0
}

# Synthetic Aadhaar-style value: Verhoeff check digit for payload 23456789012,
# the same synthetic payload internal/detection/validate_test.go uses. Not real.
canary_text() {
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

write_canary() {
  # write_canary DIR -> prints path
  local path="$1/dssone-canary-${STAMP}.txt"
  canary_text > "$path"
  printf '%s' "$path"
}

# --- LNX-001/002 -----------------------------------------------------------------
check_capability() {
  local pid
  pid="$(agent_pid)"
  if [[ "$pid" == "0" || -z "$pid" ]]; then
    result check_capability SKIP "service ${SERVICE} not running"
    return
  fi
  local eff
  eff="$(awk '/^CapEff:/ {print $2}' "/proc/${pid}/status")"
  # CAP_SYS_ADMIN is bit 21.
  if (( (16#${eff} >> 21) & 1 )); then
    result check_capability PASS "CAP_SYS_ADMIN effective (CapEff=${eff}); expect shim_healthy=true once a mount is marked"
  else
    result check_capability PASS "CAP_SYS_ADMIN absent (CapEff=${eff}); expect 'enforcement unavailable ... monitoring continues' and shim_healthy=false"
  fi
  journalctl -u "$SERVICE" --no-pager -n 200 2>/dev/null | grep -i 'enforcement unavailable' || true
}

# --- LNX-003/010: negative-control fixture -----------------------------------------
fixture_mount() {
  FIXTURE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dssone-fixture.XXXXXX")"
  if step "mount tmpfs on ${FIXTURE_DIR} (negative control: must not be gated)" -- \
      mount -t tmpfs -o size=8m dssone-lab "$FIXTURE_DIR"; then
    local f
    f="$(write_canary "$FIXTURE_DIR")"
    sleep 35   # one mountinfo rescan (30 s) plus margin
    if cat "$f" > /dev/null 2>&1; then
      result fixture_mount PASS "tmpfs not gated, as designed"
    else
      result fixture_mount FAIL "open on tmpfs was refused; tmpfs must never be marked"
    fi
    umount "$FIXTURE_DIR" || true
  else
    result fixture_mount SKIP dry-run
  fi
  rmdir "$FIXTURE_DIR" 2>/dev/null || true
}

# open_errno PATH -> prints "ok" or the error text from cat
open_errno() {
  local out
  if out="$(cat "$1" 2>&1 > /dev/null)"; then
    printf 'ok'
  else
    printf '%s' "$out"
  fi
}

target_mount() {
  if [[ -n "$USB_MOUNT" ]]; then printf '%s' "$USB_MOUNT"; else printf '%s' "$SHARE_MOUNT"; fi
}

# --- LNX-004 ------------------------------------------------------------------------
test_deny() {
  local m; m="$(target_mount)"
  [[ -z "$m" ]] && { result test_deny SKIP "need --usb-mount or --share-mount"; return; }
  local f
  if step "write canary onto ${m} (write is not gated) then open it" -- true; then
    f="$(write_canary "$m")"
    sync
    local r; r="$(open_errno "$f")"
    if [[ "$r" == *"Operation not permitted"* ]]; then
      result test_deny PASS "open() refused with EPERM"
    else
      result test_deny FAIL "expected EPERM, got: ${r}"
    fi
  else
    result test_deny SKIP dry-run
  fi
}

# --- LNX-005 ------------------------------------------------------------------------
test_allow() {
  local m; m="$(target_mount)"
  [[ -z "$m" ]] && { result test_allow SKIP "need --usb-mount or --share-mount"; return; }
  if step "write a benign file onto ${m} and open it" -- true; then
    local f="${m}/dssone-benign-${STAMP}.txt"
    printf 'nothing sensitive here\n' > "$f"
    sync
    local r; r="$(open_errno "$f")"
    if [[ "$r" == "ok" ]]; then result test_allow PASS "benign open allowed"; else result test_allow FAIL "benign open refused: ${r}"; fi
  else
    result test_allow SKIP dry-run
  fi
}

# --- LNX-006 ------------------------------------------------------------------------
test_watchdog() {
  local m; m="$(target_mount)"
  [[ -z "$m" ]] && { result test_watchdog SKIP "need --usb-mount or --share-mount"; return; }
  local pid; pid="$(agent_pid)"
  [[ "$pid" == "0" || -z "$pid" ]] && { result test_watchdog SKIP "agent not running"; return; }
  if step "SIGSTOP agent pid ${pid}, time an open on ${m}, then SIGCONT" -- true; then
    local f; f="$(write_canary "$m")"
    sync
    trap 'kill -CONT "'"$pid"'" 2>/dev/null || true' EXIT
    kill -STOP "$pid"
    local start end
    start="$(date +%s%N)"
    timeout 30 cat "$f" > /dev/null 2>&1 || true
    end="$(date +%s%N)"
    kill -CONT "$pid"
    trap - EXIT
    local ms=$(( (end - start) / 1000000 ))
    if (( ms <= 6000 )); then
      result test_watchdog PASS "open returned after ${ms} ms with the agent stopped"
    else
      result test_watchdog FAIL "open took ${ms} ms (>6 s) with the agent stopped"
    fi
  else
    result test_watchdog SKIP dry-run
  fi
}

# --- LNX-007 ------------------------------------------------------------------------
test_kill9() {
  local m; m="$(target_mount)"
  [[ -z "$m" ]] && { result test_kill9 SKIP "need --usb-mount or --share-mount"; return; }
  local pid; pid="$(agent_pid)"
  [[ "$pid" == "0" || -z "$pid" ]] && { result test_kill9 SKIP "agent not running"; return; }
  if step "kill -9 agent pid ${pid} and open a canary on ${m}" -- true; then
    local f; f="$(write_canary "$m")"
    sync
    kill -9 "$pid"
    local r; r="$(timeout 10 cat "$f" 2>&1 > /dev/null && echo ok || echo "failed")"
    if [[ "$r" == "ok" ]]; then
      result test_kill9 PASS "kernel allowed the open after the agent died"
    else
      result test_kill9 FAIL "open after kill -9: ${r}"
    fi
    echo "systemd should restart ${SERVICE}; check: systemctl status ${SERVICE}"
  else
    result test_kill9 SKIP dry-run
  fi
}

# --- LNX-011 ------------------------------------------------------------------------
test_latency() {
  local m; m="$(target_mount)"
  [[ -z "$m" ]] && { result test_latency SKIP "need --usb-mount or --share-mount"; return; }
  if step "create 1000 small files on ${m} and time opening each" -- true; then
    local dir="${m}/dssone-latency-${STAMP}"
    mkdir -p "$dir"
    local i
    for (( i = 0; i < 1000; i++ )); do printf 'x%d\n' "$i" > "${dir}/f${i}"; done
    sync
    local out="${TMPDIR:-/tmp}/smoke-fanotify-latency-${STAMP}.txt"
    : > "$out"
    local s e
    for (( i = 0; i < 1000; i++ )); do
      s="$(date +%s%N)"; cat "${dir}/f${i}" > /dev/null 2>&1 || true; e="$(date +%s%N)"
      echo $(( (e - s) / 1000 )) >> "$out"
    done
    local p50 p95 p99
    p50="$(sort -n "$out" | awk '{a[NR]=$1} END {print a[int(NR*0.50)]}')"
    p95="$(sort -n "$out" | awk '{a[NR]=$1} END {print a[int(NR*0.95)]}')"
    p99="$(sort -n "$out" | awk '{a[NR]=$1} END {print a[int(NR*0.99)]}')"
    result test_latency PASS "open latency us p50=${p50} p95=${p95} p99=${p99} (compare ARCHITECTURE.md section 4); raw ${out}"
    rm -rf "$dir"
  else
    result test_latency SKIP dry-run
  fi
}

# --- LNX-015 ------------------------------------------------------------------------
test_write_not_covered() {
  [[ -z "$USB_MOUNT" ]] && { result test_write_not_covered SKIP "need --usb-mount"; return; }
  if step "copy a canary from local disk to ${USB_MOUNT}" -- true; then
    local src; src="$(write_canary "${TMPDIR:-/tmp}")"
    if cp "$src" "${USB_MOUNT}/dssone-copied-${STAMP}.txt"; then
      result test_write_not_covered PASS "write succeeded: documented limitation, write-to-USB is not gated"
    else
      result test_write_not_covered FAIL "write was refused; fanotify enforcement is not expected to judge writes - investigate"
    fi
    rm -f "$src"
  else
    result test_write_not_covered SKIP dry-run
  fi
}

main() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "run as root in a lab VM" >&2
    exit 2
  fi
  [[ "$CONFIRM" -ne 1 ]] && echo "DRY-RUN: nothing will be changed. Pass --confirm on a disposable lab VM to act."
  check_capability
  fixture_mount
  test_allow
  test_deny
  test_write_not_covered
  test_latency
  test_watchdog
  test_kill9     # last: it kills the agent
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
