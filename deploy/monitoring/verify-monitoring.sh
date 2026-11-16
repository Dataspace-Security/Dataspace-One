#!/usr/bin/env bash
# verify-monitoring.sh — validate that alert rules reference real metrics and
# that the dashboard JSON is well-formed.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

echo "==> Extracting declared metric names from source"
declare -A declared
while IFS= read -r name; do
  declared["$name"]=1
done < <(grep -oP 'dssone_[a-z0-9_]+' internal/server/metrics/*.go | sed 's/^[^:]*://' | sort -u)

# A histogram is queried through its _bucket, _sum and _count series, which the
# source declares once under the base name.
base_of() {
  local n="$1"
  for suffix in _bucket _sum _count; do
    if [[ "$n" == *"$suffix" && -n "${declared[${n%"$suffix"}]:-}" ]]; then
      echo "${n%"$suffix"}"
      return
    fi
  done
  echo "$n"
}

echo "==> Checking alert rules and the dashboard reference only declared metrics"
errors=0
while IFS= read -r name; do
  if [[ -z "${declared[$(base_of "$name")]:-}" ]]; then
    echo "FAIL: references an undeclared metric: $name" >&2
    errors=$((errors + 1))
  fi
done < <(grep -ohP 'dssone_[a-z0-9_]+' deploy/monitoring/alert-rules.yml deploy/monitoring/grafana-dashboard.json | sort -u)

if [[ $errors -gt 0 ]]; then
  echo "FAIL: $errors undeclared metric(s) referenced" >&2
  exit 1
fi
echo "OK: every metric the alert rules and the dashboard use is declared in source"

echo "==> Validating dashboard JSON"
python3 -c "import json; json.load(open('deploy/monitoring/grafana-dashboard.json'))"
echo "OK: grafana-dashboard.json is valid JSON"

echo "==> Checking alert-rules.yml is valid YAML"
python3 -c "import yaml; yaml.safe_load(open('deploy/monitoring/alert-rules.yml'))"
echo "OK: alert-rules.yml is valid YAML"

echo ""
echo "Monitoring verification passed."
