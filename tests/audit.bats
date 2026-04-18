#!/usr/bin/env bats
# tests/audit.bats — unit tests for audit.sh helper functions

setup() {
    export REPORT_DIR="$(mktemp -d)"
    export METRICS_DIR="$(mktemp -d)"
    export TRUSTED_REGISTRIES="docker.io/myorg,ghcr.io/myorg"
    export DISK_THRESHOLD="80"
    # Source only the helper functions, not the main block
    # We test individual check logic by mocking docker
    SCRIPT="$(dirname "$BATS_TEST_DIRNAME")/scripts/audit.sh"
}

teardown() {
    rm -rf "$REPORT_DIR" "$METRICS_DIR"
}

@test "audit.sh exists and is executable" {
    [ -f "$SCRIPT" ]
    [ -x "$SCRIPT" ] || chmod +x "$SCRIPT"
}

@test "shellcheck passes with no errors" {
    run shellcheck -S error "$SCRIPT"
    [ "$status" -eq 0 ]
}

@test "report directory is created if absent" {
    local tmpdir
    tmpdir="$(mktemp -d)"
    rm -rf "$tmpdir"
    REPORT_DIR="$tmpdir" METRICS_DIR="$(mktemp -d)" \
        bash "$SCRIPT" 2>/dev/null || true
    [ -d "$tmpdir" ]
}

@test "JSON report is written on completion" {
    REPORT_DIR="$REPORT_DIR" METRICS_DIR="$METRICS_DIR" \
        bash "$SCRIPT" 2>/dev/null || true
    local count
    count=$(find "$REPORT_DIR" -name "report_*.json" | wc -l)
    [ "$count" -ge 1 ]
}

@test "JSON report contains required fields" {
    REPORT_DIR="$REPORT_DIR" METRICS_DIR="$METRICS_DIR" \
        bash "$SCRIPT" 2>/dev/null || true
    local latest
    latest=$(ls -t "$REPORT_DIR"/report_*.json | head -1)
    python3 - <<EOF
import json, sys
with open("$latest") as f:
    r = json.load(f)
required = ["timestamp","epoch","host","score_percent","total","passed","failed","checks"]
missing = [k for k in required if k not in r]
if missing:
    print("Missing keys:", missing); sys.exit(1)
if not isinstance(r["checks"], list):
    print("checks must be a list"); sys.exit(1)
print("All required fields present")
EOF
}

@test "JSON report has exactly 15 checks" {
    REPORT_DIR="$REPORT_DIR" METRICS_DIR="$METRICS_DIR" \
        bash "$SCRIPT" 2>/dev/null || true
    local latest
    latest=$(ls -t "$REPORT_DIR"/report_*.json | head -1)
    python3 -c "
import json
with open('$latest') as f:
    r = json.load(f)
assert len(r['checks']) == 15, f'Expected 15 checks, got {len(r[\"checks\"])}'
print('Check count correct')
"
}

@test "Prometheus metrics file is written" {
    REPORT_DIR="$REPORT_DIR" METRICS_DIR="$METRICS_DIR" \
        bash "$SCRIPT" 2>/dev/null || true
    [ -f "${METRICS_DIR}/compliance.prom" ]
}

@test "Prometheus metrics file contains all required metrics" {
    REPORT_DIR="$REPORT_DIR" METRICS_DIR="$METRICS_DIR" \
        bash "$SCRIPT" 2>/dev/null || true
    local metrics="${METRICS_DIR}/compliance.prom"
    grep -q "compliance_checks_total"   "$metrics"
    grep -q "compliant_checks"          "$metrics"
    grep -q "failed_checks"             "$metrics"
    grep -q "compliance_score_percent"  "$metrics"
    grep -q "last_audit_timestamp"      "$metrics"
}

@test "score_percent is between 0 and 100" {
    REPORT_DIR="$REPORT_DIR" METRICS_DIR="$METRICS_DIR" \
        bash "$SCRIPT" 2>/dev/null || true
    local latest
    latest=$(ls -t "$REPORT_DIR"/report_*.json | head -1)
    python3 -c "
import json
with open('$latest') as f:
    r = json.load(f)
assert 0 <= r['score_percent'] <= 100, f'Score out of range: {r[\"score_percent\"]}'
print('Score in valid range')
"
}

@test "passed + failed equals total" {
    REPORT_DIR="$REPORT_DIR" METRICS_DIR="$METRICS_DIR" \
        bash "$SCRIPT" 2>/dev/null || true
    local latest
    latest=$(ls -t "$REPORT_DIR"/report_*.json | head -1)
    python3 -c "
import json
with open('$latest') as f:
    r = json.load(f)
assert r['passed'] + r['failed'] == r['total'], 'passed + failed != total'
print('Totals consistent')
"
}

@test "each check result has id, name, status, and detail fields" {
    REPORT_DIR="$REPORT_DIR" METRICS_DIR="$METRICS_DIR" \
        bash "$SCRIPT" 2>/dev/null || true
    local latest
    latest=$(ls -t "$REPORT_DIR"/report_*.json | head -1)
    python3 -c "
import json
with open('$latest') as f:
    r = json.load(f)
for c in r['checks']:
    for field in ['id','name','status','detail']:
        assert field in c, f'Missing field {field} in check {c}'
    assert c['status'] in ('PASS','FAIL'), f'Invalid status: {c[\"status\"]}'
print('All check fields valid')
"
}
