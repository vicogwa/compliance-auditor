#!/usr/bin/env bash
# audit.sh — Infrastructure compliance auditor
# Checks 15 rules against running Docker containers and host system.
# Outputs: human-readable report, JSON report, Prometheus metrics file.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_DIR="${REPORT_DIR:-${SCRIPT_DIR}/../reports}"
METRICS_DIR="${METRICS_DIR:-/var/lib/node_exporter/textfile_collector}"
TRUSTED_REGISTRIES="${TRUSTED_REGISTRIES:-docker.io/myorg,ghcr.io/myorg,123456789.dkr.ecr.us-east-1.amazonaws.com}"
DISK_THRESHOLD="${DISK_THRESHOLD:-80}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT_FILE="${REPORT_DIR}/report_${TIMESTAMP}.json"
METRICS_FILE="${METRICS_DIR}/compliance.prom"
HUMAN_REPORT="${REPORT_DIR}/report_${TIMESTAMP}.txt"

# ── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

mkdir -p "${REPORT_DIR}"

# ── Result tracking ─
PASS=0; FAIL=0
declare -a RESULTS=()

record() {
    local rule_id="$1" rule_name="$2" status="$3" detail="$4"
    if [[ "$status" == "PASS" ]]; then
        PASS=$((PASS+1))
        echo -e "  ${GREEN}✔${RESET} [${rule_id}] ${rule_name}"
    else
        FAIL=$((FAIL+1))
        echo -e "  ${RED}✘${RESET} [${rule_id}] ${rule_name}"
        [[ -n "$detail" ]] && echo -e "       ${YELLOW}↳ ${detail}${RESET}"
    fi
    # Escape detail for JSON
    local escaped_detail
    escaped_detail="$(echo "$detail" | sed 's/\\/\\\\/g; s/"/\\"/g; s/$/\\n/g' | tr -d '\n' | sed 's/\\n$//')"
    RESULTS+=("{\"id\":\"${rule_id}\",\"name\":\"${rule_name}\",\"status\":\"${status}\",\"detail\":\"${escaped_detail}\"}")
}

# ── Helper: get all running container IDs ──
running_containers() {
    docker ps -q 2>/dev/null || true
}

#----------- CHECKS----------


echo -e "\n${BOLD}${CYAN}Infrastructure Compliance Audit${RESET}"
echo -e "${CYAN}$(printf '=%.0s' {1..50})${RESET}"
echo -e "Started: $(date -u)\n"

# ── C01: No containers running as root ──────
check_c01() {
    local offenders=()
    while IFS= read -r cid; do
        local user
        user="$(docker inspect --format '{{.Config.User}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ -z "$user" || "$user" == "0" || "$user" == "root" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C01" "No containers running as root" "PASS" ""
    else
        record "C01" "No containers running as root" "FAIL" "Running as root: ${offenders[*]}"
    fi
}

# ── C02: All containers have health checks defined ────
check_c02() {
    local offenders=()
    while IFS= read -r cid; do
        local health
        health="$(docker inspect --format '{{.Config.Healthcheck}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ -z "$health" || "$health" == "<nil>" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C02" "All containers have health checks" "PASS" ""
    else
        record "C02" "All containers have health checks" "FAIL" "Missing healthcheck: ${offenders[*]}"
    fi
}

# ── C03: No unintentionally exposed ports (only 80, 443, 8080, 8443 allowed) ──
check_c03() {
    local allowed_ports=(80 443 8080 8443)
    local offenders=()
    while IFS= read -r cid; do
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        local ports
        ports="$(docker inspect --format '{{range $p,$conf := .NetworkSettings.Ports}}{{$p}} {{end}}' "$cid" 2>/dev/null)"
        for port_proto in $ports; do
            local port="${port_proto%/*}"
            local allowed=false
            for ap in "${allowed_ports[@]}"; do
                [[ "$port" == "$ap" ]] && allowed=true && break
            done
            if ! $allowed; then
                offenders+=("${name}:${port_proto}")
            fi
        done
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C03" "No unexpected exposed ports" "PASS" ""
    else
        record "C03" "No unexpected exposed ports" "FAIL" "Unexpected ports: ${offenders[*]}"
    fi
}

# ── C04: All images pulled from trusted registries ───
check_c04() {
    local offenders=()
    IFS=',' read -ra TRUSTED <<< "$TRUSTED_REGISTRIES"
    while IFS= read -r cid; do
        local image
        image="$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        local trusted=false
        for reg in "${TRUSTED[@]}"; do
            [[ "$image" == "${reg}"* ]] && trusted=true && break
        done
        $trusted || offenders+=("${name} (${image})")
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C04" "All images from trusted registries" "PASS" ""
    else
        record "C04" "All images from trusted registries" "FAIL" "Untrusted images: ${offenders[*]}"
    fi
}

# ── C05: No secrets in plain text environment variables ───────────────────────
check_c05() {
    local secret_patterns=(PASSWORD SECRET TOKEN API_KEY PRIVATE_KEY DATABASE_URL)
    local offenders=()
    while IFS= read -r cid; do
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        local envs
        envs="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cid" 2>/dev/null)"
        for pattern in "${secret_patterns[@]}"; do
            if echo "$envs" | grep -qiE "^${pattern}=.+"; then
                offenders+=("${name} (${pattern})")
            fi
        done
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C05" "No secrets in plain text env vars" "PASS" ""
    else
        record "C05" "No secrets in plain text env vars" "FAIL" "Suspected secrets: ${offenders[*]}"
    fi
}

# ── C06: Disk usage below threshold ──────────────────────────────────────────
check_c06() {
    local offenders=()
    while IFS= read -r line; do
        local usage mount
        usage="$(echo "$line" | awk '{print $5}' | tr -d '%')"
        mount="$(echo "$line" | awk '{print $6}')"
        if [[ "$usage" -ge "$DISK_THRESHOLD" ]]; then
            offenders+=("${mount} at ${usage}%")
        fi
    done < <(df -h --output=pcent,target 2>/dev/null | tail -n +2)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C06" "Disk usage below ${DISK_THRESHOLD}%" "PASS" ""
    else
        record "C06" "Disk usage below ${DISK_THRESHOLD}%" "FAIL" "Over threshold: ${offenders[*]}"
    fi
}

# ── C07: All containers have CPU limits ──────────────────────────────────────
check_c07() {
    local offenders=()
    while IFS= read -r cid; do
        local cpu_limit
        cpu_limit="$(docker inspect --format '{{.HostConfig.NanoCpus}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ -z "$cpu_limit" || "$cpu_limit" == "0" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C07" "All containers have CPU limits" "PASS" ""
    else
        record "C07" "All containers have CPU limits" "FAIL" "No CPU limit: ${offenders[*]}"
    fi
}

# ── C08: All containers have memory limits ────────────────────────────────────
check_c08() {
    local offenders=()
    while IFS= read -r cid; do
        local mem_limit
        mem_limit="$(docker inspect --format '{{.HostConfig.Memory}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ -z "$mem_limit" || "$mem_limit" == "0" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C08" "All containers have memory limits" "PASS" ""
    else
        record "C08" "All containers have memory limits" "FAIL" "No memory limit: ${offenders[*]}"
    fi
}

# ── C09: No containers running with --privileged ──────────────────────────────
check_c09() {
    local offenders=()
    while IFS= read -r cid; do
        local priv
        priv="$(docker inspect --format '{{.HostConfig.Privileged}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ "$priv" == "true" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C09" "No privileged containers" "PASS" ""
    else
        record "C09" "No privileged containers" "FAIL" "Privileged: ${offenders[*]}"
    fi
}

# ── C10: Read-only root filesystem where possible ─────────────────────────────
check_c10() {
    local offenders=()
    while IFS= read -r cid; do
        local ro
        ro="$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ "$ro" != "true" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C10" "Containers use read-only root filesystem" "PASS" ""
    else
        record "C10" "Containers use read-only root filesystem" "FAIL" "Writable root fs: ${offenders[*]}"
    fi
}

# ── C11: No containers with host network mode ─────────────────────────────────
check_c11() {
    local offenders=()
    while IFS= read -r cid; do
        local netmode
        netmode="$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ "$netmode" == "host" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C11" "No containers using host network mode" "PASS" ""
    else
        record "C11" "No containers using host network mode" "FAIL" "Host network mode: ${offenders[*]}"
    fi
}

# ── C12: Docker daemon not accessible via TCP without TLS ─────────────────────
check_c12() {
    if ss -tlnp 2>/dev/null | grep -q ':2375'; then
        record "C12" "Docker daemon not exposed on TCP 2375" "FAIL" "Port 2375 is open — unauthenticated Docker API access possible"
    else
        record "C12" "Docker daemon not exposed on TCP 2375" "PASS" ""
    fi
}

# ── C13: No containers with host PID namespace ────────────────────────────────
check_c13() {
    local offenders=()
    while IFS= read -r cid; do
        local pidmode
        pidmode="$(docker inspect --format '{{.HostConfig.PidMode}}' "$cid" 2>/dev/null)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ "$pidmode" == "host" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C13" "No containers sharing host PID namespace" "PASS" ""
    else
        record "C13" "No containers sharing host PID namespace" "FAIL" "Host PID namespace: ${offenders[*]}"
    fi
}

# ── C14: Container images not older than 90 days ─────────────────────────────
check_c14() {
    local offenders=()
    local cutoff
    cutoff="$(date -d '90 days ago' +%s 2>/dev/null || date -v-90d +%s 2>/dev/null || echo 0)"
    while IFS= read -r cid; do
        local created
        created="$(docker inspect --format '{{.Created}}' "$cid" 2>/dev/null | cut -c1-19 | tr 'T' ' ')"
        local created_epoch
        created_epoch="$(date -d "$created" +%s 2>/dev/null || date -j -f '%Y-%m-%d %H:%M:%S' "$created" +%s 2>/dev/null || echo 9999999999)"
        local name
        name="$(docker inspect --format '{{.Name}}' "$cid" | tr -d '/')"
        if [[ "$created_epoch" -lt "$cutoff" ]]; then
            offenders+=("$name")
        fi
    done < <(running_containers)
    if [[ ${#offenders[@]} -eq 0 ]]; then
        record "C14" "No images older than 90 days" "PASS" ""
    else
        record "C14" "No images older than 90 days" "FAIL" "Stale images: ${offenders[*]}"
    fi
}

# ── C15: Docker content trust enabled ─────────────────────────────────────────
check_c15() {
    if [[ "${DOCKER_CONTENT_TRUST:-0}" == "1" ]]; then
        record "C15" "Docker Content Trust is enabled" "PASS" ""
    else
        record "C15" "Docker Content Trust is enabled" "FAIL" "DOCKER_CONTENT_TRUST is not set to 1"
    fi
}

# ── Run all checks ────────────────────────────────────────────────────────────
check_c01; check_c02; check_c03; check_c04; check_c05
check_c06; check_c07; check_c08; check_c09; check_c10
check_c11; check_c12; check_c13; check_c14; check_c15

TOTAL=$((PASS + FAIL))
SCORE=$(( TOTAL > 0 ? (PASS * 100) / TOTAL : 0 ))

# ── Human-readable summary ────────────────────────────────────────────────────
echo -e "\n${BOLD}Summary${RESET}"
echo -e "  Total checks : ${TOTAL}"
echo -e "  Passed       : ${GREEN}${PASS}${RESET}"
echo -e "  Failed       : ${RED}${FAIL}${RESET}"
echo -e "  Score        : ${BOLD}${SCORE}%${RESET}\n"

# ── Write human-readable report ───────────────────────────────────────────────
{
    echo "COMPLIANCE AUDIT REPORT"
    echo "========================"
    echo "Timestamp : $(date -u)"
    echo "Host      : $(hostname)"
    echo "Score     : ${SCORE}% (${PASS}/${TOTAL})"
    echo ""
    for result in "${RESULTS[@]}"; do
        id="$(echo "$result" | python3 -c "import sys,json; r=json.load(sys.stdin); print(r['id'])")"
        name="$(echo "$result" | python3 -c "import sys,json; r=json.load(sys.stdin); print(r['name'])")"
        status="$(echo "$result" | python3 -c "import sys,json; r=json.load(sys.stdin); print(r['status'])")"
        detail="$(echo "$result" | python3 -c "import sys,json; r=json.load(sys.stdin); print(r['detail'])")"
        echo "[${status}] ${id}: ${name}"
        [[ -n "$detail" ]] && echo "       Detail: ${detail}"
    done
} > "${HUMAN_REPORT}"

# ── Write JSON report ─────────────────────────────────────────────────────────
EPOCH_TS="$(date +%s)"
RESULTS_JSON="$(printf '%s,' "${RESULTS[@]}" | sed 's/,$//')"
cat > "${REPORT_FILE}" <<JSON
{
  "timestamp": "${TIMESTAMP}",
  "epoch": ${EPOCH_TS},
  "host": "$(hostname)",
  "score_percent": ${SCORE},
  "total": ${TOTAL},
  "passed": ${PASS},
  "failed": ${FAIL},
  "checks": [${RESULTS_JSON}]
}
JSON

echo -e "JSON report  : ${REPORT_FILE}"
echo -e "Text report  : ${HUMAN_REPORT}"

# ── Write Prometheus metrics ──────────────────────────────────────────────────
mkdir -p "${METRICS_DIR}" 2>/dev/null || true
if [[ -w "${METRICS_DIR}" ]] || mkdir -p "${METRICS_DIR}" 2>/dev/null; then
    cat > "${METRICS_FILE}" <<PROM
# HELP compliance_checks_total Total number of compliance checks run
# TYPE compliance_checks_total gauge
compliance_checks_total ${TOTAL}

# HELP compliant_checks Number of checks that passed
# TYPE compliant_checks gauge
compliant_checks ${PASS}

# HELP failed_checks Number of checks that failed
# TYPE failed_checks gauge
failed_checks ${FAIL}

# HELP compliance_score_percent Compliance score as a percentage
# TYPE compliance_score_percent gauge
compliance_score_percent ${SCORE}

# HELP last_audit_timestamp Unix timestamp of the last completed audit
# TYPE last_audit_timestamp gauge
last_audit_timestamp ${EPOCH_TS}
PROM
    echo -e "Metrics      : ${METRICS_FILE}"
fi

# ── Exit code reflects compliance ────────────────────────────────────────────
[[ "$FAIL" -eq 0 ]] && exit 0 || exit 1
