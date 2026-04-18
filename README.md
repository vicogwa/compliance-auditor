# Infrastructure Compliance Auditor

Audits running Docker containers and the host against a 15-rule security checklist.
Outputs a human-readable report, a JSON report, and Prometheus metrics on every run.

## Quick Start

```bash
# Make the script executable
chmod +x scripts/audit.sh

# Run once
./scripts/audit.sh

# Run with custom config
TRUSTED_REGISTRIES="ghcr.io/myorg" DISK_THRESHOLD=75 ./scripts/audit.sh
```

## Full Stack (Prometheus + Grafana + node_exporter)

```bash
docker compose up -d
```

Then open Grafana at http://localhost:3000 (admin / admin).
Import grafana/dashboard.json via Dashboards > Import.

## Install Cron Job

```bash
sudo cp compliance-audit.cron /etc/cron.d/compliance-audit
sudo chmod 644 /etc/cron.d/compliance-audit
# Runs at :05 past every hour
```

## Running Tests

```bash
# Install bats
sudo apt-get install bats  # or brew install bats-core

# Run tests
bats tests/audit.bats
```

## Output Files

| File | Description |
|---|---|
| reports/report_TIMESTAMP.json | Machine-readable report |
| reports/report_TIMESTAMP.txt  | Human-readable report |
| /var/lib/node_exporter/textfile_collector/compliance.prom | Prometheus metrics |

## Prometheus Metrics

| Metric | Type | Description |
|---|---|---|
| compliance_checks_total | gauge | Total number of checks run |
| compliant_checks | gauge | Number of passing checks |
| failed_checks | gauge | Number of failing checks |
| compliance_score_percent | gauge | Score as a percentage |
| last_audit_timestamp | gauge | Unix timestamp of last run |

## Project Structure

```
compliance-auditor/
├── scripts/
│   └── audit.sh              # Main audit script
├── tests/
│   └── audit.bats            # Bats test suite
├── reports/
│   └── sample_report.json    # Example output
├── grafana/
│   └── dashboard.json        # Grafana dashboard definition
├── .github/
│   └── workflows/
│       └── ci.yml            # GitHub Actions pipeline
├── CHECKLIST.md              # All 15 rules documented
├── AWS_SECURITY_MAPPING.md   # Local checks mapped to AWS services
├── compliance-audit.cron     # Cron job definition
└── docker-compose.yml        # Prometheus + Grafana + node_exporter
```
