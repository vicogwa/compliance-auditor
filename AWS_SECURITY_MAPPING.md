# AWS Security Services Mapping
# Local compliance checks mapped to their AWS managed equivalents

## Overview

Every check in the local audit script has a direct equivalent in AWS's managed security tooling.
When moving from self-managed Docker hosts to AWS (ECS, EKS, or EC2), these services replace
the local checks — with the advantage of centralised dashboards, automated remediation,
and integration with AWS Security Hub.

---

## Check-by-Check Mapping

| Check ID | Local Rule                            | AWS Equivalent                                      | Service                    |
|----------|---------------------------------------|-----------------------------------------------------|----------------------------|
| C01      | No containers running as root         | ECS task definition: `user` field enforced; `nonRootUser` in pod security policy | ECS Task Definitions / EKS Pod Security Admission |
| C02      | All containers have health checks     | ECS: `healthCheck` in task definition; Target Group health checks in ALB | ECS / ALB / EKS liveness probes |
| C03      | No unexpected exposed ports           | Security Groups allow only required ports; VPC Network ACLs for subnet-level control | VPC Security Groups / Network ACLs |
| C04      | Images from trusted registries        | ECR private registry with resource-based policies; `ecr:GetDownloadUrlForLayer` restricted to approved repos | ECR / IAM / Config Rule: `ecr-image-scan-on-push-enabled` |
| C05      | No secrets in plain text env vars     | Secrets Manager or Parameter Store (SecureString); ECS secrets integration pulls values at runtime | AWS Secrets Manager / Systems Manager Parameter Store |
| C06      | Disk usage below 80%                  | CloudWatch Agent: `disk_used_percent` metric; alarm at threshold | CloudWatch Alarms / EC2 Instance Metrics |
| C07      | All containers have CPU limits        | ECS task definition: `cpu` field (required); EKS: resource requests and limits in pod spec | ECS Task Definitions / EKS Resource Quotas |
| C08      | All containers have memory limits     | ECS task definition: `memory` and `memoryReservation` fields | ECS Task Definitions / EKS LimitRange |
| C09      | No privileged containers              | ECS does not support privileged mode by default on Fargate; EC2 launch type: Config Rule checks task definition | AWS Config: `ecs-task-definition-no-privileged` |
| C10      | Read-only root filesystem             | ECS task definition: `readonlyRootFilesystem: true`; AWS Config rule detects non-compliant definitions | ECS Task Definitions / AWS Config |
| C11      | No host network mode                  | ECS Fargate: host network mode is unsupported; EC2 launch type: Config Rule | AWS Config: `ecs-task-definition-network-mode` |
| C12      | Docker API not exposed on TCP 2375    | EC2 Security Group: no inbound rule for 2375; Inspector detects open management ports | Inspector / Security Hub / VPC Security Groups |
| C13      | No host PID namespace                 | ECS Fargate: host PID namespace not available; AWS Config rule for task definition | AWS Config / ECS Task Definitions |
| C14      | Images not older than 90 days         | ECR image scanning (on-push and scheduled); Security Hub finding: `HIGH` severity for unpatched images | ECR Enhanced Scanning / Inspector / Security Hub |
| C15      | Docker Content Trust enabled          | ECR image signing with Notary v2 (AWS Signer); enforce signed images in EKS with OPA/Kyverno policy | ECR / AWS Signer / EKS Admission Controllers |

---

## AWS Services in Scope

### AWS Security Hub
Aggregates findings from Inspector, GuardDuty, Config, Macie, and partner tools into a
single normalised view. Maps to the CIS AWS Foundations Benchmark and PCI DSS controls.
Relevant for: C01, C04, C09, C10, C12, C14.

### AWS Config
Evaluates AWS resource configurations against defined rules on a continuous basis.
Managed rules relevant to this checklist:
- `ecs-task-definition-no-privileged` (C09)
- `ecs-task-definition-memory-hard-limit` (C08)
- `ecr-image-scan-on-push-enabled` (C04, C14)
- `ec2-security-group-attached-to-eni` for port exposure auditing (C03, C12)
Config also supports custom Lambda-backed rules for any check not covered by managed rules.

### Amazon GuardDuty
Threat detection service using machine learning, anomaly detection, and threat intelligence
feeds. Relevant to:
- Detecting unusual API calls that might indicate secrets exposure (C05)
- Identifying EC2 instances communicating with known malicious IPs — often a sign of
  a compromised container
- EKS audit log monitoring for privilege escalation attempts (C01, C09)

### IAM Access Analyzer
Analyses resource-based policies to identify unintended public or cross-account access.
Relevant to: C04 (ECR repository policies), C05 (Secrets Manager policies, S3 bucket
policies that might expose secrets).

### Amazon Inspector
Automated vulnerability management for EC2 instances, ECR container images, and Lambda
functions. Directly replaces C14 (image age) with CVE-based scanning.
Inspector findings feed into Security Hub automatically.

### AWS Trusted Advisor
Provides best-practice checks across cost, performance, security, and fault tolerance.
Security checks relevant to this checklist:
- Security Groups with unrestricted access (C03, C12)
- IAM use and MFA enforcement
- Exposed access keys (C05)

---

## Recommended Migration Path

When moving this checklist to AWS:

1. Enable Security Hub with CIS Foundations Benchmark and AWS Foundational Best Practices standards.
2. Enable GuardDuty and Inspector across all accounts using AWS Organizations.
3. Deploy the Config managed rules listed above; add custom rules for checks without managed equivalents.
4. Migrate all secrets to Secrets Manager; update ECS task definitions to reference secrets by ARN.
5. Enforce signed ECR images via an EKS admission webhook or ECS task definition policy.
6. Set up a Security Hub aggregation account if operating across multiple AWS accounts or regions.

The local audit script remains useful for development environments, CI pipeline checks,
and transitional periods where workloads run on EC2 rather than managed container services.
