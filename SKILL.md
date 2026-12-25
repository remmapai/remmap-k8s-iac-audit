---
name: remmap-k8s-iac-audit
description: Offline, zero-dependency security auditor for Kubernetes manifests, Helm values, and Terraform IaC configs (AWS, GCP, Azure, Cloudflare) with SARIF output and stdio MCP server.
---

# remmap-k8s-iac-audit

Use `remmap-k8s-iac-audit` to statically audit Kubernetes YAML/JSON manifests, Helm `values.yaml`, and Terraform `.tf`/`.tfvars` files offline with zero external dependencies.

## Quick Commands

```bash
# Audit a file or directory (auto-detects k8s, helm, terraform)
remmap-k8s-iac-audit audit path/to/infra/

# Output SARIF 2.1.0 for GitHub Code Scanning
remmap-k8s-iac-audit audit . --format sarif --output k8s-iac.sarif

# Gate CI on warnings and errors
remmap-k8s-iac-audit audit manifests/ --fail-on warning

# List all 20 security rules (K8S001-K8S012, IAC001-IAC008)
remmap-k8s-iac-audit list-rules

# Run as an offline read-only stdio MCP server
remmap-k8s-iac-audit mcp-server
```

## MCP Tools

- `audit_config`: Audit raw Kubernetes, Helm, or Terraform config text offline (`content`, optional `kind`, `filename`).
- `audit_file`: Audit a local file or directory path offline (`path`, optional `kind`).
- `list_rules`: Return the complete rule catalog (`K8S000`–`K8S012`, `IAC001`–`IAC008`).

## Exit Codes

- `0`: No findings at or above `--fail-on`.
- `1`: Usage error or unreadable path.
- `2`: One or more findings at or above `--fail-on`.


## v0.2.0 Additions (Dockerfile, Docker Compose, Inline Ignores & Baselines)

- **10 Docker & Docker Compose rules (DCK001-DCK010):** root user detection, unpinned/:latest images, hardcoded secrets in ENV/ARG/environment, curl|sh and remote ADD, missing HEALTHCHECK, sensitive exposed ports, Compose privileged: true / dangerous capabilities, host namespace sharing, Docker socket / sensitive host mounts, and missing read_only: true / no-new-privileges:true.
- **Inline suppressions:** add # remmap:ignore DCK005 (or comma-separated rule IDs / all) on the same or preceding line; disable with --no-inline-ignore.
- **Baseline tracking:** snapshot existing findings with --write-baseline .k8s-baseline.json and filter them in CI with --baseline .k8s-baseline.json.
