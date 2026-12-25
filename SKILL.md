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
