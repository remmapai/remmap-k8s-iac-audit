# remmap-k8s-iac-audit

Offline, zero-dependency security auditor for **Kubernetes manifests**, **Helm `values.yaml`**, **Terraform IaC** (AWS, GCP, Azure, Cloudflare), **Dockerfiles**, and **Docker Compose** with **SARIF 2.1.0** output, a **GitHub Action**, and an offline read-only **stdio MCP server**.

- **100% offline & zero runtime dependencies** (Python 3.10+ standard library only)
- **Built-in line-tracked parsers** for multi-document YAML, JSON, and HCL/Terraform (`.tf` / `.tfvars`)
- **31 built-in rules**, including `K8S000` parse-error reporting: Kubernetes and Helm (`K8S001`–`K8S012`), Terraform / IaC (`IAC001`–`IAC008`), and Dockerfile / Docker Compose (`DCK001`–`DCK010`)
- **Zero false positives** on hardened Kubernetes, Helm, and multi-cloud Terraform configs

## Install

```bash
# PyPI
pip install remmap-k8s-iac-audit

# Homebrew (macOS / Linux)
brew install remmapai/tap/remmap-k8s-iac-audit

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-k8s-iac-audit
```

## CLI Usage

```bash
# Auto-detect and audit files or entire repositories
remmap-k8s-iac-audit audit ./deploy ./terraform

# Explicit kind selection (auto | k8s | helm | terraform | dockerfile | compose)
remmap-k8s-iac-audit audit values.yaml --kind helm

# JSON or SARIF 2.1.0 output
remmap-k8s-iac-audit audit ./infra --format json
remmap-k8s-iac-audit audit ./infra --format sarif --output audit.sarif

# Control CI gate threshold (error | warning | info | none)
remmap-k8s-iac-audit audit ./infra --fail-on warning

# List all built-in rules
remmap-k8s-iac-audit list-rules
```

## Rules

### Kubernetes & Helm (`K8S001`–`K8S012`)

| Rule | Severity | Description |
| --- | --- | --- |
| `K8S000` | error | Unparsable or rejected configuration file |
| `K8S001` | error | Privileged container (`privileged: true`) |
| `K8S002` | error | Privilege escalation not disabled (`allowPrivilegeEscalation` not `false`) |
| `K8S003` | error | Container running as root (`runAsNonRoot` not `true` or `runAsUser: 0`) |
| `K8S004` | error | Host namespace sharing (`hostNetwork`, `hostPID`, or `hostIPC: true`) |
| `K8S005` | error / warning | Dangerous Linux capabilities added or `capabilities.drop` missing `ALL` |
| `K8S006` | error | Sensitive `hostPath` volume mount (`/`, `/etc`, `/var/run/docker.sock`, `/proc`, `/sys`, etc.) |
| `K8S007` | warning | Mutable container image tag (`:latest` or untagged without `@sha256:` digest) |
| `K8S008` | warning | Writable root filesystem (`readOnlyRootFilesystem` not `true`) |
| `K8S009` | warning | Missing container CPU or memory resource limits |
| `K8S010` | error | Overbroad RBAC role (`*` wildcards) or `cluster-admin` binding |
| `K8S011` | error | Hardcoded plaintext secret in `env` or `automountServiceAccountToken: true` |
| `K8S012` | warning | Unencrypted Ingress (missing `spec.tls`) or exposed `NodePort` Service |

### Terraform / IaC (`IAC001`–`IAC008`)

| Rule | Severity | Description |
| --- | --- | --- |
| `IAC001` | error | Unrestricted ingress (`0.0.0.0/0` / `::/0`) on sensitive or all ports |
| `IAC002` | error | Public cloud storage bucket or container (AWS S3, GCP GCS, Azure Storage) |
| `IAC003` | error | Unencrypted storage, volume, cache, or database |
| `IAC004` | error | Overbroad IAM policy (`Action: "*"`, `Resource: "*"`, or `AdministratorAccess`) |
| `IAC005` | error | Publicly accessible database (AWS RDS, GCP Cloud SQL, Azure SQL/PG/MySQL) |
| `IAC006` | error | Hardcoded secrets or credentials in `.tf` / `.tfvars` |
| `IAC007` | warning | Plaintext HTTP listener without HTTPS redirect or weak TLS (`TLSv1` / `TLSv1.1`) |
| `IAC008` | error | Public Kubernetes control plane open to `0.0.0.0/0` or unpinned remote `git::` Terraform module |

### Dockerfile & Docker Compose (`DCK001`–`DCK010`)

| Rule | Severity | Description |
| --- | --- | --- |
| `DCK001` | error | Container runs as root or missing non-root `USER` |
| `DCK002` | warning | Mutable or unpinned container base image |
| `DCK003` | error | Hardcoded secret or credential in Docker `ENV`/`ARG`/Compose environment |
| `DCK004` | error | Remote script piped to shell or remote URL in `ADD` |
| `DCK005` | warning | Missing `HEALTHCHECK` instruction in Dockerfile |
| `DCK006` | warning | Sensitive administrative or daemon port exposed |
| `DCK007` | error | Privileged Docker Compose service or dangerous Linux capabilities |
| `DCK008` | error | Host namespace sharing in Docker Compose |
| `DCK009` | error | Sensitive host path or Docker socket mount in Docker Compose |
| `DCK010` | warning | Missing read-only root filesystem or `no-new-privileges` in Docker Compose |

## GitHub Action

```yaml
name: Kubernetes and IaC audit

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: remmapai/remmap-k8s-iac-audit@v0.2.0
        with:
          path: ./infra
          fail-on: error
          sarif-file: k8s-iac.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: k8s-iac.sarif
```

## MCP Server

Start the offline read-only stdio MCP server (JSON-RPC 2.0):

```bash
remmap-k8s-iac-audit mcp-server
```

Exposed tools: `audit_config`, `audit_file`, `list_rules`.

## v0.2.0 Additions (Dockerfile, Docker Compose, Inline Ignores & Baselines)

- **10 Docker & Docker Compose rules (DCK001-DCK010):** root user detection, unpinned/:latest images, hardcoded secrets in ENV/ARG/environment, curl|sh and remote ADD, missing HEALTHCHECK, sensitive exposed ports, Compose privileged: true / dangerous capabilities, host namespace sharing, Docker socket / sensitive host mounts, and missing read_only: true / no-new-privileges:true.
- **Inline suppressions:** add `# remmap:ignore DCK005` (or comma-separated rule IDs / all) on the same or preceding line; disable with --no-inline-ignore.
- **Baseline tracking:** snapshot existing findings with --write-baseline .k8s-baseline.json and filter them in CI with --baseline .k8s-baseline.json.

## License

MIT — see [LICENSE](LICENSE). [RemMap](https://remmap.com/tools)

- Maintainer: RemMap (`contact@remmap.com`)
- Tools: https://remmap.com/tools
