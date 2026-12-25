"""Rule catalog, finding model, inline suppression, and baseline helpers for remmap-k8s-iac-audit."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SEVERITIES: tuple[str, ...] = ("error", "warning", "info")
SEVERITY_RANK: dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}

INLINE_IGNORE_RE = re.compile(r"#\s*remmap:ignore\s+([A-Za-z0-9_,\s-]+)", re.IGNORECASE)

RULES: dict[str, dict[str, str]] = {
    "K8S000": {
        "title": "Unparsable or rejected configuration file",
        "severity": "error",
        "category": "parser",
        "help": "Fix syntax errors or invalid formatting so the configuration can be audited.",
    },
    "K8S001": {
        "title": "Privileged container",
        "severity": "error",
        "category": "kubernetes",
        "help": "Set securityContext.privileged to false (or omit it) to prevent full host access.",
    },
    "K8S002": {
        "title": "Privilege escalation not disabled",
        "severity": "error",
        "category": "kubernetes",
        "help": "Set securityContext.allowPrivilegeEscalation: false on every container.",
    },
    "K8S003": {
        "title": "Container running as root",
        "severity": "error",
        "category": "kubernetes",
        "help": "Set securityContext.runAsNonRoot: true and a non-zero runAsUser (e.g., 10001).",
    },
    "K8S004": {
        "title": "Host namespace sharing enabled",
        "severity": "error",
        "category": "kubernetes",
        "help": "Disable hostNetwork, hostPID, and hostIPC on pods unless strictly required for node agents.",
    },
    "K8S005": {
        "title": "Dangerous Linux capabilities or missing ALL drop",
        "severity": "error",
        "category": "kubernetes",
        "help": "Drop ALL capabilities (capabilities.drop: [ALL]) and avoid adding dangerous Linux capabilities.",
    },
    "K8S006": {
        "title": "Sensitive hostPath volume mount",
        "severity": "error",
        "category": "kubernetes",
        "help": "Avoid mounting sensitive host paths (such as /, /etc, /proc, /sys, or container runtime sockets); use emptyDir, ConfigMap, Secret, or PVC instead.",
    },
    "K8S007": {
        "title": "Mutable container image tag",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Pin container images to an explicit immutable version tag or @sha256: digest instead of :latest or untagged references.",
    },
    "K8S008": {
        "title": "Writable root filesystem",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Set securityContext.readOnlyRootFilesystem: true and mount writable emptyDir volumes only where needed.",
    },
    "K8S009": {
        "title": "Missing container CPU or memory limits",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Define explicit resources.limits.cpu and resources.limits.memory on every container.",
    },
    "K8S010": {
        "title": "Overbroad RBAC role or cluster-admin binding",
        "severity": "error",
        "category": "kubernetes",
        "help": "Replace wildcard (*) verbs, resources, or apiGroups with least-privilege rules and avoid binding cluster-admin.",
    },
    "K8S011": {
        "title": "Plaintext secret in env or automounted service account token",
        "severity": "error",
        "category": "kubernetes",
        "help": "Reference secrets via valueFrom.secretKeyRef instead of literal env values, and set automountServiceAccountToken: false when API access is not needed.",
    },
    "K8S012": {
        "title": "Unencrypted Ingress or exposed NodePort Service",
        "severity": "warning",
        "category": "kubernetes",
        "help": "Configure spec.tls on Ingress resources and prefer ClusterIP services behind a TLS-terminating Ingress or load balancer instead of NodePort.",
    },
    "IAC001": {
        "title": "Unrestricted ingress on sensitive or all ports",
        "severity": "error",
        "category": "terraform",
        "help": "Restrict ingress CIDR ranges to trusted networks instead of 0.0.0.0/0 or ::/0 on administrative, database, or all ports.",
    },
    "IAC002": {
        "title": "Public cloud storage bucket or container",
        "severity": "error",
        "category": "terraform",
        "help": "Enforce private bucket ACLs, enable all public-access blocks, and remove allUsers/allAuthenticatedUsers or public container access.",
    },
    "IAC003": {
        "title": "Unencrypted storage, volume, or database",
        "severity": "error",
        "category": "terraform",
        "help": "Enable encryption at rest and HTTPS/TLS in transit on storage buckets, volumes, caches, and databases.",
    },
    "IAC004": {
        "title": "Overbroad IAM policy",
        "severity": "error",
        "category": "terraform",
        "help": "Scope IAM policy statements to specific actions and resource ARNs instead of wildcard (*) permissions or AdministratorAccess.",
    },
    "IAC005": {
        "title": "Publicly accessible database",
        "severity": "error",
        "category": "terraform",
        "help": "Disable public accessibility / public IP assignment on databases and place them in private subnets.",
    },
    "IAC006": {
        "title": "Hardcoded secret or credential in IaC",
        "severity": "error",
        "category": "terraform",
        "help": "Remove literal credentials from .tf/.tfvars files; inject secrets via variables, environment, or a secrets manager.",
    },
    "IAC007": {
        "title": "Plaintext HTTP listener without redirect or weak TLS",
        "severity": "warning",
        "category": "terraform",
        "help": "Redirect HTTP listeners to HTTPS and enforce TLS 1.2 or TLS 1.3 minimum protocol versions.",
    },
    "IAC008": {
        "title": "Public Kubernetes control plane or unpinned remote module",
        "severity": "error",
        "category": "terraform",
        "help": "Restrict Kubernetes API server public_access_cidrs (or disable public endpoint access) and pin remote git:: Terraform modules with ?ref=<tag-or-sha>.",
    },
    "DCK001": {
        "title": "Container runs as root or missing non-root USER",
        "severity": "error",
        "category": "docker",
        "help": "Switch to a non-root USER (e.g. USER 10001:10001) in the final Dockerfile stage or Compose service.",
    },
    "DCK002": {
        "title": "Mutable or unpinned container base image",
        "severity": "warning",
        "category": "docker",
        "help": "Pin container images to an explicit immutable tag or @sha256: digest instead of :latest or untagged references.",
    },
    "DCK003": {
        "title": "Hardcoded secret or credential in Docker ENV/ARG/Compose environment",
        "severity": "error",
        "category": "docker",
        "help": "Inject runtime secrets via BuildKit --mount=type=secret or orchestrator secret stores instead of literal ENV/ARG/environment values.",
    },
    "DCK004": {
        "title": "Remote script piped to shell or remote URL in ADD",
        "severity": "error",
        "category": "docker",
        "help": "Avoid curl/wget piped directly into sh/bash and replace remote ADD URLs with verified checksummed downloads.",
    },
    "DCK005": {
        "title": "Missing HEALTHCHECK instruction in Dockerfile",
        "severity": "warning",
        "category": "docker",
        "help": "Define a HEALTHCHECK instruction in the final runtime stage so orchestrators can detect unhealthy containers.",
    },
    "DCK006": {
        "title": "Sensitive administrative or daemon port exposed",
        "severity": "warning",
        "category": "docker",
        "help": "Avoid exposing SSH (22), Telnet (23), RDP (3389), or Docker daemon ports (2375/2376) from application containers.",
    },
    "DCK007": {
        "title": "Privileged Docker Compose service or dangerous Linux capabilities",
        "severity": "error",
        "category": "docker",
        "help": "Remove privileged: true and drop ALL Linux capabilities (cap_drop: [ALL]), avoiding SYS_ADMIN, NET_ADMIN, SYS_PTRACE, and SYS_MODULE.",
    },
    "DCK008": {
        "title": "Host namespace sharing in Docker Compose",
        "severity": "error",
        "category": "docker",
        "help": "Avoid network_mode: host, pid: host, ipc: host, and userns_mode: host to maintain container isolation.",
    },
    "DCK009": {
        "title": "Sensitive host path or Docker socket mount in Docker Compose",
        "severity": "error",
        "category": "docker",
        "help": "Never mount /var/run/docker.sock, /, /etc, /proc, /sys, or /root into application containers.",
    },
    "DCK010": {
        "title": "Missing read_only root filesystem or no-new-privileges in Docker Compose",
        "severity": "warning",
        "category": "docker",
        "help": "Set read_only: true and security_opt: ['no-new-privileges:true'] on Docker Compose services.",
    },
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    path: str
    line: int | None = None
    resource: str | None = None
    remediation: str | None = None

    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.path}|{self.resource or ''}|{self.message}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "fingerprint": self.fingerprint(),
        }
        if self.line is not None:
            d["line"] = self.line
        if self.resource:
            d["resource"] = self.resource
        rem = self.remediation or RULES.get(self.rule_id, {}).get("help")
        if rem:
            d["remediation"] = rem
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            f.path,
            f.line if f.line is not None else 0,
            SEVERITY_RANK.get(f.severity, 99),
            f.rule_id,
            f.message,
        ),
    )


def exceeds_threshold(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    limit = SEVERITY_RANK.get(fail_on, 0)
    return any(SEVERITY_RANK.get(f.severity, 99) <= limit for f in findings)


def parse_inline_ignores(text: str) -> dict[int, set[str]]:
    """Map 1-based line numbers to sets of ignored rule IDs (or {'ALL'}) from '# remmap:ignore ...' comments."""
    ignored: dict[int, set[str]] = {}
    for idx, line in enumerate(text.splitlines(), start=1):
        m = INLINE_IGNORE_RE.search(line)
        if not m:
            continue
        tokens = [t.strip().upper() for t in re.split(r"[,\s]+", m.group(1)) if t.strip()]
        if not tokens:
            continue
        s = set(tokens)
        # Apply to both the comment line itself and the immediately following line
        ignored.setdefault(idx, set()).update(s)
        ignored.setdefault(idx + 1, set()).update(s)
    return ignored


def filter_inline_ignores(findings: list[Finding], text: str) -> tuple[list[Finding], int]:
    """Filter findings suppressed by inline '# remmap:ignore' directives; returns (kept, suppressed_count)."""
    ignores = parse_inline_ignores(text)
    if not ignores:
        return findings, 0
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        line_no = f.line or 1
        rules_here = ignores.get(line_no, set())
        if "ALL" in rules_here or f.rule_id.upper() in rules_here:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def load_baseline(path: str | Path) -> set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(x) for x in data["fingerprints"]}
    if isinstance(data, list):
        return {str(x) for x in data}
    raise ValueError("Baseline JSON must contain a 'fingerprints' list or be a list of fingerprint strings.")


def write_baseline(path: str | Path, findings: list[Finding]) -> None:
    payload = {
        "schema": "remmap-k8s-iac-audit-baseline/1",
        "fingerprints": sorted({f.fingerprint() for f in findings}),
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
