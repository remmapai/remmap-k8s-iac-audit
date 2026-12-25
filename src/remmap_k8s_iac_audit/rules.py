"""Rule catalog and finding model for remmap-k8s-iac-audit."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITIES: tuple[str, ...] = ("error", "warning", "info")
SEVERITY_RANK: dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}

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

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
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
