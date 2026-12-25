"""Core audit engine: file discovery, kind detection, inline suppression, baseline, and orchestration."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .docker_auditor import audit_docker_compose, audit_dockerfile
from .hcl_parser import HclParseError, parse_hcl
from .iac_auditor import audit_hcl_file
from .k8s_auditor import audit_helm_values, audit_k8s_documents
from .report import build_report
from .rules import Finding, filter_inline_ignores, load_baseline, sort_findings
from .yaml_parser import ParseError, parse_json_with_lines, parse_yaml_documents

SUPPORTED_EXTENSIONS = {".yaml", ".yml", ".json", ".tf", ".tfvars", ".dockerfile"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".terraform", "dist", "build"}
HELM_HINT_KEYS = {"image", "securityContext", "podSecurityContext", "serviceAccount", "ingress", "service", "resources", "replicaCount"}


def _is_dockerfile_name(filename: str) -> bool:
    base = Path(filename).name.lower()
    return base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile")


def _is_k8s_doc(doc: Any) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("apiVersion"), str) and isinstance(doc.get("kind"), str)


def _is_compose_doc(doc: Any, filename: str) -> bool:
    if not isinstance(doc, dict):
        return False
    if isinstance(doc.get("services"), dict) and len(doc["services"]) > 0:
        return True
    base = Path(filename).name.lower()
    return ("compose" in base) and isinstance(doc.get("services"), dict)


def _is_helm_values(doc: Any, filename: str) -> bool:
    if not isinstance(doc, dict):
        return False
    base = Path(filename).name.lower()
    if base.startswith("values") and base.endswith((".yaml", ".yml")):
        return True
    if any(k in doc for k in HELM_HINT_KEYS):
        return True
    return False


def audit_text(
    text: str,
    *,
    path: str = "<stdin>",
    kind: str = "auto",
    allow_inline_ignore: bool = True,
) -> tuple[str, list[Finding]]:
    """Audit raw configuration text and return (detected_kind, findings)."""
    detected, findings, _ = _audit_text_with_stats(text, path=path, kind=kind, allow_inline_ignore=allow_inline_ignore)
    return detected, findings


def _audit_text_with_stats(
    text: str,
    *,
    path: str = "<stdin>",
    kind: str = "auto",
    allow_inline_ignore: bool = True,
) -> tuple[str, list[Finding], int]:
    ext = Path(path).suffix.lower()
    effective_kind = kind

    if effective_kind == "auto":
        if ext in (".tf", ".tfvars"):
            effective_kind = "terraform"
        elif _is_dockerfile_name(path):
            effective_kind = "dockerfile"

    def _finalize(k: str, flist: list[Finding]) -> tuple[str, list[Finding], int]:
        if allow_inline_ignore:
            kept, sup = filter_inline_ignores(flist, text)
            return k, kept, sup
        return k, flist, 0

    if effective_kind == "dockerfile":
        return _finalize("dockerfile", audit_dockerfile(text, path))

    if effective_kind == "terraform":
        try:
            hcl = parse_hcl(text)
        except HclParseError as exc:
            return "terraform", [
                Finding(
                    rule_id="K8S000",
                    severity="error",
                    message=f"Failed to parse Terraform/HCL: {exc}",
                    path=path,
                    line=exc.line or 1,
                )
            ], 0
        return _finalize("terraform", audit_hcl_file(hcl, path))

    # YAML or JSON path
    try:
        if ext == ".json" or text.lstrip().startswith("{"):
            parsed = parse_json_with_lines(text)
            docs = [parsed] if parsed is not None else []
        else:
            docs = parse_yaml_documents(text)
    except ParseError as exc:
        return (effective_kind if effective_kind != "auto" else "unknown"), [
            Finding(
                rule_id="K8S000",
                severity="error",
                message=f"Failed to parse configuration: {exc}",
                path=path,
                line=exc.line or 1,
            )
        ], 0

    if effective_kind == "k8s":
        return _finalize("k8s", audit_k8s_documents(docs, path))
    if effective_kind == "compose":
        findings: list[Finding] = []
        for doc in docs:
            findings.extend(audit_docker_compose(doc, path))
        return _finalize("compose", findings)
    if effective_kind == "helm":
        findings = []
        for doc in docs:
            findings.extend(audit_helm_values(doc, path))
        return _finalize("helm", findings)

    # Auto-detect between k8s, compose, helm, dockerfile, terraform
    if any(_is_k8s_doc(d) for d in docs):
        return _finalize("k8s", audit_k8s_documents(docs, path))
    if any(_is_compose_doc(d, path) for d in docs):
        findings = []
        for doc in docs:
            findings.extend(audit_docker_compose(doc, path))
        return _finalize("compose", findings)
    if any(_is_helm_values(d, path) for d in docs):
        findings = []
        for doc in docs:
            findings.extend(audit_helm_values(doc, path))
        return _finalize("helm", findings)
    # Fallback: Dockerfile syntax passed via stdin without filename
    if any(line.lstrip().upper().startswith("FROM ") for line in text.splitlines()[:25]):
        return _finalize("dockerfile", audit_dockerfile(text, path))
    # Fallback: HCL syntax passed via stdin without extension
    if any(tok in text for tok in ('resource "', 'module "', 'variable "', 'data "')):
        try:
            hcl = parse_hcl(text)
            return _finalize("terraform", audit_hcl_file(hcl, path))
        except HclParseError:
            pass
    return "unknown", [], 0


def discover_files(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            found.append(p)
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for fname in sorted(files):
                    fp = Path(root) / fname
                    if fp.suffix.lower() in SUPPORTED_EXTENSIONS or _is_dockerfile_name(fname):
                        found.append(fp)
    return found


def audit_paths(
    paths: list[str],
    *,
    kind: str = "auto",
    allow_inline_ignore: bool = True,
    baseline_path: str | None = None,
) -> dict[str, Any]:
    files = discover_files(paths)
    file_entries: list[dict[str, Any]] = []
    all_findings: list[Finding] = []
    suppressed_total = 0

    for fp in files:
        path_str = str(fp)
        try:
            text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            f = Finding(
                rule_id="K8S000",
                severity="error",
                message=f"Could not read file as UTF-8: {exc}",
                path=path_str,
                line=1,
            )
            all_findings.append(f)
            file_entries.append({"path": path_str, "kind": "unknown", "findings": 1})
            continue

        detected, f_list, inline_sup = _audit_text_with_stats(
            text,
            path=path_str,
            kind=kind,
            allow_inline_ignore=allow_inline_ignore,
        )
        suppressed_total += inline_sup
        all_findings.extend(f_list)
        file_entries.append({"path": path_str, "kind": detected, "findings": len(f_list)})

    if baseline_path:
        baseline_fps = load_baseline(baseline_path)
        kept: list[Finding] = []
        for f in all_findings:
            if f.fingerprint() in baseline_fps:
                suppressed_total += 1
            else:
                kept.append(f)
        all_findings = kept

    return build_report(file_entries, sort_findings(all_findings), offline=True, suppressed=suppressed_total)
