"""Offline security auditor for Dockerfiles and Docker Compose files (DCK001-DCK010)."""

from __future__ import annotations

import re
from typing import Any

from .rules import RULES, Finding

SENSITIVE_PORTS = {22, 23, 3389, 2375, 2376}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "NET_RAW"}
SENSITIVE_HOST_PATHS = {
    "/",
    "/etc",
    "/proc",
    "/sys",
    "/root",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/containerd/containerd.sock",
}

SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|_)(password|passwd|secret|api_key|apikey|access_key|private_key|token|auth_token|client_secret)(?:$|_)"
)
SECRET_VALUE_RE = re.compile(
    r"(?:\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9_]{24,}\b|-----BEGIN\s+(?:RSA|EC|OPENSSH|PRIVATE)\s+KEY-----)"
)
PIPE_TO_SHELL_RE = re.compile(r"(?i)\b(curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b")
PLACEHOLDER_VALUES = {"", "changeme", "placeholder", "example", "dummy", "none", "null", "false", "true"}


def _finding(rule_id: str, message: str, path: str, line: int | None = None, resource: str | None = None) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        message=message,
        path=path,
        line=line,
        resource=resource,
        remediation=meta["help"],
    )


def _is_mutable_image(image: str) -> bool:
    img = image.strip().strip('"').strip("'")
    if not img or img.lower() == "scratch" or img.startswith("$"):
        return False
    if "@sha256:" in img:
        return False
    last_slash = img.rfind("/")
    tail = img[last_slash + 1 :]
    if ":" not in tail:
        return True
    tag = tail.rsplit(":", 1)[1].lower()
    return tag in ("latest", "")


def _is_literal_secret(key: str, val: str) -> bool:
    v = val.strip().strip('"').strip("'")
    if SECRET_VALUE_RE.search(v):
        return True
    if not SECRET_KEY_RE.search(key):
        return False
    if not v or v.lower() in PLACEHOLDER_VALUES:
        return False
    if v.startswith(("$", "{{", "<")) and (v.endswith(("}", ">")) or v.startswith("$")):
        return False
    return len(v) >= 6


def audit_dockerfile(text: str, path: str) -> list[Finding]:
    """Audit a Dockerfile and return DCK001-DCK006 findings."""
    findings: list[Finding] = []
    # Join backslash-continued lines while preserving starting 1-based line numbers
    raw_lines = text.splitlines()
    logical_lines: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for idx, raw in enumerate(raw_lines, start=1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx
        if stripped.endswith("\\"):
            buf += stripped[:-1].rstrip() + " "
        else:
            buf += stripped
            logical_lines.append((start_line, buf.strip()))
            buf = ""
    if buf.strip():
        logical_lines.append((start_line, buf.strip()))

    # Track per-stage state so multi-stage builds only require USER & HEALTHCHECK on the final runtime stage
    stage_count = 0
    final_stage_line = 1
    final_stage_has_nonroot_user = False
    final_stage_has_healthcheck = False
    final_stage_is_scratch = False
    stage_aliases: set[str] = set()

    for line_no, stmt in logical_lines:
        parts = stmt.split(None, 1)
        if not parts:
            continue
        instr = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if instr == "FROM":
            stage_count += 1
            final_stage_line = line_no
            final_stage_has_nonroot_user = False
            final_stage_has_healthcheck = False
            tokens = [t for t in rest.split() if not t.startswith("--")]
            img = tokens[0] if tokens else ""
            final_stage_is_scratch = img.lower() == "scratch"
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stage_aliases.add(tokens[2].lower())
            if img.lower() not in stage_aliases and _is_mutable_image(img):
                findings.append(_finding("DCK002", f"Base image '{img}' is unpinned or uses :latest.", path, line_no, f"stage-{stage_count}"))

        elif instr == "USER":
            user_val = rest.split()[0].strip().lower() if rest else ""
            uid_part = user_val.split(":", 1)[0]
            if uid_part in ("root", "0", ""):
                findings.append(_finding("DCK001", f"Dockerfile explicitly switches to root user ('{rest}').", path, line_no, f"stage-{stage_count}"))
                final_stage_has_nonroot_user = False
            else:
                final_stage_has_nonroot_user = True

        elif instr == "HEALTHCHECK":
            if not rest.upper().startswith("NONE"):
                final_stage_has_healthcheck = True

        elif instr in ("ENV", "ARG"):
            # Handle KEY=VAL pairs or legacy 'ENV KEY VAL'
            if "=" in rest:
                for m in re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\'[^\']*\'|\S+)', rest):
                    k, v = m.group(1), m.group(2)
                    if _is_literal_secret(k, v):
                        findings.append(_finding("DCK003", f"Hardcoded secret in {instr} '{k}'.", path, line_no, f"stage-{stage_count}"))
            else:
                kv = rest.split(None, 1)
                if len(kv) == 2 and _is_literal_secret(kv[0], kv[1]):
                    findings.append(_finding("DCK003", f"Hardcoded secret in {instr} '{kv[0]}'.", path, line_no, f"stage-{stage_count}"))

        elif instr == "ADD":
            if re.search(r"(?i)\bhttps?://", rest):
                findings.append(_finding("DCK004", "ADD fetches a remote URL without checksum verification; use verified downloads instead.", path, line_no, f"stage-{stage_count}"))

        elif instr == "RUN":
            if PIPE_TO_SHELL_RE.search(rest):
                findings.append(_finding("DCK004", "RUN pipes remote curl/wget output directly into a shell.", path, line_no, f"stage-{stage_count}"))

        elif instr == "EXPOSE":
            for tok in rest.split():
                port_s = tok.split("/", 1)[0]
                if port_s.isdigit() and int(port_s) in SENSITIVE_PORTS:
                    findings.append(_finding("DCK006", f"Dockerfile exposes sensitive administrative port {port_s}.", path, line_no, f"stage-{stage_count}"))

    if stage_count > 0:
        if not final_stage_has_nonroot_user:
            findings.append(_finding("DCK001", "Final Dockerfile stage has no non-root USER instruction (defaults to root).", path, final_stage_line, f"stage-{stage_count}"))
        if not final_stage_has_healthcheck and not final_stage_is_scratch:
            findings.append(_finding("DCK005", "Final Dockerfile stage is missing a HEALTHCHECK instruction.", path, final_stage_line, f"stage-{stage_count}"))

    return findings


def _get_line(node: Any, fallback: int = 1) -> int:
    return getattr(node, "_line", fallback)


def audit_docker_compose(doc: Any, path: str) -> list[Finding]:
    """Audit a parsed Docker Compose YAML document and return DCK001-DCK010 findings."""
    findings: list[Finding] = []
    if not isinstance(doc, dict):
        return findings
    services = doc.get("services")
    if not isinstance(services, dict):
        return findings

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        res = f"service/{svc_name}"
        svc_line = _get_line(svc, 1)

        # DCK002: Mutable image tag
        img = svc.get("image")
        if isinstance(img, str) and _is_mutable_image(img):
            findings.append(_finding("DCK002", f"Service '{svc_name}' uses unpinned or :latest image '{img}'.", path, svc_line, res))

        # DCK001: Running as root
        user_val = svc.get("user")
        if user_val is not None:
            u_str = str(user_val).strip().lower().split(":", 1)[0]
            if u_str in ("root", "0", ""):
                findings.append(_finding("DCK001", f"Service '{svc_name}' runs explicitly as root ('{user_val}').", path, svc_line, res))

        # DCK007: Privileged & capabilities
        if svc.get("privileged") is True:
            findings.append(_finding("DCK007", f"Service '{svc_name}' has privileged: true.", path, svc_line, res))
        cap_add = svc.get("cap_add")
        if isinstance(cap_add, list):
            for c in cap_add:
                cu = str(c).strip().upper().removeprefix("CAP_")
                if cu in DANGEROUS_CAPS:
                    findings.append(_finding("DCK007", f"Service '{svc_name}' adds dangerous Linux capability '{c}'.", path, svc_line, res))

        # DCK008: Host namespaces
        for ns_key in ("network_mode", "pid", "ipc", "userns_mode"):
            if str(svc.get(ns_key, "")).strip().lower() == "host":
                findings.append(_finding("DCK008", f"Service '{svc_name}' enables host namespace sharing via {ns_key}: host.", path, svc_line, res))

        # DCK009: Sensitive host mounts / Docker socket
        volumes = svc.get("volumes")
        if isinstance(volumes, list):
            for v in volumes:
                host_src = ""
                if isinstance(v, str):
                    host_src = v.split(":", 1)[0].strip()
                elif isinstance(v, dict):
                    host_src = str(v.get("source", "")).strip()
                if host_src in SENSITIVE_HOST_PATHS or "docker.sock" in host_src:
                    findings.append(_finding("DCK009", f"Service '{svc_name}' mounts sensitive host path '{host_src}'.", path, svc_line, res))

        # DCK006: Sensitive ports
        ports = svc.get("ports")
        if isinstance(ports, list):
            for p_entry in ports:
                p_str = str(p_entry)
                nums = [int(n) for n in re.findall(r"\b\d{2,5}\b", p_str)]
                for n in nums:
                    if n in SENSITIVE_PORTS:
                        findings.append(_finding("DCK006", f"Service '{svc_name}' exposes sensitive port {n} ({p_str}).", path, svc_line, res))
                        break

        # DCK003: Hardcoded secrets in environment
        env = svc.get("environment")
        if isinstance(env, dict):
            for k, v in env.items():
                if v is not None and _is_literal_secret(str(k), str(v)):
                    findings.append(_finding("DCK003", f"Service '{svc_name}' has hardcoded secret in environment '{k}'.", path, svc_line, res))
        elif isinstance(env, list):
            for item in env:
                if isinstance(item, str) and "=" in item:
                    k, v = item.split("=", 1)
                    if _is_literal_secret(k.strip(), v.strip()):
                        findings.append(_finding("DCK003", f"Service '{svc_name}' has hardcoded secret in environment '{k.strip()}'.", path, svc_line, res))

        # DCK010: read_only & no-new-privileges
        if svc.get("read_only") is not True:
            findings.append(_finding("DCK010", f"Service '{svc_name}' does not set read_only: true.", path, svc_line, res))
        sec_opt = svc.get("security_opt")
        has_nnp = isinstance(sec_opt, list) and any("no-new-privileges" in str(o).lower() and "false" not in str(o).lower() for o in sec_opt)
        if not has_nnp:
            findings.append(_finding("DCK010", f"Service '{svc_name}' is missing security_opt: ['no-new-privileges:true'].", path, svc_line, res))

    return findings
