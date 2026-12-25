"""Kubernetes manifest and Helm values.yaml security auditor (K8S001-K8S012)."""

from __future__ import annotations

import re
from typing import Any

from .rules import Finding
from .yaml_parser import LineDict, LineList

WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
    "ReplicationController",
    "PodTemplate",
}

DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "NET_RAW",
    "SETUID",
    "SETGID",
    "FOWNER",
    "SYS_BOOT",
    "MKNOD",
    "BPF",
    "PERFMON",
}

SENSITIVE_HOST_PATHS = (
    "/",
    "/etc",
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/var/run",
    "/proc",
    "/sys",
    "/root",
    "/var/log",
    "/dev",
    "/boot",
    "/lib",
    "/usr",
    "/var/lib/kubelet",
    "/var/lib/etcd",
    "/etc/kubernetes",
)

_SECRET_ENV_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|"
    r"AUTH_KEY|CLIENT_SECRET|DB_PASS|SIGNING_KEY|CREDENTIAL|CREDENTIALS|JWT_SECRET)(?:$|_)",
    re.IGNORECASE,
)

_BENIGN_ENV_SUFFIX_RE = re.compile(
    r"(?:_PATH|_FILE|_DIR|_URL|_URI|_HOST|_PORT|_NAME|_ID|_ARN|_REF|_TTL|_TIMEOUT|_ENABLED|_MODE|_TYPE|_FORMAT)$",
    re.IGNORECASE,
)


def _line_of(obj: Any, key: str | None = None, default: int = 1) -> int:
    if isinstance(obj, LineDict):
        if key is not None:
            return obj.key_line(key, obj.line)
        return obj.line
    if isinstance(obj, LineList):
        return obj.line
    return default


def _is_sensitive_host_path(path_str: str) -> bool:
    norm = "/" + path_str.strip().strip("/")
    if path_str.strip() == "/":
        return True
    for bad in SENSITIVE_HOST_PATHS:
        if bad == "/":
            continue
        if norm == bad or norm.startswith(bad + "/"):
            return True
    return False


def _is_mutable_image(image: str) -> bool:
    img = image.strip()
    if not img:
        return False
    if "@sha256:" in img:
        return False
    last_segment = img.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.rsplit(":", 1)[1].strip().lower()
    return tag == "" or tag == "latest"


def _is_secret_env_name(name: str) -> bool:
    if not name or _BENIGN_ENV_SUFFIX_RE.search(name):
        return False
    return bool(_SECRET_ENV_RE.search(name))


def _audit_container(
    container: dict[str, Any],
    pod_sec: dict[str, Any],
    path: str,
    resource: str,
    findings: list[Finding],
    fallback_line: int,
) -> None:
    cname = str(container.get("name") or "container")
    res_label = f"{resource} (container:{cname})"
    c_line = _line_of(container, "name", fallback_line)
    sec = container.get("securityContext")
    if not isinstance(sec, dict):
        sec = {}
    sec_line = _line_of(container, "securityContext", c_line)

    # K8S001: Privileged container
    if sec.get("privileged") is True:
        findings.append(
            Finding(
                rule_id="K8S001",
                severity="error",
                message=f"Container '{cname}' runs with privileged: true.",
                path=path,
                line=_line_of(sec, "privileged", sec_line),
                resource=res_label,
            )
        )

    # K8S002: allowPrivilegeEscalation not false
    if sec.get("allowPrivilegeEscalation") is not False:
        line = _line_of(sec, "allowPrivilegeEscalation", sec_line) if "allowPrivilegeEscalation" in sec else sec_line
        findings.append(
            Finding(
                rule_id="K8S002",
                severity="error",
                message=f"Container '{cname}' does not set securityContext.allowPrivilegeEscalation: false.",
                path=path,
                line=line,
                resource=res_label,
            )
        )

    # K8S003: Running as root
    c_run_as_user = sec.get("runAsUser")
    p_run_as_user = pod_sec.get("runAsUser")
    c_non_root = sec.get("runAsNonRoot")
    p_non_root = pod_sec.get("runAsNonRoot")
    effective_non_root = c_non_root if c_non_root is not None else p_non_root

    if c_run_as_user == 0:
        findings.append(
            Finding(
                rule_id="K8S003",
                severity="error",
                message=f"Container '{cname}' sets runAsUser: 0 (root).",
                path=path,
                line=_line_of(sec, "runAsUser", sec_line),
                resource=res_label,
            )
        )
    elif p_run_as_user == 0 and (c_run_as_user is None or c_run_as_user == 0):
        findings.append(
            Finding(
                rule_id="K8S003",
                severity="error",
                message=f"Container '{cname}' inherits pod securityContext.runAsUser: 0 (root).",
                path=path,
                line=_line_of(pod_sec, "runAsUser", c_line),
                resource=res_label,
            )
        )
    elif effective_non_root is not True:
        line = _line_of(sec, "runAsNonRoot", sec_line) if "runAsNonRoot" in sec else sec_line
        findings.append(
            Finding(
                rule_id="K8S003",
                severity="error",
                message=f"Container '{cname}' does not enforce runAsNonRoot: true.",
                path=path,
                line=line,
                resource=res_label,
            )
        )

    # K8S005: Dangerous Linux capabilities or missing capabilities.drop: [ALL]
    caps = sec.get("capabilities")
    if isinstance(caps, dict):
        caps_line = _line_of(sec, "capabilities", sec_line)
        added = caps.get("add")
        if isinstance(added, list):
            for idx, cap in enumerate(added):
                cap_u = str(cap).strip().upper()
                if cap_u in DANGEROUS_CAPABILITIES:
                    item_line = added.item_line(idx, caps_line) if isinstance(added, LineList) else _line_of(caps, "add", caps_line)
                    findings.append(
                        Finding(
                            rule_id="K8S005",
                            severity="error",
                            message=f"Container '{cname}' adds dangerous Linux capability '{cap_u}'.",
                            path=path,
                            line=item_line,
                            resource=res_label,
                        )
                    )
        dropped = caps.get("drop")
        dropped_upper = {str(c).strip().upper() for c in dropped} if isinstance(dropped, list) else set()
        if "ALL" not in dropped_upper:
            findings.append(
                Finding(
                    rule_id="K8S005",
                    severity="warning",
                    message=f"Container '{cname}' does not drop ALL Linux capabilities.",
                    path=path,
                    line=_line_of(caps, "drop", caps_line),
                    resource=res_label,
                )
            )
    else:
        findings.append(
            Finding(
                rule_id="K8S005",
                severity="warning",
                message=f"Container '{cname}' does not drop ALL Linux capabilities (capabilities.drop: [ALL]).",
                path=path,
                line=sec_line,
                resource=res_label,
            )
        )

    # K8S007: Mutable image tag
    image = container.get("image")
    if isinstance(image, str) and _is_mutable_image(image):
        findings.append(
            Finding(
                rule_id="K8S007",
                severity="warning",
                message=f"Container '{cname}' uses mutable image reference '{image}'.",
                path=path,
                line=_line_of(container, "image", c_line),
                resource=res_label,
            )
        )

    # K8S008: Writable root filesystem
    if sec.get("readOnlyRootFilesystem") is not True:
        line = _line_of(sec, "readOnlyRootFilesystem", sec_line) if "readOnlyRootFilesystem" in sec else sec_line
        findings.append(
            Finding(
                rule_id="K8S008",
                severity="warning",
                message=f"Container '{cname}' does not set securityContext.readOnlyRootFilesystem: true.",
                path=path,
                line=line,
                resource=res_label,
            )
        )

    # K8S009: Missing CPU or memory resource limits
    resources = container.get("resources")
    limits = resources.get("limits") if isinstance(resources, dict) else None
    has_cpu = isinstance(limits, dict) and limits.get("cpu") not in (None, "")
    has_mem = isinstance(limits, dict) and limits.get("memory") not in (None, "")
    if not (has_cpu and has_mem):
        missing = []
        if not has_cpu:
            missing.append("cpu")
        if not has_mem:
            missing.append("memory")
        res_line = _line_of(container, "resources", c_line) if isinstance(resources, dict) else c_line
        findings.append(
            Finding(
                rule_id="K8S009",
                severity="warning",
                message=f"Container '{cname}' is missing resources.limits for {', '.join(missing)}.",
                path=path,
                line=res_line,
                resource=res_label,
            )
        )

    # K8S011: Hardcoded plaintext secrets in env
    env_list = container.get("env")
    if isinstance(env_list, list):
        for env_item in env_list:
            if not isinstance(env_item, dict):
                continue
            env_name = str(env_item.get("name") or "")
            if not _is_secret_env_name(env_name):
                continue
            if "valueFrom" in env_item and env_item.get("valueFrom"):
                continue
            val = env_item.get("value")
            if isinstance(val, str) and val.strip() and not (val.strip().startswith("$(") and val.strip().endswith(")")):
                e_line = _line_of(env_item, "value", _line_of(env_item, "name", c_line))
                findings.append(
                    Finding(
                        rule_id="K8S011",
                        severity="error",
                        message=f"Container '{cname}' sets secret-like env var '{env_name}' as a plaintext literal value.",
                        path=path,
                        line=e_line,
                        resource=res_label,
                    )
                )


def _audit_pod_spec(
    pod_spec: dict[str, Any],
    path: str,
    resource: str,
    findings: list[Finding],
    fallback_line: int,
) -> None:
    # K8S004: Host namespace sharing
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if pod_spec.get(field) is True:
            findings.append(
                Finding(
                    rule_id="K8S004",
                    severity="error",
                    message=f"Workload enables {field}: true (host namespace sharing).",
                    path=path,
                    line=_line_of(pod_spec, field, fallback_line),
                    resource=resource,
                )
            )

    # K8S006: Sensitive hostPath volume mounts
    volumes = pod_spec.get("volumes")
    if isinstance(volumes, list):
        for vol in volumes:
            if not isinstance(vol, dict):
                continue
            hp = vol.get("hostPath")
            if isinstance(hp, dict) and isinstance(hp.get("path"), str):
                hp_path = hp["path"]
                if _is_sensitive_host_path(hp_path):
                    findings.append(
                        Finding(
                            rule_id="K8S006",
                            severity="error",
                            message=f"Volume '{vol.get('name', 'unnamed')}' mounts sensitive hostPath '{hp_path}'.",
                            path=path,
                            line=_line_of(hp, "path", _line_of(vol, "hostPath", fallback_line)),
                            resource=resource,
                        )
                    )

    # K8S011: automountServiceAccountToken: true
    if pod_spec.get("automountServiceAccountToken") is True:
        findings.append(
            Finding(
                rule_id="K8S011",
                severity="error",
                message="Workload explicitly sets automountServiceAccountToken: true.",
                path=path,
                line=_line_of(pod_spec, "automountServiceAccountToken", fallback_line),
                resource=resource,
            )
        )

    pod_sec = pod_spec.get("securityContext")
    if not isinstance(pod_sec, dict):
        pod_sec = {}

    for group in ("containers", "initContainers", "ephemeralContainers"):
        c_list = pod_spec.get(group)
        if isinstance(c_list, list):
            for idx, c in enumerate(c_list):
                if isinstance(c, dict):
                    c_fb = c_list.item_line(idx, fallback_line) if isinstance(c_list, LineList) else fallback_line
                    _audit_container(c, pod_sec, path, resource, findings, c_fb)


def _audit_rbac(doc: dict[str, Any], kind: str, path: str, resource: str, findings: list[Finding]) -> None:
    doc_line = _line_of(doc, "kind", 1)
    if kind in ("Role", "ClusterRole"):
        rules = doc.get("rules")
        if isinstance(rules, list):
            for idx, rule in enumerate(rules):
                if not isinstance(rule, dict):
                    continue
                r_line = rules.item_line(idx, doc_line) if isinstance(rules, LineList) else doc_line
                for field in ("verbs", "resources", "apiGroups"):
                    vals = rule.get(field)
                    if isinstance(vals, list) and any(str(v).strip() == "*" for v in vals):
                        findings.append(
                            Finding(
                                rule_id="K8S010",
                                severity="error",
                                message=f"{kind} grants wildcard '*' in RBAC rule {field}.",
                                path=path,
                                line=_line_of(rule, field, r_line),
                                resource=resource,
                            )
                        )
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        role_ref = doc.get("roleRef")
        if isinstance(role_ref, dict) and str(role_ref.get("name") or "") == "cluster-admin":
            findings.append(
                Finding(
                    rule_id="K8S010",
                    severity="error",
                    message=f"{kind} binds the privileged 'cluster-admin' role.",
                    path=path,
                    line=_line_of(role_ref, "name", _line_of(doc, "roleRef", doc_line)),
                    resource=resource,
                )
            )


def _audit_k8s_document(doc: dict[str, Any], path: str, findings: list[Finding]) -> None:
    kind = str(doc.get("kind") or "")
    if kind == "List" and isinstance(doc.get("items"), list):
        for item in doc["items"]:
            if isinstance(item, dict):
                _audit_k8s_document(item, path, findings)
        return

    meta = doc.get("metadata")
    name = str(meta.get("name")) if isinstance(meta, dict) and meta.get("name") else "unnamed"
    resource = f"{kind}/{name}" if kind else name
    doc_line = _line_of(doc, "kind", 1)

    if kind in WORKLOAD_KINDS:
        if kind == "PodTemplate":
            tpl = doc.get("template")
            pod_spec = tpl.get("spec") if isinstance(tpl, dict) else None
        else:
            spec = doc.get("spec")
            if not isinstance(spec, dict):
                return
            if kind == "Pod":
                pod_spec = spec
            elif kind == "CronJob":
                jt = spec.get("jobTemplate")
                tpl = jt.get("spec", {}).get("template") if isinstance(jt, dict) and isinstance(jt.get("spec"), dict) else None
                pod_spec = tpl.get("spec") if isinstance(tpl, dict) else None
            else:
                tpl = spec.get("template")
                pod_spec = tpl.get("spec") if isinstance(tpl, dict) else None
        if isinstance(pod_spec, dict):
            _audit_pod_spec(pod_spec, path, resource, findings, _line_of(pod_spec, None, doc_line))

    elif kind == "ServiceAccount":
        if doc.get("automountServiceAccountToken") is True:
            findings.append(
                Finding(
                    rule_id="K8S011",
                    severity="error",
                    message="ServiceAccount explicitly sets automountServiceAccountToken: true.",
                    path=path,
                    line=_line_of(doc, "automountServiceAccountToken", doc_line),
                    resource=resource,
                )
            )

    elif kind in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
        _audit_rbac(doc, kind, path, resource, findings)

    elif kind == "Service":
        spec = doc.get("spec")
        if isinstance(spec, dict) and str(spec.get("type") or "") == "NodePort":
            findings.append(
                Finding(
                    rule_id="K8S012",
                    severity="warning",
                    message="Service exposes workload via type: NodePort.",
                    path=path,
                    line=_line_of(spec, "type", _line_of(doc, "spec", doc_line)),
                    resource=resource,
                )
            )

    elif kind == "Ingress":
        spec = doc.get("spec")
        if isinstance(spec, dict):
            tls = spec.get("tls")
            if not isinstance(tls, list) or len(tls) == 0:
                findings.append(
                    Finding(
                        rule_id="K8S012",
                        severity="warning",
                        message="Ingress does not configure spec.tls for HTTPS encryption.",
                        path=path,
                        line=_line_of(doc, "spec", doc_line),
                        resource=resource,
                    )
                )


def audit_k8s_documents(docs: list[Any], path: str) -> list[Finding]:
    findings: list[Finding] = []
    for doc in docs:
        if isinstance(doc, dict):
            _audit_k8s_document(doc, path, findings)
    return findings


def audit_helm_values(doc: Any, path: str) -> list[Finding]:
    """Audit a Helm values.yaml document using K8S001-K8S012."""
    if not isinstance(doc, dict):
        return []
    findings: list[Finding] = []
    resource = "HelmValues"
    root_line = _line_of(doc, None, 1)

    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if doc.get(field) is True:
            findings.append(
                Finding(
                    rule_id="K8S004",
                    severity="error",
                    message=f"Helm values enable {field}: true.",
                    path=path,
                    line=_line_of(doc, field, root_line),
                    resource=resource,
                )
            )

    volumes = doc.get("volumes")
    if isinstance(volumes, list):
        for vol in volumes:
            if isinstance(vol, dict) and isinstance(vol.get("hostPath"), dict):
                hp = vol["hostPath"]
                hp_path = hp.get("path")
                if isinstance(hp_path, str) and _is_sensitive_host_path(hp_path):
                    findings.append(
                        Finding(
                            rule_id="K8S006",
                            severity="error",
                            message=f"Helm volume mounts sensitive hostPath '{hp_path}'.",
                            path=path,
                            line=_line_of(hp, "path", _line_of(vol, "hostPath", root_line)),
                            resource=resource,
                        )
                    )

    image = doc.get("image")
    if isinstance(image, dict):
        repo = str(image.get("repository") or "")
        tag = image.get("tag")
        digest = str(image.get("digest") or "")
        if "@sha256:" not in repo and not digest.startswith("sha256:"):
            if repo.endswith(":latest") or tag in (None, "", "latest"):
                findings.append(
                    Finding(
                        rule_id="K8S007",
                        severity="warning",
                        message=f"Helm image '{repo}' uses mutable or missing tag '{tag or ''}'.",
                        path=path,
                        line=_line_of(image, "tag", _line_of(doc, "image", root_line)),
                        resource=resource,
                    )
                )
    elif isinstance(image, str) and _is_mutable_image(image):
        findings.append(
            Finding(
                rule_id="K8S007",
                severity="warning",
                message=f"Helm image '{image}' uses a mutable tag.",
                path=path,
                line=_line_of(doc, "image", root_line),
                resource=resource,
            )
        )

    pod_sec = doc.get("podSecurityContext")
    if not isinstance(pod_sec, dict):
        pod_sec = {}
    sec = doc.get("securityContext")
    has_workload_shape = any(k in doc for k in ("image", "securityContext", "podSecurityContext", "resources"))
    if has_workload_shape:
        synthetic_container = LineDict(line=_line_of(doc, "securityContext", root_line))
        synthetic_container["name"] = "chart"
        if isinstance(sec, dict):
            synthetic_container.set_with_line("securityContext", sec, _line_of(doc, "securityContext", root_line))
        if isinstance(doc.get("resources"), dict):
            synthetic_container.set_with_line("resources", doc["resources"], _line_of(doc, "resources", root_line))
        if isinstance(doc.get("env"), list):
            synthetic_container.set_with_line("env", doc["env"], _line_of(doc, "env", root_line))
        _audit_container(synthetic_container, pod_sec, path, resource, findings, root_line)

    sa = doc.get("serviceAccount")
    if isinstance(sa, dict) and sa.get("automountServiceAccountToken") is True:
        findings.append(
            Finding(
                rule_id="K8S011",
                severity="error",
                message="Helm serviceAccount explicitly sets automountServiceAccountToken: true.",
                path=path,
                line=_line_of(sa, "automountServiceAccountToken", _line_of(doc, "serviceAccount", root_line)),
                resource=resource,
            )
        )
    if doc.get("automountServiceAccountToken") is True:
        findings.append(
            Finding(
                rule_id="K8S011",
                severity="error",
                message="Helm values explicitly set automountServiceAccountToken: true.",
                path=path,
                line=_line_of(doc, "automountServiceAccountToken", root_line),
                resource=resource,
            )
        )

    env_val = doc.get("env")
    if isinstance(env_val, dict):
        for k, v in env_val.items():
            if _is_secret_env_name(str(k)) and isinstance(v, str) and v.strip():
                findings.append(
                    Finding(
                        rule_id="K8S011",
                        severity="error",
                        message=f"Helm env sets secret-like key '{k}' as a plaintext literal.",
                        path=path,
                        line=_line_of(env_val, str(k), _line_of(doc, "env", root_line)),
                        resource=resource,
                    )
                )

    svc = doc.get("service")
    if isinstance(svc, dict) and str(svc.get("type") or "") == "NodePort":
        findings.append(
            Finding(
                rule_id="K8S012",
                severity="warning",
                message="Helm service exposes workload via type: NodePort.",
                path=path,
                line=_line_of(svc, "type", _line_of(doc, "service", root_line)),
                resource=resource,
            )
        )

    ing = doc.get("ingress")
    if isinstance(ing, dict) and ing.get("enabled") is True:
        tls = ing.get("tls")
        if not isinstance(tls, list) or len(tls) == 0:
            findings.append(
                Finding(
                    rule_id="K8S012",
                    severity="warning",
                    message="Helm ingress is enabled without TLS configuration (ingress.tls).",
                    path=path,
                    line=_line_of(doc, "ingress", root_line),
                    resource=resource,
                )
            )

    return findings
