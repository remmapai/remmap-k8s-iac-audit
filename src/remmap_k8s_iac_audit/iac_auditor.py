"""Terraform / HCL IaC security auditor (IAC001-IAC008) across AWS, GCP, Azure, and Cloudflare."""

from __future__ import annotations

import re
from typing import Any

from .hcl_parser import (
    HclAttr,
    HclBlock,
    HclFile,
    HclString,
    extract_json_policy,
    is_literal_string,
    unwrap_value,
)
from .rules import Finding

SENSITIVE_PORTS = {22, 3389, 5432, 3306, 6379, 27017, 2375, 2376, 6443, 9200, 1433, 5900}
OPEN_CIDRS = {"0.0.0.0/0", "::/0", "*", "internet"}

PUBLIC_S3_ACLS = {"public-read", "public-read-write", "authenticated-read", "website"}
PUBLIC_GCP_MEMBERS = {"allusers", "allauthenticatedusers"}

UNENCRYPTED_FALSE_ATTRS = {
    "encrypted",
    "storage_encrypted",
    "enable_https_traffic_only",
    "https_traffic_only_enabled",
    "ssl_enforcement_enabled",
    "at_rest_encryption_enabled",
    "transit_encryption_enabled",
    "require_tls",
}

WEAK_TLS_ATTRS = {
    "ssl_policy",
    "minimum_tls_version",
    "min_tls_version",
    "tls_policy",
    "security_policy",
    "min_protocol_version",
    "tls_version",
}

_WEAK_TLS_RE = re.compile(
    r"(?:^|[^0-9])(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?|TLS[_-]?1[_.-]?[01]|"
    r"ELBSecurityPolicy-2016-08|ELBSecurityPolicy-TLS-1-[01])(?:$|[^0-9])",
    re.IGNORECASE,
)

_SECRET_ATTR_RE = re.compile(
    r"(?:^|_)(?:password|passwd|secret_key|access_key|api_key|apikey|api_token|"
    r"auth_token|private_key|client_secret|db_password|master_password|"
    r"admin_password|signing_key|secret|token)(?:$|_)",
    re.IGNORECASE,
)

_BENIGN_SECRET_ATTR_RE = re.compile(
    r"(?:_arn|_id|_name|_path|_file|_url|_uri|_length|_policy|_ttl|_days|"
    r"_rotation|_version|_enabled|_required|_type|_mode|_ref|_count)$|^public_key$|"
    r"^kms_key_id$|^key_name$|^manage_master_user_password$",
    re.IGNORECASE,
)

_INTERP_ONLY_RE = re.compile(r"^\s*\$\{[^}]+\}\s*$")


def _as_str_list(val: Any) -> list[str]:
    u = unwrap_value(val)
    if isinstance(u, list):
        return [str(x) for x in u if x is not None]
    if isinstance(u, str):
        return [u]
    return []


def _has_open_cidr(val: Any) -> str | None:
    for item in _as_str_list(val):
        if item.strip().lower() in OPEN_CIDRS:
            return item.strip()
    return None


def _port_range_is_risky(from_port: Any, to_port: Any, protocol: Any = None) -> bool:
    proto = str(unwrap_value(protocol) or "").strip().lower()
    if proto in ("-1", "all", "*"):
        return True
    try:
        fp = int(unwrap_value(from_port))
        tp = int(unwrap_value(to_port))
    except (TypeError, ValueError):
        return False
    if fp == -1 or tp == -1:
        return True
    if fp == 0 and tp in (0, 65535):
        return True
    lo, hi = min(fp, tp), max(fp, tp)
    return any(lo <= p <= hi for p in SENSITIVE_PORTS)


def _port_spec_is_risky(port_spec: str) -> bool:
    s = port_spec.strip()
    if s in ("*", "-1", "0-65535"):
        return True
    if "-" in s:
        parts = s.split("-", 1)
        return _port_range_is_risky(parts[0], parts[1])
    try:
        return int(s) in SENSITIVE_PORTS
    except ValueError:
        return False


def _is_secret_attr_name(name: str) -> bool:
    if not name or _BENIGN_SECRET_ATTR_RE.search(name):
        return False
    return bool(_SECRET_ATTR_RE.search(name))


def _is_hardcoded_secret_value(val: Any) -> bool:
    if not is_literal_string(val):
        return False
    assert isinstance(val, HclString)
    s = val.value.strip()
    if not s:
        return False
    if _INTERP_ONLY_RE.match(s):
        return False
    return True


def _check_iac001(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if res_type == "aws_security_group":
        for ing in block.get_blocks("ingress"):
            cidr_attr = ing.get_attr("cidr_blocks") or ing.get_attr("ipv6_cidr_blocks")
            open_cidr = _has_open_cidr(cidr_attr.value) if cidr_attr else None
            if not open_cidr and ing.get_attr("ipv6_cidr_blocks"):
                cidr_attr = ing.get_attr("ipv6_cidr_blocks")
                open_cidr = _has_open_cidr(cidr_attr.value) if cidr_attr else None
            if not open_cidr:
                continue
            fp = ing.get_attr("from_port").value if ing.get_attr("from_port") else None
            tp = ing.get_attr("to_port").value if ing.get_attr("to_port") else None
            proto = ing.get_attr("protocol").value if ing.get_attr("protocol") else None
            if _port_range_is_risky(fp, tp, proto):
                findings.append(
                    Finding(
                        rule_id="IAC001",
                        severity="error",
                        message=f"Security group ingress allows unrestricted '{open_cidr}' on sensitive/all ports ({fp}-{tp}, protocol={unwrap_value(proto)}).",
                        path=path,
                        line=cidr_attr.line if cidr_attr else ing.line,
                        resource=res,
                    )
                )

    elif res_type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        if res_type == "aws_security_group_rule":
            t_attr = block.get_attr("type")
            if t_attr and str(unwrap_value(t_attr.value)).lower() != "ingress":
                return
        cidr_attr = block.get_attr("cidr_blocks") or block.get_attr("cidr_ipv4") or block.get_attr("ipv6_cidr_blocks") or block.get_attr("cidr_ipv6")
        open_cidr = _has_open_cidr(cidr_attr.value) if cidr_attr else None
        if open_cidr:
            fp = block.get_attr("from_port").value if block.get_attr("from_port") else None
            tp = block.get_attr("to_port").value if block.get_attr("to_port") else None
            proto = (block.get_attr("protocol") or block.get_attr("ip_protocol"))
            proto_v = proto.value if proto else None
            if _port_range_is_risky(fp, tp, proto_v):
                findings.append(
                    Finding(
                        rule_id="IAC001",
                        severity="error",
                        message=f"Security group ingress rule allows unrestricted '{open_cidr}' on sensitive/all ports ({fp}-{tp}).",
                        path=path,
                        line=cidr_attr.line if cidr_attr else block.line,
                        resource=res,
                    )
                )

    elif res_type == "google_compute_firewall":
        dir_attr = block.get_attr("direction")
        if dir_attr and str(unwrap_value(dir_attr.value)).upper() == "EGRESS":
            return
        src_attr = block.get_attr("source_ranges")
        open_cidr = _has_open_cidr(src_attr.value) if src_attr else None
        if not open_cidr:
            return
        for allow in block.get_blocks("allow"):
            ports_attr = allow.get_attr("ports")
            if ports_attr is None:
                findings.append(
                    Finding(
                        rule_id="IAC001",
                        severity="error",
                        message=f"GCP firewall allows unrestricted '{open_cidr}' on all ports.",
                        path=path,
                        line=src_attr.line if src_attr else allow.line,
                        resource=res,
                    )
                )
            else:
                for p in _as_str_list(ports_attr.value):
                    if _port_spec_is_risky(p):
                        findings.append(
                            Finding(
                                rule_id="IAC001",
                                severity="error",
                                message=f"GCP firewall allows unrestricted '{open_cidr}' on sensitive port '{p}'.",
                                path=path,
                                line=ports_attr.line,
                                resource=res,
                            )
                        )
                        break

    elif res_type in ("azurerm_network_security_group", "azurerm_network_security_rule"):
        rule_blocks = block.get_blocks("security_rule") if res_type == "azurerm_network_security_group" else [block]
        for rb in rule_blocks:
            direction = str(unwrap_value(rb.get_attr("direction").value) if rb.get_attr("direction") else "").lower()
            access = str(unwrap_value(rb.get_attr("access").value) if rb.get_attr("access") else "").lower()
            if direction != "inbound" or access != "allow":
                continue
            src_attr = rb.get_attr("source_address_prefix") or rb.get_attr("source_address_prefixes")
            open_cidr = _has_open_cidr(src_attr.value) if src_attr else None
            if not open_cidr:
                continue
            port_attr = rb.get_attr("destination_port_range") or rb.get_attr("destination_port_ranges")
            if port_attr:
                for p in _as_str_list(port_attr.value):
                    if _port_spec_is_risky(p):
                        findings.append(
                            Finding(
                                rule_id="IAC001",
                                severity="error",
                                message=f"Azure NSG rule allows unrestricted '{open_cidr}' on sensitive/all port '{p}'.",
                                path=path,
                                line=port_attr.line,
                                resource=res,
                            )
                        )
                        break


def _check_iac002(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if res_type in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl_attr = block.get_attr("acl")
        if acl_attr and str(unwrap_value(acl_attr.value)).lower() in PUBLIC_S3_ACLS:
            findings.append(
                Finding(
                    rule_id="IAC002",
                    severity="error",
                    message=f"S3 bucket configures public ACL '{unwrap_value(acl_attr.value)}'.",
                    path=path,
                    line=acl_attr.line,
                    resource=res,
                )
            )
    elif res_type == "aws_s3_bucket_public_access_block":
        for field in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            attr = block.get_attr(field)
            if attr and attr.value is False:
                findings.append(
                    Finding(
                        rule_id="IAC002",
                        severity="error",
                        message=f"S3 public access block disables '{field} = false'.",
                        path=path,
                        line=attr.line,
                        resource=res,
                    )
                )
    elif res_type in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding"):
        m_attr = block.get_attr("member") or block.get_attr("members")
        if m_attr:
            for m in _as_str_list(m_attr.value):
                if m.strip().lower() in PUBLIC_GCP_MEMBERS:
                    findings.append(
                        Finding(
                            rule_id="IAC002",
                            severity="error",
                            message=f"GCS bucket IAM grants public access to '{m}'.",
                            path=path,
                            line=m_attr.line,
                            resource=res,
                        )
                    )
    elif res_type == "azurerm_storage_container":
        acc = block.get_attr("container_access_type")
        if acc and str(unwrap_value(acc.value)).lower() in ("blob", "container"):
            findings.append(
                Finding(
                    rule_id="IAC002",
                    severity="error",
                    message=f"Azure storage container sets public container_access_type = '{unwrap_value(acc.value)}'.",
                    path=path,
                    line=acc.line,
                    resource=res,
                )
            )
    elif res_type == "azurerm_storage_account":
        for field in ("allow_nested_items_to_be_public", "allow_blob_public_access"):
            attr = block.get_attr(field)
            if attr and attr.value is True:
                findings.append(
                    Finding(
                        rule_id="IAC002",
                        severity="error",
                        message=f"Azure storage account enables public access ({field} = true).",
                        path=path,
                        line=attr.line,
                        resource=res,
                    )
                )


def _check_iac003(block: HclBlock, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    for name, attr in block.attributes.items():
        if name in UNENCRYPTED_FALSE_ATTRS and attr.value is False:
            findings.append(
                Finding(
                    rule_id="IAC003",
                    severity="error",
                    message=f"Resource disables encryption/HTTPS ({name} = false).",
                    path=path,
                    line=attr.line,
                    resource=res,
                )
            )
    for sub in block.blocks:
        if sub.block_type in ("encrypt_at_rest", "node_to_node_encryption"):
            en = sub.get_attr("enabled")
            if en and en.value is False:
                findings.append(
                    Finding(
                        rule_id="IAC003",
                        severity="error",
                        message=f"Resource disables {sub.block_type} (enabled = false).",
                        path=path,
                        line=en.line,
                        resource=res,
                    )
                )


def _check_iam_policy_dict(policy: dict[str, Any], line: int, res: str, path: str, findings: list[Finding]) -> None:
    stmts = policy.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return
    for st in stmts:
        if not isinstance(st, dict):
            continue
        effect = str(st.get("Effect") or "Allow").lower()
        if effect != "allow":
            continue
        actions = st.get("Action")
        if isinstance(actions, str):
            actions = [actions]
        resources = st.get("Resource")
        if isinstance(resources, str):
            resources = [resources]
        has_star_action = isinstance(actions, list) and any(str(a).strip() == "*" for a in actions)
        has_star_resource = isinstance(resources, list) and any(str(r).strip() == "*" for r in resources)
        if has_star_action:
            findings.append(
                Finding(
                    rule_id="IAC004",
                    severity="error",
                    message="IAM policy statement allows wildcard Action '*'.",
                    path=path,
                    line=line,
                    resource=res,
                )
            )
        if has_star_resource:
            findings.append(
                Finding(
                    rule_id="IAC004",
                    severity="error",
                    message="IAM policy statement allows wildcard Resource '*'.",
                    path=path,
                    line=line,
                    resource=res,
                )
            )


def _check_iac004(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if block.block_type == "data" and res_type == "aws_iam_policy_document":
        for st in block.get_blocks("statement"):
            eff = st.get_attr("effect")
            if eff and str(unwrap_value(eff.value)).lower() == "deny":
                continue
            act_attr = st.get_attr("actions")
            if act_attr and any(a.strip() == "*" for a in _as_str_list(act_attr.value)):
                findings.append(
                    Finding(
                        rule_id="IAC004",
                        severity="error",
                        message="IAM policy document statement grants wildcard actions ['*'].",
                        path=path,
                        line=act_attr.line,
                        resource=res,
                    )
                )
            res_attr = st.get_attr("resources")
            if res_attr and any(r.strip() == "*" for r in _as_str_list(res_attr.value)):
                findings.append(
                    Finding(
                        rule_id="IAC004",
                        severity="error",
                        message="IAM policy document statement grants wildcard resources ['*'].",
                        path=path,
                        line=res_attr.line,
                        resource=res,
                    )
                )
        return

    if res_type in (
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
        "aws_s3_bucket_policy",
        "aws_kms_key",
    ):
        pol_attr = block.get_attr("policy")
        if pol_attr:
            policy = extract_json_policy(pol_attr.value)
            if policy:
                _check_iam_policy_dict(policy, pol_attr.line, res, path, findings)

    if res_type in (
        "aws_iam_role_policy_attachment",
        "aws_iam_user_policy_attachment",
        "aws_iam_group_policy_attachment",
    ):
        arn_attr = block.get_attr("policy_arn")
        if arn_attr and "AdministratorAccess" in str(unwrap_value(arn_attr.value)):
            findings.append(
                Finding(
                    rule_id="IAC004",
                    severity="error",
                    message="IAM attachment binds overly broad 'AdministratorAccess' managed policy.",
                    path=path,
                    line=arn_attr.line,
                    resource=res,
                )
            )


def _check_iac005(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    pub_attr = block.get_attr("publicly_accessible")
    if pub_attr and pub_attr.value is True:
        findings.append(
            Finding(
                rule_id="IAC005",
                severity="error",
                message="Database resource enables publicly_accessible = true.",
                path=path,
                line=pub_attr.line,
                resource=res,
            )
        )
    if res_type == "google_sql_database_instance":
        for settings in block.get_blocks("settings"):
            for ip_cfg in settings.get_blocks("ip_configuration"):
                ipv4 = ip_cfg.get_attr("ipv4_enabled")
                if ipv4 and ipv4.value is True:
                    findings.append(
                        Finding(
                            rule_id="IAC005",
                            severity="error",
                            message="Cloud SQL instance enables public IPv4 (ipv4_enabled = true).",
                            path=path,
                            line=ipv4.line,
                            resource=res,
                        )
                    )
    if res_type in (
        "azurerm_mssql_server",
        "azurerm_postgresql_flexible_server",
        "azurerm_mysql_flexible_server",
        "azurerm_cosmosdb_account",
    ):
        pna = block.get_attr("public_network_access_enabled")
        if pna and pna.value is True:
            findings.append(
                Finding(
                    rule_id="IAC005",
                    severity="error",
                    message="Azure database enables public_network_access_enabled = true.",
                    path=path,
                    line=pna.line,
                    resource=res,
                )
            )


def _check_iac006_attrs(attrs: dict[str, HclAttr], resource: str, path: str, findings: list[Finding]) -> None:
    for name, attr in attrs.items():
        if _is_secret_attr_name(name) and _is_hardcoded_secret_value(attr.value):
            findings.append(
                Finding(
                    rule_id="IAC006",
                    severity="error",
                    message=f"Attribute '{name}' contains a hardcoded literal secret.",
                    path=path,
                    line=attr.line,
                    resource=resource,
                )
            )


def _check_iac006_block(block: HclBlock, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if block.block_type == "variable" and block.labels:
        var_name = block.labels[0]
        def_attr = block.get_attr("default")
        if _is_secret_attr_name(var_name) and def_attr and _is_hardcoded_secret_value(def_attr.value):
            findings.append(
                Finding(
                    rule_id="IAC006",
                    severity="error",
                    message=f"Secret variable '{var_name}' defines a hardcoded literal default value.",
                    path=path,
                    line=def_attr.line,
                    resource=res,
                )
            )
    _check_iac006_attrs(block.attributes, res, path, findings)
    for sub in block.blocks:
        _check_iac006_block(sub, path, findings)


def _check_iac007(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if res_type in ("aws_lb_listener", "aws_alb_listener"):
        proto_attr = block.get_attr("protocol")
        if proto_attr and str(unwrap_value(proto_attr.value)).upper() == "HTTP":
            redirects_to_https = False
            for da in block.get_blocks("default_action"):
                t_attr = da.get_attr("type")
                if t_attr and str(unwrap_value(t_attr.value)).lower() == "redirect":
                    for red in da.get_blocks("redirect"):
                        rp = red.get_attr("protocol")
                        if rp and str(unwrap_value(rp.value)).upper() == "HTTPS":
                            redirects_to_https = True
            if not redirects_to_https:
                findings.append(
                    Finding(
                        rule_id="IAC007",
                        severity="warning",
                        message="Load balancer listener uses plaintext HTTP without redirecting to HTTPS.",
                        path=path,
                        line=proto_attr.line,
                        resource=res,
                    )
                )

    def _scan_tls(blk: HclBlock) -> None:
        for name, attr in blk.attributes.items():
            if name in WEAK_TLS_ATTRS and is_literal_string(attr.value):
                val_s = str(unwrap_value(attr.value)).strip()
                if val_s in ("1.0", "1.1") or _WEAK_TLS_RE.search(val_s):
                    findings.append(
                        Finding(
                            rule_id="IAC007",
                            severity="warning",
                            message=f"Weak TLS protocol or policy configured ({name} = '{val_s}').",
                            path=path,
                            line=attr.line,
                            resource=res,
                        )
                    )
        if res_type == "cloudflare_zone_settings_override" and blk.block_type == "settings":
            ssl_attr = blk.get_attr("ssl")
            if ssl_attr and str(unwrap_value(ssl_attr.value)).lower() in ("off", "flexible"):
                findings.append(
                    Finding(
                        rule_id="IAC007",
                        severity="warning",
                        message=f"Cloudflare zone disables strict TLS (ssl = '{unwrap_value(ssl_attr.value)}').",
                        path=path,
                        line=ssl_attr.line,
                        resource=res,
                    )
                )
        for sub in blk.blocks:
            _scan_tls(sub)

    _scan_tls(block)


def _check_iac008(block: HclBlock, res_type: str, path: str, findings: list[Finding]) -> None:
    res = block.display_name
    if block.block_type == "module":
        src_attr = block.get_attr("source")
        if src_attr and is_literal_string(src_attr.value):
            src = str(unwrap_value(src_attr.value)).strip()
            if src.startswith(("git::", "github.com/", "gitlab.com/", "bitbucket.org/")):
                if "?ref=" not in src:
                    findings.append(
                        Finding(
                            rule_id="IAC008",
                            severity="error",
                            message=f"Remote Terraform module '{src}' is not pinned with '?ref=<tag-or-sha>'.",
                            path=path,
                            line=src_attr.line,
                            resource=res,
                        )
                    )
                else:
                    ref_val = src.split("?ref=", 1)[1].split("&", 1)[0].strip().lower()
                    if ref_val in ("", "main", "master", "head"):
                        findings.append(
                            Finding(
                                rule_id="IAC008",
                                severity="error",
                                message=f"Remote Terraform module '{src}' uses mutable branch ref '{ref_val}'.",
                                path=path,
                                line=src_attr.line,
                                resource=res,
                            )
                        )
        return

    if res_type == "aws_eks_cluster":
        for vc in block.get_blocks("vpc_config"):
            pub = vc.get_attr("endpoint_public_access")
            cidrs = vc.get_attr("public_access_cidrs")
            if pub and pub.value is False:
                continue
            if pub and pub.value is True:
                if cidrs is None or _has_open_cidr(cidrs.value):
                    findings.append(
                        Finding(
                            rule_id="IAC008",
                            severity="error",
                            message="EKS control plane enables public endpoint access open to 0.0.0.0/0.",
                            path=path,
                            line=cidrs.line if cidrs else pub.line,
                            resource=res,
                        )
                    )
            elif cidrs and _has_open_cidr(cidrs.value):
                findings.append(
                    Finding(
                        rule_id="IAC008",
                        severity="error",
                        message="EKS control plane allows 0.0.0.0/0 in public_access_cidrs.",
                        path=path,
                        line=cidrs.line,
                        resource=res,
                    )
                )

    elif res_type == "google_container_cluster":
        for manc in block.get_blocks("master_authorized_networks_config"):
            for cb in manc.get_blocks("cidr_blocks"):
                c_attr = cb.get_attr("cidr_block")
                if c_attr and _has_open_cidr(c_attr.value):
                    findings.append(
                        Finding(
                            rule_id="IAC008",
                            severity="error",
                            message="GKE control plane master_authorized_networks_config allows 0.0.0.0/0.",
                            path=path,
                            line=c_attr.line,
                            resource=res,
                        )
                    )

    elif res_type == "azurerm_kubernetes_cluster":
        priv = block.get_attr("private_cluster_enabled")
        if priv and priv.value is True:
            return
        ranges = block.get_attr("api_server_authorized_ip_ranges")
        if ranges and _has_open_cidr(ranges.value):
            findings.append(
                Finding(
                    rule_id="IAC008",
                    severity="error",
                    message="AKS control plane api_server_authorized_ip_ranges allows 0.0.0.0/0.",
                    path=path,
                    line=ranges.line,
                    resource=res,
                )
            )


def audit_hcl_file(hcl_file: HclFile, path: str) -> list[Finding]:
    findings: list[Finding] = []
    # Top-level .tfvars attributes (IAC006)
    _check_iac006_attrs(hcl_file.attributes, "tfvars", path, findings)

    for block in hcl_file.blocks:
        res_type = block.labels[0] if block.block_type in ("resource", "data") and block.labels else ""
        if block.block_type == "resource":
            _check_iac001(block, res_type, path, findings)
            _check_iac002(block, res_type, path, findings)
            _check_iac003(block, path, findings)
            _check_iac004(block, res_type, path, findings)
            _check_iac005(block, res_type, path, findings)
            _check_iac007(block, res_type, path, findings)
            _check_iac008(block, res_type, path, findings)
        elif block.block_type == "data":
            _check_iac004(block, res_type, path, findings)
        elif block.block_type == "module":
            _check_iac008(block, "", path, findings)
        _check_iac006_block(block, path, findings)

    return findings
