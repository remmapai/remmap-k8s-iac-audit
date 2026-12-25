"""Comprehensive offline unit tests for remmap-k8s-iac-audit."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from remmap_k8s_iac_audit import __version__
from remmap_k8s_iac_audit.cli import main as cli_main
from remmap_k8s_iac_audit.engine import audit_paths, audit_text
from remmap_k8s_iac_audit.hcl_parser import HclExpr, HclParseError, HclString, parse_hcl
from remmap_k8s_iac_audit.mcp_server import handle_request, serve
from remmap_k8s_iac_audit.report import build_report, render, to_sarif
from remmap_k8s_iac_audit.rules import RULES
from remmap_k8s_iac_audit.yaml_parser import LineDict, LineList, ParseError, parse_json_with_lines, parse_yaml_documents

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "examples"


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestYamlAndJsonParser(unittest.TestCase):
    def test_multi_document_yaml_with_lines(self) -> None:
        raw = """---
apiVersion: v1
kind: Service
metadata:
  name: svc-a
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cm-b
"""
        docs = parse_yaml_documents(raw)
        self.assertEqual(len(docs), 2)
        self.assertIsInstance(docs[0], LineDict)
        self.assertEqual(docs[0]["kind"], "Service")
        self.assertEqual(docs[0].key_line("kind"), 3)
        self.assertEqual(docs[1]["kind"], "ConfigMap")
        self.assertEqual(docs[1].key_line("kind"), 8)

    def test_flow_collections_and_types(self) -> None:
        raw = """
nums: [1, -2, 3.5]
flags: {enabled: true, disabled: false, empty: null}
nested: [{a: "hello: world", b: 'it''s ok'}]
"""
        docs = parse_yaml_documents(raw)
        d = docs[0]
        self.assertEqual(d["nums"], [1, -2, 3.5])
        self.assertEqual(d["flags"], {"enabled": True, "disabled": False, "empty": None})
        self.assertEqual(d["nested"][0]["a"], "hello: world")
        self.assertEqual(d["nested"][0]["b"], "it's ok")

    def test_comments_inside_quotes_preserved(self) -> None:
        raw = 'url: "https://example.com/#frag" # trailing comment\n'
        docs = parse_yaml_documents(raw)
        self.assertEqual(docs[0]["url"], "https://example.com/#frag")

    def test_block_scalar_literal_and_folded(self) -> None:
        raw = """
script: |
  echo hello
  echo world
note: >-
  first line
  second line
"""
        docs = parse_yaml_documents(raw)
        self.assertEqual(docs[0]["script"], "echo hello\necho world\n")
        self.assertEqual(docs[0]["note"], "first line second line")

    def test_image_with_port_and_sha256_digest(self) -> None:
        raw = "image: registry.example.com:5000/org/app:1.2.3@sha256:abcdef0123456789\n"
        docs = parse_yaml_documents(raw)
        self.assertEqual(docs[0]["image"], "registry.example.com:5000/org/app:1.2.3@sha256:abcdef0123456789")

    def test_sequence_at_same_indent_as_key(self) -> None:
        raw = """
items:
- alpha
- beta
"""
        docs = parse_yaml_documents(raw)
        self.assertIsInstance(docs[0]["items"], LineList)
        self.assertEqual(docs[0]["items"], ["alpha", "beta"])
        self.assertEqual(docs[0]["items"].item_line(1), 4)

    def test_yaml_tab_indent_raises(self) -> None:
        with self.assertRaises(ParseError):
            parse_yaml_documents("a:\n\tb: 1\n")

    def test_yaml_unterminated_flow_raises(self) -> None:
        with self.assertRaises(ParseError):
            parse_yaml_documents("a: [1, 2\n")

    def test_json_with_lines(self) -> None:
        raw = '{\n  "apiVersion": "v1",\n  "kind": "Pod"\n}\n'
        obj = parse_json_with_lines(raw)
        self.assertIsInstance(obj, LineDict)
        self.assertEqual(obj.key_line("kind"), 3)

    def test_invalid_json_raises(self) -> None:
        with self.assertRaises(ParseError):
            parse_json_with_lines('{"a": }')

    def test_unparsable_yaml_emits_k8s000(self) -> None:
        _, findings = audit_text("a: [1, 2\n", path="bad.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S000"})

    def test_unparsable_json_emits_k8s000(self) -> None:
        _, findings = audit_text('{"kind": }', path="bad.json")
        self.assertEqual(_rule_ids(findings), {"K8S000"})


class TestHclParser(unittest.TestCase):
    def test_parse_blocks_nested_and_comments(self) -> None:
        raw = """
# hash comment
// slash comment
/* block
   comment */
resource "aws_s3_bucket" "logs" {
  bucket = "my-logs"
  tags = {
    env = "prod"
  }
}
"""
        hcl = parse_hcl(raw)
        self.assertEqual(len(hcl.blocks), 1)
        b = hcl.blocks[0]
        self.assertEqual(b.block_type, "resource")
        self.assertEqual(b.labels, ["aws_s3_bucket", "logs"])
        self.assertEqual(b.line, 6)
        self.assertIsInstance(b.get_attr("bucket").value, HclString)
        self.assertEqual(b.get_attr("bucket").line, 7)

    def test_parse_heredoc_and_indented_heredoc(self) -> None:
        raw = """
resource "aws_iam_policy" "p" {
  policy = <<-EOF
    {
      "Version": "2012-10-17"
    }
  EOF
}
"""
        hcl = parse_hcl(raw)
        val = hcl.blocks[0].get_attr("policy").value
        self.assertIsInstance(val, HclString)
        self.assertTrue(val.heredoc)
        self.assertIn('"Version"', val.value)

    def test_parse_var_reference_vs_literal_string(self) -> None:
        raw = """
resource "aws_db_instance" "db" {
  password = var.db_password
  username = "admin"
}
"""
        hcl = parse_hcl(raw)
        self.assertIsInstance(hcl.blocks[0].get_attr("password").value, HclExpr)
        self.assertIsInstance(hcl.blocks[0].get_attr("username").value, HclString)

    def test_parse_jsonencode_call(self) -> None:
        raw = """
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = ["arn:aws:s3:::b/*"] }]
  })
}
"""
        hcl = parse_hcl(raw)
        expr = hcl.blocks[0].get_attr("policy").value
        self.assertIsInstance(expr, HclExpr)
        self.assertEqual(expr.call_name, "jsonencode")

    def test_parse_tfvars_top_level(self) -> None:
        raw = 'region = "us-east-1"\ncount = 3\nenabled = true\n'
        hcl = parse_hcl(raw)
        self.assertEqual(hcl.attributes["count"].value, 3)
        self.assertIs(hcl.attributes["enabled"].value, True)

    def test_unterminated_block_raises(self) -> None:
        with self.assertRaises(HclParseError):
            parse_hcl('resource "aws_s3_bucket" "x" {\n  bucket = "a"\n')

    def test_unterminated_string_raises(self) -> None:
        with self.assertRaises(HclParseError):
            parse_hcl('a = "unterminated\n')

    def test_unterminated_heredoc_raises(self) -> None:
        with self.assertRaises(HclParseError):
            parse_hcl('a = <<EOF\nhello\n')

    def test_unparsable_tf_emits_k8s000(self) -> None:
        _, findings = audit_text('resource "aws_s3_bucket" "x" {', path="broken.tf")
        self.assertEqual(_rule_ids(findings), {"K8S000"})


class TestKubernetesRules(unittest.TestCase):
    HARDENED_POD = """
apiVersion: v1
kind: Pod
metadata:
  name: safe-pod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
  containers:
    - name: app
      image: ghcr.io/org/app:1.0.0
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: "200m"
          memory: "256Mi"
"""

    def test_hardened_pod_zero_findings(self) -> None:
        kind, findings = audit_text(self.HARDENED_POD, path="pod.yaml")
        self.assertEqual(kind, "k8s")
        self.assertEqual(findings, [])

    def test_k8s001_privileged(self) -> None:
        yml = self.HARDENED_POD.replace("privileged: false", "privileged: true")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S001", _rule_ids(findings))

    def test_k8s002_allow_privilege_escalation_true(self) -> None:
        yml = self.HARDENED_POD.replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S002", _rule_ids(findings))

    def test_k8s002_allow_privilege_escalation_missing(self) -> None:
        yml = self.HARDENED_POD.replace("        allowPrivilegeEscalation: false\n", "")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S002", _rule_ids(findings))

    def test_k8s003_run_as_user_zero_container(self) -> None:
        yml = self.HARDENED_POD.replace("privileged: false", "privileged: false\n        runAsUser: 0")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S003", _rule_ids(findings))

    def test_k8s003_run_as_user_zero_pod(self) -> None:
        yml = self.HARDENED_POD.replace("runAsUser: 10001", "runAsUser: 0")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S003", _rule_ids(findings))

    def test_k8s003_missing_run_as_non_root(self) -> None:
        yml = self.HARDENED_POD.replace("runAsNonRoot: true\n", "")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S003", _rule_ids(findings))

    def test_k8s004_host_network(self) -> None:
        yml = self.HARDENED_POD.replace("automountServiceAccountToken: false", "hostNetwork: true")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S004", _rule_ids(findings))

    def test_k8s004_host_pid(self) -> None:
        yml = self.HARDENED_POD.replace("automountServiceAccountToken: false", "hostPID: true")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S004", _rule_ids(findings))

    def test_k8s004_host_ipc(self) -> None:
        yml = self.HARDENED_POD.replace("automountServiceAccountToken: false", "hostIPC: true")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S004", _rule_ids(findings))

    def test_k8s005_dangerous_capability_added(self) -> None:
        yml = self.HARDENED_POD.replace('drop: ["ALL"]', 'drop: ["ALL"]\n          add: ["SYS_ADMIN"]')
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S005", _rule_ids(findings))
        self.assertEqual([f.severity for f in findings if f.rule_id == "K8S005"], ["error"])

    def test_k8s005_missing_drop_all(self) -> None:
        yml = self.HARDENED_POD.replace('drop: ["ALL"]', 'drop: ["NET_RAW"]')
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S005", _rule_ids(findings))

    def test_k8s006_docker_sock_hostpath(self) -> None:
        yml = self.HARDENED_POD + "  volumes:\n    - name: d\n      hostPath:\n        path: /var/run/docker.sock\n"
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S006", _rule_ids(findings))

    def test_k8s006_root_etc_proc_hostpaths(self) -> None:
        for hp in ("/", "/etc/shadow", "/proc", "/sys", "/root"):
            yml = self.HARDENED_POD + f"  volumes:\n    - name: v\n      hostPath:\n        path: {hp}\n"
            _, findings = audit_text(yml, path="pod.yaml")
            self.assertIn("K8S006", _rule_ids(findings), f"Expected K8S006 for {hp}")

    def test_k8s006_non_sensitive_hostpath_passes(self) -> None:
        yml = self.HARDENED_POD + "  volumes:\n    - name: cache\n      hostPath:\n        path: /srv/app-cache\n"
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertNotIn("K8S006", _rule_ids(findings))

    def test_k8s007_latest_tag(self) -> None:
        yml = self.HARDENED_POD.replace("ghcr.io/org/app:1.0.0", "ghcr.io/org/app:latest")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S007", _rule_ids(findings))

    def test_k8s007_untagged_image(self) -> None:
        yml = self.HARDENED_POD.replace("ghcr.io/org/app:1.0.0", "nginx")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S007", _rule_ids(findings))

    def test_k8s007_registry_port_untagged(self) -> None:
        yml = self.HARDENED_POD.replace("ghcr.io/org/app:1.0.0", "registry.internal:5000/org/app")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S007", _rule_ids(findings))

    def test_k8s007_registry_port_tagged_passes(self) -> None:
        yml = self.HARDENED_POD.replace("ghcr.io/org/app:1.0.0", "registry.internal:5000/org/app:2.1.0")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertEqual(findings, [])

    def test_k8s007_digest_pinned_passes(self) -> None:
        yml = self.HARDENED_POD.replace(
            "ghcr.io/org/app:1.0.0",
            "ghcr.io/org/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertEqual(findings, [])

    def test_k8s008_writable_rootfs(self) -> None:
        yml = self.HARDENED_POD.replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S008", _rule_ids(findings))

    def test_k8s009_missing_memory_limit(self) -> None:
        yml = self.HARDENED_POD.replace('memory: "256Mi"\n', "")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S009", _rule_ids(findings))

    def test_k8s009_missing_cpu_limit(self) -> None:
        yml = self.HARDENED_POD.replace('cpu: "200m"\n', "")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S009", _rule_ids(findings))

    def test_k8s010_wildcard_role(self) -> None:
        yml = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: bad-role
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["*"]
"""
        _, findings = audit_text(yml, path="role.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S010"})

    def test_k8s010_cluster_admin_binding(self) -> None:
        yml = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bad-crb
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
"""
        _, findings = audit_text(yml, path="crb.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S010"})

    def test_k8s010_core_api_group_empty_string_not_flagged(self) -> None:
        yml = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: good-role
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]
"""
        _, findings = audit_text(yml, path="role.yaml")
        self.assertEqual(findings, [])

    def test_k8s011_plaintext_env_secret(self) -> None:
        yml = self.HARDENED_POD + '      env:\n        - name: API_KEY\n          value: "literal-secret"\n'
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S011", _rule_ids(findings))

    def test_k8s011_secret_key_ref_passes(self) -> None:
        yml = (
            self.HARDENED_POD
            + "      env:\n        - name: API_KEY\n          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
        )
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertEqual(findings, [])

    def test_k8s011_secret_path_env_not_flagged(self) -> None:
        yml = self.HARDENED_POD + '      env:\n        - name: TLS_SECRET_PATH\n          value: "/etc/certs/tls.key"\n'
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertEqual(findings, [])

    def test_k8s011_automount_service_account_token(self) -> None:
        yml = self.HARDENED_POD.replace("automountServiceAccountToken: false", "automountServiceAccountToken: true")
        _, findings = audit_text(yml, path="pod.yaml")
        self.assertIn("K8S011", _rule_ids(findings))

    def test_k8s011_service_account_automount(self) -> None:
        yml = "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: sa\nautomountServiceAccountToken: true\n"
        _, findings = audit_text(yml, path="sa.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S011"})

    def test_k8s012_ingress_no_tls(self) -> None:
        yml = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: ing\nspec:\n  rules: []\n"
        _, findings = audit_text(yml, path="ing.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S012"})

    def test_k8s012_nodeport_service(self) -> None:
        yml = "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  type: NodePort\n"
        _, findings = audit_text(yml, path="svc.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S012"})

    def test_cronjob_and_init_container_audited(self) -> None:
        yml = """
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
spec:
  schedule: "0 2 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          initContainers:
            - name: init
              image: busybox:latest
              securityContext:
                privileged: true
"""
        _, findings = audit_text(yml, path="cron.yaml")
        self.assertTrue({"K8S001", "K8S007"}.issubset(_rule_ids(findings)))

    def test_k8s_list_kind_audited(self) -> None:
        yml = """
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Service
    metadata:
      name: s1
    spec:
      type: NodePort
"""
        _, findings = audit_text(yml, path="list.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S012"})

    def test_k8s_json_manifest_audited(self) -> None:
        raw = json.dumps({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s"}, "spec": {"type": "NodePort"}})
        kind, findings = audit_text(raw, path="svc.json")
        self.assertEqual(kind, "k8s")
        self.assertEqual(_rule_ids(findings), {"K8S012"})


class TestTerraformRules(unittest.TestCase):
    def test_iac001_aws_sg_ssh_open(self) -> None:
        tf = """
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
        _, findings = audit_text(tf, path="sg.tf")
        self.assertEqual(_rule_ids(findings), {"IAC001"})

    def test_iac001_aws_sg_https_443_passes(self) -> None:
        tf = """
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
        _, findings = audit_text(tf, path="sg.tf")
        self.assertEqual(findings, [])

    def test_iac001_aws_sg_ipv6_all_ports(self) -> None:
        tf = """
resource "aws_security_group" "sg" {
  ingress {
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    ipv6_cidr_blocks = ["::/0"]
  }
}
"""
        _, findings = audit_text(tf, path="sg.tf")
        self.assertEqual(_rule_ids(findings), {"IAC001"})

    def test_iac001_aws_sg_rule_egress_ignored(self) -> None:
        tf = """
resource "aws_security_group_rule" "out" {
  type        = "egress"
  from_port   = 0
  to_port     = 0
  protocol    = "-1"
  cidr_blocks = ["0.0.0.0/0"]
}
"""
        _, findings = audit_text(tf, path="sg.tf")
        self.assertEqual(findings, [])

    def test_iac001_gcp_firewall_all_ports(self) -> None:
        tf = """
resource "google_compute_firewall" "all" {
  name          = "allow-all"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
  }
}
"""
        _, findings = audit_text(tf, path="fw.tf")
        self.assertEqual(_rule_ids(findings), {"IAC001"})

    def test_iac001_azure_nsg_rdp(self) -> None:
        tf = """
resource "azurerm_network_security_rule" "rdp" {
  direction              = "Inbound"
  access                 = "Allow"
  source_address_prefix  = "Internet"
  destination_port_range = "3389"
}
"""
        _, findings = audit_text(tf, path="nsg.tf")
        self.assertEqual(_rule_ids(findings), {"IAC001"})

    def test_iac002_s3_public_acl_and_block_false(self) -> None:
        tf = """
resource "aws_s3_bucket_acl" "b" {
  acl = "public-read-write"
}
resource "aws_s3_bucket_public_access_block" "p" {
  block_public_acls = false
}
"""
        _, findings = audit_text(tf, path="s3.tf")
        self.assertEqual(_rule_ids(findings), {"IAC002"})
        self.assertEqual(len(findings), 2)

    def test_iac002_gcp_all_authenticated_users(self) -> None:
        tf = """
resource "google_storage_bucket_iam_binding" "b" {
  members = ["allAuthenticatedUsers"]
}
"""
        _, findings = audit_text(tf, path="gcs.tf")
        self.assertEqual(_rule_ids(findings), {"IAC002"})

    def test_iac002_azure_container_and_account(self) -> None:
        tf = """
resource "azurerm_storage_container" "c" {
  container_access_type = "container"
}
resource "azurerm_storage_account" "a" {
  allow_nested_items_to_be_public = true
}
"""
        _, findings = audit_text(tf, path="az.tf")
        self.assertEqual(_rule_ids(findings), {"IAC002"})
        self.assertEqual(len(findings), 2)

    def test_iac003_unencrypted_variants(self) -> None:
        tf = """
resource "aws_ebs_volume" "v" {
  encrypted = false
}
resource "aws_db_instance" "d" {
  storage_encrypted = false
}
resource "azurerm_storage_account" "s" {
  enable_https_traffic_only = false
}
"""
        _, findings = audit_text(tf, path="enc.tf")
        self.assertEqual(_rule_ids(findings), {"IAC003"})
        self.assertEqual(len(findings), 3)

    def test_iac004_iam_policy_jsonencode(self) -> None:
        tf = """
resource "aws_iam_policy" "p1" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:aws:s3:::b/*" }]
  })
}
"""
        _, findings = audit_text(tf, path="iam.tf")
        self.assertEqual(_rule_ids(findings), {"IAC004"})

    def test_iac004_iam_deny_wildcard_not_flagged(self) -> None:
        tf = """
resource "aws_iam_policy" "deny_all" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
}
"""
        _, findings = audit_text(tf, path="iam.tf")
        self.assertEqual(findings, [])

    def test_iac004_data_iam_policy_document(self) -> None:
        tf = """
data "aws_iam_policy_document" "bad" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
"""
        _, findings = audit_text(tf, path="iam.tf")
        self.assertEqual(_rule_ids(findings), {"IAC004"})

    def test_iac004_admin_policy_attachment(self) -> None:
        tf = """
resource "aws_iam_role_policy_attachment" "admin" {
  role       = "dev"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
"""
        _, findings = audit_text(tf, path="iam.tf")
        self.assertEqual(_rule_ids(findings), {"IAC004"})

    def test_iac005_public_databases(self) -> None:
        tf = """
resource "aws_db_instance" "db" {
  publicly_accessible = true
}
resource "google_sql_database_instance" "pg" {
  settings {
    ip_configuration {
      ipv4_enabled = true
    }
  }
}
resource "azurerm_mssql_server" "sql" {
  public_network_access_enabled = true
}
"""
        _, findings = audit_text(tf, path="db.tf")
        self.assertEqual(_rule_ids(findings), {"IAC005"})
        self.assertEqual(len(findings), 3)

    def test_iac006_hardcoded_secret_vs_var_ref(self) -> None:
        tf = """
resource "aws_db_instance" "bad" {
  password = "LiteralPassword123!"
}
resource "aws_db_instance" "good" {
  password = var.db_password
}
resource "aws_db_instance" "good_interp" {
  password = "${var.db_password}"
}
"""
        _, findings = audit_text(tf, path="sec.tf")
        self.assertEqual(_rule_ids(findings), {"IAC006"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 3)

    def test_iac006_secret_variable_default(self) -> None:
        tf = """
variable "db_password" {
  type    = string
  default = "hardcoded-default-pass"
}
"""
        _, findings = audit_text(tf, path="vars.tf")
        self.assertEqual(_rule_ids(findings), {"IAC006"})

    def test_iac007_http_listener_without_redirect_and_weak_tls(self) -> None:
        tf = """
resource "aws_lb_listener" "http" {
  protocol = "HTTP"
  default_action {
    type = "forward"
  }
}
resource "aws_lb_listener" "https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS-1-0-2015-04"
}
"""
        _, findings = audit_text(tf, path="lb.tf")
        self.assertEqual(_rule_ids(findings), {"IAC007"})
        self.assertEqual(len(findings), 2)

    def test_iac007_http_redirect_to_https_passes(self) -> None:
        tf = """
resource "aws_lb_listener" "http" {
  protocol = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      protocol = "HTTPS"
      port     = "443"
    }
  }
}
"""
        _, findings = audit_text(tf, path="lb.tf")
        self.assertEqual(findings, [])

    def test_iac007_cloudflare_weak_ssl(self) -> None:
        tf = """
resource "cloudflare_zone_settings_override" "z" {
  settings {
    ssl             = "off"
    min_tls_version = "1.1"
  }
}
"""
        _, findings = audit_text(tf, path="cf.tf")
        self.assertEqual(_rule_ids(findings), {"IAC007"})
        self.assertEqual(len(findings), 2)

    def test_iac008_eks_public_default_cidrs(self) -> None:
        tf = """
resource "aws_eks_cluster" "c" {
  vpc_config {
    endpoint_public_access = true
  }
}
"""
        _, findings = audit_text(tf, path="eks.tf")
        self.assertEqual(_rule_ids(findings), {"IAC008"})

    def test_iac008_eks_private_passes(self) -> None:
        tf = """
resource "aws_eks_cluster" "c" {
  vpc_config {
    endpoint_public_access  = false
    endpoint_private_access = true
  }
}
"""
        _, findings = audit_text(tf, path="eks.tf")
        self.assertEqual(findings, [])

    def test_iac008_gke_and_aks_open(self) -> None:
        tf = """
resource "google_container_cluster" "gke" {
  master_authorized_networks_config {
    cidr_blocks {
      cidr_block = "0.0.0.0/0"
    }
  }
}
resource "azurerm_kubernetes_cluster" "aks" {
  private_cluster_enabled          = false
  api_server_authorized_ip_ranges = ["0.0.0.0/0"]
}
"""
        _, findings = audit_text(tf, path="k8s_cloud.tf")
        self.assertEqual(_rule_ids(findings), {"IAC008"})
        self.assertEqual(len(findings), 2)

    def test_iac008_unpinned_and_mutable_git_module(self) -> None:
        tf = """
module "m1" {
  source = "git::https://github.com/org/mod.git"
}
module "m2" {
  source = "git::https://github.com/org/mod.git?ref=main"
}
module "m3" {
  source = "git::https://github.com/org/mod.git?ref=v1.3.0"
}
"""
        _, findings = audit_text(tf, path="mod.tf")
        self.assertEqual(_rule_ids(findings), {"IAC008"})
        self.assertEqual(len(findings), 2)


class TestExamplesZeroFalsePositivesAndExactDetection(unittest.TestCase):
    SAFE_FILES = [
        "k8s-deployment-safe.yaml",
        "k8s-rbac-safe.yaml",
        "helm-values-safe.yaml",
        "tf-aws-safe.tf",
        "tf-gcp-azure-safe.tf",
        "tf-vars-safe.tfvars",
    ]

    def test_safe_k8s_deployment(self) -> None:
        self.assertEqual(audit_paths([str(EXAMPLES / "k8s-deployment-safe.yaml")])["findings"], [])

    def test_safe_k8s_rbac(self) -> None:
        self.assertEqual(audit_paths([str(EXAMPLES / "k8s-rbac-safe.yaml")])["findings"], [])

    def test_safe_helm_values(self) -> None:
        self.assertEqual(audit_paths([str(EXAMPLES / "helm-values-safe.yaml")])["findings"], [])

    def test_safe_tf_aws(self) -> None:
        self.assertEqual(audit_paths([str(EXAMPLES / "tf-aws-safe.tf")])["findings"], [])

    def test_safe_tf_gcp_azure(self) -> None:
        self.assertEqual(audit_paths([str(EXAMPLES / "tf-gcp-azure-safe.tf")])["findings"], [])

    def test_safe_tf_vars(self) -> None:
        self.assertEqual(audit_paths([str(EXAMPLES / "tf-vars-safe.tfvars")])["findings"], [])

    def test_vuln_k8s_workload(self) -> None:
        rep = audit_paths([str(EXAMPLES / "k8s-workload-vulnerable.yaml")])
        got = {f["rule_id"] for f in rep["findings"]}
        expected = {"K8S001", "K8S002", "K8S003", "K8S004", "K8S005", "K8S006", "K8S007", "K8S008", "K8S009", "K8S011"}
        self.assertEqual(got, expected)

    def test_vuln_k8s_rbac_network(self) -> None:
        rep = audit_paths([str(EXAMPLES / "k8s-rbac-network-vulnerable.yaml")])
        got = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(got, {"K8S010", "K8S012"})

    def test_vuln_helm_values(self) -> None:
        rep = audit_paths([str(EXAMPLES / "helm-values-vulnerable.yaml")])
        got = {f["rule_id"] for f in rep["findings"]}
        expected = {"K8S001", "K8S002", "K8S003", "K8S005", "K8S007", "K8S008", "K8S009", "K8S011", "K8S012"}
        self.assertEqual(got, expected)

    def test_vuln_tf_aws(self) -> None:
        rep = audit_paths([str(EXAMPLES / "tf-aws-vulnerable.tf")])
        got = {f["rule_id"] for f in rep["findings"]}
        expected = {"IAC001", "IAC002", "IAC003", "IAC004", "IAC005", "IAC006", "IAC007", "IAC008"}
        self.assertEqual(got, expected)

    def test_vuln_tf_multicloud(self) -> None:
        rep = audit_paths([str(EXAMPLES / "tf-multicloud-vulnerable.tf")])
        got = {f["rule_id"] for f in rep["findings"]}
        expected = {"IAC001", "IAC002", "IAC003", "IAC005", "IAC007"}
        self.assertEqual(got, expected)

    def test_vuln_tf_vars(self) -> None:
        rep = audit_paths([str(EXAMPLES / "tf-vars-vulnerable.tfvars")])
        got = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(got, {"IAC006"})
        self.assertEqual(len(rep["findings"]), 2)


class TestCliSarifAndMcp(unittest.TestCase):
    def test_rules_catalog_has_21_entries(self) -> None:
        self.assertEqual(len(RULES), 21)
        self.assertIn("K8S000", RULES)
        for i in range(1, 13):
            self.assertIn(f"K8S{i:03d}", RULES)
        for i in range(1, 9):
            self.assertIn(f"IAC{i:03d}", RULES)

    def test_sarif_output_structure(self) -> None:
        rep = audit_paths([str(EXAMPLES / "tf-aws-vulnerable.tf")])
        sarif = to_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "remmap-k8s-iac-audit")
        self.assertEqual(run["tool"]["driver"]["version"], __version__)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 21)
        self.assertGreater(len(run["results"]), 0)
        for r in run["results"]:
            self.assertIn("startLine", r["locations"][0]["physicalLocation"]["region"])

    def test_cli_safe_returns_zero(self) -> None:
        code = cli_main(["audit", str(EXAMPLES / "k8s-deployment-safe.yaml"), "--fail-on", "info"])
        self.assertEqual(code, 0)

    def test_cli_vulnerable_returns_two(self) -> None:
        code = cli_main(["audit", str(EXAMPLES / "tf-aws-vulnerable.tf"), "--fail-on", "error"])
        self.assertEqual(code, 2)

    def test_cli_fail_on_none_returns_zero(self) -> None:
        code = cli_main(["audit", str(EXAMPLES / "tf-aws-vulnerable.tf"), "--fail-on", "none"])
        self.assertEqual(code, 0)

    def test_cli_missing_path_returns_one(self) -> None:
        code = cli_main(["audit", "/nonexistent/path/for/test.yaml"])
        self.assertEqual(code, 1)

    def test_cli_output_file_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "report.sarif")
            code = cli_main(
                ["audit", str(EXAMPLES / "k8s-workload-vulnerable.yaml"), "--format", "sarif", "--fail-on", "none", "-o", out_path]
            )
            self.assertEqual(code, 0)
            data = json.loads(Path(out_path).read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")

    def test_cli_list_rules_json_and_text(self) -> None:
        self.assertEqual(cli_main(["list-rules", "--format", "json"]), 0)
        self.assertEqual(cli_main(["list-rules", "--format", "text"]), 0)

    def test_directory_discovery_skips_terraform_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".terraform").mkdir()
            (root / ".terraform" / "ignored.tf").write_text('db_password = "secret"\n', encoding="utf-8")
            (root / "main.tf").write_text('resource "aws_s3_bucket_acl" "b" { acl = "private" }\n', encoding="utf-8")
            rep = audit_paths([td])
            self.assertEqual(rep["summary"]["files"], 1)
            self.assertEqual(rep["findings"], [])

    def test_mcp_initialize_and_ping(self) -> None:
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "remmap-k8s-iac-audit")
        self.assertEqual(handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"}), {"jsonrpc": "2.0", "id": 2, "result": {}})
        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_mcp_tools_list(self) -> None:
        tools = handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        names = {t["name"] for t in tools["result"]["tools"]}
        self.assertEqual(names, {"audit_config", "audit_file", "list_rules"})

    def test_mcp_call_audit_config(self) -> None:
        call_cfg = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "audit_config", "arguments": {"content": 'db_password = "abc"\n', "filename": "a.tfvars"}},
            }
        )
        payload = json.loads(call_cfg["result"]["content"][0]["text"])
        self.assertEqual(payload["findings"][0]["rule_id"], "IAC006")

    def test_mcp_call_audit_file_safe_and_missing(self) -> None:
        call_file = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "audit_file", "arguments": {"path": str(EXAMPLES / "tf-aws-safe.tf")}},
            }
        )
        payload2 = json.loads(call_file["result"]["content"][0]["text"])
        self.assertEqual(payload2["findings"], [])

        call_missing = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "audit_file", "arguments": {"path": "/does/not/exist.tf"}},
            }
        )
        self.assertTrue(call_missing["result"]["isError"])

    def test_mcp_call_list_rules(self) -> None:
        call_rules = handle_request(
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_rules", "arguments": {}}}
        )
        rules_payload = json.loads(call_rules["result"]["content"][0]["text"])
        self.assertEqual(len(rules_payload["rules"]), 21)

    def test_mcp_serve_stdio_loop(self) -> None:
        inp = io.StringIO(
            '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
            'not-valid-json\n'
            '{"jsonrpc":"2.0","id":2,"method":"unknown/method"}\n'
        )
        out = io.StringIO()
        self.assertEqual(serve(inp, out), 0)
        lines = [json.loads(ln) for ln in out.getvalue().strip().splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["id"], 1)
        self.assertEqual(lines[1]["error"]["code"], -32700)
        self.assertEqual(lines[2]["error"]["code"], -32601)


class TestAdditionalEdgeCases(unittest.TestCase):
    def test_render_text_and_json(self) -> None:
        rep = build_report([{"path": "a.tf", "kind": "terraform", "findings": 0}], [])
        txt = render(rep, "text")
        self.assertIn("remmap-k8s-iac-audit", txt)
        js = json.loads(render(rep, "json"))
        self.assertEqual(js["summary"]["findings"], 0)

    def test_helm_explicit_kind(self) -> None:
        yml = "service:\n  type: NodePort\n"
        kind, findings = audit_text(yml, path="custom.yaml", kind="helm")
        self.assertEqual(kind, "helm")
        self.assertEqual(_rule_ids(findings), {"K8S012"})

    def test_helm_host_namespaces_and_hostpath(self) -> None:
        yml = "hostNetwork: true\nhostPID: true\nvolumes:\n  - name: root\n    hostPath:\n      path: /etc\n"
        _, findings = audit_text(yml, path="values.yaml", kind="helm")
        self.assertEqual(_rule_ids(findings), {"K8S004", "K8S006"})

    def test_helm_image_digest_safe(self) -> None:
        yml = """
image:
  repository: ghcr.io/org/app
  tag: ""
  digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
podSecurityContext:
  runAsNonRoot: true
  runAsUser: 1000
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: [ALL]
resources:
  limits:
    cpu: 100m
    memory: 128Mi
"""
        _, findings = audit_text(yml, path="values.yaml", kind="helm")
        self.assertEqual(findings, [])

    def test_helm_ingress_disabled_no_tls_passes(self) -> None:
        yml = "ingress:\n  enabled: false\n"
        _, findings = audit_text(yml, path="values.yaml", kind="helm")
        self.assertEqual(findings, [])

    def test_k8s_daemonset_statefulset_job_replicaset(self) -> None:
        for k in ("DaemonSet", "StatefulSet", "Job", "ReplicaSet"):
            yml = f"apiVersion: apps/v1\nkind: {k}\nmetadata:\n  name: w\nspec:\n  template:\n    spec:\n      containers:\n        - name: c\n          image: app:latest\n"
            _, findings = audit_text(yml, path=f"{k.lower()}.yaml")
            self.assertIn("K8S007", _rule_ids(findings))

    def test_k8s_env_k8s_var_ref_not_flagged(self) -> None:
        yml = """
apiVersion: v1
kind: Pod
metadata:
  name: p
spec:
  securityContext:
    runAsNonRoot: true
  containers:
    - name: c
      image: app:1.0
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      resources:
        limits:
          cpu: 100m
          memory: 128Mi
      env:
        - name: DB_PASSWORD
          value: "$(SECRET_FROM_REF)"
"""
        _, findings = audit_text(yml, path="p.yaml")
        self.assertEqual(findings, [])

    def test_k8s_rbac_wildcard_resources_and_apigroups(self) -> None:
        yml = 'apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: r\nrules:\n  - apiGroups: ["*"]\n    resources: ["*"]\n    verbs: ["get"]\n'
        _, findings = audit_text(yml, path="r.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S010"})
        self.assertEqual(len(findings), 2)

    def test_k8s_rolebinding_cluster_admin(self) -> None:
        yml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: rb\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\n"
        _, findings = audit_text(yml, path="rb.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S010"})

    def test_iac001_port_range_spanning_sensitive_port(self) -> None:
        tf = 'resource "aws_security_group" "sg" { ingress { from_port = 5400\n to_port = 5500\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"] } }\n'
        _, findings = audit_text(tf, path="sg.tf")
        self.assertEqual(_rule_ids(findings), {"IAC001"})

    def test_iac001_vpc_ingress_rule_resource(self) -> None:
        tf = 'resource "aws_vpc_security_group_ingress_rule" "redis" { cidr_ipv4 = "0.0.0.0/0"\n from_port = 6379\n to_port = 6379\n ip_protocol = "tcp" }\n'
        _, findings = audit_text(tf, path="sg.tf")
        self.assertEqual(_rule_ids(findings), {"IAC001"})

    def test_iac001_gcp_egress_ignored(self) -> None:
        tf = 'resource "google_compute_firewall" "eg" { direction = "EGRESS"\n source_ranges = ["0.0.0.0/0"]\n allow { protocol = "tcp"\n ports = ["22"] } }\n'
        _, findings = audit_text(tf, path="fw.tf")
        self.assertEqual(findings, [])

    def test_iac001_azure_nsg_deny_ignored(self) -> None:
        tf = 'resource "azurerm_network_security_rule" "deny_ssh" { direction = "Inbound"\n access = "Deny"\n source_address_prefix = "*"\n destination_port_range = "22" }\n'
        _, findings = audit_text(tf, path="nsg.tf")
        self.assertEqual(findings, [])

    def test_iac003_opensearch_nested_encryption_false(self) -> None:
        tf = 'resource "aws_opensearch_domain" "os" { encrypt_at_rest { enabled = false }\n node_to_node_encryption { enabled = false } }\n'
        _, findings = audit_text(tf, path="os.tf")
        self.assertEqual(_rule_ids(findings), {"IAC003"})
        self.assertEqual(len(findings), 2)

    def test_iac003_elasticache_encryption_false(self) -> None:
        tf = 'resource "aws_elasticache_replication_group" "r" { at_rest_encryption_enabled = false\n transit_encryption_enabled = false }\n'
        _, findings = audit_text(tf, path="ec.tf")
        self.assertEqual(_rule_ids(findings), {"IAC003"})
        self.assertEqual(len(findings), 2)

    def test_iac004_s3_bucket_policy_wildcard_resource(self) -> None:
        tf = 'resource "aws_s3_bucket_policy" "bp" {\n  policy = <<EOF\n{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}\nEOF\n}\n'
        _, findings = audit_text(tf, path="bp.tf")
        self.assertEqual(_rule_ids(findings), {"IAC004"})

    def test_iac006_benign_secret_metadata_not_flagged(self) -> None:
        tf = 'kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/abc"\nsecret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db"\npassword_length = 24\npublic_key = "ssh-ed25519 AAAA"\n'
        _, findings = audit_text(tf, path="safe.tfvars")
        self.assertEqual(findings, [])

    def test_iac006_empty_secret_string_not_flagged(self) -> None:
        _, findings = audit_text('db_password = ""\n', path="empty.tfvars")
        self.assertEqual(findings, [])

    def test_iac007_tls_12_and_13_pass(self) -> None:
        tf = 'resource "azurerm_storage_account" "s1" { min_tls_version = "TLS1_2" }\nresource "aws_lb_listener" "l1" { protocol = "HTTPS"\n ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06" }\n'
        _, findings = audit_text(tf, path="tls.tf")
        self.assertEqual(findings, [])

    def test_iac008_github_shorthand_unpinned_vs_pinned(self) -> None:
        tf = 'module "u" { source = "github.com/example-org/mod" }\nmodule "p" { source = "github.com/example-org/mod?ref=a1b2c3d4e5f6" }\n'
        _, findings = audit_text(tf, path="mod.tf")
        self.assertEqual(_rule_ids(findings), {"IAC008"})
        self.assertEqual(len(findings), 1)

    def test_iac008_local_module_passes(self) -> None:
        _, findings = audit_text('module "local_net" { source = "./modules/vpc" }\n', path="mod.tf")
        self.assertEqual(findings, [])

    def test_mcp_invalid_kind_returns_error(self) -> None:
        resp = handle_request(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "audit_config", "arguments": {"content": "a: 1", "kind": "bogus"}}}
        )
        self.assertEqual(resp["error"]["code"], -32602)

    def test_mcp_unknown_tool_returns_method_not_found(self) -> None:
        resp = handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}})
        self.assertEqual(resp["error"]["code"], -32601)

    def test_auto_detect_hcl_from_stdin(self) -> None:
        kind, findings = audit_text('resource "aws_db_instance" "d" { publicly_accessible = true }\n', path="<stdin>", kind="auto")
        self.assertEqual(kind, "terraform")
        self.assertEqual(_rule_ids(findings), {"IAC005"})

    def test_k8s005_all_dangerous_caps(self) -> None:
        for cap in ("ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "NET_RAW"):
            yml = f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  securityContext:\n    runAsNonRoot: true\n  containers:\n    - name: c\n      image: app:1.0\n      securityContext:\n        allowPrivilegeEscalation: false\n        readOnlyRootFilesystem: true\n        capabilities:\n          drop: [ALL]\n          add: [{cap}]\n      resources:\n        limits:\n          cpu: 100m\n          memory: 128Mi\n"
            _, findings = audit_text(yml, path="cap.yaml")
            self.assertIn("K8S005", _rule_ids(findings))

    def test_iac001_all_sensitive_ports(self) -> None:
        for port in (22, 3389, 5432, 3306, 6379, 27017, 2375, 6443):
            tf = f'resource "aws_security_group" "sg" {{ ingress {{ from_port = {port}\n to_port = {port}\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"] }} }}\n'
            _, findings = audit_text(tf, path="p.tf")
            self.assertEqual(_rule_ids(findings), {"IAC001"})

    def test_iac007_all_weak_tls_strings(self) -> None:
        for ver in ("TLSv1", "TLSv1.0", "TLSv1.1", "TLS1_0", "TLS1_1", "ELBSecurityPolicy-2016-08"):
            tf = f'resource "aws_lb_listener" "l" {{ protocol = "HTTPS"\n ssl_policy = "{ver}" }}\n'
            _, findings = audit_text(tf, path="t.tf")
            self.assertEqual(_rule_ids(findings), {"IAC007"})

    def test_cli_fail_on_warning_trips_on_k8s012(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "svc.yaml"
            p.write_text("apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  type: NodePort\n", encoding="utf-8")
            self.assertEqual(cli_main(["audit", str(p), "--fail-on", "error"]), 0)
            self.assertEqual(cli_main(["audit", str(p), "--fail-on", "warning"]), 2)

    def test_cli_no_subcommand_returns_one(self) -> None:
        self.assertEqual(cli_main([]), 1)

    def test_finding_to_dict_has_remediation(self) -> None:
        rep = audit_paths([str(EXAMPLES / "tf-vars-vulnerable.tfvars")])
        self.assertTrue(all("remediation" in f for f in rep["findings"]))

    def test_yaml_empty_document_returns_no_findings(self) -> None:
        _, findings = audit_text("# just a comment\n---\n", path="empty.yaml")
        self.assertEqual(findings, [])

    def test_hcl_empty_file_returns_no_findings(self) -> None:
        kind, findings = audit_text("# empty tf\n", path="empty.tf")
        self.assertEqual(kind, "terraform")
        self.assertEqual(findings, [])

    def test_k8s_unknown_kind_yaml_no_findings(self) -> None:
        _, findings = audit_text("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  a: b\n", path="cm.yaml")
        self.assertEqual(findings, [])

    def test_iac002_s3_private_acl_passes(self) -> None:
        _, findings = audit_text('resource "aws_s3_bucket_acl" "b" { acl = "private" }\n', path="s3.tf")
        self.assertEqual(findings, [])

    def test_iac005_private_rds_passes(self) -> None:
        _, findings = audit_text('resource "aws_db_instance" "d" { publicly_accessible = false\n storage_encrypted = true }\n', path="db.tf")
        self.assertEqual(findings, [])

    def test_iac008_aks_private_cluster_passes(self) -> None:
        tf = 'resource "azurerm_kubernetes_cluster" "aks" { private_cluster_enabled = true\n api_server_authorized_ip_ranges = ["0.0.0.0/0"] }\n'
        _, findings = audit_text(tf, path="aks.tf")
        self.assertEqual(findings, [])

    def test_k8s_pod_template_kind_audited(self) -> None:
        yml = "apiVersion: v1\nkind: PodTemplate\nmetadata:\n  name: pt\ntemplate:\n  spec:\n    hostNetwork: true\n"
        _, findings = audit_text(yml, path="pt.yaml")
        self.assertEqual(_rule_ids(findings), {"K8S004"})
