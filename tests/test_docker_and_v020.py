"""Unit tests for remmap-k8s-iac-audit v0.2.0: Dockerfile, Docker Compose, inline ignores, and baselines."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from remmap_k8s_iac_audit import __version__
from remmap_k8s_iac_audit.cli import main
from remmap_k8s_iac_audit.engine import audit_paths, audit_text
from remmap_k8s_iac_audit.rules import RULES

ROOT = Path(__file__).resolve().parent.parent


class TestDockerfileAndCompose(unittest.TestCase):
    def test_version_is_0_2_0(self) -> None:
        self.assertEqual(__version__, "0.2.0")
        for i in range(1, 11):
            self.assertIn(f"DCK{i:03d}", RULES)

    def test_hardened_dockerfile_has_zero_findings(self) -> None:
        p = ROOT / "examples" / "Dockerfile.hardened"
        kind, findings = audit_text(p.read_text(encoding="utf-8"), path=str(p))
        self.assertEqual(kind, "dockerfile")
        self.assertEqual(findings, [])

    def test_vulnerable_dockerfile_triggers_dck001_to_dck006(self) -> None:
        p = ROOT / "examples" / "Dockerfile.vulnerable"
        kind, findings = audit_text(p.read_text(encoding="utf-8"), path=str(p))
        self.assertEqual(kind, "dockerfile")
        rids = {f.rule_id for f in findings}
        for expected in ("DCK001", "DCK002", "DCK003", "DCK004", "DCK005", "DCK006"):
            self.assertIn(expected, rids)

    def test_hardened_compose_has_zero_findings(self) -> None:
        p = ROOT / "examples" / "docker-compose-hardened.yml"
        kind, findings = audit_text(p.read_text(encoding="utf-8"), path=str(p))
        self.assertEqual(kind, "compose")
        self.assertEqual(findings, [])

    def test_vulnerable_compose_triggers_dck_rules(self) -> None:
        p = ROOT / "examples" / "docker-compose-vulnerable.yml"
        kind, findings = audit_text(p.read_text(encoding="utf-8"), path=str(p))
        self.assertEqual(kind, "compose")
        rids = {f.rule_id for f in findings}
        for expected in ("DCK001", "DCK002", "DCK003", "DCK006", "DCK007", "DCK008", "DCK009", "DCK010"):
            self.assertIn(expected, rids)


class TestInlineIgnoresAndBaseline(unittest.TestCase):
    def test_inline_ignore_suppresses_specific_rule(self) -> None:
        df = """FROM python:3.12-slim
USER 10001:10001
# remmap:ignore DCK006
EXPOSE 22
HEALTHCHECK CMD true
"""
        _, kept = audit_text(df, path="Dockerfile", allow_inline_ignore=True)
        self.assertEqual(kept, [])
        _, all_f = audit_text(df, path="Dockerfile", allow_inline_ignore=False)
        self.assertEqual([f.rule_id for f in all_f], ["DCK006"])

    def test_baseline_write_and_filter(self) -> None:
        vuln = ROOT / "examples" / "Dockerfile.vulnerable"
        with tempfile.TemporaryDirectory() as td:
            bpath = Path(td) / "baseline.json"
            rc = main(["audit", str(vuln), "--write-baseline", str(bpath), "--fail-on", "none"])
            self.assertEqual(rc, 0)
            rep = audit_paths([str(vuln)], baseline_path=str(bpath))
            self.assertEqual(rep["summary"]["findings"], 0)
            self.assertGreater(rep["summary"]["suppressed"], 0)
            data = json.loads(bpath.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], "remmap-k8s-iac-audit-baseline/1")


if __name__ == "__main__":
    unittest.main()
