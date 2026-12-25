"""Offline read-only stdio MCP server (JSON-RPC 2.0) for remmap-k8s-iac-audit."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .engine import audit_paths, audit_text
from .report import build_report
from .rules import RULES

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOLS = {"2025-03-26", "2024-11-05"}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_config",
        "description": "Audit raw Kubernetes YAML/JSON, Helm values.yaml, or Terraform HCL content offline and return structured security findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw configuration file content."},
                "kind": {
                    "type": "string",
                    "enum": ["auto", "k8s", "helm", "terraform", "dockerfile", "compose"],
                    "default": "auto",
                    "description": "Configuration kind (default: auto).",
                },
                "filename": {
                    "type": "string",
                    "default": "config.yaml",
                    "description": "Virtual filename used for extension/kind hints and report paths.",
                },
            },
            "required": ["content"],
        },
    },
    {
        "name": "audit_file",
        "description": "Audit a local Kubernetes, Helm, or Terraform file or directory path offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory path to audit."},
                "kind": {
                    "type": "string",
                    "enum": ["auto", "k8s", "helm", "terraform", "dockerfile", "compose"],
                    "default": "auto",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_rules",
        "description": "Return all built-in Kubernetes, Helm, and Terraform security rules (K8S000-K8S012, IAC001-IAC008).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
        "isError": is_error,
    }


def call_tool(name: str, args: dict[str, Any]) -> tuple[Any, bool]:
    if name == "list_rules":
        return {"tool": "remmap-k8s-iac-audit", "version": __version__, "rules": RULES}, False

    if name == "audit_config":
        content = args.get("content")
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        kind = str(args.get("kind") or "auto")
        if kind not in ("auto", "k8s", "helm", "terraform"):
            raise ValueError("kind must be one of auto, k8s, helm, terraform")
        filename = str(args.get("filename") or "config.yaml")
        detected, findings = audit_text(content, path=filename, kind=kind)
        rep = build_report([{"path": filename, "kind": detected, "findings": len(findings)}], findings, offline=True)
        return rep, False

    if name == "audit_file":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("path must be a non-empty string")
        kind = str(args.get("kind") or "auto")
        if kind not in ("auto", "k8s", "helm", "terraform"):
            raise ValueError("kind must be one of auto, k8s, helm, terraform")
        try:
            rep = audit_paths([path], kind=kind)
            return rep, False
        except FileNotFoundError as exc:
            return {"error": str(exc)}, True

    raise LookupError(f"Unknown tool: {name}")


def handle_request(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")
    req_id = msg.get("id")
    method = msg["method"]
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        version = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return _result(
            req_id,
            {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-k8s-iac-audit", "version": __version__},
            },
        )
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return _error(req_id, -32602, "Invalid params: expected tool name")
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            return _error(req_id, -32602, "Invalid params: arguments must be an object")
        try:
            payload, is_err = call_tool(params["name"], tool_args)
            return _result(req_id, _tool_result(payload, is_error=is_err))
        except LookupError as exc:
            return _error(req_id, -32601, str(exc))
        except (KeyError, ValueError) as exc:
            return _error(req_id, -32602, str(exc))
    if req_id is None:
        return None
    return _error(req_id, -32601, f"Method not found: {method}")


def serve(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    inp = stdin or sys.stdin
    out = stdout or sys.stdout
    for raw in inp:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = _error(None, -32700, "Parse error")
        else:
            resp = handle_request(msg)
        if resp is not None:
            out.write(json.dumps(resp) + "\n")
            out.flush()
    return 0
