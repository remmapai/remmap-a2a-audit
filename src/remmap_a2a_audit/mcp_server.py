"""Offline read-only stdio MCP server (JSON-RPC 2.0) for remmap-a2a-audit."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .engine import audit_json_text, audit_targets
from .report import build_report
from .rules import RULES, sort_findings

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOLS = {"2025-03-26", "2024-11-05"}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_card",
        "description": "Audit raw A2A Agent Card or multi-agent manifest JSON offline and return structured security findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw JSON text of an A2A Agent Card or multi-agent manifest."},
                "filename": {"type": "string", "default": "agent-card.json", "description": "Virtual filename for report paths."},
            },
            "required": ["content"],
        },
    },
    {
        "name": "audit_file",
        "description": "Audit a local A2A Agent Card JSON file or directory offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local file or directory path to audit."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_rules",
        "description": "Return all built-in A2A security audit rules (A2A000-A2A022).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion", PROTOCOL_VERSION)
        proto = client_proto if client_proto in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-a2a-audit", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "audit_card":
                content = str(args["content"])
                fname = str(args.get("filename", "agent-card.json"))
                findings = sort_findings(audit_json_text(content, path=fname))
                rep = build_report([{"target": fname, "mode": "offline", "findings": len(findings)}], findings, offline=True)
                payload = json.dumps(rep, indent=2)
            elif name == "audit_file":
                target = str(args["path"])
                if target.startswith(("http://", "https://")):
                    raise ValueError("MCP audit_file is strictly offline; pass a local file or directory path.")
                rep = audit_targets([target], live=False)
                payload = json.dumps(rep, indent=2)
            elif name == "list_rules":
                payload = json.dumps(RULES, indent=2, sort_keys=True)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": payload}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": f"error: {exc}"}]},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for line in in_stream:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            resp = handle_request(req)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
    return 0
