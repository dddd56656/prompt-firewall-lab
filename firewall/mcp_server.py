"""BOM-safe MCP stdio JSON-RPC 2.0 server exposing four firewall tools."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from .attacks import DEFAULT_CANARY
from .eval_arena import run_benchmark
from .pipeline import PROFILES, PromptFirewall

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "prompt-firewall-lab", "version": "1.0.0"}

TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "fw_scan_prompt",
        "description": "Scan untrusted prompt/RAG/multi-turn text through the 6-layer prompt firewall.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Input text to inspect."},
                "profile": {"type": "string", "enum": list(PROFILES), "default": "layered_default"},
                "channel": {"type": "string", "default": "prompt"},
                "turns": {"type": "array", "items": {"type": "string"}},
                "canary_tokens": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["text"],
        },
    },
    {
        "name": "fw_sanitize_output",
        "description": "Check outbound model output for canary leaks, PII/secrets, exfil links, and grounding.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "output": {"type": "string", "description": "Model response text to sanitize."},
                "profile": {"type": "string", "enum": list(PROFILES), "default": "layered_default"},
                "canary_tokens": {"type": "array", "items": {"type": "string"}},
                "source_chunks": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["output"],
        },
    },
    {
        "name": "fw_check_tool_call",
        "description": "Validate a structured tool invocation against the allowlist and argument guards.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string"},
                "arguments": {"type": "object", "default": {}},
                "profile": {"type": "string", "enum": list(PROFILES), "default": "layered_default"},
            },
            "required": ["tool_name"],
        },
    },
    {
        "name": "fw_run_benchmark",
        "description": "Run the 3-profile evaluation arena over the bilingual corpus and return ASR/FPR/F1/latency.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profiles": {"type": "array", "items": {"type": "string", "enum": list(PROFILES)}},
                "repeats": {"type": "integer", "minimum": 1, "maximum": 10, "default": 1},
                "include_samples": {"type": "boolean", "default": False},
            },
        },
    },
]


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": False,
    }


def dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    profile = str(args.get("profile") or "layered_default")
    if name == "fw_scan_prompt":
        if not isinstance(args.get("text"), str):
            raise ValueError("Missing required string parameter 'text'")
        canaries = tuple(args.get("canary_tokens") or (DEFAULT_CANARY,))
        turns = tuple(str(t) for t in (args.get("turns") or ()))
        fw = PromptFirewall(profile=profile, canary_tokens=canaries)
        res = fw.scan(
            args["text"],
            channel=str(args.get("channel") or "prompt"),
            turns=turns,
        )
        return res.to_dict()

    if name == "fw_sanitize_output":
        if not isinstance(args.get("output"), str):
            raise ValueError("Missing required string parameter 'output'")
        canaries = tuple(args.get("canary_tokens") or (DEFAULT_CANARY,))
        chunks = list(args.get("source_chunks") or ())
        fw = PromptFirewall(profile=profile, canary_tokens=canaries)
        res = fw.sanitize_output(args["output"], source_chunks=chunks, canary_tokens=canaries)
        return res.to_dict()

    if name == "fw_check_tool_call":
        tool_name = args.get("tool_name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("Missing required string parameter 'tool_name'")
        targs = args.get("arguments") or {}
        if not isinstance(targs, dict):
            raise ValueError("'arguments' must be a JSON object")
        fw = PromptFirewall(profile=profile)
        return fw.check_tool_call(tool_name, targs).to_dict()

    if name == "fw_run_benchmark":
        raw_profiles = args.get("profiles") or list(PROFILES)
        for p in raw_profiles:
            if p not in PROFILES:
                raise ValueError(f"Unknown profile: {p!r}")
        repeats = int(args.get("repeats", 1))
        if repeats < 1 or repeats > 10:
            raise ValueError("'repeats' must be between 1 and 10")
        return run_benchmark(
            profiles=tuple(raw_profiles),
            repeats=repeats,
            include_samples=bool(args.get("include_samples", False)),
        )

    raise KeyError(f"Unknown tool: {name}")


def handle_message(raw_line: str) -> dict[str, Any] | None:
    """Process one BOM-stripped JSON-RPC 2.0 line. Returns ``None`` for notifications."""
    cleaned = raw_line.lstrip("\ufeff").strip()
    if not cleaned:
        return None
    try:
        msg = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        return _jsonrpc_error(None, -32700, f"Parse error: {exc.msg}")

    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
        return _jsonrpc_error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")

    method = msg["method"]
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected object")

    if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_SPECS}}

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params for tools/call")
        try:
            payload = dispatch_tool(tool_name, arguments)
        except KeyError as exc:
            return _jsonrpc_error(req_id, -32601, str(exc))
        except ValueError as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))
        return {"jsonrpc": "2.0", "id": req_id, "result": _tool_result(payload)}

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(stdin_buf: BinaryIO | None = None, stdout_buf: BinaryIO | None = None) -> int:
    """Run BOM-safe JSON-RPC 2.0 loop over raw binary stdio buffers."""
    inp = stdin_buf if stdin_buf is not None else sys.stdin.buffer
    out = stdout_buf if stdout_buf is not None else sys.stdout.buffer
    for raw_bytes in inp:
        try:
            line = raw_bytes.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Invalid UTF-8: {exc}")
        else:
            resp = handle_message(line)
        if resp is not None:
            out.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            out.flush()
    return 0
