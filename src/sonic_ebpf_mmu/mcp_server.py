"""Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for sonic-ebpf-mmu.

Exposes three deterministic SONiC MMU & RoCEv2 engineering tools over MCP stdio:
  - validate_sonic_config_db
  - simulate_roce_incast
  - tune_ecn_watermarks
"""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from sonic_ebpf_mmu import __version__
from sonic_ebpf_mmu.config_db import validate_config_db
from sonic_ebpf_mmu.mmu_sim import IncastScenario, simulate_roce_incast, tune_ecn_watermarks

DEFAULT_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "validate_sonic_config_db",
        "description": (
            "Audit a SONiC CONFIG_DB JSON (file path, JSON string, or inline object) for "
            "PG XOFF headroom under-provisioning, ECN-above-XOFF watermark inversion, "
            "shared headroom pool deficits, and PFC pause-storm / deadlock risk."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_db": {
                    "description": (
                        "Path to SONiC config_db.json, raw JSON string, or CONFIG_DB object."
                    ),
                    "oneOf": [{"type": "string"}, {"type": "object"}],
                },
                "fanin": {
                    "type": "integer",
                    "description": (
                        "Concurrent N-to-1 ingress fan-in ports to audit against (default: 8)."
                    ),
                    "minimum": 2,
                    "default": 8,
                },
            },
            "required": ["config_db"],
        },
    },
    {
        "name": "simulate_roce_incast",
        "description": (
            "Simulate a deterministic packet-level N-to-1 RoCEv2 burst traversing SONiC "
            "ingress PG buffers, dynamic-alpha shared buffer pool, egress WRED/ECN CE "
            "marking, DCQCN sender rate control, and IEEE 802.1Qbb PFC PAUSE/RESUME "
            "(including innocent victim-flow Head-of-Line blocking)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_db": {
                    "description": (
                        "Path to SONiC config_db.json, raw JSON string, or CONFIG_DB object."
                    ),
                    "oneOf": [{"type": "string"}, {"type": "object"}],
                },
                "num_senders": {
                    "type": "integer",
                    "description": "Number of concurrent RoCEv2 incast senders N (e.g., 4, 8, 16).",
                    "minimum": 1,
                    "maximum": 64,
                    "default": 8,
                },
                "duration_us": {
                    "type": "number",
                    "description": "Burst simulation duration in microseconds (default: 2000.0).",
                    "minimum": 50.0,
                    "default": 2000.0,
                },
                "packet_size_bytes": {
                    "type": "integer",
                    "description": "RoCEv2 frame size in bytes (default: 4096).",
                    "minimum": 256,
                    "maximum": 9216,
                    "default": 4096,
                },
                "include_victim_flow": {
                    "type": "boolean",
                    "description": (
                        "Simulate an innocent victim flow sharing Ethernet1 lossless PG "
                        "to an uncongested egress port."
                    ),
                    "default": True,
                },
                "victim_rate_gbps": {
                    "type": "number",
                    "description": "Offered rate of the victim flow in Gbps (default: 10.0).",
                    "minimum": 0.1,
                    "default": 10.0,
                },
                "seed": {
                    "type": "integer",
                    "description": "Deterministic SplitMix64 PRNG seed (default: 42).",
                    "default": 42,
                },
            },
            "required": ["config_db"],
        },
    },
    {
        "name": "tune_ecn_watermarks",
        "description": (
            "Automatically sweep SONiC WRED_PROFILE green_min_threshold / green_max_threshold "
            "(and remediate under-provisioned PG XOFF headroom if needed) to eliminate PFC "
            "pauses and headroom drops while minimizing p99 queueing delay."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "config_db": {
                    "description": (
                        "Path to SONiC config_db.json, raw JSON string, or CONFIG_DB object."
                    ),
                    "oneOf": [{"type": "string"}, {"type": "object"}],
                },
                "num_senders": {
                    "type": "integer",
                    "description": "Target N-to-1 incast fan-in to optimize for (default: 8).",
                    "minimum": 1,
                    "maximum": 64,
                    "default": 8,
                },
                "duration_us": {
                    "type": "number",
                    "description": (
                        "Burst duration per candidate sweep in microseconds (default: 2000.0)."
                    ),
                    "minimum": 100.0,
                    "default": 2000.0,
                },
                "min_throughput_efficiency_pct": {
                    "type": "number",
                    "description": (
                        "Minimum acceptable hotspot egress utilization percentage (default: 90.0)."
                    ),
                    "minimum": 50.0,
                    "maximum": 100.0,
                    "default": 90.0,
                },
                "remediate_headroom": {
                    "type": "boolean",
                    "description": (
                        "Also remediate under-provisioned PG XOFF headroom bytes "
                        "when below cable/NIC flight budget."
                    ),
                    "default": True,
                },
                "include_patched_config": {
                    "type": "boolean",
                    "description": (
                        "Include the patched SONiC CONFIG_DB JSON object in the response."
                    ),
                    "default": True,
                },
            },
            "required": ["config_db"],
        },
    },
]


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if "config_db" not in arguments:
        raise ValueError("Missing required argument: 'config_db'")
    cfg_source = arguments["config_db"]

    if name == "validate_sonic_config_db":
        fanin = int(arguments.get("fanin", 8))
        report = validate_config_db(cfg_source, fanin=fanin)
        return report.to_dict()

    if name == "simulate_roce_incast":
        scenario = IncastScenario(
            num_senders=int(arguments.get("num_senders", 8)),
            duration_us=float(arguments.get("duration_us", 2000.0)),
            packet_size_bytes=int(arguments.get("packet_size_bytes", 4096)),
            include_victim_flow=bool(arguments.get("include_victim_flow", True)),
            victim_rate_gbps=float(arguments.get("victim_rate_gbps", 10.0)),
            seed=int(arguments.get("seed", 42)),
            sample_interval_us=0.0,
        )
        sim_res = simulate_roce_incast(cfg_source, scenario=scenario)
        return sim_res.to_dict(include_timeseries=False)

    if name == "tune_ecn_watermarks":
        tune_res = tune_ecn_watermarks(
            source=cfg_source,
            num_senders=int(arguments.get("num_senders", 8)),
            duration_us=float(arguments.get("duration_us", 2000.0)),
            min_throughput_efficiency_pct=float(
                arguments.get("min_throughput_efficiency_pct", 90.0)
            ),
            remediate_headroom=bool(arguments.get("remediate_headroom", True)),
        )
        inc_cfg = bool(arguments.get("include_patched_config", True))
        return tune_res.to_dict(include_patched_config=inc_cfg)

    raise KeyError(f"Unknown MCP tool: {name!r}")


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request or notification and return response (or None)."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id") if isinstance(msg, dict) else None,
            "error": {"code": -32600, "message": "Invalid Request: expected jsonrpc '2.0'"},
        }

    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if not isinstance(method, str):
        if not has_id:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing string method"},
        }

    # Notifications (no 'id') produce no response per JSON-RPC 2.0 specification
    if not has_id:
        return None

    if method == "initialize":
        client_ver = (
            params.get("protocolVersion") if isinstance(params, dict) else None
        ) or DEFAULT_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": str(client_ver),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "sonic-ebpf-mmu", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        if not isinstance(params, dict) or "name" not in params:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected tool 'name'"},
            }
        tool_name = str(params["name"])
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: 'arguments' must be object"},
            }
        known_names = {t["name"] for t in MCP_TOOLS}
        if tool_name not in known_names:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
            }
        try:
            structured = _call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(structured, indent=2)}],
                    "structuredContent": structured,
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Tool execution error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str, str | None]:
    """Read next stdio JSON-RPC message (supports newline-delimited JSON and Content-Length).

    Returns (parsed_msg, framing_mode, parse_error_str). EOF returns (None, 'eof', None).
    """
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, "eof", None
        stripped = first_line.strip()
        if not stripped:
            continue

        lower = stripped.lower()
        if lower.startswith(b"content-length:"):
            length_str = stripped.split(b":", maxsplit=1)[1].strip()
            try:
                content_length = int(length_str)
            except ValueError:
                return None, "header", f"Invalid Content-Length header: {length_str!r}"
            # Consume remaining headers up to blank line
            while True:
                hdr_line = stream.readline()
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            body = stream.read(content_length)
            try:
                return json.loads(body.decode("utf-8")), "header", None
            except json.JSONDecodeError as exc:
                return None, "header", str(exc)

        # Standard MCP newline-delimited JSON-RPC 2.0
        try:
            return json.loads(stripped.decode("utf-8")), "line", None
        except json.JSONDecodeError as exc:
            return None, "line", str(exc)


def _write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if framing == "header":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> None:
    """Run the synchronous stdio JSON-RPC 2.0 MCP loop until EOF."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    while True:
        msg, framing, err = _read_message(in_stream)
        if framing == "eof":
            break
        if err is not None:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {err}"},
            }
            _write_message(out_stream, err_resp, framing)
            continue
        assert msg is not None
        response = handle_jsonrpc_message(msg)
        if response is not None:
            _write_message(out_stream, response, framing)


def main() -> int:
    serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
