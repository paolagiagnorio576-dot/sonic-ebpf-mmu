"""End-to-end JSON-RPC 2.0 MCP stdio subprocess tests and CLI integration tests."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

from sonic_ebpf_mmu.cli import main as cli_main
from sonic_ebpf_mmu.mcp_server import serve_stdio

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIGS_DIR = PROJECT_ROOT / "configs"


def test_mcp_stdio_end_to_end_subprocess() -> None:
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "validate_sonic_config_db",
                "arguments": {
                    "config_db": str(CONFIGS_DIR / "roce_pfc_deadlock_risk.json"),
                    "fanin": 8,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "simulate_roce_incast",
                "arguments": {
                    "config_db": str(CONFIGS_DIR / "roce_safe_ecn.json"),
                    "num_senders": 8,
                    "duration_us": 600.0,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "tune_ecn_watermarks",
                "arguments": {
                    "config_db": str(CONFIGS_DIR / "roce_pfc_deadlock_risk.json"),
                    "num_senders": 8,
                    "duration_us": 800.0,
                    "include_patched_config": False,
                },
            },
        },
        {"jsonrpc": "2.0", "id": 6, "method": "unknown/method"},
    ]

    stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT / "src")

    proc = subprocess.run(
        [sys.executable, "-m", "sonic_ebpf_mmu.mcp_server"],
        input=stdin_payload,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    lines = [line for line in proc.stdout.strip().splitlines() if line.strip()]
    # Notification produces no response -> 6 responses for 6 id-bearing requests
    assert len(lines) == 6
    by_id = {msg["id"]: msg for msg in (json.loads(line) for line in lines)}

    assert by_id[1]["result"]["serverInfo"]["name"] == "sonic-ebpf-mmu"

    tools = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert tools == {
        "validate_sonic_config_db",
        "simulate_roce_incast",
        "tune_ecn_watermarks",
    }

    val_res = by_id[3]["result"]["structuredContent"]
    assert by_id[3]["result"]["isError"] is False
    assert val_res["valid"] is False
    assert val_res["risk_level"] == "CRITICAL"

    sim_res = by_id[4]["result"]["structuredContent"]
    assert by_id[4]["result"]["isError"] is False
    assert sim_res["pfc_pause_frames"] == 0
    assert sim_res["headroom_overflow_drops"] == 0

    tune_res = by_id[5]["result"]["structuredContent"]
    assert by_id[5]["result"]["isError"] is False
    assert tune_res["tuned_metrics"]["headroom_overflow_drops"] == 0
    assert "patched_config_db" not in tune_res

    assert by_id[6]["error"]["code"] == -32601


def test_mcp_content_length_header_framing() -> None:
    body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
    framed = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
    in_buf = io.BytesIO(framed)
    out_buf = io.BytesIO()
    serve_stdio(stdin=in_buf, stdout=out_buf)
    raw_out = out_buf.getvalue().decode("utf-8")
    assert raw_out.startswith("Content-Length:")
    _, json_part = raw_out.split("\r\n\r\n", maxsplit=1)
    parsed = json.loads(json_part)
    assert parsed == {"jsonrpc": "2.0", "id": 99, "result": {}}


def test_cli_subcommands(tmp_path: Path) -> None:
    rc_ok = cli_main(["validate", str(CONFIGS_DIR / "roce_safe_ecn.json"), "--json"])
    assert rc_ok == 0

    rc_bad = cli_main(["validate", str(CONFIGS_DIR / "roce_pfc_deadlock_risk.json")])
    assert rc_bad == 1

    rc_sim = cli_main(
        [
            "simulate",
            str(CONFIGS_DIR / "roce_safe_ecn.json"),
            "--senders",
            "4",
            "--duration-us",
            "500",
        ]
    )
    assert rc_sim == 0

    patched_out = tmp_path / "tuned_config_db.json"
    rc_tune = cli_main(
        [
            "tune",
            str(CONFIGS_DIR / "roce_pfc_deadlock_risk.json"),
            "--senders",
            "8",
            "--duration-us",
            "600",
            "--write-patched",
            str(patched_out),
        ]
    )
    assert rc_tune == 0
    assert patched_out.exists()
    patched_data = json.loads(patched_out.read_text(encoding="utf-8"))
    assert int(patched_data["BUFFER_PROFILE"]["pg_lossless_misconfigured_profile"]["xoff"]) >= 81920
