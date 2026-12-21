"""Verification tests for the Linux TC eBPF RoCEv2 ECN marker C source and UAPI harness."""

from __future__ import annotations

import subprocess
from pathlib import Path

BPF_DIR = Path(__file__).resolve().parent.parent / "bpf"


def test_bpf_source_structure() -> None:
    src = (BPF_DIR / "roce_ecn_mark.c").read_text(encoding="utf-8")
    assert 'SEC("classifier")' in src
    assert "ROCE_V2_UDP_DPORT 4791" in src
    assert "BPF_MAP_TYPE_ARRAY" in src
    assert "bpf_l3_csum_replace" in src
    assert "IPTOS_ECN_CE" in src
    assert "TC_ACT_OK" in src


def test_bpf_uapi_packet_harness_compiles_and_passes() -> None:
    proc = subprocess.run(
        ["make", "-C", str(BPF_DIR), "test"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"BPF harness failed:\n{proc.stdout}\n{proc.stderr}"
    assert "PASS: roce_ecn_mark_tc verified" in proc.stdout
