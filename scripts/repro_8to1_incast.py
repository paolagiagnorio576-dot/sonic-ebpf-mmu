#!/usr/bin/env python3
"""Reproduce the fixed 8:1 incast experiment: why can PFC still trigger with ECN enabled?

All scenarios start from ``configs/roce_safe_ecn.json`` (8 senders, 100G, 4096B frames,
300 m cable, 2.0 ms burst, seed 42). S2 and S3 each change exactly one variable vs. S1:

  S1 baseline            : unchanged safe ECN + 128 KiB PG xoff headroom.
  S2 headroom deficit    : PG ``xoff`` 128 KiB -> 32 KiB (below ~79 KiB 100G/300m flight bytes).
  S3 sparser ECN feedback: DCQCN CNP interval 8.5 us -> 50 us, now longer than the 10 us
                           sender rate-increase timers, so senders recover between CNPs.
  S4 compound (S2 + S3)  : both changes together, to show when the S2 deficit becomes visible.
  S5 control for S3      : S3 plus slower sender recovery (alpha/rate timers 10 -> 55 us, byte
                           counter 64 KiB -> 10 MiB); not a one-variable change.

Output is a deterministic table produced by the userspace software model in this repository.
It is NOT a hardware measurement; see "Model Limitations & Failure Modes" in README.md.
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
from typing import Any

from sonic_ebpf_mmu.config_db import validate_config_db
from sonic_ebpf_mmu.mmu_sim import DcqcnParams, IncastScenario, simulate_roce_incast

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BASE_CONFIG = PROJECT_ROOT / "configs" / "roce_safe_ecn.json"
PG_PROFILE = "pg_lossless_100000_300m_profile"
DEFICIT_XOFF_BYTES = 32768
SLOW_CNP_INTERVAL_US = 50.0
SLOW_RECOVERY_TIMER_US = 55.0
SLOW_RECOVERY_BYTE_COUNTER = 10 * 1024 * 1024
FANIN = 8


def _with_xoff(cfg: dict[str, Any], xoff_bytes: int) -> dict[str, Any]:
    out = copy.deepcopy(cfg)
    out["BUFFER_PROFILE"][PG_PROFILE]["xoff"] = str(xoff_bytes)
    return out


def build_scenarios() -> list[tuple[str, str, dict[str, Any], DcqcnParams]]:
    base = json.loads(BASE_CONFIG.read_text(encoding="utf-8"))
    slow = DcqcnParams(cnp_interval_us=SLOW_CNP_INTERVAL_US)
    slow_and_ordered = DcqcnParams(
        cnp_interval_us=SLOW_CNP_INTERVAL_US,
        alpha_update_interval_us=SLOW_RECOVERY_TIMER_US,
        rate_increase_interval_us=SLOW_RECOVERY_TIMER_US,
        byte_counter_threshold=SLOW_RECOVERY_BYTE_COUNTER,
    )
    return [
        ("S1", "baseline safe ECN", base, DcqcnParams()),
        ("S2", "headroom 128->32 KiB", _with_xoff(base, DEFICIT_XOFF_BYTES), DcqcnParams()),
        ("S3", "CNP interval 8.5->50 us", base, slow),
        ("S4", "S2 + S3 compound", _with_xoff(base, DEFICIT_XOFF_BYTES), slow),
        ("S5", "S3 + recovery 55 us / 10 MiB", base, slow_and_ordered),
    ]


def run(backend: str = "auto") -> list[dict[str, Any]]:
    rows = []
    for sid, label, cfg, dcqcn in build_scenarios():
        res = simulate_roce_incast(cfg, IncastScenario(num_senders=FANIN), dcqcn, backend=backend)
        audit = validate_config_db(cfg, fanin=FANIN)
        rows.append(
            {
                "id": sid,
                "change": label,
                "audit_findings": sorted({f.code for f in audit.findings}),
                "ecn_mark_pct": round(100.0 * res.ecn_mark_ratio, 1),
                "cnp_sent": res.cnp_packets_sent,
                "pfc_pauses": res.pfc_pause_frames,
                "pfc_duty_pct": round(res.pfc_pause_duty_cycle_pct, 1),
                "headroom_drops": res.headroom_overflow_drops,
                "egress_util_pct": round(res.throughput_efficiency_pct, 1),
                "p99_us": round(res.p99_queue_delay_us, 1),
                "victim_hol_pct": round(res.victim_hol_blocking_pct, 1),
            }
        )
    return rows


def to_markdown(rows: list[dict[str, Any]]) -> str:
    head = (
        "| ID | Change vs. S1 | ECN mark | CNPs | PFC pauses (duty) | Headroom drops "
        "| Egress util | p99 delay | Victim HoL | Static audit findings |\n"
        "| :-- | :-- | --: | --: | --: | --: | --: | --: | --: | :-- |\n"
    )
    body = "".join(
        f"| {r['id']} | {r['change']} | {r['ecn_mark_pct']}% | {r['cnp_sent']} "
        f"| {r['pfc_pauses']} ({r['pfc_duty_pct']}%) | {r['headroom_drops']} "
        f"| {r['egress_util_pct']}% | {r['p99_us']} us | {r['victim_hol_pct']}% "
        f"| {', '.join(r['audit_findings']) or 'none'} |\n"
        for r in rows
    )
    return head + body


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--backend", choices=["auto", "cpp", "python"], default="auto")
    parser.add_argument("--json", action="store_true", help="Emit raw JSON rows")
    args = parser.parse_args()
    rows = run(args.backend)
    print(json.dumps(rows, indent=2) if args.json else to_markdown(rows).rstrip("\n"))


if __name__ == "__main__":
    main()
