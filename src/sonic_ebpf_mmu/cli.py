"""Command-line interface for sonic-ebpf-mmu."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

from sonic_ebpf_mmu.config_db import validate_config_db
from sonic_ebpf_mmu.mcp_server import serve_stdio
from sonic_ebpf_mmu.mmu_sim import IncastScenario, simulate_roce_incast, tune_ecn_watermarks


def _cmd_validate(args: argparse.Namespace) -> int:
    report = validate_config_db(args.config, fanin=args.fanin)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "VALID" if report.valid else "INVALID"
        print(
            f"SONiC CONFIG_DB Audit: {status} "
            f"(risk_level={report.risk_level}, fanin={report.fanin_audited})"
        )
        for prof_name, m in report.metrics.items():
            print(
                f"  Profile {prof_name}: alpha={m['alpha']} "
                f"headroom={m['configured_headroom_bytes']}B (req={m['required_headroom_bytes']}B) "
                f"fanin_agg_xoff={m['aggregate_xoff_at_fanin_bytes']}B "
                f"ecn=[{m['ecn_min_bytes']}B, {m['ecn_max_bytes']}B]"
            )
        if not report.findings:
            print("  Findings: none (0 issues)")
        else:
            print(f"  Findings ({len(report.findings)}):")
            for f in report.findings:
                print(f"    - [{f.severity}] {f.code} ({f.component}): {f.message}")
    return 0 if report.valid else 1


def _cmd_simulate(args: argparse.Namespace) -> int:
    scenario = IncastScenario(
        num_senders=args.senders,
        duration_us=args.duration_us,
        packet_size_bytes=args.packet_size,
        include_victim_flow=not args.no_victim,
        victim_rate_gbps=args.victim_rate_gbps,
        seed=args.seed,
        sample_interval_us=0.0,
    )
    res = simulate_roce_incast(args.config, scenario=scenario, backend=args.backend)
    if args.json:
        print(json.dumps(res.to_dict(include_timeseries=False), indent=2))
    else:
        print(
            f"RoCEv2 {res.num_senders}-to-1 Incast [{res.backend}] "
            f"({res.duration_us:.0f} us, {res.packet_size_bytes}B, {res.line_rate_gbps:.0f}G):"
        )
        print(
            f"  Throughput: {res.throughput_gbps:.2f} Gbps "
            f"({res.throughput_efficiency_pct:.1f}% efficiency)"
        )
        print(
            f"  Queue Delay: p50={res.p50_queue_delay_us:.1f} us | "
            f"p99={res.p99_queue_delay_us:.1f} us | "
            f"p999={res.p999_queue_delay_us:.1f} us"
        )
        print(
            f"  ECN / DCQCN: marked={res.ecn_marked_packets}/{res.hotspot_delivered_packets} "
            f"({res.ecn_mark_ratio * 100.0:.1f}%), CNPs={res.cnp_packets_sent}"
        )
        print(
            f"  PFC / Lossless: pauses={res.pfc_pause_frames}, "
            f"duty={res.pfc_pause_duty_cycle_pct:.1f}%, "
            f"headroom_drops={res.headroom_overflow_drops}, "
            f"storm_or_deadlock={res.pfc_storm_or_deadlock_triggered}"
        )
        if not args.no_victim:
            print(
                f"  Victim HoL: achieved={res.victim_achieved_gbps:.2f} Gbps "
                f"(HoL loss={res.victim_hol_blocking_pct:.1f}%, "
                f"p99 HoL delay={res.victim_p99_hol_delay_us:.1f} us)"
            )
    return 0


def _cmd_tune(args: argparse.Namespace) -> int:
    res = tune_ecn_watermarks(
        source=args.config,
        num_senders=args.senders,
        duration_us=args.duration_us,
        min_throughput_efficiency_pct=args.min_efficiency,
        remediate_headroom=not args.keep_headroom,
    )
    if args.write_patched:
        out_path = Path(args.write_patched)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(res.patched_config_db, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(res.to_dict(include_patched_config=False), indent=2))
    else:
        print(f"SONiC WRED/ECN Watermark Tuner ({res.num_senders}-to-1 RoCEv2 Incast):")
        print(
            f"  Baseline: green_min={res.baseline_green_min_threshold}B, "
            f"green_max={res.baseline_green_max_threshold}B, "
            f"xoff={res.baseline_xoff_headroom_bytes}B -> "
            f"pfc={res.baseline_metrics['pfc_pause_frames']}, "
            f"drops={res.baseline_metrics['headroom_overflow_drops']}, "
            f"p99={res.baseline_metrics['p99_queue_delay_us']:.1f} us"
        )
        print(
            f"  Recommended: green_min={res.recommended_green_min_threshold}B, "
            f"green_max={res.recommended_green_max_threshold}B, "
            f"xoff={res.recommended_xoff_headroom_bytes}B -> "
            f"eff={res.tuned_metrics['throughput_efficiency_pct']:.1f}%, "
            f"pfc={res.tuned_metrics['pfc_pause_frames']}, "
            f"drops={res.tuned_metrics['headroom_overflow_drops']}, "
            f"p99={res.tuned_metrics['p99_queue_delay_us']:.1f} us"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sonic-ebpf-mmu",
        description=(
            "SONiC CONFIG_DB lossless MMU validator, RoCEv2 incast simulator, and MCP server"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Audit a SONiC CONFIG_DB JSON file")
    p_val.add_argument("config", help="Path to SONiC CONFIG_DB JSON")
    p_val.add_argument(
        "--fanin", type=int, default=8, help="Ingress fan-in N to audit (default: 8)"
    )
    p_val.add_argument("--json", action="store_true", help="Emit structured JSON report")
    p_val.set_defaults(func=_cmd_validate)

    p_sim = sub.add_parser("simulate", help="Simulate N-to-1 RoCEv2 incast through SONiC MMU")
    p_sim.add_argument("config", help="Path to SONiC CONFIG_DB JSON")
    p_sim.add_argument("--senders", type=int, default=8, help="Number of concurrent senders N")
    p_sim.add_argument("--duration-us", type=float, default=2000.0, help="Burst duration in us")
    p_sim.add_argument("--packet-size", type=int, default=4096, help="Packet size in bytes")
    p_sim.add_argument("--backend", choices=["auto", "cpp", "python"], default="auto")
    p_sim.add_argument("--no-victim", action="store_true", help="Disable victim HoL flow probe")
    p_sim.add_argument("--victim-rate-gbps", type=float, default=10.0)
    p_sim.add_argument("--seed", type=int, default=42)
    p_sim.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_sim.set_defaults(func=_cmd_simulate)

    p_tune = sub.add_parser(
        "tune", help="Sweep ECN watermarks to eliminate PFC and minimize tail latency"
    )
    p_tune.add_argument("config", help="Path to SONiC CONFIG_DB JSON")
    p_tune.add_argument("--senders", type=int, default=8, help="Target fan-in N")
    p_tune.add_argument("--duration-us", type=float, default=2000.0, help="Burst duration in us")
    p_tune.add_argument(
        "--min-efficiency", type=float, default=90.0, help="Minimum throughput efficiency %"
    )
    p_tune.add_argument(
        "--keep-headroom", action="store_true", help="Do not remediate under-provisioned PG XOFF"
    )
    p_tune.add_argument("--write-patched", help="Optional path to write tuned CONFIG_DB JSON")
    p_tune.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_tune.set_defaults(func=_cmd_tune)

    p_mcp = sub.add_parser("mcp", help="Run stdio JSON-RPC 2.0 MCP server")
    p_mcp.set_defaults(func=lambda _args: serve_stdio() or 0)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
