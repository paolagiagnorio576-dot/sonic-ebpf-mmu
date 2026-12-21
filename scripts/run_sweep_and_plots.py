#!/usr/bin/env python3
"""Run 3x3 SONiC MMU RoCEv2 incast benchmark sweep and generate white-background plots."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from sonic_ebpf_mmu.config_db import validate_config_db
from sonic_ebpf_mmu.mmu_sim import (
    IncastScenario,
    SimulationResult,
    simulate_roce_incast,
    tune_ecn_watermarks,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIGS_DIR = PROJECT_ROOT / "configs"
RESULTS_DIR = PROJECT_ROOT / "results"
DOCS_DIR = PROJECT_ROOT / "docs"

CONFIG_SPECS = [
    ("roce_safe_ecn", "Safe ECN (Balanced)", CONFIGS_DIR / "roce_safe_ecn.json", "#1b7837"),
    (
        "roce_aggressive_ecn",
        "Aggressive ECN (Low-Latency)",
        CONFIGS_DIR / "roce_aggressive_ecn.json",
        "#2166ac",
    ),
    (
        "roce_pfc_deadlock_risk",
        "Inverted ECN + Low Headroom",
        CONFIGS_DIR / "roce_pfc_deadlock_risk.json",
        "#b2182b",
    ),
]

FANINS = [4, 8, 16]


def _apply_white_theme() -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
            "axes.edgecolor": "#333333",
            "axes.labelcolor": "#111111",
            "xtick.color": "#222222",
            "ytick.color": "#222222",
            "text.color": "#111111",
            "grid.color": "#dcdcdc",
            "grid.linestyle": "--",
            "grid.linewidth": 0.7,
            "font.size": 10,
            "axes.titlesize": 11,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "legend.frameon": True,
            "legend.facecolor": "white",
            "legend.edgecolor": "#cccccc",
        }
    )


def plot_ecn_vs_pfc_tradeoff(
    by_cfg_fanin: dict[tuple[str, int], SimulationResult],
    out_path: Path,
) -> None:
    _apply_white_theme()
    fig, axes = plt.subplots(1, 3, figsize=(15.0, 4.8), facecolor="white")

    x = np.arange(len(FANINS))
    width = 0.25
    fanin_labels = [f"{n}-to-1\nIncast" for n in FANINS]

    # Panel A: Throughput Efficiency (%)
    ax0 = axes[0]
    for idx, (key, label, _path, color) in enumerate(CONFIG_SPECS):
        vals = [by_cfg_fanin[(key, n)].throughput_efficiency_pct for n in FANINS]
        bars = ax0.bar(
            x + (idx - 1) * width,
            vals,
            width=width,
            label=label,
            color=color,
            edgecolor="#222222",
            linewidth=0.6,
            zorder=3,
        )
        for bar, v in zip(bars, vals, strict=True):
            ax0.text(
                bar.get_x() + bar.get_width() / 2.0,
                v + 1.2,
                f"{v:.1f}%",
                ha="center",
                va="bottom",
                fontsize=7.8,
                fontweight="bold",
            )
    ax0.set_title("A. Hotspot Egress Link Utilization")
    ax0.set_ylabel("Throughput Efficiency (%)")
    ax0.set_xticks(x)
    ax0.set_xticklabels(fanin_labels)
    ax0.set_ylim(0, 114)
    ax0.grid(axis="y", zorder=0)

    # Panel B: p99 Packet Queueing Delay (us)
    ax1 = axes[1]
    for idx, (key, label, _path, color) in enumerate(CONFIG_SPECS):
        vals = [by_cfg_fanin[(key, n)].p99_queue_delay_us for n in FANINS]
        bars = ax1.bar(
            x + (idx - 1) * width,
            vals,
            width=width,
            label=label,
            color=color,
            edgecolor="#222222",
            linewidth=0.6,
            zorder=3,
        )
        for bar, v in zip(bars, vals, strict=True):
            ax1.text(
                bar.get_x() + bar.get_width() / 2.0,
                v + 10.0,
                f"{v:.0f}",
                ha="center",
                va="bottom",
                fontsize=7.8,
                fontweight="bold",
            )
    ax1.set_title("B. Tail Switch Queueing Delay (p99)")
    ax1.set_ylabel("p99 Queueing Delay (us)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(fanin_labels)
    ax1.set_ylim(0, 695)
    ax1.grid(axis="y", zorder=0)

    # Panel C: PFC Pause Duty Cycle (%), Victim HoL Loss, & Headroom Overflow Drops
    ax2 = axes[2]
    hol_vals = [by_cfg_fanin[("roce_pfc_deadlock_risk", n)].victim_hol_blocking_pct for n in FANINS]
    for idx, (key, label, _path, color) in enumerate(CONFIG_SPECS):
        duty_vals = [by_cfg_fanin[(key, n)].pfc_pause_duty_cycle_pct for n in FANINS]
        drops_vals = [by_cfg_fanin[(key, n)].headroom_overflow_drops for n in FANINS]
        bars = ax2.bar(
            x + (idx - 1) * width,
            duty_vals,
            width=width,
            label=label,
            color=color,
            edgecolor="#222222",
            linewidth=0.6,
            zorder=3,
        )
        for f_i, (bar, duty, drp) in enumerate(zip(bars, duty_vals, drops_vals, strict=True)):
            if drp > 0:
                tag = f"{duty:.0f}%\n({drp} drops)"
            elif duty > 0.0:
                tag = f"{duty:.1f}%\n(0 drops)"
            else:
                tag = "0%"
            anchor_y = max(duty, hol_vals[f_i]) + 3.5 if idx == 2 else duty + 1.5
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                anchor_y,
                tag,
                ha="center",
                va="bottom",
                fontsize=7.3,
                fontweight="bold" if drp > 0 else "normal",
                color="#8b0000" if drp > 0 else "#222222",
            )

    ax2.plot(
        x + width,
        hol_vals,
        marker="D",
        markersize=5.5,
        linestyle=":",
        linewidth=1.6,
        color="#4d004b",
        label="Victim-Flow HoL Loss % (Inverted)",
        zorder=5,
    )
    ax2.set_title("C. PFC Pause Storm, Drops & Victim HoL")
    ax2.set_ylabel("PFC Pause Duty / Victim HoL Loss (%)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(fanin_labels)
    ax2.set_ylim(0, 118)
    ax2.grid(axis="y", zorder=0)

    handles0, labels0 = ax0.get_legend_handles_labels()
    handles2, labels2 = ax2.get_legend_handles_labels()
    extra_h = [h for h, lbl in zip(handles2, labels2, strict=True) if "Victim" in lbl]
    extra_l = [lbl for lbl in labels2 if "Victim" in lbl]

    fig.suptitle(
        "SONiC Shared-Buffer MMU: ECN vs. PFC Tradeoff Across 100G RoCEv2 Incast Bursts "
        "(4KB MTU, 300m Fiber)",
        fontsize=12.2,
        fontweight="bold",
        y=0.99,
    )
    fig.legend(
        handles0 + extra_h,
        labels0 + extra_l,
        loc="lower center",
        ncol=4,
        fontsize=9.2,
        bbox_to_anchor=(0.5, 0.01),
    )
    fig.tight_layout(rect=(0.0, 0.08, 1.0, 0.94))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=220, facecolor="white")
    plt.close(fig)


def plot_shared_buffer_occupancy(
    by_cfg_fanin: dict[tuple[str, int], SimulationResult],
    out_path: Path,
) -> None:
    _apply_white_theme()
    fig, (ax_top, ax_bot) = plt.subplots(
        2,
        1,
        figsize=(13.5, 7.4),
        sharex=True,
        gridspec_kw={"height_ratios": [1.35, 1.0]},
        facecolor="white",
    )

    for key, label, _path, color in CONFIG_SPECS:
        res = by_cfg_fanin[(key, 8)]
        t_us = np.asarray(res.timeseries.time_us)
        q_kib = np.asarray(res.timeseries.egress_queue_bytes, dtype=float) / 1024.0
        ax_top.plot(t_us, q_kib, label=f"{label} (Egress Queue)", color=color, linewidth=1.8)

    # Plot critical SONiC MMU watermarks for 8-to-1 fan-in
    ax_top.axhline(
        4608.0,
        color="#b2182b",
        linestyle="--",
        linewidth=1.2,
        label="Inverted ECN K_min (4,608 KiB — unreachable above XOFF)",
    )
    ax_top.axhline(
        3908.0,
        color="#7f0000",
        linestyle="-.",
        linewidth=1.2,
        label="Misconfigured 8-Port Aggregate XOFF Ceiling (~3,908 KiB)",
    )
    ax_top.axhline(
        768.0,
        color="#1b7837",
        linestyle=":",
        linewidth=1.3,
        label="Safe ECN K_max (768 KiB) / K_min (192 KiB)",
    )
    ax_top.axhline(192.0, color="#1b7837", linestyle=":", linewidth=1.0)

    ax_top.set_title(
        "SONiC MMU Buffer Trajectory Under 8-to-1 RoCEv2 Incast Burst "
        "(100 Gbps Ports, 2.0 ms Window)"
    )
    ax_top.set_ylabel("Hotspot Queue Occupancy (KiB)")
    ax_top.set_ylim(0, 6100)
    ax_top.grid(True, zorder=0)
    ax_top.legend(loc="upper right", ncol=2, fontsize=8.5)

    # Bottom panel: Ingress Headroom Pool Usage (KiB) + Paused PGs on Deadlock-Risk vs Safe ECN
    dead_res = by_cfg_fanin[("roce_pfc_deadlock_risk", 8)]
    safe_res = by_cfg_fanin[("roce_safe_ecn", 8)]

    t_dead = np.asarray(dead_res.timeseries.time_us)
    hdrm_dead_kib = np.asarray(dead_res.timeseries.headroom_pool_bytes, dtype=float) / 1024.0
    hdrm_safe_kib = np.asarray(safe_res.timeseries.headroom_pool_bytes, dtype=float) / 1024.0
    paused_dead = np.asarray(dead_res.timeseries.paused_pgs, dtype=float)

    ax_bot.fill_between(
        t_dead,
        0,
        hdrm_dead_kib,
        color="#f4a582",
        alpha=0.55,
        label="Inverted Config: Active PG Headroom Occupancy (KiB)",
    )
    ax_bot.plot(t_dead, hdrm_dead_kib, color="#b2182b", linewidth=1.5)
    ax_bot.plot(
        np.asarray(safe_res.timeseries.time_us),
        hdrm_safe_kib,
        color="#1b7837",
        linewidth=1.6,
        label="Safe ECN Config: PG Headroom Occupancy (0 KiB — Zero PFC)",
    )
    ax_bot.axhline(
        384.0,
        color="#67001f",
        linestyle="--",
        linewidth=1.2,
        label="Inverted Config Shared Headroom Pool Cap (384 KiB -> 347 overflow drops)",
    )
    ax_bot.set_ylabel("PG Headroom Pool Used (KiB)")
    ax_bot.set_xlabel("Simulation Time (us)")
    ax_bot.set_ylim(0, 560)
    ax_bot.set_xlim(0, 2000)
    ax_bot.grid(True, zorder=0)

    ax_r = ax_bot.twinx()
    ax_r.step(
        t_dead,
        paused_dead,
        where="post",
        color="#4d004b",
        linewidth=1.2,
        alpha=0.85,
        linestyle=":",
        label="Active PFC-Paused Ingress PGs (right axis)",
    )
    ax_r.set_ylabel("PFC-Paused Ingress PGs (of 8)", color="#4d004b")
    ax_r.tick_params(axis="y", colors="#4d004b")
    ax_r.set_ylim(0, 11.5)

    h1, l1 = ax_bot.get_legend_handles_labels()
    h2, l2 = ax_r.get_legend_handles_labels()
    ax_bot.legend(h1 + h2, l1 + l2, loc="upper right", ncol=2, fontsize=8.4)

    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=220, facecolor="white")
    plt.close(fig)


def main() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    DOCS_DIR.mkdir(parents=True, exist_ok=True)

    audits: dict[str, Any] = {}
    sweep_rows: list[dict[str, Any]] = []
    by_cfg_fanin: dict[tuple[str, int], SimulationResult] = {}

    for key, label, path, _color in CONFIG_SPECS:
        audits[key] = validate_config_db(path, fanin=8).to_dict()
        for n_senders in FANINS:
            scenario = IncastScenario(
                num_senders=n_senders,
                duration_us=2000.0,
                packet_size_bytes=4096,
                sample_interval_us=5.0,
                seed=42,
            )
            res = simulate_roce_incast(path, scenario=scenario)
            by_cfg_fanin[(key, n_senders)] = res
            row = {
                "config_id": key,
                "config_label": label,
                "num_senders": n_senders,
                "backend": res.backend,
                "duration_us": res.duration_us,
                "packet_size_bytes": res.packet_size_bytes,
                "line_rate_gbps": res.line_rate_gbps,
                "throughput_gbps": round(res.throughput_gbps, 4),
                "throughput_efficiency_pct": round(res.throughput_efficiency_pct, 3),
                "mean_queue_delay_us": round(res.mean_queue_delay_us, 3),
                "p50_queue_delay_us": round(res.p50_queue_delay_us, 3),
                "p99_queue_delay_us": round(res.p99_queue_delay_us, 3),
                "p999_queue_delay_us": round(res.p999_queue_delay_us, 3),
                "max_queue_delay_us": round(res.max_queue_delay_us, 3),
                "ecn_marked_packets": res.ecn_marked_packets,
                "hotspot_delivered_packets": res.hotspot_delivered_packets,
                "ecn_mark_ratio": round(res.ecn_mark_ratio, 5),
                "cnp_packets_sent": res.cnp_packets_sent,
                "pfc_pause_frames": res.pfc_pause_frames,
                "pfc_resume_frames": res.pfc_resume_frames,
                "pfc_pause_duty_cycle_pct": round(res.pfc_pause_duty_cycle_pct, 3),
                "max_single_pause_us": round(res.max_single_pause_us, 3),
                "headroom_overflow_drops": res.headroom_overflow_drops,
                "pfc_storm_or_deadlock_triggered": res.pfc_storm_or_deadlock_triggered,
                "victim_achieved_gbps": round(res.victim_achieved_gbps, 4),
                "victim_hol_blocking_pct": round(res.victim_hol_blocking_pct, 3),
                "victim_p99_hol_delay_us": round(res.victim_p99_hol_delay_us, 3),
                "peak_shared_pool_bytes": res.peak_shared_pool_bytes,
                "peak_headroom_pool_bytes": res.peak_headroom_pool_bytes,
                "peak_egress_queue_bytes": res.peak_egress_queue_bytes,
            }
            sweep_rows.append(row)

    # Also run automated watermark tuning on roce_pfc_deadlock_risk.json (8-to-1)
    tuning_recovery = tune_ecn_watermarks(
        CONFIGS_DIR / "roce_pfc_deadlock_risk.json",
        num_senders=8,
        duration_us=2000.0,
        min_throughput_efficiency_pct=90.0,
    ).to_dict(include_patched_config=False)

    json_payload = {
        "benchmark": "sonic-ebpf-mmu 3x3 RoCEv2 Incast MMU Sweep",
        "link_parameters": {
            "port_speed_gbps": 100.0,
            "packet_size_bytes": 4096,
            "cable_length_m": 300.0,
            "burst_duration_us": 2000.0,
            "victim_flow_offered_gbps": 10.0,
            "seed": 42,
        },
        "config_audits": audits,
        "runs": sweep_rows,
        "deadlock_risk_auto_tuning_8_to_1": tuning_recovery,
    }

    json_out = RESULTS_DIR / "mmu_sweep.json"
    json_out.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")

    csv_out = RESULTS_DIR / "mmu_sweep.csv"
    with csv_out.open("w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=list(sweep_rows[0].keys()))
        writer.writeheader()
        writer.writerows(sweep_rows)

    plot_ecn_vs_pfc_tradeoff(by_cfg_fanin, DOCS_DIR / "ecn_vs_pfc_tradeoff.png")
    plot_shared_buffer_occupancy(by_cfg_fanin, DOCS_DIR / "shared_buffer_occupancy.png")

    print(f"Wrote {json_out}")
    print(f"Wrote {csv_out}")
    print(f"Wrote {DOCS_DIR / 'ecn_vs_pfc_tradeoff.png'}")
    print(f"Wrote {DOCS_DIR / 'shared_buffer_occupancy.png'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
