"""Tests for packet-level SONiC MMU & RoCEv2 DCQCN simulator and C++20/Python parity."""

from __future__ import annotations

from pathlib import Path

import pytest

from sonic_ebpf_mmu.mmu_sim import IncastScenario, simulate_roce_incast, tune_ecn_watermarks

CONFIGS_DIR = Path(__file__).resolve().parent.parent / "configs"


@pytest.mark.parametrize(
    "config_name",
    ["roce_safe_ecn.json", "roce_pfc_deadlock_risk.json"],
)
def test_cpp_and_python_backends_exact_parity(config_name: str) -> None:
    scenario = IncastScenario(num_senders=8, duration_us=900.0, sample_interval_us=25.0, seed=123)
    res_cpp = simulate_roce_incast(CONFIGS_DIR / config_name, scenario=scenario, backend="cpp")
    res_py = simulate_roce_incast(CONFIGS_DIR / config_name, scenario=scenario, backend="python")

    assert res_cpp.backend == "cpp"
    assert res_py.backend == "python"
    assert res_cpp.hotspot_sent_packets == res_py.hotspot_sent_packets
    assert res_cpp.hotspot_delivered_packets == res_py.hotspot_delivered_packets
    assert res_cpp.ecn_marked_packets == res_py.ecn_marked_packets
    assert res_cpp.pfc_pause_frames == res_py.pfc_pause_frames
    assert res_cpp.headroom_overflow_drops == res_py.headroom_overflow_drops
    assert res_cpp.p99_queue_delay_us == pytest.approx(res_py.p99_queue_delay_us, abs=1e-9)
    assert res_cpp.timeseries.egress_queue_bytes == res_py.timeseries.egress_queue_bytes


def test_ecn_vs_pfc_physical_tradeoffs() -> None:
    scen = IncastScenario(num_senders=8, duration_us=2000.0, seed=42)
    safe = simulate_roce_incast(CONFIGS_DIR / "roce_safe_ecn.json", scenario=scen)
    agg = simulate_roce_incast(CONFIGS_DIR / "roce_aggressive_ecn.json", scenario=scen)
    dead = simulate_roce_incast(CONFIGS_DIR / "roce_pfc_deadlock_risk.json", scenario=scen)

    # Conservation of line rate: physical delivered throughput cannot exceed 100.0 Gbps
    for res in (safe, agg, dead):
        assert 0.0 < res.throughput_gbps <= 100.0
        assert 0.0 < res.throughput_efficiency_pct <= 100.0

    # Safe ECN: >90% utilization, zero PFC pauses, zero drops, negligible victim HoL impact
    assert safe.throughput_efficiency_pct > 90.0
    assert safe.pfc_pause_frames == 0
    assert safe.headroom_overflow_drops == 0
    assert safe.pfc_storm_or_deadlock_triggered is False
    assert safe.victim_hol_blocking_pct < 2.0

    # Aggressive ECN: >2x lower p99 queueing delay than Safe ECN, at lower link utilization
    assert agg.p99_queue_delay_us < 0.5 * safe.p99_queue_delay_us
    assert agg.throughput_efficiency_pct < safe.throughput_efficiency_pct
    assert agg.pfc_pause_frames == 0
    assert agg.headroom_overflow_drops == 0

    # Misconfigured inverted ECN + low headroom: ECN blind, PFC storm, drops, HoL collapse
    assert dead.ecn_mark_ratio == 0.0
    assert dead.pfc_pause_frames >= 50
    assert dead.pfc_pause_duty_cycle_pct > 75.0
    assert dead.headroom_overflow_drops > 200
    assert dead.pfc_storm_or_deadlock_triggered is True
    assert dead.victim_hol_blocking_pct > 75.0


def test_tune_ecn_watermarks_eliminates_pfc_and_drops() -> None:
    tuned = tune_ecn_watermarks(
        CONFIGS_DIR / "roce_pfc_deadlock_risk.json",
        num_senders=8,
        duration_us=1500.0,
        min_throughput_efficiency_pct=90.0,
    )
    assert tuned.headroom_was_remediated is True
    assert tuned.recommended_xoff_headroom_bytes >= 81_920
    assert tuned.tuned_metrics["headroom_overflow_drops"] == 0
    assert tuned.tuned_metrics["pfc_pause_frames"] == 0
    assert tuned.tuned_metrics["throughput_efficiency_pct"] >= 90.0
    assert tuned.tuned_metrics["pfc_storm_or_deadlock_triggered"] is False
