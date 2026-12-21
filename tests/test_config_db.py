"""Unit tests for SONiC CONFIG_DB parsing, dynamic alpha math, headroom hysteresis, and auditing."""

from __future__ import annotations

from pathlib import Path

import pytest

from sonic_ebpf_mmu.config_db import (
    BufferProfile,
    PgBufferAccountant,
    compute_dynamic_alpha,
    compute_dynamic_threshold,
    compute_equilibrium_pg_xoff,
    compute_required_headroom_bytes,
    compute_wred_ecn_probability,
    load_config_db,
    validate_config_db,
)

CONFIGS_DIR = Path(__file__).resolve().parent.parent / "configs"


def test_dynamic_alpha_and_threshold_formula() -> None:
    assert compute_dynamic_alpha(-3) == pytest.approx(0.125)
    assert compute_dynamic_alpha(-1) == pytest.approx(0.5)
    assert compute_dynamic_alpha(0) == pytest.approx(1.0)
    assert compute_dynamic_alpha(2) == pytest.approx(4.0)

    assert compute_dynamic_threshold(1_048_576, -1) == 524_288
    assert compute_dynamic_threshold(1_048_576, 1) == 2_097_152
    assert compute_dynamic_threshold(0, 2) == 0

    # 8 PGs contending with alpha=0.5 over 8 MiB shared pool -> each gets 0.5 / (1 + 4) = 10%
    eq_xoff = compute_equilibrium_pg_xoff(
        pool_shared_bytes=8_388_608,
        pg_guaranteed_bytes=16_384,
        dynamic_th=-1,
        static_th=None,
        active_fanin_pgs=8,
    )
    assert eq_xoff == 16_384 + int(8_388_608 * 0.1)


def test_wred_ecn_piecewise_linear_marking() -> None:
    k_min = 100_000
    k_max = 500_000
    prob_pct = 20.0

    assert compute_wred_ecn_probability(50_000, k_min, k_max, prob_pct, "ecn_all") == 0.0
    assert compute_wred_ecn_probability(100_000, k_min, k_max, prob_pct, "ecn_all") == 0.0
    assert compute_wred_ecn_probability(
        300_000, k_min, k_max, prob_pct, "ecn_all"
    ) == pytest.approx(0.10)
    assert compute_wred_ecn_probability(500_000, k_min, k_max, prob_pct, "ecn_all") == 1.0
    assert compute_wred_ecn_probability(900_000, k_min, k_max, prob_pct, "ecn_all") == 1.0
    assert compute_wred_ecn_probability(900_000, k_min, k_max, prob_pct, "ecn_none") == 0.0


def test_pg_headroom_accountant_pause_and_resume_hysteresis() -> None:
    prof = BufferProfile(
        name="pg_test",
        pool="ingress_lossless_pool",
        size=4096,
        static_th=8192,
        xon=4096,
        xoff=8192,
    )
    acc = PgBufferAccountant(profile=prof)

    # First 4096B fills guaranteed min
    ok, d_sh, d_hd, paused = acc.admit_packet(4096, pool_free_shared_bytes=65536)
    assert (ok, d_sh, d_hd, paused) == (True, 0, 0, False)

    # Next 4096B enters shared (4096 / 8192)
    ok, d_sh, d_hd, paused = acc.admit_packet(4096, pool_free_shared_bytes=65536)
    assert (ok, d_sh, d_hd, paused) == (True, 4096, 0, False)

    # Next 4096B reaches static_th=8192 -> triggers PFC XOFF pause!
    ok, d_sh, d_hd, paused = acc.admit_packet(4096, pool_free_shared_bytes=61440)
    assert (ok, d_sh, d_hd, paused) == (True, 4096, 0, True)
    assert acc.paused is True

    # Post-XOFF in-flight packets enter 8192B headroom
    ok, d_sh, d_hd, _ = acc.admit_packet(4096, pool_free_shared_bytes=57344)
    assert (ok, d_sh, d_hd) == (True, 0, 4096)
    ok, d_sh, d_hd, _ = acc.admit_packet(4096, pool_free_shared_bytes=57344)
    assert (ok, d_sh, d_hd) == (True, 0, 4096)

    # Third post-XOFF packet overflows 8192B headroom and drops!
    ok, _, _, _ = acc.admit_packet(4096, pool_free_shared_bytes=57344)
    assert ok is False
    assert acc.headroom_overflow_drops == 1

    # Drain headroom (8192B): still paused because shared_bytes (8192) > xon (4096)
    _, _, resumed = acc.release_packet(4096)
    assert resumed is False
    _, _, resumed = acc.release_packet(4096)
    assert resumed is False
    assert acc.headroom_bytes == 0
    assert acc.paused is True

    # Drain 4096B from shared -> shared_bytes == 4096 <= xon -> XON RESUME!
    _, _, resumed = acc.release_packet(4096)
    assert resumed is True
    assert acc.paused is False


def test_required_headroom_scaling() -> None:
    hdrm_100g = compute_required_headroom_bytes(100_000, cable_length_m=300.0, mtu_bytes=4096)
    hdrm_400g = compute_required_headroom_bytes(400_000, cable_length_m=300.0, mtu_bytes=4096)
    assert 65_536 < hdrm_100g < 98_304
    assert hdrm_400g > 3 * hdrm_100g


def test_validate_example_sonic_configs() -> None:
    safe_rep = validate_config_db(CONFIGS_DIR / "roce_safe_ecn.json", fanin=8)
    assert safe_rep.valid is True
    assert safe_rep.risk_level == "LOW"
    assert safe_rep.findings == []

    agg_rep = validate_config_db(CONFIGS_DIR / "roce_aggressive_ecn.json", fanin=8)
    assert agg_rep.valid is True
    assert agg_rep.risk_level == "LOW"

    risk_rep = validate_config_db(CONFIGS_DIR / "roce_pfc_deadlock_risk.json", fanin=8)
    assert risk_rep.valid is False
    assert risk_rep.risk_level == "CRITICAL"
    codes = {f.code for f in risk_rep.findings}
    assert "HEADROOM_UNDERPROVISIONED" in codes
    assert "ECN_ABOVE_XOFF_INVERSION" in codes
    assert "PFC_DEADLOCK_WATCHDOG_ABSENT" in codes


def test_parser_rejects_missing_tables() -> None:
    with pytest.raises(ValueError, match="Missing or empty required SONiC CONFIG_DB table"):
        load_config_db({"BUFFER_POOL": {}})
