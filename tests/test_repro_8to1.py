"""Regression guard for the README 8:1 incast reproduction (scripts/repro_8to1_incast.py)."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "repro_8to1_incast.py"
_spec = importlib.util.spec_from_file_location("repro_8to1_incast", SCRIPT)
repro = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(repro)


@pytest.fixture(scope="module")
def rows():
    return {r["id"]: r for r in repro.run("auto")}


def test_baseline_ecn_keeps_8to1_pfc_free(rows):
    s1 = rows["S1"]
    assert s1["ecn_mark_pct"] > 0.0
    assert s1["pfc_pauses"] == 0
    assert s1["headroom_drops"] == 0
    assert s1["audit_findings"] == []


def test_headroom_deficit_is_latent_until_pfc_fires(rows):
    s1, s2 = rows["S1"], rows["S2"]
    assert "HEADROOM_UNDERPROVISIONED" in s2["audit_findings"]
    dynamic = (
        "ecn_mark_pct",
        "cnp_sent",
        "pfc_pauses",
        "headroom_drops",
        "egress_util_pct",
        "p99_us",
        "victim_hol_pct",
    )
    assert all(s2[k] == s1[k] for k in dynamic)


def test_slower_feedback_triggers_pfc_with_ecn_active(rows):
    s1, s3 = rows["S1"], rows["S3"]
    assert s3["ecn_mark_pct"] > s1["ecn_mark_pct"]
    assert s3["cnp_sent"] < s1["cnp_sent"]
    assert s3["pfc_pauses"] > 0
    assert s3["headroom_drops"] == 0
    assert s3["victim_hol_pct"] > 10 * s1["victim_hol_pct"]


def test_compound_exposes_headroom_deficit_as_lossless_drops(rows):
    assert rows["S4"]["pfc_pauses"] > 0
    assert rows["S4"]["headroom_drops"] > 0


def test_slower_sender_recovery_removes_s3_pfc(rows):
    # S3's PFC comes from CNP period > sender recovery period, not from CNP spacing alone.
    assert rows["S5"]["pfc_pauses"] == 0
    assert rows["S5"]["headroom_drops"] == 0


def test_readme_table_matches_script_output(rows):
    readme = (SCRIPT.parent.parent / "README.md").read_text(encoding="utf-8")
    assert repro.to_markdown(list(rows.values())) in readme


def test_cpp_and_python_backends_agree_on_repro_table():
    from sonic_ebpf_mmu.mmu_sim import _load_cpp_core

    if _load_cpp_core() is None:
        pytest.skip("C++20 core not built (run `make cpp`)")
    assert repro.run("cpp") == repro.run("python")
