"""Deterministic packet-level SONiC Shared-Buffer MMU & RoCEv2 DCQCN incast simulator.

Supports two execution backends with identical discrete-event semantics and SplitMix64 PRNG:
  - 'cpp' (default when _libmmu_core.so is available): compiled C++20 shared library via ctypes.
  - 'python': pure-Python reference engine (used as fallback and for bit-exact parity testing).
"""

from __future__ import annotations

import copy
import ctypes
import heapq
import math
import subprocess
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from sonic_ebpf_mmu.config_db import (
    PortConfig,
    SonicConfigDB,
    WredProfile,
    compute_equilibrium_pg_xoff,
    compute_required_headroom_bytes,
    compute_wred_ecn_probability,
    load_config_db,
)


@dataclass(frozen=True)
class DcqcnParams:
    enabled: bool = True
    cnp_interval_us: float = 8.5
    g: float = 0.0625
    initial_alpha: float = 1.0
    min_rate_gbps: float = 1.0
    alpha_update_interval_us: float = 10.0
    rate_increase_interval_us: float = 10.0
    byte_counter_threshold: int = 65536
    fast_recovery_steps: int = 5
    ai_rate_gbps: float = 5.0
    hai_rate_gbps: float = 25.0


@dataclass(frozen=True)
class IncastScenario:
    num_senders: int = 8
    duration_us: float = 2000.0
    packet_size_bytes: int = 4096
    priority: int = 3
    hotspot_port: str = "Ethernet0"
    include_victim_flow: bool = True
    victim_rate_gbps: float = 10.0
    switch_pipeline_ns: float = 500.0
    nic_mac_reaction_ns: float = 1000.0
    pfc_watchdog_timeout_us: float = 1000.0
    sample_interval_us: float = 5.0
    seed: int = 42


@dataclass
class TelemetrySeries:
    time_us: list[float] = field(default_factory=list)
    shared_pool_bytes: list[int] = field(default_factory=list)
    headroom_pool_bytes: list[int] = field(default_factory=list)
    egress_queue_bytes: list[int] = field(default_factory=list)
    paused_pgs: list[int] = field(default_factory=list)
    mean_sender_rate_gbps: list[float] = field(default_factory=list)


@dataclass
class SimulationResult:
    backend: str
    num_senders: int
    duration_us: float
    packet_size_bytes: int
    line_rate_gbps: float

    hotspot_sent_packets: int
    hotspot_delivered_packets: int
    hotspot_delivered_bytes: int
    throughput_gbps: float
    throughput_efficiency_pct: float

    mean_queue_delay_us: float
    p50_queue_delay_us: float
    p99_queue_delay_us: float
    p999_queue_delay_us: float
    max_queue_delay_us: float

    ecn_marked_packets: int
    ecn_mark_ratio: float
    cnp_packets_sent: int
    final_mean_sender_rate_gbps: float

    pfc_pause_frames: int
    pfc_resume_frames: int
    pfc_pause_duty_cycle_pct: float
    max_single_pause_us: float

    peak_shared_pool_bytes: int
    peak_headroom_pool_bytes: int
    peak_egress_queue_bytes: int
    headroom_overflow_drops: int
    ingress_tail_drops: int
    egress_admission_drops: int
    pfc_storm_or_deadlock_triggered: bool

    victim_sent_packets: int
    victim_delivered_packets: int
    victim_achieved_gbps: float
    victim_throughput_ratio: float
    victim_hol_blocking_pct: float
    victim_p99_hol_delay_us: float

    watermarks: dict[str, Any] = field(default_factory=dict)
    timeseries: TelemetrySeries = field(default_factory=TelemetrySeries, repr=False)

    def to_dict(self, include_timeseries: bool = False) -> dict[str, Any]:
        payload = asdict(self)
        if not include_timeseries:
            payload.pop("timeseries", None)
        return payload


@dataclass(frozen=True)
class TuningCandidate:
    green_min_threshold: int
    green_max_threshold: int
    green_drop_probability: float
    throughput_efficiency_pct: float
    p99_queue_delay_us: float
    pfc_pause_frames: int
    pfc_pause_duty_cycle_pct: float
    headroom_overflow_drops: int
    ecn_mark_ratio: float
    feasible_zero_pfc: bool


@dataclass
class TuningResult:
    num_senders: int
    min_throughput_efficiency_pct: float
    baseline_green_min_threshold: int
    baseline_green_max_threshold: int
    baseline_xoff_headroom_bytes: int
    recommended_green_min_threshold: int
    recommended_green_max_threshold: int
    recommended_green_drop_probability: float
    recommended_xoff_headroom_bytes: int
    headroom_was_remediated: bool
    baseline_metrics: dict[str, Any]
    tuned_metrics: dict[str, Any]
    candidates: list[TuningCandidate]
    patched_config_db: dict[str, Any]

    def to_dict(self, include_patched_config: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "num_senders": self.num_senders,
            "min_throughput_efficiency_pct": self.min_throughput_efficiency_pct,
            "baseline_green_min_threshold": self.baseline_green_min_threshold,
            "baseline_green_max_threshold": self.baseline_green_max_threshold,
            "baseline_xoff_headroom_bytes": self.baseline_xoff_headroom_bytes,
            "recommended_green_min_threshold": self.recommended_green_min_threshold,
            "recommended_green_max_threshold": self.recommended_green_max_threshold,
            "recommended_green_drop_probability": self.recommended_green_drop_probability,
            "recommended_xoff_headroom_bytes": self.recommended_xoff_headroom_bytes,
            "headroom_was_remediated": self.headroom_was_remediated,
            "baseline_metrics": self.baseline_metrics,
            "tuned_metrics": self.tuned_metrics,
            "candidates": [asdict(c) for c in self.candidates],
        }
        if include_patched_config:
            result["patched_config_db"] = self.patched_config_db
        return result


# ---------------------------------------------------------------------------
# ctypes binding to compiled C++20 engine (_libmmu_core.so)
# ---------------------------------------------------------------------------


class _SimConfigC(ctypes.Structure):
    _fields_ = [
        ("num_senders", ctypes.c_int32),
        ("include_victim_flow", ctypes.c_int32),
        ("duration_ns", ctypes.c_double),
        ("packet_size_bytes", ctypes.c_int32),
        ("line_rate_gbps", ctypes.c_double),
        ("victim_rate_gbps", ctypes.c_double),
        ("cable_length_m", ctypes.c_double),
        ("switch_pipeline_ns", ctypes.c_double),
        ("nic_mac_reaction_ns", ctypes.c_double),
        ("ing_pool_size_bytes", ctypes.c_int64),
        ("ing_pool_hdrm_cap_bytes", ctypes.c_int64),
        ("pg_guaranteed_bytes", ctypes.c_int64),
        ("pg_use_static_th", ctypes.c_int32),
        ("pg_dynamic_th", ctypes.c_double),
        ("pg_static_th_bytes", ctypes.c_int64),
        ("pg_xon_bytes", ctypes.c_int64),
        ("pg_xon_offset_bytes", ctypes.c_int64),
        ("pg_xoff_hdrm_bytes", ctypes.c_int64),
        ("pfc_enabled", ctypes.c_int32),
        ("eg_pool_size_bytes", ctypes.c_int64),
        ("eg_guaranteed_bytes", ctypes.c_int64),
        ("eg_use_static_th", ctypes.c_int32),
        ("eg_dynamic_th", ctypes.c_double),
        ("eg_static_th_bytes", ctypes.c_int64),
        ("ecn_enabled", ctypes.c_int32),
        ("green_min_bytes", ctypes.c_int64),
        ("green_max_bytes", ctypes.c_int64),
        ("green_drop_prob_pct", ctypes.c_double),
        ("dcqcn_enabled", ctypes.c_int32),
        ("cnp_interval_ns", ctypes.c_double),
        ("dcqcn_g", ctypes.c_double),
        ("initial_alpha", ctypes.c_double),
        ("min_rate_gbps", ctypes.c_double),
        ("alpha_update_interval_ns", ctypes.c_double),
        ("rate_increase_interval_ns", ctypes.c_double),
        ("byte_counter_threshold", ctypes.c_int64),
        ("fast_recovery_steps", ctypes.c_int32),
        ("ai_rate_gbps", ctypes.c_double),
        ("hai_rate_gbps", ctypes.c_double),
        ("pfc_watchdog_timeout_ns", ctypes.c_double),
        ("sample_interval_ns", ctypes.c_double),
        ("seed", ctypes.c_uint64),
    ]


class _SimOutputC(ctypes.Structure):
    _fields_ = [
        ("hotspot_sent_packets", ctypes.c_int64),
        ("hotspot_delivered_packets", ctypes.c_int64),
        ("hotspot_delivered_bytes", ctypes.c_int64),
        ("throughput_gbps", ctypes.c_double),
        ("throughput_efficiency_pct", ctypes.c_double),
        ("mean_queue_delay_us", ctypes.c_double),
        ("p50_queue_delay_us", ctypes.c_double),
        ("p99_queue_delay_us", ctypes.c_double),
        ("p999_queue_delay_us", ctypes.c_double),
        ("max_queue_delay_us", ctypes.c_double),
        ("ecn_marked_packets", ctypes.c_int64),
        ("ecn_mark_ratio", ctypes.c_double),
        ("cnp_packets_sent", ctypes.c_int64),
        ("final_mean_sender_rate_gbps", ctypes.c_double),
        ("pfc_pause_frames", ctypes.c_int64),
        ("pfc_resume_frames", ctypes.c_int64),
        ("pfc_pause_duty_cycle_pct", ctypes.c_double),
        ("max_single_pause_us", ctypes.c_double),
        ("peak_shared_pool_bytes", ctypes.c_int64),
        ("peak_headroom_pool_bytes", ctypes.c_int64),
        ("peak_egress_queue_bytes", ctypes.c_int64),
        ("headroom_overflow_drops", ctypes.c_int64),
        ("ingress_tail_drops", ctypes.c_int64),
        ("egress_admission_drops", ctypes.c_int64),
        ("pfc_storm_or_deadlock_triggered", ctypes.c_int32),
        ("victim_sent_packets", ctypes.c_int64),
        ("victim_delivered_packets", ctypes.c_int64),
        ("victim_achieved_gbps", ctypes.c_double),
        ("victim_throughput_ratio", ctypes.c_double),
        ("victim_hol_blocking_pct", ctypes.c_double),
        ("victim_p99_hol_delay_us", ctypes.c_double),
        ("actual_ts_points", ctypes.c_int32),
    ]


_CPP_LIB: ctypes.CDLL | None = None
_CPP_LOAD_ATTEMPTED = False


def _load_cpp_core() -> ctypes.CDLL | None:
    global _CPP_LIB, _CPP_LOAD_ATTEMPTED
    if _CPP_LOAD_ATTEMPTED:
        return _CPP_LIB
    _CPP_LOAD_ATTEMPTED = True

    pkg_dir = Path(__file__).resolve().parent
    so_path = pkg_dir / "_libmmu_core.so"
    cpp_src = pkg_dir.parent.parent / "csrc" / "mmu_core.cpp"

    if not so_path.exists() and cpp_src.exists():
        try:
            subprocess.run(
                [
                    "g++",
                    "-std=c++20",
                    "-O3",
                    "-shared",
                    "-fPIC",
                    str(cpp_src),
                    "-o",
                    str(so_path),
                ],
                check=True,
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    if not so_path.exists():
        return None

    try:
        lib = ctypes.CDLL(str(so_path))
        lib.run_mmu_simulation_c.argtypes = [
            ctypes.POINTER(_SimConfigC),
            ctypes.POINTER(_SimOutputC),
            ctypes.POINTER(ctypes.c_double),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.POINTER(ctypes.c_int64),
            ctypes.POINTER(ctypes.c_int32),
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_int32,
        ]
        lib.run_mmu_simulation_c.restype = ctypes.c_int32
        _CPP_LIB = lib
    except OSError:
        _CPP_LIB = None
    return _CPP_LIB


# ---------------------------------------------------------------------------
# Pure-Python Reference Engine (SplitMix64 + Discrete-Event Parity Engine)
# ---------------------------------------------------------------------------


class _SplitMix64:
    __slots__ = ("_state",)

    def __init__(self, seed: int) -> None:
        self._state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def next_unit(self) -> float:
        return float(self.next_u64() >> 11) * (1.0 / 9007199254740992.0)


def _percentile_sorted(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = q * float(len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = min(len(sorted_vals) - 1, lo + 1)
    w = pos - float(lo)
    return sorted_vals[lo] * (1.0 - w) + sorted_vals[hi] * w


def _compute_shared_limit_py(
    use_static: bool, static_th: int, dynamic_th: float, free_shared_bytes: int
) -> int:
    if use_static:
        return max(0, static_th)
    if free_shared_bytes <= 0:
        return 0
    return int(math.floor((2.0**dynamic_th) * float(free_shared_bytes)))


def _run_python_engine(c_cfg: _SimConfigC, watermarks: dict[str, Any]) -> SimulationResult:
    rng = _SplitMix64(int(c_cfg.seed))
    pq: list[tuple[float, int, int, int, int, Any]] = []
    seq = 0

    def push_ev(t: float, ev_type: int, target: int, gen: int, pkt: Any = None) -> None:
        nonlocal seq
        heapq.heappush(pq, (t, seq, ev_type, target, gen, pkt))
        seq += 1

    # Event IDs matching C++20 enum
    EV_TX_READY = 0
    EV_NIC_PAUSE = 1
    EV_NIC_RESUME = 2
    EV_ING_ARR = 3
    EV_EG_DEQ = 4
    EV_RX_ARR = 5
    EV_CNP_ARR = 6
    EV_DCQCN_TICK = 7
    EV_SAMPLE = 8

    n_senders = int(c_cfg.num_senders)
    inc_victim = bool(c_cfg.include_victim_flow)
    total_flows = n_senders + (1 if inc_victim else 0)
    duration_ns = float(c_cfg.duration_ns)
    pkt_size = int(c_cfg.packet_size_bytes)
    line_rate = float(c_cfg.line_rate_gbps)
    prop_ns = max(0.0, float(c_cfg.cable_length_m)) * 5.0
    wire_tx_ns = (float(pkt_size) * 8.0) / max(0.1, line_rate)

    pgs = [
        {
            "guar": 0,
            "shared": 0,
            "hdrm": 0,
            "paused": False,
            "xoff_trig": 0,
            "pause_start": 0.0,
            "total_paused": 0.0,
            "max_pause": 0.0,
            "nic_paused": False,
            "pfc_gen": 0,
            "wire_free": 0.0,
        }
        for _ in range(n_senders + 1)
    ]

    flows: list[dict[str, Any]] = []
    for i in range(n_senders):
        flows.append(
            {
                "id": i,
                "ing": i + 1,
                "eg": 0,
                "victim": False,
                "rc": line_rate,
                "rt": line_rate,
                "alpha": 0.0,
                "cnp_rx": 0,
                "last_cnp_ns": -1e18,
                "last_alpha_ns": 0.0,
                "last_inc_ns": 0.0,
                "bytes_inc": 0,
                "inc_stage": 0,
                "stalled": False,
                "want_ns": 0.0,
            }
        )
        jitter = rng.next_unit() * 200.0
        push_ev(jitter, EV_TX_READY, i, 0)
        if c_cfg.dcqcn_enabled:
            tick = min(
                float(c_cfg.alpha_update_interval_ns), float(c_cfg.rate_increase_interval_ns)
            )
            if tick > 0.0:
                push_ev(tick, EV_DCQCN_TICK, i, 0)

    if inc_victim:
        v_rate = min(line_rate, max(0.1, float(c_cfg.victim_rate_gbps)))
        flows.append(
            {
                "id": n_senders,
                "ing": 1,
                "eg": 1,
                "victim": True,
                "rc": v_rate,
                "rt": v_rate,
                "alpha": 0.0,
                "cnp_rx": 0,
                "last_cnp_ns": -1e18,
                "last_alpha_ns": 0.0,
                "last_inc_ns": 0.0,
                "bytes_inc": 0,
                "inc_stage": 0,
                "stalled": False,
                "want_ns": 0.0,
            }
        )
        push_ev(50.0, EV_TX_READY, n_senders, 0)

    max_ts = (
        int(duration_ns / float(c_cfg.sample_interval_ns)) + 4
        if c_cfg.sample_interval_ns > 0.0
        else 0
    )
    if max_ts > 0:
        push_ev(0.0, EV_SAMPLE, 0, 0)

    eg_queues = [
        {"guar": 0, "shared": 0, "total": 0, "busy": False, "fifo": deque()},
        {"guar": 0, "shared": 0, "total": 0, "busy": False, "fifo": deque()},
    ]
    last_cnp_sent = [-1e18] * n_senders

    ing_pool_shared_used = 0
    ing_pool_hdrm_used = 0
    eg_pool_shared_used = 0

    hotspot_sent = 0
    hotspot_deliv = 0
    hotspot_deliv_bytes = 0
    ecn_marked = 0
    cnp_sent = 0
    pfc_pauses = 0
    pfc_resumes = 0
    peak_shared = 0
    peak_hdrm = 0
    peak_eg = 0
    hdrm_drops = 0
    tail_drops = 0
    eg_drops = 0
    victim_sent = 0
    victim_deliv = 0

    hotspot_delays: list[float] = []
    victim_delays: list[float] = []
    ts = TelemetrySeries()

    ecn_mode = "ecn_all" if c_cfg.ecn_enabled else "ecn_none"

    def try_tx(fid: int, now_ns: float, want_ns: float) -> None:
        nonlocal hotspot_sent, victim_sent
        if now_ns >= duration_ns:
            return
        f = flows[fid]
        pg = pgs[f["ing"]]
        if pg["nic_paused"]:
            f["stalled"] = True
            f["want_ns"] = want_ns
            return
        f["stalled"] = False
        tx_start = max(now_ns, pg["wire_free"])
        if tx_start >= duration_ns:
            return
        pg["wire_free"] = tx_start + wire_tx_ns

        pkt = {
            "fid": fid,
            "ing": f["ing"],
            "eg": f["eg"],
            "size": pkt_size,
            "want_ns": want_ns,
            "arr_ns": tx_start + wire_tx_ns + prop_ns,
            "ce": False,
            "eg_guar": 0,
            "eg_shared": 0,
        }
        if f["victim"]:
            victim_sent += 1
        else:
            hotspot_sent += 1
            if c_cfg.dcqcn_enabled and c_cfg.byte_counter_threshold > 0:
                f["bytes_inc"] += pkt_size
                if f["bytes_inc"] >= c_cfg.byte_counter_threshold and f["cnp_rx"] > 0:
                    f["bytes_inc"] = 0
                    f["inc_stage"] += 1
                    if f["inc_stage"] <= c_cfg.fast_recovery_steps:
                        f["rc"] = 0.5 * (f["rc"] + f["rt"])
                    else:
                        inc = (
                            float(c_cfg.hai_rate_gbps)
                            if f["inc_stage"] > c_cfg.fast_recovery_steps + 5
                            else float(c_cfg.ai_rate_gbps)
                        )
                        f["rt"] = min(line_rate, f["rt"] + inc)
                        f["rc"] = 0.5 * (f["rc"] + f["rt"])

        push_ev(pkt["arr_ns"], EV_ING_ARR, f["ing"], 0, pkt)
        rate = max(0.05, float(f["rc"]))
        pacing_ns = (float(pkt_size) * 8.0) / rate
        next_tx = tx_start + max(wire_tx_ns, pacing_ns)
        if next_tx < duration_ns:
            push_ev(next_tx, EV_TX_READY, fid, 0)

    def start_deq(eg_id: int, now_ns: float) -> None:
        nonlocal ecn_marked
        eq = eg_queues[eg_id]
        if eq["busy"] or not eq["fifo"]:
            return
        eq["busy"] = True
        head = eq["fifo"][0]
        if eg_id == 0 and c_cfg.ecn_enabled:
            p_mark = compute_wred_ecn_probability(
                queue_bytes=eq["total"],
                green_min_threshold=int(c_cfg.green_min_bytes),
                green_max_threshold=int(c_cfg.green_max_bytes),
                green_drop_probability=float(c_cfg.green_drop_prob_pct),
                ecn_mode=ecn_mode,
            )
            if p_mark >= 1.0 or (p_mark > 0.0 and rng.next_unit() < p_mark):
                head["ce"] = True
                ecn_marked += 1

        if eg_id == 0:
            hotspot_delays.append(max(0.0, (now_ns - head["arr_ns"]) * 1e-3))
        else:
            victim_delays.append(max(0.0, (now_ns - head["want_ns"]) * 1e-3))

        push_ev(now_ns + wire_tx_ns, EV_EG_DEQ, eg_id, 0)

    drain_cutoff = duration_ns
    while pq:
        now_ns, _seq, ev_type, target, gen, pkt = heapq.heappop(pq)
        if now_ns > drain_cutoff:
            break

        if ev_type == EV_TX_READY:
            if not flows[target]["stalled"]:
                try_tx(target, now_ns, now_ns)

        elif ev_type == EV_NIC_PAUSE:
            pg = pgs[target]
            if gen == pg["pfc_gen"]:
                pg["nic_paused"] = True

        elif ev_type == EV_NIC_RESUME:
            pg = pgs[target]
            if gen == pg["pfc_gen"] and pg["nic_paused"]:
                pg["nic_paused"] = False
                for fid in range(total_flows):
                    f = flows[fid]
                    if f["ing"] == target and f["stalled"]:
                        try_tx(fid, now_ns, f["want_ns"])

        elif ev_type == EV_ING_ARR:
            pg = pgs[pkt["ing"]]
            plen = pkt["size"]
            pool_free_sh = max(0, int(c_cfg.ing_pool_size_bytes) - ing_pool_shared_used)
            pool_free_hd = (
                max(0, int(c_cfg.ing_pool_hdrm_cap_bytes) - ing_pool_hdrm_used)
                if c_cfg.ing_pool_hdrm_cap_bytes >= 0
                else 1 << 60
            )
            admitted = False
            assert_pause = False
            add_g = 0
            add_s = 0
            add_h = 0

            if not c_cfg.pfc_enabled:
                g_room = max(0, int(c_cfg.pg_guaranteed_bytes) - pg["guar"])
                add_g = min(plen, g_room)
                add_s = plen - add_g
                s_lim = _compute_shared_limit_py(
                    bool(c_cfg.pg_use_static_th),
                    int(c_cfg.pg_static_th_bytes),
                    float(c_cfg.pg_dynamic_th),
                    pool_free_sh,
                )
                if add_s == 0 or (pg["shared"] + add_s <= s_lim and add_s <= pool_free_sh):
                    admitted = True
                else:
                    tail_drops += 1
            elif not pg["paused"]:
                g_room = max(0, int(c_cfg.pg_guaranteed_bytes) - pg["guar"])
                add_g = min(plen, g_room)
                need_s = plen - add_g
                s_lim = _compute_shared_limit_py(
                    bool(c_cfg.pg_use_static_th),
                    int(c_cfg.pg_static_th_bytes),
                    float(c_cfg.pg_dynamic_th),
                    pool_free_sh,
                )
                if need_s == 0 or (pg["shared"] + need_s <= s_lim and need_s <= pool_free_sh):
                    add_s = need_s
                    admitted = True
                    post_free = max(0, pool_free_sh - add_s)
                    post_lim = _compute_shared_limit_py(
                        bool(c_cfg.pg_use_static_th),
                        int(c_cfg.pg_static_th_bytes),
                        float(c_cfg.pg_dynamic_th),
                        post_free,
                    )
                    if add_s > 0 and (pg["shared"] + add_s) >= post_lim:
                        assert_pause = True
                else:
                    can_s = max(0, min(pool_free_sh, s_lim - pg["shared"]))
                    add_s = min(need_s, can_s)
                    add_h = need_s - add_s
                    assert_pause = True
                    hd_room = max(0, int(c_cfg.pg_xoff_hdrm_bytes) - pg["hdrm"])
                    if add_h <= min(hd_room, pool_free_hd):
                        admitted = True
                    else:
                        hdrm_drops += 1
                        add_g = add_s = add_h = 0
            else:
                hd_room = max(0, int(c_cfg.pg_xoff_hdrm_bytes) - pg["hdrm"])
                if plen <= min(hd_room, pool_free_hd):
                    add_h = plen
                    admitted = True
                else:
                    hdrm_drops += 1

            if assert_pause and not pg["paused"]:
                pg["paused"] = True
                pg["xoff_trig"] = pg["shared"] + add_s
                pg["pause_start"] = now_ns
                pfc_pauses += 1
                pg["pfc_gen"] += 1
                nic_p_ns = (
                    now_ns
                    + float(c_cfg.switch_pipeline_ns)
                    + prop_ns
                    + float(c_cfg.nic_mac_reaction_ns)
                )
                push_ev(nic_p_ns, EV_NIC_PAUSE, pkt["ing"], pg["pfc_gen"])

            if not admitted:
                continue

            eq = eg_queues[pkt["eg"]]
            eg_free_s = max(0, int(c_cfg.eg_pool_size_bytes) - eg_pool_shared_used)
            eg_g_room = max(0, int(c_cfg.eg_guaranteed_bytes) - eq["guar"])
            use_eg_g = min(plen, eg_g_room)
            need_eg_s = plen - use_eg_g
            eg_s_lim = _compute_shared_limit_py(
                bool(c_cfg.eg_use_static_th),
                int(c_cfg.eg_static_th_bytes),
                float(c_cfg.eg_dynamic_th),
                eg_free_s,
            )
            if need_eg_s > 0 and (need_eg_s > eg_free_s or eq["shared"] + need_eg_s > eg_s_lim):
                eg_drops += 1
                continue

            pg["guar"] += add_g
            pg["shared"] += add_s
            pg["hdrm"] += add_h
            ing_pool_shared_used += add_s
            ing_pool_hdrm_used += add_h

            eq["guar"] += use_eg_g
            eq["shared"] += need_eg_s
            eq["total"] += plen
            eg_pool_shared_used += need_eg_s

            pkt["eg_guar"] = use_eg_g
            pkt["eg_shared"] = need_eg_s

            peak_shared = max(peak_shared, ing_pool_shared_used)
            peak_hdrm = max(peak_hdrm, ing_pool_hdrm_used)
            if pkt["eg"] == 0:
                peak_eg = max(peak_eg, eq["total"])

            eq["fifo"].append(pkt)
            start_deq(pkt["eg"], now_ns)

        elif ev_type == EV_EG_DEQ:
            eq = eg_queues[target]
            eq["busy"] = False
            if not eq["fifo"]:
                continue
            dpkt = eq["fifo"].popleft()
            eq["guar"] -= dpkt["eg_guar"]
            eq["shared"] -= dpkt["eg_shared"]
            eq["total"] -= dpkt["size"]
            eg_pool_shared_used -= dpkt["eg_shared"]

            pg = pgs[dpkt["ing"]]
            rem = dpkt["size"]
            rel_h = min(rem, pg["hdrm"])
            pg["hdrm"] -= rel_h
            ing_pool_hdrm_used -= rel_h
            rem -= rel_h

            rel_s = min(rem, pg["shared"])
            pg["shared"] -= rel_s
            ing_pool_shared_used -= rel_s
            rem -= rel_s

            rel_g = min(rem, pg["guar"])
            pg["guar"] -= rel_g

            if pg["paused"] and pg["hdrm"] == 0:
                resume_th = int(c_cfg.pg_xon_bytes)
                if c_cfg.pg_xon_offset_bytes > 0:
                    resume_th = max(
                        resume_th, max(0, pg["xoff_trig"] - int(c_cfg.pg_xon_offset_bytes))
                    )
                eff_res = min(resume_th, max(0, pg["xoff_trig"] - 1))
                if pg["xoff_trig"] == 0:
                    eff_res = 0
                if pg["shared"] <= eff_res:
                    pg["paused"] = False
                    dur = max(0.0, now_ns - pg["pause_start"])
                    pg["total_paused"] += max(
                        0.0,
                        min(now_ns, duration_ns) - min(pg["pause_start"], duration_ns),
                    )
                    pg["max_pause"] = max(pg["max_pause"], dur)
                    pfc_resumes += 1
                    pg["pfc_gen"] += 1
                    nic_r_ns = (
                        now_ns
                        + float(c_cfg.switch_pipeline_ns)
                        + prop_ns
                        + float(c_cfg.nic_mac_reaction_ns)
                    )
                    push_ev(nic_r_ns, EV_NIC_RESUME, dpkt["ing"], pg["pfc_gen"])

            push_ev(now_ns + prop_ns, EV_RX_ARR, target, 0, dpkt)
            start_deq(target, now_ns)

        elif ev_type == EV_RX_ARR:
            if pkt["eg"] == 0:
                hotspot_deliv += 1
                hotspot_deliv_bytes += pkt["size"]
                if pkt["ce"] and c_cfg.dcqcn_enabled and pkt["fid"] < n_senders:
                    fid = pkt["fid"]
                    if now_ns - last_cnp_sent[fid] >= float(c_cfg.cnp_interval_ns):
                        last_cnp_sent[fid] = now_ns
                        cnp_sent += 1
                        push_ev(
                            now_ns + prop_ns + float(c_cfg.switch_pipeline_ns),
                            EV_CNP_ARR,
                            fid,
                            0,
                        )
            else:
                victim_deliv += 1

        elif ev_type == EV_CNP_ARR:
            f = flows[target]
            if not f["victim"] and c_cfg.dcqcn_enabled:
                if now_ns - f["last_cnp_ns"] < float(c_cfg.cnp_interval_ns):
                    continue
                f["rt"] = f["rc"]
                if f["cnp_rx"] == 0 and c_cfg.initial_alpha > 0.0:
                    f["alpha"] = max(0.0, min(1.0, float(c_cfg.initial_alpha)))
                else:
                    g = float(c_cfg.dcqcn_g)
                    f["alpha"] = (1.0 - g) * f["alpha"] + g
                f["rc"] = max(float(c_cfg.min_rate_gbps), f["rc"] * (1.0 - 0.5 * f["alpha"]))
                f["cnp_rx"] += 1
                f["last_cnp_ns"] = now_ns
                f["last_alpha_ns"] = now_ns
                f["last_inc_ns"] = now_ns
                f["bytes_inc"] = 0
                f["inc_stage"] = 0

        elif ev_type == EV_DCQCN_TICK:
            if now_ns >= duration_ns:
                continue
            f = flows[target]
            if not f["victim"] and c_cfg.dcqcn_enabled and f["cnp_rx"] > 0:
                a_int = float(c_cfg.alpha_update_interval_ns)
                r_int = float(c_cfg.rate_increase_interval_ns)
                if now_ns - f["last_cnp_ns"] >= a_int and now_ns - f["last_alpha_ns"] >= a_int:
                    f["alpha"] *= 1.0 - float(c_cfg.dcqcn_g)
                    f["last_alpha_ns"] = now_ns
                if now_ns - f["last_cnp_ns"] >= r_int and now_ns - f["last_inc_ns"] >= r_int:
                    f["last_inc_ns"] = now_ns
                    f["inc_stage"] += 1
                    if f["inc_stage"] <= c_cfg.fast_recovery_steps:
                        f["rc"] = 0.5 * (f["rc"] + f["rt"])
                    else:
                        inc = (
                            float(c_cfg.hai_rate_gbps)
                            if f["inc_stage"] > c_cfg.fast_recovery_steps + 5
                            else float(c_cfg.ai_rate_gbps)
                        )
                        f["rt"] = min(line_rate, f["rt"] + inc)
                        f["rc"] = 0.5 * (f["rc"] + f["rt"])
            step = max(
                1000.0,
                min(float(c_cfg.alpha_update_interval_ns), float(c_cfg.rate_increase_interval_ns))
                * 0.5,
            )
            if now_ns + step < duration_ns:
                push_ev(now_ns + step, EV_DCQCN_TICK, target, 0)

        elif ev_type == EV_SAMPLE:
            if len(ts.time_us) < max_ts:
                paused_cnt = sum(1 for p in range(1, n_senders + 1) if pgs[p]["paused"])
                mean_r = sum(flows[i]["rc"] for i in range(n_senders)) / float(n_senders)
                ts.time_us.append(now_ns * 1e-3)
                ts.shared_pool_bytes.append(ing_pool_shared_used)
                ts.headroom_pool_bytes.append(ing_pool_hdrm_used)
                ts.egress_queue_bytes.append(eg_queues[0]["total"])
                ts.paused_pgs.append(paused_cnt)
                ts.mean_sender_rate_gbps.append(mean_r)
                if (
                    now_ns + float(c_cfg.sample_interval_ns) <= duration_ns
                    and len(ts.time_us) < max_ts
                ):
                    push_ev(now_ns + float(c_cfg.sample_interval_ns), EV_SAMPLE, 0, 0)

    sum_paused_ns = 0.0
    max_pause_ns = 0.0
    for p in range(1, n_senders + 1):
        pg = pgs[p]
        if pg["paused"] and pg["pause_start"] < duration_ns:
            extra = duration_ns - pg["pause_start"]
            pg["total_paused"] += extra
            pg["max_pause"] = max(pg["max_pause"], extra)
        sum_paused_ns += pg["total_paused"]
        max_pause_ns = max(max_pause_ns, pg["max_pause"])

    duty_pct = (
        max(0.0, min(100.0, 100.0 * sum_paused_ns / (duration_ns * float(n_senders))))
        if duration_ns > 0.0
        else 0.0
    )
    tput_gbps = (float(hotspot_deliv_bytes) * 8.0) / max(1.0, duration_ns)
    tput_eff = max(0.0, min(100.0, 100.0 * tput_gbps / max(0.1, line_rate)))

    if hotspot_delays:
        mean_d = sum(hotspot_delays) / float(len(hotspot_delays))
        hotspot_delays.sort()
        p50_d = _percentile_sorted(hotspot_delays, 0.50)
        p99_d = _percentile_sorted(hotspot_delays, 0.99)
        p999_d = _percentile_sorted(hotspot_delays, 0.999)
        max_d = hotspot_delays[-1]
    else:
        mean_d = p50_d = p99_d = p999_d = max_d = 0.0

    ecn_ratio = float(ecn_marked) / float(hotspot_deliv) if hotspot_deliv > 0 else 0.0
    final_rate = sum(flows[i]["rc"] for i in range(n_senders)) / float(n_senders)

    if inc_victim:
        v_bytes = float(victim_deliv * pkt_size)
        v_gbps = (v_bytes * 8.0) / max(1.0, duration_ns)
        v_ratio = max(0.0, min(1.0, v_gbps / max(0.1, float(c_cfg.victim_rate_gbps))))
        v_hol_pct = max(0.0, min(100.0, 100.0 * (1.0 - v_ratio)))
        victim_delays.sort()
        v_p99 = _percentile_sorted(victim_delays, 0.99)
    else:
        v_gbps = 0.0
        v_ratio = 1.0
        v_hol_pct = 0.0
        v_p99 = 0.0

    wd_exceeded = c_cfg.pfc_watchdog_timeout_ns > 0.0 and max_pause_ns >= float(
        c_cfg.pfc_watchdog_timeout_ns
    )
    storm = duty_pct >= 50.0 and pfc_pauses >= 2 * n_senders
    hdrm_viol = bool(c_cfg.pfc_enabled) and hdrm_drops > 0

    return SimulationResult(
        backend="python",
        num_senders=n_senders,
        duration_us=duration_ns * 1e-3,
        packet_size_bytes=pkt_size,
        line_rate_gbps=line_rate,
        hotspot_sent_packets=hotspot_sent,
        hotspot_delivered_packets=hotspot_deliv,
        hotspot_delivered_bytes=hotspot_deliv_bytes,
        throughput_gbps=tput_gbps,
        throughput_efficiency_pct=tput_eff,
        mean_queue_delay_us=mean_d,
        p50_queue_delay_us=p50_d,
        p99_queue_delay_us=p99_d,
        p999_queue_delay_us=p999_d,
        max_queue_delay_us=max_d,
        ecn_marked_packets=ecn_marked,
        ecn_mark_ratio=ecn_ratio,
        cnp_packets_sent=cnp_sent,
        final_mean_sender_rate_gbps=final_rate,
        pfc_pause_frames=pfc_pauses,
        pfc_resume_frames=pfc_resumes,
        pfc_pause_duty_cycle_pct=duty_pct,
        max_single_pause_us=max_pause_ns * 1e-3,
        peak_shared_pool_bytes=peak_shared,
        peak_headroom_pool_bytes=peak_hdrm,
        peak_egress_queue_bytes=peak_eg,
        headroom_overflow_drops=hdrm_drops,
        ingress_tail_drops=tail_drops,
        egress_admission_drops=eg_drops,
        pfc_storm_or_deadlock_triggered=bool(wd_exceeded or storm or hdrm_viol),
        victim_sent_packets=victim_sent,
        victim_delivered_packets=victim_deliv,
        victim_achieved_gbps=v_gbps,
        victim_throughput_ratio=v_ratio,
        victim_hol_blocking_pct=v_hol_pct,
        victim_p99_hol_delay_us=v_p99,
        watermarks=watermarks,
        timeseries=ts,
    )


def _build_sim_config_c(
    cfg: SonicConfigDB,
    scenario: IncastScenario,
    dcqcn: DcqcnParams,
) -> tuple[_SimConfigC, dict[str, Any]]:
    port_cfg = cfg.ports.get(scenario.hotspot_port, PortConfig(name=scenario.hotspot_port))
    sender_port_name = "Ethernet1" if "Ethernet1" in cfg.ports else scenario.hotspot_port
    sender_port = cfg.ports.get(sender_port_name, port_cfg)

    pg_prof = cfg.resolve_pg_profile(sender_port_name, scenario.priority)
    if pg_prof is None:
        raise ValueError(
            f"No BUFFER_PG profile bound for {sender_port_name} priority {scenario.priority}"
        )
    ing_pool = cfg.buffer_pools.get(pg_prof.pool)
    if ing_pool is None:
        raise ValueError(f"Ingress BUFFER_POOL '{pg_prof.pool}' not found")

    eg_prof = cfg.resolve_egress_profile(scenario.hotspot_port, scenario.priority)
    if eg_prof is not None and eg_prof.pool in cfg.buffer_pools:
        eg_pool = cfg.buffer_pools[eg_prof.pool]
        eg_guar = eg_prof.size
        eg_use_static = 1 if eg_prof.static_th is not None else 0
        eg_dyn = float(eg_prof.dynamic_th or 0.0)
        eg_stat = int(eg_prof.static_th or 0)
    else:
        eg_pool = ing_pool
        eg_guar = pg_prof.size
        eg_use_static = 0
        eg_dyn = 2.0
        eg_stat = 0

    wred = cfg.resolve_wred_profile(scenario.hotspot_port, scenario.priority)
    if wred is None:
        wred = WredProfile(
            name="NONE",
            green_min_threshold=0,
            green_max_threshold=0,
            green_drop_probability=0.0,
            ecn="ecn_none",
        )

    qos = cfg.port_qos_maps.get(sender_port_name)
    pfc_enabled = 1 if (qos is not None and scenario.priority in qos.pfc_enable) else 0

    line_rate_gbps = float(port_cfg.speed_mbps) / 1000.0
    per_pg_xoff = compute_equilibrium_pg_xoff(
        pool_shared_bytes=ing_pool.size,
        pg_guaranteed_bytes=pg_prof.size,
        dynamic_th=pg_prof.dynamic_th,
        static_th=pg_prof.static_th,
        active_fanin_pgs=scenario.num_senders,
    )
    watermarks = {
        "ingress_pool_size_bytes": ing_pool.size,
        "ingress_pool_headroom_cap_bytes": ing_pool.xoff,
        "pg_profile": pg_prof.name,
        "pg_alpha": pg_prof.alpha(),
        "pg_guaranteed_bytes": pg_prof.size,
        "pg_xoff_headroom_bytes": pg_prof.xoff,
        "pg_xon_bytes": pg_prof.xon,
        "per_pg_xoff_at_fanin_bytes": per_pg_xoff,
        "aggregate_xoff_at_fanin_bytes": scenario.num_senders * per_pg_xoff,
        "wred_profile": wred.name,
        "ecn_enabled": wred.ecn_enabled(),
        "green_min_threshold_bytes": wred.green_min_threshold,
        "green_max_threshold_bytes": wred.green_max_threshold,
        "green_drop_probability_pct": wred.green_drop_probability,
    }

    c_cfg = _SimConfigC(
        num_senders=int(scenario.num_senders),
        include_victim_flow=1 if scenario.include_victim_flow else 0,
        duration_ns=float(scenario.duration_us) * 1e3,
        packet_size_bytes=int(scenario.packet_size_bytes),
        line_rate_gbps=line_rate_gbps,
        victim_rate_gbps=float(scenario.victim_rate_gbps),
        cable_length_m=float(sender_port.cable_length_m),
        switch_pipeline_ns=float(scenario.switch_pipeline_ns),
        nic_mac_reaction_ns=float(scenario.nic_mac_reaction_ns),
        ing_pool_size_bytes=int(ing_pool.size),
        ing_pool_hdrm_cap_bytes=int(ing_pool.xoff) if ing_pool.xoff is not None else -1,
        pg_guaranteed_bytes=int(pg_prof.size),
        pg_use_static_th=1 if pg_prof.static_th is not None else 0,
        pg_dynamic_th=float(pg_prof.dynamic_th if pg_prof.dynamic_th is not None else 0.0),
        pg_static_th_bytes=int(pg_prof.static_th if pg_prof.static_th is not None else 0),
        pg_xon_bytes=int(pg_prof.xon),
        pg_xon_offset_bytes=(int(pg_prof.xon_offset) if pg_prof.xon_offset is not None else -1),
        pg_xoff_hdrm_bytes=int(pg_prof.xoff),
        pfc_enabled=pfc_enabled,
        eg_pool_size_bytes=int(eg_pool.size),
        eg_guaranteed_bytes=int(eg_guar),
        eg_use_static_th=eg_use_static,
        eg_dynamic_th=eg_dyn,
        eg_static_th_bytes=eg_stat,
        ecn_enabled=1 if wred.ecn_enabled() else 0,
        green_min_bytes=int(wred.green_min_threshold),
        green_max_bytes=int(wred.green_max_threshold),
        green_drop_prob_pct=float(wred.green_drop_probability),
        dcqcn_enabled=1 if dcqcn.enabled else 0,
        cnp_interval_ns=float(dcqcn.cnp_interval_us) * 1e3,
        dcqcn_g=float(dcqcn.g),
        initial_alpha=float(dcqcn.initial_alpha),
        min_rate_gbps=float(dcqcn.min_rate_gbps),
        alpha_update_interval_ns=float(dcqcn.alpha_update_interval_us) * 1e3,
        rate_increase_interval_ns=float(dcqcn.rate_increase_interval_us) * 1e3,
        byte_counter_threshold=int(dcqcn.byte_counter_threshold),
        fast_recovery_steps=int(dcqcn.fast_recovery_steps),
        ai_rate_gbps=float(dcqcn.ai_rate_gbps),
        hai_rate_gbps=float(dcqcn.hai_rate_gbps),
        pfc_watchdog_timeout_ns=float(scenario.pfc_watchdog_timeout_us) * 1e3,
        sample_interval_ns=float(scenario.sample_interval_us) * 1e3,
        seed=int(scenario.seed),
    )
    return c_cfg, watermarks


def simulate_roce_incast(
    source: SonicConfigDB | str | Path | dict[str, Any],
    scenario: IncastScenario | None = None,
    dcqcn: DcqcnParams | None = None,
    backend: str = "auto",
) -> SimulationResult:
    """Run a deterministic N-to-1 RoCEv2 incast burst through the SONiC MMU model."""
    cfg = source if isinstance(source, SonicConfigDB) else load_config_db(source)
    scen = scenario or IncastScenario()
    dcqcn_cfg = dcqcn or DcqcnParams()

    if scen.num_senders < 1:
        raise ValueError(f"num_senders must be >= 1, got {scen.num_senders}")
    if backend not in {"auto", "cpp", "python"}:
        raise ValueError(f"Unsupported backend: {backend!r}")

    c_cfg, watermarks = _build_sim_config_c(cfg, scen, dcqcn_cfg)

    if backend == "python":
        return _run_python_engine(c_cfg, watermarks)

    lib = _load_cpp_core()
    if lib is None:
        if backend == "cpp":
            raise RuntimeError("Compiled C++20 MMU core (_libmmu_core.so) is unavailable")
        return _run_python_engine(c_cfg, watermarks)

    max_ts = (
        int(scen.duration_us / scen.sample_interval_us) + 4 if scen.sample_interval_us > 0.0 else 0
    )
    ts_time = (ctypes.c_double * max(1, max_ts))()
    ts_sh = (ctypes.c_int64 * max(1, max_ts))()
    ts_hd = (ctypes.c_int64 * max(1, max_ts))()
    ts_eg = (ctypes.c_int64 * max(1, max_ts))()
    ts_pa = (ctypes.c_int32 * max(1, max_ts))()
    ts_rt = (ctypes.c_double * max(1, max_ts))()
    c_out = _SimOutputC()

    rc = lib.run_mmu_simulation_c(
        ctypes.byref(c_cfg),
        ctypes.byref(c_out),
        ts_time,
        ts_sh,
        ts_hd,
        ts_eg,
        ts_pa,
        ts_rt,
        max_ts,
    )
    if rc != 0:
        raise RuntimeError(f"C++20 MMU simulation core failed with code {rc}")

    n_pts = int(c_out.actual_ts_points)
    ts = TelemetrySeries(
        time_us=[float(ts_time[i]) for i in range(n_pts)],
        shared_pool_bytes=[int(ts_sh[i]) for i in range(n_pts)],
        headroom_pool_bytes=[int(ts_hd[i]) for i in range(n_pts)],
        egress_queue_bytes=[int(ts_eg[i]) for i in range(n_pts)],
        paused_pgs=[int(ts_pa[i]) for i in range(n_pts)],
        mean_sender_rate_gbps=[float(ts_rt[i]) for i in range(n_pts)],
    )

    return SimulationResult(
        backend="cpp",
        num_senders=int(c_cfg.num_senders),
        duration_us=float(scen.duration_us),
        packet_size_bytes=int(c_cfg.packet_size_bytes),
        line_rate_gbps=float(c_cfg.line_rate_gbps),
        hotspot_sent_packets=int(c_out.hotspot_sent_packets),
        hotspot_delivered_packets=int(c_out.hotspot_delivered_packets),
        hotspot_delivered_bytes=int(c_out.hotspot_delivered_bytes),
        throughput_gbps=float(c_out.throughput_gbps),
        throughput_efficiency_pct=float(c_out.throughput_efficiency_pct),
        mean_queue_delay_us=float(c_out.mean_queue_delay_us),
        p50_queue_delay_us=float(c_out.p50_queue_delay_us),
        p99_queue_delay_us=float(c_out.p99_queue_delay_us),
        p999_queue_delay_us=float(c_out.p999_queue_delay_us),
        max_queue_delay_us=float(c_out.max_queue_delay_us),
        ecn_marked_packets=int(c_out.ecn_marked_packets),
        ecn_mark_ratio=float(c_out.ecn_mark_ratio),
        cnp_packets_sent=int(c_out.cnp_packets_sent),
        final_mean_sender_rate_gbps=float(c_out.final_mean_sender_rate_gbps),
        pfc_pause_frames=int(c_out.pfc_pause_frames),
        pfc_resume_frames=int(c_out.pfc_resume_frames),
        pfc_pause_duty_cycle_pct=float(c_out.pfc_pause_duty_cycle_pct),
        max_single_pause_us=float(c_out.max_single_pause_us),
        peak_shared_pool_bytes=int(c_out.peak_shared_pool_bytes),
        peak_headroom_pool_bytes=int(c_out.peak_headroom_pool_bytes),
        peak_egress_queue_bytes=int(c_out.peak_egress_queue_bytes),
        headroom_overflow_drops=int(c_out.headroom_overflow_drops),
        ingress_tail_drops=int(c_out.ingress_tail_drops),
        egress_admission_drops=int(c_out.egress_admission_drops),
        pfc_storm_or_deadlock_triggered=bool(c_out.pfc_storm_or_deadlock_triggered),
        victim_sent_packets=int(c_out.victim_sent_packets),
        victim_delivered_packets=int(c_out.victim_delivered_packets),
        victim_achieved_gbps=float(c_out.victim_achieved_gbps),
        victim_throughput_ratio=float(c_out.victim_throughput_ratio),
        victim_hol_blocking_pct=float(c_out.victim_hol_blocking_pct),
        victim_p99_hol_delay_us=float(c_out.victim_p99_hol_delay_us),
        watermarks=watermarks,
        timeseries=ts,
    )


def tune_ecn_watermarks(
    source: SonicConfigDB | str | Path | dict[str, Any],
    num_senders: int = 8,
    duration_us: float = 2000.0,
    min_throughput_efficiency_pct: float = 90.0,
    min_candidates_bytes: list[int] | None = None,
    span_multipliers: list[float] | None = None,
    remediate_headroom: bool = True,
) -> TuningResult:
    """Sweep green_min_threshold / green_max_threshold to eliminate PFC and cut tail delay."""
    cfg = source if isinstance(source, SonicConfigDB) else load_config_db(source)
    raw_base = copy.deepcopy(cfg.raw)

    scen = IncastScenario(
        num_senders=num_senders,
        duration_us=duration_us,
        sample_interval_us=0.0,  # Disable time-series allocation during fast grid search
    )
    baseline_res = simulate_roce_incast(cfg, scenario=scen)

    wred = cfg.resolve_wred_profile(scen.hotspot_port, scen.priority)
    if wred is None:
        wred_name = next(iter(cfg.wred_profiles.keys()))
        wred = cfg.wred_profiles[wred_name]
    else:
        wred_name = wred.name

    sender_port_name = "Ethernet1" if "Ethernet1" in cfg.ports else scen.hotspot_port
    sender_port = cfg.ports.get(sender_port_name, PortConfig(name=sender_port_name))
    pg_prof = cfg.resolve_pg_profile(sender_port_name, scen.priority)
    if pg_prof is None:
        raise ValueError("Cannot tune ECN watermarks without a valid BUFFER_PG lossless profile")
    ing_pool = cfg.buffer_pools[pg_prof.pool]

    req_hdrm = compute_required_headroom_bytes(
        speed_mbps=sender_port.speed_mbps,
        cable_length_m=sender_port.cable_length_m,
        mtu_bytes=sender_port.mtu,
    )
    rec_hdrm = pg_prof.xoff
    hdrm_remediated = False
    if remediate_headroom and pg_prof.xoff < req_hdrm:
        # Round up to 16 KiB boundary for hardware cell alignment
        rec_hdrm = ((req_hdrm + 16383) // 16384) * 16384
        hdrm_remediated = True

    aggregate_xoff = num_senders * compute_equilibrium_pg_xoff(
        pool_shared_bytes=ing_pool.size,
        pg_guaranteed_bytes=pg_prof.size,
        dynamic_th=pg_prof.dynamic_th,
        static_th=pg_prof.static_th,
        active_fanin_pgs=num_senders,
    )

    if min_candidates_bytes is None:
        candidates_kmin = [
            32768,
            65536,
            98304,
            131072,
            196608,
            262144,
            393216,
            524288,
        ]
    else:
        candidates_kmin = sorted({int(x) for x in min_candidates_bytes if int(x) > 0})

    spans = span_multipliers if span_multipliers is not None else [3.0, 4.0]
    drop_prob = 25.0 if wred.green_drop_probability < 15.0 else float(wred.green_drop_probability)

    evaluated: list[TuningCandidate] = []
    best_pair: tuple[TuningCandidate, SimulationResult] | None = None

    for k_min in candidates_kmin:
        if k_min >= int(aggregate_xoff * 0.75):
            continue
        for mult in spans:
            k_max = int(round(k_min * mult / 16384.0)) * 16384
            if k_max <= k_min:
                k_max = k_min + 32768
            if k_max >= int(aggregate_xoff * 0.90):
                continue

            trial_raw = copy.deepcopy(raw_base)
            trial_raw["WRED_PROFILE"][wred_name]["ecn"] = "ecn_all"
            trial_raw["WRED_PROFILE"][wred_name]["green_min_threshold"] = str(k_min)
            trial_raw["WRED_PROFILE"][wred_name]["green_max_threshold"] = str(k_max)
            trial_raw["WRED_PROFILE"][wred_name]["green_drop_probability"] = str(int(drop_prob))
            if hdrm_remediated:
                trial_raw["BUFFER_PROFILE"][pg_prof.name]["xoff"] = str(rec_hdrm)
                pool_entry = trial_raw["BUFFER_POOL"][ing_pool.name]
                if "xoff" in pool_entry and int(pool_entry["xoff"]) < num_senders * rec_hdrm:
                    pool_entry["xoff"] = str(num_senders * rec_hdrm)

            sim_res = simulate_roce_incast(trial_raw, scenario=scen)
            feasible = (
                sim_res.pfc_pause_frames == 0
                and sim_res.headroom_overflow_drops == 0
                and sim_res.throughput_efficiency_pct >= min_throughput_efficiency_pct
            )
            cand = TuningCandidate(
                green_min_threshold=k_min,
                green_max_threshold=k_max,
                green_drop_probability=drop_prob,
                throughput_efficiency_pct=round(sim_res.throughput_efficiency_pct, 3),
                p99_queue_delay_us=round(sim_res.p99_queue_delay_us, 3),
                pfc_pause_frames=sim_res.pfc_pause_frames,
                pfc_pause_duty_cycle_pct=round(sim_res.pfc_pause_duty_cycle_pct, 3),
                headroom_overflow_drops=sim_res.headroom_overflow_drops,
                ecn_mark_ratio=round(sim_res.ecn_mark_ratio, 4),
                feasible_zero_pfc=feasible,
            )
            evaluated.append(cand)

            if best_pair is None:
                best_pair = (cand, sim_res)
            else:
                prev_c, _ = best_pair
                # Lexicographic ranking:
                # 1. Feasible zero-PFC + zero-drop + meets throughput floor
                # 2. Fewer headroom overflow drops
                # 3. Fewer PFC pause frames
                # 4. If feasible, lowest p99 queueing delay; otherwise highest throughput efficiency
                curr_key = (
                    0 if cand.feasible_zero_pfc else 1,
                    cand.headroom_overflow_drops,
                    cand.pfc_pause_frames,
                    cand.p99_queue_delay_us
                    if cand.feasible_zero_pfc
                    else -cand.throughput_efficiency_pct,
                )
                prev_key = (
                    0 if prev_c.feasible_zero_pfc else 1,
                    prev_c.headroom_overflow_drops,
                    prev_c.pfc_pause_frames,
                    prev_c.p99_queue_delay_us
                    if prev_c.feasible_zero_pfc
                    else -prev_c.throughput_efficiency_pct,
                )
                if curr_key < prev_key:
                    best_pair = (cand, sim_res)

    if best_pair is None:
        raise RuntimeError("No valid ECN watermark candidates fell below the pool XOFF ceiling")

    winner, winner_sim = best_pair
    patched = copy.deepcopy(raw_base)
    patched["WRED_PROFILE"][wred_name]["ecn"] = "ecn_all"
    patched["WRED_PROFILE"][wred_name]["green_min_threshold"] = str(winner.green_min_threshold)
    patched["WRED_PROFILE"][wred_name]["green_max_threshold"] = str(winner.green_max_threshold)
    patched["WRED_PROFILE"][wred_name]["green_drop_probability"] = str(
        int(winner.green_drop_probability)
    )
    if hdrm_remediated:
        patched["BUFFER_PROFILE"][pg_prof.name]["xoff"] = str(rec_hdrm)
        pool_entry = patched["BUFFER_POOL"][ing_pool.name]
        if "xoff" in pool_entry and int(pool_entry["xoff"]) < num_senders * rec_hdrm:
            pool_entry["xoff"] = str(num_senders * rec_hdrm)

    return TuningResult(
        num_senders=num_senders,
        min_throughput_efficiency_pct=min_throughput_efficiency_pct,
        baseline_green_min_threshold=wred.green_min_threshold,
        baseline_green_max_threshold=wred.green_max_threshold,
        baseline_xoff_headroom_bytes=pg_prof.xoff,
        recommended_green_min_threshold=winner.green_min_threshold,
        recommended_green_max_threshold=winner.green_max_threshold,
        recommended_green_drop_probability=winner.green_drop_probability,
        recommended_xoff_headroom_bytes=rec_hdrm,
        headroom_was_remediated=hdrm_remediated,
        baseline_metrics=baseline_res.to_dict(include_timeseries=False),
        tuned_metrics=winner_sim.to_dict(include_timeseries=False),
        candidates=evaluated,
        patched_config_db=patched,
    )
