"""SONiC CONFIG_DB lossless MMU parser, threshold math, PG headroom accounting, and auditor.

Implements public SONiC CONFIG_DB tables:
  - BUFFER_POOL (ingress_lossless_pool, egress_lossless_pool, size, mode, optional xoff)
  - BUFFER_PROFILE (pool, size, dynamic_th, static_th, xon, xon_offset, xoff)
  - BUFFER_PG (port|priority-group -> ingress BUFFER_PROFILE)
  - BUFFER_QUEUE / QUEUE (optional port|queue -> egress BUFFER_PROFILE and WRED_PROFILE)
  - WRED_PROFILE (green_min_threshold, green_max_threshold, green_drop_probability, ecn)
  - PORT_QOS_MAP (pfc_enable, dscp_to_tc_map, tc_to_pg_map, tc_to_queue_map, wred_profile)
  - PORT / CABLE_LENGTH / PFC_WD (optional physical link & watchdog metadata)
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REQUIRED_TABLES = (
    "BUFFER_POOL",
    "BUFFER_PROFILE",
    "BUFFER_PG",
    "WRED_PROFILE",
    "PORT_QOS_MAP",
)

ECN_ENABLED_MODES = frozenset({"ecn_all", "ecn_green", "ecn_green_yellow", "ecn_all_colors"})

_REF_PATTERN = re.compile(r"^\[[^|\]]+\|([^\]]+)\]$")
_ETH_NUM_PATTERN = re.compile(r"^Ethernet(\d+)$")


def _normalize_ref(value: Any) -> str:
    """Normalize SONiC table reference ('[TABLE|name]' or 'name') to plain 'name'."""
    text = str(value).strip()
    match = _REF_PATTERN.match(text)
    return match.group(1).strip() if match else text


def _parse_int(value: Any, field_name: str, allow_zero: bool = True) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid integer for {field_name}: {value!r}") from exc
    if (allow_zero and parsed < 0) or (not allow_zero and parsed <= 0):
        bound = ">= 0" if allow_zero else "> 0"
        raise ValueError(f"Expected {field_name} {bound}, got {parsed}")
    return parsed


def _parse_float(value: Any, field_name: str) -> float:
    try:
        parsed = float(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid numeric value for {field_name}: {value!r}") from exc
    if not math.isfinite(parsed):
        raise ValueError(f"Non-finite numeric value for {field_name}: {value!r}")
    return parsed


def _expand_priorities(spec: str) -> tuple[int, ...]:
    """Expand SONiC priority/PG specification such as '3', '3-4', or '3,4'."""
    priorities: set[int] = set()
    for token in str(spec).split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            lo_str, hi_str = part.split("-", maxsplit=1)
            lo = _parse_int(lo_str, "priority_range_start")
            hi = _parse_int(hi_str, "priority_range_end")
            if hi < lo or hi > 7:
                raise ValueError(f"Invalid IEEE 802.1Qbb priority range: {spec!r}")
            priorities.update(range(lo, hi + 1))
        else:
            prio = _parse_int(part, "priority")
            if prio > 7:
                raise ValueError(f"Invalid IEEE 802.1Qbb priority (>7): {prio}")
            priorities.add(prio)
    return tuple(sorted(priorities))


def _expand_ports(spec: str, known_ports: dict[str, Any]) -> tuple[str, ...]:
    """Expand SONiC port key ('Ethernet0', 'Ethernet0,Ethernet4', 'Ethernet0-Ethernet15')."""
    ports: list[str] = []
    for token in str(spec).split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            start_str, end_str = part.split("-", maxsplit=1)
            m_start = _ETH_NUM_PATTERN.match(start_str.strip())
            m_end = _ETH_NUM_PATTERN.match(end_str.strip())
            if not (m_start and m_end):
                raise ValueError(f"Invalid port range specification: {spec!r}")
            lo, hi = int(m_start.group(1)), int(m_end.group(1))
            if hi < lo:
                raise ValueError(f"Reversed port range specification: {spec!r}")
            candidates = [f"Ethernet{i}" for i in range(lo, hi + 1)]
            if known_ports:
                filtered = [p for p in candidates if p in known_ports]
                ports.extend(filtered if filtered else candidates)
            else:
                ports.extend(candidates)
        else:
            ports.append(part)
    return tuple(dict.fromkeys(ports))


def compute_dynamic_alpha(dynamic_th: int | float) -> float:
    """Compute SONiC/Broadcom dynamic buffer scaling factor alpha = 2^(dynamic_th).

    Negative dynamic_th values yield fractional powers of two (e.g., -2 -> 0.25, -1 -> 0.5),
    0 yields 1.0, and positive integers yield >1 multiples (e.g., 1 -> 2.0, 2 -> 4.0).
    """
    return float(2.0 ** float(dynamic_th))


def compute_dynamic_threshold(free_shared_bytes: int, dynamic_th: int | float) -> int:
    """Compute dynamic shared buffer limit T = floor(alpha * free_shared_buffer)."""
    if free_shared_bytes <= 0:
        return 0
    alpha = compute_dynamic_alpha(dynamic_th)
    return int(math.floor(alpha * float(free_shared_bytes)))


def compute_equilibrium_pg_xoff(
    pool_shared_bytes: int,
    pg_guaranteed_bytes: int,
    dynamic_th: int | float | None,
    static_th: int | None,
    active_fanin_pgs: int = 1,
) -> int:
    """Compute per-PG total occupancy (guaranteed + shared) at XOFF under N symmetric active PGs.

    Under dynamic threshold mode, each of N contending PGs reaches shared occupancy S where:
        S = alpha * (pool_shared - N * S)  ==>  S = (alpha * pool_shared) / (1 + N * alpha)
    """
    n_pgs = max(1, int(active_fanin_pgs))
    shared_pool = max(0, int(pool_shared_bytes))
    if static_th is not None:
        per_pg_shared = min(int(static_th), shared_pool // n_pgs)
    elif dynamic_th is not None:
        alpha = compute_dynamic_alpha(dynamic_th)
        per_pg_shared = int(math.floor((alpha * shared_pool) / (1.0 + n_pgs * alpha)))
    else:
        per_pg_shared = 0
    return int(pg_guaranteed_bytes) + max(0, per_pg_shared)


def compute_wred_ecn_probability(
    queue_bytes: int,
    green_min_threshold: int,
    green_max_threshold: int,
    green_drop_probability: float,
    ecn_mode: str = "ecn_all",
) -> float:
    """Compute SONiC/DCQCN piecewise-linear ECN CE marking probability at egress queue depth Q.

    - For Q <= K_min: P = 0.0
    - For K_min < Q < K_max: P = P_max * (Q - K_min) / (K_max - K_min), where P_max = prob_pct / 100
    - For Q >= K_max: P = 1.0 (100% ECN CE clamp above K_max)
    """
    if str(ecn_mode).strip().lower() not in ECN_ENABLED_MODES:
        return 0.0
    if green_max_threshold <= green_min_threshold:
        return 1.0 if queue_bytes >= green_min_threshold else 0.0
    if queue_bytes <= green_min_threshold:
        return 0.0
    if queue_bytes >= green_max_threshold:
        return 1.0
    p_max = max(0.0, min(1.0, float(green_drop_probability) / 100.0))
    fraction = (float(queue_bytes) - float(green_min_threshold)) / (
        float(green_max_threshold) - float(green_min_threshold)
    )
    return p_max * fraction


def compute_required_headroom_bytes(
    speed_mbps: int,
    cable_length_m: float,
    mtu_bytes: int = 4096,
    nic_mac_reaction_ns: float = 1000.0,
    switch_pipeline_ns: float = 1000.0,
    safety_factor: float = 1.15,
) -> int:
    """Compute minimum IEEE 802.1Qbb PG XOFF headroom bytes to absorb post-XOFF in-flight frames.

    Accounts for:
      - Two-way optical fiber propagation delay (2 * L * 5.0 ns/m in silica SMF/MMF)
      - Switch MMU XOFF detection + MAC pause generation pipeline delay
      - Upstream NIC MAC pause reaction latency
      - Two wire frames (currently serializing sender MTU + 64B pause frame / serialization margin)
    """
    bytes_per_ns = (float(speed_mbps) * 1e6) / (8.0 * 1e9)
    fiber_rtt_ns = 2.0 * max(0.0, float(cable_length_m)) * 5.0
    reaction_window_ns = fiber_rtt_ns + float(switch_pipeline_ns) + float(nic_mac_reaction_ns)
    raw_bytes = reaction_window_ns * bytes_per_ns + 2.0 * float(mtu_bytes)
    return int(math.ceil(raw_bytes * float(safety_factor)))


@dataclass(frozen=True)
class PortConfig:
    name: str
    speed_mbps: int = 100000
    mtu: int = 4096
    cable_length_m: float = 300.0


@dataclass(frozen=True)
class BufferPool:
    name: str
    size: int
    pool_type: str  # "ingress" or "egress"
    mode: str  # "dynamic" or "static"
    xoff: int | None = None


@dataclass(frozen=True)
class BufferProfile:
    name: str
    pool: str
    size: int
    dynamic_th: float | None = None
    static_th: int | None = None
    xon: int = 0
    xon_offset: int | None = None
    xoff: int = 0

    def alpha(self) -> float | None:
        if self.dynamic_th is None:
            return None
        return compute_dynamic_alpha(self.dynamic_th)

    def shared_threshold_bytes(self, free_shared_bytes: int) -> int:
        if self.static_th is not None:
            return self.static_th
        if self.dynamic_th is not None:
            return compute_dynamic_threshold(free_shared_bytes, self.dynamic_th)
        return 0

    def admissible_pg_bytes(self, free_shared_bytes: int) -> int:
        return self.size + self.shared_threshold_bytes(free_shared_bytes)

    def resume_shared_threshold_bytes(self, xoff_trigger_shared_bytes: int) -> int:
        if self.xon_offset is not None and self.xon_offset > 0:
            return max(self.xon, max(0, xoff_trigger_shared_bytes - self.xon_offset))
        return self.xon


@dataclass(frozen=True)
class BufferPgBinding:
    port: str
    priorities: tuple[int, ...]
    profile: str


@dataclass(frozen=True)
class WredProfile:
    name: str
    green_min_threshold: int
    green_max_threshold: int
    green_drop_probability: float
    ecn: str = "ecn_all"

    def ecn_enabled(self) -> bool:
        return self.ecn.strip().lower() in ECN_ENABLED_MODES

    def marking_probability(self, queue_bytes: int) -> float:
        return compute_wred_ecn_probability(
            queue_bytes=queue_bytes,
            green_min_threshold=self.green_min_threshold,
            green_max_threshold=self.green_max_threshold,
            green_drop_probability=self.green_drop_probability,
            ecn_mode=self.ecn,
        )


@dataclass(frozen=True)
class PortQosMap:
    port: str
    pfc_enable: tuple[int, ...] = ()
    wred_profile: str | None = None
    dscp_to_tc_map: str | None = None
    tc_to_pg_map: str | None = None
    tc_to_queue_map: str | None = None


@dataclass
class PgBufferAccountant:
    """Stateful SONiC ingress Priority Group (PG) buffer + headroom hysteresis tracker."""

    profile: BufferProfile
    guaranteed_bytes: int = 0
    shared_bytes: int = 0
    headroom_bytes: int = 0
    paused: bool = False
    xoff_trigger_shared_bytes: int = 0
    pause_assertions: int = 0
    resume_assertions: int = 0
    headroom_overflow_drops: int = 0

    @property
    def total_bytes(self) -> int:
        return self.guaranteed_bytes + self.shared_bytes + self.headroom_bytes

    def admit_packet(
        self,
        pkt_bytes: int,
        pool_free_shared_bytes: int,
        pool_free_headroom_bytes: int | None = None,
    ) -> tuple[bool, int, int, bool]:
        """Attempt to admit pkt_bytes into this PG.

        Returns (admitted, delta_pool_shared_bytes, delta_pool_headroom_bytes, newly_paused).
        """
        newly_paused = False
        if not self.paused:
            guaranteed_room = max(0, self.profile.size - self.guaranteed_bytes)
            use_guaranteed = min(pkt_bytes, guaranteed_room)
            need_shared = pkt_bytes - use_guaranteed

            shared_limit = self.profile.shared_threshold_bytes(pool_free_shared_bytes)
            if need_shared == 0 or (
                self.shared_bytes + need_shared <= shared_limit
                and need_shared <= pool_free_shared_bytes
            ):
                self.guaranteed_bytes += use_guaranteed
                self.shared_bytes += need_shared
                # Check if reaching the threshold asserts XOFF immediately after admission
                remaining_free = max(0, pool_free_shared_bytes - need_shared)
                post_limit = self.profile.shared_threshold_bytes(remaining_free)
                if need_shared > 0 and self.shared_bytes >= post_limit:
                    self.paused = True
                    self.xoff_trigger_shared_bytes = self.shared_bytes
                    self.pause_assertions += 1
                    newly_paused = True
                return True, need_shared, 0, newly_paused

            # Crossing shared limit: fill remaining admissible shared slice and spill to headroom
            admissible_shared = max(
                0,
                min(pool_free_shared_bytes, shared_limit - self.shared_bytes),
            )
            use_shared = min(need_shared, admissible_shared)
            need_hdrm = need_shared - use_shared

            hdrm_cap = self.profile.xoff - self.headroom_bytes
            if pool_free_headroom_bytes is not None:
                hdrm_cap = min(hdrm_cap, pool_free_headroom_bytes)

            self.paused = True
            self.xoff_trigger_shared_bytes = self.shared_bytes + use_shared
            self.pause_assertions += 1
            newly_paused = True

            if need_hdrm > hdrm_cap:
                self.headroom_overflow_drops += 1
                return False, 0, 0, newly_paused

            self.guaranteed_bytes += use_guaranteed
            self.shared_bytes += use_shared
            self.headroom_bytes += need_hdrm
            return True, use_shared, need_hdrm, newly_paused

        # Already in PFC PAUSE (XOFF): post-XOFF in-flight packets must fit strictly inside headroom
        hdrm_cap = self.profile.xoff - self.headroom_bytes
        if pool_free_headroom_bytes is not None:
            hdrm_cap = min(hdrm_cap, pool_free_headroom_bytes)
        if pkt_bytes > hdrm_cap:
            self.headroom_overflow_drops += 1
            return False, 0, 0, False

        self.headroom_bytes += pkt_bytes
        return True, 0, pkt_bytes, False

    def release_packet(self, pkt_bytes: int) -> tuple[int, int, bool]:
        """Release pkt_bytes when dequeued at egress; drains headroom -> shared -> guaranteed.

        Returns (released_shared_bytes, released_headroom_bytes, newly_resumed).
        """
        rem = pkt_bytes
        rel_hdrm = min(rem, self.headroom_bytes)
        self.headroom_bytes -= rel_hdrm
        rem -= rel_hdrm

        rel_shared = min(rem, self.shared_bytes)
        self.shared_bytes -= rel_shared
        rem -= rel_shared

        rel_guar = min(rem, self.guaranteed_bytes)
        self.guaranteed_bytes -= rel_guar

        newly_resumed = False
        if self.paused and self.headroom_bytes == 0:
            resume_th = self.profile.resume_shared_threshold_bytes(self.xoff_trigger_shared_bytes)
            # Enforce non-degenerate hysteresis if xon >= xoff_trigger_shared_bytes
            effective_resume_th = min(resume_th, max(0, self.xoff_trigger_shared_bytes - 1))
            if self.xoff_trigger_shared_bytes == 0:
                effective_resume_th = 0
            if self.shared_bytes <= effective_resume_th:
                self.paused = False
                self.resume_assertions += 1
                newly_resumed = True

        return rel_shared, rel_hdrm, newly_resumed


@dataclass(frozen=True)
class SonicConfigDB:
    ports: dict[str, PortConfig]
    buffer_pools: dict[str, BufferPool]
    buffer_profiles: dict[str, BufferProfile]
    buffer_pgs: list[BufferPgBinding]
    buffer_queues: list[BufferPgBinding]
    queue_wred_bindings: dict[tuple[str, int], str]
    wred_profiles: dict[str, WredProfile]
    port_qos_maps: dict[str, PortQosMap]
    pfc_wd_enabled: bool = False
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def resolve_pg_profile(self, port: str, priority: int) -> BufferProfile | None:
        for binding in self.buffer_pgs:
            if binding.port == port and priority in binding.priorities:
                return self.buffer_profiles.get(binding.profile)
        return None

    def resolve_egress_profile(self, port: str, priority: int) -> BufferProfile | None:
        for binding in self.buffer_queues:
            if binding.port == port and priority in binding.priorities:
                return self.buffer_profiles.get(binding.profile)
        for prof in self.buffer_profiles.values():
            pool = self.buffer_pools.get(prof.pool)
            if pool and pool.pool_type == "egress":
                return prof
        return None

    def resolve_wred_profile(self, port: str, priority: int) -> WredProfile | None:
        q_wred = self.queue_wred_bindings.get((port, priority))
        if q_wred and q_wred in self.wred_profiles:
            return self.wred_profiles[q_wred]
        qos = self.port_qos_maps.get(port)
        if qos and qos.wred_profile and qos.wred_profile in self.wred_profiles:
            return self.wred_profiles[qos.wred_profile]
        if len(self.wred_profiles) == 1:
            return next(iter(self.wred_profiles.values()))
        return None

    def lossless_ports_and_priorities(self) -> list[tuple[str, int]]:
        pairs: list[tuple[str, int]] = []
        for port_name, qos in sorted(self.port_qos_maps.items()):
            for prio in qos.pfc_enable:
                pairs.append((port_name, prio))
        return pairs


@dataclass(frozen=True)
class ValidationFinding:
    code: str
    severity: str  # "INFO" | "WARNING" | "ERROR" | "CRITICAL"
    component: str
    message: str
    remediation: str


@dataclass(frozen=True)
class ValidationReport:
    valid: bool
    risk_level: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    fanin_audited: int
    metrics: dict[str, Any]
    findings: list[ValidationFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "risk_level": self.risk_level,
            "fanin_audited": self.fanin_audited,
            "metrics": self.metrics,
            "findings": [asdict(f) for f in self.findings],
        }


def load_config_db(source: str | Path | dict[str, Any]) -> SonicConfigDB:
    """Load and parse a SONiC CONFIG_DB JSON file, JSON string, or dictionary."""
    if isinstance(source, dict):
        data = source
    elif isinstance(source, Path):
        data = json.loads(source.read_text(encoding="utf-8"))
    elif isinstance(source, str):
        stripped = source.lstrip()
        if stripped.startswith("{"):
            data = json.loads(source)
        else:
            data = json.loads(Path(source).read_text(encoding="utf-8"))
    else:
        raise TypeError(f"Unsupported CONFIG_DB source type: {type(source)!r}")

    if not isinstance(data, dict):
        raise ValueError("SONiC CONFIG_DB root must be a JSON object")

    for table in REQUIRED_TABLES:
        if table not in data or not isinstance(data[table], dict) or not data[table]:
            raise ValueError(f"Missing or empty required SONiC CONFIG_DB table: {table}")

    # Parse optional CABLE_LENGTH
    cable_lengths: dict[str, float] = {}
    raw_cables = data.get("CABLE_LENGTH", {})
    if isinstance(raw_cables, dict):
        for _profile_group, mapping in raw_cables.items():
            if isinstance(mapping, dict):
                for port_name, length_str in mapping.items():
                    clean_len = str(length_str).strip().lower().rstrip("m")
                    cable_lengths[port_name] = _parse_float(clean_len, f"CABLE_LENGTH.{port_name}")

    # Parse optional PORT table
    ports: dict[str, PortConfig] = {}
    raw_ports = data.get("PORT", {})
    if isinstance(raw_ports, dict):
        for port_name, attrs in raw_ports.items():
            if not isinstance(attrs, dict):
                continue
            speed = _parse_int(attrs.get("speed", 100000), f"PORT.{port_name}.speed", False)
            mtu = _parse_int(attrs.get("mtu", 4096), f"PORT.{port_name}.mtu", False)
            cable_m = cable_lengths.get(port_name, 300.0)
            ports[port_name] = PortConfig(
                name=port_name,
                speed_mbps=speed,
                mtu=mtu,
                cable_length_m=cable_m,
            )

    # Parse BUFFER_POOL
    buffer_pools: dict[str, BufferPool] = {}
    for pool_name, attrs in data["BUFFER_POOL"].items():
        if not isinstance(attrs, dict):
            raise ValueError(f"BUFFER_POOL.{pool_name} must be an object")
        size = _parse_int(attrs.get("size"), f"BUFFER_POOL.{pool_name}.size", False)
        pool_type = str(attrs.get("type", "ingress")).strip().lower()
        if pool_type not in {"ingress", "egress", "both"}:
            raise ValueError(f"Invalid BUFFER_POOL.{pool_name}.type: {pool_type!r}")
        mode = str(attrs.get("mode", "dynamic")).strip().lower()
        if mode not in {"dynamic", "static"}:
            raise ValueError(f"Invalid BUFFER_POOL.{pool_name}.mode: {mode!r}")
        xoff = (
            _parse_int(attrs["xoff"], f"BUFFER_POOL.{pool_name}.xoff")
            if "xoff" in attrs and attrs["xoff"] is not None
            else None
        )
        buffer_pools[pool_name] = BufferPool(
            name=pool_name,
            size=size,
            pool_type=pool_type,
            mode=mode,
            xoff=xoff,
        )

    # Parse BUFFER_PROFILE
    buffer_profiles: dict[str, BufferProfile] = {}
    for prof_name, attrs in data["BUFFER_PROFILE"].items():
        if not isinstance(attrs, dict):
            raise ValueError(f"BUFFER_PROFILE.{prof_name} must be an object")
        if "pool" not in attrs:
            raise ValueError(f"BUFFER_PROFILE.{prof_name} missing 'pool'")
        pool_ref = _normalize_ref(attrs["pool"])
        size = _parse_int(attrs.get("size", 0), f"BUFFER_PROFILE.{prof_name}.size")
        dynamic_th = (
            _parse_float(attrs["dynamic_th"], f"BUFFER_PROFILE.{prof_name}.dynamic_th")
            if "dynamic_th" in attrs and attrs["dynamic_th"] is not None
            else None
        )
        static_th = (
            _parse_int(attrs["static_th"], f"BUFFER_PROFILE.{prof_name}.static_th")
            if "static_th" in attrs and attrs["static_th"] is not None
            else None
        )
        if dynamic_th is None and static_th is None:
            raise ValueError(
                f"BUFFER_PROFILE.{prof_name} must specify either 'dynamic_th' or 'static_th'"
            )
        xon = _parse_int(attrs.get("xon", 0), f"BUFFER_PROFILE.{prof_name}.xon")
        xon_offset = (
            _parse_int(attrs["xon_offset"], f"BUFFER_PROFILE.{prof_name}.xon_offset")
            if "xon_offset" in attrs and attrs["xon_offset"] is not None
            else None
        )
        xoff = _parse_int(attrs.get("xoff", 0), f"BUFFER_PROFILE.{prof_name}.xoff")
        buffer_profiles[prof_name] = BufferProfile(
            name=prof_name,
            pool=pool_ref,
            size=size,
            dynamic_th=dynamic_th,
            static_th=static_th,
            xon=xon,
            xon_offset=xon_offset,
            xoff=xoff,
        )

    # Parse BUFFER_PG
    buffer_pgs: list[BufferPgBinding] = []
    for key, attrs in data["BUFFER_PG"].items():
        if "|" not in key or not isinstance(attrs, dict) or "profile" not in attrs:
            raise ValueError(f"Invalid BUFFER_PG entry: {key!r}")
        port_spec, prio_spec = key.split("|", maxsplit=1)
        prof_ref = _normalize_ref(attrs["profile"])
        priorities = _expand_priorities(prio_spec)
        for port_name in _expand_ports(port_spec, ports):
            if port_name not in ports:
                ports[port_name] = PortConfig(
                    name=port_name,
                    cable_length_m=cable_lengths.get(port_name, 300.0),
                )
            buffer_pgs.append(
                BufferPgBinding(port=port_name, priorities=priorities, profile=prof_ref)
            )

    # Parse optional BUFFER_QUEUE
    buffer_queues: list[BufferPgBinding] = []
    raw_bq = data.get("BUFFER_QUEUE", {})
    if isinstance(raw_bq, dict):
        for key, attrs in raw_bq.items():
            if "|" not in key or not isinstance(attrs, dict) or "profile" not in attrs:
                continue
            port_spec, prio_spec = key.split("|", maxsplit=1)
            prof_ref = _normalize_ref(attrs["profile"])
            priorities = _expand_priorities(prio_spec)
            for port_name in _expand_ports(port_spec, ports):
                buffer_queues.append(
                    BufferPgBinding(port=port_name, priorities=priorities, profile=prof_ref)
                )

    # Parse WRED_PROFILE
    wred_profiles: dict[str, WredProfile] = {}
    for wred_name, attrs in data["WRED_PROFILE"].items():
        if not isinstance(attrs, dict):
            raise ValueError(f"WRED_PROFILE.{wred_name} must be an object")
        g_min = _parse_int(
            attrs.get("green_min_threshold"), f"WRED_PROFILE.{wred_name}.green_min_threshold"
        )
        g_max = _parse_int(
            attrs.get("green_max_threshold"), f"WRED_PROFILE.{wred_name}.green_max_threshold"
        )
        g_prob = _parse_float(
            attrs.get("green_drop_probability", 10),
            f"WRED_PROFILE.{wred_name}.green_drop_probability",
        )
        if g_prob < 0.0 or g_prob > 100.0:
            raise ValueError(
                f"WRED_PROFILE.{wred_name}.green_drop_probability must be in [0, 100], got {g_prob}"
            )
        ecn = str(attrs.get("ecn", "ecn_all")).strip().lower()
        wred_profiles[wred_name] = WredProfile(
            name=wred_name,
            green_min_threshold=g_min,
            green_max_threshold=g_max,
            green_drop_probability=g_prob,
            ecn=ecn,
        )

    # Parse optional QUEUE table for per-(port, queue) WRED bindings
    queue_wred_bindings: dict[tuple[str, int], str] = {}
    raw_queue = data.get("QUEUE", {})
    if isinstance(raw_queue, dict):
        for key, attrs in raw_queue.items():
            if "|" not in key or not isinstance(attrs, dict) or "wred_profile" not in attrs:
                continue
            port_spec, prio_spec = key.split("|", maxsplit=1)
            wred_ref = _normalize_ref(attrs["wred_profile"])
            for port_name in _expand_ports(port_spec, ports):
                for prio in _expand_priorities(prio_spec):
                    queue_wred_bindings[(port_name, prio)] = wred_ref

    # Parse PORT_QOS_MAP
    port_qos_maps: dict[str, PortQosMap] = {}
    for port_spec, attrs in data["PORT_QOS_MAP"].items():
        if not isinstance(attrs, dict):
            raise ValueError(f"PORT_QOS_MAP.{port_spec} must be an object")
        pfc_str = str(attrs.get("pfc_enable", "")).strip()
        pfc_prios = _expand_priorities(pfc_str) if pfc_str else ()
        wred_ref = (
            _normalize_ref(attrs["wred_profile"])
            if "wred_profile" in attrs and attrs["wred_profile"] is not None
            else None
        )
        dscp_map = _normalize_ref(attrs["dscp_to_tc_map"]) if "dscp_to_tc_map" in attrs else None
        tc_pg_map = _normalize_ref(attrs["tc_to_pg_map"]) if "tc_to_pg_map" in attrs else None
        tc_q_map = _normalize_ref(attrs["tc_to_queue_map"]) if "tc_to_queue_map" in attrs else None
        for port_name in _expand_ports(port_spec, ports):
            if port_name not in ports:
                ports[port_name] = PortConfig(
                    name=port_name,
                    cable_length_m=cable_lengths.get(port_name, 300.0),
                )
            port_qos_maps[port_name] = PortQosMap(
                port=port_name,
                pfc_enable=pfc_prios,
                wred_profile=wred_ref,
                dscp_to_tc_map=dscp_map,
                tc_to_pg_map=tc_pg_map,
                tc_to_queue_map=tc_q_map,
            )

    # Check optional PFC_WD table
    pfc_wd_enabled = False
    raw_wd = data.get("PFC_WD", {})
    if isinstance(raw_wd, dict):
        for key, attrs in raw_wd.items():
            if not isinstance(attrs, dict):
                continue
            if key == "GLOBAL" or attrs.get("action") or attrs.get("detection_time"):
                pfc_wd_enabled = True

    return SonicConfigDB(
        ports=ports,
        buffer_pools=buffer_pools,
        buffer_profiles=buffer_profiles,
        buffer_pgs=buffer_pgs,
        buffer_queues=buffer_queues,
        queue_wred_bindings=queue_wred_bindings,
        wred_profiles=wred_profiles,
        port_qos_maps=port_qos_maps,
        pfc_wd_enabled=pfc_wd_enabled,
        raw=data,
    )


def validate_config_db(
    source: SonicConfigDB | str | Path | dict[str, Any],
    fanin: int = 8,
) -> ValidationReport:
    """Audit SONiC CONFIG_DB for headroom deficits, ECN-above-XOFF inversion, and deadlock risk."""
    cfg = source if isinstance(source, SonicConfigDB) else load_config_db(source)
    findings: list[ValidationFinding] = []
    n_fanin = max(2, int(fanin))

    # 1. Referential integrity checks
    for prof in cfg.buffer_profiles.values():
        if prof.pool not in cfg.buffer_pools:
            findings.append(
                ValidationFinding(
                    code="DANGLING_BUFFER_POOL_REF",
                    severity="CRITICAL",
                    component=f"BUFFER_PROFILE.{prof.name}",
                    message=f"References non-existent BUFFER_POOL '{prof.pool}'.",
                    remediation="Define the referenced pool in BUFFER_POOL.",
                )
            )

    for binding in cfg.buffer_pgs:
        if binding.profile not in cfg.buffer_profiles:
            findings.append(
                ValidationFinding(
                    code="DANGLING_BUFFER_PROFILE_REF",
                    severity="CRITICAL",
                    component=f"BUFFER_PG.{binding.port}",
                    message=f"References non-existent BUFFER_PROFILE '{binding.profile}'.",
                    remediation="Define the referenced profile in BUFFER_PROFILE.",
                )
            )

    for wred in cfg.wred_profiles.values():
        if wred.green_max_threshold <= wred.green_min_threshold:
            findings.append(
                ValidationFinding(
                    code="INVALID_WRED_THRESHOLD_ORDER",
                    severity="ERROR",
                    component=f"WRED_PROFILE.{wred.name}",
                    message=(
                        f"green_max_threshold ({wred.green_max_threshold} B) <= "
                        f"green_min_threshold ({wred.green_min_threshold} B)."
                    ),
                    remediation=(
                        "Set green_max_threshold strictly greater than green_min_threshold."
                    ),
                )
            )

    lossless_pairs = cfg.lossless_ports_and_priorities()
    if not lossless_pairs:
        findings.append(
            ValidationFinding(
                code="NO_PFC_LOSSLESS_PRIORITIES",
                severity="WARNING",
                component="PORT_QOS_MAP",
                message="No ports have pfc_enable configured for lossless RoCEv2 priorities.",
                remediation="Enable PFC on RoCEv2 lossless priorities (typically '3' or '3,4').",
            )
        )

    audited_metrics: dict[str, Any] = {}
    checked_pg_profiles: set[tuple[str, int, str]] = set()

    for port_name, prio in lossless_pairs:
        port_cfg = cfg.ports.get(port_name, PortConfig(name=port_name))
        pg_prof = cfg.resolve_pg_profile(port_name, prio)
        if pg_prof is None:
            findings.append(
                ValidationFinding(
                    code="MISSING_LOSSLESS_BUFFER_PG",
                    severity="CRITICAL",
                    component=f"BUFFER_PG.{port_name}|{prio}",
                    message=(
                        f"PFC is enabled on {port_name} priority {prio}, "
                        "but no BUFFER_PG profile is bound."
                    ),
                    remediation="Bind a lossless BUFFER_PROFILE with XOFF headroom in BUFFER_PG.",
                )
            )
            continue

        pool = cfg.buffer_pools.get(pg_prof.pool)
        if pool is None:
            continue

        wred = cfg.resolve_wred_profile(port_name, prio)
        dedup_key = (
            pg_prof.name,
            port_cfg.speed_mbps,
            wred.name if wred is not None else "NONE",
        )
        if dedup_key in checked_pg_profiles:
            continue
        checked_pg_profiles.add(dedup_key)

        req_hdrm = compute_required_headroom_bytes(
            speed_mbps=port_cfg.speed_mbps,
            cable_length_m=port_cfg.cable_length_m,
            mtu_bytes=port_cfg.mtu,
        )
        single_pg_xoff = compute_equilibrium_pg_xoff(
            pool_shared_bytes=pool.size,
            pg_guaranteed_bytes=pg_prof.size,
            dynamic_th=pg_prof.dynamic_th,
            static_th=pg_prof.static_th,
            active_fanin_pgs=1,
        )
        fanin_pg_xoff = compute_equilibrium_pg_xoff(
            pool_shared_bytes=pool.size,
            pg_guaranteed_bytes=pg_prof.size,
            dynamic_th=pg_prof.dynamic_th,
            static_th=pg_prof.static_th,
            active_fanin_pgs=n_fanin,
        )
        aggregate_fanin_xoff = n_fanin * fanin_pg_xoff
        alpha_val = pg_prof.alpha()

        audited_metrics[pg_prof.name] = {
            "pool": pool.name,
            "pool_size_bytes": pool.size,
            "pool_headroom_cap_bytes": pool.xoff,
            "port_speed_mbps": port_cfg.speed_mbps,
            "cable_length_m": port_cfg.cable_length_m,
            "alpha": alpha_val,
            "pg_guaranteed_bytes": pg_prof.size,
            "configured_headroom_bytes": pg_prof.xoff,
            "required_headroom_bytes": req_hdrm,
            "single_pg_xoff_bytes": single_pg_xoff,
            "per_pg_xoff_at_fanin_bytes": fanin_pg_xoff,
            "aggregate_xoff_at_fanin_bytes": aggregate_fanin_xoff,
            "xon_bytes": pg_prof.xon,
            "wred_profile": wred.name if wred else None,
            "ecn_enabled": wred.ecn_enabled() if wred else False,
            "ecn_min_bytes": wred.green_min_threshold if wred else None,
            "ecn_max_bytes": wred.green_max_threshold if wred else None,
        }

        # Check A: Headroom under-provisioning
        if pg_prof.xoff < req_hdrm:
            deficit = req_hdrm - pg_prof.xoff
            findings.append(
                ValidationFinding(
                    code="HEADROOM_UNDERPROVISIONED",
                    severity="CRITICAL",
                    component=f"BUFFER_PROFILE.{pg_prof.name}",
                    message=(
                        f"Configured PG XOFF headroom ({pg_prof.xoff} B) is {deficit} B below "
                        f"the physical in-flight requirement ({req_hdrm} B) for "
                        f"{port_cfg.speed_mbps // 1000}G over {port_cfg.cable_length_m:.0f}m fiber "
                        f"(MTU {port_cfg.mtu} B). Post-XOFF frames will drop."
                    ),
                    remediation=(
                        f"Increase BUFFER_PROFILE.{pg_prof.name}.xoff to >= {req_hdrm} bytes."
                    ),
                )
            )

        if pool.xoff is not None and pool.xoff < n_fanin * req_hdrm:
            findings.append(
                ValidationFinding(
                    code="SHARED_HEADROOM_POOL_UNDERSIZED",
                    severity="ERROR",
                    component=f"BUFFER_POOL.{pool.name}",
                    message=(
                        f"Shared headroom pool xoff ({pool.xoff} B) cannot hold {n_fanin} "
                        f"simultaneously paused ingress PGs ({n_fanin * req_hdrm} B required)."
                    ),
                    remediation=(
                        f"Increase BUFFER_POOL.{pool.name}.xoff to >= {n_fanin * req_hdrm} bytes."
                    ),
                )
            )

        # Check B: ECN-above-XOFF inversion
        if wred is None or not wred.ecn_enabled():
            findings.append(
                ValidationFinding(
                    code="ECN_DISABLED_ON_LOSSLESS",
                    severity="CRITICAL",
                    component=f"PORT_QOS_MAP.{port_name}",
                    message="PFC lossless priority has no active ECN WRED_PROFILE bound.",
                    remediation="Bind a WRED_PROFILE with ecn='ecn_all' below the PG XOFF limit.",
                )
            )
        else:
            if wred.green_min_threshold >= aggregate_fanin_xoff:
                findings.append(
                    ValidationFinding(
                        code="ECN_ABOVE_XOFF_INVERSION",
                        severity="CRITICAL",
                        component=f"WRED_PROFILE.{wred.name}",
                        message=(
                            f"ECN green_min_threshold ({wred.green_min_threshold} B) exceeds or "
                            f"equals the {n_fanin}-to-1 aggregate XOFF ceiling "
                            f"({aggregate_fanin_xoff} B). Ingress PGs assert PFC PAUSE before "
                            "a single ECN CE packet is marked."
                        ),
                        remediation=(
                            f"Lower green_min_threshold well below {fanin_pg_xoff} B "
                            f"(e.g., 64 KiB - 256 KiB) so DCQCN reacts before XOFF."
                        ),
                    )
                )
            elif wred.green_min_threshold >= single_pg_xoff:
                findings.append(
                    ValidationFinding(
                        code="ECN_ABOVE_SINGLE_PG_XOFF",
                        severity="ERROR",
                        component=f"WRED_PROFILE.{wred.name}",
                        message=(
                            f"ECN green_min_threshold ({wred.green_min_threshold} B) >= single-PG "
                            f"XOFF threshold ({single_pg_xoff} B); 1-to-1 / low-fanin bursts pause "
                            "before ECN marking starts."
                        ),
                        remediation=f"Lower green_min_threshold below {single_pg_xoff // 2} B.",
                    )
                )

            if wred.green_max_threshold >= aggregate_fanin_xoff:
                findings.append(
                    ValidationFinding(
                        code="ECN_MAX_ABOVE_AGGREGATE_XOFF",
                        severity="ERROR",
                        component=f"WRED_PROFILE.{wred.name}",
                        message=(
                            f"ECN green_max_threshold ({wred.green_max_threshold} B) >= "
                            f"{n_fanin}-to-1 aggregate XOFF ceiling ({aggregate_fanin_xoff} B); "
                            "100% CE clamping never engages before PFC saturation."
                        ),
                        remediation=(
                            f"Set green_max_threshold <= {int(aggregate_fanin_xoff * 0.5)} B."
                        ),
                    )
                )

        # Check C: Hysteresis & PFC Deadlock / Pause-Storm risk
        fanin_shared_xoff = max(0, fanin_pg_xoff - pg_prof.size)
        if pg_prof.xon >= fanin_shared_xoff and fanin_shared_xoff > 0:
            findings.append(
                ValidationFinding(
                    code="PFC_HYSTERESIS_INVERTED",
                    severity="ERROR",
                    component=f"BUFFER_PROFILE.{pg_prof.name}",
                    message=(
                        f"PG xon resume threshold ({pg_prof.xon} B) >= {n_fanin}-to-1 per-PG "
                        f"shared XOFF level ({fanin_shared_xoff} B), causing rapid XOFF/XON "
                        "pause frame oscillation storms."
                    ),
                    remediation=(
                        f"Set BUFFER_PROFILE.{pg_prof.name}.xon <= "
                        f"{max(16384, fanin_shared_xoff // 4)} B."
                    ),
                )
            )

        if alpha_val is not None and alpha_val >= 4.0:
            monopoly_pct = 100.0 * (n_fanin * alpha_val) / (1.0 + n_fanin * alpha_val)
            findings.append(
                ValidationFinding(
                    code="HIGH_ALPHA_SHARED_POOL_MONOPOLY",
                    severity="WARNING",
                    component=f"BUFFER_PROFILE.{pg_prof.name}",
                    message=(
                        f"dynamic_th={pg_prof.dynamic_th:g} (alpha={alpha_val:g}) allows an "
                        f"{n_fanin}-port incast to lock {monopoly_pct:.1f}% of {pool.name}, "
                        "elevating multi-hop cyclic PFC deadlock risk."
                    ),
                    remediation="Use dynamic_th in [-2, 0] (alpha 0.25 to 1.0) on lossless PGs.",
                )
            )

    has_critical_or_error = any(f.severity in {"CRITICAL", "ERROR"} for f in findings)
    if has_critical_or_error and not cfg.pfc_wd_enabled:
        findings.append(
            ValidationFinding(
                code="PFC_DEADLOCK_WATCHDOG_ABSENT",
                severity="ERROR",
                component="PFC_WD",
                message=(
                    "High-risk PFC pause-storm / buffer-exhaustion configuration has no "
                    "SONiC PFC_WD deadlock watchdog configured."
                ),
                remediation=(
                    "Enable SONiC PFC_WD (e.g., detection_time=200ms, action='drop') and fix "
                    "ECN/headroom watermarks."
                ),
            )
        )

    severities = {f.severity for f in findings}
    if "CRITICAL" in severities:
        risk_level = "CRITICAL"
    elif "ERROR" in severities:
        risk_level = "HIGH"
    elif "WARNING" in severities:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    valid = not any(f.severity in {"CRITICAL", "ERROR"} for f in findings)
    return ValidationReport(
        valid=valid,
        risk_level=risk_level,
        fanin_audited=n_fanin,
        metrics=audited_metrics,
        findings=findings,
    )
