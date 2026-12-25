# AGENTS.md — `sonic-ebpf-mmu`

Agent and contributor reference for `sonic-ebpf-mmu`: a deterministic SONiC `CONFIG_DB` lossless shared-buffer MMU simulator (C++20 + Python parity backend), RoCEv2 DCQCN/PFC analyzer, Linux Traffic Control (`tc`) eBPF ECN marker, and zero-dependency stdio JSON-RPC 2.0 MCP server.

## 1. Repository Layout

- `csrc/mmu_core.cpp` — Compiled C++20 discrete-event SONiC shared-buffer MMU, WRED/ECN, IEEE 802.1Qbb PFC, and RoCEv2 DCQCN engine (`_libmmu_core.so`).
- `csrc/test_mmu_core.cpp` — Standalone native C++20 verification binary for `mmu_core.cpp`.
- `bpf/roce_ecn_mark.c` — Linux `SEC("classifier")` TC eBPF C program marking IPv4/UDP:4791 RoCEv2 `ECT(0)`/`ECT(1)` frames to `CE (0b11)` above a `BPF_MAP_TYPE_ARRAY` queue watermark with RFC 1624 `bpf_l3_csum_replace()`.
- `bpf/test_roce_ecn_mark.c` — Userspace Linux UAPI `__sk_buff` (`MAP_32BIT`) packet verification harness compiled with `gcc` against `<linux/bpf.h>`.
- `src/sonic_ebpf_mmu/config_db.py` — SONiC `CONFIG_DB` parser, dynamic-alpha (`2^dynamic_th`) equilibrium math, cable/NIC in-flight headroom calculator, and static risk auditor.
- `src/sonic_ebpf_mmu/mmu_sim.py` — `ctypes` C++20 bridge, pure-Python reference discrete-event engine (`SplitMix64` parity), and `tune_ecn_watermarks` optimizer.
- `src/sonic_ebpf_mmu/mcp_server.py` — Stdio JSON-RPC 2.0 MCP server supporting both newline-delimited JSON and `Content-Length` framing.
- `src/sonic_ebpf_mmu/cli.py` — `sonic-ebpf-mmu` CLI (`validate`, `simulate`, `tune`, `mcp`).
- `configs/` — Canonical 100G/300m SONiC `CONFIG_DB` fixtures (`roce_safe_ecn.json`, `roce_aggressive_ecn.json`, `roce_pfc_deadlock_risk.json`).
- `scripts/run_sweep_and_plots.py` — Reproduces `results/mmu_sweep.{json,csv}` (`seed=42`) and renders `docs/*.png`.
- `scripts/repro_8to1_incast.py` — One-command 8:1 incast reproduction (`make repro-8to1`): baseline, headroom deficit and sparser CNP feedback (one variable each vs. baseline), their compound, and a recovery-timer control row.
- `tests/` — `pytest` suite covering C++20/Python bit-exact parity, `CONFIG_DB` auditing, BPF UAPI harness execution, CLI subcommands, and MCP stdio end-to-end framing.
- `.github/workflows/ci.yml` — GitHub Actions CI (`python-and-mcp` on Python 3.11/3.12 and `cpp-and-bpf` with `g++`, `clang`, `llvm`, `libbpf-dev`, `linux-headers-generic`).

## 2. Build, Test, and Lint Commands

Run all commands from the repository root:

```bash
# Build C++20 shared library (_libmmu_core.so) and BPF UAPI test harness (+ BPF ELF if clang is present)
make all

# Compile and run standalone C++20 MMU engine test binary (-std=c++20 -Wall -Wextra -Werror)
make cpp-test

# Compile and run Linux UAPI TC eBPF packet verification harness (-Wall -Wextra -Werror)
make -C bpf test

# Cross-compile BPF ELF object explicitly (requires clang + multiarch/kernel UAPI headers)
CPATH="/usr/include/$(uname -m)-linux-gnu" clang -O2 -target bpf -Wall -Wextra -Werror -c bpf/roce_ecn_mark.c -o /tmp/roce_ecn_mark.o

# Run full verification suite (C++20 build + C++20 test + BPF UAPI test + pytest)
make test
PYTHONPATH=src pytest -v

# Run Ruff linter and formatter checks
make lint
ruff check .
ruff format --check .
```

## 3. MCP Server Tools (`sonic_ebpf_mmu.mcp_server`)

Start over stdio via `sonic-ebpf-mmu-mcp` (installed) or `PYTHONPATH=src python3 -m sonic_ebpf_mmu.mcp_server`.

1. `validate_sonic_config_db(config_db, fanin=8)`
   - Audits `BUFFER_POOL`, `BUFFER_PROFILE`, `BUFFER_PG`, `WRED_PROFILE`, `PORT_QOS_MAP`, `CABLE_LENGTH`, and `PFC_WD`.
   - Emits findings such as `HEADROOM_UNDERPROVISIONED`, `SHARED_HEADROOM_POOL_UNDERSIZED`, `ECN_ABOVE_XOFF_INVERSION`, `ECN_MAX_ABOVE_AGGREGATE_XOFF`, `PFC_HYSTERESIS_INVERTED`, `HIGH_ALPHA_SHARED_POOL_MONOPOLY`, and `PFC_DEADLOCK_WATCHDOG_ABSENT`.
2. `simulate_roce_incast(config_db, num_senders=8, duration_us=2000.0, packet_size_bytes=4096, include_victim_flow=True, victim_rate_gbps=10.0, seed=42)`
   - Runs a deterministic packet-level $N$-to-1 RoCEv2 burst and returns structured telemetry (`throughput_efficiency_pct`, `p50/p99/p999` queueing delay, `ecn_mark_ratio`, `cnp_packets_sent`, `pfc_pause_frames`, `pfc_pause_duty_cycle_pct`, `headroom_overflow_drops`, `victim_hol_blocking_pct`, `pfc_storm_or_deadlock_triggered`).
3. `tune_ecn_watermarks(config_db, num_senders=8, duration_us=2000.0, min_throughput_efficiency_pct=90.0, remediate_headroom=True, include_patched_config=True)`
   - Sweeps `WRED_PROFILE` `green_min_threshold` / `green_max_threshold` below the $N$-port aggregate dynamic XOFF ceiling (and raises under-provisioned PG `xoff` / pool `xoff` headroom to cover physical cable + MAC reaction flight bytes) to avoid PFC pauses and drops inside the model at minimal `p99` latency, returning a candidate `patched_config_db` that must be validated on hardware.

## 4. Core Architecture Invariants

- **Dynamic Alpha Threshold**: For SONiC `BUFFER_PROFILE.dynamic_th`, $\alpha = 2^{\text{dynamic\_th}}$ and instantaneous PG shared limit is $T = \lfloor \alpha \cdot \text{FreeSharedBytes} \rfloor$. Under $N$ symmetric active ingress PGs, per-PG equilibrium shared quota is $\frac{\alpha}{1 + N\alpha} \cdot \text{PoolSize}$.
- **Ingress PG Headroom & PFC Hysteresis**: Packets fill PG guaranteed `size` first, then shared pool up to $T$. Crossing $T$ asserts IEEE 802.1Qbb PFC XOFF; frames already in flight across fiber propagation + switch pipeline + NIC MAC pause reaction must fit inside `profile.xoff` (and optional `pool.xoff`), or `headroom_overflow_drops` increments. PFC XON resumes only when `headroom_bytes == 0` and `shared_bytes <= profile.xon`.
- **WRED/ECN vs. XOFF Ordering**: `WRED_PROFILE.green_min_threshold` must sit strictly below the $N$-to-1 aggregate XOFF ceiling so egress dequeue ECN CE marking triggers receiver CNPs and sender DCQCN rate cuts before ingress PGs saturate into PFC pause storms and victim-flow Head-of-Line (HoL) blocking.
- **C++20 / Python Parity**: Any change to `csrc/mmu_core.cpp` must preserve bit-exact event ordering and `SplitMix64` PRNG parity with the pure-Python backend in `src/sonic_ebpf_mmu/mmu_sim.py` (`tests/test_mmu_sim.py::test_cpp_and_python_backends_exact_parity`).
- **Benchmark Data Integrity**: Never hand-edit benchmark numbers in `README.md`; every table figure must match `results/mmu_sweep.json` produced by `scripts/run_sweep_and_plots.py` (`seed=42`), and the 8:1 reproduction table must match the output of `scripts/repro_8to1_incast.py` (checked by `tests/test_repro_8to1.py`).

## 5. Honest Scope Boundaries

- **Userspace MMU Software Model**: Models SONiC shared-buffer MMU admission, dynamic-alpha contention, PFC XOFF/XON headroom hysteresis, dequeue WRED/ECN, and DCQCN-style sender control (control equations after Zhu et al., SIGCOMM 2015; default timers are this repo's microburst-scale choices, not the paper's) in deterministic discrete-event userspace simulation; it does not program switch ASIC SAI drivers and has not been calibrated against hardware counters.
- **Linux TC eBPF Classifier**: `bpf/roce_ecn_mark.c` is verified via both a `gcc` Linux UAPI packet harness (`bpf/test_roce_ecn_mark.c`, covering VLAN/IPv4/UDP:4791 parsing, RFC 3168 ECN transitions, bounds-check bailout paths in userspace, and RFC 1624 checksum updates) and `clang -O2 -target bpf` ELF object compilation in CI. The in-kernel verifier, live kernel `tc filter` attachment (`CAP_BPF` / `CAP_NET_ADMIN`), and any switch ASIC datapath are not exercised.
