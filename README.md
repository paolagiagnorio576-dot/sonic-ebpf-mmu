# `sonic-ebpf-mmu`

**Pre-flight SONiC `CONFIG_DB` lossless shared-buffer MMU digital twin (C++20), RoCEv2 DCQCN/PFC microburst simulator, Linux TC eBPF ECN marker, and stdio MCP server.**

AI RoCEv2 fabrics (Mixture-of-Experts All-to-All and disaggregated KV-Cache $N$-to-1 incast) collapse into IEEE 802.1Qbb PFC pause storms, lossless headroom drops, and innocent victim-flow Head-of-Line (HoL) blocking whenever SONiC `WRED_PROFILE` ECN watermarks invert above dynamic `BUFFER_PG` XOFF ceilings or PG `xoff` headroom under-provisions cable+MAC flight bytes. `sonic-ebpf-mmu` detects, simulates, and auto-tunes those misconfigurations offline in milliseconds (`results/mmu_sweep.json`, seed `42`):

| SONiC `CONFIG_DB` Profile (100G, 4096B MTU, 300m SMF, 2.0 ms) | Fan-In | Egress Util | `p99` Delay | ECN Mark | PFC Pauses (Duty) | Headroom Drops | Victim HoL Loss |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`roce_safe_ecn.json`** *(8 MiB pool, α=0.5, ECN 192–768 KiB, hdrm 128 KiB)* | **8:1** | **93.4%** | **272.3 us** | 76.1% | **0** (0.0%) | **0** | **0.7%** |
| **`roce_safe_ecn.json`** *(absorbs 1.6 Tbps -> 100 Gbps first-RTT burst)* | **16:1** | **99.5%** | **609.0 us** | 87.7% | **6** (11.1%) | **0** | **0.2%** |
| **`roce_aggressive_ecn.json`** *(ECN 32–128 KiB, shallow low-latency queue)* | **8:1** | 72.6% | **115.9 us** | 80.0% | **0** (0.0%) | **0** | **0.5%** |
| **`roce_aggressive_ecn.json`** *(zero PFC even under 16:1 cold-start burst)* | **16:1** | 82.8% | **290.3 us** | 86.4% | **0** (0.0%) | **0** | **0.5%** |
| **`roce_pfc_deadlock_risk.json`** *(ECN 4.5 MiB > XOFF, hdrm 32 KiB < 81.3 KiB)* | **8:1** | 99.8% | 356.3 us | **0.0%** | **75** (**85.0%**) | **347** | **81.8%** |
| **`roce_pfc_deadlock_risk.json`** *(severe pause storm + lossless packet drops)* | **16:1** | 99.8% | 382.8 us | **0.1%** | **507** (**89.8%**) | **2,909** | **91.2%** |
| **Auto-Tuned `roce_pfc_deadlock_risk`** *(`tune_ecn_watermarks`: 192–576 KiB, hdrm 80 KiB)* | **8:1** | **91.3%** | **255.8 us** | 77.9% | **0** (0.0%) | **0** | **0.7%** |

```bash
make all && make test                                                                        # 1. Build C++20 MMU engine & run C++/BPF/pytest checks
PYTHONPATH=src python3 -m sonic_ebpf_mmu.cli validate configs/roce_pfc_deadlock_risk.json    # 2. Audit SONiC CONFIG_DB for ECN & headroom hazards
PYTHONPATH=src python3 -m sonic_ebpf_mmu.cli tune configs/roce_pfc_deadlock_risk.json --senders 8  # 3. Auto-tune ECN watermarks & PG XOFF headroom
```

![ECN vs PFC Tradeoff](docs/ecn_vs_pfc_tradeoff.png)

![Shared Buffer Occupancy Trajectory](docs/shared_buffer_occupancy.png)

---

## Architecture: SONiC `CONFIG_DB` to MMU, WRED/ECN, PFC/DCQCN & MCP Agent

```mermaid
flowchart LR
    subgraph CFG["SONiC CONFIG_DB"]
        DB["BUFFER_POOL / BUFFER_PROFILE / BUFFER_PG / WRED_PROFILE / PFC_WD"]
    end

    subgraph MMU["Ingress PG & Shared-Buffer MMU (C++20 + Python Parity)"]
        SRC["RoCEv2 Senders 1..N + Victim Flow (100G, UDP 4791, ECT0)"]
        PG["Ingress BUFFER_PG: Guaranteed Min + Dynamic Alpha T = 2^th * FreeShared"]
        HDRM["Post-XOFF Headroom (profile.xoff / pool.xoff Flight Budget)"]
    end

    subgraph LOOP["WRED/ECN + IEEE 802.1Qbb PFC + DCQCN Loop"]
        EG["Egress Dequeue WRED/ECN Marker + TC eBPF Classifier (bpf/roce_ecn_mark.c)"]
        PFC["PFC XOFF/XON Pause Backpressure (Victim HoL Probe)"]
        RX["RoCEv2 Receiver CNP -> Sender DCQCN Rate Cut & HAI Recovery"]
    end

    subgraph AGENT["CLI & Stdio JSON-RPC 2.0 MCP Agent"]
        TOOLS["validate_sonic_config_db / simulate_roce_incast / tune_ecn_watermarks"]
        PATCH["Patched Zero-PFC SONiC CONFIG_DB + Sweep Telemetry"]
    end

    DB --> PG
    DB --> EG
    DB --> TOOLS
    SRC --> PG
    PG -->|"Below T"| EG
    PG -->|"Crosses T"| HDRM
    HDRM -->|"Asserts XOFF"| PFC
    PFC -->|"Pauses Ingress PG"| SRC
    HDRM -->|"Admitted Cells"| EG
    EG -->|"IPv4 ECN = CE (0b11)"| RX
    RX -->|"CNP Rate Cut"| SRC
    EG -->|"Queue & ECN Telemetry"| TOOLS
    PFC -->|"Pause & Drop Telemetry"| TOOLS
    TOOLS --> PATCH
    PATCH -.->|"Remediated Watermarks"| DB
```

---

## Full 3x3 Measured Benchmark Sweep (100 Gbps Ports, 4096B Frames, 300m Fiber, 2.0 ms Burst)

All metrics below are generated reproducibly by `python3 scripts/run_sweep_and_plots.py` and stored verbatim in [`results/mmu_sweep.json`](results/mmu_sweep.json) and [`results/mmu_sweep.csv`](results/mmu_sweep.csv) (`seed = 42`):

| SONiC `CONFIG_DB` Profile | Fan-In | Egress Util (%) | `p50` Delay (us) | `p99` Delay (us) | `p999` Delay (us) | ECN Mark (%) | PFC Pauses | PFC Duty (%) | Headroom Drops | Victim HoL Loss (%) | Storm / Deadlock |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`roce_safe_ecn.json`** | 4-to-1 | 82.9% | 65.0 | 145.0 | 146.3 | 58.8% | **0** | 0.0% | **0** | 1.0% | `False` |
| *(8 MiB pool, $\alpha=0.5$, ECN 192–768 KiB, XOFF hdrm 128 KiB)* | 8-to-1 | **93.4%** | 121.8 | 272.3 | 274.1 | 76.1% | **0** | 0.0% | **0** | 0.7% | `False` |
| | 16-to-1 | **99.5%** | 174.3 | 609.0 | 612.9 | 87.7% | **6** | 11.1% | **0** | 0.2% | `False` |
| **`roce_aggressive_ecn.json`** | 4-to-1 | 65.7% | **28.9** | **59.4** | **60.4** | 75.5% | **0** | 0.0% | **0** | 0.9% | `False` |
| *(8 MiB pool, $\alpha=0.5$, ECN 32–128 KiB, XOFF hdrm 128 KiB)* | 8-to-1 | 72.6% | **40.9** | **115.9** | **117.5** | 80.0% | **0** | 0.0% | **0** | 0.5% | `False` |
| | 16-to-1 | 82.8% | **51.9** | **290.3** | **291.9** | 86.4% | **0** | 0.0% | **0** | 0.5% | `False` |
| **`roce_pfc_deadlock_risk.json`** | 4-to-1 | 99.8% | 194.4 | 327.8 | 331.3 | **0.0%** | **24** | **72.6%** | **121** | **74.9%** | **`True`** |
| *(4 MiB pool, $\alpha=4.0$, ECN 4.5–6.0 MiB > XOFF, hdrm 32 KiB)* | 8-to-1 | 99.8% | 273.1 | 356.3 | 357.6 | **0.0%** | **75** | **85.0%** | **347** | **81.8%** | **`True`** |
| | 16-to-1 | 99.8% | 375.6 | 382.8 | 383.1 | **0.1%** | **507** | **89.8%** | **2,909** | **91.2%** | **`True`** |

### Key Engineering Takeaways

- **Balanced ECN (`roce_safe_ecn.json`)**: Keeps 4-to-1 and 8-to-1 bursts 100% PFC-free at **93.4%** link efficiency (`8-to-1`), and under extreme 16-to-1 synchronized cold-start (`1.6 Tbps -> 100 Gbps`) absorbs the first-RTT transient with just **6** brief PFC pauses and **0 packet drops** because its `128 KiB` (`131,072 B`) PG `xoff` headroom exceeds the `81,296 B` (`~79.4 KiB`) physical 100G/300m flight budget.
- **Aggressive ECN (`roce_aggressive_ecn.json`)**: Cuts `p99` switch queueing latency by **2.1x–2.4x** (`115.9 us` vs `272.3 us` at 8-to-1; `290.3 us` vs `609.0 us` at 16-to-1) and eliminates PFC pauses even at 16-to-1, at the classic shallow-buffer DCQCN tradeoff of **16.7–20.8 percentage points lower link utilization** due to queue underflow during rate cuts.
- **ECN-Above-XOFF Inversion (`roce_pfc_deadlock_risk.json`)**: Because `green_min_threshold` (`4,718,592 B` = `4.5 MiB`) exceeds the 8-port aggregate XOFF ceiling (`4,198,272 B` = `~4.00 MiB`), DCQCN receives **0.0%** ECN marks on 4-to-1 and 8-to-1 bursts. Senders blast at 100 Gbps into XOFF, overflowing the under-provisioned `32 KiB` (`32,768 B`) headroom (**121 to 2,909 dropped lossless packets**), triggering a **72.6%–89.8% PFC pause storm**, and starving an innocent 10 Gbps victim flow sharing `Ethernet1|PG3` toward an uncongested egress port by **74.9%–91.2%**.
- **Automated Watermark Recovery (`tune_ecn_watermarks`)**: Running the built-in optimizer on `roce_pfc_deadlock_risk.json` (`8-to-1`) lowers `WRED_PROFILE` to `192 KiB / 576 KiB` (`196,608 B / 589,824 B`, `25%` max probability) and raises PG `xoff` headroom from `32 KiB` to `80 KiB` (`81,920 B`), restoring **0 PFC pauses, 0 headroom drops, 91.3% link efficiency, `p99 = 255.8 us`, and 0.7% victim HoL jitter**.

---

## Quickstart: Build, CLI & Linux TC eBPF

### 3-Command Local Build & Verification

```bash
make all      # Compile C++20 _libmmu_core.so + Linux UAPI BPF harness (+ BPF ELF if clang installed)
make test     # Run standalone C++20 engine test, BPF UAPI packet test, and pytest suite
make lint     # Run ruff check . and ruff format --check .
```

### CLI Workflows (`sonic-ebpf-mmu`)

```bash
# Install package and CLI entrypoints (sonic-ebpf-mmu, sonic-ebpf-mmu-mcp)
python3 -m pip install -e .

# 1. Audit SONiC CONFIG_DB files for headroom deficits & ECN-above-XOFF inversion
sonic-ebpf-mmu validate configs/roce_safe_ecn.json
sonic-ebpf-mmu validate configs/roce_pfc_deadlock_risk.json

# 2. Simulate an 8-to-1 RoCEv2 KV-Cache / MoE incast burst
sonic-ebpf-mmu simulate configs/roce_safe_ecn.json --senders 8 --duration-us 2000

# 3. Auto-tune ECN watermarks & PG headroom and emit a patched SONiC CONFIG_DB
sonic-ebpf-mmu tune configs/roce_pfc_deadlock_risk.json \
  --senders 8 --min-efficiency 90.0 --write-patched /tmp/tuned_config_db.json
```

### Linux TC eBPF RoCEv2 ECN Marker (`bpf/roce_ecn_mark.c`)

```bash
# 1. Execute the unmodified roce_ecn_mark_tc(__sk_buff *) classifier in userspace against Linux UAPI headers:
make -C bpf test

# 2. Cross-compile to a Linux BPF ELF object (verified in GitHub Actions CI with clang + libbpf-dev):
CPATH="/usr/include/$(uname -m)-linux-gnu" \
  clang -O2 -target bpf -Wall -Wextra -Werror -c bpf/roce_ecn_mark.c -o /tmp/roce_ecn_mark.o

# 3. Optional privileged attachment on an isolated Linux lab netdev (requires root / CAP_BPF + CAP_NET_ADMIN):
# tc qdisc add dev eth0 clsact
# tc filter add dev eth0 egress bpf da obj /tmp/roce_ecn_mark.o sec classifier
```

---

## AI-Native MCP Server Quickstart (Stdio JSON-RPC 2.0)

`sonic-ebpf-mmu` ships a zero-dependency stdio JSON-RPC 2.0 Model Context Protocol server (`sonic_ebpf_mmu.mcp_server` / `sonic-ebpf-mmu-mcp`) supporting both newline-delimited JSON and `Content-Length` framing.

### MCP Client Configuration (`mcpServers`)

```json
{
  "mcpServers": {
    "sonic-ebpf-mmu": {
      "command": "python3",
      "args": ["-m", "sonic_ebpf_mmu.mcp_server"],
      "env": {
        "PYTHONPATH": "/path/to/sonic-ebpf-mmu/src"
      }
    }
  }
}
```

### Exposed MCP Tools

1. **`validate_sonic_config_db`** — Static mathematical & physical audit of `BUFFER_POOL`, `BUFFER_PROFILE`, `BUFFER_PG`, `WRED_PROFILE`, `PORT_QOS_MAP`, `CABLE_LENGTH`, and `PFC_WD` (`HEADROOM_UNDERPROVISIONED`, `SHARED_HEADROOM_POOL_UNDERSIZED`, `ECN_ABOVE_XOFF_INVERSION`, `ECN_MAX_ABOVE_AGGREGATE_XOFF`, `PFC_HYSTERESIS_INVERTED`, `HIGH_ALPHA_SHARED_POOL_MONOPOLY`, `PFC_DEADLOCK_WATCHDOG_ABSENT`).
2. **`simulate_roce_incast`** — Deterministic packet-level $N$-to-1 RoCEv2 burst simulation returning structured JSON telemetry (`throughput_efficiency_pct`, `p50/p99/p999` queueing delay, `ecn_mark_ratio`, `cnp_packets_sent`, `pfc_pause_frames`, `pfc_pause_duty_cycle_pct`, `headroom_overflow_drops`, `victim_hol_blocking_pct`, `pfc_storm_or_deadlock_triggered`).
3. **`tune_ecn_watermarks`** — Automated `green_min_threshold` / `green_max_threshold` sweep and PG `xoff` headroom remediation returning candidate sweep metrics and a ready-to-apply `patched_config_db`.

---

## Scope & Verification Caveats

This repository separates userspace simulation from kernel datapath artifacts and states their exact verification boundaries:

1. **Verified Userspace SONiC Shared-Buffer MMU Digital Twin (`csrc/mmu_core.cpp`, `csrc/test_mmu_core.cpp`, `src/sonic_ebpf_mmu/mmu_sim.py`)**:
   - Compiled with `g++ -std=c++20 -O3 -Wall -Wextra -Werror` into both a `ctypes`-loaded shared library (`_libmmu_core.so`) and a standalone C++20 verification binary (`csrc/test_mmu_core`), cross-checked for bit-exact parity (`SplitMix64` PRNG, `< 1e-9 us` delay agreement) against a pure-Python discrete-event engine.
   - Models per-PG guaranteed buffers, dynamic-alpha shared pool contention (`T = 2^dynamic_th * free_shared_buffer`), cable propagation + switch pipeline + NIC MAC reaction post-XOFF headroom absorption, egress dequeue WRED/ECN marking, ConnectX-style DCQCN rate cut/recovery, and victim-flow HoL blocking. It is an offline analytical digital twin and does not program hardware switch ASIC SAI drivers.
2. **Verified Linux TC eBPF C Source, UAPI Packet Harness & CI BPF ELF Build (`bpf/roce_ecn_mark.c`, `bpf/test_roce_ecn_mark.c`)**:
   - Parses Ethernet, optional IEEE 802.1Q/802.1ad VLAN tags, IPv4 (variable IHL), and UDP destination port `4791` (RoCEv2), marks `ECT(0)`/`ECT(1)` frames to `CE (0b11)` above a `BPF_MAP_TYPE_ARRAY` watermark, preserves RFC 3168 `Not-ECT` traffic, and updates IPv4 header checksums via RFC 1624 `bpf_l3_csum_replace()`.
   - **Userspace UAPI Verification**: `make -C bpf test` compiles and executes the unmodified `roce_ecn_mark_tc(struct __sk_buff *skb)` function in a `MAP_32BIT` packet harness (`gcc -O2 -g -Wall -Wextra -Werror`) across 7 packet-classification, VLAN, ECN bit-transition, truncated-header bounds, and checksum test cases on any Linux host without elevated privileges.
   - **BPF ELF Compilation vs. Live Kernel TC Attachment**: `.github/workflows/ci.yml` (`cpp-and-bpf`) compiles `bpf/roce_ecn_mark.c` via `clang -O2 -target bpf -Wall -Wextra -Werror` against `libbpf-dev` and `linux-headers-generic` and validates the resulting `BPF` ELF object and `classifier` section. Live kernel `tc filter add ... bpf da` attachment and in-kernel verifier loading require `CAP_BPF` / `CAP_NET_ADMIN` on a lab host or SONiC switch and are not executed in unprivileged CI.

---

## Documentation & License

- Agent & developer architecture guide: [`AGENTS.md`](AGENTS.md) and [`llms.txt`](llms.txt)
- Contribution & reproducibility guidelines: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- License: MIT — see [`LICENSE`](LICENSE)
