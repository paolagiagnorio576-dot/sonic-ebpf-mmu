# `sonic-ebpf-mmu`

**Deterministic userspace software model (C++20 engine + pure-Python reference) of SONiC `CONFIG_DB` lossless shared-buffer admission and RoCEv2 DCQCN/PFC incast behavior, plus a static `CONFIG_DB` auditor, a Linux TC eBPF ECN-marker source file (compile- and userspace-harness-tested only), and a stdio MCP server.**

> [!IMPORTANT]
> **What is and is not verified.** (a) Every result number in this README comes from this repository's **software model** of a single switch (deterministic dynamic simulation or static calculator); nothing was measured on a switch ASIC, a NIC, or a live network. (b) The eBPF program is checked by a **userspace UAPI packet harness** and a **`clang -target bpf` ELF compile** (CI); it is **not** loaded through the in-kernel verifier, attached with `tc`, or run against live traffic. (c) The model has explicit **limitations and failure modes**, listed in [Verification Boundaries, Model Limitations & Failure Modes](#verification-boundaries-model-limitations--failure-modes).

RoCEv2 incast (for example Mixture-of-Experts All-to-All or $N$-to-1 KV-cache transfers) can drive IEEE 802.1Qbb PFC pauses, lossless headroom drops, and victim-flow Head-of-Line (HoL) blocking when SONiC `WRED_PROFILE` ECN thresholds sit above the effective `BUFFER_PG` XOFF point, when PG `xoff` headroom is smaller than the cable + MAC in-flight bytes, or when ECN feedback reaches senders too slowly. `sonic-ebpf-mmu` flags such settings statically and reproduces their qualitative effect in the software model (`results/mmu_sweep.json`, seed `42`, simulated):

| SONiC `CONFIG_DB` Profile (simulated: 100G, 4096B MTU, 300m, 2.0 ms) | Fan-In | Egress Util | `p99` Delay | ECN Mark | PFC Pauses (Duty) | Headroom Drops | Victim HoL Loss |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`roce_safe_ecn.json`** *(8 MiB pool, α=0.5, ECN 192–768 KiB, hdrm 128 KiB)* | **8:1** | **93.4%** | **272.3 us** | 76.1% | **0** (0.0%) | **0** | **0.7%** |
| **`roce_safe_ecn.json`** *(model absorbs 1.6 Tbps -> 100 Gbps first-RTT burst)* | **16:1** | **99.5%** | **609.0 us** | 87.7% | **6** (11.1%) | **0** | **0.2%** |
| **`roce_aggressive_ecn.json`** *(ECN 32–128 KiB, shallow low-latency queue)* | **8:1** | 72.6% | **115.9 us** | 80.0% | **0** (0.0%) | **0** | **0.5%** |
| **`roce_aggressive_ecn.json`** *(zero PFC even under 16:1 cold-start burst)* | **16:1** | 82.8% | **290.3 us** | 86.4% | **0** (0.0%) | **0** | **0.5%** |
| **`roce_pfc_deadlock_risk.json`** *(ECN 4.5 MiB > XOFF, hdrm 32 KiB < 81.3 KiB)* | **8:1** | 99.8% | 356.3 us | **0.0%** | **75** (**85.0%**) | **347** | **81.8%** |
| **`roce_pfc_deadlock_risk.json`** *(severe pause storm + lossless packet drops)* | **16:1** | 99.8% | 382.8 us | **0.1%** | **507** (**89.8%**) | **2,909** | **91.2%** |
| **Model-Tuned `roce_pfc_deadlock_risk`** *(`tune_ecn_watermarks`: 192–576 KiB, hdrm 80 KiB)* | **8:1** | **91.3%** | **255.8 us** | 77.9% | **0** (0.0%) | **0** | **0.7%** |

```bash
make all && make test                                                                        # 1. Build C++20 MMU engine & run C++/BPF/pytest checks
PYTHONPATH=src python3 -m sonic_ebpf_mmu.cli validate configs/roce_pfc_deadlock_risk.json    # 2. Audit SONiC CONFIG_DB for ECN & headroom hazards
PYTHONPATH=src python3 -m sonic_ebpf_mmu.cli tune configs/roce_pfc_deadlock_risk.json --senders 8  # 3. Search ECN thresholds & PG XOFF headroom in the model
```

---

## 8:1 Incast Reproduction: Why Can PFC Still Fire With ECN Enabled?

One command, fixed 8:1 incast (`configs/roce_safe_ecn.json`, 100G, 4096B frames, 300 m, 2.0 ms burst, seed `42`). `S2` and `S3` each change **exactly one** variable versus `S1`; `S4` combines `S2` and `S3`; `S5` is a control for `S3`:

```bash
make repro-8to1        # = make cpp && PYTHONPATH=src python3 scripts/repro_8to1_incast.py
```

Verbatim output (C++ and Python backends print the identical table: `--backend cpp` / `--backend python`):

| ID | Change vs. S1 | ECN mark | CNPs | PFC pauses (duty) | Headroom drops | Egress util | p99 delay | Victim HoL | Static audit findings |
| :-- | :-- | --: | --: | --: | --: | --: | --: | --: | :-- |
| S1 | baseline safe ECN | 76.1% | 1171 | 0 (0.0%) | 0 | 93.4% | 272.3 us | 0.7% | none |
| S2 | headroom 128->32 KiB | 76.1% | 1171 | 0 (0.0%) | 0 | 93.4% | 272.3 us | 0.7% | HEADROOM_UNDERPROVISIONED |
| S3 | CNP interval 8.5->50 us | 94.6% | 304 | 24 (84.3%) | 0 | 99.8% | 574.6 us | 86.7% | none |
| S4 | S2 + S3 compound | 94.5% | 300 | 31 (82.7%) | 127 | 99.8% | 565.0 us | 85.4% | HEADROOM_UNDERPROVISIONED |
| S5 | S3 + recovery 55 us / 10 MiB | 47.1% | 146 | 0 (0.0%) | 0 | 75.4% | 308.7 us | 0.9% | none |

How to read it (model behavior, not a hardware claim):

- **S1 — ECN in time.** CNP-driven DCQCN rate cuts keep every ingress PG below its dynamic XOFF threshold, so PFC never asserts.
- **S2 — Headroom deficit is latent.** PG `xoff` headroom is consumed only *after* XOFF is asserted. While ECN keeps the queue below XOFF, a 32 KiB headroom (below the ~79 KiB 100G/300 m flight budget) changes nothing in the dynamic run. Only the static audit catches it.
- **S3 — ECN works, but feedback is too sparse for the sender's recovery.** Marking is *higher* than in S1 (94.6%), yet each flow now receives at most one CNP per 50 us (304 CNPs vs. 1171). In between, the sender's 10 us alpha/rate-increase timers and 64 KiB byte counter raise the rate back toward line rate, so the 8 x 100G -> 100G queue keeps building, the PG crosses XOFF, and PFC fires (24 pauses, 84% pause duty, 86.7% victim HoL) **with ECN enabled**. Adequate 128 KiB headroom still gives 0 drops.
- **S4 — The latent deficit becomes loss.** Once PFC fires, the 32 KiB headroom cannot absorb the in-flight bytes and 127 lossless packets are dropped.
- **S5 — Control: it is the feedback-vs-recovery balance, not CNP spacing alone.** Keeping the 50 us CNP interval but slowing sender recovery (timers 55 us, byte counter 10 MiB) removes all PFC pauses, at the cost of 75.4% egress utilization.

> [!NOTE]
> The model has no separate CNP-generation latency parameter. `S3` makes feedback *sparser* by raising `DcqcnParams.cnp_interval_us` (receiver CNP spacing and the sender's per-CNP reaction window) while the recovery timers stay fixed; S5 shows the outcome depends on that ratio. Raising cable length also delays feedback, but it changes the headroom requirement at the same time, so it is not a one-variable change. `tests/test_repro_8to1.py` pins the outcome of every row, the C++/Python agreement, and that this README table equals the script output.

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
        EG["Egress Dequeue WRED/ECN Marker (modelled)"]
        PFC["PFC XOFF/XON Pause Backpressure (Victim HoL Probe)"]
        RX["RoCEv2 Receiver CNP -> Sender DCQCN Rate Cut & HAI Recovery"]
    end

    subgraph AGENT["CLI & Stdio JSON-RPC 2.0 MCP Agent"]
        TOOLS["validate_sonic_config_db / simulate_roce_incast / tune_ecn_watermarks"]
        PATCH["Candidate CONFIG_DB (model-only, validate on HW) + Sweep Telemetry"]
    end

    subgraph BPF["Separate artifact, not part of the simulation loop"]
        TCBPF["Linux TC eBPF ECN marker source (bpf/roce_ecn_mark.c): userspace harness + clang ELF compile only"]
    end

    DB --> PG
    DB --> EG
    DB --> TOOLS
    SRC --> PG
    PG -->|"Below T"| EG
    PG -->|"Crosses T"| HDRM
    HDRM -->|"Asserts XOFF"| PFC
    PFC -->|"Pauses Ingress PG"| SRC
    HDRM -->|"Admitted Bytes"| EG
    EG -->|"IPv4 ECN = CE (0b11)"| RX
    RX -->|"CNP Rate Cut"| SRC
    EG -->|"Queue & ECN Telemetry"| TOOLS
    PFC -->|"Pause & Drop Telemetry"| TOOLS
    TOOLS --> PATCH
    PATCH -.->|"Candidate thresholds"| DB
```

---

## Full 3x3 Simulated Sweep (100 Gbps Ports, 4096B Frames, 300m Cable, 2.0 ms Burst)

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

### Key Takeaways (Model Outputs)

- **Balanced ECN (`roce_safe_ecn.json`)**: Keeps 4-to-1 and 8-to-1 bursts 100% PFC-free at **93.4%** link efficiency (`8-to-1`), and under extreme 16-to-1 synchronized cold-start (`1.6 Tbps -> 100 Gbps`) absorbs the first-RTT transient with just **6** brief PFC pauses and **0 packet drops** because its `128 KiB` (`131,072 B`) PG `xoff` headroom exceeds the `81,296 B` (`~79.4 KiB`) physical 100G/300m flight budget.
- **Aggressive ECN (`roce_aggressive_ecn.json`)**: Cuts `p99` switch queueing latency by **2.1x–2.4x** (`115.9 us` vs `272.3 us` at 8-to-1; `290.3 us` vs `609.0 us` at 16-to-1) and has no PFC pauses even at 16-to-1 in the model, at the classic shallow-buffer DCQCN tradeoff of **16.7–20.8 percentage points lower link utilization** due to queue underflow during rate cuts.
- **ECN-Above-XOFF Inversion (`roce_pfc_deadlock_risk.json`; the name denotes deadlock *risk* — a single-switch model cannot form a real PFC deadlock)**: Because `green_min_threshold` (`4,718,592 B` = `4.5 MiB`) exceeds the 8-port aggregate XOFF ceiling (`4,198,272 B` = `~4.00 MiB`), DCQCN receives **0.0%** ECN marks on 4-to-1 and 8-to-1 bursts. Senders blast at 100 Gbps into XOFF, overflowing the under-provisioned `32 KiB` (`32,768 B`) headroom (**121 to 2,909 dropped lossless packets**), triggering a **72.6%–89.8% PFC pause storm**, and starving an innocent 10 Gbps victim flow sharing `Ethernet1|PG3` toward an uncongested egress port by **74.9%–91.2%**.
- **Model-Guided Threshold Search (`tune_ecn_watermarks`)**: Running the built-in grid search on `roce_pfc_deadlock_risk.json` (`8-to-1`) lowers `WRED_PROFILE` to `192 KiB / 576 KiB` (`196,608 B / 589,824 B`, `25%` max probability) and raises PG `xoff` headroom from `32 KiB` to `80 KiB` (`81,920 B`), restoring **0 PFC pauses, 0 headroom drops, 91.3% link efficiency, `p99 = 255.8 us`, and 0.7% victim HoL jitter** in the model. Treat the result as a starting point to validate on real hardware, not as a ready-to-deploy setting.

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

# 3. Search ECN thresholds & PG headroom in the model and emit a candidate CONFIG_DB (validate before use)
sonic-ebpf-mmu tune configs/roce_pfc_deadlock_risk.json \
  --senders 8 --min-efficiency 90.0 --write-patched /tmp/tuned_config_db.json
```

### Linux TC eBPF RoCEv2 ECN Marker (`bpf/roce_ecn_mark.c`)

```bash
# 1. Execute the unmodified roce_ecn_mark_tc(__sk_buff *) classifier in userspace against Linux UAPI headers:
make -C bpf test

# 2. Cross-compile to a Linux BPF ELF object (compile step runs in GitHub Actions CI with clang + libbpf-dev;
#    `make all` skips it when clang is absent; the in-kernel verifier is NOT exercised by this step):
CPATH="/usr/include/$(uname -m)-linux-gnu" \
  clang -O2 -target bpf -Wall -Wextra -Werror -c bpf/roce_ecn_mark.c -o /tmp/roce_ecn_mark.o

# 3. Optional, NOT exercised by this repository: privileged attachment on an isolated Linux lab netdev
#    (requires root / CAP_BPF + CAP_NET_ADMIN). This marks host-stack traffic only; front-panel traffic
#    forwarded by a switch ASIC never traverses Linux TC, so it is not a replacement for ASIC WRED/ECN.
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
2. **`simulate_roce_incast`** — Deterministic packet-level $N$-to-1 RoCEv2 burst simulation (software model) returning structured JSON telemetry (`throughput_efficiency_pct`, `p50/p99/p999` queueing delay, `ecn_mark_ratio`, `cnp_packets_sent`, `pfc_pause_frames`, `pfc_pause_duty_cycle_pct`, `headroom_overflow_drops`, `victim_hol_blocking_pct`, `pfc_storm_or_deadlock_triggered`).
3. **`tune_ecn_watermarks`** — Model-based `green_min_threshold` / `green_max_threshold` grid search and PG `xoff` headroom adjustment returning candidate sweep metrics and a candidate `patched_config_db` (validate on hardware before applying).

---

## Verification Boundaries, Model Limitations & Failure Modes

### (a) Deterministic C++20 / Python software simulation model

- **Files**: `csrc/mmu_core.cpp`, `csrc/test_mmu_core.cpp`, `src/sonic_ebpf_mmu/mmu_sim.py`, `src/sonic_ebpf_mmu/config_db.py`.
- **What it is**: a deterministic discrete-event model of one switch: per-PG guaranteed buffer, dynamic-alpha shared pool (`T = 2^dynamic_th * free_shared_buffer`), post-XOFF headroom sized from cable propagation + switch pipeline + NIC MAC reaction, WRED/ECN marking at egress dequeue, DCQCN-style sender rate cut/recovery (control equations after Zhu et al., SIGCOMM 2015; the default `DcqcnParams` are this repository's microburst-scale choices, e.g. 8.5 us CNP interval, 10 us recovery timers, 64 KiB byte counter, not the paper's 50 us / 55 us / 10 MB values and not calibrated to any NIC), and a victim-flow HoL probe.
- **What is checked**: `make test` builds the engine with `g++ -std=c++20 -O3 -Wall -Wextra -Werror`, runs the standalone C++ test binary, and runs pytest. `tests/test_mmu_sim.py` checks that the C++ and pure-Python engines agree (equal packet/ECN/PFC/drop counters and egress-queue time series, `p99` delay within `1e-9 us`) on two of the three shipped configs (900 us burst, seed 123), and `tests/test_repro_8to1.py` checks that both backends print the identical 8:1 reproduction table. This shows the two implementations agree with each other; it does **not** show that either matches a real switch.
- **What it is not**: it does not program SAI or any switch ASIC, and it has not been calibrated against hardware counters.

### (b) eBPF: `clang -target bpf` ELF compile + userspace UAPI test only

- **Files**: `bpf/roce_ecn_mark.c`, `bpf/test_roce_ecn_mark.c`, `bpf/Makefile`.
- **What the source does**: parses Ethernet, optional 802.1Q/802.1ad tags, IPv4 (variable IHL), UDP destination port `4791`; marks `ECT(0)`/`ECT(1)` to `CE` when a queue-depth value written by userspace into a `BPF_MAP_TYPE_ARRAY` exceeds a watermark (nothing in this repository populates that value on a live system); leaves `Not-ECT` untouched (RFC 3168); updates the IPv4 checksum with `bpf_l3_csum_replace()` (RFC 1624).
- **What is checked**: `make -C bpf test` compiles the unmodified `roce_ecn_mark_tc()` with `gcc -O2 -g -Wall -Wextra -Werror` and runs 7 packet cases (classification, VLAN, ECN transitions, truncated headers, checksum) in an unprivileged userspace harness. The BPF helpers used by the program are re-implemented by that harness, so helper semantics are the harness's, not the kernel's. The CI job `cpp-and-bpf` additionally compiles the source with `clang -O2 -target bpf` and checks the ELF object and its `classifier` section; locally, `make all` skips this step when `clang` is not installed.
- **What is not checked**: loading through the in-kernel BPF verifier, `tc` attachment, live traffic, throughput/latency, and any switch datapath. On a SONiC switch, front-panel traffic is forwarded by the ASIC and never passes Linux TC, so this program does not replace ASIC WRED/ECN.

### (c) Explicit model limitations and known failure modes

1. **Single switch, single hotspot egress.** All senders share the PG profile and cable length of one ingress port. No multi-hop PFC propagation and no cyclic buffer dependency, so a true PFC deadlock cannot occur in this model. `pfc_storm_or_deadlock_triggered` is a heuristic proxy (longest pause >= PFC watchdog timeout, OR pause duty >= 50% with >= 2N pause frames, OR any headroom drop with PFC enabled; the watchdog term is the scenario's fixed 1 ms `pfc_watchdog_timeout_us`, not `CONFIG_DB` `PFC_WD`), and `roce_pfc_deadlock_risk.json` names a *risk*, not a reproduced deadlock.
2. **Simplified buffer accounting.** Byte-granular (no ASIC cell rounding), fixed frame size, one lossless priority. No vendor-specific MMU behavior (shared-headroom-pool oversubscription policy, per-port caps outside `CONFIG_DB`, SAI attribute mapping).
3. **ECN marking point and feedback path.** Marking happens at egress dequeue with linear WRED probability between `green_min_threshold` and `green_max_threshold` (every packet is marked above `green_max_threshold`). Dequeue marking is the *fast* option: hardware that marks at enqueue stamps packets that still wait behind the queue, so its feedback arrives later and this model is optimistic about feedback speed. CNPs return over an idealized single link (cable propagation + switch pipeline), and there is no separate CNP-generation latency knob (see the 8:1 reproduction note).
4. **Parameter sensitivity.** Outcomes can flip with one parameter: in the 8:1 reproduction, changing only the CNP interval from 8.5 us to 50 us moves the safe profile from 0 to 24 PFC pauses, and S5 removes them again by slowing sender recovery. Read the numbers as qualitative trends under stated assumptions, not as predictions for a specific switch or NIC.
5. **Latent hazards are invisible dynamically.** An undersized headroom has no effect until PFC fires (S2 vs. S4 above). Pair the dynamic run with the static `validate` audit.
6. **Threshold search is model-bound.** `tune` grid-searches `green_min_threshold` / `green_max_threshold` inside this model, sets `ecn_all` with 25% marking probability, and raises PG / pool `xoff` to the computed headroom requirement. Its output is a candidate to validate on real hardware.
7. **Open-loop senders.** Senders are rate-paced generators without RoCEv2 Go-Back-N retransmission, so drops do not cause goodput collapse in the model. This is why S4 and `roce_pfc_deadlock_risk.json` still show ~99.8% raw egress utilization despite lossless drops; real goodput would be lower.
8. **No hardware ground truth.** No result in this repository was compared with counters from a physical switch or NIC.

---

## Documentation & License

- Agent & developer architecture guide: [`AGENTS.md`](AGENTS.md) and [`llms.txt`](llms.txt)
- Contribution & reproducibility guidelines: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- License: MIT — see [`LICENSE`](LICENSE)
