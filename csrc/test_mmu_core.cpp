// SPDX-License-Identifier: MIT
// Native C++20 standalone verification harness for csrc/mmu_core.cpp.

#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

extern "C" {

struct SimConfigC {
    int32_t num_senders;
    int32_t include_victim_flow;
    double duration_ns;
    int32_t packet_size_bytes;
    double line_rate_gbps;
    double victim_rate_gbps;
    double cable_length_m;
    double switch_pipeline_ns;
    double nic_mac_reaction_ns;

    int64_t ing_pool_size_bytes;
    int64_t ing_pool_hdrm_cap_bytes;
    int64_t pg_guaranteed_bytes;
    int32_t pg_use_static_th;
    double pg_dynamic_th;
    int64_t pg_static_th_bytes;
    int64_t pg_xon_bytes;
    int64_t pg_xon_offset_bytes;
    int64_t pg_xoff_hdrm_bytes;
    int32_t pfc_enabled;

    int64_t eg_pool_size_bytes;
    int64_t eg_guaranteed_bytes;
    int32_t eg_use_static_th;
    double eg_dynamic_th;
    int64_t eg_static_th_bytes;

    int32_t ecn_enabled;
    int64_t green_min_bytes;
    int64_t green_max_bytes;
    double green_drop_prob_pct;

    int32_t dcqcn_enabled;
    double cnp_interval_ns;
    double dcqcn_g;
    double initial_alpha;
    double min_rate_gbps;
    double alpha_update_interval_ns;
    double rate_increase_interval_ns;
    int64_t byte_counter_threshold;
    int32_t fast_recovery_steps;
    double ai_rate_gbps;
    double hai_rate_gbps;

    double pfc_watchdog_timeout_ns;
    double sample_interval_ns;
    uint64_t seed;
};

struct SimOutputC {
    int64_t hotspot_sent_packets;
    int64_t hotspot_delivered_packets;
    int64_t hotspot_delivered_bytes;
    double throughput_gbps;
    double throughput_efficiency_pct;

    double mean_queue_delay_us;
    double p50_queue_delay_us;
    double p99_queue_delay_us;
    double p999_queue_delay_us;
    double max_queue_delay_us;

    int64_t ecn_marked_packets;
    double ecn_mark_ratio;
    int64_t cnp_packets_sent;
    double final_mean_sender_rate_gbps;

    int64_t pfc_pause_frames;
    int64_t pfc_resume_frames;
    double pfc_pause_duty_cycle_pct;
    double max_single_pause_us;

    int64_t peak_shared_pool_bytes;
    int64_t peak_headroom_pool_bytes;
    int64_t peak_egress_queue_bytes;
    int64_t headroom_overflow_drops;
    int64_t ingress_tail_drops;
    int64_t egress_admission_drops;
    int32_t pfc_storm_or_deadlock_triggered;

    int64_t victim_sent_packets;
    int64_t victim_delivered_packets;
    double victim_achieved_gbps;
    double victim_throughput_ratio;
    double victim_hol_blocking_pct;
    double victim_p99_hol_delay_us;

    int32_t actual_ts_points;
};

int32_t run_mmu_simulation_c(
    const SimConfigC* cfg_ptr,
    SimOutputC* out_ptr,
    double* ts_time_us,
    int64_t* ts_shared_bytes,
    int64_t* ts_hdrm_bytes,
    int64_t* ts_egress_bytes,
    int32_t* ts_paused_pgs,
    double* ts_mean_rate_gbps,
    int32_t max_ts_points
);

}  // extern "C"

namespace {

SimConfigC make_safe_ecn_8to1_config() {
    SimConfigC cfg{};
    cfg.num_senders = 8;
    cfg.include_victim_flow = 1;
    cfg.duration_ns = 2'000'000.0;  // 2000 us
    cfg.packet_size_bytes = 4096;
    cfg.line_rate_gbps = 100.0;
    cfg.victim_rate_gbps = 10.0;
    cfg.cable_length_m = 300.0;
    cfg.switch_pipeline_ns = 500.0;
    cfg.nic_mac_reaction_ns = 1000.0;

    cfg.ing_pool_size_bytes = 8 * 1024 * 1024;
    cfg.ing_pool_hdrm_cap_bytes = 2 * 1024 * 1024;
    cfg.pg_guaranteed_bytes = 16 * 1024;
    cfg.pg_use_static_th = 0;
    cfg.pg_dynamic_th = -1.0;  // alpha = 0.5
    cfg.pg_static_th_bytes = 0;
    cfg.pg_xon_bytes = 16 * 1024;
    cfg.pg_xon_offset_bytes = -1;
    cfg.pg_xoff_hdrm_bytes = 128 * 1024;
    cfg.pfc_enabled = 1;

    cfg.eg_pool_size_bytes = 16 * 1024 * 1024;
    cfg.eg_guaranteed_bytes = 16 * 1024;
    cfg.eg_use_static_th = 0;
    cfg.eg_dynamic_th = 3.0;
    cfg.eg_static_th_bytes = 0;

    cfg.ecn_enabled = 1;
    cfg.green_min_bytes = 192 * 1024;
    cfg.green_max_bytes = 768 * 1024;
    cfg.green_drop_prob_pct = 25.0;

    cfg.dcqcn_enabled = 1;
    cfg.cnp_interval_ns = 8500.0;
    cfg.dcqcn_g = 0.0625;
    cfg.initial_alpha = 1.0;
    cfg.min_rate_gbps = 1.0;
    cfg.alpha_update_interval_ns = 10'000.0;
    cfg.rate_increase_interval_ns = 10'000.0;
    cfg.byte_counter_threshold = 65536;
    cfg.fast_recovery_steps = 5;
    cfg.ai_rate_gbps = 5.0;
    cfg.hai_rate_gbps = 25.0;

    cfg.pfc_watchdog_timeout_ns = 200'000'000.0;
    cfg.sample_interval_ns = 25'000.0;
    cfg.seed = 42ULL;
    return cfg;
}

}  // namespace

int main() {
    // 1. Null-pointer validation
    SimOutputC out{};
    assert(run_mmu_simulation_c(nullptr, &out, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 0) == -1);

    // 2. Balanced ECN 8-to-1 RoCEv2 incast: zero PFC pauses, zero drops, >90% utilization
    SimConfigC safe_cfg = make_safe_ecn_8to1_config();
    constexpr int32_t kMaxPoints = 128;
    std::vector<double> ts_time(kMaxPoints, 0.0);
    std::vector<int64_t> ts_shared(kMaxPoints, 0);
    std::vector<int64_t> ts_hdrm(kMaxPoints, 0);
    std::vector<int64_t> ts_egress(kMaxPoints, 0);
    std::vector<int32_t> ts_paused(kMaxPoints, 0);
    std::vector<double> ts_rate(kMaxPoints, 0.0);

    SimOutputC safe_out{};
    const int32_t rc_safe = run_mmu_simulation_c(
        &safe_cfg,
        &safe_out,
        ts_time.data(),
        ts_shared.data(),
        ts_hdrm.data(),
        ts_egress.data(),
        ts_paused.data(),
        ts_rate.data(),
        kMaxPoints
    );
    assert(rc_safe == 0);
    assert(safe_out.throughput_gbps > 90.0 && safe_out.throughput_gbps <= 100.0);
    assert(safe_out.ecn_marked_packets > 0 && safe_out.cnp_packets_sent > 0);
    assert(safe_out.pfc_pause_frames == 0);
    assert(safe_out.headroom_overflow_drops == 0);
    assert(safe_out.pfc_storm_or_deadlock_triggered == 0);
    assert(safe_out.victim_hol_blocking_pct < 2.0);
    assert(safe_out.actual_ts_points > 10);

    // 3. Bit-exact determinism check across identical seeds
    SimOutputC safe_out_repeat{};
    assert(
        run_mmu_simulation_c(
            &safe_cfg, &safe_out_repeat, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 0
        ) == 0
    );
    assert(safe_out_repeat.hotspot_delivered_packets == safe_out.hotspot_delivered_packets);
    assert(safe_out_repeat.ecn_marked_packets == safe_out.ecn_marked_packets);
    assert(std::fabs(safe_out_repeat.p99_queue_delay_us - safe_out.p99_queue_delay_us) < 1e-12);

    // 4. Inverted ECN-above-XOFF + under-provisioned 32 KiB headroom -> PFC storm & drops
    SimConfigC risk_cfg = safe_cfg;
    risk_cfg.ing_pool_size_bytes = 4 * 1024 * 1024;
    risk_cfg.ing_pool_hdrm_cap_bytes = 384 * 1024;
    risk_cfg.pg_dynamic_th = 2.0;  // alpha = 4.0
    risk_cfg.pg_xon_bytes = 256 * 1024;
    risk_cfg.pg_xon_offset_bytes = -1;
    risk_cfg.pg_xoff_hdrm_bytes = 32 * 1024;  // < 81,296 B in-flight budget
    risk_cfg.green_min_bytes = 4608 * 1024;   // 4.5 MiB > 4.0 MiB XOFF ceiling
    risk_cfg.green_max_bytes = 6144 * 1024;
    risk_cfg.green_drop_prob_pct = 10.0;
    risk_cfg.pfc_watchdog_timeout_ns = 0.0;
    risk_cfg.sample_interval_ns = 0.0;

    SimOutputC risk_out{};
    const int32_t rc_risk = run_mmu_simulation_c(
        &risk_cfg, &risk_out, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 0
    );
    assert(rc_risk == 0);
    assert(risk_out.ecn_marked_packets == 0);
    assert(risk_out.pfc_pause_frames >= 50);
    assert(risk_out.headroom_overflow_drops > 200);
    assert(risk_out.pfc_storm_or_deadlock_triggered == 1);
    assert(risk_out.victim_hol_blocking_pct > 75.0);

    std::printf(
        "PASS: mmu_core C++20 engine verified (safe_eff=%.1f%%, safe_pfc=%lld, risk_pfc=%lld, risk_drops=%lld)\n",
        safe_out.throughput_efficiency_pct,
        static_cast<long long>(safe_out.pfc_pause_frames),
        static_cast<long long>(risk_out.pfc_pause_frames),
        static_cast<long long>(risk_out.headroom_overflow_drops)
    );
    return 0;
}
