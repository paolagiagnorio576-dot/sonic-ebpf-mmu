// SPDX-License-Identifier: MIT
// Deterministic packet-level SONiC Shared-Buffer MMU, WRED/ECN, IEEE 802.1Qbb PFC,
// and RoCEv2 DCQCN discrete-event simulation core (C++20).

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <deque>
#include <queue>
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
    int64_t ing_pool_hdrm_cap_bytes;  // -1 if uncapped at pool level
    int64_t pg_guaranteed_bytes;
    int32_t pg_use_static_th;
    double pg_dynamic_th;
    int64_t pg_static_th_bytes;
    int64_t pg_xon_bytes;
    int64_t pg_xon_offset_bytes;  // -1 if unset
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

}  // extern "C"

namespace {

class SplitMix64 {
   public:
    explicit SplitMix64(uint64_t state) : state_(state) {}

    uint64_t next_u64() {
        uint64_t z = (state_ += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

    double next_unit() {
        // 53-bit uniform double in [0, 1)
        return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
    }

   private:
    uint64_t state_;
};

enum class EventType : int32_t {
    FLOW_TX_READY = 0,
    NIC_PFC_PAUSE = 1,
    NIC_PFC_RESUME = 2,
    SWITCH_INGRESS_ARRIVAL = 3,
    SWITCH_EGRESS_DEQUEUE = 4,
    RECEIVER_ARRIVAL = 5,
    SENDER_CNP_ARRIVAL = 6,
    DCQCN_TIMER_TICK = 7,
    TELEMETRY_SAMPLE = 8,
};

struct PacketMeta {
    int32_t flow_id;      // 0..N-1 hotspot senders; N = victim flow
    int32_t ingress_port; // 1..N
    int32_t egress_port;  // 0 = hotspot, 1 = uncongested victim egress
    int32_t size_bytes;
    double want_tx_ns;
    double ingress_arr_ns;
    bool ecn_ce;
    int64_t eg_guaranteed_used;
    int64_t eg_shared_used;
};

struct Event {
    double time_ns;
    uint64_t seq;
    EventType type;
    int32_t target_id;
    uint64_t gen;
    PacketMeta pkt;

    bool operator>(const Event& other) const {
        if (time_ns != other.time_ns) {
            return time_ns > other.time_ns;
        }
        return seq > other.seq;
    }
};

struct IngressPgState {
    int64_t guaranteed_bytes = 0;
    int64_t shared_bytes = 0;
    int64_t headroom_bytes = 0;
    bool paused = false;
    int64_t xoff_trigger_shared_bytes = 0;

    double pause_started_ns = 0.0;
    double total_paused_ns = 0.0;
    double max_single_pause_ns = 0.0;
    int64_t pause_frames = 0;
    int64_t resume_frames = 0;

    bool nic_paused = false;
    uint64_t pfc_gen = 0;
    double wire_free_ns = 0.0;
};

struct FlowState {
    int32_t flow_id = 0;
    int32_t ingress_port = 1;
    int32_t egress_port = 0;
    bool is_victim = false;

    double current_rate_gbps = 100.0;
    double target_rate_gbps = 100.0;
    double dcqcn_alpha = 0.0;
    int64_t cnp_received = 0;
    double last_cnp_rx_ns = -1e18;
    double last_alpha_decay_ns = 0.0;
    double last_rate_inc_ns = 0.0;
    int64_t bytes_since_inc = 0;
    int32_t rate_inc_stage = 0;

    bool stalled_on_pfc = false;
    double pending_want_tx_ns = 0.0;
};

struct EgressQueueState {
    int64_t guaranteed_bytes = 0;
    int64_t shared_bytes = 0;
    int64_t total_queued_bytes = 0;
    bool busy = false;
    std::deque<PacketMeta> fifo;
};

inline int64_t compute_shared_limit(
    bool use_static,
    int64_t static_th,
    double dynamic_th,
    int64_t free_shared_bytes
) {
    if (use_static) {
        return std::max<int64_t>(0, static_th);
    }
    if (free_shared_bytes <= 0) {
        return 0;
    }
    const double alpha = std::exp2(dynamic_th);
    return static_cast<int64_t>(std::floor(alpha * static_cast<double>(free_shared_bytes)));
}

inline double compute_ecn_prob(const SimConfigC& cfg, int64_t queue_bytes) {
    if (!cfg.ecn_enabled) {
        return 0.0;
    }
    if (cfg.green_max_bytes <= cfg.green_min_bytes) {
        return queue_bytes >= cfg.green_min_bytes ? 1.0 : 0.0;
    }
    if (queue_bytes <= cfg.green_min_bytes) {
        return 0.0;
    }
    if (queue_bytes >= cfg.green_max_bytes) {
        return 1.0;
    }
    const double p_max = std::clamp(cfg.green_drop_prob_pct / 100.0, 0.0, 1.0);
    const double frac = static_cast<double>(queue_bytes - cfg.green_min_bytes) /
                        static_cast<double>(cfg.green_max_bytes - cfg.green_min_bytes);
    return p_max * frac;
}

double percentile_sorted(const std::vector<double>& sorted_vals, double q) {
    if (sorted_vals.empty()) {
        return 0.0;
    }
    if (sorted_vals.size() == 1) {
        return sorted_vals[0];
    }
    const double pos = q * static_cast<double>(sorted_vals.size() - 1);
    const size_t lo = static_cast<size_t>(std::floor(pos));
    const size_t hi = std::min(sorted_vals.size() - 1, lo + 1);
    const double weight = pos - static_cast<double>(lo);
    return sorted_vals[lo] * (1.0 - weight) + sorted_vals[hi] * weight;
}

}  // namespace

extern "C" int32_t run_mmu_simulation_c(
    const SimConfigC* cfg_ptr,
    SimOutputC* out_ptr,
    double* ts_time_us,
    int64_t* ts_shared_bytes,
    int64_t* ts_hdrm_bytes,
    int64_t* ts_egress_bytes,
    int32_t* ts_paused_pgs,
    double* ts_mean_rate_gbps,
    int32_t max_ts_points
) {
    if (!cfg_ptr || !out_ptr || cfg_ptr->num_senders < 1 || cfg_ptr->packet_size_bytes <= 0) {
        return -1;
    }
    const SimConfigC& cfg = *cfg_ptr;
    SimOutputC out{};

    SplitMix64 rng(cfg.seed);
    std::priority_queue<Event, std::vector<Event>, std::greater<Event>> pq;
    uint64_t seq_counter = 0;

    auto push_event = [&](double t, EventType type, int32_t target, uint64_t gen, const PacketMeta& pkt) {
        pq.push(Event{t, seq_counter++, type, target, gen, pkt});
    };

    const int32_t n_senders = cfg.num_senders;
    const int32_t total_flows = n_senders + (cfg.include_victim_flow ? 1 : 0);
    const double prop_ns = std::max(0.0, cfg.cable_length_m) * 5.0;
    const double wire_tx_ns =
        (static_cast<double>(cfg.packet_size_bytes) * 8.0) / std::max(0.1, cfg.line_rate_gbps);

    std::vector<IngressPgState> pgs(static_cast<size_t>(n_senders + 1));  // 1..N
    std::vector<FlowState> flows(static_cast<size_t>(total_flows));
    std::vector<EgressQueueState> eg_queues(2);  // 0 = hotspot, 1 = victim uncongested
    std::vector<double> last_cnp_sent_ns(static_cast<size_t>(n_senders), -1e18);

    int64_t ing_pool_shared_used = 0;
    int64_t ing_pool_hdrm_used = 0;
    int64_t eg_pool_shared_used = 0;

    std::vector<double> hotspot_queue_delays_us;
    hotspot_queue_delays_us.reserve(65536);
    std::vector<double> victim_hol_delays_us;
    victim_hol_delays_us.reserve(8192);

    PacketMeta empty_pkt{};

    // Initialize hotspot sender flows (flow_id 0..N-1 on ports 1..N -> egress 0)
    for (int32_t i = 0; i < n_senders; ++i) {
        FlowState& f = flows[static_cast<size_t>(i)];
        f.flow_id = i;
        f.ingress_port = i + 1;
        f.egress_port = 0;
        f.is_victim = false;
        f.current_rate_gbps = cfg.line_rate_gbps;
        f.target_rate_gbps = cfg.line_rate_gbps;
        f.dcqcn_alpha = 0.0;
        const double jitter_ns = rng.next_unit() * 200.0;
        push_event(jitter_ns, EventType::FLOW_TX_READY, i, 0, empty_pkt);
        if (cfg.dcqcn_enabled) {
            const double tick = std::min(cfg.alpha_update_interval_ns, cfg.rate_increase_interval_ns);
            if (tick > 0.0) {
                push_event(tick, EventType::DCQCN_TIMER_TICK, i, 0, empty_pkt);
            }
        }
    }

    // Optional innocent victim flow sharing port 1 lossless PG -> uncongested egress 1
    if (cfg.include_victim_flow) {
        const int32_t vid = n_senders;
        FlowState& vf = flows[static_cast<size_t>(vid)];
        vf.flow_id = vid;
        vf.ingress_port = 1;
        vf.egress_port = 1;
        vf.is_victim = true;
        vf.current_rate_gbps = std::min(cfg.line_rate_gbps, std::max(0.1, cfg.victim_rate_gbps));
        vf.target_rate_gbps = vf.current_rate_gbps;
        push_event(50.0, EventType::FLOW_TX_READY, vid, 0, empty_pkt);
    }

    if (cfg.sample_interval_ns > 0.0 && max_ts_points > 0) {
        push_event(0.0, EventType::TELEMETRY_SAMPLE, 0, 0, empty_pkt);
    }

    auto try_transmit_flow = [&](int32_t fid, double now_ns, double want_tx_ns) {
        if (now_ns >= cfg.duration_ns) {
            return;
        }
        FlowState& f = flows[static_cast<size_t>(fid)];
        IngressPgState& pg = pgs[static_cast<size_t>(f.ingress_port)];
        if (pg.nic_paused) {
            f.stalled_on_pfc = true;
            f.pending_want_tx_ns = want_tx_ns;
            return;
        }
        f.stalled_on_pfc = false;
        const double tx_start_ns = std::max(now_ns, pg.wire_free_ns);
        if (tx_start_ns >= cfg.duration_ns) {
            return;
        }
        pg.wire_free_ns = tx_start_ns + wire_tx_ns;

        PacketMeta pkt{};
        pkt.flow_id = fid;
        pkt.ingress_port = f.ingress_port;
        pkt.egress_port = f.egress_port;
        pkt.size_bytes = cfg.packet_size_bytes;
        pkt.want_tx_ns = want_tx_ns;
        pkt.ingress_arr_ns = tx_start_ns + wire_tx_ns + prop_ns;
        pkt.ecn_ce = false;

        if (f.is_victim) {
            out.victim_sent_packets += 1;
        } else {
            out.hotspot_sent_packets += 1;
            if (cfg.dcqcn_enabled && cfg.byte_counter_threshold > 0) {
                f.bytes_since_inc += cfg.packet_size_bytes;
                if (f.bytes_since_inc >= cfg.byte_counter_threshold && f.cnp_received > 0) {
                    f.bytes_since_inc = 0;
                    f.rate_inc_stage += 1;
                    if (f.rate_inc_stage <= cfg.fast_recovery_steps) {
                        f.current_rate_gbps = 0.5 * (f.current_rate_gbps + f.target_rate_gbps);
                    } else {
                        const double inc =
                            (f.rate_inc_stage > cfg.fast_recovery_steps + 5) ? cfg.hai_rate_gbps
                                                                             : cfg.ai_rate_gbps;
                        f.target_rate_gbps = std::min(cfg.line_rate_gbps, f.target_rate_gbps + inc);
                        f.current_rate_gbps = 0.5 * (f.current_rate_gbps + f.target_rate_gbps);
                    }
                }
            }
        }

        push_event(pkt.ingress_arr_ns, EventType::SWITCH_INGRESS_ARRIVAL, f.ingress_port, 0, pkt);

        const double rate_gbps = std::max(0.05, f.current_rate_gbps);
        const double pacing_ns =
            (static_cast<double>(cfg.packet_size_bytes) * 8.0) / rate_gbps;
        const double next_tx_ns = tx_start_ns + std::max(wire_tx_ns, pacing_ns);
        if (next_tx_ns < cfg.duration_ns) {
            push_event(next_tx_ns, EventType::FLOW_TX_READY, fid, 0, empty_pkt);
        }
    };

    auto start_egress_dequeue = [&](int32_t eg_id, double now_ns) {
        EgressQueueState& eq = eg_queues[static_cast<size_t>(eg_id)];
        if (eq.busy || eq.fifo.empty()) {
            return;
        }
        eq.busy = true;
        PacketMeta& head = eq.fifo.front();

        // Dequeue ECN marking on hotspot egress queue using instantaneous queue occupancy
        if (eg_id == 0 && cfg.ecn_enabled) {
            const double p_mark = compute_ecn_prob(cfg, eq.total_queued_bytes);
            if (p_mark >= 1.0 || (p_mark > 0.0 && rng.next_unit() < p_mark)) {
                head.ecn_ce = true;
                out.ecn_marked_packets += 1;
            }
        }

        if (eg_id == 0) {
            const double q_delay_us = std::max(0.0, (now_ns - head.ingress_arr_ns) * 1e-3);
            hotspot_queue_delays_us.push_back(q_delay_us);
        } else {
            const double hol_delay_us = std::max(0.0, (now_ns - head.want_tx_ns) * 1e-3);
            victim_hol_delays_us.push_back(hol_delay_us);
        }

        push_event(now_ns + wire_tx_ns, EventType::SWITCH_EGRESS_DEQUEUE, eg_id, 0, empty_pkt);
    };

    // Discrete-event simulation main loop over [0, cfg.duration_ns]
    const double drain_cutoff_ns = cfg.duration_ns;
    while (!pq.empty()) {
        const Event ev = pq.top();
        pq.pop();
        const double now_ns = ev.time_ns;
        if (now_ns > drain_cutoff_ns) {
            break;
        }

        switch (ev.type) {
            case EventType::FLOW_TX_READY: {
                FlowState& f = flows[static_cast<size_t>(ev.target_id)];
                if (!f.stalled_on_pfc) {
                    try_transmit_flow(ev.target_id, now_ns, now_ns);
                }
                break;
            }

            case EventType::NIC_PFC_PAUSE: {
                IngressPgState& pg = pgs[static_cast<size_t>(ev.target_id)];
                if (ev.gen == pg.pfc_gen) {
                    pg.nic_paused = true;
                }
                break;
            }

            case EventType::NIC_PFC_RESUME: {
                const int32_t port = ev.target_id;
                IngressPgState& pg = pgs[static_cast<size_t>(port)];
                if (ev.gen == pg.pfc_gen && pg.nic_paused) {
                    pg.nic_paused = false;
                    // Wake any flows sharing this ingress port that were stalled on PFC XOFF
                    for (int32_t fid = 0; fid < total_flows; ++fid) {
                        FlowState& f = flows[static_cast<size_t>(fid)];
                        if (f.ingress_port == port && f.stalled_on_pfc) {
                            try_transmit_flow(fid, now_ns, f.pending_want_tx_ns);
                        }
                    }
                }
                break;
            }

            case EventType::SWITCH_INGRESS_ARRIVAL: {
                PacketMeta pkt = ev.pkt;
                IngressPgState& pg = pgs[static_cast<size_t>(pkt.ingress_port)];
                const int64_t pkt_len = pkt.size_bytes;
                const int64_t pool_free_shared =
                    std::max<int64_t>(0, cfg.ing_pool_size_bytes - ing_pool_shared_used);
                const int64_t pool_free_hdrm =
                    (cfg.ing_pool_hdrm_cap_bytes >= 0)
                        ? std::max<int64_t>(0, cfg.ing_pool_hdrm_cap_bytes - ing_pool_hdrm_used)
                        : INT64_MAX;

                bool admitted_ing = false;
                bool assert_pause_now = false;
                int64_t add_guar = 0;
                int64_t add_shared = 0;
                int64_t add_hdrm = 0;

                if (!cfg.pfc_enabled) {
                    // Lossy tail-drop mode when PFC is disabled on port/PG
                    const int64_t guar_room =
                        std::max<int64_t>(0, cfg.pg_guaranteed_bytes - pg.guaranteed_bytes);
                    add_guar = std::min(pkt_len, guar_room);
                    add_shared = pkt_len - add_guar;
                    const int64_t shared_lim = compute_shared_limit(
                        cfg.pg_use_static_th != 0,
                        cfg.pg_static_th_bytes,
                        cfg.pg_dynamic_th,
                        pool_free_shared
                    );
                    if (add_shared == 0 ||
                        (pg.shared_bytes + add_shared <= shared_lim && add_shared <= pool_free_shared)) {
                        admitted_ing = true;
                    } else {
                        out.ingress_tail_drops += 1;
                    }
                } else if (!pg.paused) {
                    const int64_t guar_room =
                        std::max<int64_t>(0, cfg.pg_guaranteed_bytes - pg.guaranteed_bytes);
                    add_guar = std::min(pkt_len, guar_room);
                    const int64_t need_shared = pkt_len - add_guar;
                    const int64_t shared_lim = compute_shared_limit(
                        cfg.pg_use_static_th != 0,
                        cfg.pg_static_th_bytes,
                        cfg.pg_dynamic_th,
                        pool_free_shared
                    );

                    if (need_shared == 0 ||
                        (pg.shared_bytes + need_shared <= shared_lim &&
                         need_shared <= pool_free_shared)) {
                        add_shared = need_shared;
                        admitted_ing = true;
                        const int64_t post_free = std::max<int64_t>(0, pool_free_shared - add_shared);
                        const int64_t post_lim = compute_shared_limit(
                            cfg.pg_use_static_th != 0,
                            cfg.pg_static_th_bytes,
                            cfg.pg_dynamic_th,
                            post_free
                        );
                        if (add_shared > 0 && (pg.shared_bytes + add_shared) >= post_lim) {
                            assert_pause_now = true;
                        }
                    } else {
                        // Crossing XOFF threshold: spill remainder into PG XOFF headroom
                        const int64_t can_shared = std::max<int64_t>(
                            0,
                            std::min(pool_free_shared, shared_lim - pg.shared_bytes)
                        );
                        add_shared = std::min(need_shared, can_shared);
                        add_hdrm = need_shared - add_shared;
                        assert_pause_now = true;

                        const int64_t pg_hdrm_room =
                            std::max<int64_t>(0, cfg.pg_xoff_hdrm_bytes - pg.headroom_bytes);
                        const int64_t hdrm_cap = std::min(pg_hdrm_room, pool_free_hdrm);
                        if (add_hdrm <= hdrm_cap) {
                            admitted_ing = true;
                        } else {
                            out.headroom_overflow_drops += 1;
                            add_guar = 0;
                            add_shared = 0;
                            add_hdrm = 0;
                        }
                    }
                } else {
                    // Already paused in XOFF: post-XOFF in-flight bytes must fit in headroom
                    const int64_t pg_hdrm_room =
                        std::max<int64_t>(0, cfg.pg_xoff_hdrm_bytes - pg.headroom_bytes);
                    const int64_t hdrm_cap = std::min(pg_hdrm_room, pool_free_hdrm);
                    if (pkt_len <= hdrm_cap) {
                        add_hdrm = pkt_len;
                        admitted_ing = true;
                    } else {
                        out.headroom_overflow_drops += 1;
                    }
                }

                if (assert_pause_now && !pg.paused) {
                    pg.paused = true;
                    pg.xoff_trigger_shared_bytes = pg.shared_bytes + add_shared;
                    pg.pause_started_ns = now_ns;
                    pg.pause_frames += 1;
                    out.pfc_pause_frames += 1;
                    pg.pfc_gen += 1;
                    const double nic_pause_ns =
                        now_ns + cfg.switch_pipeline_ns + prop_ns + cfg.nic_mac_reaction_ns;
                    push_event(
                        nic_pause_ns,
                        EventType::NIC_PFC_PAUSE,
                        pkt.ingress_port,
                        pg.pfc_gen,
                        empty_pkt
                    );
                }

                if (!admitted_ing) {
                    break;
                }

                // Check egress queue pool admission
                EgressQueueState& eq = eg_queues[static_cast<size_t>(pkt.egress_port)];
                const int64_t eg_free_shared =
                    std::max<int64_t>(0, cfg.eg_pool_size_bytes - eg_pool_shared_used);
                const int64_t eg_guar_room =
                    std::max<int64_t>(0, cfg.eg_guaranteed_bytes - eq.guaranteed_bytes);
                const int64_t use_eg_guar = std::min(pkt_len, eg_guar_room);
                const int64_t need_eg_shared = pkt_len - use_eg_guar;
                const int64_t eg_shared_lim = compute_shared_limit(
                    cfg.eg_use_static_th != 0,
                    cfg.eg_static_th_bytes,
                    cfg.eg_dynamic_th,
                    eg_free_shared
                );

                if (need_eg_shared > 0 &&
                    (need_eg_shared > eg_free_shared ||
                     eq.shared_bytes + need_eg_shared > eg_shared_lim)) {
                    // Egress lossless pool exhausted
                    out.egress_admission_drops += 1;
                    break;
                }

                // Commit ingress + egress MMU buffer accounting
                pg.guaranteed_bytes += add_guar;
                pg.shared_bytes += add_shared;
                pg.headroom_bytes += add_hdrm;
                ing_pool_shared_used += add_shared;
                ing_pool_hdrm_used += add_hdrm;

                eq.guaranteed_bytes += use_eg_guar;
                eq.shared_bytes += need_eg_shared;
                eq.total_queued_bytes += pkt_len;
                eg_pool_shared_used += need_eg_shared;

                pkt.eg_guaranteed_used = use_eg_guar;
                pkt.eg_shared_used = need_eg_shared;

                out.peak_shared_pool_bytes =
                    std::max(out.peak_shared_pool_bytes, ing_pool_shared_used);
                out.peak_headroom_pool_bytes =
                    std::max(out.peak_headroom_pool_bytes, ing_pool_hdrm_used);
                if (pkt.egress_port == 0) {
                    out.peak_egress_queue_bytes =
                        std::max(out.peak_egress_queue_bytes, eq.total_queued_bytes);
                }

                eq.fifo.push_back(pkt);
                start_egress_dequeue(pkt.egress_port, now_ns);
                break;
            }

            case EventType::SWITCH_EGRESS_DEQUEUE: {
                const int32_t eg_id = ev.target_id;
                EgressQueueState& eq = eg_queues[static_cast<size_t>(eg_id)];
                eq.busy = false;
                if (eq.fifo.empty()) {
                    break;
                }
                PacketMeta pkt = eq.fifo.front();
                eq.fifo.pop_front();

                // Release egress buffer bytes
                eq.guaranteed_bytes -= pkt.eg_guaranteed_used;
                eq.shared_bytes -= pkt.eg_shared_used;
                eq.total_queued_bytes -= pkt.size_bytes;
                eg_pool_shared_used -= pkt.eg_shared_used;

                // Release ingress PG bytes (headroom -> shared -> guaranteed)
                IngressPgState& pg = pgs[static_cast<size_t>(pkt.ingress_port)];
                int64_t rem = pkt.size_bytes;

                const int64_t rel_hdrm = std::min(rem, pg.headroom_bytes);
                pg.headroom_bytes -= rel_hdrm;
                ing_pool_hdrm_used -= rel_hdrm;
                rem -= rel_hdrm;

                const int64_t rel_shared = std::min(rem, pg.shared_bytes);
                pg.shared_bytes -= rel_shared;
                ing_pool_shared_used -= rel_shared;
                rem -= rel_shared;

                const int64_t rel_guar = std::min(rem, pg.guaranteed_bytes);
                pg.guaranteed_bytes -= rel_guar;

                // Check PFC XON resume hysteresis
                if (pg.paused && pg.headroom_bytes == 0) {
                    int64_t resume_th = cfg.pg_xon_bytes;
                    if (cfg.pg_xon_offset_bytes > 0) {
                        resume_th = std::max(
                            cfg.pg_xon_bytes,
                            std::max<int64_t>(0, pg.xoff_trigger_shared_bytes - cfg.pg_xon_offset_bytes)
                        );
                    }
                    int64_t eff_resume =
                        std::min(resume_th, std::max<int64_t>(0, pg.xoff_trigger_shared_bytes - 1));
                    if (pg.xoff_trigger_shared_bytes == 0) {
                        eff_resume = 0;
                    }
                    if (pg.shared_bytes <= eff_resume) {
                        pg.paused = false;
                        const double paused_dur = std::max(0.0, now_ns - pg.pause_started_ns);
                        pg.total_paused_ns +=
                            std::max(0.0, std::min(now_ns, cfg.duration_ns) -
                                              std::min(pg.pause_started_ns, cfg.duration_ns));
                        pg.max_single_pause_ns = std::max(pg.max_single_pause_ns, paused_dur);
                        pg.resume_frames += 1;
                        out.pfc_resume_frames += 1;
                        pg.pfc_gen += 1;
                        const double nic_resume_ns =
                            now_ns + cfg.switch_pipeline_ns + prop_ns + cfg.nic_mac_reaction_ns;
                        push_event(
                            nic_resume_ns,
                            EventType::NIC_PFC_RESUME,
                            pkt.ingress_port,
                            pg.pfc_gen,
                            empty_pkt
                        );
                    }
                }

                push_event(now_ns + prop_ns, EventType::RECEIVER_ARRIVAL, eg_id, 0, pkt);
                start_egress_dequeue(eg_id, now_ns);
                break;
            }

            case EventType::RECEIVER_ARRIVAL: {
                const PacketMeta& pkt = ev.pkt;
                if (pkt.egress_port == 0) {
                    out.hotspot_delivered_packets += 1;
                    out.hotspot_delivered_bytes += pkt.size_bytes;
                    if (pkt.ecn_ce && cfg.dcqcn_enabled && pkt.flow_id < n_senders) {
                        double& last_cnp = last_cnp_sent_ns[static_cast<size_t>(pkt.flow_id)];
                        if (now_ns - last_cnp >= cfg.cnp_interval_ns) {
                            last_cnp = now_ns;
                            out.cnp_packets_sent += 1;
                            const double cnp_arr_ns = now_ns + prop_ns + cfg.switch_pipeline_ns;
                            push_event(
                                cnp_arr_ns,
                                EventType::SENDER_CNP_ARRIVAL,
                                pkt.flow_id,
                                0,
                                empty_pkt
                            );
                        }
                    }
                } else {
                    out.victim_delivered_packets += 1;
                }
                break;
            }

            case EventType::SENDER_CNP_ARRIVAL: {
                FlowState& f = flows[static_cast<size_t>(ev.target_id)];
                if (!f.is_victim && cfg.dcqcn_enabled) {
                    // ConnectX DCQCN RP rate_reduce_monitor_period: cut rate at most once per window
                    if (now_ns - f.last_cnp_rx_ns < cfg.cnp_interval_ns) {
                        break;
                    }
                    f.target_rate_gbps = f.current_rate_gbps;
                    if (f.cnp_received == 0 && cfg.initial_alpha > 0.0) {
                        f.dcqcn_alpha = std::clamp(cfg.initial_alpha, 0.0, 1.0);
                    } else {
                        f.dcqcn_alpha =
                            (1.0 - cfg.dcqcn_g) * f.dcqcn_alpha + cfg.dcqcn_g * 1.0;
                    }
                    f.current_rate_gbps = std::max(
                        cfg.min_rate_gbps,
                        f.current_rate_gbps * (1.0 - 0.5 * f.dcqcn_alpha)
                    );
                    f.cnp_received += 1;
                    f.last_cnp_rx_ns = now_ns;
                    f.last_alpha_decay_ns = now_ns;
                    f.last_rate_inc_ns = now_ns;
                    f.bytes_since_inc = 0;
                    f.rate_inc_stage = 0;
                }
                break;
            }

            case EventType::DCQCN_TIMER_TICK: {
                if (now_ns >= cfg.duration_ns) {
                    break;
                }
                FlowState& f = flows[static_cast<size_t>(ev.target_id)];
                if (!f.is_victim && cfg.dcqcn_enabled && f.cnp_received > 0) {
                    if (now_ns - f.last_cnp_rx_ns >= cfg.alpha_update_interval_ns &&
                        now_ns - f.last_alpha_decay_ns >= cfg.alpha_update_interval_ns) {
                        f.dcqcn_alpha *= (1.0 - cfg.dcqcn_g);
                        f.last_alpha_decay_ns = now_ns;
                    }
                    if (now_ns - f.last_cnp_rx_ns >= cfg.rate_increase_interval_ns &&
                        now_ns - f.last_rate_inc_ns >= cfg.rate_increase_interval_ns) {
                        f.last_rate_inc_ns = now_ns;
                        f.rate_inc_stage += 1;
                        if (f.rate_inc_stage <= cfg.fast_recovery_steps) {
                            f.current_rate_gbps = 0.5 * (f.current_rate_gbps + f.target_rate_gbps);
                        } else {
                            const double inc =
                                (f.rate_inc_stage > cfg.fast_recovery_steps + 5)
                                    ? cfg.hai_rate_gbps
                                    : cfg.ai_rate_gbps;
                            f.target_rate_gbps =
                                std::min(cfg.line_rate_gbps, f.target_rate_gbps + inc);
                            f.current_rate_gbps = 0.5 * (f.current_rate_gbps + f.target_rate_gbps);
                        }
                    }
                }
                const double step =
                    std::max(1000.0, std::min(cfg.alpha_update_interval_ns, cfg.rate_increase_interval_ns) * 0.5);
                if (now_ns + step < cfg.duration_ns) {
                    push_event(now_ns + step, EventType::DCQCN_TIMER_TICK, ev.target_id, 0, empty_pkt);
                }
                break;
            }

            case EventType::TELEMETRY_SAMPLE: {
                if (out.actual_ts_points < max_ts_points) {
                    const int32_t idx = out.actual_ts_points++;
                    int32_t paused_count = 0;
                    for (int32_t p = 1; p <= n_senders; ++p) {
                        if (pgs[static_cast<size_t>(p)].paused) {
                            paused_count += 1;
                        }
                    }
                    double sum_rate = 0.0;
                    for (int32_t i = 0; i < n_senders; ++i) {
                        sum_rate += flows[static_cast<size_t>(i)].current_rate_gbps;
                    }
                    if (ts_time_us) ts_time_us[idx] = now_ns * 1e-3;
                    if (ts_shared_bytes) ts_shared_bytes[idx] = ing_pool_shared_used;
                    if (ts_hdrm_bytes) ts_hdrm_bytes[idx] = ing_pool_hdrm_used;
                    if (ts_egress_bytes) ts_egress_bytes[idx] = eg_queues[0].total_queued_bytes;
                    if (ts_paused_pgs) ts_paused_pgs[idx] = paused_count;
                    if (ts_mean_rate_gbps) {
                        ts_mean_rate_gbps[idx] = sum_rate / static_cast<double>(n_senders);
                    }
                }
                if (now_ns + cfg.sample_interval_ns <= cfg.duration_ns &&
                    out.actual_ts_points < max_ts_points) {
                    push_event(
                        now_ns + cfg.sample_interval_ns,
                        EventType::TELEMETRY_SAMPLE,
                        0,
                        0,
                        empty_pkt
                    );
                }
                break;
            }
        }
    }

    // Finalize pause accounting for any PG still paused at burst end
    double sum_paused_ns = 0.0;
    double max_pause_ns = 0.0;
    for (int32_t p = 1; p <= n_senders; ++p) {
        IngressPgState& pg = pgs[static_cast<size_t>(p)];
        if (pg.paused && pg.pause_started_ns < cfg.duration_ns) {
            const double extra = cfg.duration_ns - pg.pause_started_ns;
            pg.total_paused_ns += extra;
            pg.max_single_pause_ns = std::max(pg.max_single_pause_ns, extra);
        }
        sum_paused_ns += pg.total_paused_ns;
        max_pause_ns = std::max(max_pause_ns, pg.max_single_pause_ns);
    }

    out.pfc_pause_duty_cycle_pct =
        (cfg.duration_ns > 0.0)
            ? std::clamp(
                  100.0 * sum_paused_ns / (cfg.duration_ns * static_cast<double>(n_senders)),
                  0.0,
                  100.0
              )
            : 0.0;
    out.max_single_pause_us = max_pause_ns * 1e-3;

    // Throughput efficiency against egress bottleneck capacity over active window
    const double active_window_ns = std::max(1.0, cfg.duration_ns);
    out.throughput_gbps =
        (static_cast<double>(out.hotspot_delivered_bytes) * 8.0) / active_window_ns;
    out.throughput_efficiency_pct =
        std::clamp(100.0 * out.throughput_gbps / std::max(0.1, cfg.line_rate_gbps), 0.0, 100.0);

    // Queueing latency statistics
    if (!hotspot_queue_delays_us.empty()) {
        double sum_d = 0.0;
        for (double d : hotspot_queue_delays_us) {
            sum_d += d;
        }
        out.mean_queue_delay_us = sum_d / static_cast<double>(hotspot_queue_delays_us.size());
        std::sort(hotspot_queue_delays_us.begin(), hotspot_queue_delays_us.end());
        out.p50_queue_delay_us = percentile_sorted(hotspot_queue_delays_us, 0.50);
        out.p99_queue_delay_us = percentile_sorted(hotspot_queue_delays_us, 0.99);
        out.p999_queue_delay_us = percentile_sorted(hotspot_queue_delays_us, 0.999);
        out.max_queue_delay_us = hotspot_queue_delays_us.back();
    }

    out.ecn_mark_ratio =
        (out.hotspot_delivered_packets > 0)
            ? static_cast<double>(out.ecn_marked_packets) /
                  static_cast<double>(out.hotspot_delivered_packets)
            : 0.0;

    double sum_final_rate = 0.0;
    for (int32_t i = 0; i < n_senders; ++i) {
        sum_final_rate += flows[static_cast<size_t>(i)].current_rate_gbps;
    }
    out.final_mean_sender_rate_gbps = sum_final_rate / static_cast<double>(n_senders);

    // Victim flow HoL metrics
    if (cfg.include_victim_flow) {
        const double victim_bytes =
            static_cast<double>(out.victim_delivered_packets) * static_cast<double>(cfg.packet_size_bytes);
        out.victim_achieved_gbps = (victim_bytes * 8.0) / active_window_ns;
        const double target_v = std::max(0.1, cfg.victim_rate_gbps);
        out.victim_throughput_ratio = std::clamp(out.victim_achieved_gbps / target_v, 0.0, 1.0);
        out.victim_hol_blocking_pct = std::clamp(100.0 * (1.0 - out.victim_throughput_ratio), 0.0, 100.0);
        if (!victim_hol_delays_us.empty()) {
            std::sort(victim_hol_delays_us.begin(), victim_hol_delays_us.end());
            out.victim_p99_hol_delay_us = percentile_sorted(victim_hol_delays_us, 0.99);
        }
    } else {
        out.victim_throughput_ratio = 1.0;
        out.victim_hol_blocking_pct = 0.0;
    }

    // PFC pause storm / deadlock watchdog evaluation
    const bool watchdog_exceeded =
        (cfg.pfc_watchdog_timeout_ns > 0.0 && max_pause_ns >= cfg.pfc_watchdog_timeout_ns);
    const bool sustained_pause_storm =
        (out.pfc_pause_duty_cycle_pct >= 50.0 && out.pfc_pause_frames >= 2 * n_senders);
    const bool lossless_headroom_violated = (cfg.pfc_enabled != 0 && out.headroom_overflow_drops > 0);

    out.pfc_storm_or_deadlock_triggered =
        (watchdog_exceeded || sustained_pause_storm || lossless_headroom_violated) ? 1 : 0;

    *out_ptr = out;
    return 0;
}
