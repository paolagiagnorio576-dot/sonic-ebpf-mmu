// SPDX-License-Identifier: MIT
/*
 * bpf/roce_ecn_mark.c
 *
 * Standards-compliant Linux Traffic Control (TC clsact direct-action) eBPF
 * program that classifies Ethernet / optional 802.1Q PFC VLAN / IPv4 / UDP
 * RoCEv2 frames (destination UDP port 4791) and marks IPv4 ECN Congestion
 * Experienced (CE = 0b11) when queue occupancy meets or exceeds a watermark
 * stored in a BPF_MAP_TYPE_ARRAY control map.
 *
 * Build to BPF ELF object (requires clang with BPF target backend):
 *   clang -O2 -g -target bpf -Wall -Wextra -c roce_ecn_mark.c -o roce_ecn_mark.o
 *
 * Note on GPL vs MIT helper license tag:
 *   All helpers invoked below (bpf_map_lookup_elem, bpf_l3_csum_replace,
 *   bpf_skb_store_bytes) are non-GPL-only core networking helpers in the Linux
 *   kernel, allowing dual MIT/BSD/GPL compatibility; "Dual MIT/GPL" satisfies
 *   strict verifier license checks while keeping the source MIT-licensed.
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <stddef.h>

#define ROCE_V2_UDP_DPORT 4791

#define IPTOS_ECN_MASK    0x03
#define IPTOS_ECN_NOT_ECT 0x00
#define IPTOS_ECN_ECT1    0x01
#define IPTOS_ECN_ECT0    0x02
#define IPTOS_ECN_CE      0x03

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif

#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#else
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#endif

struct vlan_hdr_min {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct roce_ecn_config {
    __u64 watermark_bytes;
    __u64 current_queue_bytes;
    __u32 enable_marking;
    __u32 reserved;
};

struct roce_ecn_stats {
    __u64 roce_packets_seen;
    __u64 ecn_ce_marked;
    __u64 already_ce;
    __u64 non_ect_skipped;
};

#ifndef BPF_USERSPACE_HARNESS

#if defined(__has_include) && __has_include(<bpf/bpf_helpers.h>)
#include <bpf/bpf_helpers.h>
#else
#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_skb_store_bytes)(
    struct __sk_buff *skb, __u32 offset, const void *from, __u32 len, __u64 flags
) = (void *)BPF_FUNC_skb_store_bytes;
static long (*bpf_l3_csum_replace)(
    struct __sk_buff *skb, __u32 offset, __u64 from, __u64 to, __u64 size
) = (void *)BPF_FUNC_l3_csum_replace;
#endif

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct roce_ecn_config);
} roce_mmu_ctrl_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct roce_ecn_stats);
} roce_mmu_stats_map SEC(".maps");

#endif /* !BPF_USERSPACE_HARNESS */

SEC("classifier")
int roce_ecn_mark_tc(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return TC_ACT_OK;
    }

    __u16 h_proto = eth->h_proto;
    __u32 l3_offset = sizeof(struct ethhdr);

    /* Unwrap optional IEEE 802.1Q / 802.1ad VLAN tag carrying PFC PCP bits */
    if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
        struct vlan_hdr_min *vhdr = (void *)((char *)data + l3_offset);
        if ((void *)(vhdr + 1) > data_end) {
            return TC_ACT_OK;
        }
        h_proto = vhdr->h_vlan_encapsulated_proto;
        l3_offset += sizeof(struct vlan_hdr_min);
    }

    if (h_proto != bpf_htons(ETH_P_IP)) {
        return TC_ACT_OK;
    }

    struct iphdr *iph = (void *)((char *)data + l3_offset);
    if ((void *)(iph + 1) > data_end) {
        return TC_ACT_OK;
    }
    if (iph->version != 4 || iph->protocol != IPPROTO_UDP) {
        return TC_ACT_OK;
    }

    __u32 ihl_bytes = (__u32)iph->ihl * 4U;
    if (ihl_bytes < sizeof(struct iphdr) || ihl_bytes > 60U) {
        return TC_ACT_OK;
    }
    if ((void *)((char *)iph + ihl_bytes) > data_end) {
        return TC_ACT_OK;
    }

    struct udphdr *udph = (void *)((char *)iph + ihl_bytes);
    if ((void *)(udph + 1) > data_end) {
        return TC_ACT_OK;
    }
    if (udph->dest != bpf_htons(ROCE_V2_UDP_DPORT)) {
        return TC_ACT_OK;
    }

    __u32 key = 0;
    struct roce_ecn_stats *stats = bpf_map_lookup_elem(&roce_mmu_stats_map, &key);
    if (stats) {
        __sync_fetch_and_add(&stats->roce_packets_seen, 1);
    }

    struct roce_ecn_config *cfg = bpf_map_lookup_elem(&roce_mmu_ctrl_map, &key);
    if (!cfg || !cfg->enable_marking) {
        return TC_ACT_OK;
    }
    if (cfg->current_queue_bytes < cfg->watermark_bytes) {
        return TC_ACT_OK;
    }

    __u8 old_tos = iph->tos;
    __u8 ecn_bits = old_tos & IPTOS_ECN_MASK;

    if (ecn_bits == IPTOS_ECN_NOT_ECT) {
        if (stats) {
            __sync_fetch_and_add(&stats->non_ect_skipped, 1);
        }
        return TC_ACT_OK;
    }
    if (ecn_bits == IPTOS_ECN_CE) {
        if (stats) {
            __sync_fetch_and_add(&stats->already_ce, 1);
        }
        return TC_ACT_OK;
    }

    /* Transition ECT(0) or ECT(1) -> CE (0b11) and update RFC 1624 IPv4 checksum */
    __u8 new_tos = (__u8)((old_tos & ~IPTOS_ECN_MASK) | IPTOS_ECN_CE);
    __u8 first_byte = *((__u8 *)iph);

    __u16 old_word = 0;
    __u16 new_word = 0;
    __builtin_memcpy(&old_word, iph, sizeof(__u16));
    __u8 new_pair[2] = {first_byte, new_tos};
    __builtin_memcpy(&new_word, new_pair, sizeof(__u16));

    __u32 csum_off = l3_offset + (__u32)offsetof(struct iphdr, check);
    __u32 tos_off = l3_offset + (__u32)offsetof(struct iphdr, tos);

    if (bpf_l3_csum_replace(skb, csum_off, old_word, new_word, sizeof(__u16)) < 0) {
        return TC_ACT_OK;
    }
    if (bpf_skb_store_bytes(skb, tos_off, &new_tos, sizeof(new_tos), 0) < 0) {
        return TC_ACT_OK;
    }

    if (stats) {
        __sync_fetch_and_add(&stats->ecn_ce_marked, 1);
    }
    return TC_ACT_OK;
}

#ifndef BPF_USERSPACE_HARNESS
char _license[] SEC("license") = "Dual MIT/GPL";
#endif
