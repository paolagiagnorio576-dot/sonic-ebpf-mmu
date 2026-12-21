// SPDX-License-Identifier: MIT
/*
 * bpf/test_roce_ecn_mark.c
 *
 * Userspace verification harness compiled with host GCC against real Linux UAPI
 * headers (<linux/bpf.h>, <linux/pkt_cls.h>, <linux/if_ether.h>, <linux/ip.h>,
 * <linux/udp.h>). Executes the unmodified roce_ecn_mark_tc() classifier over
 * raw Ethernet / 802.1Q VLAN / IPv4 / UDP RoCEv2 (port 4791) packet buffers
 * allocated in <2 GiB virtual address space (MAP_32BIT) so __sk_buff.__u32
 * data/data_end offsets resolve directly without altering the BPF datapath code.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include <linux/bpf.h>

#define BPF_USERSPACE_HARNESS 1
#define SEC(NAME)

struct roce_ecn_config;
struct roce_ecn_stats;

static int g_ctrl_map_tag = 1;
static int g_stats_map_tag = 2;
#define roce_mmu_ctrl_map  g_ctrl_map_tag
#define roce_mmu_stats_map g_stats_map_tag

static void *bpf_map_lookup_elem(void *map, const void *key);
static long bpf_skb_store_bytes(
    struct __sk_buff *skb, uint32_t offset, const void *from, uint32_t len, uint64_t flags
);
static long bpf_l3_csum_replace(
    struct __sk_buff *skb, uint32_t offset, uint64_t from, uint64_t to, uint64_t size
);

#include "roce_ecn_mark.c"

static struct roce_ecn_config g_cfg;
static struct roce_ecn_stats g_stats;

static void *bpf_map_lookup_elem(void *map, const void *key) {
    uint32_t idx = *(const uint32_t *)key;
    if (idx != 0) {
        return NULL;
    }
    if (map == &g_ctrl_map_tag) {
        return &g_cfg;
    }
    if (map == &g_stats_map_tag) {
        return &g_stats;
    }
    return NULL;
}

static long bpf_skb_store_bytes(
    struct __sk_buff *skb, uint32_t offset, const void *from, uint32_t len, uint64_t flags
) {
    (void)flags;
    uint8_t *base = (uint8_t *)(uintptr_t)skb->data;
    uint8_t *end = (uint8_t *)(uintptr_t)skb->data_end;
    if (base + offset + len > end) {
        return -1;
    }
    memcpy(base + offset, from, len);
    return 0;
}

/* RFC 1624 incremental 16-bit ones'-complement checksum update */
static long bpf_l3_csum_replace(
    struct __sk_buff *skb, uint32_t offset, uint64_t from, uint64_t to, uint64_t size
) {
    if (size != sizeof(uint16_t)) {
        return -1;
    }
    uint8_t *base = (uint8_t *)(uintptr_t)skb->data;
    uint8_t *end = (uint8_t *)(uintptr_t)skb->data_end;
    if (base + offset + sizeof(uint16_t) > end) {
        return -1;
    }

    uint16_t hc = 0;
    memcpy(&hc, base + offset, sizeof(uint16_t));
    uint16_t m_old = (uint16_t)(from & 0xFFFFU);
    uint16_t m_new = (uint16_t)(to & 0xFFFFU);

    uint32_t sum = (uint32_t)(uint16_t)(~hc) + (uint32_t)(uint16_t)(~m_old) + (uint32_t)m_new;
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    uint16_t hc_new = (uint16_t)(~sum);
    memcpy(base + offset, &hc_new, sizeof(uint16_t));
    return 0;
}

static uint16_t ipv4_header_checksum(const void *iph_ptr, size_t ihl_bytes) {
    const uint8_t *bytes = (const uint8_t *)iph_ptr;
    uint32_t sum = 0;
    for (size_t i = 0; i < ihl_bytes; i += 2) {
        uint16_t word = 0;
        memcpy(&word, bytes + i, sizeof(uint16_t));
        sum += word;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static size_t build_roce_packet(
    uint8_t *buf, uint8_t tos, uint16_t udp_dport, int with_vlan
) {
    memset(buf, 0, 256);
    size_t off = 0;
    struct ethhdr *eth = (struct ethhdr *)(buf + off);
    eth->h_dest[0] = 0x02;
    eth->h_source[0] = 0x02;
    off += sizeof(struct ethhdr);

    if (with_vlan) {
        eth->h_proto = bpf_htons(ETH_P_8021Q);
        struct vlan_hdr_min *vh = (struct vlan_hdr_min *)(buf + off);
        vh->h_vlan_TCI = bpf_htons(3U << 13); /* PCP = 3 lossless RoCEv2 */
        vh->h_vlan_encapsulated_proto = bpf_htons(ETH_P_IP);
        off += sizeof(struct vlan_hdr_min);
    } else {
        eth->h_proto = bpf_htons(ETH_P_IP);
    }

    struct iphdr *iph = (struct iphdr *)(buf + off);
    iph->version = 4;
    iph->ihl = 5;
    iph->tos = tos;
    iph->tot_len = bpf_htons((uint16_t)(sizeof(struct iphdr) + sizeof(struct udphdr) + 16));
    iph->id = bpf_htons(0x1234);
    iph->ttl = 64;
    iph->protocol = IPPROTO_UDP;
    iph->saddr = 0x0100000aU; /* 10.0.0.1 */
    iph->daddr = 0x0200000aU; /* 10.0.0.2 */
    iph->check = 0;
    iph->check = ipv4_header_checksum(iph, sizeof(struct iphdr));
    assert(ipv4_header_checksum(iph, sizeof(struct iphdr)) == 0);
    off += sizeof(struct iphdr);

    struct udphdr *udph = (struct udphdr *)(buf + off);
    udph->source = bpf_htons(54321);
    udph->dest = bpf_htons(udp_dport);
    udph->len = bpf_htons((uint16_t)(sizeof(struct udphdr) + 16));
    udph->check = 0;
    off += sizeof(struct udphdr) + 16;
    return off;
}

int main(void) {
    uint8_t *pkt_buf = mmap(
        NULL,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT,
        -1,
        0
    );
    if (pkt_buf == MAP_FAILED) {
        perror("mmap(MAP_32BIT)");
        return 1;
    }

    memset(&g_cfg, 0, sizeof(g_cfg));
    memset(&g_stats, 0, sizeof(g_stats));
    g_cfg.watermark_bytes = 196608; /* 192 KiB */
    g_cfg.enable_marking = 1;

    struct __sk_buff skb;
    memset(&skb, 0, sizeof(skb));

    /* Case 1: Queue below watermark -> ECT(0) RoCEv2 packet remains ECT(0) */
    g_cfg.current_queue_bytes = 65536;
    size_t len = build_roce_packet(pkt_buf, (26U << 2) | IPTOS_ECN_ECT0, ROCE_V2_UDP_DPORT, 0);
    skb.data = (uint32_t)(uintptr_t)pkt_buf;
    skb.data_end = (uint32_t)((uintptr_t)pkt_buf + len);
    assert(roce_ecn_mark_tc(&skb) == TC_ACT_OK);
    struct iphdr *iph = (struct iphdr *)(pkt_buf + sizeof(struct ethhdr));
    assert((iph->tos & IPTOS_ECN_MASK) == IPTOS_ECN_ECT0);
    assert(ipv4_header_checksum(iph, sizeof(struct iphdr)) == 0);
    assert(g_stats.roce_packets_seen == 1 && g_stats.ecn_ce_marked == 0);

    /* Case 2: Queue >= watermark -> ECT(0) RoCEv2 marked CE (0b11), DSCP preserved, csum valid */
    g_cfg.current_queue_bytes = 262144;
    len = build_roce_packet(pkt_buf, (26U << 2) | IPTOS_ECN_ECT0, ROCE_V2_UDP_DPORT, 0);
    skb.data = (uint32_t)(uintptr_t)pkt_buf;
    skb.data_end = (uint32_t)((uintptr_t)pkt_buf + len);
    assert(roce_ecn_mark_tc(&skb) == TC_ACT_OK);
    iph = (struct iphdr *)(pkt_buf + sizeof(struct ethhdr));
    assert((iph->tos & IPTOS_ECN_MASK) == IPTOS_ECN_CE);
    assert((iph->tos >> 2) == 26U);
    assert(ipv4_header_checksum(iph, sizeof(struct iphdr)) == 0);
    assert(g_stats.roce_packets_seen == 2 && g_stats.ecn_ce_marked == 1);

    /* Case 3: 802.1Q VLAN-tagged (PCP 3) ECT(1) RoCEv2 -> marked CE, csum valid */
    len = build_roce_packet(pkt_buf, (48U << 2) | IPTOS_ECN_ECT1, ROCE_V2_UDP_DPORT, 1);
    skb.data = (uint32_t)(uintptr_t)pkt_buf;
    skb.data_end = (uint32_t)((uintptr_t)pkt_buf + len);
    assert(roce_ecn_mark_tc(&skb) == TC_ACT_OK);
    iph = (struct iphdr *)(pkt_buf + sizeof(struct ethhdr) + sizeof(struct vlan_hdr_min));
    assert((iph->tos & IPTOS_ECN_MASK) == IPTOS_ECN_CE);
    assert((iph->tos >> 2) == 48U);
    assert(ipv4_header_checksum(iph, sizeof(struct iphdr)) == 0);
    assert(g_stats.roce_packets_seen == 3 && g_stats.ecn_ce_marked == 2);

    /* Case 4: Non-ECT RoCEv2 packet above watermark -> RFC 3168 Not-ECT left untouched */
    len = build_roce_packet(pkt_buf, (26U << 2) | IPTOS_ECN_NOT_ECT, ROCE_V2_UDP_DPORT, 0);
    skb.data = (uint32_t)(uintptr_t)pkt_buf;
    skb.data_end = (uint32_t)((uintptr_t)pkt_buf + len);
    assert(roce_ecn_mark_tc(&skb) == TC_ACT_OK);
    iph = (struct iphdr *)(pkt_buf + sizeof(struct ethhdr));
    assert((iph->tos & IPTOS_ECN_MASK) == IPTOS_ECN_NOT_ECT);
    assert(g_stats.roce_packets_seen == 4 && g_stats.non_ect_skipped == 1);

    /* Case 5: Already-CE RoCEv2 packet above watermark -> counted in already_ce, csum valid */
    len = build_roce_packet(pkt_buf, (26U << 2) | IPTOS_ECN_CE, ROCE_V2_UDP_DPORT, 0);
    skb.data = (uint32_t)(uintptr_t)pkt_buf;
    skb.data_end = (uint32_t)((uintptr_t)pkt_buf + len);
    assert(roce_ecn_mark_tc(&skb) == TC_ACT_OK);
    iph = (struct iphdr *)(pkt_buf + sizeof(struct ethhdr));
    assert((iph->tos & IPTOS_ECN_MASK) == IPTOS_ECN_CE);
    assert(ipv4_header_checksum(iph, sizeof(struct iphdr)) == 0);
    assert(g_stats.roce_packets_seen == 5 && g_stats.already_ce == 1);

    /* Case 6: Non-RoCEv2 UDP port (e.g., DNS/53) -> ignored */
    len = build_roce_packet(pkt_buf, (26U << 2) | IPTOS_ECN_ECT0, 53, 0);
    skb.data = (uint32_t)(uintptr_t)pkt_buf;
    skb.data_end = (uint32_t)((uintptr_t)pkt_buf + len);
    assert(roce_ecn_mark_tc(&skb) == TC_ACT_OK);
    iph = (struct iphdr *)(pkt_buf + sizeof(struct ethhdr));
    assert((iph->tos & IPTOS_ECN_MASK) == IPTOS_ECN_ECT0);
    assert(g_stats.roce_packets_seen == 5);

    /* Case 7: Truncated Ethernet/IPv4 frame -> safe verifier bounds bailout */
    skb.data = (uint32_t)(uintptr_t)pkt_buf;
    skb.data_end = (uint32_t)((uintptr_t)pkt_buf + 10);
    assert(roce_ecn_mark_tc(&skb) == TC_ACT_OK);

    munmap(pkt_buf, 4096);
    printf(
        "PASS: roce_ecn_mark_tc verified (seen=%llu, marked=%llu, already_ce=%llu, non_ect=%llu)\n",
        (unsigned long long)g_stats.roce_packets_seen,
        (unsigned long long)g_stats.ecn_ce_marked,
        (unsigned long long)g_stats.already_ce,
        (unsigned long long)g_stats.non_ect_skipped
    );
    return 0;
}
