//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800

enum proto_idx {
    PROTO_TCP   = 0,
    PROTO_UDP   = 1,
    PROTO_ICMP  = 2,
    PROTO_OTHER = 3,
    PROTO_MAX   = 4,
};

struct proto_stats {
    u64 packets;
    u64 bytes;
};

// Force BTF emission so bpf2go generates xdpProtoStats
const struct proto_stats *unused_proto __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, PROTO_MAX);
    __type(key, u32);
    __type(value, struct proto_stats);
} xdp_stats SEC(".maps");

SEC("xdp")
int xdp_classify(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    u32 key = PROTO_OTHER;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end) {
            return XDP_PASS;
        }

        switch (ip->protocol) {
        case IPPROTO_TCP:
            key = PROTO_TCP;
            break;
        case IPPROTO_UDP:
            key = PROTO_UDP;
            break;
        case IPPROTO_ICMP:
            key = PROTO_ICMP;
            break;
        default:
            key = PROTO_OTHER;
            break;
        }
    }

    struct proto_stats *stats = bpf_map_lookup_elem(&xdp_stats, &key);
    if (stats) {
        // Lock-free: BPF runs with preemption disabled on the current CPU's slot
        stats->packets++;
        stats->bytes += (u64)(data_end - data);
    }

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
