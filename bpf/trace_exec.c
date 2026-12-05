//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define FILENAME_LEN  128

struct event {
    u32 pid;
    u32 uid;
    u8 comm[TASK_COMM_LEN];
    u8 filename[FILENAME_LEN];
};

struct open_stats {
    u64 count;
    u8 comm[TASK_COMM_LEN];
};

// Force BTF emission so bpf2go generates Go structs for both types
const struct event *unused_event __attribute__((unused));
const struct open_stats *unused_stats __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // 1 MB ring buffer
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, struct open_stats);
} open_counts SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(struct trace_event_raw_sys_enter *ctx) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }

    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = (u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    const char *filename = (const char *)BPF_CORE_READ(ctx, args[0]);
    bpf_probe_read_user_str(&e->filename, sizeof(e->filename), filename);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;

    struct open_stats *stats = bpf_map_lookup_elem(&open_counts, &pid);
    if (stats) {
        __sync_fetch_and_add(&stats->count, 1);
    } else {
        struct open_stats init = { .count = 1 };
        bpf_get_current_comm(&init.comm, sizeof(init.comm));
        bpf_map_update_elem(&open_counts, &pid, &init, BPF_ANY);
    }

    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
