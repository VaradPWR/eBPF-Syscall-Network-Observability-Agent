# eBPF Syscall & Network Observability Agent

A lightweight Linux observability daemon written in Go and C using `cilium/ebpf` (CO-RE / `bpf2go`). It loads eBPF programs directly into the Linux kernel to stream live process executions, aggregate file opens per PID, classify L3/L4 packets at the XDP layer, and export metrics to Prometheus.

## Architecture

```text
+-------------------------------------------------------------------+
|                           Linux Kernel                            |
|                                                                   |
|  tracepoint/sys_enter_execve ──► BPF_MAP_TYPE_RINGBUF (events)    |
|  tracepoint/sys_enter_openat ──► BPF_MAP_TYPE_HASH (open_counts)  |
|  XDP hook (eth/ip/ip6)       ──► BPF_MAP_TYPE_PERCPU_ARRAY (stats)|
|                              ◄── BPF_MAP_TYPE_ARRAY (xdp_config)  |
+-------------------------------------------------------------------+
                 │                           ▲
                 ▼                           │
+-------------------------------------------------------------------+
|                       Go Userspace Daemon                         |
|  - ringbuf.Reader (real-time execve stream)                       |
|  - Custom prometheus.Collector (/metrics on :2112)                |
|  - CLI summary & -drop-icmp XDP policy control                    |
+-------------------------------------------------------------------+
