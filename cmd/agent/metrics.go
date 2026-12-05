package main

import (
	"log"

	"github.com/cilium/ebpf"
	"github.com/prometheus/client_golang/prometheus"
)

type ebpfCollector struct {
	iface      string
	openCounts *ebpf.Map
	xdpStats   *ebpf.Map

	openatDesc     *prometheus.Desc
	xdpPacketsDesc *prometheus.Desc
	xdpBytesDesc   *prometheus.Desc
}

func newEBPFCollector(iface string, openCounts, xdpStats *ebpf.Map) *ebpfCollector {
	return &ebpfCollector{
		iface:      iface,
		openCounts: openCounts,
		xdpStats:   xdpStats,
		openatDesc: prometheus.NewDesc(
			"ebpf_openat_total",
			"Total openat syscalls aggregated by process name from BPF hash map.",
			[]string{"comm"}, nil,
		),
		xdpPacketsDesc: prometheus.NewDesc(
			"ebpf_xdp_packets_total",
			"Total incoming packets classified at XDP layer by protocol.",
			[]string{"interface", "protocol"}, nil,
		),
		xdpBytesDesc: prometheus.NewDesc(
			"ebpf_xdp_bytes_total",
			"Total incoming bytes classified at XDP layer by protocol.",
			[]string{"interface", "protocol"}, nil,
		),
	}
}

func (c *ebpfCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.openatDesc
	ch <- c.xdpPacketsDesc
	ch <- c.xdpBytesDesc
}

func (c *ebpfCollector) Collect(ch chan<- prometheus.Metric) {
	// 1. Read open_counts BPF hash map and aggregate by comm to avoid PID cardinality explosion
	commTotals := make(map[string]uint64)
	var pid uint32
	var val execOpenStats

	iter := c.openCounts.Iterate()
	for iter.Next(&pid, &val) {
		commTotals[cStr(val.Comm[:])] += val.Count
	}
	if err := iter.Err(); err != nil {
		log.Printf("prometheus collect open_counts: %v", err)
	}
	for comm, count := range commTotals {
		ch <- prometheus.MustNewConstMetric(c.openatDesc, prometheus.CounterValue, float64(count), comm)
	}

	// 2. Read xdp_stats per-CPU array and sum across all CPU cores
	for i, name := range protoNames {
		key := uint32(i)
		var perCPU []xdpProtoStats
		if err := c.xdpStats.Lookup(&key, &perCPU); err != nil {
			log.Printf("prometheus collect xdp_stats[%s]: %v", name, err)
			continue
		}
		var totalPkts, totalBytes uint64
		for _, cpuStat := range perCPU {
			totalPkts += cpuStat.Packets
			totalBytes += cpuStat.Bytes
		}
		ch <- prometheus.MustNewConstMetric(c.xdpPacketsDesc, prometheus.CounterValue, float64(totalPkts), c.iface, name)
		ch <- prometheus.MustNewConstMetric(c.xdpBytesDesc, prometheus.CounterValue, float64(totalBytes), c.iface, name)
	}
}
