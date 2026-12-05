package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

//go:generate go tool bpf2go -type event -type open_stats exec ../../bpf/trace_exec.c -- -I../../bpf/headers -Wno-missing-declarations
//go:generate go tool bpf2go -type proto_stats xdp ../../bpf/xdp_stats.c -- -I../../bpf/headers -Wno-missing-declarations

var protoNames = [4]string{"TCP", "UDP", "ICMP", "OTHER"}

type pidStat struct {
	pid   uint32
	comm  string
	count uint64
}

func cStr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i != -1 {
		return string(b[:i])
	}
	return string(b)
}

func main() {
	ifaceName := flag.String("iface", "lo", "Network interface to attach XDP hook (e.g. lo, wlan0, enp3s0)")
	mode := flag.String("mode", "both", "Output mode: cli, metrics, or both")
	addr := flag.String("addr", ":2112", "HTTP listen address for Prometheus /metrics")
	flag.Parse()

	enableCLI := *mode == "cli" || *mode == "both"
	enableMetrics := *mode == "metrics" || *mode == "both"
	if !enableCLI && !enableMetrics {
		log.Fatalf("invalid -mode %q: must be cli, metrics, or both", *mode)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock: %v", err)
	}

	var execObjs execObjects
	if err := loadExecObjects(&execObjs, nil); err != nil {
		log.Fatalf("loading exec eBPF objects: %v", err)
	}
	defer execObjs.Close()

	var xdpObjs xdpObjects
	if err := loadXdpObjects(&xdpObjs, nil); err != nil {
		log.Fatalf("loading xdp eBPF objects: %v", err)
	}
	defer xdpObjs.Close()

	tpExec, err := link.Tracepoint("syscalls", "sys_enter_execve", execObjs.HandleExecve, nil)
	if err != nil {
		log.Fatalf("attaching execve tracepoint: %v", err)
	}
	defer tpExec.Close()

	tpOpen, err := link.Tracepoint("syscalls", "sys_enter_openat", execObjs.HandleOpenat, nil)
	if err != nil {
		log.Fatalf("attaching openat tracepoint: %v", err)
	}
	defer tpOpen.Close()

	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("looking up interface %q: %v", *ifaceName, err)
	}
	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   xdpObjs.XdpClassify,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatalf("attaching XDP to %q: %v", *ifaceName, err)
	}
	defer xdpLink.Close()
	log.Printf("Attached XDP classifier to interface %q (index %d)", iface.Name, iface.Index)

	rd, err := ringbuf.NewReader(execObjs.Events)
	if err != nil {
		log.Fatalf("opening ringbuf reader: %v", err)
	}
	defer rd.Close()

	// Prometheus registry & HTTP server
	execveCounter := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ebpf_execve_total",
			Help: "Total execve syscalls streamed from the BPF ring buffer.",
		},
		[]string{"comm"},
	)

	var srv *http.Server
	if enableMetrics {
		reg := prometheus.NewRegistry()
		reg.MustRegister(execveCounter)
		reg.MustRegister(newEBPFCollector(iface.Name, execObjs.OpenCounts, xdpObjs.XdpStats))

		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
		srv = &http.Server{Addr: *addr, Handler: mux}

		go func() {
			log.Printf("Serving Prometheus metrics on http://localhost%s/metrics", *addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("metrics server error: %v", err)
			}
		}()
	}

	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		close(stop)
		_ = rd.Close()
		if srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}
	}()

	// CLI periodic map summary
	if enableCLI {
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()

			for {
				select {
					case <-stop:
						return
					case <-ticker.C:
						var stats []pidStat
						var pid uint32
						var val execOpenStats

						iter := execObjs.OpenCounts.Iterate()
						for iter.Next(&pid, &val) {
							stats = append(stats, pidStat{
								pid:   pid,
								comm:  cStr(val.Comm[:]),
								       count: val.Count,
							})
						}
						if err := iter.Err(); err != nil {
							log.Printf("iterating open_counts: %v", err)
						} else {
							sort.Slice(stats, func(i, j int) bool {
								return stats[i].count > stats[j].count
							})
							fmt.Println("\n--- Top 5 File Openers (openat) ---")
							fmt.Printf("%-8s %-16s %s\n", "PID", "COMM", "OPENS")
							limit := min(5, len(stats))
							for _, s := range stats[:limit] {
								fmt.Printf("%-8d %-16s %d\n", s.pid, s.comm, s.count)
							}
						}

						fmt.Printf("\n--- XDP Packet Stats (%s) ---\n", iface.Name)
						fmt.Printf("%-8s %-12s %s\n", "PROTO", "PACKETS", "BYTES")
						for i, name := range protoNames {
							key := uint32(i)
							var perCPU []xdpProtoStats
							if err := xdpObjs.XdpStats.Lookup(&key, &perCPU); err != nil {
								log.Printf("looking up xdp_stats[%s]: %v", name, err)
								continue
							}
							var totalPkts, totalBytes uint64
							for _, cpuStat := range perCPU {
								totalPkts += cpuStat.Packets
								totalBytes += cpuStat.Bytes
							}
							fmt.Printf("%-8s %-12d %d\n", name, totalPkts, totalBytes)
						}
						fmt.Println("-----------------------------------")
				}
			}
		}()

		fmt.Printf("%-8s %-6s %-16s %s\n", "PID", "UID", "COMM", "FILENAME")
	}

	var ev execEvent
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("reading ringbuf: %v", err)
			continue
		}

		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &ev); err != nil {
			log.Printf("parsing event: %v", err)
			continue
		}

		comm := cStr(ev.Comm[:])
		if enableMetrics {
			execveCounter.WithLabelValues(comm).Inc()
		}
		if enableCLI {
			fmt.Printf("%-8d %-6d %-16s %s\n", ev.Pid, ev.Uid, comm, cStr(ev.Filename[:]))
		}
	}
}
