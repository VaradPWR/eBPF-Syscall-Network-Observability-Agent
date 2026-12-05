.PHONY: vmlinux generate build clean

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/headers/vmlinux.h

generate: vmlinux
	go generate ./...

build: generate
	go build -o bin/agent ./cmd/agent

clean:
	rm -rf bin/ cmd/agent/*_bpf*.go cmd/agent/*_bpf*.o
