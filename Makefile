CLANG ?= clang
LLC ?= llc
BPFTOOL ?= bpftool
GO ?= go

ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
KERNEL_HEADERS ?= /usr/include

BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)
BPF_CFLAGS += -I$(KERNEL_HEADERS)
BPF_CFLAGS += -I/usr/include/x86_64-linux-gnu
BPF_CFLAGS += -Wall -Wno-unused-value -Wno-pointer-sign -Wno-compare-distinct-pointer-types

BPF_SRC := bpf/honeypot.bpf.c
BPF_OBJ := bpf/honeypot.bpf.o

GO_SRC := $(shell find . -name '*.go' -type f)
GO_BIN := bin/honeypotd

.PHONY: all clean bpf go generate vmlinux

all: bpf go

bpf: $(BPF_OBJ)

$(BPF_OBJ): $(BPF_SRC) bpf/honeypot_maps.h bpf/rswitch_compat.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

generate: $(BPF_OBJ)
	$(GO) generate ./...

go: generate
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -o $(GO_BIN) ./cmd/honeypotd

vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

clean:
	rm -f $(BPF_OBJ) $(GO_BIN)
	rm -f internal/bpf/*_bpfel.go internal/bpf/*_bpfeb.go
	rm -f internal/bpf/*_bpfel.o internal/bpf/*_bpfeb.o

install: all
	install -m 755 $(GO_BIN) /usr/local/bin/

test:
	$(GO) test -v ./...

lint:
	$(GO) vet ./...
	staticcheck ./...

fmt:
	$(GO) fmt ./...
	clang-format -i bpf/*.c bpf/*.h
