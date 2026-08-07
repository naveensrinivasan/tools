CLANG   ?= clang
BPFTOOL ?= bpftool
CC      ?= cc

ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
INCS := $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')

BPF_O := bpf/output/opensnoop.bpf.o
BIN   := output/opensnoop

.PHONY: all clean run

all: $(BIN)

bpf/output/vmlinux.h:
	mkdir -p bpf/output
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BPF_O): bpf/opensnoop.bpf.c bpf/output/vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
		-Ibpf/output $(INCS) -Wall -Wno-missing-declarations -mcpu=v4 \
		-c bpf/opensnoop.bpf.c -o bpf/output/opensnoop.tmp.bpf.o
	$(BPFTOOL) gen object $@ bpf/output/opensnoop.tmp.bpf.o
	rm -f bpf/output/opensnoop.tmp.bpf.o

$(BIN): opensnoop.c $(BPF_O)
	mkdir -p output
	$(CC) -O2 -g -Wall -Wextra -o $@ opensnoop.c -l:libbpf.so.1 -lelf -lz

run: $(BIN)
	sudo $(BIN) $(BPF_O)

clean:
	rm -rf output bpf/output
