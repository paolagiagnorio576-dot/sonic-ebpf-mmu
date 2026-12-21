# SPDX-License-Identifier: MIT
# Makefile for Linux TC eBPF RoCEv2 ECN marker (roce_ecn_mark.c)
#
# - If clang is installed: compiles bpf/roce_ecn_mark.o via `clang -O2 -g -target bpf -c`
# - Always compiles & executes the GCC userspace __sk_buff verification harness
#   (bpf/test_roce_ecn_mark) against /usr/include/linux/{bpf,pkt_cls,if_ether,ip,udp}.h

CLANG ?= clang
CC ?= gcc
MULTIARCH_INC := $(wildcard /usr/include/$(shell uname -m)-linux-gnu)
BPF_CFLAGS := -O2 -g -target bpf -Wall -Wextra -Werror $(if $(MULTIARCH_INC),-I$(MULTIARCH_INC),)
HOST_CFLAGS := -O2 -g -Wall -Wextra -Werror

CLANG_BIN := $(shell command -v $(CLANG) 2>/dev/null)

.PHONY: all bpf harness test clean status

all: bpf harness

status:
	@if [ -n "$(CLANG_BIN)" ]; then \
		echo "[bpf] clang detected at $(CLANG_BIN)"; \
	else \
		echo "[bpf] clang not installed on host; skipping BPF ELF cross-compile (roce_ecn_mark.o) and verifying C source via GCC UAPI harness"; \
	fi

bpf: status
	@if [ -n "$(CLANG_BIN)" ]; then \
		$(CLANG) $(BPF_CFLAGS) -c roce_ecn_mark.c -o roce_ecn_mark.o && \
		echo "[bpf] Built BPF ELF object: roce_ecn_mark.o"; \
	fi

harness: test_roce_ecn_mark

test_roce_ecn_mark: test_roce_ecn_mark.c roce_ecn_mark.c
	$(CC) $(HOST_CFLAGS) test_roce_ecn_mark.c -o test_roce_ecn_mark

test: harness
	./test_roce_ecn_mark

clean:
	rm -f roce_ecn_mark.o test_roce_ecn_mark
