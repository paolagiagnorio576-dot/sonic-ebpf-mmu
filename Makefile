# SPDX-License-Identifier: MIT
CXX ?= g++
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Werror
SO_CXXFLAGS := $(CXXFLAGS) -shared -fPIC
VENV_BIN := $(wildcard ../../.venv/bin)
PYTHON ?= $(if $(VENV_BIN),$(VENV_BIN)/python,python3)
RUFF ?= $(if $(VENV_BIN),$(VENV_BIN)/ruff,ruff)
PYTEST ?= $(if $(VENV_BIN),$(VENV_BIN)/pytest,pytest)

SO_TARGET := src/sonic_ebpf_mmu/_libmmu_core.so
CPP_TEST_BIN := csrc/test_mmu_core

.PHONY: all cpp cpp-test bpf test lint repro-8to1 clean

all: cpp bpf

cpp: $(SO_TARGET)

$(SO_TARGET): csrc/mmu_core.cpp
	$(CXX) $(SO_CXXFLAGS) csrc/mmu_core.cpp -o $(SO_TARGET)

$(CPP_TEST_BIN): csrc/mmu_core.cpp csrc/test_mmu_core.cpp
	$(CXX) $(CXXFLAGS) csrc/mmu_core.cpp csrc/test_mmu_core.cpp -o $(CPP_TEST_BIN)

cpp-test: $(CPP_TEST_BIN)
	./$(CPP_TEST_BIN)

bpf:
	$(MAKE) -C bpf all

test: cpp cpp-test
	$(MAKE) -C bpf test
	PYTHONPATH=src $(PYTEST)

repro-8to1: cpp
	PYTHONPATH=src $(PYTHON) scripts/repro_8to1_incast.py

lint:
	$(RUFF) check .
	$(RUFF) format --check .

clean:
	rm -f $(SO_TARGET) $(CPP_TEST_BIN)
	$(MAKE) -C bpf clean
