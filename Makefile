CC ?= gcc
CXX ?= g++
CFLAGS ?= -O3 -march=native -mtune=native -Wall -Wextra
LAZER_FLAGS = -fopenmp -DLAZER_AFFINE_GRAM_FAST=1 -DLAZER_AFFINE_GRAM_OPT=1 \
	-DLAZER_AFFINE_NESTED=1 -DLAZER_AFFINE_FUSED=2
PROFILE ?= qp200
RUNS ?= 3
HEXL_DIR := third_party/hexl
HEXL_BUILD := build/hexl-local
HEXL_LIB := $(HEXL_BUILD)/hexl/lib/libhexl.a
LAZER_SOURCES := $(wildcard src/lazer/*.c src/lazer/*.h)
HEXL_SOURCES := $(shell find $(HEXL_DIR) third_party/cpu_features -type f)

.PHONY: all lib-static benchmark check clean parameters proof-parameters client-parameters
.PHONY: protocol-parameters
protocol-parameters:
	@mkdir -p measurements
	sage -python parameters/study56.py > measurements/q56-study.tmp
	mv measurements/q56-study.tmp measurements/q56-study.json
	sage -python parameters/study56.py --q64 > measurements/q64-study.tmp
	mv measurements/q64-study.tmp measurements/q64-study.json

.PHONY: paper-parameters table-parameters semi-honest-parameters
paper-parameters: parameters protocol-parameters client-parameters table-parameters

table-parameters:
	@mkdir -p measurements
	sage -python parameters/ternary_candidates.py > measurements/ternary-candidates.tmp
	mv measurements/ternary-candidates.tmp measurements/ternary-candidates.json

semi-honest-parameters:
	@mkdir -p measurements
	sage -python parameters/ternary_candidates.py --setting semi-honest-one-time > measurements/semi-honest-ternary.tmp
	mv measurements/semi-honest-ternary.tmp measurements/semi-honest-ternary.json

.DEFAULT_GOAL := all
all: lib-static
	$(MAKE) -C src/protocol PROFILE=$(PROFILE) all

lib-static: liblazer.a

$(HEXL_LIB): $(HEXL_SOURCES)
	cmake -S $(HEXL_DIR) -B $(HEXL_BUILD) -DCMAKE_BUILD_TYPE=Release \
	  -DHEXL_TESTING=OFF -DHEXL_BENCHMARK=OFF -DHEXL_DOCS=OFF \
	  -DCMAKE_DISABLE_FIND_PACKAGE_CpuFeatures=ON -DCMAKE_INSTALL_LIBDIR=lib
	cmake --build $(HEXL_BUILD) --target hexl --parallel $(or $(JOBS),4)

build/lazer.o: $(LAZER_SOURCES) lazer.h config.h Makefile
	@mkdir -p build
	$(CC) $(CFLAGS) $(LAZER_FLAGS) -DNDEBUG -I. -Isrc/lazer -c src/lazer/lazer.c -o $@

build/hexl.o: src/lazer/hexl.cpp src/lazer/hexl.h $(HEXL_LIB)
	$(CXX) $(CFLAGS) -DNDEBUG -Isrc/lazer -I$(HEXL_DIR)/hexl/include -c $< -o $@

liblazer.a: build/lazer.o build/hexl.o
	$(AR) rcs $@ $^

benchmark:
	RUNS=$(RUNS) bash run.sh

check: lib-static
	@set -e; for profile in qp200 qf200 partial200 plain1024; do \
	  $(MAKE) -C src/protocol PROFILE=$$profile check; \
	done

client-parameters:
	@mkdir -p results
	python3 parameters/client_screen.py > results/client-screen.json
	sage parameters/client_commitment.sage > results/client-commitment.json
	python3 parameters/client_screen64.py > results/client-screen64.json
	sage parameters/client_commitment.sage --q64 > results/client-commitment64.json
	sage parameters/client_challenge.sage > results/client-challenge.json

parameters:
	@mkdir -p results
	sage parameters/aggregate_commitment.sage > results/server-com56.json
	sage parameters/aggregate_commitment.sage --q64 > results/server-com64.json

proof-parameters:
	bash parameters/aggregate-gen.sh

clean:
	$(MAKE) -C src/protocol clean
	rm -rf build liblazer.a
	rm -f third_party/hexl/pkgconfig/hexl.pc third_party/hexl/cmake/hexl-*/HEXLConfig.cmake
	rm -f parameters/*.sage.py
	find parameters third_party -type d -name __pycache__ -prune -exec rm -rf {} +
