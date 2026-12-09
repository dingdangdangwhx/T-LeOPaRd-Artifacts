PROFILE ?= qp200
MALICIOUS := qp200 qf200 partial200 plain1024
SEMI_HONEST := semi_partial60 semi_plain62 semi_partial58_k200
.DEFAULT_GOAL := all
ROOT := ../..
NIZK1 := $(ROOT)/third_party/nizk1
NIZK2 := $(ROOT)/third_party/nizk2
CC ?= gcc

ifneq ($(filter $(PROFILE),$(SEMI_HONEST)),)
ifeq ($(PROFILE),semi_partial60)
LOGQ = 60
M = 36
ELL = 38
SH_QOFF = 107
SH_COM_SCALE = 21732
SH_ONLINE_LOG = 18
SH_EPOCH_LIMIT = 1024
else ifeq ($(PROFILE),semi_plain62)
LOGQ = 62
M = 37
ELL = 39
SH_QOFF = 171
SH_COM_SCALE = 21509
SH_ONLINE_LOG = 20
SH_EPOCH_LIMIT = 1024
else
LOGQ = 58
M = 34
ELL = 37
SH_QOFF = 27
SH_COM_SCALE = 22429
SH_ONLINE_LOG = 16
SH_EPOCH_LIMIT = 200
endif
BASE = 255
CLIENT_VARIANT_FLAGS = -DLEOPARD_PROOF_FREE=1 -DSH_QOFF=$(SH_QOFF) \
	-DSH_COM_SCALE=$(SH_COM_SCALE) -DSH_EPOCH_LIMIT=$(SH_EPOCH_LIMIT) -DSH_ONLINE_LOG=$(SH_ONLINE_LOG)
KMSIS = 23
M2 = 64
SIGMA1 = 27
SEED = 14
OUTER_BASE = 49152
FG_EXTRA = 2
else ifneq ($(filter $(PROFILE),$(MALICIOUS)),)
ifneq ($(filter $(PROFILE),partial200 plain1024),)
LOGQ = 64
M = 39
ELL = 40
BASE = 319
KMSIS = 27
M2 = 77
SIGMA1 = 27
OUTER_BASE = 40960
CLIENT_VARIANT_FLAGS = -DLNP22_GAMMA1=10.0
else
LOGQ = 56
M = 34
ELL = 35
BASE = 141
KMSIS = 28
M2 = 74
SIGMA1 = 26
OUTER_BASE = 24576
CLIENT_VARIANT_FLAGS = -DLNP22_GAMMA1=8.0
endif
SEED = 2
FG_EXTRA = 4
PROFILE_FLAGS = -include $(NIZK2)/profile_$(PROFILE).h
PROFILE_FLAGS += -DLEOPARD_SPLIT_PUBLIC_H=1
else
$(error PROFILE must be one of $(MALICIOUS) $(SEMI_HONEST))
endif

COMMON_FLAGS = -std=c2x -O3 -march=native -mtune=native -fwrapv -fopenmp \
	-Wall -Wextra -Wshadow -Wundef -Wmissing-prototypes -Wredundant-decls \
	-Wno-unused-function -I$(ROOT) -I$(NIZK1) -I$(NIZK1)/src/core \
	-I$(NIZK1)/src/selector -DNIZK2_SMALL_COMMITMENT=1 \
	-DLEOPARD_KEY_RANK=$(M) -DLEOPARD_LOGQ=$(LOGQ) $(PROFILE_FLAGS)
CLIENT_FLAGS = $(COMMON_FLAGS) $(CLIENT_VARIANT_FLAGS) -DLOGQ=$(LOGQ) -DLEOPARD_ROUND_P=4 \
	-DDEMO_M=$(M) -DUMC_ELL=$(ELL) -DGADGET_BASE=$(BASE) \
	-DLNP22_KMSIS=$(KMSIS) -DLNP22_M2=$(M2) \
	-DLNP22_LOG2STDEV1=$(SIGMA1) -DLNP22_LOG2STDEV2=17 \
	-DLNP22_BATCH_ROUNDS=1 -DLNP22_CACHE_A1OPEN=0 \
	-DNIZK1_SEED_OFFSET=$(SEED) -DLNP22_DEFAULT_SEED_OFFSET=$(SEED) \
	-DLABRADOR_FG_EXTRA=$(FG_EXTRA) -DOUTER_BZ_DIGITS=2 \
	-DOUTER_BZ_DECOMP_BASE=$(OUTER_BASE) -DOUTER_XY_DECOMP_BASE=$(OUTER_BASE) \
	-DOUTER_Z2_DECOMP_BASE=2048
SERVER_FLAGS = $(COMMON_FLAGS) -DNIZK2_M=$(ELL) -DNIZK2_N=$(M) \
	-DNIZK2_PARAMS_HEADER=\"aggregate_$(PROFILE).h\" \
	-DNIZK2_LEGACY_I64_INSTANCE=0 -DNIZK2_CHECK_LINEAR_RELATION=0 \
	-DNIZK2_AGGREGATE_MAX=2 -DLEOPARD_PARALLEL_BLINDEVAL=0 \
	-DLEOPARD_PARALLEL_VERIFY_REPLIES=1 -DLEOPARD_VERIFY_BUDGETED_THREADS=1 \
	-DLAZER_AFFINE_NESTED=1
SERVER_LIBS = $(ROOT)/liblazer.a -lmpfr -lgmp -lm \
	$(ROOT)/build/hexl-local/hexl/lib/libhexl.a -lstdc++ -fopenmp

CORE = $(addprefix $(NIZK1)/src/core/,pack.c greyhound.c dachshund.c \
	chihuahua.c labrador.c data.c jlproj.c polx.c poly.c polz.c sparsemat.c \
	ntt.S invntt.S aesctr.c gaussian_lnp.c fips202.c randombytes.c cpucycles.c)
FRONTEND = $(NIZK1)/client_inner.c $(NIZK1)/eta_table.h $(NIZK1)/client_outer.c \
	$(wildcard $(NIZK1)/src/core/*.h $(NIZK1)/src/selector/*)
COMMON_DEPS = common.h wire.h $(NIZK2)/commitment.h $(wildcard $(NIZK1)/src/core/data*) .build-config

.PHONY: all check check-client clean FORCE
ifneq ($(filter $(PROFILE),$(SEMI_HONEST)),)
all: semi-honest-bench
else
all: threshold-client threshold-server
endif

.build-config: FORCE
	@printf '%s\n' '$(CC)' '$(CLIENT_FLAGS)' '$(SERVER_FLAGS)' > $@.tmp
	@cmp -s $@.tmp $@ || mv $@.tmp $@
	@rm -f $@.tmp

threshold-client: client.c nizk1.c nizk1.h wire.c public_fastpath.h short_codec.h $(CORE) $(FRONTEND) $(COMMON_DEPS)
	$(CC) $(CLIENT_FLAGS) client.c wire.c nizk1.c $(CORE) -o $@ -lm -fopenmp

threshold-server: server.c nizk2.c nizk2.h wire.c $(NIZK2)/server_proof.c \
	$(NIZK2)/aggregate_proof.h $(NIZK2)/aggregate_$(PROFILE).h \
	$(NIZK2)/profile_$(PROFILE).h $(ROOT)/liblazer.a $(COMMON_DEPS)
	$(CC) $(SERVER_FLAGS) server.c wire.c nizk2.c $(NIZK1)/src/core/aesctr.c -o $@ $(SERVER_LIBS)

semi-honest-bench: semi-honest-bench.c nizk1.c nizk1.h wire.c public_fastpath.h short_codec.h $(CORE) $(FRONTEND) $(COMMON_DEPS)
	$(CC) $(CLIENT_FLAGS) semi-honest-bench.c wire.c $(CORE) -o $@ -lm -fopenmp

nizk1-check: $(ROOT)/tests/nizk1.c nizk1.c wire.c $(CORE) $(FRONTEND) $(COMMON_DEPS)
	$(CC) $(CLIENT_FLAGS) $(ROOT)/tests/nizk1.c wire.c $(CORE) -o $@ -lm -fopenmp

arithmetic-check: $(ROOT)/tests/arithmetic.c $(CORE) $(FRONTEND) $(COMMON_DEPS)
	$(CC) $(CLIENT_FLAGS) $(ROOT)/tests/arithmetic.c $(CORE) -o $@ -lm -fopenmp

check-client: nizk1-check arithmetic-check
	./arithmetic-check
	./nizk1-check

check: all
	LEOPARD_REJECTION_BATCH=8 python3 $(ROOT)/scripts/epoch.py $(PROFILE) --test

conditioned-noise-check: threshold-server $(ROOT)/tests/conditioned-noise.c
	$(CC) $(SERVER_FLAGS) $(ROOT)/tests/conditioned-noise.c wire.c $(NIZK1)/src/core/aesctr.c -o $(ROOT)/build/conditioned-noise-check $(SERVER_LIBS)
	$(ROOT)/build/conditioned-noise-check

clean:
	rm -f threshold-client threshold-server semi-honest-bench nizk1-check nizk2-check arithmetic-check .build-config .build-config.tmp
