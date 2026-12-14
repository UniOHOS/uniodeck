REPO_ROOT := $(abspath $(CURDIR)/..)
BUILD_TMP := $(REPO_ROOT)/.build_tmp/device_agent_make
OUT_DIR   := $(CURDIR)/out

CC        ?= clang
CFLAGS    := -std=c11 -O2 -fno-builtin-bcmp -fstack-protector-strong -Wall -Wextra -Werror \
             -I$(CURDIR)/include \
             -I$(REPO_ROOT)/protocol/generated \
             -I$(REPO_ROOT)/third_party/nanopb \
             -I$(REPO_ROOT)/third_party/monocypher
LDFLAGS   := -lpthread

LIB_SRCS := \
	$(CURDIR)/src/daemonize.c \
	$(CURDIR)/src/uds_peercred.c \
	$(CURDIR)/src/proto_mux.c \
	$(CURDIR)/src/proto_control.c \
	$(CURDIR)/src/noise_ik.c \
	$(CURDIR)/src/tofu_store.c \
	$(CURDIR)/src/flight_ring.c \
	$(CURDIR)/src/transport_loop.c \
	$(CURDIR)/src/capability.c \
	$(CURDIR)/src/capture_portable2a.c \
	$(CURDIR)/src/input_portable2a.c \
	$(CURDIR)/src/uitest_bridge.c \
	$(CURDIR)/src/bridge_2b_client.c \
	$(CURDIR)/src/dev_tap_ingest.c \
	$(CURDIR)/src/privacy_blanker.c \
	$(CURDIR)/src/log_collector.c \
	$(CURDIR)/src/log_stream.c \
	$(CURDIR)/src/telemetry.c \
	$(REPO_ROOT)/protocol/generated/control.pb.c \
	$(REPO_ROOT)/third_party/nanopb/pb_common.c \
	$(REPO_ROOT)/third_party/nanopb/pb_encode.c \
	$(REPO_ROOT)/third_party/nanopb/pb_decode.c \
	$(REPO_ROOT)/third_party/monocypher/monocypher.c

.PHONY: all host test ohos clean

all: host

host: $(OUT_DIR)/uniodeck-agent-host

$(OUT_DIR)/uniodeck-agent-host: $(LIB_SRCS) $(CURDIR)/src/main.c
	@mkdir -p $(OUT_DIR)
	$(CC) $(CFLAGS) $(CURDIR)/src/main.c $(LIB_SRCS) $(LDFLAGS) -o $@

test:
	bash $(CURDIR)/scripts/test_5mode_host.sh

ohos:
	bash $(CURDIR)/scripts/build_ohos_arm64.sh

clean:
	python3 -c 'import pathlib, shutil; [shutil.rmtree(p, ignore_errors=True) for p in [pathlib.Path("$(BUILD_TMP)"), pathlib.Path("$(OUT_DIR)")]]'
