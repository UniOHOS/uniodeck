#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$AGENT_DIR/.." && pwd)"

BUILD_ROOT="$REPO_ROOT/.build_tmp/device_agent_5mode"
python3 -c 'import pathlib, shutil, sys
shutil.rmtree(pathlib.Path(sys.argv[1]), ignore_errors=True)' "$BUILD_ROOT"
mkdir -p "$BUILD_ROOT"

LIB_SRCS=(
  "$AGENT_DIR/src/daemonize.c"
  "$AGENT_DIR/src/uds_peercred.c"
  "$AGENT_DIR/src/proto_mux.c"
  "$AGENT_DIR/src/proto_control.c"
  "$AGENT_DIR/src/noise_ik.c"
  "$AGENT_DIR/src/tofu_store.c"
  "$AGENT_DIR/src/flight_ring.c"
  "$AGENT_DIR/src/transport_loop.c"
  "$AGENT_DIR/src/capability.c"
  "$AGENT_DIR/src/capture_portable2a.c"
  "$AGENT_DIR/src/input_portable2a.c"
  "$AGENT_DIR/src/uitest_bridge.c"
  "$AGENT_DIR/src/bridge_2b_client.c"
  "$AGENT_DIR/src/dev_tap_ingest.c"
  "$AGENT_DIR/src/privacy_blanker.c"
  "$AGENT_DIR/src/log_collector.c"
  "$AGENT_DIR/src/log_stream.c"
  "$AGENT_DIR/src/telemetry.c"
  "$REPO_ROOT/protocol/generated/control.pb.c"
  "$REPO_ROOT/third_party/nanopb/pb_common.c"
  "$REPO_ROOT/third_party/nanopb/pb_encode.c"
  "$REPO_ROOT/third_party/nanopb/pb_decode.c"
  "$REPO_ROOT/third_party/monocypher/monocypher.c"
)

TEST_NAMES=(
  "test_proto_vectors"
  "test_noise_ik"
  "test_flight_ring"
  "test_privacy_blanker"
  "test_2b_ime_restore"
  "test_concurrent_loop"
  "test_uitest_bridge"
  "test_log_stream"
)

INCLUDES=(
  "-I$AGENT_DIR/include"
  "-I$REPO_ROOT/protocol/generated"
  "-I$REPO_ROOT/third_party/nanopb"
  "-I$REPO_ROOT/third_party/monocypher"
)

run_mode() {
  local mode_name="$1"
  local compiler="$2"
  local repeat_runs="$3"
  shift 3
  local mode_flags=("$@")

  local mdir="$BUILD_ROOT/$mode_name"
  local sdir="$mdir/state"
  mkdir -p "$mdir/objs" "$sdir"

  echo "=== [5-mode] Compiling $mode_name ($compiler) ==="
  local objs=()
  local pids=()
  for src in "${LIB_SRCS[@]}"; do
    local base
    base="$(basename "$src" .c)"
    local obj="$mdir/objs/${base}.o"
    objs+=("$obj")
    "$compiler" -std=c11 -DUNIODECK_TESTING=1 -fno-builtin-bcmp -Wall -Wextra -Werror \
      "${mode_flags[@]}" "${INCLUDES[@]}" -c "$src" -o "$obj" &
    pids+=($!)
  done

  local rc=0
  for pid in "${pids[@]}"; do
    if ! wait "$pid"; then
      rc=1
    fi
  done
  if [ "$rc" -ne 0 ]; then
    echo "ERROR: library build failed for $mode_name" >&2
    exit 1
  fi

  # Link agent binary and all 6 unit tests in parallel
  pids=()
  "$compiler" -std=c11 -DUNIODECK_TESTING=1 -fno-builtin-bcmp -Wall -Wextra -Werror \
    "${mode_flags[@]}" "${INCLUDES[@]}" \
    "$AGENT_DIR/src/main.c" "${objs[@]}" -lpthread -o "$mdir/uniodeck-agent" &
  pids+=($!)

  for t in "${TEST_NAMES[@]}"; do
    "$compiler" -std=c11 -DUNIODECK_TESTING=1 -fno-builtin-bcmp -Wall -Wextra -Werror \
      "${mode_flags[@]}" "${INCLUDES[@]}" \
      "$AGENT_DIR/tests/${t}.c" "${objs[@]}" -lpthread -o "$mdir/${t}" &
    pids+=($!)
  done

  for pid in "${pids[@]}"; do
    if ! wait "$pid"; then
      rc=1
    fi
  done
  if [ "$rc" -ne 0 ]; then
    echo "ERROR: test link failed for $mode_name" >&2
    exit 1
  fi

  for ((r = 1; r <= repeat_runs; r++)); do
    echo "--- Running $mode_name (run $r/$repeat_runs) ---"
    (
      cd "$sdir"
      export UNIODECK_STATE_DIR="$sdir"
      export UNIODECK_VECTORS_DIR="$REPO_ROOT/protocol/vectors"
      export ASAN_OPTIONS="detect_leaks=1:halt_on_error=1"
      export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
      export TSAN_OPTIONS="halt_on_error=1"
      "$mdir/uniodeck-agent" --selftest
      vec_out="$("$mdir/uniodeck-agent" --noise-vector-test)"
      printf '%s\n' "$vec_out" | awk 'NR<=2'
      for t in "${TEST_NAMES[@]}"; do
        "$mdir/${t}"
      done
    )
  done
}

# Mode 1/5 (run 1/7): Clang Normal -O2
run_mode "clang_normal" clang 1 -O2 -fstack-protector-strong

# Mode 2/5 (run 2/7): Clang ASan + UBSan + LSan
run_mode "clang_asan_ubsan_lsan" clang 1 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined,leak

# Mode 3/5 (runs 3,4,5/7): Clang TSan 3x (includes warmup thread + FD_delta==0 + atomic_int)
run_mode "clang_tsan" clang 3 -O1 -g -fno-omit-frame-pointer -fsanitize=thread

# Mode 4/5 (run 6/7): Clang FORTIFY_SOURCE=3
run_mode "clang_fortify3" clang 1 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong

# Mode 5/5 (run 7/7): GCC FORTIFY_SOURCE=3
run_mode "gcc_fortify3" gcc 1 -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong

echo "ALL_5_MODES_7_RUNS_PASS (fail=0)"
