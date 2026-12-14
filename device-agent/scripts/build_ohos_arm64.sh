#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$AGENT_DIR/.." && pwd)"

OHOS_SYSROOT="${OHOS_SYSROOT:-$HOME/.cache/cadence-ohos-sdk/command-line-tools/sdk/default/openharmony/native/sysroot}"
OHOS_LLD="${OHOS_LLD:-/usr/lib/llvm22/bin/ld.lld}"
OHOS_DONOR_MUSL="${OHOS_DONOR_MUSL:-}"

if [ -z "$OHOS_DONOR_MUSL" ]; then
  for cand in \
    "$REPO_ROOT/.build_tmp/donor_ld_musl.so.1" \
    "$REPO_ROOT"/../*/.build_tmp/donor_ld_musl.so.1 \
    "$HOME/.cache/cadence-ohos-sdk/donor_ld_musl.so.1"; do
    if [ -f "$cand" ]; then
      OHOS_DONOR_MUSL="$cand"
      break
    fi
  done
fi

if [ ! -d "$OHOS_SYSROOT/usr/include" ]; then
  echo "ERROR: OHOS_SYSROOT not found: $OHOS_SYSROOT" >&2
  exit 1
fi
if [ ! -x "$OHOS_LLD" ]; then
  echo "ERROR: ld.lld not found: $OHOS_LLD" >&2
  exit 1
fi
if [ -z "$OHOS_DONOR_MUSL" ] || [ ! -f "$OHOS_DONOR_MUSL" ]; then
  echo "ERROR: OHOS_DONOR_MUSL not found (set OHOS_DONOR_MUSL env var)" >&2
  exit 1
fi

BUILD_ROOT="$REPO_ROOT/.build_tmp/device_agent_ohos"
QEMU_ROOT="$REPO_ROOT/.build_tmp/qemu_root"
QEMU_STATE="$REPO_ROOT/.build_tmp/qemu_selftest"
OUT_DIR="$AGENT_DIR/out"

python3 -c 'import pathlib, shutil, sys
for p in sys.argv[1:]:
    shutil.rmtree(pathlib.Path(p), ignore_errors=True)' "$BUILD_ROOT" "$QEMU_STATE"
mkdir -p "$BUILD_ROOT/r1" "$BUILD_ROOT/r2" "$QEMU_ROOT/lib" "$QEMU_STATE" "$OUT_DIR"

COMMON_SRCS=(
  "device-agent/src/ohos_crt_start.c"
  "device-agent/src/main.c"
  "device-agent/src/daemonize.c"
  "device-agent/src/uds_peercred.c"
  "device-agent/src/proto_mux.c"
  "device-agent/src/proto_control.c"
  "device-agent/src/noise_ik.c"
  "device-agent/src/tofu_store.c"
  "device-agent/src/flight_ring.c"
  "device-agent/src/transport_loop.c"
  "device-agent/src/capability.c"
  "device-agent/src/capture_portable2a.c"
  "device-agent/src/input_portable2a.c"
  "device-agent/src/uitest_bridge.c"
  "device-agent/src/bridge_2b_client.c"
  "device-agent/src/dev_tap_ingest.c"
  "device-agent/src/privacy_blanker.c"
  "device-agent/src/log_collector.c"
  "device-agent/src/log_stream.c"
  "device-agent/src/telemetry.c"
  "protocol/generated/control.pb.c"
  "third_party/nanopb/pb_common.c"
  "third_party/nanopb/pb_encode.c"
  "third_party/nanopb/pb_decode.c"
  "third_party/monocypher/monocypher.c"
)

build_pass() {
  local pass_dir="$1"
  local out_bin="$2"
  local objs=()
  local pids=()

  cd "$REPO_ROOT"

  local cflags=(
    -target aarch64-linux-ohos
    -D__OHOS__
    -std=c11
    -O2
    -fno-builtin-bcmp
    -fstack-protector-strong
    -mbranch-protection=bti+pac-ret+b-key
    -fno-asynchronous-unwind-tables
    -fno-unwind-tables
    "-ffile-prefix-map=$REPO_ROOT=/src"
    "-ffile-prefix-map=$HOME=/home_redacted"
    -Wall -Wextra -Werror
    -fPIE
    "--sysroot=$OHOS_SYSROOT"
    -isystem "$OHOS_SYSROOT/usr/include"
    -Idevice-agent/include
    -Iprotocol/generated
    -Ithird_party/nanopb
    -Ithird_party/monocypher
  )

  for src in "${COMMON_SRCS[@]}"; do
    local obj="$pass_dir/$(echo "$src" | tr '/.' '__').o"
    objs+=("$obj")
    clang "${cflags[@]}" -c "$src" -o "$obj" &
    pids+=($!)
  done

  local rc=0
  for pid in "${pids[@]}"; do
    if ! wait "$pid"; then
      rc=1
    fi
  done
  if [ "$rc" -ne 0 ]; then
    echo "ERROR: compilation failed in $pass_dir" >&2
    exit 1
  fi

  clang \
    -target aarch64-linux-ohos \
    -nostdlib \
    "--ld-path=$OHOS_LLD" \
    -Wl,-pie \
    -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
    -Wl,-z,relro,-z,now \
    -Wl,-z,noexecstack \
    -Wl,-z,force-bti \
    -Wl,--build-id=none \
    "${objs[@]}" \
    "-L$OHOS_SYSROOT/usr/lib/aarch64-linux-ohos" \
    -lc \
    -o "$out_bin"

  llvm-strip --strip-unneeded "$out_bin"
}

build_uitest_ext_pass() {
  local pass_dir="$1"
  local out_so="$2"

  cd "$REPO_ROOT"

  local obj="$pass_dir/uniodeck_uitest_ext.o"
  clang \
    -target aarch64-linux-ohos \
    -D__OHOS__ \
    -std=c11 \
    -O2 \
    -fno-builtin-bcmp \
    -fstack-protector-strong \
    -mbranch-protection=bti+pac-ret+b-key \
    -fno-asynchronous-unwind-tables \
    -fno-unwind-tables \
    "-ffile-prefix-map=$REPO_ROOT=/src" \
    "-ffile-prefix-map=$HOME=/home_redacted" \
    -Wall -Wextra -Werror \
    -fPIC \
    -fvisibility=hidden \
    "--sysroot=$OHOS_SYSROOT" \
    -isystem "$OHOS_SYSROOT/usr/include" \
    -Idevice-agent/include \
    -c "device-agent/uitest-ext/uniodeck_uitest_ext.c" \
    -o "$obj"

  clang \
    -target aarch64-linux-ohos \
    -nostdlib \
    "--ld-path=$OHOS_LLD" \
    -shared \
    -Wl,-soname,libuniodeck_uitest_ext.so \
    -Wl,-z,relro,-z,now \
    -Wl,-z,noexecstack \
    -Wl,-z,force-bti \
    -Wl,--build-id=none \
    "$obj" \
    "-L$OHOS_SYSROOT/usr/lib/aarch64-linux-ohos" \
    -lc \
    -o "$out_so"

  llvm-strip --strip-unneeded "$out_so"
}

echo "[1/6] Building OHOS ARM64 PIE pass R1 (uniodeck-agent)..."
build_pass "$BUILD_ROOT/r1" "$BUILD_ROOT/r1/uniodeck-agent"

echo "[2/6] Building OHOS ARM64 PIE pass R2 (uniodeck-agent)..."
build_pass "$BUILD_ROOT/r2" "$BUILD_ROOT/r2/uniodeck-agent"

echo "[3/6] Running 8-gate ELF verification (uniodeck-agent)..."
python3 "$AGENT_DIR/scripts/verify_elf_gate.py" \
  --r1 "$BUILD_ROOT/r1/uniodeck-agent" \
  --r2 "$BUILD_ROOT/r2/uniodeck-agent" \
  --sdk-libc "$OHOS_SYSROOT/usr/lib/aarch64-linux-ohos/libc.so" \
  --donor-musl "$OHOS_DONOR_MUSL"

cp -f "$BUILD_ROOT/r1/uniodeck-agent" "$OUT_DIR/uniodeck-agent"
chmod +x "$OUT_DIR/uniodeck-agent"

echo "[4/6] Building OHOS ARM64 shared library pass R1 & R2 (libuniodeck_uitest_ext.so)..."
build_uitest_ext_pass "$BUILD_ROOT/r1" "$BUILD_ROOT/r1/libuniodeck_uitest_ext.so" &
pid_ext_r1=$!
build_uitest_ext_pass "$BUILD_ROOT/r2" "$BUILD_ROOT/r2/libuniodeck_uitest_ext.so" &
pid_ext_r2=$!
wait "$pid_ext_r1"
wait "$pid_ext_r2"

echo "[5/6] Running strict ELF gates (libuniodeck_uitest_ext.so)..."
python3 "$AGENT_DIR/scripts/verify_elf_gate.py" \
  --r1 "$BUILD_ROOT/r1/libuniodeck_uitest_ext.so" \
  --r2 "$BUILD_ROOT/r2/libuniodeck_uitest_ext.so" \
  --sdk-libc "$OHOS_SYSROOT/usr/lib/aarch64-linux-ohos/libc.so" \
  --donor-musl "$OHOS_DONOR_MUSL" \
  --shared \
  --require-export UiTestExtension_OnInit \
  --require-export UiTestExtension_OnRun \
  --only-needed libc.so

cp -f "$BUILD_ROOT/r1/libuniodeck_uitest_ext.so" "$OUT_DIR/libuniodeck_uitest_ext.so"
chmod 644 "$OUT_DIR/libuniodeck_uitest_ext.so"

echo "[6/6] Staging real ld-musl and running qemu-aarch64 -cpu max --selftest..."
cp -f "$OHOS_DONOR_MUSL" "$QEMU_ROOT/lib/ld-musl-aarch64.so.1"
UNIODECK_STATE_DIR="$QEMU_STATE" \
  qemu-aarch64 -cpu max -L "$QEMU_ROOT" "$OUT_DIR/uniodeck-agent" --selftest
vec_out="$(UNIODECK_STATE_DIR="$QEMU_STATE" \
  qemu-aarch64 -cpu max -L "$QEMU_ROOT" "$OUT_DIR/uniodeck-agent" --noise-vector-test)"
printf '%s\n' "$vec_out" | awk 'NR<=3'

python3 -c 'import pathlib, shutil, sys
shutil.rmtree(pathlib.Path(sys.argv[1]), ignore_errors=True)' "$QEMU_STATE"

echo "OHOS_ARM64_BUILD_AND_QEMU_PASS: $OUT_DIR/uniodeck-agent + $OUT_DIR/libuniodeck_uitest_ext.so"
