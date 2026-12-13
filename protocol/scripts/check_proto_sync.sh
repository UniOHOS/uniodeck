#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP_DIR="$ROOT/.build_tmp/proto_sync_check"
mkdir -p "$TMP_DIR"

cleanup() {
  python3 -c "import shutil; shutil.rmtree('$TMP_DIR', ignore_errors=True)"
}
trap cleanup EXIT

PROTOC_BIN="${PROTOC:-$(command -v protoc || echo /usr/bin/protoc)}"
if [[ ! -x "$PROTOC_BIN" ]]; then
  echo "ERROR: protoc executable not found (checked PROTOC='$PROTOC_BIN')" >&2
  exit 1
fi
echo "PROTOC_BIN=$PROTOC_BIN ($("$PROTOC_BIN" --version))"

"$PROTOC_BIN" -I"$ROOT/protocol/schema" -o "$TMP_DIR/control.pb" "$ROOT/protocol/schema/control.proto"

python3 "$ROOT/third_party/nanopb/generator/nanopb_generator.py" \
  -T \
  -I "$ROOT/protocol/schema" \
  -f "$ROOT/protocol/schema/control.options" \
  -D "$TMP_DIR" \
  "$TMP_DIR/control.pb" >/dev/null

if [[ "${1:-}" == "--update" ]]; then
  cp "$TMP_DIR/control.pb.h" "$ROOT/protocol/generated/control.pb.h"
  cp "$TMP_DIR/control.pb.c" "$ROOT/protocol/generated/control.pb.c"
  PROTOC="$PROTOC_BIN" python3 "$ROOT/protocol/vectors/generate_vectors.py" --regenerate
  echo "PROTO_SYNC_UPDATED=OK"
  exit 0
fi

diff -u "$ROOT/protocol/generated/control.pb.h" "$TMP_DIR/control.pb.h"
diff -u "$ROOT/protocol/generated/control.pb.c" "$TMP_DIR/control.pb.c"

python3 "$ROOT/protocol/vectors/generate_vectors.py"
PROTOC="$PROTOC_BIN" cargo test --manifest-path "$ROOT/Cargo.toml" -p uniodeck-proto --test golden_vectors

echo "PROTO_SYNC_CHECK=PASS"
