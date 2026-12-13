#!/usr/bin/env bash
set -euo pipefail

# UnioDeck MCP Stdio launcher wrapper.
# Resolves plugin root and repository root, locates uniodeck-mcp in deterministic
# priority order, enforces runtime path safety, and supports --check-only.

resolve_dir() {
  local target="$1"
  (cd -P -- "$target" 2>/dev/null && pwd -P)
}

is_forbidden_tmp_path() {
  local p="${1%/}"
  [[ "$p" == "/tmp" || "$p" == /tmp/* || "$p" == "/dev/shm" || "$p" == /dev/shm/* ]]
}

SCRIPT_SOURCE="${BASH_SOURCE[0]}"
while [[ -L "$SCRIPT_SOURCE" ]]; do
  LINK_DIR="$(resolve_dir "$(dirname -- "$SCRIPT_SOURCE")")"
  SCRIPT_SOURCE="$(readlink -- "$SCRIPT_SOURCE")"
  [[ "$SCRIPT_SOURCE" != /* ]] && SCRIPT_SOURCE="${LINK_DIR}/${SCRIPT_SOURCE}"
done

BIN_DIR="$(resolve_dir "$(dirname -- "$SCRIPT_SOURCE")")"
PLUGIN_ROOT="$(resolve_dir "${BIN_DIR}/..")"

REPO_ROOT=""
if [[ -n "${UNIODECK_REPO_ROOT:-}" && -d "${UNIODECK_REPO_ROOT}" ]]; then
  REPO_ROOT="$(resolve_dir "${UNIODECK_REPO_ROOT}")"
else
  CANDIDATE_REPO="$(resolve_dir "${PLUGIN_ROOT}/../.." || true)"
  if [[ -n "$CANDIDATE_REPO" && ( -f "${CANDIDATE_REPO}/Cargo.toml" || -d "${CANDIDATE_REPO}/ui-web" ) ]]; then
    REPO_ROOT="$CANDIDATE_REPO"
  fi
fi

STATE_DIR="${UNIODECK_STATE_DIR:-${HOME}/.local/state/uniodeck}"
TMP_DIR="${UNIODECK_TMP_DIR:-${STATE_DIR}/tmp}"

if is_forbidden_tmp_path "$STATE_DIR"; then
  printf 'uniodeck-mcp launcher error: UNIODECK_STATE_DIR must not be under /tmp or /dev/shm: %s\n' "$STATE_DIR" >&2
  exit 2
fi
if is_forbidden_tmp_path "$TMP_DIR"; then
  printf 'uniodeck-mcp launcher error: UNIODECK_TMP_DIR must not be under /tmp or /dev/shm: %s\n' "$TMP_DIR" >&2
  exit 2
fi

CHECK_ONLY=0
FORWARD_ARGS=()
for arg in "$@"; do
  if [[ "$arg" == "--check-only" ]]; then
    CHECK_ONLY=1
  else
    FORWARD_ARGS+=("$arg")
  fi
done

declare -a SEARCH_CANDIDATES=()
if [[ -n "${UNIODECK_MCP_BIN:-}" ]]; then
  SEARCH_CANDIDATES+=("${UNIODECK_MCP_BIN}")
fi
if [[ -n "$REPO_ROOT" ]]; then
  SEARCH_CANDIDATES+=("${REPO_ROOT}/target/release/uniodeck-mcp")
  SEARCH_CANDIDATES+=("${REPO_ROOT}/target/debug/uniodeck-mcp")
fi
SEARCH_CANDIDATES+=("${HOME}/.local/bin/uniodeck-mcp")
SEARCH_CANDIDATES+=("${HOME}/.cargo/bin/uniodeck-mcp")

MCP_BIN=""
for cand in "${SEARCH_CANDIDATES[@]}"; do
  if [[ -f "$cand" && -x "$cand" ]]; then
    MCP_BIN="$cand"
    break
  fi
done

if [[ -z "$MCP_BIN" ]]; then
  if PATH_BIN="$(command -v uniodeck-mcp 2>/dev/null || true)"; then
    if [[ -n "$PATH_BIN" && -f "$PATH_BIN" && -x "$PATH_BIN" ]]; then
      MCP_BIN="$PATH_BIN"
    fi
  fi
fi

if [[ -z "$MCP_BIN" && -f "${PLUGIN_ROOT}/bin/uniodeck-mcp" && -x "${PLUGIN_ROOT}/bin/uniodeck-mcp" ]]; then
  MCP_BIN="${PLUGIN_ROOT}/bin/uniodeck-mcp"
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  if [[ -n "$MCP_BIN" ]]; then
    printf 'UNIODECK_MCP_CHECK=OK\n'
    printf 'mcp_bin=%s\n' "$MCP_BIN"
    printf 'plugin_root=%s\n' "$PLUGIN_ROOT"
    printf 'repo_root=%s\n' "${REPO_ROOT:-<none>}"
    printf 'state_dir=%s\n' "$STATE_DIR"
    printf 'tmp_dir=%s\n' "$TMP_DIR"
    exit 0
  else
    printf 'UNIODECK_MCP_CHECK=MISSING\n'
    printf 'plugin_root=%s\n' "$PLUGIN_ROOT"
    printf 'repo_root=%s\n' "${REPO_ROOT:-<none>}"
    printf 'state_dir=%s\n' "$STATE_DIR"
    printf 'tmp_dir=%s\n' "$TMP_DIR"
    printf 'searched=%s:PATH\n' "$(IFS=:; printf '%s' "${SEARCH_CANDIDATES[*]}")"
    printf 'hint=Run "cargo build --release -p uniodeck-mcp" or install uniodeck-mcp into ~/.local/bin\n' >&2
    exit 127
  fi
fi

if [[ -z "$MCP_BIN" ]]; then
  printf 'uniodeck-mcp binary not found.\n' >&2
  printf 'Searched: %s and PATH.\n' "$(IFS=', '; printf '%s' "${SEARCH_CANDIDATES[*]}")" >&2
  printf 'Build with: cargo build --release -p uniodeck-mcp\n' >&2
  exit 127
fi

WORKSPACE_ROOT=""
if [[ "$(basename -- "$(dirname -- "$PLUGIN_ROOT")")" == "plugins" && "$(basename -- "$(dirname -- "$(dirname -- "$PLUGIN_ROOT")")")" == ".agents" ]]; then
  WORKSPACE_ROOT="$(resolve_dir "${PLUGIN_ROOT}/../../.." || true)"
fi

export UNIODECK_STATE_DIR="$STATE_DIR"
export UNIODECK_TMP_DIR="$TMP_DIR"
export UNIODECK_PLUGIN_ROOT="$PLUGIN_ROOT"
if [[ -n "$REPO_ROOT" ]]; then
  export UNIODECK_REPO_ROOT="$REPO_ROOT"
  cd -- "$REPO_ROOT"
elif [[ -n "$WORKSPACE_ROOT" ]]; then
  cd -- "$WORKSPACE_ROOT"
fi

exec "$MCP_BIN" "${FORWARD_ARGS[@]}"
