**English** | [简体中文](./README.zh-CN.md)

# UnioDeck

**Full-Lifecycle HarmonyOS NEXT / OpenHarmony Device Testing, Real-Time Mirroring, Streaming Log & Fault Forensics, and Lease-Gated Automation Platform**

[![CI Status](https://img.shields.io/github/actions/workflow/status/PaeoniaOS/uniodeck/ci.yml?branch=main&label=CI&style=flat-square&color=D62846)](https://github.com/PaeoniaOS/uniodeck/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Release-v2.0.0-D62846?style=flat-square)](https://github.com/PaeoniaOS/uniodeck/releases/tag/v2.0.0)
[![License](https://img.shields.io/badge/License-Apache--2.0-D62846?style=flat-square)](./LICENSE)
[![Docs Portal](https://img.shields.io/badge/Docs-Portal-0D0F13?style=flat-square)](https://paeoniaos.github.io/docs/tools/uniodeck)

<p align="center">
  <img src="./docs/assets/uniodeck-architecture.svg" width="100%" alt="UnioDeck Six-Layer Unidirectional Architecture" />
</p>
<p align="center">
  <a href="./docs/assets/uniodeck-architecture.svg">View full-size vector architecture diagram (<code>docs/assets/uniodeck-architecture.svg</code>)</a>
</p>

UnioDeck **v2.0.0** is a pure-source, cross-platform host workbench built under [PaeoniaOS](https://github.com/PaeoniaOS) (*Porting HarmonyOS & OpenHarmony to non-native hardware*). It is designed for HarmonyOS NEXT and OpenHarmony system bring-up, kernel/driver diagnostics, and deterministic regression verification across **Fastboot**, **Stage-1 early serial**, **Recovery**, and **running OS** stages. Governed by a single loopback daemon (`uniodeckd` bound strictly to `127.0.0.1`), v2.0.0 introduces a **next-generation native three-pane workbench** shared identically across the standalone **Tauri v2 desktop app** (`uniodeck-desktop`) and **browser workbench** (`uniodeck ui`), a refreshed **superellipse brand system with 67 optical-bound UI symbols**, a **persistent streaming `hilog`/`kmsg` 65k log engine with read-only FaultLogger and Pstore forensics**, **L1 physical display health probing**, **L3 USB optical loopback**, **HistFix-4 full-stack runtime hardening**, a **lean 13-tool MCP server** (`uniodeck-mcp`), a **13-command CLI** (`uniodeck`), and a **Python/YAML regression SDK**.

> **Frozen Specifications & Scope**: Wire multiplexing (`mux-frame-v1`), `Noise_IK` transport encryption (`noise-ik-v1`), daemon REST/WebSocket contracts (`daemon-api-v1`), and the 13-tool MCP surface (`mcp-tools-v1`) live in [`protocol/spec/`](./protocol/spec/). This public repository contains pure source code, cross-language golden test vectors, allowlisted zero-metadata brand icons, and documentation only (zero proprietary binaries or device-specific identifiers in core layers).

---

## 1. Why UnioDeck & Core Capabilities (v2.0.0)

| Capability | Engineering Design & Guarantees |
| :--- | :--- |
| **Native Three-Pane Workbench & Brand System** | Unified `@uniodeck/ui` delivered identically in native Tauri v2 (`uniodeck-desktop`) and browser (`uniodeck ui`) without IDE Sidecar coupling: left sidebar workspace navigation (`Mirror` / `Console & Faults` / `Forensics` / `Lab` with `1`-`4` shortcuts), central dual-screen or log/faults stage, auxiliary telemetry & `QuickLogView`, clamped `MiniPipDock` picture-in-picture, separated decode/draw FPS metrics, bounded `50,000`-row virtualized log rendering, and accessible modal focus/reboot confirmation. Paired with a superellipse vector brand master (`integrations/antigravity-plugin/assets/logo.svg` + deterministic `tools/render_brand.py` zero-metadata PNG pipeline) and **67** optical-bound SVG UI symbols (`outline` + 18 `filled`/`duotone` active variants across 3 optical sizes). |
| **Persistent Streaming 65k Log Engine & FaultLogger / Pstore Forensics** | C11 `device-agent` persistent `hilog`/`kmsg` streaming (`log_stream.c/.h`) feeds a per-device `65,536`-entry (`64 MiB`) monotonic ring buffer with structured OHOS `pid`/`tid`/`domain`/`tag` parsing, bounded `1 MiB` regex filtering, lock-free newest-event HTTP history pagination (`before_seq`/`next_before_seq`, `512 KiB` page budget), and optional WebSocket JSON `log_events` with `(boot_epoch, stream_epoch, event_seq)` merging and `log_gap` repair. Strictly read-only endpoints inspect `/data/log/faultlog/faultlogger` (`GET /api/v1/devices/{id}/faultlogs`, `256 KiB` cap + PII redaction) and `/sys/fs/pstore/` ramoops (`GET /api/v1/devices/{id}/pstore`, `128 KiB` cap + PII redaction + automatic archival into 60s forensic bundles). |
| **Dual-Profile Isolation Safety** | Strictly separates **`offline-simulation-v2`** (`--offline-workbench` / `--sim-device`) from **`live-dev-v2`** (`--live-dev`) via `/api/v1/health`. Bare no-flag `uniodeckd` invocation fails closed and refuses startup. |
| **High-FPS (Up to 120Hz) Polymorphic Mirroring** | Fixed 16-byte little-endian priority multiplexer (`Ch0..Ch6`, `CH_CONTROL > CH_INPUT > CH_TELEMETRY > CH_AUDIO > CH_VIDEO_* > CH_LOGS`), supporting up to 120Hz mirroring when the target display refresh rate, device hardware capture/encoder (`device-agent` / `uitest-ext`), and host transport/decoder paths support it; USB `hdc fport` (`SO_PEERCRED` `uid 0/2000`) with `Noise_IK_25519_ChaChaPoly_BLAKE2b` Wi-Fi hot-failover, source-level `FLAG_PRIVACY_BLANK` zero-pixel blanking, and polymorphic `<VideoSurface>` (WebCodecs / WebGL2 YUV / MSE fMP4 / MJPEG). |
| **L1 Physical Display Probe & L3 USB Optical Loopback** | Combines target-side L1 physical display health probing (`physical_display_health` / `physical_stall_detected` across DPU/DSI, composer, and RenderService layers) with on-demand L3 host USB external camera optical loopback (pure-Rust DLT 4-corner perspective rectification, exposure-robust `norm_ssim` / `edge_ncc` / `dhash_hamming` metrics, privacy-gated `403 ERR_PRIVACY_PROTECTED`, and 4-quadrant verdicts). |
| **60s Zero-Reencode GOP Forensics & HistFix-4 Hardening** | In-memory `<= 96 MiB` compressed H.264/H.265 GOP ring buffer exports compliant fragmented MP4 clips without re-encoding (verified `< 500 ms` on the repository's `fmp4_ring` 3-GOP / 30-frame benchmark unit test fixture; full-ring export latency scales with stream size and storage I/O), alongside linear-time 18-category PII redaction across dual directories (`redacted_shareable/` + `raw_private/` `0700` + dual `SHA256SUMS` + `pstore_boot_redacted.log`). **HistFix-4** full-stack hardening enforces fair bounded transport writes, C11 process-group reaping, receipt-time media/log binding (`ingest_mono_us`, `capture_window`, explicit `partial` forensic status), atomic boot evidence publishing, connection epoch isolation (`stream_epoch` / `boot_epoch`), device-scoped guard execution, and resilient WebSocket disconnect recovery. |
| **Read-Only Lease & Flock Gate** | `RegistryWatcher` (`O_RDONLY \| O_NOFOLLOW`) and non-intrusive `/proc/locks` flock inspection feed a 4-state `LeaseGate` (`STANDALONE_IDLE`, `AI_ACTIVE`, `DRAINING_ATOMIC`, `HUMAN_OWNED`) with `403 ERR_EXTERNAL_FLOCK_CONFLICT` and `423` human-takeover protection. |
| **Lean 13-Tool Non-Eager MCP & Honest Baselines** | Self-contained workspace plugin (`integrations/antigravity-plugin`) exposing 13 coarse-grained `mcp_uniodeck_ctl_*` tools (`23..34` chars `<= 64`-char host limit, including `physical_snapshot`), zero Base64 image bloat (`<= 4096 B` inline JSON with disk spill), and hold-lock `--live-dev` autostart with idle shutdown. SQLite WAL cross-version comparisons enforce a 17-field SHA-256 result commitment and emit `INCONCLUSIVE` whenever hardware evidence is incomplete. |

---

## 2. Six-Layer Architecture & Workspace Layout

UnioDeck enforces strict unidirectional dependencies from the wire protocol and C11 target agent up through pluggable adapters and host interfaces:

| Layer | Directory / Crate | Role & Key Artifacts |
| :---: | :--- | :--- |
| **L1** | [`protocol/`](./protocol/) & `uniodeck-proto` | Protobuf v3 schema (`control.proto`), `prost` / `nanopb` bindings, 16-byte mux framing, `Noise_IK` spec & codecs, fixed-length binary input events (`CH_INPUT`, 24 B) & telemetry snapshots (`CH_TELEMETRY`, 32 B), structured log frames (`CH_LOGS`, 12-byte little-endian subheader + variable-length UTF-8 payload), and `33` binary golden test vectors (`protocol/vectors/*.bin`: 17 valid frames + 10 invalid frames + 6 `Noise_IK` vectors). |
| **L2** | [`device-agent/`](./device-agent/) | Pure C11 OHOS `aarch64` musl PIE (`uniodeck-agent`) and host verification build (`uniodeck-agent-host`), persistent `hilog`/`kmsg` log streamer with process-group reaping (`log_stream.c/.h`), `uitest-ext/`, vendored `third_party/monocypher` and `third_party/nanopb`, flight ring, `TOFU` peer allowlist, and Privacy Blanker. |
| **L3** | [`crates/`](./crates/) & [`tests/adversarial/`](./tests/adversarial/) | Host control plane across focused Rust crates: `uniodeck-transport` (13-variant lifecycle FSM, `hdc` tunnel, Wi-Fi failover, fair bounded writes, sentinel shell), `uniodeck-media` (Annex-B parser, 60s fMP4 ring, privacy splitter, visual anomaly detector, pure-Rust L3 optical rectification), `uniodeck-core` (`LeaseGate`, `/proc/locks`, `RegistryWatcher`, 65k `LogAggregator`, L1 `physical_display_health`, redactor, receipt-time forensic bundler, SQLite WAL & `baseline_diff`), `uniodeck-adapters`, `uniodeck-hil`, `uniodeck-daemon` (`uniodeckd` with FaultLogger/Pstore read-only collectors, L3 optical capture manager, epoch-isolated WS hub), `uniodeck-mcp` (`uniodeck-mcp`), and `uniodeck-cli` (`uniodeck`). |
| **L4** | [`adapters/`](./adapters/) | Trait boundary (`uniodeck-adapters`) decoupling all core layers from device specifics. Ships [`adapters/generic-ohos/`](./adapters/generic-ohos/) (`uniodeck-adapter-generic`) and `helper_bridge_hap/` portable ArkUI bridge reference. |
| **L5** | [`integrations/`](./integrations/) | [`integrations/antigravity-plugin/`](./integrations/antigravity-plugin/) (self-contained 13-tool non-eager MCP plugin, `uniodeck` operational skill, and superellipse vector brand master `assets/logo.svg` rendered via `tools/render_brand.py`) and [`integrations/python-sdk/`](./integrations/python-sdk/) (Python `>= 3.10` / YAML regression runner, action recorder, baseline assertions). |
| **L6** | [`ui-web/`](./ui-web/) & [`desktop-tauri/`](./desktop-tauri/) | Shared TypeScript `@uniodeck/ui` native three-pane workbench (Vite + `SidebarNav`, `DualScreenStage`, `ConsoleFaultsWorkspace` with Live/Faults/Pstore tabs, `MiniPipDock`, `QuickLogView`, bounded 50k virtualized `LogConsole`, `OpticalCalibrationOverlay`, `ForensicDrawer`, `TakeoverBanner`, `BaselineDiffView`, WebGL2/WebCodecs/fMP4/MJPEG `<VideoSurface>`, and 67 optical-bound SVG icons in `icons.ts`) packaged identically for browser serving and standalone Tauri v2 `uniodeck-desktop` (excluded from root Cargo workspace so headless builds need zero desktop GUI libraries). |

<details>
<summary><strong>Reference: 13 CLI Subcommands (<code>uniodeck</code>) &amp; 13 MCP Tools (<code>mcp_uniodeck_ctl_*</code>)</strong></summary>

- **CLI Subcommands (`uniodeck <subcommand>`)**: `daemon` (`status | start | selftest`; no `stop` subcommand, send `SIGTERM` to `uniodeckd` for graceful shutdown), `devices` (`list | status`), `shell`, `capture`, `logs`, `forensic`, `flash-check`, `stage1` (`capabilities | read | exec`), `recovery`, `takeover` (`status | acquire | handback | force-unlock`), `baseline` (`diff | regression`), `hil`, `ui` (`--role control | spectator`).
- **13 MCP Tools (`protocol/spec/mcp-tools-v1.md`)**:
  - *Read-only / Snapshot*: `device_status`, `screen_capture`, `ui_tree`, `logs_query`, `forensic_bundle`, `baseline_diff`, `takeover_status`, `physical_snapshot`
  - *LeaseGate / Atomic-Gated*: `ui_act`, `shell_exec`, `lifecycle_op`, `regression_run`, `hil_control`

</details>

---

## 3. 30-Second Quick Start

All commands below operate purely from public sources with zero physical hardware required.

### Prerequisites (Ubuntu 24.04 / Linux)

- Rust stable toolchain (`edition = "2024"`), `protobuf-compiler`, `clang`, `ffmpeg`, Node.js with `pnpm` (for `@uniodeck/ui`), and optionally `uv` / Python `>= 3.10` (for `integrations/python-sdk/`).

> **CI vs. Local Verification Scope**: GitHub Actions PR CI ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)) runs the **Public Hygiene, Allowlist & DCO 1.1 Gate** and **Rust Workspace Check (Ubuntu)** (`cargo check --workspace` and `cargo test --workspace`). The C11 device-agent host tests, shared Web UI (`@uniodeck/ui`) tests, and Python SDK tests below are **local full-stack verification steps**.

```bash
git clone https://github.com/PaeoniaOS/uniodeck.git
cd uniodeck
```

### Step A: Build & Verify Rust Workspace (CI Parity) and Web UI Bundle

Build `@uniodeck/ui` **before** launching `uniodeckd` so the daemon automatically detects `ui-web/dist/index.html` and serves the native three-pane browser workbench at `/`:

```bash
# 1. Rust workspace check, deterministic offline-simulation-v2 tests (matches PR CI), and release binaries
cargo check --workspace
cargo test --workspace
cargo build --release --bins

# 2. Install frontend dependencies and build the static @uniodeck/ui bundle BEFORE launching uniodeckd
pnpm install --frozen-lockfile
pnpm --filter @uniodeck/ui build
```

### Step B: Launch Isolated Offline Workbench (`offline-simulation-v2`)

Keep all state and temporary paths on NVMe/local disk (never `/tmp` or `/dev/shm`), and unset any external registry environment variable before launching `offline-simulation-v2`:

```bash
export UNIODECK_STATE_DIR="$HOME/.local/state/uniodeck-demo"
export UNIODECK_TMP_DIR="$UNIODECK_STATE_DIR/tmp"
mkdir -p "$UNIODECK_STATE_DIR" "$UNIODECK_TMP_DIR"

# 1. Run built-in daemon loopback self-test
./target/release/uniodeckd --selftest

# 2. Start isolated loopback daemon with a simulated battery device (mounts ui-web/dist/ at '/')
env -u UNIODECK_REGISTRY_PATH ./target/release/uniodeckd \
  --offline-workbench --sim-device demo &
DAEMON_PID=$!

# 3. Bounded readiness wait until daemon.json and GET /api/v1/health report healthy (up to 10s)
for _ in $(seq 1 50); do
  if ./target/release/uniodeck daemon status >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
./target/release/uniodeck daemon status

# 4. Query simulated device telemetry and print the browser workbench URL
./target/release/uniodeck --caller-session-id demo:quickstart devices status demo
./target/release/uniodeck --caller-session-id demo:quickstart ui
```

Open the printed `http://127.0.0.1:<port>/#token=...` URL in your browser to explore the mounted `@uniodeck/ui` v2.0.0 workbench (including Mirror, Console & Faults, Forensics, Lab, and simulated FaultLogger / Pstore inspection).

#### Wrap-up: Stop the Demo Daemon After Exploration

`uniodeck daemon` supports `status | start | selftest` only (there is no `stop` subcommand). When you finish testing the browser workbench, send `SIGTERM` to the `uniodeckd` process so it shuts down gracefully and cleans up `daemon.json`:

```bash
kill "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
```

### Step C: Local Full-Stack Verification (C11 Host Agent, Web UI Tests & Python SDK)

Run these local full-stack checks outside the GitHub Actions PR CI Rust/hygiene gate:

```bash
# Pure-C11 device-agent host build & test suite including log_stream (local verification)
make -C device-agent host
make -C device-agent test

# Shared Web UI (@uniodeck/ui) typecheck & Vitest unit tests (local verification)
pnpm --filter @uniodeck/ui typecheck
pnpm --filter @uniodeck/ui test

# Python/YAML regression SDK tests under integrations/python-sdk/ (local verification)
uv run --directory integrations/python-sdk --group dev pytest
```

> **Live Hardware Mode (`live-dev-v2`)**: Connect an OpenHarmony / HarmonyOS device over `hdc` (or attach `--registry-path` / `--device-lock-path` read-only) and launch `uniodeckd --live-dev` or `uniodeck daemon start --live-dev`. Note that `uniodeck-desktop` packaging of `desktop-tauri/src-tauri` is intentionally excluded from the root Cargo workspace and built via `pnpm --filter uniodeck-desktop tauri build --no-bundle` when system WebKitGTK / Tauri dependencies are installed.

---

## 4. Dual-Profile Safety & Lease Gate

The active runtime mode is declared unconditionally by `GET /api/v1/health` (`profile` field):

| Dimension | `offline-simulation-v2` | `live-dev-v2` |
| :--- | :--- | :--- |
| **Entry Points** | `uniodeckd --offline-workbench`, `uniodeckd --sim-device <id>`, `uniodeck-desktop --offline`, workspace test suites | `uniodeckd --live-dev`, `uniodeck daemon start --live-dev`, `uniodeck-desktop` (default), or hold-lock `uniodeck-mcp` autostart |
| **Physical Access & `"*"`** | `live_read=false`; zero physical discovery (`hdc`/`fastboot`/serial disabled); wildcard `"*"` device queries rejected | `live_read=true` for connected hardware; supports `device_status(device_id="*")` and `--idle-exit-secs` watchdog shutdown |
| **External Lease & `/proc/locks`** | Rejects attaching `--registry-path` or `--device-lock-path` | Watches external `SESSION-REGISTRY.md` strictly read-only (`O_RDONLY \| O_NOFOLLOW`) and probes `/proc/locks` flock state (`403 ERR_EXTERNAL_FLOCK_CONFLICT` on lock mismatch) |
| **Caller & Token Scope** | Requires explicit `caller_session_id` (`namespace:session`); never leaks `agent_token` to UI | `uniodeck-desktop` defaults to `desktop:human-<pid>`; browser URL uses `#token=<human_token>&caller=<namespace:session>` fragment cleared immediately via `history.replaceState` |
| **Human Arbitration** | Simulates `LeaseGate` (`423 ERR_PAUSED_BY_HUMAN_TAKEOVER`) and `HumanInterventionSummary` | Enforces observer read-only mode when an external lease is `held_by_other` until the operator clicks **Take Over** |

- **Storage & Path Hygiene**: `$UNIODECK_STATE_DIR/daemon.json` is written atomically with `0600` permissions inside a `0700` directory, holding separate 256-bit `human_token` and `agent_token` secrets. Both `UNIODECK_STATE_DIR` and `UNIODECK_TMP_DIR` strictly forbid `/tmp` and `/dev/shm`.
- **Pluggable Adapter Isolation**: Core layers (`protocol/`, `device-agent/`, `crates/`, `integrations/`, `ui-web/`, `desktop-tauri/`) contain zero device-specific identifiers; target-specific logic binds strictly through `uniodeck-adapters` traits.

---

## 5. PaeoniaOS Ecosystem Integration

`PaeoniaOS/uniodeck` serves as the host-side observability, screen mirroring, and verification companion across the PaeoniaOS platform:

| Repository | Ecosystem Relationship |
| :--- | :--- |
| [`PaeoniaOS/docs`](https://github.com/PaeoniaOS/docs) | Bilingual VitePress documentation portal ([English UnioDeck Guide](https://paeoniaos.github.io/docs/tools/uniodeck) \| [中文指南](https://paeoniaos.github.io/docs/zh/tools/uniodeck)). |
| [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core) | Target-side OpenHarmony runtime (`early-bringup`, `sidecar-runtime`, `hybris-bridge`, `device-parts`) observed via `uniodeckd` `Ch5` streaming logs (`hilog`/`kmsg`/`avc`/`pstore`), FaultLogger inspection, and `Ch6` telemetry. |
| [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery) | Graphical recovery & `fastbootd` counterpart verified via `uniodeck flash-check`, `uniodeck recovery`, and 13-substate lifecycle transitions. |
| [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder) | Declarative `device.yaml` build & BYOF synthesis toolchain whose candidate images are regression-tested and compared via `uniodeck baseline regression` and `diff`. |
| [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) & [`PaeoniaOS/.github`](https://github.com/PaeoniaOS/.github) | Supported target registry and community governance (`LEGAL.md`, `CONTRIBUTING.md`, `DEVICE-GUIDELINES.md`, shared CI). |

---

## 6. License & Compliance

- **Core Platform License**: [Apache License, Version 2.0](./LICENSE).
- **Vendored Permissive Components**:
  - [`third_party/monocypher/`](./third_party/monocypher/LICENCE.md) — dual-licensed under `CC0-1.0 OR BSD-2-Clause` (used inside `device-agent/` for `Noise_IK_25519_ChaChaPoly_BLAKE2b`).
  - [`third_party/nanopb/`](./third_party/nanopb/LICENSE.txt) — `zlib` License (static-allocation Protobuf v3 codec for C11 `device-agent/`).
- **Source-Only Policy & Binary Allowlist**: Public releases distribute source code, specifications, and explicit allowlisted test vectors/zero-metadata icons only (enforced by [`.github/workflows/ci.yml`](./.github/workflows/ci.yml)).
- **Contributing & DCO 1.1**: All commits and pull requests require a valid Developer Certificate of Origin sign-off (`git commit -s`, adding `Signed-off-by: Name <email>`). Review [`CONTRIBUTING.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.md) and [`LEGAL.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.md) before submitting PRs.
- **Non-Affiliation**: PaeoniaOS is an independent open-source community project and is not affiliated with any silicon or hardware manufacturer; vendor and OS names are used solely for technical interoperability identification.
