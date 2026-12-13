# UnioDeck

UnioDeck is a full-lifecycle HarmonyOS NEXT / OpenHarmony device testing, real-time mirroring and control, multi-source observability, forensic bundling, and automation platform.

For the Chinese overview, see [README.zh-CN.md](./README.zh-CN.md).
For frozen protocol and control-plane specifications, see [protocol/spec/](./protocol/spec/).

## Architecture Overview

UnioDeck follows a strict 6-layer unidirectional dependency design with a single local control-plane daemon (`uniodeckd`):

1. `protocol/` - Fixed 16-byte stream-multiplexing header + Protobuf (`nanopb` / `prost`) control plane (`Ch0`) + zero-copy binary media/input/log streams (`Ch1..Ch6`) + cross-language golden vectors.
2. `device-agent/` - Pure C11 OHOS musl `aarch64` PIE (`uniodeck-agent`) with vendored `Monocypher` (`Noise_IK`) and `nanopb`, supporting USB-to-Wi-Fi hot-failover and source-level Privacy Blanker.
3. `crates/` - Single-owner Rust daemon (`uniodeckd`, supporting dual profiles `offline-simulation-v2` and `--live-dev` / `live-dev-v2`), 9-substate lifecycle engine, 60s compressed GOP ring buffer + zero-reencode MP4 remuxer, read-only `SESSION-REGISTRY.md` watcher + `/proc/locks` flock probe + atomic `LeaseGate`, SQLite WAL cross-version baseline store, 12-tool lean MCP server (`uniodeck-mcp` with hold-lock `--live-dev` autostart), and CLI (`uniodeck`).
4. `adapters/` - Pluggable device and HIL boundary (`generic-ohos`, optional external device adapters, and `hil` hardware-in-the-loop providers). Core layers contain zero device-specific identifiers.
5. `integrations/` - Self-contained Antigravity plugin (lean 12-tool non-eager MCP server + `uniodeck` skill, no embedded Sidecar) and Python/YAML regression SDK.
6. `ui-web/` & `desktop-tauri/` - Shared TypeScript Web UI with polymorphic `<VideoSurface>` (WebCodecs / fMP4 / MJPEG fallback), served identically in the standalone Tauri v2 desktop app (`uniodeck-desktop`, `--live-dev` by default with `--offline` fallback) and browser (`uniodeck ui`).

## License

Core platform licensed under Apache-2.0. Vendored third-party components (`third_party/monocypher`, `third_party/nanopb`) retain their respective permissive licenses (CC0/BSD-2-Clause and zlib).
