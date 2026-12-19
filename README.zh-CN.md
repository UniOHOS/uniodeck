[English](./README.md) | **简体中文**

# UnioDeck 鸿蒙全态测试与取证工作台

**面向 HarmonyOS NEXT / OpenHarmony 系统移植、底层驱动排障、流式日志取证与跨版本回归验收的全生命周期主机侧平台**

[![CI Status](https://img.shields.io/github/actions/workflow/status/PaeoniaOS/uniodeck/ci.yml?branch=main&label=CI&style=flat-square&color=D62846)](https://github.com/PaeoniaOS/uniodeck/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Release-v2.0.0-D62846?style=flat-square)](https://github.com/PaeoniaOS/uniodeck/releases/tag/v2.0.0)
[![License](https://img.shields.io/badge/License-Apache--2.0-D62846?style=flat-square)](./LICENSE)
[![Docs Portal](https://img.shields.io/badge/Docs-中文文档-0D0F13?style=flat-square)](https://paeoniaos.github.io/docs/zh/tools/uniodeck)

<p align="center">
  <img src="./docs/assets/uniodeck-architecture.svg" width="100%" alt="UnioDeck 六层单向依赖架构与双模控制面" />
</p>
<p align="center">
  <a href="./docs/assets/uniodeck-architecture.svg">查看原尺寸矢量架构图（<code>docs/assets/uniodeck-architecture.svg</code>）</a>
</p>

**UnioDeck v2.0.0** 是一款纯源码交付、跨平台的主机侧设备测试与取证工作台，隶属于 [PaeoniaOS](https://github.com/PaeoniaOS)（面向非原生硬件的 HarmonyOS 与 OpenHarmony 移植），统一接管设备在 **Fastboot**、**Stage-1 早期救援串口**、**Recovery** 与 **HarmonyOS / OpenHarmony 运行态**之间的全生命周期通道。系统由单一本机回环守护进程（`uniodeckd`，严格绑定 `127.0.0.1`）统筹调度，在 **v2.0.0** 中全面交付**新一代原生三段式工作台**（同等服务独立 **Tauri v2 桌面端** `uniodeck-desktop` 与 **浏览器工作台** `uniodeck ui`）、**新超椭圆品牌体系与 67 枚光学对齐 UI 图标**、**常驻流式 `hilog`/`kmsg` 65k 日志引擎与 FaultLogger/Pstore 只读取证**、**L1 物理屏探针**、**L3 USB 光学回环**、**HistFix-4 全栈运行时加固**，以及 **13 工具低 Token MCP 服务**（`uniodeck-mcp`）、**13 子命令无头 CLI**（`uniodeck`）和 **Python/YAML 自动化回归 SDK**。

> **冻结协议规范与公仓边界**：16 字节帧复用（`mux-frame-v1`）、`Noise_IK` 传输加密（`noise-ik-v1`）、控制面接口（`daemon-api-v1`）与 13 工具 MCP 契约（`mcp-tools-v1`）均冻结于 [`protocol/spec/`](./protocol/spec/)。本公开仓仅包含纯源码、跨语言黄金测试向量、白名单零元数据品牌图标与文档（零闭源固件镜像，核心层零特定机型硬编码）。

---

## 1. 为什么选择 UnioDeck 与核心能力（v2.0.0）

| 核心能力 | 工程实现与安全保障 |
| :--- | :--- |
| **新一代原生三段式工作台与超椭圆品牌体系** | 原生 Tauri v2 桌面端（`uniodeck-desktop`）与浏览器工作台（`uniodeck ui`）共享 `@uniodeck/ui`（零 IDE Sidecar 耦合）：采用左侧边栏工作区导航（`投屏` / `控制台与故障` / `取证` / `实验回归`，支持 `1`-`4` 快捷键）、居中主舞台、右侧遥测与 `QuickLogView` 协同区，配合边界限位可拖拽 `MiniPipDock` 画中画、解码与绘制分离帧率遥测、`50,000` 行有界虚拟滚动日志、可访问焦点管理与重启二次确认弹窗。配套超椭圆品牌矢量母版（`integrations/antigravity-plugin/assets/logo.svg` 与确定性零元数据 PNG 渲染管线 `tools/render_brand.py`）及 **67** 枚光学网格重绘 UI 矢量图标（`outline` + 18 枚 `filled`/`duotone` 激活态与 3 档光学尺寸）。 |
| **常驻流式 65k 日志引擎与 FaultLogger / Pstore 只读取证** | 设备侧 C11 `device-agent` 常驻流式采集 `hilog`/`kmsg`（`log_stream.c/.h`），写入每设备 `65,536` 条（`64 MiB`）单调时钟环形引擎，支持 OHOS 结构化 `pid`/`tid`/`domain`/`tag` 解析、`1 MiB` 有界正则筛选、无锁最新事件 HTTP 历史分页（`before_seq`/`next_before_seq`，单页 `512 KiB` 上限）及可选 WebSocket JSON `log_events`（按 `(boot_epoch, stream_epoch, event_seq)` 合并并经 `log_gap` 修复缺口）。同时提供严格只读的 FaultLogger（`GET /api/v1/devices/{id}/faultlogs`，扫描 `/data/log/faultlog/faultlogger`，单文件 `256 KiB` 截断 + PII 脱敏）与 Pstore（`GET /api/v1/devices/{id}/pstore`，读取 `/sys/fs/pstore/` ramoops，单文件 `128 KiB` 截断 + PII 脱敏，并自动归档至 60 秒取证包）。 |
| **双模隔离安全面** | 通过 `/api/v1/health` 明确区分 **`offline-simulation-v2`**（`--offline-workbench` / `--sim-device` 离线仿真）与 **`live-dev-v2`**（`--live-dev` 实机开发）。无参裸启 `uniodeckd` 直接 Fail-Closed 拒绝运行。 |
| **高帧率（最高 120Hz）零拷贝多态投屏** | 固定 16 字节小端优先级复用头（`Ch0..Ch6`，按 `CH_CONTROL > CH_INPUT > CH_TELEMETRY > CH_AUDIO > CH_VIDEO_* > CH_LOGS` 严格出队），在目标屏幕刷新率、设备侧硬件采集/编码链路（`device-agent` / `uitest-ext`）以及主机传输与解码端均满足条件时支持最高 120Hz 实时投屏；支持 USB `hdc fport`（校验 `SO_PEERCRED` `uid 0/2000`）与 `Noise_IK_25519_ChaChaPoly_BLAKE2b` 加密 Wi-Fi 热切换、设备源端 `FLAG_PRIVACY_BLANK` 零像素隐私遮蔽，以及前端多态 `<VideoSurface>`（WebCodecs / WebGL2 YUV / MSE fMP4 / MJPEG）。 |
| **L1 物理屏探针与 L3 USB 光学回环** | 融合设备侧 L1 物理屏健康探针（输出 `physical_display_health` / `physical_stall_detected` 并定位内核 DPU/DSI、合成器与渲染层异常）与按需启停的 L3 宿主机外置 USB 摄像头光学回环（纯 Rust 四角 DLT 透视矫正、抗曝光 `norm_ssim` / `edge_ncc` / `dhash_hamming` 指标、隐私遮蔽 `403 ERR_PRIVACY_PROTECTED` 拒采门禁与四象限裁决）。 |
| **60 秒零转码 GOP 取证与 HistFix-4 全栈加固** | 内存 `<= 96 MiB` 压缩 H.264/H.265 GOP 环形缓冲支持零转码无损封装标准分片 MP4（在仓库 `fmp4_ring` 3 GOP / 30 帧基准单测夹具下约束 `< 500 ms`，满环实际导出耗时随码流体积与磁盘 I/O 变化），结合线性时间（零 ReDoS）18 类 PII 日志脱敏器，一键导出双目录取证包（脱敏 `redacted_shareable/` + `0700` `raw_private/` + 双重 `SHA256SUMS` + `pstore_boot_redacted.log`）。**HistFix-4** 全栈加固覆盖 C11/Rust/前端：公平有界传输写入、C11 进程组回收、接收时刻媒体与日志时间窗绑定（`ingest_mono_us`、`capture_window` 与显式 `partial` 取证完整性标记）、原子化启动证据发布、连接代次隔离（`stream_epoch` / `boot_epoch`）、设备作用域护栏执行以及断连自动恢复。 |
| **只读租约与协同锁门控** | `RegistryWatcher`（`O_RDONLY \| O_NOFOLLOW`）配合只读 `/proc/locks` 协同 `flock` 探查驱动 4 态原子 `LeaseGate`（`STANDALONE_IDLE`、`AI_ACTIVE`、`DRAINING_ATOMIC`、`HUMAN_OWNED`），冲突返回 `403 ERR_EXTERNAL_FLOCK_CONFLICT`，人工接管期间 AI 写操作立即阻断并返回 `423`。 |
| **13 工具低 Token 非 eager MCP 与诚实基线** | 自包含工作区插件（`integrations/antigravity-plugin`）暴露 13 个粗粒度 `mcp_uniodeck_ctl_*` 工具（全名 `23..34` 字符 `<= 64` 上限，含 `physical_snapshot`），绝不回传 Base64 大图或未截断长日志（超过 `4096 B` 自动落盘返回路径），并支持持锁 `HeldBySelf` 时按需自启 `--live-dev` 与空闲自动退出；SQLite WAL 跨版本对比强制 17 字段 SHA-256 结果承诺，证据不足时严格判 `INCONCLUSIVE` 防误报。 |

---

## 2. 六层单向架构与工作区布局

UnioDeck 从底层线协议与 C11 设备端代理向上严格保持六层单向依赖，核心层与具体机型完全解耦：

| 层级 | 目录 / Crate | 职责与核心组件 |
| :---: | :--- | :--- |
| **L1** | [`protocol/`](./protocol/) 与 `uniodeck-proto` | Protobuf v3 控制信封（`control.proto`）、`prost` / `nanopb` 生成代码、16 字节流复用头、`Noise_IK` 握手与帧编解码、定长输入事件（`CH_INPUT`，24 B）与遥测快照（`CH_TELEMETRY`，32 B）、采用 12 字节小端子头加变长 UTF-8 载荷的结构化日志帧（`CH_LOGS`），以及 `33` 组跨语言黄金向量（`protocol/vectors/*.bin`：17 正常帧 + 10 非法帧 + 6 组 `Noise_IK` 向量）。 |
| **L2** | [`device-agent/`](./device-agent/) | 纯 C11 OpenHarmony `aarch64` musl PIE（`uniodeck-agent`）与主机侧测试构建（`uniodeck-agent-host`）、常驻 `hilog`/`kmsg` 流式日志采集与进程组回收（`log_stream.c/.h`）、`uitest-ext/` 扩展、嵌入式 `third_party/monocypher` 与 `third_party/nanopb`、60 秒飞行环、TOFU 信任表及源端隐私遮蔽器。 |
| **L3** | [`crates/`](./crates/) 与 [`tests/adversarial/`](./tests/adversarial/) | Rust 控制面工作区：`uniodeck-transport`（13 变体生命周期 FSM、`hdc` 隧道、Wi-Fi 热切、公平有界写入、哨兵 Shell）、`uniodeck-media`（Annex-B 解析、60s fMP4 环、隐私分片、视觉异常检测、纯 Rust L3 光学透视矫正）、`uniodeck-core`（`LeaseGate`、`/proc/locks`、`RegistryWatcher`、65k `LogAggregator`、L1 `physical_display_health`、脱敏器、接收时刻绑定取证打包器、SQLite WAL 与 `baseline_diff`）、`uniodeck-adapters`、`uniodeck-hil`、`uniodeck-daemon`（`uniodeckd`，含 FaultLogger/Pstore 只读采集、L3 光学采集管理与连接代次隔离 WS 枢纽）、`uniodeck-mcp`（`uniodeck-mcp`）及 `uniodeck-cli`（`uniodeck`）。 |
| **L4** | [`adapters/`](./adapters/) | 通过 `uniodeck-adapters` Trait 隔离设备专有逻辑；公开基线提供通用开源适配器 [`adapters/generic-ohos/`](./adapters/generic-ohos/)（`uniodeck-adapter-generic`）与 `helper_bridge_hap/` ArkUI 辅助桥示例。 |
| **L5** | [`integrations/`](./integrations/) | [`integrations/antigravity-plugin/`](./integrations/antigravity-plugin/)（自包含 13 工具懒加载 MCP 插件、`uniodeck` 规程技能及超椭圆品牌矢量母版 `assets/logo.svg`，配套 `tools/render_brand.py` 确定性零元数据 PNG 渲染脚本）以及 [`integrations/python-sdk/`](./integrations/python-sdk/)（Python `>= 3.10` / YAML 回归执行器、录播回放与基线断言库）。 |
| **L6** | [`ui-web/`](./ui-web/) 与 [`desktop-tauri/`](./desktop-tauri/) | 共享 TypeScript `@uniodeck/ui` 新一代原生三段式工作台（Vite + `SidebarNav`、`DualScreenStage`、含实时/FaultLogger/Pstore 子标签的 `ConsoleFaultsWorkspace`、`MiniPipDock`、`QuickLogView`、50k 有界虚拟滚动 `LogConsole`、`OpticalCalibrationOverlay`、`ForensicDrawer`、`TakeoverBanner`、`BaselineDiffView`、WebGL2/WebCodecs/fMP4/MJPEG `<VideoSurface>` 以及 `icons.ts` 中 67 枚光学对齐矢量图标），同等服务于浏览器与独立 Tauri v2 桌面端 `uniodeck-desktop`（根 Cargo workspace 通过 `exclude` 隔离以免无头 CI 强依赖桌面图形库）。 |

<details>
<summary><strong>速查：13 个 CLI 子命令（<code>uniodeck</code>）与 13 个 MCP 工具（<code>mcp_uniodeck_ctl_*</code>）</strong></summary>

- **CLI 子命令（`uniodeck <subcommand>`）**：`daemon`（仅支持 `status | start | selftest`，无 `stop` 子命令，优雅退出请向 `uniodeckd` 发送 `SIGTERM`）、`devices`（`list | status`）、`shell`、`capture`、`logs`、`forensic`、`flash-check`、`stage1`（`capabilities | read | exec`）、`recovery`、`takeover`（`status | acquire | handback | force-unlock`）、`baseline`（`diff | regression`）、`hil`、`ui`（`--role control | spectator`）。
- **13 个 MCP 工具（`protocol/spec/mcp-tools-v1.md`）**：
  - *只读 / 快照类*：`device_status`、`screen_capture`、`ui_tree`、`logs_query`、`forensic_bundle`、`baseline_diff`、`takeover_status`、`physical_snapshot`
  - *受 `LeaseGate` / 原子门控约束类*：`ui_act`、`shell_exec`、`lifecycle_op`、`regression_run`、`hil_control`

</details>

---

## 3. 30 秒快速上手

以下全部步骤均基于公开源码直接运行，**无需连接物理真机**即可完成验证与离线体验。

### 环境前置依赖（Ubuntu 24.04 / Linux）

- Rust stable 工具链（`edition = "2024"`）、`protobuf-compiler`、`clang`、`ffmpeg`、Node.js 与 `pnpm`（用于 `@uniodeck/ui`），以及可选的 `uv` / Python `>= 3.10`（用于 `integrations/python-sdk/`）。

> **CI 门禁与本地全栈验证分工**：GitHub Actions PR CI（[`.github/workflows/ci.yml`](./.github/workflows/ci.yml)）覆盖 **公共卫生、白名单与 DCO 1.1 门禁** 及 **Rust 工作区检查（Ubuntu）**（`cargo check --workspace` 与 `cargo test --workspace`）；下文中的 C11 设备代理宿主测试、共享 Web 前端（`@uniodeck/ui`）测试以及 Python SDK 测试属于**本地全栈验证步骤**。

```bash
git clone https://github.com/PaeoniaOS/uniodeck.git
cd uniodeck
```

### 第一步：编译测试 Rust 控制面（对齐 PR CI）并构建 Web 前端产物

请务必在启动 `uniodeckd` **之前**完成 `@uniodeck/ui` 构建，使守护进程在启动时自动挂载 `ui-web/dist/index.html` 到 `/` 根路径，提供完整的新一代三段式浏览器工作台：

```bash
# 1. Rust 工作区静态检查、确定性 offline-simulation-v2 全量单测（对齐 PR CI）与 Release 编译
cargo check --workspace
cargo test --workspace
cargo build --release --bins

# 2. 先安装前端依赖并构建 @uniodeck/ui 静态产物，再启动守护进程
pnpm install --frozen-lockfile
pnpm --filter @uniodeck/ui build
```

### 第二步：零硬件启动离线仿真工作台（`offline-simulation-v2`）

请始终将状态目录与临时目录置于 NVMe/本地磁盘（严禁使用 `/tmp` 或 `/dev/shm`），并在启动离线模拟前解除外部台账环境变量继承：

```bash
export UNIODECK_STATE_DIR="$HOME/.local/state/uniodeck-demo"
export UNIODECK_TMP_DIR="$UNIODECK_STATE_DIR/tmp"
mkdir -p "$UNIODECK_STATE_DIR" "$UNIODECK_TMP_DIR"

# 1. 运行内置回环自检
./target/release/uniodeckd --selftest

# 2. 启动带模拟电池设备的离线回环守护进程（自动挂载 ui-web/dist/ 到 '/'）
env -u UNIODECK_REGISTRY_PATH ./target/release/uniodeckd \
  --offline-workbench --sim-device demo &
DAEMON_PID=$!

# 3. 有界等待 daemon.json 落盘且 GET /api/v1/health 就绪（最长 10 秒）
for _ in $(seq 1 50); do
  if ./target/release/uniodeck daemon status >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
./target/release/uniodeck daemon status

# 4. 查询模拟设备遥测并输出浏览器工作台引导链接
./target/release/uniodeck --caller-session-id demo:quickstart devices status demo
./target/release/uniodeck --caller-session-id demo:quickstart ui
```

将终端输出的 `http://127.0.0.1:<port>/#token=...` 链接在浏览器中打开，即可直接体验已挂载的 `@uniodeck/ui` v2.0.0 离线仿真工作台（包含投屏舞台、控制台与 FaultLogger/Pstore 模拟样本、取证抽屉与实验回归面板）。

#### 收尾步骤：体验结束后停止示例守护进程

`uniodeck daemon` 仅支持 `status | start | selftest` 子命令（无 `stop` 子命令）。在浏览器体验完成后，向后台 `uniodeckd` 发送 `SIGTERM` 即可优雅退出并由 `uniodeckd` 自动清理 `daemon.json`：

```bash
kill "$DAEMON_PID"
wait "$DAEMON_PID" 2>/dev/null || true
```

### 第三步：本地全栈验证（C11 设备代理宿主测试、Web 前端测试与 Python SDK）

以下步骤面向本地全栈验证（不运行在 GitHub Actions 无头 PR CI 中）：

```bash
# 纯 C11 device-agent 主机侧编译与测试套件（含 log_stream，本地验证）
make -C device-agent host
make -C device-agent test

# 共享 Web 前端（@uniodeck/ui）类型检查与 Vitest 单元测试（本地验证）
pnpm --filter @uniodeck/ui typecheck
pnpm --filter @uniodeck/ui test

# Python/YAML 自动化回归 SDK 单元测试（integrations/python-sdk/，本地验证）
uv run --directory integrations/python-sdk --group dev pytest
```

> **连接真机开发模式（`live-dev-v2`）**：在配置 `hdc` 连接目标设备（并可选通过 `--registry-path` / `--device-lock-path` 挂载只读外部台账与锁文件）后，运行 `uniodeckd --live-dev` 或 `uniodeck daemon start --live-dev` 即可启用实机通道。桌面端 `desktop-tauri/src-tauri` 需在安装系统 WebKitGTK 与 Tauri 依赖后通过 `pnpm --filter uniodeck-desktop tauri build --no-bundle` 单独打包。

---

## 4. 双模安全边界与 `LeaseGate` 租约门控

当前激活的运行档案由 `GET /api/v1/health` 的 `profile` 字段明确声明：

| 对比维度 | `offline-simulation-v2` | `live-dev-v2` |
| :--- | :--- | :--- |
| **启动入口** | `uniodeckd --offline-workbench`、`uniodeckd --sim-device <id>`、`uniodeck-desktop --offline` 及工作区单测 | `uniodeckd --live-dev`、`uniodeck daemon start --live-dev`、`uniodeck-desktop`（默认）或 `uniodeck-mcp` 持锁按需自启 |
| **实机访问与 `"*"` 枚举** | `live_read=false`；彻底禁用物理设备探测（`hdc`/`fastboot`/串口）；严格拒绝 `"*"` 通配枚举 | 对已连接物理目标返回 `live_read=true`；持锁会话允许 `device_status(device_id="*")` 枚举并支持 `--idle-exit-secs` 空闲自退 |
| **外部台账与 `/proc/locks`** | 禁止挂载 `--registry-path` 或 `--device-lock-path` | 严格以 `O_RDONLY \| O_NOFOLLOW` 只读监听外部 `SESSION-REGISTRY.md`，并只读探查 `/proc/locks` 协同锁（锁冲突返回 `403 ERR_EXTERNAL_FLOCK_CONFLICT`） |
| **调用方与令牌作用域** | 必须显式提供 `caller_session_id`（`命名空间:会话`）；前端绝不接触 `agent_token` | `uniodeck-desktop` 未传环境变量时自动生成 `desktop:human-<pid>`；浏览器 URL 通过 `#token=<human_token>&caller=<namespace:session>` 传参并由前端经 `history.replaceState` 立即清除 |
| **人工接管与旁观保护** | 离线演练 `LeaseGate` 状态转换（`423 ERR_PAUSED_BY_HUMAN_TAKEOVER`）与 `HumanInterventionSummary` | 当外部台账显示 `held_by_other` 且未处于 `HUMAN_OWNED` 时，界面默认保持只读旁观，点击 **Take Over（人工接管）** 后方解锁输入操控 |

- **运行态凭据与存储安全**：`$UNIODECK_STATE_DIR/daemon.json` 在 `0700` 目录内以 `0600` 权限原子落盘，隔离存储 256-bit `human_token` 与 `agent_token`；`UNIODECK_STATE_DIR` 与 `UNIODECK_TMP_DIR` 严禁指向 `/tmp` 或 `/dev/shm`。
- **插件化设备适配边界**：全部平台核心层保持零特定机型硬编码，机型专有能力通过 `uniodeck-adapters` Trait 以独立可选适配器形式接入。

---

## 5. PaeoniaOS 生态协同

`PaeoniaOS/uniodeck` 在 PaeoniaOS 双组织架构中承担主机侧调试、实时观测与回归门禁职责：

| 协同仓库 | 生态协作方式 |
| :--- | :--- |
| [`PaeoniaOS/docs`](https://github.com/PaeoniaOS/docs) | 双语 VitePress 社区文档门户（[中文版 UnioDeck 指南](https://paeoniaos.github.io/docs/zh/tools/uniodeck) \| [English Guide](https://paeoniaos.github.io/docs/tools/uniodeck)）。 |
| [`PaeoniaOS/core`](https://github.com/PaeoniaOS/core) | 目标端 OpenHarmony 运行时框架（`early-bringup`、`sidecar-runtime`、`hybris-bridge`、`device-parts`），由 `uniodeckd` 统一承接其 `Ch5` 流式多源日志（`hilog`/`kmsg`/`avc`/`pstore`）、FaultLogger 只读检索与 `Ch6` 遥测流。 |
| [`PaeoniaOS/recovery`](https://github.com/PaeoniaOS/recovery) | 图形化 Recovery 与 `fastbootd` 对应组件，配合 `uniodeck flash-check`、`uniodeck recovery` 与 13 变体生命周期状态机完成安全校验与刷机恢复观测。 |
| [`PaeoniaOS/builder`](https://github.com/PaeoniaOS/builder) | 声明式 `device.yaml` 校验与本地 BYOF 合成工具链，构建产物通过 `uniodeck baseline regression` 与 `diff` 进行跨版本性能/崩溃回归验收。 |
| [`PaeoniaOS/devices`](https://github.com/PaeoniaOS/devices) 与 [`PaeoniaOS/.github`](https://github.com/PaeoniaOS/.github) | 已适配设备索引仓库以及社区合规政策（`LEGAL.zh-CN.md`、`CONTRIBUTING.zh-CN.md`、`DEVICE-GUIDELINES.zh-CN.md`、公共复用 CI）。 |

---

## 6. 许可证与合规声明

- **核心平台许可证**：[Apache License, Version 2.0](./LICENSE)。
- **嵌入第三方许可兼容组件**：
  - [`third_party/monocypher/`](./third_party/monocypher/LICENCE.md)：采用 `CC0-1.0 OR BSD-2-Clause` 双重许可（用于 `device-agent/` 的 `Noise_IK_25519_ChaChaPoly_BLAKE2b` 实现）。
  - [`third_party/nanopb/`](./third_party/nanopb/LICENSE.txt)：采用 `zlib` 许可证（用于 C11 `device-agent/` 静态内存 Protobuf v3 编解码）。
- **纯源码发布与二进制白名单**：公开仓库严格遵循纯源码发布原则，仅允许经 [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) 白名单校验的协议测试向量与零元数据图标资产入库。
- **贡献与 DCO 1.1 签名要求**：所有提交与 Pull Request 必须附带合法的 Developer Certificate of Origin 原创声明签署行（`git commit -s` 自动附加 `Signed-off-by: Name <email>`）；提交前请先阅读 [`CONTRIBUTING.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/CONTRIBUTING.zh-CN.md) 与 [`LEGAL.zh-CN.md`](https://github.com/PaeoniaOS/.github/blob/main/LEGAL.zh-CN.md)。
- **非关联声明**：PaeoniaOS 为独立开源社区项目，不隶属于任何芯片厂商或设备厂商；文中品牌与系统名称仅用于标识技术兼容范围。
