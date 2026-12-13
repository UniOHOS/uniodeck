# UnioDeck 鸿蒙全态测试台

UnioDeck 是一套面向 HarmonyOS NEXT / OpenHarmony 系统移植、底层驱动排障与日常回归验收的全生命周期设备操控、实时投屏、多源日志观测、60 秒零转码取证与自动化测试平台。

*   英文说明：[README.md](./README.md)
*   冻结协议与控制面规范目录：[protocol/spec/](./protocol/spec/)

## 双模运行档案与安全边界（`offline-simulation-v2` 与 `live-dev-v2`）

本仓提供两套清晰隔离的运行档案（由 `/api/v1/health` 的 `profile` 字段声明）：

1. **`offline-simulation-v2`（离线模拟档，默认测试与显式隔离模拟）**：显式执行 `uniodeckd --offline-workbench` 启动空工作台，`--sim-device demo` 注册带电池模型的隔离设备；`uniodeck-desktop --offline` 回退至本档。无参启动、单独指定端口或强行附带外部台账/锁路径都会拒绝启动；`live_read` 严格为 `false`，禁止 `"*"` 枚举、禁用物理发现，写操作与状态查询必须显式提供 `caller_session_id`（`命名空间:会话`）。
2. **`live-dev-v2`（显式 `--live-dev` 实机开发档）**：通过 `uniodeckd --live-dev`、`uniodeck daemon start --live-dev`、`uniodeck-desktop` 默认启动或 `uniodeck-mcp` 持锁按需自启拉起。仅以 `O_RDONLY | O_NOFOLLOW` 方式监听 `SESSION-REGISTRY.md`（兼容 Kettu `conversation://<uuid>`）并只读探查 `/proc/locks` 协同锁（冲突返回 `403 ERR_EXTERNAL_FLOCK_CONFLICT`）；按真实连接态返回 `live_read=true`，支持持锁 `device_status(device_id="*")` 枚举及空闲自动退出清理（`--idle-exit-secs`）。
3. **人机通道与身份边界**：浏览器通过 `uniodeck --caller-session-id "$UNIODECK_CALLER_SESSION_ID" ui` 获取带 `#token` 片段的链接（仅持有 `human_token`）；`uniodeck-desktop` 在 `live-dev-v2` 未显式设置环境变量时自动生成 `desktop:human-<pid>` 本地人类身份，外部台账处于 `held_by_other` 且 `gate_state != HUMAN_OWNED` 时默认只读旁观，点击「人工接管」后方启用人工操控。模拟回归与基线对比继续遵循 17 字段 SHA-256 承诺与证据不足判 `INCONCLUSIVE` 约束。

## 六层架构与交付形态

系统由单一本机控制面守护进程（`uniodeckd`，仅监听 `127.0.0.1` 并启用 256-bit 随机令牌）统一接管设备在 Fastboot、Stage-1 早期串口、Recovery 与 HarmonyOS 运行态（USB / 加密 Wi-Fi）之间的全量通道，对外提供双端一致图形入口与无头工具链：

1. **独立原生桌面应用（Tauri v2 `uniodeck-desktop`）与浏览器工作台（`uniodeck ui`）**：零 Antigravity Sidecar 依赖，共享同一 `ui-web` 构建与多态 `<VideoSurface>`（兼容 Arch Linux `webkit2gtk-4.1` 与 WebCodecs），支持双模自动识别与实时切换。
2. **低 Token MCP 工作区插件（`integrations/antigravity-plugin`）**：暴露 12 个粗粒度非 eager 语义工具（全名 `<= 32` 字符，大图与日志落盘返回路径），支持在外部台账严格 `HeldBySelf` 且协同锁无冲突时按需自启 `--live-dev` 守护进程。
3. **无头 CLI 与 Python/YAML 自动化回归 SDK**：支持全态安全刷机校验、操作录播导出、低误报异常检测（含基线 `+delta` 与 0 秒息屏提示）、SQLite WAL 跨版本基线对比以及可插拔 HIL 硬件在环接口。

## 插件化设备适配边界

平台核心层（协议、设备端 C11 代理、宿主机控制面、三端共享前端与 Python/YAML SDK）保持零特定机型硬编码，所有机型专有适配规则均通过 `uniodeck-adapters` Trait 以独立可选适配器形式接入。
