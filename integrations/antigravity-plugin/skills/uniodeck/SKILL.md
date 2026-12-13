---
name: uniodeck
description: >-
  使用 UnioDeck 12 个低 Token MCP 工具（mcp_uniodeck_ctl_*）与 Antigravity Sidecar 侧栏协同执行
  HarmonyOS NEXT / OpenHarmony 全生命周期设备状态观测、UI 操控、多源日志检索、60 秒脱敏取证、
  自动化回归与跨版本基线对比，并严格遵守只读 ExternalLeaseProvider 与原子 LeaseGate 人机接管规程。
---

# UnioDeck 实机观测、低 Token MCP 与人机协同规程

本技能定义 Antigravity 代理在使用 **UnioDeck** 工作区插件时的标准操作规程。核心架构遵循单本机控制面守护进程（`uniodeckd`，仅监听 `127.0.0.1` 回环）与人机双通道分离：

- **Antigravity Sidecar 侧栏（`sidecars/deck`）**：面向人类开发者的实时交互工作台（双屏投屏、UTF-8 文本与双向剪贴板、实时遥测与多源日志、60 秒取证抽屉、基线差分表及一键人工接管），仅持有 `human_token`，绝不暴露 `agent_token`。
- **极简非 Eager MCP 工具面（`mcp_uniodeck_ctl_*`）**：面向 AI 代理的 12 个粗粒度语义工具（前缀 `mcp_uniodeck_ctl_` 共 17 字符，全名 `23..32` 字符，严格满足 `<= 64` 字符上限），默认懒加载，仅使用 `agent_token` 并受 `LeaseGate` 与只读外部租约保护。

## 一、12 个 MCP 工具速查表与低 Token 用法

调用规则：
1. **仅限隔离模拟**。当前构建的旧实体能力描述仅为功能背景。必须事先知道唯一模拟目标和完整当前会话，不得枚举、连接、授权、执行实体操作或把快照当新采样。禁止使用占位或自动生成的身份。
2. **禁止大图与长日志回灌上下文**：全部 MCP 工具严禁返回 Base64 图像或未截断原始日志；单次内联摘要上限 `4096 B`，完整截图、完整控件树 JSON 与完整日志均落盘到 `$UNIODECK_STATE_DIR/spills/` 或取证目录，按需只读目标切片。
3. **写操作必带 `caller_session_id`**：凡涉及设备状态变更的工具，必须传入当前会话真实 `caller_session_id`，供守护进程对齐 `LeaseGate` 与外部只读租约。

| # | 工具全名 | 字符数 | LeaseGate 策略 | 关键入参 | 低 Token 返回摘要与用法要点 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 1 | `mcp_uniodeck_ctl_device_status` | 30 | 模拟快照 | `device_id`, `caller_session_id` | 恰好两项必填，返回 `live_read=false`。 |
| 2 | `mcp_uniodeck_ctl_screen_capture` | 31 | 只读 | `device_id`, `display_id? (0\|1)`, `include_ui_tree?` | 仅返回 `image_path`、`ui_tree_path?`、宽高、`privacy_blanked` 与 `visual_anomaly?`；需要视觉复核时再按路径按需读取图片。 |
| 3 | `mcp_uniodeck_ctl_ui_tree` | 24 | 只读 | `device_id`, `query?`, `max_nodes?` | **优先传 `query` 与较小 `max_nodes`** 获取精简匹配节点列表，仅在定位失败时再读 `full_json_path`。 |
| 4 | `mcp_uniodeck_ctl_ui_act` | 23 | `HUMAN_OWNED` 立即阻断 (`423`) | `device_id`, `caller_session_id`, `action`, 坐标/按键/文本/选择器 | 支持 `tap`、`double_tap`、`long_press`、`swipe`、`key`、`utf8_text`、`clipboard_get`、`clipboard_set`、`wait_element`；执行前先看 `capabilities` 是否支持 `utf8_ime` / `clipboard_bidi`。 |
| 5 | `mcp_uniodeck_ctl_shell_exec` | 27 | `HUMAN_OWNED` 立即阻断 (`423`) | `device_id`, `caller_session_id`, `command`, `timeout_ms?` | 内部带随机哨兵准确解析真实退出码（不依赖宿主 `hdc shell` 恒 `0` 返回值），返回 `exit_code`、`stdout_summary`、`stderr_summary` 与 `full_output_path`。 |
| 6 | `mcp_uniodeck_ctl_logs_query` | 27 | 只读 | `device_id`, `sources?`, `since_ms?`, `min_level?`, `keyword?`, `limit?` | **务必用 `sources`、`min_level`、`keyword`、`limit` 精确收敛**，仅回传 `sample_lines` 与 `spill_path`，严禁无条件拉取海量原始流。 |
| 7 | `mcp_uniodeck_ctl_forensic_bundle` | 32 | 只读转储 | `device_id`, `window_sec?`, `reason?` | 一键打包最近 60 秒分段 MP4 环、时间窗对齐多源日志、崩溃增量与脱敏目录；返回 `bundle_dir`、`summary_path`、`shareable_dir`、`raw_private_dir`、`sha256sums_path` 与 `privacy_blanked_intervals`。 |
| 8 | `mcp_uniodeck_ctl_lifecycle_op` | 29 | 原子安全点事务 | `device_id`, `caller_session_id`, `op`, `params` | 支持 `flash_validate`、`flash_exec`、`reboot`、`wait_substate`、`stage1_read`、`stage1_exec`、`ms_bind`、`power_guard`；刷写类动作先跑 `flash_validate` 核验防砖闸裁决，未获人类明确授权严禁触发物理刷写或擦除。 |
| 9 | `mcp_uniodeck_ctl_regression_run` | 31 | 绑定 `LeaseGate` | `device_id`, `caller_session_id`, `suite_yaml` 或私有单文件名 `suite_path`, `build_tag` | 执行声明式 YAML 回归套件并将指标写入 SQLite WAL 基线库，返回 `run_id`、`passed`/`failed`、`crash_delta`、`avc_delta` 与 `report_path`；仅在 `isError=false`、`ok=true` 且证据完整时报告模拟执行通过，对比缺证一律不可比。 |
| 10 | `mcp_uniodeck_ctl_baseline_diff` | 30 | 只读 | `device_id`, `baseline_build`, `candidate_build` | 输出跨版本逐项差分与 `PASS` / `WARN` / `REGRESSION` / `INCONCLUSIVE`（缺证不可放行） 裁决，便于版本验收与回归归因。 |
| 11 | `mcp_uniodeck_ctl_takeover_status` | 32 | 模拟快照 | `device_id`, `caller_session_id` | 恰好两项必填，返回 `gate_state`、`external_lease` 和 `live_read=false`。 |
| 12 | `mcp_uniodeck_ctl_hil_control` | 28 | 写操作受租约校验 | `op`, `device_id?`, `caller_session_id?`, `params?` | 支持 `status`（只读）以及 `set_usb_route`、`set_pd_profile`、`vbus_power_cycle`、`inject_fault`、`emergency_cutoff`、`reset_cutoff`（写操作需 `caller_session_id`；传 `device_id` 时双校目标设备与 `hil-bus`，缺省时校验全部已注册设备与 `hil-bus`）。 |

## 二、标准低 Token 工作流建议

1. **故障排查闭环**：
   - 先用完整当前执行者 ID 和单个明确目标调用 `device_status`。失败时停止，不得自行补造身份或改查其他目标。
   - 优先用 `logs_query`（带 `sources` + `min_level="WARN"` 或 `keyword`）定位首条异常；若需要视觉确认，调用 `screen_capture` 并按返回路径查看，避免连续无目的截屏。
   - 遇到偶发卡顿、黑屏或闪退，立刻调用 `forensic_bundle(window_sec=60, reason=...)`，随后优先阅读 `summary_path` 与 `redaction_timeline.json`；**外发或分享给他人时只允许引用 `shareable_dir`**，严禁外发 `raw_private_dir`。
2. **能力诚实边界与隐私红线**：
   - 严格尊重 `CapabilityManifest`：若目标设备运行于通用便携模式（2A），未启用辅助桥时不可假设支持 UTF-8 中文直输或双向剪贴板，也不可假设 `atomic_privacy_blank` 为真。
   - 若 `screen_capture` 或 `ui_tree` 返回 `privacy_blanked: true`（锁屏、密码输入框或受保护窗口），严禁循环重试试图抓取敏感内容；应通知用户在 Sidecar 侧栏执行人工接管完成解锁或密码输入。
3. **版本回归验收闭环**：
   - 使用 `regression_run` 在候选版本跑通回归套件，再用 `baseline_diff` 对照基线版本，直接以 `PASS` / `WARN` / `REGRESSION` / `INCONCLUSIVE`（缺证不可放行） 及 `crash_delta`、`avc_delta` 作为客观判据。

## 三、只读 `ExternalLeaseProvider` 与原子 `LeaseGate` 协作规程

UnioDeck 严格遵守宿主机多会话设备锁边界：

1. **外部台账永久只读（`O_RDONLY`）**：
   - `uniodeckd` 仅以只读方式监听外部设备锁台账（如 `SESSION-REGISTRY.md`），绝不写入、修改或绕过写保护钩子。
   - 若工具返回 `403 Forbidden` 且错误码为 `ERR_LEASE_HELD_BY_OTHER`，说明外部台账显示另一会话当前持有真机锁。AI 代理必须**立即停止所有设备写操作**，仅保留只读查询，并向用户或主控汇报当前持锁方。
2. **`LeaseGate` 四态协同与安全点让路**：
   - `STANDALONE_IDLE`：无活跃 AI 会话，随时可由人类操作或 AI 发起受控任务。
   - `AI_ACTIVE`：当前 AI 会话正在执行测试，人类在 Sidecar 侧栏默认处于只读观察态，随时可点击「人工接管」。
   - `DRAINING_ATOMIC`：人类已请求接管，但存在进行中的原子事务（如受控 `lifecycle_op`），守护进程正在等待安全点排空，新 AI 写请求返回 `423 ERR_DRAINING_ATOMIC`。
   - `HUMAN_OWNED`：人类已接管设备输入权，所有非原子 AI 写操作立即返回 `423 ERR_PAUSED_BY_HUMAN_TAKEOVER`。
3. **遇到 `423` 时的强制动作**：
   - 严禁高频重试抢占设备，严禁尝试以 `agent_token` 调用 `takeover` / `handback` / `force-unlock`（这些接口仅接受 `human_token`，AI 调用会收到 `403`）。
   - 等待用户交还，或仅对同一模拟目标用上述两个参数查询接管快照。快照不能授权执行。

## 四、Sidecar 侧栏操控与本地自检排障

- **打开侧栏**：在 Antigravity 辅助侧栏（`Aux Pane`）打开 **UnioDeck** 面板，即可获得与独立桌面端一致的双屏画面、UTF-8 输入条、实时遥测、多源日志、60 秒取证与接管控制条。
- **守护进程未启动时的引导**：若 `uniodeckd` 尚未运行或二进制尚未编译，Sidecar 会渲染中文诊断引导页（绝不白屏），支持一键拉起 `uniodeckd` 或在终端执行 `cargo build --release -p uniodeck-daemon` 后点击「重新检测」。
- **目录与安全约束**：状态目录默认 `~/.local/state/uniodeck`（可用 `UNIODECK_STATE_DIR` 覆盖），大体积临时目录默认 `$UNIODECK_STATE_DIR/tmp`（可用 `UNIODECK_TMP_DIR` 覆盖），**严禁将上述路径设为 `/tmp` 或 `/dev/shm`**。
- **离线自检命令**：
  - MCP 包装自检：`integrations/antigravity-plugin/bin/run-mcp.sh --check-only`
  - Sidecar 自检：`node integrations/antigravity-plugin/sidecars/deck/launch.mjs --selftest`
  - 插件规范校验：`agy plugin validate integrations/antigravity-plugin --strict`
