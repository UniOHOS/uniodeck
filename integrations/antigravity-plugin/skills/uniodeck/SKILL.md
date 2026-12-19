---
name: uniodeck
description: >-
  使用 UnioDeck 13 个低 Token MCP 工具（mcp_uniodeck_ctl_*）配合 uniodeck-desktop / uniodeck ui 执行
  HarmonyOS NEXT / OpenHarmony 设备状态观测、UI 操控、多源日志检索、60 秒脱敏取证、
  自动化回归与跨版本基线对比，并严格遵守只读 ExternalLeaseProvider、协同锁核验与原子 LeaseGate 规程。
---

# UnioDeck 双模实机观测、低 Token MCP 与人机协同规程

本技能定义 Antigravity 代理在使用 **UnioDeck** 工作区插件时的标准操作规程。系统采用单本机控制面守护进程（`uniodeckd`，仅监听 `127.0.0.1` 回环）与双运行档案架构，图形工作台由独立原生桌面端 `uniodeck-desktop` 与浏览器入口 `uniodeck ui` 提供：

- **`offline-simulation-v2`（离线模拟档位）**：`--offline-workbench` / `--sim-device` 启动；100% 离线内存模拟，`live_read=false`，严禁 `"*"` 设备枚举、禁用自动物理发现、要求显式 `caller_session_id`。
- **`live-dev-v2`（实机开发档位）**：`uniodeckd --live-dev` 或持锁 AI 通过 MCP 按需自启（带空闲自动退出）；按实机连接态返回 `live_read=true`，支持持锁会话通过 `device_status(device_id="*")` 枚举已连接设备。
- **人机双通道严格隔离**：独立桌面端（`uniodeck-desktop`）与浏览器（`uniodeck ui`）仅使用 `human_token`，绝不泄露 `agent_token`；AI 代理经 13 工具非 eager MCP（`mcp_uniodeck_ctl_*`，全名 `23..34` 字符 `<= 64` 字符上限）使用 `agent_token` 接入并受 `LeaseGate` 与外部只读锁双重门禁约束。

## 一、13 个 MCP 工具速查表与低 Token 用法

调用规则：
1. **双模差异严格对齐**：
   - `offline-simulation-v2` 下必须预先明确唯一模拟目标与完整 `caller_session_id`，严禁传 `"*"` 枚举或把离线快照当实机采样。
   - `live-dev-v2` 下允许持锁会话传 `device_id="*"` 调用 `device_status` 枚举实机；守护进程未启动时，`uniodeck-mcp` 仅在只读核验外部台账为 `HeldBySelf` 且外部建议锁（`/proc/locks`）探查无异常（启用 `UNIODECK_STRICT_EXTERNAL_FLOCK` 且配置锁路径时还要求外部 `flock` 处于持有态）时按需拉起 `--live-dev`，`IDLE` / `HeldByOther` / 损坏态 / 外部建议锁冲突或探查失败一律 Fail-Closed 拒绝自启。
2. **禁止大图与长日志回灌上下文**：全部 MCP 工具严禁返回 Base64 图像或未截断原始日志；完整截图、控件树 JSON 与日志均落盘到 `$UNIODECK_STATE_DIR/spills/` 或取证目录，按需只读目标切片。
3. **写操作与状态查询必带 `caller_session_id`**：必须传入当前会话真实 `caller_session_id`（严禁占位或编造身份），供守护进程核对 `LeaseGate` 与只读外部台账。

| # | 工具全名 | 字符数 | LeaseGate / 门禁策略 | 关键入参 | 低 Token 返回摘要与用法要点 |
| :-: | :--- | :-: | :--- | :--- | :--- |
| 1 | `mcp_uniodeck_ctl_device_status` | 30 | `offline` 禁 `*` / `live-dev` 允许 `*` | `device_id`, `caller_session_id` | 恰好两项必填；离线档返回 `live_read=false`，实机档返回实时 `live_read` 与设备列表。 |
| 2 | `mcp_uniodeck_ctl_screen_capture` | 31 | 只读 | `device_id`, `display_id? (0\|1)`, `include_ui_tree?` | 返回 `image_path`、`ui_tree_path?`、与 PNG IHDR 实寸一致的 `width`/`height`、`privacy_blanked` 与 `visual_anomaly?`。 |
| 3 | `mcp_uniodeck_ctl_ui_tree` | 24 | 只读 | `device_id`, `query?`, `max_nodes?` | **优先传 `query` 与较小 `max_nodes`** 获取精简匹配节点列表，仅在定位失败时再读 `full_json_path`。 |
| 4 | `mcp_uniodeck_ctl_ui_act` | 23 | `HUMAN_OWNED` 阻断（`423`） / 外部锁或他人持锁阻断（`403`） | `device_id`, `caller_session_id`, `action`, 坐标/按键/文本/选择器 | 支持 `tap`、`double_tap`、`long_press`、`swipe`、`key`、`utf8_text`、`clipboard_get`、`clipboard_set`、`wait_element`；执行前先核 `capabilities`。 |
| 5 | `mcp_uniodeck_ctl_shell_exec` | 27 | `HUMAN_OWNED` 阻断（`423`） / 外部锁阻断（`403`） | `device_id`, `caller_session_id`, `command`, `timeout_ms?` | 内部带随机哨兵准确解析真实退出码，返回 `exit_code`、`stdout_summary`、`stderr_summary` 与 `full_output_path`。 |
| 6 | `mcp_uniodeck_ctl_logs_query` | 27 | 只读 | `device_id`, `sources?`, `since_ms?`, `until_ms?`, `min_level?`, `keyword?`, `limit?` | **务必用 `sources`、`min_level`、`keyword`、`limit` 精确收敛**，仅回传 `sample_lines` 与 `spill_path`，并与 `capabilities.kmsg_pstore` 保持诚实一致。 |
| 7 | `mcp_uniodeck_ctl_forensic_bundle` | 32 | 只读转储 | `device_id`, `window_sec?`, `reason?` | 打包最近 60 秒分段 MP4 环、多源日志、基线增量崩溃（`+delta`）与脱敏目录；支持 `ring_empty_reason` 说明息屏零帧原因；外发仅引用 `shareable_dir`。 |
| 8 | `mcp_uniodeck_ctl_lifecycle_op` | 29 | 原子安全点事务 + 外部锁阻断 | `device_id`, `caller_session_id`, `op`, `params` | 支持 `flash_validate`、`flash_exec`、`reboot`、`wait_substate`、`stage1_read`、`stage1_exec`、`ms_bind`、`power_guard`；未经人类明确授权严禁物理刷写。 |
| 9 | `mcp_uniodeck_ctl_regression_run` | 31 | 绑定 `LeaseGate` 与外部锁 | `device_id`, `caller_session_id`, `suite_yaml` 或 `suite_path`, `build_tag` | 执行 YAML 回归套件并将指标写入 SQLite WAL 基线库，基于建连基线统计 `+delta` 崩溃与 AVC 计数；实测勿传 `cold_boot_ms`/`crash_delta`/`avc_delta` 等合成覆盖值，缺证时不得误报通过。 |
| 10 | `mcp_uniodeck_ctl_baseline_diff` | 30 | 只读 | `device_id`, `baseline_build`, `candidate_build` | 输出跨版本逐项差分与 `PASS` / `WARN` / `REGRESSION` / `INCONCLUSIVE`（缺证不可放行）裁决。 |
| 11 | `mcp_uniodeck_ctl_takeover_status` | 32 | 只读接管快照 | `device_id`, `caller_session_id` | 恰好两项必填，返回 `gate_state`、`external_lease`、`external_flock` 及与当前档案一致的 `live_read`。 |
| 12 | `mcp_uniodeck_ctl_hil_control` | 28 | 写操作受租约校验 | `op`, `device_id?`, `caller_session_id?`, `params?` | 支持 `status`（只读）与 `set_usb_route` / `set_pd_profile` / `vbus_power_cycle` / `inject_fault` / `emergency_cutoff` / `reset_cutoff`。 |
| 13 | `mcp_uniodeck_ctl_physical_snapshot` | 34 | 只读（受隐私遮蔽拒采门禁保护） | `device_id`, `camera_id?`, `compare_virtual?`, `display_id? (0\|1)` | 调用宿主机外置光学摄像头抓拍并透视拉正，返回 `raw_image_path`、`rectified_image_path`、`metrics` 与 `verdict`（绝不返回 Base64，隐私态自动拒采）。 |

## 二、标准低 Token 工作流建议

1. **故障排查流程**：
   - 先用当前真实 `caller_session_id` 调用 `device_status`（`live-dev-v2` 持锁可先传 `"*"` 枚举；`offline-simulation-v2` 必须指定确切目标）。
   - 优先用 `logs_query`（带 `sources` + `min_level="WARN"` 或 `keyword`）定位首条异常；需要视觉确认时调用 `screen_capture` 按路径只读。
   - 遇到偶发卡顿、黑屏或闪退，立即调用 `forensic_bundle(window_sec=60, reason=...)` 并查看 `summary_path` 与 `redaction_timeline.json`；**外发只允许引用 `shareable_dir`**，严禁外发 `raw_private_dir`。
2. **能力诚实边界与隐私红线**：
   - 严格尊重 `CapabilityManifest` 与取证透传字段：例如 `atomic_privacy_blank`、`kmsg_pstore` 均为实测或能力实值；若处于持续息屏导致 0 秒环录，参考 `ring_empty_reason` 提示，不误判为损坏。
   - 若 `screen_capture` 或 `ui_tree` 返回 `privacy_blanked: true`，严禁循环重试窥探敏感内容，应通知用户在 `uniodeck-desktop` 或 `uniodeck ui` 页面接管解锁。
3. **版本回归验收流程**：
   - 使用 `regression_run` 在候选版本跑通回归套件，再用 `baseline_diff` 对照基线版本，以 `PASS` / `WARN` / `REGRESSION` / `INCONCLUSIVE` 与真实 `+delta` 指标作客观判据。

## 三、只读 `ExternalLeaseProvider`、协同锁探查与原子 `LeaseGate`

1. **外部台账与 `/proc/locks` 永久只读**：
   - `uniodeckd` 与 `uniodeck-mcp` 仅以 `O_RDONLY | O_NOFOLLOW` 方式核验 `SESSION-REGISTRY.md` 与 `/proc/locks` 协同 `flock`，**绝不抢锁、修改或删除任何锁文件**。
   - 若台账为 `IDLE` 但外部 `flock` 建议锁已被外部进程持有（或锁探查失败），返回 `403 ERR_EXTERNAL_FLOCK_CONFLICT`；若台账由他人持锁，返回 `403 ERR_LEASE_HELD_BY_OTHER`。AI 必须立即停止全部写操作并汇报当前持锁者。
2. **`LeaseGate` 四态协同与人类旁观保护**：
   - `STANDALONE_IDLE` / `AI_ACTIVE` / `DRAINING_ATOMIC` / `HUMAN_OWNED` 四态确保人类接管优先：AI 写请求在 `DRAINING_ATOMIC` / `HUMAN_OWNED` 下立即收到 `423`；桌面端与浏览器在外部 `held_by_other` 且未 `HUMAN_OWNED` 时默认保持只读旁观，用户点击「人工接管」后方解锁键鼠输入。
3. **遇到 `423` / `403` 时的强制动作**：
   - 严禁高频重试抢占设备，严禁尝试以 `agent_token` 调用 `takeover` / `handback` / `force-unlock`。等待用户交还或仅查询 `takeover_status`。

## 四、图形工作台（`uniodeck-desktop` / `uniodeck ui`）与本地自检

- **桌面端与浏览器入口**：运行独立原生 `uniodeck-desktop`（默认 `--live-dev` 实机开发档，传 `--offline` 回退离线模拟），或通过 `uniodeck --caller-session-id "$UNIODECK_CALLER_SESSION_ID" ui` 生成浏览器引导 URL。
- **目录与安全约束**：状态目录默认 `~/.local/state/uniodeck`（`UNIODECK_STATE_DIR` 覆盖），大体积缓存默认 `$UNIODECK_STATE_DIR/tmp`（`UNIODECK_TMP_DIR` 覆盖），**严禁指向 `/tmp` 或 `/dev/shm`**。
- **离线自检命令**：
  - MCP 包装自检：`integrations/antigravity-plugin/bin/run-mcp.sh --check-only`
  - 插件规范校验：`agy plugin validate integrations/antigravity-plugin --strict`
