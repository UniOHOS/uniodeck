# UnioDeck Antigravity 工作区插件

本目录为 **UnioDeck** 的 Antigravity 自包含工作区插件（`name: "uniodeck"`），提供 **13 工具懒加载 MCP 服务（`ctl`）** 与 **操作规程技能（`skills/uniodeck`）**，无需改动全局 `~/.gemini/config/plugins/` 目录即可在工作区按需挂载。

人类图形工作台（双屏实时投屏、UTF-8 输入、遥测与人工接管）由独立的原生桌面应用 `uniodeck-desktop` 与浏览器入口 `uniodeck ui` 提供，插件侧不再内置 Sidecar。

## 目录结构

```text
integrations/antigravity-plugin/
├── plugin.json                # 插件清单（严格符合 agy plugin validate --strict）
├── mcp_config.json            # MCP 服务注册（服务键 ctl，默认懒加载）
├── assets/
│   └── logo.svg               # 矢量插件图标（1024x1024 品牌母版）
├── bin/
│   └── run-mcp.sh             # uniodeck-mcp 启动包装脚本（支持 --check-only 与通用台账探测）
├── skills/
│   └── uniodeck/
│       └── SKILL.md           # 13 工具低 Token 用法、双模运行档案与 LeaseGate 协作规程
└── README.md
```

## 核心能力与安全隔离

1. **低 Token MCP 服务（`mcp_uniodeck_ctl_*`）**：
   - 插件名 `uniodeck`（8 字符）+ 服务键 `ctl`（3 字符）形成 17 字符前缀 `mcp_uniodeck_ctl_`，13 个工具（含 `physical_snapshot`）全名均为 `23..34` 字符（严格满足宿主 `<= 64` 字符红线）。
   - 默认懒加载（未声明 `"eager": true`），不向模型上下文回传 Base64 图像或未截断原始日志。
2. **双模运行与持锁按需自启（`offline-simulation-v2` vs `live-dev-v2`）**：
   - `offline-simulation-v2`（离线模拟档位）：保持纯内存模拟、`live_read=false`、禁止 `"*"` 设备枚举、要求显式 `caller_session_id`。
   - `live-dev-v2`（`--live-dev` 实机开发档位）：允许持锁会话按需自启带空闲退出（`--idle-exit-secs`）的 `uniodeckd`、返回 `live_read=true`、支持 `device_status(device_id="*")` 枚举。
   - 当守护进程未运行时，`uniodeck-mcp` 先以只读方式（`O_RDONLY | O_NOFOLLOW`）核验 `UNIODECK_REGISTRY_PATH` 与 `UNIODECK_DEVICE_LOCK_PATH`（`/proc/locks`），仅当台账明确为 `HeldBySelf` 且无外部协同锁冲突时才拉起 `--live-dev`；`IDLE`、`HeldByOther`、协同锁冲突或损坏态均 Fail-Closed 拒绝自启。
3. **路径与权限安全**：
   - 严禁将 `UNIODECK_STATE_DIR` 或 `UNIODECK_TMP_DIR` 指向 `/tmp` 或 `/dev/shm`。
   - 外部设备锁台账（`SESSION-REGISTRY.md`）与协同锁文件均由 UnioDeck 仅做只读监听与核验，绝不抢锁、修改或删除锁文件。

## 二进制探测优先级

- **`uniodeck-mcp`（`bin/run-mcp.sh`）**：
  1. `$UNIODECK_MCP_BIN`（可选显式覆盖）
  2. `<repo>/target/release/uniodeck-mcp`
  3. `<repo>/target/debug/uniodeck-mcp`
  4. `$HOME/.local/bin/uniodeck-mcp`
  5. `$HOME/.cargo/bin/uniodeck-mcp`
  6. `PATH`（兜底 `${PLUGIN_ROOT}/bin/uniodeck-mcp`）
- **`uniodeckd`（由 `uniodeck-desktop` 或 `uniodeck-mcp` 持锁按需启动）**：
  1. `$UNIODECK_DAEMON_BIN`（可选显式覆盖）
  2. 同级目录与 `<repo>/target/{release,debug}/uniodeckd`
  3. `$HOME/.local/bin/uniodeckd` 与 `$HOME/.cargo/bin/uniodeckd`
  4. `PATH`

## 环境变量

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `UNIODECK_STATE_DIR` | `$HOME/.local/state/uniodeck` | 运行态目录（存放 `0600` 权限的 `daemon.json`），严禁位于 `/tmp` 或 `/dev/shm` |
| `UNIODECK_TMP_DIR` | `$UNIODECK_STATE_DIR/tmp` | 大体积缓存与临时目录，严禁位于 `/tmp` 或 `/dev/shm` |
| `UNIODECK_REPO_ROOT` | 自动向上推导 | 覆盖 UnioDeck 仓库根目录 |
| `UNIODECK_REGISTRY_PATH` | 自动探测工作区台账 | 覆盖外部会话台账路径（`research/SESSION-REGISTRY.md` 或 `.agents/SESSION-REGISTRY.md`） |
| `UNIODECK_DEVICE_LOCK_PATH` | 按工作区自动推导 | 覆盖只读 `/proc/locks` 协同锁探查目标路径 |
| `UNIODECK_STRICT_EXTERNAL_FLOCK` | 未设置（关闭） | 设为 `1` / `true` / `TRUE` / `yes`（大小写敏感）且已配置 `UNIODECK_DEVICE_LOCK_PATH` 时，`uniodeck-mcp` 按需自启预检在台账为 `HeldBySelf` 下也强制要求外部 `flock` 建议锁处于持有态（仅作用于 MCP 自启预检，不影响 `uniodeckd` 运行期） |
| `UNIODECK_MCP_IDLE_EXIT_SECS` | `300` | `uniodeck-mcp` 按需自启 `--live-dev` 守护进程的空闲自动退出秒数 |
| `UNIODECK_MCP_BIN` | 自动探测 | 显式指定 `uniodeck-mcp` 可执行文件路径 |
| `UNIODECK_DAEMON_BIN` | 自动探测 | 显式指定 `uniodeckd` 可执行文件路径 |

## 工作区挂载方式

在目标工作区创建 `.agents/plugins.json` 引用本插件目录（无需复制到全局 `~/.gemini/config/plugins/`）：

```json
{
  "plugins": [
    {
      "path": "./integrations/antigravity-plugin"
    }
  ]
}
```

## 自检与验收命令

```bash
# 1. Antigravity 插件严格校验（须 0 错误、0 警告）
agy plugin validate integrations/antigravity-plugin --strict

# 2. MCP 启动包装语法与探测自检
bash -n integrations/antigravity-plugin/bin/run-mcp.sh
integrations/antigravity-plugin/bin/run-mcp.sh --check-only

# 3. 仓库卫生门禁（零机型泄露、零 U+00B7、零明文凭据、零未登记二进制）
python3 tools/oss-export/check_hygiene.py
```
