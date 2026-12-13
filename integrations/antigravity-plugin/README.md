# UnioDeck Antigravity 工作区插件

本目录为 **UnioDeck** 的 Antigravity 自包含工作区插件（`name: "uniodeck"`），将 **实时侧栏工作台（Sidecar）**、**12 工具极简懒加载 MCP 服务（`ctl`）** 与 **操作规程技能（`skills/uniodeck`）** 打包为单一插件单元，无需改动全局 `~/.gemini/config/plugins/` 目录即可在工作区按需挂载。

## 目录结构

```text
integrations/antigravity-plugin/
├── plugin.json                # 插件清单（严格符合 agy plugin validate --strict）
├── mcp_config.json            # MCP 服务注册（服务键 ctl，默认懒加载）
├── assets/
│   └── logo.svg               # 矢量插件图标（128x128）
├── bin/
│   └── run-mcp.sh             # uniodeck-mcp 启动包装脚本（支持 --check-only）
├── sidecars/
│   └── deck/
│       ├── sidecar.json       # Antigravity 辅助侧栏声明（AUX_PANE）
│       └── launch.mjs         # 零第三方依赖 Node ESM 静态托管 + HTTP/WS 反向代理 + --selftest
├── skills/
│   └── uniodeck/
│       └── SKILL.md           # 12 工具低 Token 用法、Sidecar 与 LeaseGate 协作规程
└── README.md
```

## 核心能力与安全隔离

1. **极简低 Token MCP（`mcp_uniodeck_ctl_*`）**：
   - 插件名 `uniodeck`（8 字符）+ 服务键 `ctl`（3 字符）形成 17 字符前缀 `mcp_uniodeck_ctl_`，12 个粗粒度工具全名均为 `23..32` 字符（严格满足宿主 `<= 64` 字符红线）。
   - 默认懒加载（未声明 `"eager": true`），不向模型上下文回传 Base64 图像或未截断原始日志。
2. **共享前端 Sidecar 侧栏（`sidecars/deck/launch.mjs`）**：
   - 纯 Node ESM 实现，零外部 npm 依赖，监听 `127.0.0.1:${ANTIGRAVITY_SIDECAR_WEB_PORT}`。
   - 托管已构建的 `ui-web/dist/` 静态前端，并将 `/api/v1/*`（HTTP）与 `/ws/v1/*`（WebSocket Upgrade）反向代理至正在运行的 `uniodeckd`。
   - 自动读取并严格校验 `$UNIODECK_STATE_DIR/daemon.json`（仅允许回环地址与 64 位十六进制双令牌），仅向前端注入 `human_token` 引导配置，**绝不向前端或 `/health` 泄露 `agent_token`**。
   - 当 `uniodeckd` 未启动、找不到可执行文件或 `ui-web/dist` 尚未构建时，展示带诊断信息与一键启动/重试按钮的中文引导页，绝不白屏。
3. **路径与权限安全**：
   - 严禁将 `UNIODECK_STATE_DIR` 或 `UNIODECK_TMP_DIR` 指向 `/tmp` 或 `/dev/shm`。
   - 外部设备锁台账（如 `SESSION-REGISTRY.md`）由 `uniodeckd` 保持 `O_RDONLY` 只读监听，通过内部原子 `LeaseGate` 协调人工接管与 AI 自动化。

## 二进制探测优先级

- **`uniodeck-mcp`（`bin/run-mcp.sh`）**：
  1. `$UNIODECK_MCP_BIN`（可选显式覆盖）
  2. `<repo>/target/release/uniodeck-mcp`
  3. `<repo>/target/debug/uniodeck-mcp`
  4. `$HOME/.local/bin/uniodeck-mcp`
  5. `$HOME/.cargo/bin/uniodeck-mcp`
  6. `PATH`（兜底 `${PLUGIN_ROOT}/bin/uniodeck-mcp`）
- **`uniodeckd`（`sidecars/deck/launch.mjs`）**：
  1. `$UNIODECK_DAEMON_BIN`（可选显式覆盖）
  2. `<repo>/target/release/uniodeckd`
  3. `<repo>/target/debug/uniodeckd`
  4. `${PLUGIN_ROOT}/bin/uniodeckd`
  5. `$HOME/.local/bin/uniodeckd`
  6. `$HOME/.cargo/bin/uniodeckd`
  7. `PATH` 与标准系统路径（`/usr/local/bin`、`/usr/bin`）

## 环境变量

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `UNIODECK_STATE_DIR` | `$HOME/.local/state/uniodeck` | 运行态目录（存放 `0600` 权限的 `daemon.json`），严禁位于 `/tmp` 或 `/dev/shm` |
| `UNIODECK_TMP_DIR` | `$UNIODECK_STATE_DIR/tmp` | 大体积缓存与临时目录，严禁位于 `/tmp` 或 `/dev/shm` |
| `UNIODECK_REPO_ROOT` | 自动向上推导 | 覆盖 UnioDeck 仓库根目录 |
| `UNIODECK_UI_DIST_DIR` | `${PLUGIN_ROOT}/ui-dist` 或 `<repo>/ui-web/dist` | 覆盖前端静态资源目录 |
| `UNIODECK_DAEMON_BIN` | 自动探测 | 显式指定 `uniodeckd` 可执行文件路径 |
| `UNIODECK_MCP_BIN` | 自动探测 | 显式指定 `uniodeck-mcp` 可执行文件路径 |
| `ANTIGRAVITY_SIDECAR_WEB_PORT` | 由 Antigravity 注入（独立运行默认 `0` 随机端口） | Sidecar 本地回环 HTTP/WS 监听端口 |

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
# 1. Antigravity 插件严格校验（必须 0 errors, 0 warnings）
agy plugin validate integrations/antigravity-plugin --strict

# 2. Sidecar 全链路无头自检（/health、引导页、静态页、bootstrap 隔离、HTTP/WS 反代与路径穿越拦截）
node integrations/antigravity-plugin/sidecars/deck/launch.mjs --selftest

# 3. MCP 启动包装语法与探测自检
bash -n integrations/antigravity-plugin/bin/run-mcp.sh
integrations/antigravity-plugin/bin/run-mcp.sh --check-only

# 4. 仓库卫生门禁（零机型泄露、零 U+00B7、零明文凭据、零未登记二进制）
python3 tools/oss-export/check_hygiene.py
```
