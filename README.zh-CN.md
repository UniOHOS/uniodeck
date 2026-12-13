# UnioDeck 鸿蒙全态测试台

UnioDeck 是一套面向 HarmonyOS NEXT / OpenHarmony 系统移植、底层驱动排障与日常回归验收的全生命周期设备操控、实时投屏、多源日志观测、60 秒零转码取证与自动化测试平台。

*   英文说明：[README.md](./README.md)
*   冻结协议与控制面规范目录：[protocol/spec/](./protocol/spec/)

## 受管读候选版本的运行边界

本版本普通服务仅提供离线模拟。下文多端及实体能力是项目设计目标，不能据此执行现场操作。显式 `uniodeckd --offline-workbench` 启动空工作台，`--sim-device demo` 注册带电池模型的隔离设备。无参、单独指定端口、仅禁用发现或带登记路径都会拒绝启动。没有扫描、自动连接或自动部署。旧服务与本版本不可混用。

桌面和侧栏由启动方提供当前真实 `UNIODECK_CALLER_SESSION_ID`。浏览器用 `uniodeck --caller-session-id "$UNIODECK_CALLER_SESSION_ID" ui` 获取带片段的链接，按密钥保管。命令行 `devices status`、`recovery status` 和 `takeover status` 也要显式传入 `--caller-session-id`。列表失效或选择丢失时工作台清屏停连，核对服务与会话后显式重开。Python 使用 `UnioDeckClient.from_daemon_json(caller_session_id=os.environ["UNIODECK_CALLER_SESSION_ID"])`。缺参时不要自行生成身份。两种状态工具都只返回快照，见 [MCP 契约](protocol/spec/mcp-tools-v1.md)。

会话采用完整的 `命名空间:会话`，不能留空或用占位名。下次健康检查发现模拟服务档位失配时，页面清空并停连，核实后重新引导。已选设备且健康正常时不定时轮询，不能保证即时发现。快照缺少有效的外部租约状态同样需要重新引导。模拟套件用内联 YAML 或私有状态目录 `suites` 下的单文件名，如 `smoke.yaml`。默认工作台短暂等待后核对本轮电池模型的 `min_soc_pct`。捕获、亮度、温度和屏幕通断均无该模型的完整测量凭据，不能据此验收。旧报告不得补写新采样来源。

Linux 受信宿主可调用[单机预检与双采接口](protocol/spec/daemon-api-v1.md)。本仓不提供现场锁、权威历史、实体认证服务或自动配置。任何一项未落实都不得调用实体。旧物理注册、采集、接线和写入口不可用。模拟用 `register_simulated_device` 显式注册，自动电池模型用 `register_offline_model`。旧 `register_device` 仅接受带非空后缀的 SIM- 或 SIM_ 序列（忽略大小写）。其他离线视频源需明确注册模拟并调用 `defer_simulated_video`。Rust 构造 DTO 的调用方需补模拟、执行证据等字段，穷举匹配补 `Inconclusive` 和 `ContextOnly`。弃用接口可能返回拒绝错误，旧发现或执行模块不再提供实体入口。

## 六层架构与交付形态

系统由单一本机控制面守护进程（`uniodeckd`，仅监听 `127.0.0.1` 并启用 256-bit 随机令牌）统一接管设备在 Fastboot、Stage-1 早期串口、Recovery 与 HarmonyOS 运行态（USB / 加密 Wi-Fi）之间的全量通道，对外提供三栖一致形态：

1. **独立原生桌面应用（Tauri v2）**：零 Antigravity 依赖，内置多态 `<VideoSurface>` 兼容 Arch Linux `webkit2gtk-4.1` 与 WebCodecs。
2. **Antigravity 侧栏工作台与低 Token MCP 插件**：通过 Sidecar 直接渲染完整共享 Web UI，极简 MCP Server 暴露 12 个粗粒度语义工具（全部工具全名 `<= 32` 字符，非 eager 加载，大图与日志落盘返回路径）。
3. **无头 CLI 与 Python/YAML 自动化回归 SDK**：支持全态安全刷机校验、操作录播导出、低误报异常检测、SQLite WAL 跨版本基线对比以及可插拔 HIL 硬件在环接口。

## 插件化设备适配边界

平台核心层（协议、设备端 C11 代理、宿主机控制面、三端共享前端与 Python/YAML SDK）保持零特定机型硬编码，所有机型专有适配规则均通过 `uniodeck-adapters` Trait 以独立可选适配器形式接入。
