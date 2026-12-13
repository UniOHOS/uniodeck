# Linux 单目标受管读宿主

仅供独立受控部署评审。用仓内已锁依赖单独链接，保留 daemon 默认运行目标。Linux 下从仓根执行 `python3 tools/managed-read/build.py "$NEW_PRIVATE_OUTPUT"`，输出目录应为全新私有目录。默认 roots.rs 未登记，uniodeck-managed-read 无参即拒。不要向默认构建提供真实数据。仅离线试验可在全新隔离输出加 --isolation，进入该输出运行 `./managed_read_process matrix`。isolated-read 使用公开可推导的测试材料，禁止部署。

## 启动方与信任边界

受控构建者须在独立评审后离线提供 roots.rs 的 Roots，固定宿主、监督、历史、专属目标四个不同的 Noise 公钥及唯一实体、资源、原表和历史目录的绝对路径。未提供任何生产根或签发流程。只允许由隔离启动方持有宿主私钥、可信时间、受控文件系统和进程生命周期。没有 CLI、环境、HTTP 或首次见到即信任的配置入口。

每进程一次操作。启动方独占两个匿名双工 Unix socketpair，子端 fd 0 接监督、fd 1 接独立保管方。fd 0 初始私密输入依次为 32 字节宿主私钥、16 字节非零事务 UUID、8 字节大端非零递增 revision。私钥须匹配构建时公钥。两路以现有 uniodeck_proto::noise_ik 发起握手，HandshakePayload 使用 revision 和 UUID 字符串，双方须核对固定对端。流帧长度 u16 大端，握手后每帧为 Noise 加密的 UTF-8 JSON Message。以 wire.rs 的字段定义为准，回复须回显 tx、每次随机 nonce、action。启动输入限 1 秒，每路握手 850 ms，RPC 420 ms，进程看门狗 15 秒。强退、超时或未收交付确认不能表示排空。

* 监督方 start(null) 与 proof(阶段名) 返回 Proof。逐次从可信会话和授权原证确认完整 executor、human、task、tx、revision、pause、entity、resource、target、scope、window 毫秒左闭右开、recovery、handback、table、stamp（dev、ino、ctime 秒和纳秒、长度）、sha 全文 SHA256 字节、history_generation。实时提供 now、authenticated、authorized、original_current、continuous、running。仅 status.preflight 或 status.dual，固定 telemetry。权限、锁、暂停代或取消改变即停止回复。监督须独立保持锁直到远端排空和归还，不能以进程退出代替。
* 独立保管方从私有授权源预先取得完整 Plan。admit、check、reserve、delivery 输入为 entity、revision、scope，返回 History。按物理实体跨进程串行受理，原子消费 UUID 与递增高水位，独立比对完整计划及最新代，回读 durable、high_water、pending 和现有 Anchor。先拒任何旧未决；reserve 必须先在不可随工作机回退的存储中可靠写入当前未决并回读，再返回当前事务的 16 个字节。后续只接受该未决。预检无 reserve。宿主无签发、归还或写锚接口。
* 监督方收到 open 才可限时打开唯一配对端，转发十六进制 Noise 握手串，后续 relay 仅中继内层密文。专属目标须校验宿主和事务、拒重放，bind 回显 [entity,resource,revision,pause,scope]，只接收顺序 power [0或1,随机简单格式UUID]，返回固定遥测文本及换行、nonce、:0 和换行。stop(null) 仅在已停且排空后返回 stopped-and-drained。与现有普通设备代理 Mux 不直接兼容，需另配对部署专用只读桥和独立停止管理。不可交付 shell、复用裸流或回落普通连接。
* 监督方核验 deliver 中的生产 Response 并回复布尔确认。退出 0 表示收到确认，1 表示拒绝或失败，124 表示看门狗退出。交付不清未决。独立核实该代全量请求、终态、远端停止、排空和归还后才可由外部有权方更新状态，重试必须重新授权。无依据维持隔离。
