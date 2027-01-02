# Changelog / 更新日志

All notable changes to **Wirefin** are documented in this file.  
本文件记录 **Wirefin** 每个正式版本的主要功能新增、问题修复与体验改进。

---

## [v0.1.16] - 2027-01-02

### Features / 新增功能
- **无头因果调用链自动重建与容器级 APM 拓扑（Headerless Causal Tracing & Container-Aware APM Topology）**：
  - 新增不依赖 OpenTelemetry / SkyWalking `sw8` 请求头的因果调用链引擎（`wirefin-analyzer/src/causal_trace.rs`）：综合语义业务键（UUID、`order_id`、`request_id`、SQL/Redis 键、Kafka Topic）、校准时间窗与主机/PID 亲和度，自动重建跨流、跨节点多跳调用链，并同步支持桌面端、MCP 与 `wirefin trace --format inferred` CLI。
  - 新增 Docker 容器名与宿主机发布端口识别（`wirefin-probe` 原生解析 Docker `config.v2.json` + 普通 SSH 轻量 `docker inspect` 回退），在拓扑图与调用链中直接展示真实容器名与 `容器名:端口`，并实现 Docker / K8s DNAT·SNAT 跨跳自动缝合。
  - 重构拓扑与调用链交互：拓扑升级为 **L1 物理机聚合 → 双击下钻 L2 服务调用拓扑 → 侧抽屉关联调用链 L3** 三层下钻，卡片精简为清晰 RED 指标；调用链界面同步做减法，去除干扰百分比、自动精简超长 `?accessToken=` 参数并修复聚合总耗时与角标显示。
- **蜂群探针 Linux 4.14+ 免 BTF 分级自适应 eBPF 架构（Tiered Linux 4.14+ eBPF Socket Context）**：
  - 将 `wirefin-probe` 常规进程/Socket 上下文 eBPF 门槛从 **Linux ≥ 5.8 + BTF** 降至 **Linux ≥ 4.14（免 BTF）**，全面覆盖 Ubuntu 18.04/20.04（`4.15`/`5.4`）、CentOS/RHEL 8（`4.18`）、Debian 10（`4.19`）、openEuler/麒麟 V10（`4.19`）与 Amazon Linux 2（`4.14`），同时保留 **≥ 5.8 + CO-RE/BTF** 作为高级增强层。
  - 单源双编 `wirefin_sock.bpf.c`（现代 `BPF_MAP_TYPE_RINGBUF` + 通用 `BPF_MAP_TYPE_PERF_EVENT_ARRAY`），运行时按 `ebpf-ringbuf-btf` → `ebpf-ringbuf` → `ebpf-perf` → `procfs` 自动协商；兼容 Linux 4.x `LINUX_VERSION_CODE`（Ubuntu `/proc/version_signature`、Debian `/proc/version`）、4.14 `map_name`/`prog_name` 重试以及 PMU（≥ 4.17）与 tracefs `kprobe_events`（4.14–4.16）自动回退；新增 `wirefin-probe --check` 环境与内嵌字节码自检命令。

### Improvements & Fixes / 体验优化与问题修复
- **修复 HTTP/1.1 `snaplen` 截断导致 Keep-Alive 跨包串读与虚假秒级耗时**：
  - 在 `ReassembledStream` 记录 TCP 序列缺口字节偏移 `gap_offsets`，当 `chunked` 或 `Content-Length` 报文因 `snaplen` 被截断时，自动在下一条 Keep-Alive HTTP 请求/响应头边界停止，彻底解决后续响应变为孤立事务及前序 Span 混入后续时间戳出现假 `5s`/`12s` 耗时的问题；同步加固未响应请求时间窗计算。
- **修复跨容器共享宿主机 NAT IP 误串联与 Linux `-i any` 重复帧误报重传**：
  - 在 `causal_trace.rs` 引入 `shares_window_identity` 容器网桥身份护栏与 1-to-1 DNAT 定向别名扩展，避免同宿主机不同容器因共享 Docker SNAT IP 而在时间窗上互相误串联（同时保留同容器真实 DNAT 串链）；修复同机时间窗倒挂、连接池虚假 NAT 合并及 Kafka 消费端 DAG 方向。
  - 在分析引擎新增同节点跨 `veth`/网桥与 GSO/GRO 重复帧去重（`dedup_intra_node_captures`），大幅降低 Linux `-i any` 多机抓包中的虚假重传告警；更新通知弹窗中的版本发布时间改为按本机系统时区展示。

### Security & CI / 供应链安全与发布加固
- **工作流 SHA 固定、锁文件审计与发布产物来源证明（感谢 `@FWangZil` 的 PR #4）**：
  - 将 CI、Release 与自动重跑工作流中的全部 GitHub Actions 固定至已签名的 40 位 Commit SHA，收紧 `release.yml` 最小权限并在全链路构建/测试/探针打包启用 `--locked`。
  - CI 新增 RustSec 依赖漏洞审计（`scripts/audit-dependencies.sh`）并更新 `zbus`/`zvariant` 锁文件；为 Release 产物签发 SLSA 构建来源证明（`actions/attest-build-provenance`）并在 `SECURITY.md` 提供 `gh attestation verify` 校验命令；新增可选本地隐私检查钩子 `scripts/check-privacy.py`。

---

## [v0.1.15] - 2026-12-31

### Improvements & Fixes / 体验优化与问题修复
- **智能默认网卡与全平台网卡排序（Default-Route Physical & Real-IP First Interface Ranking）**：
  - 在 `wirefin-capture` 新增跨平台路由探测（无发包内核 UDP 路由查表 + Linux `/proc/net/route` + macOS `route -n get default` 兜底），彻底移除默认网卡对 `en0` 的硬编码。
  - 统一全平台网卡列表与首页默认抓包网卡排序规则：**默认路由物理网卡（有真实 IP） → 其他在线有真实 IP 物理网卡 → 在线有真实 IP 的 VPN/隧道/虚拟网卡 → 在线有 IP 回环网卡（`lo0`/`lo`） → 其余有 IP 网卡 → 无真实 IP 在线网卡（如仅含 `fe80::` 的系统 `utun`/`awdl`/`llw`） → 离线无 IP 网卡**；首页「快速选择网卡」同步优先展示有真实 IP 的活跃网卡。
- **底部状态栏直观停止/恢复抓包按钮 & 捕获菜单精简为 3 项（Status-Bar Stop/Resume Controls & 3-Item Capture Menu）**：
  - 实时抓包进行中，将底部状态栏原本与采集状态重复的文案位替换为紧凑醒目的可点按钮 **`■ 停止抓包`**（悬停提示 `⌘R` / `Ctrl+R`）；停抓后自动切换为 **`▶ 恢复抓包`**（单机本地、单 SSH、多通道/蜂群均统一支持）；打开离线 `.pcapng` 或回到欢迎页时自动恢复显示来源名称，零多余按钮。
  - 彻底合并打开同一多通道配置弹窗的重复入口，将顶层 **捕获（Capture）** 菜单收敛为清晰无重复的 3 项：**`新建抓包…`（`⌘N`）**、**`恢复抓包` / `停止抓包`（`⌘R`）**、**`清空当前捕获`（`⌘⇧W`）**，并同步更新快捷键一览与中英词典。
- **修复蜂群模式已升级节点仍可点击升级（Hide Swarm Upgrade When Up-to-Date）**：
  - 新增语义化版本比较（`is_remote_probe_outdated`），仅当远端探针版本严格低于内置版本时才显示单机 **`升级`** 按钮与右上角 **`批量升级`**，避免对已是最新版本的节点重复升级；同时修复安装完成后保留节点架构信息。
- **CI / Release 偶发环境故障智能自动重跑（Smart Infra Auto-Rerun Workflow）**：
  - 新增 `.github/workflows/auto-rerun.yml`，监听 `CI` 与 `Release` 失败事件，自动区分 Runner 分配超时/掉线/网络准备步骤失败与真实代码报错，仅针对偶发基础设施故障错峰自动重跑失败 Job（最多 2 次）。

---

## [v0.1.14] - 2026-12-30

### Performance / 性能优化
- **蜂群探针（`wirefin-probe`）服务端 CPU 降至个位数（Zero-Accuracy-Loss Probe CPU Optimization）**：
  - **消除冻结窗口重复全量拆包**：将流状态拆分为 `window_dirty`（仅窗口新增报文时执行 L7 拆包并缓存 `cached_delta`）与 `meta_dirty`（窗口满 48 包冻结后按 O(1) 增量更新包数、字节数、结束时间与 `has_raw`），并在 `Full` / `EventsOnly` 模式下冻结分析完成后即刻释放重复窗口引用以降低常驻内存；对加密流（TLS / HTTPS / SSH）跳过无效明文 L7 探测。
  - **精度不降反升**：在窗口冻结后新增 O(1) 轻量级双向 TCP 序列号水位与 `RST` 追踪，高并发长连接后期发生的 TCP 重传与 `TCP RST` 异常同样可精准捕获并上报。
  - **零堆分配 L2–L4 快速五元组解析（`extract_flow_tuple`）**：在 `wirefin-protocol` 新增零分配快速包头解析器，完整覆盖 Ethernet / 802.1Q·802.1ad VLAN / Linux SLL·SLL2 / Loopback / RawIp、IPv4 / IPv6（含扩展头）、ARP / LLDP / IS-IS / STP、TCP / UDP / ICMP / ICMPv6，替代热路径中构造完整 UI 字段树的 `dissect_lower_layers`。
  - **环形缓冲去 HashMap 化 & I/O 减负**：将原始 `RawPacket` 直接内嵌至连续单调 `VecDeque<RingSlot>`（按 `seq - base_seq` O(1) 下标直取），移除二级 `HashMap<u64, RawPacket>` 与每包重复哈希；FIFO 读缓冲扩容至 `64 KB`、取消热路径每包克隆 `capture_node` 字符串、批量排空上限提至 `1024` 并预分配 `gzip` 缓冲。
  - **实测基准**：2,000 pkt/s、55 条活跃流（含高频 Redis `EVALSHA` 洪峰）下，稳态单核 CPU 开销降至低个位数。

### Improvements & Fixes / 体验优化与问题修复
- **重构「捕获」菜单（`新建抓包…` + `恢复 / 停止抓包`）**：
  - 将原先的「开始实时抓包…」与单独「恢复上次通道抓包」收敛为 **`新建抓包…`**（`⌘N` / `Ctrl+N`，始终可用，打开多通道抓包配置弹窗）与 **`恢复抓包` / `停止抓包`**（`⌘R` / `Ctrl+R`，运行态点击停止、停止态按原本地/SSH/蜂群多通道一键恢复，首次启动尚无抓包记录时自动置灰）；同步保持底部状态栏精简无多余按钮，并更新快捷键一览与中英词典。
- **修复蜂群抓包真实报文计数**：
  - 统一汇总原始包与 Probe 节点上报的真实 `raw_packets_in`（并在收到增量 `Batch` 时即时推进），彻底修复蜂群抓包中左下角卡 `0 pkts`、底栏滞留 `(等待报文…)`、右下角误显示 `flows == pkts` 以及停止后提示 `0 个报文` 的问题；切换文件或重新开抓时同步清理旧探针会话状态。
- **蜂群模式可观测性与容错加固**：
  - **断流禁点提示**：抓包停止或远端探针连接断开后，工作台 **「拉取原始包」** 按钮自动置灰并悬停提示重新抓包后再拉取。
  - **`/dev/shm` `noexec` 快速检测**：远程探针探测阶段同步检查 `/proc/mounts`，若远端未预装探针且 `/dev/shm` 挂载了 `noexec`，立即返回可操作错误并引导前往「工具 → 蜂群模式 (`⌘⇧P`)」安装，不再静默失败。
  - **启动阶段实时展示 & 完整 `stderr` 日志留存**：探针启动按阶段在底栏实时反馈 `探测探针中…` → `注入临时探针中…` → `启动探针中…`，无论正常停抓还是异常中断，非空 `stderr` 尾部均写入 `wirefin.log.jsonl`。

---

## [v0.1.13] - 2026-12-30

### Features / 新增功能
- **蜂群模式（Swarm Mode / `wirefin-probe`）远端边缘精简回流与按需拉取原始包（Opt-In Edge Dissection Probe & On-Demand Raw Fetch）**：
  - 新增纯安全 Rust（`#![forbid(unsafe_code)]`）静态 Linux 边缘探针 crate `wirefin-probe` 及双工 `WFP1` 控制协议：在远端服务器就地完成 L7 / Trace / 拓扑拆包并仅回传 `gzip` 压缩的会话增量事件，将高负载多机远程抓包的实时回流带宽压缩至 **KB/s 级**且不损失协议与拓扑分析精度。
  - **严格有界内存与主机保护**：基于 `/proc/meminfo` 自动分档（`auto` / `anomaly` / `full` / `events_only`），硬上限环形原始包缓冲（`15–50 MB`）与 LRU 会话表（上限 `8192` 条），启动时写入 `oom_score_adj=+1000` 并以 `nice -n 10` 运行，绝不争抢业务服务内存。
  - **按需拉取完整原始包与 Hex**：选中任意由探针回流的会话即可在工作台点击 **「拉取原始包」**，通过 `WFP1` 双工通道从远端环形缓冲拉取该条流的完整 PCAPNG 帧并实时水合 Hex+ASCII 与完整报文时序。
  - **严格可选、零侵入**：默认关闭，不安装或未开启时对本地、普通 SSH 及 eBPF 抓包无任何影响；支持未预装时经 `/dev/shm` 临时注入运行（停抓自动清理）。
- **「设置 → 蜂群模式」探针管理中心与无 root 自动回退安装（Swarm Mode Fleet Manager & Rootless Install）**：
  - 在系统设置中新增独立的 **「蜂群模式」** 管理页，并在顶层 **工具（Tools）** 菜单栏新增 **「蜂群模式管理…」**（快捷键 `⌘⇧P` / `Ctrl+Shift+P`）直达入口；统一展示本机内置 `x86_64` / `aarch64` 探针包就绪状态及全部已保存 SSH 节点的安装状态，支持单机/批量 **检测、安装、升级、卸载** 与一键复制离线手动安装命令。
  - **非 root 权限自动回退**：通过 SSH 安装/升级探针时，若具备 `root`/`sudo` 或 `/usr/local/bin` 写权限则通过单次 `sudo` + 同目录原子替换装入 `/usr/local/bin/wirefin-probe`；否则自动回退安装至 `$HOME/.local/bin/wirefin-probe`（卸载同步免 `sudo`），无需 root 即可长期部署。
  - **全平台安装包内置双架构 `wirefin-probe`**：GitHub Release 工作流与 macOS / Linux `.deb` / Windows 安装包同步内置 `wirefin-probe-linux-x86_64` 与 `wirefin-probe-linux-aarch64` 静态探针（桌面更新器自动忽略独立探针资产）。
- **SSH 实时流压缩、`128B` 纯头档位与焦点式 BPF 补全浮层（SSH Stream Compression, 128B Snaplen & Focus BPF Popover）**：
  - 远程 SSH 抓包默认开启传输层实时流压缩（`-o Compression=yes`），并新增 `128B` 纯协议头截断档位，显著降低常规无探针远程抓包带宽。
  - 参照主工作台显示过滤搜索框重做本机与 SSH **BPF 捕获过滤器**：移除表单标题行拥挤按钮，改为聚焦即弹的自动补全浮层（内置控制面 / 小包 / HTTP·RPC / DB·Cache / DNS / 排除 mDNS 模板与常用 BPF 语法补全，支持 `↑↓` / `Tab` / `Enter` / `Esc` 与一键清空）。

### Improvements & Architecture / 体验优化与架构重构
- **SSH 抓包弹窗瘦身**：将 `蜂群模式 (Probe)` 开关精简为单行「缓冲档位」与两行直白问号说明；主机探测条仅展示简洁绿色 `Probe` 徽章（不堆叠版本号），将全部部署运维操作收敛至「设置 → 蜂群模式」。
- **拆分 `wirefin-capture` 可选特性**：通过 `local-pcap`、`ssh-cli`、`ebpf-remote` 特性开关解耦底层依赖，`--no-default-features` 下全模块保持 `#![forbid(unsafe_code)]`，支撑 `wirefin-probe` 轻量化无 libpcap 静态编译。

---

## [v0.1.12] - 2026-12-29

### Fixes / 问题修复
- **修复 SSH 加密流量被误识别为 HTTP/2（Fix SSH Streams Misclassified as HTTP/2）**：
  - 加固 RFC 7540 HTTP/2 帧头校验（`validate_http2_frame`）：严格检查各帧类型 `flags` 掩码、`SETTINGS` 标识符范围（`1..=6 | 8 | 9`）、`WINDOW_UPDATE` 增量及 `PADDED`/`PRIORITY`/`PUSH_PROMISE`/`GOAWAY` 长度与保留位。
  - 新增 `looks_like_http2_packet` 供逐包启发式探测使用，拒绝无 Preface 的孤立模糊帧（避免 OpenSSH `aes-gcm@openssh.com` 等明文 4 字节长度包头撞车 `FRAME_DATA` 产生虚假 `HTTP` 徽章与 `N reqs`）。
  - 新增 `looks_like_ssh_banner`（识别 `SSH-2.0-` / `SSH-1.99-` / `SSH-1.5-`）：`EnterpriseTcpL7Dissector` 与 `dissect_protocol_streams` 自动跳过端口 `22` 与 SSH 横幅会话的猜测性明文二进制 L7 探测，会话引擎对端口 `22` 或含 SSH 横幅的 TCP 流（覆盖 `2222` 等自定义端口）锁定为 `TCP` 并禁止生成 `HttpExchange` 阶段。
- **修复欢迎页英文按钮溢出卡片边框（Fix Welcome Screen English Button Overflow）**：
  - 将欢迎页容器宽由 `580px` 放宽至 `680px` 并调整按钮间距为 `8px`；为按钮行补齐 `.w_full().min_w_0()`、为按钮补齐 `.flex_shrink_0()` / `.whitespace_nowrap()` 并对网卡名标签加 `.truncate()`，窄窗或长网卡名下不再冲出圆角边框。

### Docs & Samples / 文档与示例
- **全面更新中英文 `README` 至 `v0.1.11+` 能力矩阵**：修正 MCP 工具数为 `19`（含 `get_service_topology`），更新 `wirefin topology` CLI 与 `⌘⇧N` 快捷键说明，将凭据存储声明校准为真实 `ssh_vault.enc`（`HKDF-SHA256 + AES-256-GCM`、`0600` 权限），并替换为最新工作台首图与多节点混合拓扑图。
- **新增脱敏多节点微服务演示样本（`fixtures/demo-topology.pcapng`）**：通过 `wirefin gen-fixture --topology` 确定性生成（`10.10.x.x` RFC 1918 地址、4 个采集节点、17 服务节点 / 19 链路、Keep-Alive 多请求、MySQL 事务、Redis 流水线、Kafka RecordBatch v2、双端时钟偏移及 `sw8` / W3C 分布式 Trace）。

---

## [v0.1.11] - 2026-12-29

### Features / 新增功能
- **服务/节点调用拓扑与 Trace 联合工作台（Unified Service/Node Call Topology & Trace Workbench）**：
  - 新增正交圆角曼哈顿布线拓扑引擎（分布式端口锚点、列间通道、外侧绕行母线）与极简健康状态节点卡（左侧 `3px` 状态条、异常角标与紧凑缩放告警三角图标双编码）。
  - 将「分布式 Trace 列表 / 瀑布」正式并入同一个可 8 向拖拽缩放、最大化的弹窗顶部页签（`拓扑 | Trace`），支持从拓扑链路抽屉原地切至关联 Trace 瀑布，或从 Trace 瀑布一键切回 scoped 拓扑图。
  - 增强被动服务发现能力：支持 OpenTelemetry W3C `baggage`、OTLP `service.name` 旁听学习及无 `sw8` 场景的父子 Span 链路服务名反推；补齐节点/链路抽屉「异常根因」列表（点击直达对应会话）与「其余低频节点」折叠成员查看及逐级展开。
  - 支持原生 macOS 触摸板双指捏合缩放（`PinchEvent`）与围绕光标锚定的 `Ctrl/Cmd + 滚轮` 缩放；底部范围切换升级为支持多选采集节点的下拉框。
  - 将「拓扑」按钮移至顶栏 `AI` 左侧（移除底栏重复入口），顶层「工具」菜单项更新为 **「调用拓扑与 Trace…」**（`⌘⇧N` / `Ctrl+Shift+N`）。
- **混合多通道抓包、多网卡复选与 AES-256-GCM 加密凭据库（Multi-Channel Capture, Multi-NIC & Encrypted SSH Vault）**：
  - 新增 `820×580` 主从分栏实时抓包配置窗及欢迎页入口，支持在单次会话中联合抓取**本机 + 多台远程 SSH 主机**，并支持本地与远程**多网卡复选**（`dumpcap` 原生多 `-i`，纯 `tcpdump` 自动派生同级子线程按增量汇总流量）。
  - 按 `(user, host, port)` 实时去重告警并拦截重复保存/抓包；常用主机上限提升至 `32` 台，密码经 `HKDF-SHA256 + AES-256-GCM`（`0600` 权限）加密存储于本地 `ssh_vault.enc`（删除主机同步清理密文）。
  - 持久化 SSH 验证状态（`verified` / `last_verified_at_ms`），打开弹窗时在后台低并发静默复核已存主机（`30s` 冷却），侧栏新增一键 **「全部测试」**；移除「仅保存」，统一为 **「测试并保存」** 并修正密码框占位提示为「可选（加密保存）」。

### Improvements & Fixes / 体验优化与修复
- **拓扑路由与 DNS 叠加语义修复**：
  - 修复 `Hybrid` 混合多机模式下跨泳道连线挤入同一窄缝重叠并横穿容器标题的问题，改为沿泳道间水平走廊绕行至最右侧独立垂直母线，并按泳道内竖线数动态撑开列间距。
  - 拆分控制面/广播噪音与 DNS 叠加语义：开启 **「含 DNS」** 严格仅叠加 DNS（不再混入 ARP/mDNS/路由协议），同时保底保留原有业务节点 Top-N 名额（最多额外叠加 8 个 DNS 节点）并冻结主链列深，避免切换开关导致布局大幅重排。
  - 优化拓扑默认横向紧凑布局（`NODE_W 216`、`NODE_H 44`、`ROW_GAP 14` + `ALAP` 右靠齐遍历）与 IPv4 等宽完整展示；移除右下角可见拖放图标，保留无痕缩放热区。
- **高流量防掉帧、远端过载保护与单节点断联隔离**：
  - 抓包排空升级为 `4096` 批量循环读取 + 空闲 `15ms` 休眠，实时分析（快照克隆 + `analyze_packets`）移至后台线程并按包量自适应节流（`450ms / 1100ms / 2000ms`），消除大流量下主线程掉帧。
  - 远端命令补充 `$SSH_CONNECTION` 缺失时的 `not (tcp and port {ssh_port})` 兜底防回声过滤与 `nice -n 10`，保留中途 EOF 的 `stderr` 错误；单节点断联不再拖停其他节点，顶栏下方弹出可关闭断联提示条并支持节点弹层内一键**重连**。
- **桌面端 UI 精简与深色模式优化**：
  - 增强深色模式输入框文本选中高亮对比度；弹窗标题统一由 `16pt` 下调至 `14pt`；`FLOWS` 标题栏内联紧凑「重置筛选」胶囊，通用按钮与重置按钮统一自适应边框防折行。
  - 去重拓扑详情抽屉内嵌边框与设置页重复标题，降低微标与次级按钮字重噪音，补齐紧凑节点与 SSH 侧栏状态双编码，精简 7 组显而易见的冗余提示文案，并在 [docs/UI_DESIGN_SPEC.md](docs/UI_DESIGN_SPEC.md) 固化最新设计原则。

---

## [v0.1.10] - 2026-12-28

### Improvements & Fixes / 核心修复与性能优化
- **Linux eBPF HTTPS 实时解密全栈修复（OpenSSL 1.1.1–3.5.x、Go TLS & Docker 容器穿透）**：
  - **校准真实 OpenSSL 结构体偏移与多版本共存**：修复 OpenSSL 3.0+ 将内联 `s3` 误当指针解引用导致读取失败的根因，精准覆盖 `1.1.1` / `3.0.0–3.0.11` / `3.0.12+`（含 Ubuntu 24.04 `3.0.13`）/ `3.1.x` / `3.2.0–3.2.3` / `3.2.4+` / `3.3.2` / `3.3.3+` / `3.4.x` / `3.5.x`；自动读取同目录 `libcrypto.so` 与 `.dynstr` 识别精确小版本，并为每个 OpenSSL 版本独立分配 `probe_config` BPF Map，支持宿主机与多版本容器并发解密。
  - **TLS 1.3 套件长度精准区分与多符号挂钩**：按协商的 `cipher_id` 自动区分 `TLS_AES_256_GCM_SHA384`（48 字节）与 `AES-128 / ChaCha20`（32 字节）密钥；同时挂钩 `SSL_do_handshake` / `SSL_write` / `SSL_write_ex` / `SSL_read` / `SSL_read_ex` 并兜底扫描宿主机默认 `libssl.so`（覆盖开抓后新起的短进程），修复握手未完成时零密钥提前写入去重 Map 导致真密钥被永久跳过的缺陷。
  - **修复 Go TLS `x86_64` 寄存器 ABI 错位**：修正 Go 1.18+ 切片三寄存器布局（`R8` 为 `clientRandom.cap`，`secret` 位于 `R9` / `R10`），恢复 `x86_64` Go 服务无密钥解密。
  - **Docker 容器挂载命名空间穿透**：通过 `/proc/<pid>/root/...` 解析容器 overlayfs 内的 `libssl.so` 与 Go 可执行文件，并按 `(st_dev, st_ino)` 去重挂载，直接解密容器内服务流量；单个瞬态进程挂载失败不再中断全局会话。
- **远程 SSH eBPF 启动提速 10×（消除 5–10 秒卡顿）**：
  - 将 `/dev/shm` 探针注入从 25+ 次串行 Base64 SSH 握手重构为 **单条压缩 SSH stdin 二进制直传**（`Compression=yes`），同时复用桌面端预探测结果，将开启 HTTPS 解密后的出流延迟由 5–10 秒压降至约 0.5 秒以内，并避免触发云服务器 `sshd` 连接速率限制。
- **桌面端 eBPF 实时状态透明化 & 双语文档同步**：
  - 底部状态栏即时显示 `注入 eBPF 中…`、`eBPF N hooks · K keys` 及未命中/错误告警提示，悬停查看远端探针详情并同步写入「运行日志」；同步更新中英双语 `README` 至全量新特性。

---

## [v0.1.9] - 2026-12-28

### Features / 新增功能
- **跨流分布式 Trace 瀑布深度升级（Enhanced Cross-Flow Trace Waterfall & APM Observability）**：
  - **SkyWalking `sw8` 层级与服务拓扑推导**：支持从 `sw8` 头部解析调用方/目标服务拓扑（展示 `caller → target`、`entry=...` 与保留 `:span_idx` 的短 Span ID），并基于时间包含与服务切换自动构建嵌套调用树。
  - **空白耗时标注与同主机时间窗 DB/Redis/DNS 弱关联**：在瀑布时间轴中自动标注 Span 间空白耗时（`≥2ms`），并支持按同主机活跃时间窗关联未携带 Trace 头的 MySQL / PostgreSQL / Oracle / Redis / DNS / Kafka 下游流（桌面端、MCP 与 CLI 全链路支持，标题栏一键开关）。
- **底部状态栏实时回流流量与速率监控（Live SSH Return Traffic & Throughput Indicator）**：
  - 实时统计 SSH 远程抓包的实际回流流量与 2 秒滑动速率（同步展示 `B/s–MB/s`、累计字节，悬停显示 `Mbps` 换算与截断/BPF 调优提示），并根据带宽负载自动变色预警（`≥2 MB/s` 琥珀、`≥10 MB/s` 红色）；本地抓包同步显示实时捕获速率与总量。
- **事务与报文表格列宽自由拖动（Draggable Table Column Resizing）**：
  - 中栏事务列表与报文列表支持鼠标拖拽表头分隔线实时调整列宽，双击分隔线一键复位默认宽度，并加宽默认方法/事务列与单行不折行徽章展示。

### Improvements & Fixes / 体验优化与修复
- **Trace 追踪列表与瀑布性能、视觉及交互重构**：
  - `list_all_traces` 改为单次预解包 `O(F)` 且跳过列表摘要弱关联扫描，桌面端新增 Trace 列表与瀑布缓存，彻底消除滚动与悬停丢帧卡顿。
  - 为 Trace 弹窗补齐同心圆角底栏修复底角裁切，新增固定不随滚动的列表表头（`协议 | Trace ID / 入口接口 | 状态 | 总耗时`），移除冗重注释与顶部四按钮工具条，将返回箭头与轻量 `关联 DB/Redis/DNS` 开关融入标题栏，并在列表与瀑布视图统一提供原生右键菜单（查看调用瀑布 / 跳转到会话 / 复制 Trace ID / 复制 Span ID / 按此 Trace 过滤 / 返回全部 Trace）。
- **L7 次要字段收起与异常误报修复**：
  - 根治选中 L7 次要字段（如 `Connection`）后 `secondary_has_focus` 锁死展开态导致「收起次要字段」偶尔点击无反应的问题，并改用即时响应的 `on_mouse_down`。
  - 修复正常 HTTP 响应头 `Keep-Alive: timeout=60` 因含 `timeout` 子串被误判为红色「异常」的问题。
- **抓包诊断与界面细节对齐**：
  - 新增 `CoreError::Capture` 移除 SSH 报错中误导性的 `invalid packet:` 前缀，补充常见 SSH 故障的中英文排查说明卡片。
  - 将帧概览中在远端抓包场景易产生歧义的「出站 / 入站」改为无歧义的角色标注 **「请求 (`Client → Server`) / 响应 (`Server → Client`)」**。
  - 对齐左栏 `FLOWS` 排序按钮为与 `报文` / `事务` 一致的 `12px` 字号与 Lucide 图标；底部状态栏精简为仅展示 MCP 真实启停状态（`MCP 就绪` / `MCP 未启用`，不再展示 `stdio`），点击直达 MCP 设置。

---

## [v0.1.8] - 2026-12-28

### Features / 新增功能
- **零部署 SSH 远程抓包与跳板机支持（Zero-Deployment SSH Remote Capture & Bastion ProxyJump）**：
  - 无需在目标服务器预装 Agent、不开启交互式 Shell，直接复用 `~/.ssh/config`、`ssh-agent`、指定私钥或内存临时密码（SSH / Sudo 密码不落盘）通过后台 `tcpdump`/`dumpcap` 实时流式拉取远端网卡报文，并自动注入防回声规则排除当前 SSH 隧道流量。
  - 统一本地网卡与远程 SSH 抓包弹窗尺寸，以 Apple 风格折叠开关收纳「指定私钥」「密码认证」与独立完整的「通过跳板机连接（主机/端口/用户名/私钥/跳板密码）」，新增 `256B` 省流量截断档位、紧凑问号提示与常用主机保存/一键探测远端网卡。
- **Linux eBPF uprobe 无密钥 HTTPS 实时解密（Opt-in Keyless HTTPS Decryption via Linux eBPF）**：
  - 在远程 SSH 抓包选项卡新增默认关闭的 **`HTTPS 解密 (eBPF)`** 开关，支持 OpenSSL / BoringSSL 与 Go TLS（含 stripped 二进制 `.gopclntab` 解析）动态提取 TLS 1.2/1.3 会话密钥，经 SSH 通道随流实时注入本地解密引擎并支持导出内嵌 DSB 密钥块的 `.pcapng`。
  - **纯 `/dev/shm` 内存按需注入与自动销毁**：优先复用远端已有探针；远端无探针时经现有 SSH 通道将自包含单文件静态 `musl` 探针临时注入 `/dev/shm` 内存盘运行（不落磁盘），并在停止抓包、断连或到达超时熔断（`2m` / `5m` / `10m`）时自动卸载 uprobe 并彻底删除 `/dev/shm` 临时文件。
  - **全平台安装包内置双架构 Linux eBPF 探针**：CI 自动构建内嵌 CO-RE BPF 字节码（零 `.rodata` + 自动 Map FD 重定位）的静态 `wirefin-ebpf-linux-x86_64` 与 `wirefin-ebpf-linux-aarch64` 单文件探针，内置进 macOS（`Wirefin.app/Contents/Resources/ebpf/`）、Windows（`{app}\ebpf\` 与便携 ZIP）、Linux（`.deb` 与便携包）及 Release 独立下载资产，开箱即用。
- **主流分布式链路追踪与跨流调用瀑布（Distributed Trace Extraction & Cross-Flow Waterfall）**：
  - 原生提取 HTTP/1.1、HTTP/2、gRPC、Kafka RecordBatch v2、MySQL/PostgreSQL（`sqlcommenter`）与 SIP 中的 W3C `traceparent`/`tracestate`、Zipkin `X-B3-*`、`b3`、SkyWalking `sw8`、Jaeger `uber-trace-id`、AWS `X-Amzn-Trace-Id` 与 `X-Request-Id`。
  - 桌面端、CLI 与 MCP 新增跨流 **Trace 瀑布图**（`list_traces` / `get_trace_waterfall`），在调用链时间轴上同步叠加底层 TCP 重传与建连慢异常。
- **企业级安全脱敏加固与本地 NDJSON 审计日志（Enterprise Redaction Hardening & NDJSON Audit Logging）**：
  - 全面强化 `SecretRedactor`，覆盖 JSON/Query/URL 凭据、PEM 私钥、云厂商 API Key、Redis/SQL 认证口令及精准校验的中国大陆 PII（身份证号、手机号、Luhn 银行卡号）；封堵 MCP `get_packet_hex` 原始字节与 `search_payloads` 检索旁路，开启 TLS 解密且关闭脱敏时在 AI 助手顶部弹出明确风险提醒。
  - 新增本地 `0600` 权限、自动轮转的 NDJSON 安全审计日志（`audit.jsonl`）与运行日志（`wirefin.log.jsonl`），完整记录抓包、SSH/eBPF 会话、密钥加载、导出、脱敏策略变更与 AI/MCP 工具调用；设置页新增「安全与日志」面板（按系统本地时区展示时间、支持审计/运行日志切换与一键定位日志目录）及 `wirefin audit` CLI 命令。

### Improvements & Fixes / 体验优化与修复
- **远程 SSH 交互与边界修复**：切换常用主机或修改主机/IP 时自动清空旧主机的探测网卡、eBPF 状态与已输入密码（含防并发探测串台的代际号保护）；开启 `HTTPS 解密 (eBPF)` 时自动将截断升级为 `64KB` 防止 TLS 密文记录被截断；修复长内核版本状态条溢出并重做统一的 `268px` 紧凑 macOS 风格问号提示气泡；修复分析中重新发起远程抓包误跳回欢迎页的竞态问题。
- **路由协议全链路同步**：将 OSPF/BGP/IS-IS/BFD/VRRP 等路由与控制面协议完整同步至 CLI、MCP 工具模式、AI 提示词与全文检索；修复单测污染用户审计日志目录的问题，并防止桌面端自动更新器误匹配独立 eBPF 探针资产。

---

## [v0.1.7] - 2026-12-25

### Features / 新增功能
- **路由与网络控制面全协议深度拆包（Routing & Control Plane Dissection）**：
  - **OSPFv2 / OSPFv3**（IP Proto 89）：完整解析 Hello（掩码、Hello/Dead 间隔、DR/BDR、活跃邻居）、DBD（Interface MTU、Init/More/Master 标志、DD Seq）、LSR、LSU（LSA 类型分布）、LSAck 及 `Area 0.0.0.0 (Backbone)` 标注。
  - **BGP-4**（TCP 179 + 端口无关 16×`0xFF` 识别）：支持单包多条合并报文、OPEN（含 Cap 65 4 字节 ASN 与 MP-BGP AFI/SAFI/GR/RR）、UPDATE（撤销/通告 CIDR、`ORIGIN`、`AS_PATH`、`NEXT_HOP`、`MED`、`LOCAL_PREF`、`COMMUNITY`、`MP_REACH/UNREACH`）、KEEPALIVE、ROUTE-REFRESH，以及 **NOTIFICATION 红标告警**（`BGP NOTIF` + RFC 错误码/子码语义）。
  - **IS-IS**（IEEE 802.3 LLC `FE:FE:03` + NLPID `0x83`）：打通无 IP 头的 L2/OSI 帧入流，解析 LAN/P2P IIH、L1/L2 LSP（含 Overload / Purge 告警）、CSNP/PSNP 与 Area/Dynamic Hostname/IPv4·IPv6 可达性/认证（脱敏）/P2P 三次握手等 TLV。
  - **BFD、VRRP、EIGRP、GRE、IPsec (ESP/AH)、PIM、LLDP、STP/RSTP、ICMP/ICMPv6、IGMP、ARP**：全部升级为独立协议识别与深度拆包，不再笼统归类为 `OTHER`；支持 BFD `Down` 红标告警、VRRP `Priority 0` 主备切换告警、专家信息新增「路由」分类，以及 L2 MAC 流向与无 `:0` 端口后缀的干净帧概览展示。
- **Wireshark 级 L1–L7 拆包与音视频闭环（Wireshark-Grade L1–L7 & SDP → RTP/PS）**：
  - **L1–L4 & DNS 全维度补齐**：L1 `Protocols in Frame` / 截断告警；L2 EtherType 语义名、VLAN PCP/DEI、45+ MAC OUI 厂商与完整 ARP；IPv4 `DF`/`MF`/Fragment Offset/DSCP·ECN 与 RFC 1071 校验和验证；IPv6 Traffic Class/Flow Label/扩展头；TCP `ECE`/`CWR` 与完整 Options（MSS/WScale/SACK/Timestamps）；DNS `SRV`/`NAPTR`/`CNAME`/`TXT`/`MX`/`SOA`/`EDNS0 OPT` 与 `RCODE` 名称。
  - **TCP 流内衍生分析、TLS 取证与 SDP → RTP/RTCP/GB28181 PS 关联**：自动计算 `Relative Seq/Ack`、`Calculated Window`、`Bytes in Flight`、`Initial RTT (iRTT)`、`ACKs Frame #N`、重传/乱序与 L7 `Request in Frame` / `Response Time`；纯 Rust MD5 **JA3 指纹**与 X.509 服务端证书摘要（含过期告警）；从 SIP/SDP 自动关联 UDP RTP/RTCP 与 RFC 4571 `TCP/RTP/AVP` 国标 PS/H.264 媒体流，统计 RFC 3550 丢包率与抖动并在流列表跨流联动高亮。
- **混合式 Tab 条件胶囊搜索框与完整 Wireshark 语法（Hybrid Filter Chips & Search Bar）**：
  - 输入任意完整条件后按 **`Tab`** 自动生成可删除胶囊（`Shift+Tab` 强制 `OR`，空框 `Backspace` 退回编辑），智能为互斥协议（如 `arp` + `icmp`、`ospf` + `bgp`）默认切换 **`OR`**、不同维度默认 **`AND`** 且支持单击随时切换；100% 兼容原生 Wireshark 表达式。
  - 补齐递归下降 **括号分组**、英文关键字别名（`and`/`or`/`not`/`eq`/`ne`/`gt`/`ge`/`lt`/`le`）、集合匹配 `in { ... }` 及 `ipv6` / `duration` / `frame.number` / `payload contains` 维度。
  - 右侧静态 `规则生效` 改为可点击的 **「搜索」按钮**（编辑草稿与生效过滤分离，不中途闪烁清空流列表），新增实时抓包上下文补全（自动提取真实 IP/端口/域名/Call-ID/SSRC/JA3）、持久化「最近搜索」与 5 个一键排障模板。

### Improvements & Fixes / 体验优化与修复
- **详情页整体展示重构**：JSON / 载荷框改为有界高度（`220px` ↔ `460px`）+ 真实可拖拽滚动条 + 一键折叠；移除协议层内嵌滚动条并改为「核心与异常字段直出 + 次要字段一键展开/收起」，支持在 **设置 → 视图** 中配置默认展开或收起，并在 Hex 命中折叠字段时自动展开高亮；Hex 面板改为小帧自适应高度 + 一键折叠，消除底部空白浪费。
- **左栏协议筛选防拥挤 & 视图设置精简**：左栏快捷筛选栏升级为固定 5 槽（`全部 | 异常 | HTTP | HTTPS | 更多 ▾`），「更多」下拉按实时流计数动态收纳所有已捕获协议；移除「设置 → 视图」中的旧版冗余样本卡片。
- **AI 助手交互优化**：思考过程与工具执行改为无框轻量披露样式并在回答开始/完成后自动折叠，压缩底部输入框高度一半，每条回答下方新增复制按钮与相对时间戳。
- **CI / Release 稳定性**：修复 Windows CI `updater` 单测与 Gitea Push Mirror 重复触发同 Tag Release 工作流的问题（新增 `concurrency` 并发去重），并修正 `v0.1.6` 打包时应用内版本号未递增的问题。

---

## [v0.1.5] - 2026-12-24

### Features / 新增功能
- **全面支持端口无关的 SIP / SDP 协议解析与会话关联（#2）**：
  - **Port-Agnostic SIP (RFC 3261) & SDP (RFC 4566 + GB/T 28181)**：基于报文内容识别而非固定端口，原生支持 **UDP/5088**、UDP/5060 等任意端口、TCP 流重组（含 `Content-Length` 分帧与 RFC 5626 CRLF 心跳跳过）及 TLS / 国密 TLCP 解密明文二次解析。
  - **完整协议与载荷解码**：解析全部标准 SIP 方法与 `1xx`–`6xx` 响应、头部折行与 RFC 3261 短头名（`v`/`f`/`t`/`i`/`m`/`c`/`l` 等），支持独立 `L7 SDP` 协议层（点击 `m=`/`a=rtpmap`/`y=` 直接联动高亮 Hex）与结构化 SDP JSON（多路音视频媒体、RFC 3551 静态负载、`rtpmap`/`fmtp`/ICE/方向，以及国标 GB/T 28181 `y=` SSRC、`f=` 格式、`Application/MANSCDP+xml` 与 `multipart/mixed`）。
  - **事务配对、跨流关联与异常告警**：按 `Call-ID` + `CSeq` + `Via branch` 配对双向请求与临时/最终响应（`100 → 180 → 200`）并计算 RTT；支持 UDP SIP 重传与超时断口检测、区分正常 Digest 鉴权挑战（`401`/`407`）与 `4xx`/`408`/`5xx`/`6xx` 异常；桌面端流列表新增**跨流 `Call-ID` 会话联动高亮**与右键「按 Call-ID 筛选会话」。
  - **搜索、过滤、AI 与 MCP/CLI 全链路同步**：显示过滤支持 `sip`、`sips`、`sdp`、`sip.method`、`sip.status`、`sip.call_id` 及自动补全（修复输入裸协议名遮蔽子字段的问题），支持直接粘贴 `Call-ID` 自由检索；新增 `SIP` 快捷筛选胶囊与 BPF 预设；AI 脱敏新增 SDP SRTP `a=crypto:... inline:<key>` 与内联 Digest `response` 掩码；全部 16 个 MCP 工具与 CLI 原生支持 UDP/TCP SIP 事务取证与跨流 `Call-ID` 关联。

### Fixes & Security Hardening / 修复与安全加固
- **跨平台安全与可靠性增强**：MCP 随机 Bearer Token 切换至操作系统级 CSPRNG（`getrandom`）；桌面端设置（`settings.json`）与 AI 会话文件改用原子临时文件 + 私密权限 `0o600` 落盘；修复 AI 服务商「测试连接」并发重入与过期结果覆写；完善 DSH 旧版无标记配置卸载与 MCP/CLI 实时抓包异常透传。
- **Follow Stream 与 Windows CI 修复**：修复多层 L7（`SDP + SIP`）报文在追踪流文本模式下仅截取内层载荷的问题；修复 Windows CI 单元测试 `cli_detect` 模拟可执行文件未带 `.exe` 后缀的断言失败。

---

## [v0.1.4] - 2026-12-24

### Desktop & OS Integration / 桌面端与系统集成修复
- **全平台右键打开 & 拖放 `.pcap/.pcapng` 修复**：接入 Windows/Linux 启动参数与 macOS `application:openURLs:`（含 UTF-8 路径解码与冷启动竞态修复）；修复 Windows 安装后提权触发 UIPI 拦截拖放（`runasoriginaluser`）以及 GPUI 键盘模态吞掉拖放的问题，新增全窗口拖放提示层与 macOS UTI / Windows `OpenWithProgids` 注册。
- **搜索栏中文过滤崩溃修复**：修复过滤表达式输入中文（如 `host contains 中文`）时 UTF-8 字节切片 Panic；移除重复 `Root` 包装，补齐悬浮 AI 拖出窗外松手与 `Esc` 兜底，并将 AI「测试连接」改为后台异步执行不再阻塞主线程。
- **自动更新器加固**：支持自动读取 GitHub Release `digest` 与 `SHA256SUMS.txt` 执行真实 SHA-256 校验；修复 `"darwin"` 误匹配 Windows 资产的问题；修复取消下载竞态及 Linux 打开安装包后误退出应用的问题。
- **实时抓包错误上报与状态清理**：抓包启动失败或网卡中途断开时立即停止并在界面提示错误；切换抓包文件/重抓时彻底清理旧流密钥与置顶状态；Linux `.deb` 补齐 `libxcb*`、`libxkbcommon-x11-0` 与 `curl` 运行依赖。

### Capture, Protocol & Analyzer / 抓包与协议深度引擎修复
- **Linux `any` / VPN TUN / VLAN / TSO 全链路修复**：新增 `DLT_LINUX_SLL` (113)、`DLT_LINUX_SLL2` (276)、`DLT_LOOP` (108)、`DLT_RAW` (12) 及 802.1Q/802.1ad VLAN 帧解析；支持 Windows 回环 IPv6（`AF_INET6=23`）与 IPv6 扩展头；修复网卡 TSO/GSO 卸载（IPv4 `Total Length=0` / IPv6 `Payload Length=0`）导致出站 TCP 载荷丢失的问题。
- **畸形包防崩溃与安全加固**：修复 5 字节 PostgreSQL `D`/`C` 越界 Panic、Oracle TNS 非 ASCII 错误码 UTF-8 切片 Panic 与嵌套描述符无限递归栈溢出；修复 macOS `ChmodBPF` 提权安装 `/tmp` TOCTOU 隐患。
- **协议解析与 PCAPNG 导出精度提升**：`.pcapng` 导出保留原始 `LinkType`（支持多接口 IDB）并将 DSB 密钥块写入包前，支持 `SPB`、二进制时间精度与 `if_tsoffset`；修复 MySQL 空字符串首列行误截断、HTTP/1.1 `100 Continue`/`HEAD` 配对错位、HTTP/2 动态表过早淘汰、Kafka `ApiVersions` v3+ 头偏移以及国密 TLCP 1.1 阶段归类。

### AI Assistant, MCP Server & CLI / AI 助手、MCP 与 CLI 修复
- **Windows AI & MCP 全面兼容**：修复 Windows 下 `ai_settings.json` 无法读写（补齐 `APPDATA`/`USERPROFILE`）、npm `.cmd` CLI 传多行参数失败、MCP 安装写入 `\\?\` 路径前缀问题；HTTP AI 请求体改由私密临时文件传递，突破命令行长度上限并避免进程列表泄露载荷。
- **AI 工具调用与脱敏修复**：修复 `<wirefin_tool>` 含 `/` 属性解析死循环、对齐内置 AI 提示词与 MCP 参数名并补全参数别名；补强 JSON 引号内 `Bearer` / `Authorization` / 内联 JWT 与流标题脱敏；修复流式响应中途吞错与取消挂死。
- **MCP 协议与安装器加固**：HTTP MCP 改为并发工作线程、修复 `Origin` 校验绕过与 `127.0.0.2` 误拒、支持标准 `ping` 与 stdio 批处理、JSON 解析器支持 UTF-16 Emoji 代理对并消除 O(N²) 验 UTF-8；修复 Codex `config.toml` / DSH 安装器边界与 `install-mcp.sh` 自循环软链删毁二进制的隐患；修复 `wirefin search`、`wirefin inspect --limit` 与 `wirefin mcp --http ::1`。

### Compliance & Release Automation / 合规与发版流水线
- 新增 [THIRD_PARTY_NOTICES.md](https://github.com/yaheeai/wirefin/blob/main/THIRD_PARTY_NOTICES.md) 并随全平台安装包分发；完善中英双语 README 的 Windows Npcap / SmartScreen、Linux `setcap`、零遥测与 AI 脱敏边界及合法使用声明；发布工作流自动提取 `CHANGELOG.md` 写入 GitHub Releases 正文。

---

## [v0.1.3] - 2026-12-24

### Fixes / 问题修复
- **Windows 标题栏右侧按钮点击失效**：为顶栏工具按钮与容器显式设置鼠标事件遮挡，修复 Windows `TitleBar` 拖拽区域（`WindowControlArea::Drag`）吞掉 AI、主题、设置、GitHub 按钮点击的问题。
- **Windows Titlebar Toolbar Clicks**: Occluded toolbar buttons and titlebar action containers from `WindowControlArea::Drag` so clicks on Windows fire reliably.

### Improvements / 体验改进
- **Windows 安装向导 Npcap 智能引导**：Inno Setup 安装程序仅在检测到本机未安装 Npcap（`wpcap.dll`）时，才在完成页勾选提供一键跳转下载 Npcap，避免重复打扰已装驱动用户。
- **Smart Npcap Prompt in Windows Installer**: Inno Setup now shows a post-install link to download Npcap only when `wpcap.dll` is absent on the machine.

---

## [v0.1.2] - 2026-12-24

### Features / 新增功能
- **Wireshark 级全平台网卡友好名称与主 IP 展示**：
  - **macOS**：直接解析系统 `NetworkInterfaces.plist` 与内核接口前缀，清晰呈现 `Wi-Fi: en0`、`Tunnel (System Services, VPN): utun0`、`Apple Wireless Direct Link: awdl0` 等名称。
  - **Windows**：通过注册表读取真实网络连接名与硬件描述（如 `WLAN`、`以太网`），与 Npcap 驱动动态加载协同工作。
  - **Linux**：自动识别无线接口、容器网桥与 VPN 隧道。
  - 三端统一在网卡列表（桌面端 / CLI / MCP）展示过滤链路本地噪音后的主 IPv4/IPv6 地址。
- **全新「关于与更新」设置页 & 顶栏 GitHub 入口**：
  - 设置侧栏底部新增可点击「关于」入口（有新版本时带绿色角标），集成版本/平台/构建信息一键复制、更新源配置、自动检查更新开关及开源社区链接；顶栏右上角新增 GitHub 仓库快捷图标。
- **Windows 原生体验与 Npcap 实时抓包**：
  - 实现 Windows 动态加载 Npcap（`<System32>\Npcap\wpcap.dll` + 回退路径），无需 WinPcap 兼容模式即可实时抓全网卡流量。
  - 启用 GUI 子系统并隐藏后台子进程窗口，彻底消除 Windows 启动时的黑色控制台窗口。

### Fixes / 问题修复
- **自动更新检查与 macOS 无感升级**：新增启动后 2 秒立即检查与每 4 小时后台静默检查；加固 macOS 就地 DMG 原子覆盖流程，杜绝升级时弹出 Finder 拖拽窗口。
- **权限弹窗排版**：修复 Windows 网卡权限提示文案过长溢出的问题，并新增「下载 Npcap」快捷按钮。

---

## [v0.1.1] - 2026-12-24

### Features / 新增功能
- **全平台原生安装包**：新增 macOS `.dmg`、Windows 一键安装向导 `setup.exe`（Inno Setup，支持 `PATH` 与 `.pcap/.pcapng` 文件关联）以及 Linux `.deb` 安装包。
- **无感自更新能力**：实现 macOS / Windows 桌面端自动下载、SHA-256 校验与就地重启覆盖升级。
- **合规与精简**：新增 Apache-2.0 `NOTICE` 版权声明，精简未使用的品牌高分辨率源文件。

### Fixes / 问题修复
- **CI/Release Runner 兼容**：恢复 GitHub Actions macOS 工作流至 `macos-latest`，解决 Runner 标签不受支持导致的构建取消问题。

---

## [v0.1.0] - 2026-12-23

### Highlights / 首个开源版本亮点
- **高性能 Rust + GPUI 原生桌面工作台**：三栏实时取证视图（流列表 / TIMEFLOW 报文流 / 协议树与专家诊断），支持深浅色主题与中英双语切换。
- **深度多协议解析**：内置 Ethernet、IPv4/IPv6、TCP/UDP、DNS、TLS/QUIC、HTTP/1.1 & HTTP/2 (HPACK)、WebSocket、gRPC、MySQL、PostgreSQL、Redis、Kafka、Oracle TNS 等深度取证能力，支持 TCP 流重组。
- **AI 分析助手 & 双模式 MCP**：支持桌面端多轮工具调用自主下钻分析，提供仅本地回环 HTTP 与免启动 `stdio` 双模式 MCP Server，支持跨客户端一键安装与无头抓包。
- **全平台发布矩阵**：覆盖 macOS (`arm64` / `x86_64`)、Windows (`x86_64`) 与 Linux (`x86_64` / `arm64`)，支持跨平台原生文件框、剪贴板与 `libpcap` 实时抓包。
