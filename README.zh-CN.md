<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/wirefin-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/wirefin-lockup-light.svg">
    <img alt="Wirefin" src="assets/brand/wirefin-lockup-light.svg" height="60">
  </picture>
</p>

<p align="center">
  <strong>会话链优先的网络抓包、服务调用拓扑、全协议拆包与 AI/MCP 排障工作台</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-007AFF.svg"></a>
  <img alt="Rust 1.100+" src="https://img.shields.io/badge/rust-1.100%2B%20(Edition%202024)-orange.svg">
  <img alt="Safe Rust" src="https://img.shields.io/badge/unsafe__code-forbid-28A745.svg">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-555555.svg">
  <img alt="MCP Tools" src="https://img.shields.io/badge/MCP-19%20Tools%20(stdio%20%2B%20HTTP)-7C3AED.svg">
</p>

---

**Wirefin** 是使用 **Rust + GPUI** 从零原生构建的跨平台桌面端与命令行网络分析工具——核心协议解析、TCP 流重组、TLS/TLCP 解密、服务拓扑与分布式调用链关联、AI/MCP 引擎与桌面 UI 全仓强制 `#![forbid(unsafe_code)]`（仅在 `wirefin-capture` 中隔离对接操作系统 `libpcap`/`wpcap` 的底层 FFI，以及在 `wirefin-ebpf` 中隔离 Linux `bpf()` 系统调用）。

它不以传统一维包表为中心，而是将海量网络包重组为**关联会话链、跨流分布式 Trace 与正交服务/节点调用拓扑**——沿着 **DNS → TCP → TLS/TLCP → L7 协议事务 → APM 调用瀑布 → 多主机拓扑图** 还原跨本机与多台远端主机的调用关系；同时将同一套深度取证引擎通过 **双模式 MCP 服务** 暴露给外部 AI Agent，并内置可自主下钻排障的 AI 助手。

<p align="center">
  <img alt="Wirefin 桌面分析工作台" src="assets/screenshots/workbench-dark.jpg" width="100%">
</p>
<p align="center">
  <img alt="Wirefin 多节点混合服务调用拓扑图" src="assets/screenshots/topology-dark.jpg" width="100%">
  <br>
  <sub>多节点会话链工作台（含 AI 根因取证）与混合模式服务调用拓扑图 — 示例抓包：<a href="fixtures/demo-topology.pcapng"><code>fixtures/demo-topology.pcapng</code></a></sub>
</p>

## 核心能力

- **会话链优先的双视图工作台**
  - **左栏（会话与分组）**：支持平铺 / 按服务 / 按进程分组，自动关联前置 DNS 与 SIP/RTP 媒体流、置顶会话，配备 **混合式 Tab 胶囊搜索框**（100% 兼容 Wireshark 括号、`and`/`or`/`not`、`in { ... }` 语法、实时上下文补全与一键排障模板）。
  - **中栏（报文 / 事务双视图）**：支持在「报文时序」与「L7 事务」之间一键切换，支持**列宽自由拖动与双击复位**；以轻量括号轨道线聚合请求/响应、角色化的「请求 / 响应」流向标注、延迟分级着色（`<100ms` / `100–500ms` / `≥500ms`）与一键隐藏纯 ACK。
  - **右栏（L7→L1 深度拆包）**：渐进式协议分层树（核心与异常字段直出、次要字段一键折叠/展开）、有界可滚动的结构化 JSON / SQL / Headers / Protobuf 载荷查看器，并与原始帧 / 重组流 / 解密明文多源 Hex+ASCII 字节联动。
  - **自由布局体验**：支持任意拖拽分屏、追加合并额外 `.pcap`/`.pcapng` 作为新采集节点、标题栏内联紧凑「重置筛选」胶囊、AI 助手独立悬浮窗口、状态栏实时回流带宽监控、遵循 [docs/UI_DESIGN_SPEC.md](docs/UI_DESIGN_SPEC.md) 的精细化深浅色主题（深色高对比选中态、去重嵌套边框、双编码状态提示）与中英双语实时切换。
- **服务/节点调用拓扑与 Trace 联合工作台（`⌘⇧N` / `Ctrl+Shift+N`）**
  - **正交多机拓扑引擎**：自动将捕获流量聚合成 **服务** / **主机** / **混合（多机泳道）** 三种视图，采用圆角曼哈顿正交布线、分布式端口锚点、泳道间水平走廊与最右侧独立垂直母线（零重叠、不穿标题）、动态列间距、`ALAP` 右靠齐平衡及完整 IPv4 健康状态节点卡。
  - **一体化 `拓扑 | Trace` 弹窗**：支持 8 向无痕拖拽缩放与最大化（通过顶栏 `AI` 左侧的「拓扑」按钮或 **工具 → 调用拓扑与 Trace…** 打开）。支持从拓扑链路抽屉原地切入关联 Trace 瀑布，或从 Trace 瀑布一键切回对应作用域拓扑。
  - **被动服务发现、无损 DNS 叠加与异常根因**：提取 **W3C `traceparent`/`tracestate`/`baggage`**、**Zipkin `X-B3-*`/`b3`**、**SkyWalking `sw8`**（`caller → target`）、**Jaeger**、**AWS X-Ray**、**`X-Request-Id`**、**Kafka RecordBatch v2 Header**、**SQL `sqlcommenter`**、**SIP `Call-ID`**，并旁听学习 **OTLP `service.name`** 及无 `sw8` 场景下的父子 Span 服务名反推。提供行内空白耗时标注（`≥2ms`）、无头 **MySQL / PostgreSQL / Oracle / Redis / DNS / Kafka** 同主机时间窗弱关联、严格仅叠加 DNS 的 **「含 DNS」** 开关（保底业务 Top-N 名额 + 最多 8 个 DNS 节点并冻结主链列深）、可点击直达会话的「异常根因」抽屉、「其余低频节点」折叠查看与逐级展开、多选采集节点范围下拉框、原生 macOS 双指捏合（`PinchEvent`）与围绕光标锚定的 `Ctrl/Cmd + 滚轮` 缩放、双端时钟偏移自动校准与一键导出 **Mermaid**。
- **混合多通道抓包（本机 + 多 SSH）、多网卡复选与加密凭据库**
  - **零部署多机联合会话**：通过 `820×580` 主从分栏配置窗在单次会话中联合抓取**本机 + 多台远程 Linux/Unix SSH 主机**，无需预装 Agent 或打开交互式 Shell。本机与远端均支持**多网卡复选**（`dumpcap` 原生多 `-i`，纯 `tcpdump` 自动派生同级子线程按增量汇总流量），完整复用 `~/.ssh/config`、`ssh-agent`、指定私钥与**跳板机（ProxyJump）**配置。
  - **去重校验、后台并发复测与 `AES-256-GCM` 凭据库**：按 `(user, host, port)` 实时拦截重复主机，最多保存 **32 台常用主机**；密码经 `HKDF-SHA256 + AES-256-GCM`（`0600` 权限）加密存储于本地 `ssh_vault.enc`（删除主机同步清理密文）；持久化验证状态并在打开弹窗时后台低并发静默复核（最多 3 并发、`30s` 冷却），提供一键 **「全部测试」**、**「测试并保存」** 及圆点+短词双编码状态（`待验证` / `验证中` / `已就绪` / `异常`）。
  - **高流量防掉帧与单节点断联隔离**：实时抓包通过有界队列在后台增量分析报文。远端自动施加 `nice -n 10`、防回声 BPF（含 `$SSH_CONNECTION` 缺失时的 `not (tcp and port {ssh_port})` 兜底）及 `256B` / `2KB` / `64KB` 截断档位。单个节点断联绝不拖停其他节点，顶栏弹出可关闭断联提示条并支持节点弹层内一键**重连**。
- **Linux eBPF uprobe 无密钥 HTTPS 实时解密（按需开启）**
  - 在远程 SSH 抓包中提供默认关闭的 **`HTTPS 解密 (eBPF)`** 选项，动态提取 **OpenSSL `1.1.1–3.5.x` / BoringSSL**（自动探测精确小版本、按版本独立配置 BPF Map 并通过 `/proc/<pid>/root` 穿透 Docker overlayfs 容器）与 **Go TLS**（含 `x86_64` 寄存器 ABI 校准的 stripped `.gopclntab` 二进制）的 TLS 1.2/1.3 会话密钥，经同一 SSH 通道实时解密并自动送入全部 L7 协议二次拆包。
  - **纯 `/dev/shm` 快速单连接注入（约 0.5s）**：优先复用远端探针；无探针时通过单条压缩 SSH stdin 管道将全平台安装包内置的静态 `musl` CO-RE 探针（`wirefin-ebpf`，含 `x86_64` 与 `aarch64` 双架构）临时注入 `/dev/shm` 内存盘运行（零落盘），状态栏实时显示 hook 与密钥计数，停抓、断连或到达超时熔断（`2m` / `5m` / `10m`）后立即卸载并彻底删除。
- **11 大企业级 L7 协议 + 路由控制面 + TLS/TLCP 解密**
  - 完整 TCP/UDP 流重组后送入统一事务解析器，并覆盖 13+ 种路由与网络控制面协议（详见下方协议矩阵）。
  - 支持 `SSLKEYLOGFILE`、PCAPNG DSB 内嵌密钥、Linux eBPF 实时提取密钥及国密 **TLCP**（`SM2` 静态密钥 / `SM4-CBC` / `SM4-GCM`），解密明文自动重新进入全部 L7 解析器。
- **双模式 MCP 服务（19 个取证、链路追踪、拓扑与无头抓包工具）**
  - **免启动 `stdio` 模式**：零端口按需拉起，无需打开桌面端即可分析离线 `.pcap / .pcapng`、查询跨流 Trace 瀑布（`list_traces`、`get_trace_waterfall`）、**获取服务/节点调用拓扑**（`get_service_topology`），并支持 **4 个无头实时抓包工具**（`list_interfaces`、`capture_live`、`start_capture`、`stop_capture`）。
  - **本地回环实时 `Streamable HTTP` 模式**：强制仅监听 `127.0.0.1` / `::1`（拒绝 `0.0.0.0`），内置 `Host`/`Origin` DNS Rebinding 防护与强制 Bearer 认证，实时同步桌面抓包流与 TLS/TLCP 解密明文。
  - **一键接入本机 AI 客户端**：内置自动识别、配置预览与一键安装/卸载，覆盖 **DeepSeek Harness (DSH)**、**Claude Code**、**Cursor**、**Codex**、**Gemini CLI**、**Antigravity** 与 **Claude Desktop**，并附 [scripts/install-mcp.sh](scripts/install-mcp.sh)。
- **内置自主下钻 AI 助手、企业级脱敏与本地审计日志**
  - 兼容 **OpenAI** / **Anthropic** / **Gemini** / **Responses** 4 种 API 协议及本机已安装的 CLI Agent，支持思维链自动折叠、拖拽会话/请求或 `#流ID` 引用与自主调用本地只读取证工具。
  - 内置 `SecretRedactor` 跨 AI 与 MCP（含原始 Hex 与全文检索）自动脱敏凭据、PEM 私钥、云 API Key、数据库/Redis 口令与精准校验的 PII，并自动落盘本地 `0600` 权限轮转 NDJSON 审计日志（`audit.jsonl` 与 `wirefin.log.jsonl`）。

## 支持协议与解密能力

| 协议 / 层级 | 深度拆包与排障特性 |
| :--- | :--- |
| **HTTP/1.1** | TCP 重组、`chunked` 解码、`gzip`/`deflate` 解压、JSON / Form / Multipart 结构化载荷查看、请求/响应配对与 RTT |
| **HTTP/2** | 完整 RFC 7541 HPACK 头部解压、多路复用流重组、帧级解析与事务关联 |
| **gRPC / Protobuf** | 长度前缀分帧、gRPC 状态与错误提取、无 `.proto` 启发式 Protobuf 字段解码 |
| **WebSocket** | 帧操作码解析、掩码解码、分片消息重组与 UTF-8 / JSON 预览 |
| **SIP / SDP** | 端口无关的 RFC 3261 / RFC 4566（含国标 GB/T 28181）UDP/TCP/TLS 解码、`Call-ID` + `CSeq` 事务配对、SDP 媒体/编解码结构化视图、跨流会话关联与重传/错误告警 |
| **RTP / RTCP / PS** | 基于 SDP 协商自动关联 UDP 与 RFC 4571 `TCP/RTP/AVP` 媒体流（含国标 GB/T 28181 MPEG-PS / H.264 载荷嗅探）、SSRC 识别、丢包率与抖动统计 |
| **路由与网络控制面** | **OSPFv2/v3**、**BGP-4**（OPEN/UPDATE/NOTIFICATION/AS_PATH/NLRI）、**IS-IS**（IEEE 802.3 LLC 与 TLV）、**BFD**、**VRRP**、**EIGRP**、**GRE**、**IPsec ESP/AH**、**PIM**、**LLDP**、**STP/RSTP**、**ICMP/ICMPv6**、**IGMP**、**ARP** |
| **L1–L4 与 DNS/TLS 深度取证** | L1 协议栈串、MAC OUI 厂商、VLAN PCP/DEI、ARP、IPv4 DF/MF/分片/DSCP·ECN/校验和、TCP 相对序号/Options（MSS/WScale/SACK/TS）/iRTT/Bytes in Flight、ICMP MTU、DNS `SRV`/`NAPTR`/`CNAME`、TLS `JA3` 与 X.509 证书摘要 |
| **Redis** | RESP2 / RESP3 命令与响应配对、Pipeline 关联、报错识别与耗时统计 |
| **MySQL** | 客户端/服务端分包重组、SQL 提取、预处理语句、结果集元信息与 `ERR_Packet` 诊断 |
| **PostgreSQL** | Simple Query 与 Extended Query（`Parse` / `Bind` / `Execute` / `Sync`）还原、SQL 提取与 `ErrorResponse` 字段解析 |
| **Kafka** | v0–v12 帧解析、`CorrelationId` 请求响应配对、ApiKey、Topic/Partition 与 RecordBatch v2 Trace Header 解码 |
| **Oracle TNS** | TNS Connect/Data/Redirect 包、嵌套描述符、SQL 提取与 `ORA-xxxxx` 报错诊断 |
| **分布式链路追踪（APM）** | W3C `traceparent`/`tracestate`/`baggage`、Zipkin `X-B3-*`/`b3`、SkyWalking `sw8`（`caller → target`）、Jaeger、AWS X-Ray、`X-Request-Id`、Kafka Header、SQL `sqlcommenter`、被动 OTLP `service.name` 与 SIP `Call-ID` 跨流瀑布 |
| **服务 / 节点调用拓扑** | 正交 `服务` / `主机` / `混合` 多机泳道、健康/延迟/流量着色、无损 DNS 叠加、双端时钟偏移校准、异常根因抽屉、低频节点折叠与 Mermaid 导出 |
| **TLS 1.2 / 1.3 与国密 TLCP** | 握手/SNI/ALPN/套件解析、`SSLKEYLOGFILE`、PCAPNG DSB、Linux eBPF uprobe 实时解密（OpenSSL `1.1.1–3.5.x` / Go TLS / Docker overlayfs）、国密 TLCP（`SM2` / `SM4-CBC` / `SM4-GCM`）解密并二次 L7 拆包 |

## 安装与使用

### 方式一：下载预编译 Release

前往 **[GitHub Releases](https://github.com/yaheeai/wirefin/releases)** 下载对应平台的安装包：

- **macOS（Apple Silicon `arm64` 与 Intel `x86_64`）**：下载 `Wirefin-v*-macos-<arch>.dmg`，首次将 `Wirefin.app` 拖入 `/Applications` 即可（后续应用内更新点击「重启安装」会自动就地覆盖并重启，无需再次拖拽）；同时提供含独立 `wirefin` CLI 的便携 `.tar.gz`。
  > **macOS 首次启动提示（未公证开源版）**
  > 开源早期预编译包采用本地 ad-hoc 签名，尚未接入 Apple Notarization 公证。若系统提示「已损坏，无法打开」或无法验证开发者，在终端执行一次即可放行：
  > ```bash
  > xattr -cr /Applications/Wirefin.app
  > ```
  > 若需在 macOS 上免 `sudo` 实时抓包，按应用内引导配置 `ChmodBPF` 持久化权限即可。
- **Windows（`x86_64`）**：运行 `Wirefin-v*-windows-x86_64-setup.exe` 一键安装（含开始菜单/桌面图标、自动将 `wirefin` CLI 写入 `PATH` 及 `.pcap`/`.pcapng` 关联），或解压绿色便携版 `wirefin-v*-x86_64-pc-windows-msvc.zip`。
  > **Windows SmartScreen 提示与实时抓包说明（Npcap 驱动）**
  > - **未签名安装包提示**：开源预编译包暂未购置 EV 代码签名证书，首次运行若 Windows Defender SmartScreen 弹出「Windows 已保护你的电脑」，可先用 `certutil -hashfile Wirefin-*-setup.exe SHA256` 对照 `SHA256SUMS.txt` 校验哈希，再点击 **「更多信息 → 仍要运行」**。
  > - **Npcap 驱动**：离线打开和分析 `.pcap` / `.pcapng` **无需安装任何驱动**。如需实时抓包，请单独安装一次 **[Npcap](https://npcap.com/#download)**（若电脑已装过 Wireshark 或 Nmap 则直接可用，无需重装）。Wirefin 会直接加载原生 `<System32>\Npcap\wpcap.dll`，默认一路下一步即可生效，无需勾选 WinPcap 兼容模式；若希望普通用户免管理员权限抓包，请确保**未勾选** *“Restrict Npcap driver's access to Administrators only”*。
- **Linux（`amd64` 与 `arm64`）**：Debian / Ubuntu / 银河麒麟 / 统信 UOS 可直接安装 `wirefin-v*-linux-<arch>.deb`（`sudo apt install ./wirefin-*.deb`），其他发行版可使用便携版 `wirefin-v*-<arch>-unknown-linux-gnu.tar.gz`。
  > **Linux 普通用户免 `sudo` 实时抓包（`setcap`）**
  > 离线分析 `.pcap` / `.pcapng` 开箱即用。如需免 `sudo` 实时抓包，请确认系统已安装 `libpcap`（`.deb` 安装包会自动处理依赖），并一次性授予抓包能力：
  > ```bash
  > sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/wirefin-desktop /usr/bin/wirefin
  > ```
  > *（若使用便携 `.tar.gz`，将上述路径替换为解压后的实际二进制路径即可。）*
- **内置 Linux eBPF 探针（`wirefin-ebpf-linux-{x86_64,aarch64}`）**：macOS、Windows 与 Linux 全平台安装包均已内置双架构静态单文件 Linux eBPF 探针，供远程 SSH `/dev/shm` 临时注入开箱使用；Release 附件中也同步提供独立单文件，便于在 `/dev/shm` 禁执行的服务器上预装到 `/usr/local/bin/wirefin-ebpf`。

### 方式二：从源码构建

需要 **Rust `1.100+`**（Edition 2024）。若本机同时安装了 Homebrew Rust 与 `rustup`，请显式使用 `rustup` stable 工具链：

```bash
git clone https://github.com/yaheeai/wirefin.git
cd wirefin

export RUSTC="$(rustup which --toolchain stable rustc)"
export CARGO="$(rustup which --toolchain stable cargo)"
export RUSTDOC="$(rustup which --toolchain stable rustdoc)"

# 运行全量测试
"$CARGO" test --workspace

# 编译 Release 桌面端与 CLI
"$CARGO" build --release -p wirefin-desktop -p wirefin-cli

# 启动桌面端
./target/release/wirefin-desktop
```

打包带完整图标与 `Info.plist` 的 macOS 原生应用包（`target/release/Wirefin.app`）：

```bash
./scripts/package-macos-app.sh
open target/release/Wirefin.app
```

## 桌面实时抓包

- 实时分析只保留最近 8192 个可解析报文或 16 MiB 原始数据，先到者为限。每条流展示最近 2048 帧。过滤、导出筛选结果、诊断、AI 与实时 MCP 都基于此窗口。长连接较早的握手或请求可能已经移出窗口。
- **后台抓包**在窗口失焦或 15 秒无操作后，每约 8 秒刷新一次流视图，进程归属快照最多每 4 秒更新一次，短连接可能缺少进程名。恢复操作后回到正常刷新频率。启用 HTTP MCP 时保留正常刷新频率。收包独立运行，历史记录约每 500 毫秒或累计约 512 KiB 合并写入，正常停止或退出会写完最后一批。异常退出可能丢失尚未写入的尾批。
- **本地历史**在应用数据目录 wirefin/history/frames.wfr 中保存本地和 SSH 原始帧。退出、切换会话和清空工作区后仍会保留。数据未脱敏、未加密，不嵌入解密密钥。停止抓包后可在「设置 → 视图与外观 → 本地历史」删除数据或调整容量。默认 100 MB，支持手填 1–2048 MB（1 MB 按 1 MiB 计算）。上限含文件头及元数据，写满或缩容时逐帧淘汰最旧记录。调整容量时临时文件需要额外空间。
- **底栏 → 本地历史**从最新页开始，可用过滤框回车搜索，选择「更早」「更晚」或「导出全部匹配帧」。后台每页最多处理 512 帧或 2 MiB，流级条件按页计算，跨页握手和请求可能不完整。无筛选导出包含尚未解析的原始帧。高速写入时旧页可能被覆盖，需完整导出时建议先停抓。
- **网卡选择**在 macOS 和 Linux 上读取代表性 IPv4、IPv6 与默认路由。macOS 另显示系统代理状态。Clash/Mihomo 进程提示不代表其拥有该隧道。在网卡选择器中刷新，检测到隧道及出口时可以选择联合抓包。用 iface == utun3 或 iface == en1 区分来源，两个接口分别计数。CLI 示例为 wirefin capture --iface utun3,en1 --duration 10 --out dual.pcapng。网卡名以本机为准。
- 漏抓率按内核与应用队列丢弃数占已处理和丢弃总数的比例估算，不代表链路丢包。无法获取内核计数时只显示队列丢弃。CPU 与内存是 Wirefin 进程的采样值，缓存大小为当前保留记录总量。

## MCP 服务与 AI 客户端接入

Wirefin 共暴露 **19 个 MCP 工具**：15 个深度取证、链路追踪与拓扑工具（`open_capture`、`get_capture_summary`、`list_flows`、`get_flow_timeline`、`get_flow_transactions`、`search_payloads`、`get_expert_findings`、`get_packet_layers`、`get_packet_hex`、`follow_stream`、`get_dns_correlations`、`compare_flows`、`list_traces`、`get_trace_waterfall`、`get_service_topology`）以及 **4 个无头实时抓包工具**（`list_interfaces`、`capture_live`、`start_capture`、`stop_capture`）。

新配置默认关闭实时抓包。可在桌面端设置中授权 stdio，或在 CLI 启动时显式传入 `--allow-capture`。桌面 HTTP 服务只提供取证工具，首次启动时若令牌为空会自动生成。CLI 启动或注册 HTTP 客户端前，先在环境变量 `WIREFIN_MCP_TOKEN` 中设置相同的随机令牌。配置预览和客户端配置包含令牌，请勿分享。

### 一键安装脚本

```bash
# 链接 wirefin CLI 并向本机已检测到的 AI 客户端注册免启动 stdio MCP
./scripts/install-mcp.sh

# 同时注册免启动 stdio ("wirefin") 与本地回环实时 HTTP ("wirefin-live")
./scripts/install-mcp.sh --both

# 查看各客户端注册状态
wirefin mcp status
```

支持自动探测、配置预览与一键安装/卸载的客户端（桌面端 **设置 → MCP 服务** 同样内置）：
- **DeepSeek Harness (DSH)**（`~/.dsh/profiles/desktop/cordis.patch.yml`）
- **Claude Code** / **Cursor** / **Codex** / **Gemini CLI** / **Antigravity** / **Claude Desktop**

### 手动启动 MCP

```bash
# 模式一：免启动 stdio（零端口按需拉起，无需打开桌面端）
wirefin mcp --stdio
wirefin mcp --stdio --file fixtures/demo.pcapng

# 模式二：本地回环实时 Streamable HTTP（强制仅绑定 127.0.0.1 / ::1）
wirefin mcp --http 127.0.0.1:17890
```

## CLI 常用命令

```bash
# 查看离线抓包文件的会话链、协议分布或输出 JSON
wirefin inspect fixtures/demo.pcapng [--protocol http] [--errors] [--json]

# 提取全协议解码事务（含 JSON / SQL / Protobuf / SIP·SDP / 报错与耗时）
wirefin txs fixtures/demo.pcapng --flow 2 [--json]

# 全抓包深度检索 URL / SQL / Redis Key / Kafka Topic / ORA 报错 / JSON
wirefin search fixtures/demo.pcapng "orders" [--json]

# 全量网络与 L7 协议专家异常诊断排行
wirefin expert fixtures/demo.pcapng [--severity error] [--json]

# 列出分布式 Trace ID 或展开指定 Trace 的跨流调用瀑布与底层网络诊断
wirefin trace fixtures/demo.pcapng [--format sw8] [--errors] [--json]
wirefin trace fixtures/demo.pcapng "<trace-id>" [--json]

# 生成服务 / 主机 / 混合多机调用拓扑（text / json / mermaid）
wirefin topology fixtures/demo.pcapng [--granularity service|host|hybrid] [--only-anomalies] [--include-dns] [--trace "<trace-id>"] [--max-nodes 24] [--format text|json|mermaid]

# 追踪单条会话重组流（json / text / hex）
wirefin follow fixtures/demo.pcapng 2 --format json

# 列出本机或远端 SSH 网卡 & 实时抓包（支持跳板机与可选 Linux eBPF HTTPS 解密）
wirefin interfaces [--ssh root@10.0.0.10 --ssh-jump bastion]
wirefin capture --iface en0 --duration 10 --out live.pcapng
wirefin capture --ssh root@10.0.0.10 --iface any --snaplen 2048 --duration 15 --out remote.pcapng
wirefin capture --ssh root@10.0.0.10 --ebpf-tls --ebpf-target nginx --duration 15 --out decrypted.pcapng

# 查看本地结构化安全审计日志（NDJSON，0600 权限）
wirefin audit [--limit 30] [--json] [--path]
```

## 桌面端快捷键

| 分类 | macOS | Windows / Linux | 作用 |
| :--- | :--- | :--- | :--- |
| 文件与捕获 | `⌘O` | `Ctrl+O` | 打开抓包文件（`.pcap` / `.pcapng`） |
| 文件与捕获 | `⌘R` | `Ctrl+R` | 开始 / 停止实时抓包 |
| 文件与捕获 | `⌘I` / `⌘⇧R` | `Ctrl+I` / `Ctrl+Shift+R` | 本地网卡与 BPF 选择 / 远程 SSH 抓包 |
| 文件与捕获 | `⌘⇧E` / `⌘⌥E` | `Ctrl+Shift+E` / `Ctrl+Alt+E` | 导出当前会话 / 导出已筛选会话 |
| 文件与捕获 | `⌘⇧W` | `Ctrl+Shift+W` | 清空当前捕获 |
| 视图与导航 | `⌘F` / `/` | `Ctrl+F` / `/` | 聚焦过滤与 Display Filter 搜索 |
| 视图与导航 | `P` | `P` | 置顶 / 取消置顶当前会话 |
| 视图与导航 | `⌘⇧S` / `⌘⇧D` | `Ctrl+Shift+S` / `Ctrl+Shift+D` | 折叠/展开全部阶段 / 切换时间轴格式 |
| 视图与导航 | `⌘⇧T` / `T` | `Ctrl+Shift+T` / `T` | 切换深浅色主题 |
| 视图与导航 | `⌘⇧0` | `Ctrl+Shift+0` | 重置工作区布局 |
| 深度分析 | `⌘⇧N` | `Ctrl+Shift+N` | 服务/节点调用拓扑与 Trace 联合工作台 |
| 深度分析 | `⌘⇧F` / `⌘⇧Y` | `Ctrl+Shift+F` / `Ctrl+Shift+Y` | 追踪流（Follow Stream）/ 分布式 Trace 追踪列表与瀑布 |
| 深度分析 | `⌘⇧X` / `⌘⇧G` / `⌘⇧L` | `Ctrl+Shift+X` / `Ctrl+Shift+G` / `Ctrl+Shift+L` | 专家异常信息 / 协议与端点统计 / TCP 趋势图 |
| 深度分析 | `⌘⇧K` / `⌘⇧M` | `Ctrl+Shift+K` / `Ctrl+Shift+M` | 导入解密密钥（TLS/TLCP）/ MCP 服务设置 |
| AI 与系统 | `⌘⇧A` / `A` | `Ctrl+Shift+A` / `A` | 显示 / 收起 AI 助手面板 |
| AI 与系统 | `⌘⌥A` | `Ctrl+Alt+A` | 切换 AI 悬浮 / 停靠窗口 |
| AI 与系统 | `Enter` / `⇧Enter` | `Enter` / `Shift+Enter` | AI 对话框发送消息 / 换行 |
| AI 与系统 | `⌘,` / `⌘/` | `Ctrl+,` / `Ctrl+/` | 打开系统设置 / 键盘快捷键一览 |
| AI 与系统 | `Esc` | `Esc` | 关闭菜单 / 下拉 / 弹窗 / 清除 Hex 锁定 / 收起包详情 |

单键快捷键（`/`、`P`、`T`、`A`）在输入框聚焦时自动暂停；`Esc` 与带 `⌘`/`Ctrl` 修饰键的快捷键全局有效。

## 项目架构

```text
crates/
  wirefin-core       统一领域模型、筛选与选区状态机、本地 NDJSON 审计与运行日志
  wirefin-protocol   L1–L7 零拷贝解析、TCP 重组、HPACK/HTTP2、11 大 L7 + 路由控制面、Trace 头与 TLS/TLCP 解密
  wirefin-analyzer   .pcap / .pcapng（含 DSB 密钥）读写、会话链聚合、trace_graph.rs、topology.rs 与断口诊断
  wirefin-capture    跨平台本地抓包、零部署远端 SSH tcpdump/dumpcap 流式抓包与 /dev/shm eBPF 编排
  wirefin-ebpf       自包含静态 Linux CO-RE eBPF uprobe TLS 密钥提取探针（OpenSSL 1.1.1–3.5.x / Go TLS / overlayfs）
  wirefin-ai         敏感凭据与 PII 脱敏、多轮流式 HTTP/CLI 运行器、自主工具下钻协议与持久化
  wirefin-mcp        双模式 MCP Server（stdio + 仅回环 Streamable HTTP，19 工具）与跨客户端安装器
apps/
  wirefin-desktop    GPUI 原生桌面端（topology_view.rs、ssh_vault.rs、Trace 瀑布、多 SSH/eBPF 抓包、悬浮 AI）
  wirefin-cli        命令行工具（inspect / txs / search / expert / trace / topology / follow / interfaces / capture / mcp / audit）
scripts/
  build-ebpf.sh         跨架构静态 Linux CO-RE eBPF 探针构建脚本
  install-mcp.sh        一键链接 wirefin CLI 并向本机 AI 客户端注册 MCP
  package-macos-app.sh  macOS 原生 Wirefin.app 与 DMG 打包脚本
  package-linux-deb.sh  Debian / Ubuntu / 麒麟 / UOS .deb 打包脚本
docs/                UI 设计规范与实施方案
fixtures/            内置确定性演示抓包样本（demo.pcapng 与 demo-topology.pcapng）
```

## 相关文档

- [桌面端 UI 设计与工程规范](docs/UI_DESIGN_SPEC.md)
- [技术架构与分阶段实施方案](docs/IMPLEMENTATION_PLAN.md)
- [协议解析扩展指南](CONTRIBUTING_PROTOCOLS.md)

## 参与贡献

欢迎提交 PR 与 Issue——特别是新增 L7 协议解析器、Windows/Linux 抓包后端与脱敏回归样本。请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CONTRIBUTING_PROTOCOLS.md](CONTRIBUTING_PROTOCOLS.md)。

## 隐私、网络行为与本地数据

- **零遥测承诺**：Wirefin 不包含任何统计埋点、遥测、崩溃自动上报或账号追踪。
- **自动检查更新**：桌面端默认在启动 2 秒后及每 4 小时请求一次 `https://api.github.com/repos/yaheeai/wirefin/releases/latest` 检查新版本（对端服务器可见你的请求 IP 与请求头）。可在 **设置 → 关于** 中关闭自动检查，或替换为企业内网更新源。
- **AI 隐私**　标准模式可发送脱敏摘要、部分诊断字段和服务拓扑，其中可能包含内部 IP 地址和节点名称。严格模式仅发送问题、协议、流编号、耗时、包数和严重程度，跳过对话历史和 Wirefin 工具。关闭脱敏会进入完整模式，可能发送解密载荷与凭据。可在发送前预览抓包摘要。启发式脱敏无法覆盖所有业务字段，外部 CLI Agent 的独立权限不受此开关控制。
- **凭据存储**　启动时会把直接填写的服务商 API Key 迁移到 macOS 钥匙串、Windows 凭据管理器或 Linux Secret Service。迁移失败时保留原文件，请解锁凭据库或改用 $OPENAI_API_KEY 等环境变量引用。自定义请求头与代理 URL 仍保存在 JSON 中。
- **本地配置、加密 SSH 凭据库与审计日志**：配置、AI 提供商档案、已保存的多主机 SSH 配置（最多 32 台）及自动轮转的 `0600` 权限 NDJSON 日志（`audit.jsonl`、`wirefin.log.jsonl`）仅保存在本机用户目录（macOS：`~/Library/Application Support/wirefin/`，Windows：`%APPDATA%\wirefin\`，Linux：`~/.config/wirefin/`）。桌面端中保存的 SSH / Sudo / 跳板机密码采用 `HKDF-SHA256 + AES-256-GCM` 加密持久化于 `ssh_vault.enc`（每条记录独立 96-bit 随机 Nonce、标签绑定 AAD、256 位主密钥存入系统凭据库的 `wirefin.ssh` 服务），删除主机时同步清理密文。旧版 `ssh_vault.key` 仅在原有条目验证通过、主密钥从系统凭据库回读成功且密文文件写入成功后删除。请先解锁系统凭据库再保存密码。打开抓包配置窗口时，应用可能在后台连接并复核已保存的 SSH 主机。

## 安全反馈

如发现协议解析异常、内存/拒绝服务问题或权限相关安全隐患，请勿公开提交 Issue，请参阅 [SECURITY.md](SECURITY.md) 私下报告。

## 合法授权使用声明

Wirefin 提供的本地抓包、远程 SSH 抓包、Linux eBPF uprobe 密钥提取与 TLS/TLCP 解密能力，**仅限用于本人所有或已取得明确合法授权的主机与网络排障、研发测试、教学与安全研究**。使用者应严格遵守所在地区的法律法规与组织安全规范，开发者不对任何未经授权的网络监听行为承担责任。

## 开源许可与第三方声明

本项目基于 **Apache License 2.0** 协议开源。版权归属与品牌商标保留条款详见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)，第三方开源依赖与许可证清单（含 GPUI、Lucide Icons 及 MPL-2.0 告知）详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
