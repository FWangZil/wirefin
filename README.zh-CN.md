<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/wirefin-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/wirefin-lockup-light.svg">
    <img alt="Wirefin" src="assets/brand/wirefin-lockup-light.svg" height="60">
  </picture>
</p>

<p align="center">
  <strong>会话链优先的网络抓包、全协议深度拆包与 AI/MCP 排障工作台</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-007AFF.svg"></a>
  <img alt="Rust 1.100+" src="https://img.shields.io/badge/rust-1.100%2B%20(Edition%202024)-orange.svg">
  <img alt="Safe Rust" src="https://img.shields.io/badge/unsafe__code-forbid-28A745.svg">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-555555.svg">
  <img alt="MCP Tools" src="https://img.shields.io/badge/MCP-18%20Tools%20(stdio%20%2B%20HTTP)-7C3AED.svg">
</p>

---

**Wirefin** 是使用 **Rust + GPUI** 从零原生构建的跨平台桌面端与命令行网络分析工具——核心协议解析、TCP 流重组、TLS/TLCP 解密、分布式调用链关联、AI/MCP 引擎与桌面 UI 全仓强制 `#![forbid(unsafe_code)]`（仅在 `wirefin-capture` 中隔离对接操作系统 `libpcap`/`wpcap` 的底层 FFI，以及在 `wirefin-ebpf` 中隔离 Linux `bpf()` 系统调用）。

它不以传统一维包表为中心，而是将海量网络包重组为**关联会话链与跨流分布式 Trace**——沿着 **DNS → TCP → TLS/TLCP → L7 协议事务 → APM 调用瀑布** 呈现双向时序与轻量括号关联线，直观标出延迟热点、重传、协议报错与连接断口；同时将同一套深度取证引擎通过 **双模式 MCP 服务** 暴露给外部 AI Agent，并内置可自主下钻排障的 AI 助手。

<p align="center">
  <img alt="Wirefin 桌面分析工作台" src="assets/screenshots/workbench-dark.jpg" width="100%">
</p>

## 核心能力

- **会话链优先的双视图工作台**
  - **左栏（会话与分组）**：支持平铺 / 按服务 / 按进程分组，自动关联前置 DNS 与 SIP/RTP 媒体流、置顶会话，配备 **混合式 Tab 胶囊搜索框**（100% 兼容 Wireshark 括号、`and`/`or`/`not`、`in { ... }` 语法、实时上下文补全与一键排障模板）。
  - **中栏（报文 / 事务双视图）**：支持在「报文时序」与「L7 事务」之间一键切换，支持**列宽自由拖动与双击复位**；以轻量括号轨道线聚合请求/响应、角色化的「请求 / 响应」流向标注、延迟分级着色（`<100ms` / `100–500ms` / `≥500ms`）与一键隐藏纯 ACK。
  - **右栏（L7→L1 深度拆包）**：渐进式协议分层树（核心与异常字段直出、次要字段一键折叠/展开）、有界可滚动的结构化 JSON / SQL / Headers / Protobuf 载荷查看器，并与原始帧 / 重组流 / 解密明文多源 Hex+ASCII 字节联动。
  - **自由布局体验**：支持任意拖拽分屏、AI 助手独立悬浮窗口、状态栏实时回流流量与带宽监控、深浅色主题与中英双语实时切换。
- **零部署远程 SSH 抓包与跳板机（ProxyJump）**
  - 无需在目标服务器预装 Agent、不开启交互式 Shell，直接复用 `~/.ssh/config`、`ssh-agent`、指定私钥或内存临时密码（SSH / Sudo 密码不落盘）以及完整跳板机配置，通过后台 `tcpdump`/`dumpcap` 实时流式拉取远端网卡报文。
  - 自动注入防回声 BPF 规则排除当前 SSH 连接，提供 `256B` / `2KB` / `64KB` 省流量截断档位，并在底部状态栏实时监控回流速率（`B/s–MB/s`、`Mbps` 换算与高带宽变色预警）。
- **Linux eBPF uprobe 无密钥 HTTPS 实时解密（按需开启）**
  - 在远程 SSH 抓包中提供默认关闭的 **`HTTPS 解密 (eBPF)`** 选项，支持动态提取 **OpenSSL / BoringSSL** 与 **Go TLS**（含 stripped 二进制 `.gopclntab` 解析）的 TLS 1.2/1.3 会话密钥，经同一 SSH 通道实时解密并自动送入全部 L7 协议二次拆包。
  - **纯 `/dev/shm` 内存临时注入与自动销毁**：优先复用远端探针；远端无探针时将全平台安装包内置的自包含静态 `musl` CO-RE 探针（`wirefin-ebpf`，内置 `x86_64` 与 `aarch64` 双架构）临时注入 `/dev/shm` 内存盘运行（不落磁盘），停抓、断连或到达超时熔断（`2m` / `5m` / `10m`）后立即卸载并彻底删除。
- **分布式链路追踪（APM）与跨流调用瀑布**
  - 自动从流中提取 **W3C `traceparent`/`tracestate`**、**Zipkin `X-B3-*`/`b3`**、**SkyWalking `sw8`**、**Jaeger**、**AWS X-Ray**、**`X-Request-Id`**、**Kafka RecordBatch v2 Header**、**SQL `sqlcommenter`** 与 **SIP `Call-ID`**。
  - 构建跨流调用瀑布，支持 `sw8` 服务拓扑与父子层级推导（`caller → target`）、行内空白耗时标注（`≥2ms`）、同主机时间窗弱关联无 Trace 头的 **MySQL / PostgreSQL / Oracle / Redis / DNS / Kafka** 下游调用、底层 TCP 重传/TLS 握手叠加与原生右键菜单。
- **11 大企业级 L7 协议 + 路由控制面 + TLS/TLCP 解密**
  - 完整 TCP/UDP 流重组后送入统一事务解析器，并覆盖 13+ 种路由与网络控制面协议（详见下方协议矩阵）。
  - 支持 `SSLKEYLOGFILE`、PCAPNG DSB 内嵌密钥、Linux eBPF 实时提取密钥及国密 **TLCP**（`SM2` 静态密钥 / `SM4-CBC` / `SM4-GCM`），解密明文自动重新进入全部 L7 解析器。
- **双模式 MCP 服务（18 个取证、链路追踪与无头抓包工具）**
  - **免启动 `stdio` 模式**：零端口按需拉起，无需打开桌面端即可分析离线 `.pcap / .pcapng`、查询跨流 Trace 瀑布（`list_traces`、`get_trace_waterfall`），并支持 **4 个无头实时抓包工具**（`list_interfaces`、`capture_live`、`start_capture`、`stop_capture`）。
  - **本地回环实时 `Streamable HTTP` 模式**：强制仅监听 `127.0.0.1` / `::1`（拒绝 `0.0.0.0`），内置 `Host`/`Origin` DNS Rebinding 防护与可选 Bearer Token，实时同步桌面抓包流与 TLS/TLCP 解密明文。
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
| **分布式链路追踪（APM）** | W3C `traceparent`/`tracestate`、Zipkin `X-B3-*`/`b3`、SkyWalking `sw8`（Base64 服务拓扑解析）、Jaeger、AWS X-Ray、`X-Request-Id`、Kafka Header、SQL `sqlcommenter` 与 SIP `Call-ID` 跨流瀑布 |
| **TLS 1.2 / 1.3 与国密 TLCP** | 握手/SNI/ALPN/套件解析、`SSLKEYLOGFILE`、PCAPNG DSB、Linux eBPF uprobe 实时解密（OpenSSL / Go TLS）、国密 TLCP（`SM2` / `SM4-CBC` / `SM4-GCM`）解密并二次 L7 拆包 |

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

## MCP 服务与 AI 客户端接入

Wirefin 共暴露 **18 个 MCP 工具**：14 个深度取证与链路追踪工具（`open_capture`、`get_capture_summary`、`list_flows`、`get_flow_timeline`、`get_flow_transactions`、`search_payloads`、`get_expert_findings`、`get_packet_layers`、`get_packet_hex`、`follow_stream`、`get_dns_correlations`、`compare_flows`、`list_traces`、`get_trace_waterfall`）以及 **4 个无头实时抓包工具**（`list_interfaces`、`capture_live`、`start_capture`、`stop_capture`）。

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
wirefin mcp --http 127.0.0.1:17890 --token "<your-secret-token>"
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
  wirefin-analyzer   .pcap / .pcapng（含 DSB 密钥）读写、会话链聚合、跨流 Trace 瀑布与断口诊断
  wirefin-capture    跨平台本地抓包、零部署远端 SSH tcpdump 流式抓包与 /dev/shm eBPF 编排
  wirefin-ebpf       自包含静态 Linux CO-RE eBPF uprobe TLS 密钥提取探针（OpenSSL / Go TLS）
  wirefin-ai         敏感凭据与 PII 脱敏、多轮流式 HTTP/CLI 运行器、自主工具下钻协议与持久化
  wirefin-mcp        双模式 MCP Server（stdio + 仅回环 Streamable HTTP，18 工具）与跨客户端安装器
apps/
  wirefin-desktop    GPUI 原生桌面端（可拖拽分屏工作台 + Trace 瀑布 + SSH/eBPF 抓包 + 悬浮 AI + 系统设置）
  wirefin-cli        命令行工具（inspect / txs / search / expert / trace / follow / interfaces / capture / mcp / audit）
scripts/
  build-ebpf.sh         跨架构静态 Linux CO-RE eBPF 探针构建脚本
  install-mcp.sh        一键链接 wirefin CLI 并向本机 AI 客户端注册 MCP
  package-macos-app.sh  macOS 原生 Wirefin.app 与 DMG 打包脚本
  package-linux-deb.sh  Debian / Ubuntu / 麒麟 / UOS .deb 打包脚本
docs/                UI 设计规范与实施方案
fixtures/            内置确定性演示抓包样本（demo.pcapng）
```

## 相关文档

- [桌面端 UI 设计与工程规范](docs/UI_DESIGN_SPEC.md)
- [技术架构与分阶段实施方案](docs/IMPLEMENTATION_PLAN.md)
- [协议解析扩展指南](CONTRIBUTING_PROTOCOLS.md)

## 参与贡献

欢迎提交 PR 与 Issue——特别是新增 L7 协议解析器、Windows/Linux 抓包后端与脱敏回归样本。请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CONTRIBUTING_PROTOCOLS.md](CONTRIBUTING_PROTOCOLS.md)。

## 隐私、网络行为与本地数据

- **零遥测承诺**：Wirefin 不包含任何统计埋点、遥测、崩溃自动上报或账号追踪。
- **唯一默认外联（自动检查更新）**：桌面端默认在启动 2 秒后及每 4 小时请求一次 `https://api.github.com/repos/yaheeai/wirefin/releases/latest` 检查新版本（对端服务器可见你的请求 IP 与请求头）。可在 **设置 → 关于** 中关闭自动检查，或替换为企业内网更新源。
- **AI 与 MCP 数据外发与脱敏边界**：主动使用内置 AI 助手或 MCP 工具时，`SecretRedactor` 会自动抹除常见 `Authorization` 请求头、Cookie、JWT、PEM 私钥、云厂商 API Key、数据库/Redis 口令、Hex 层敏感匹配与精准校验的 PII；但**启发式脱敏无法保证 100% 识别所有业务自定义敏感字段**——分析涉密或高敏感生产抓包（尤其是开启 TLS / eBPF 解密时），建议关闭云端 AI 或仅对接本地私有模型（如 Ollama / 内网模型网关）。
- **本地配置、凭据与审计日志**：配置、AI 提供商档案及自动轮转的 `0600` 权限 NDJSON 日志（`audit.jsonl`、`wirefin.log.jsonl`）仅保存在本机用户目录（macOS：`~/Library/Application Support/wirefin/`，Windows：`%APPDATA%\wirefin\`，Linux：`~/.config/wirefin/`）。远程 SSH / Sudo 密码仅存于内存、绝不落盘；AI API Key 建议优先使用环境变量引用语法（如 `$OPENAI_API_KEY`）。

## 安全反馈

如发现协议解析异常、内存/拒绝服务问题或权限相关安全隐患，请勿公开提交 Issue，请参阅 [SECURITY.md](SECURITY.md) 私下报告。

## 合法授权使用声明

Wirefin 提供的本地抓包、远程 SSH 抓包、Linux eBPF uprobe 密钥提取与 TLS/TLCP 解密能力，**仅限用于本人所有或已取得明确合法授权的主机与网络排障、研发测试、教学与安全研究**。使用者应严格遵守所在地区的法律法规与组织安全规范，开发者不对任何未经授权的网络监听行为承担责任。

## 开源许可与第三方声明

本项目基于 **Apache License 2.0** 协议开源。版权归属与品牌商标保留条款详见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)，第三方开源依赖与许可证清单（含 GPUI、Lucide Icons 及 MPL-2.0 告知）详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
