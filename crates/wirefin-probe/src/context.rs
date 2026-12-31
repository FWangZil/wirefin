//! Adaptive host process, container, and NAT context collector for `wirefin-probe`.
//!
//! Uses Linux eBPF kprobes (`wirefin-ebpf::sock_ctx`) when the kernel/BTF/capabilities
//! and embedded BPF object permit, and automatically falls back to `/proc` socket-inode
//! scanning across deduplicated network namespaces. Both modes enrich flows with
//! `/proc/net/nf_conntrack` DNAT/SNAT peer mappings when readable.
//!
//! Strictly `#![forbid(unsafe_code)]` compliant (inherits workspace lints).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use wirefin_core::{Endpoint, FlowKey, TransportProto};
use wirefin_ebpf::sock_ctx::{EbpfSockCollector, EbpfSockTier, SockCtxEvent};

const MAX_CACHE_ENTRIES: usize = 8192;
const PROC_SCAN_INTERVAL: Duration = Duration::from_millis(1500);
const CONNTRACK_SCAN_INTERVAL: Duration = Duration::from_millis(2000);
const EBPF_DRAIN_BATCH: usize = 256;

/// Active context collection backend reported in `ProbeHello.context_backend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextBackendKind {
    /// Linux >= 5.8 + BTF: RingBuf + cgroup_id (CO-RE/BTF-enhanced tier ready).
    EbpfRingBufBtf,
    /// Linux >= 5.8 without BTF: RingBuf + cgroup_id.
    EbpfRingBuf,
    /// Linux >= 4.14 (zero BTF required): PerfEventArray + PMU/tracefs kprobes.
    EbpfPerf,
    Procfs,
    None,
}

impl ContextBackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EbpfRingBufBtf => "ebpf-ringbuf-btf",
            Self::EbpfRingBuf => "ebpf-ringbuf",
            Self::EbpfPerf => "ebpf-perf",
            Self::Procfs => "procfs",
            Self::None => "none",
        }
    }

    pub fn is_ebpf(&self) -> bool {
        matches!(
            self,
            Self::EbpfRingBufBtf | Self::EbpfRingBuf | Self::EbpfPerf
        )
    }
}

/// Resolved process, container, and NAT peer metadata for a single flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowProcessContext {
    pub pid: u32,
    pub tid: Option<u32>,
    pub process_name: String,
    pub container_name: Option<String>,
    pub nat_peer_endpoint: Option<String>,
}

/// Parsed NAT translation entry from `/proc/net/nf_conntrack` or `ip_conntrack`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConntrackNatEntry {
    pub proto: TransportProto,
    pub orig_src: Endpoint,
    pub orig_dst: Endpoint,
    pub reply_src: Endpoint,
    pub reply_dst: Endpoint,
}

/// Adaptive collector choosing `eBPF -> /procfs -> none` automatically at startup.
pub struct HostContextCollector {
    backend: ContextBackendKind,
    ebpf: Option<EbpfSockCollector>,
    flow_cache: HashMap<FlowKey, FlowProcessContext>,
    port_cache: HashMap<(TransportProto, u16), FlowProcessContext>,
    container_id_cache: HashMap<String, String>,
    pid_container_cache: HashMap<u32, Option<String>>,
    container_ips: HashMap<String, String>,
    host_port_containers: HashMap<u16, (String, u16)>,
    nat_entries: HashMap<(TransportProto, Endpoint, Endpoint), String>,
    last_proc_scan: Option<Instant>,
    last_conntrack_scan: Option<Instant>,
}

impl HostContextCollector {
    /// Initializes the collector with automatic backend selection:
    /// 1. Linux eBPF (`wirefin_sock.bpf.o`) if available and loadable
    /// 2. `/proc/net/tcp` fallback if readable
    /// 3. `None` on non-Linux hosts or locked-down environments
    pub fn new_auto() -> Self {
        #[cfg(target_os = "linux")]
        let (backend, ebpf) = match EbpfSockCollector::try_start() {
            Ok(collector) => {
                let kind = match collector.tier() {
                    EbpfSockTier::RingBufBtf => ContextBackendKind::EbpfRingBufBtf,
                    EbpfSockTier::RingBuf => ContextBackendKind::EbpfRingBuf,
                    EbpfSockTier::PerfLegacy | EbpfSockTier::Unavailable => {
                        ContextBackendKind::EbpfPerf
                    }
                };
                (kind, Some(collector))
            }
            Err(_) => {
                if std::fs::File::open("/proc/net/tcp").is_ok() {
                    (ContextBackendKind::Procfs, None)
                } else {
                    (ContextBackendKind::None, None)
                }
            }
        };

        #[cfg(not(target_os = "linux"))]
        let (backend, ebpf) = {
            let _ = (EbpfSockCollector::try_start, EbpfSockTier::Unavailable);
            (ContextBackendKind::None, None)
        };

        #[cfg(target_os = "linux")]
        let (container_ips, host_port_containers) = scan_docker_container_catalog();
        #[cfg(not(target_os = "linux"))]
        let (container_ips, host_port_containers) = (HashMap::new(), HashMap::new());

        Self {
            backend,
            ebpf,
            flow_cache: HashMap::new(),
            port_cache: HashMap::new(),
            container_id_cache: HashMap::new(),
            pid_container_cache: HashMap::new(),
            container_ips,
            host_port_containers,
            nat_entries: HashMap::new(),
            last_proc_scan: None,
            last_conntrack_scan: None,
        }
    }

    /// Returns the active context collection backend.
    pub fn backend(&self) -> ContextBackendKind {
        self.backend
    }

    /// Returns discovered local Docker container IP -> container name mappings.
    pub fn container_ips(&self) -> &HashMap<String, String> {
        &self.container_ips
    }

    /// Returns discovered published host port -> `(container_name, container_port)` mappings.
    pub fn host_port_containers(&self) -> &HashMap<u16, (String, u16)> {
        &self.host_port_containers
    }

    /// Looks up process, container, and NAT context for `key`.
    pub fn lookup(&mut self, key: &FlowKey) -> Option<FlowProcessContext> {
        if self.backend == ContextBackendKind::None {
            return None;
        }

        if let Some(ref ebpf) = self.ebpf {
            let events = ebpf.drain_events(EBPF_DRAIN_BATCH);
            for evt in events {
                self.insert_ebpf_event(evt);
            }
        }

        let now = Instant::now();
        let should_scan_conntrack = self
            .last_conntrack_scan
            .is_none_or(|t| now.duration_since(t) >= CONNTRACK_SCAN_INTERVAL);
        if should_scan_conntrack {
            self.last_conntrack_scan = Some(now);
            self.refresh_conntrack();
        }

        let nat_peer = self.lookup_nat_peer(key);

        let mut ctx = self
            .flow_cache
            .get(key)
            .cloned()
            .or_else(|| self.port_cache.get(&(key.proto, key.client.port)).cloned())
            .or_else(|| self.port_cache.get(&(key.proto, key.server.port)).cloned());

        if ctx.is_none() && self.backend == ContextBackendKind::Procfs {
            let should_scan_proc = self
                .last_proc_scan
                .is_none_or(|t| now.duration_since(t) >= PROC_SCAN_INTERVAL);
            if should_scan_proc {
                self.last_proc_scan = Some(now);
                self.refresh_procfs();
                ctx = self
                    .flow_cache
                    .get(key)
                    .cloned()
                    .or_else(|| self.port_cache.get(&(key.proto, key.client.port)).cloned())
                    .or_else(|| self.port_cache.get(&(key.proto, key.server.port)).cloned());
            }
        }

        let fallback_container = self
            .container_ips
            .get(&key.server.ip.to_string())
            .or_else(|| self.container_ips.get(&key.client.ip.to_string()))
            .or_else(|| {
                self.host_port_containers
                    .get(&key.server.port)
                    .map(|(name, _)| name)
            })
            .cloned();

        match (ctx, nat_peer) {
            (Some(mut c), Some(nat)) => {
                if c.container_name.is_none() {
                    c.container_name = fallback_container;
                }
                c.nat_peer_endpoint = Some(nat);
                Some(c)
            }
            (Some(mut c), None) => {
                if c.container_name.is_none() {
                    c.container_name = fallback_container;
                }
                Some(c)
            }
            (None, Some(nat)) => Some(FlowProcessContext {
                pid: 0,
                tid: None,
                process_name: String::new(),
                container_name: fallback_container,
                nat_peer_endpoint: Some(nat),
            }),
            (None, None) => fallback_container.map(|cname| FlowProcessContext {
                pid: 0,
                tid: None,
                process_name: String::new(),
                container_name: Some(cname),
                nat_peer_endpoint: None,
            }),
        }
    }

    fn insert_ebpf_event(&mut self, evt: SockCtxEvent) {
        let proto = match evt.proto {
            6 => TransportProto::Tcp,
            17 => TransportProto::Udp,
            _ => return,
        };
        let key = FlowKey {
            proto,
            client: Endpoint {
                ip: evt.local_ip,
                port: evt.local_port,
            },
            server: Endpoint {
                ip: evt.remote_ip,
                port: evt.remote_port,
            },
        }
        .canonical();

        let container_name = self.resolve_container_for_pid(evt.pid);
        let ctx = FlowProcessContext {
            pid: evt.pid,
            tid: Some(evt.tid),
            process_name: evt.comm,
            container_name,
            nat_peer_endpoint: None,
        };
        self.insert_cache(key, evt.local_port, ctx);
    }

    fn insert_cache(&mut self, key: FlowKey, local_port: u16, ctx: FlowProcessContext) {
        if self.flow_cache.len() >= MAX_CACHE_ENTRIES && !self.flow_cache.contains_key(&key) {
            self.flow_cache.clear();
            self.port_cache.clear();
        }
        self.flow_cache.insert(key, ctx.clone());
        if local_port != 0 {
            self.port_cache.insert((key.proto, local_port), ctx);
        }
    }

    fn lookup_nat_peer(&self, key: &FlowKey) -> Option<String> {
        self.nat_entries
            .get(&(key.proto, key.client, key.server))
            .or_else(|| self.nat_entries.get(&(key.proto, key.server, key.client)))
            .cloned()
    }

    fn resolve_container_for_pid(&mut self, pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        if let Some(cached) = self.pid_container_cache.get(&pid) {
            return cached.clone();
        }
        let resolved = read_container_name_for_pid(pid, &mut self.container_id_cache);
        if self.pid_container_cache.len() >= MAX_CACHE_ENTRIES {
            self.pid_container_cache.clear();
        }
        self.pid_container_cache.insert(pid, resolved.clone());
        resolved
    }

    fn refresh_conntrack(&mut self) {
        let contents = std::fs::read_to_string("/proc/net/nf_conntrack")
            .or_else(|_| std::fs::read_to_string("/proc/net/ip_conntrack"));
        let Ok(contents) = contents else {
            return;
        };

        let mut next = HashMap::new();
        for line in contents.lines() {
            let Some(entry) = parse_nf_conntrack_line(line) else {
                continue;
            };
            // DNAT: orig_dst != reply_src (client dialed VIP, backend received reply_src).
            // SNAT: orig_src != reply_dst (pod sent orig_src, peer saw reply_dst).
            let orig_peer = if entry.orig_dst != entry.reply_src {
                entry.reply_src.to_string()
            } else {
                entry.reply_dst.to_string()
            };
            let reply_peer = if entry.orig_dst != entry.reply_src {
                entry.orig_dst.to_string()
            } else {
                entry.orig_src.to_string()
            };
            if next.len() >= MAX_CACHE_ENTRIES * 2 {
                break;
            }
            next.insert(
                (entry.proto, entry.orig_src, entry.orig_dst),
                orig_peer.clone(),
            );
            next.insert((entry.proto, entry.orig_dst, entry.orig_src), orig_peer);
            next.insert(
                (entry.proto, entry.reply_src, entry.reply_dst),
                reply_peer.clone(),
            );
            next.insert((entry.proto, entry.reply_dst, entry.reply_src), reply_peer);
        }
        self.nat_entries = next;
    }

    fn refresh_procfs(&mut self) {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return;
        };

        let mut inode_to_sock: HashMap<u64, (TransportProto, Endpoint, Endpoint)> = HashMap::new();
        let mut seen_netns: HashSet<String> = HashSet::new();
        let mut pids: Vec<u32> = Vec::new();

        for ent in entries.flatten() {
            let name = ent.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Ok(pid) = name_str.parse::<u32>() else {
                continue;
            };
            pids.push(pid);

            let netns_key = std::fs::read_link(format!("/proc/{pid}/ns/net"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "default".to_string());
            if !seen_netns.insert(netns_key) {
                continue;
            }

            let tables = [
                ("tcp", TransportProto::Tcp, false),
                ("tcp6", TransportProto::Tcp, true),
                ("udp", TransportProto::Udp, false),
                ("udp6", TransportProto::Udp, true),
            ];
            for (file, proto, ipv6) in tables {
                let path = format!("/proc/{pid}/net/{file}");
                if let Ok(text) = std::fs::read_to_string(&path) {
                    for (inode, local, remote) in parse_proc_net_table(&text, proto, ipv6) {
                        if inode != 0 {
                            inode_to_sock.insert(inode, (proto, local, remote));
                        }
                    }
                }
            }
        }

        if inode_to_sock.is_empty() {
            return;
        }

        for pid in pids {
            let Ok(fd_dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            let mut matched_inodes = Vec::new();
            for fd_ent in fd_dir.flatten() {
                if let Ok(target) = std::fs::read_link(fd_ent.path()) {
                    let s = target.to_string_lossy();
                    if let Some(rest) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
                        && let Ok(inode) = rest.parse::<u64>()
                        && inode_to_sock.contains_key(&inode)
                    {
                        matched_inodes.push(inode);
                    }
                }
            }
            if matched_inodes.is_empty() {
                continue;
            }

            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| format!("pid-{pid}"));
            let container_name = self.resolve_container_for_pid(pid);

            for inode in matched_inodes {
                if let Some(&(proto, local, remote)) = inode_to_sock.get(&inode) {
                    let key = FlowKey {
                        proto,
                        client: local,
                        server: remote,
                    }
                    .canonical();
                    let ctx = FlowProcessContext {
                        pid,
                        tid: None,
                        process_name: comm.clone(),
                        container_name: container_name.clone(),
                        nat_peer_endpoint: None,
                    };
                    self.insert_cache(key, local.port, ctx);
                }
            }
        }
    }
}

fn read_container_name_for_pid(pid: u32, id_cache: &mut HashMap<String, String>) -> Option<String> {
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let cid = extract_container_id_from_cgroup(&cgroup)?;
    if let Some(name) = id_cache.get(&cid) {
        return Some(name.clone());
    }

    let config_path = format!("/var/lib/docker/containers/{cid}/config.v2.json");
    let resolved = std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|json| extract_docker_container_name_from_config(&json))
        .or_else(|| read_env_container_name(pid))
        .unwrap_or_else(|| cid.chars().take(12).collect());

    if id_cache.len() >= 1024 {
        id_cache.clear();
    }
    id_cache.insert(cid, resolved.clone());
    Some(resolved)
}

fn read_env_container_name(pid: u32) -> Option<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    let mut hostname: Option<String> = None;
    for entry in bytes.split(|&b| b == 0) {
        let Ok(kv) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(v) = kv.strip_prefix("SERVICE_NAME=")
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_string());
        }
        if let Some(v) = kv.strip_prefix("K8S_POD_NAME=")
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_string());
        }
        if let Some(v) = kv.strip_prefix("HOSTNAME=")
            && !v.trim().is_empty()
        {
            hostname = Some(v.trim().to_string());
        }
    }
    hostname
}

/// Parses Linux `/proc/net/{tcp,tcp6,udp,udp6}` table contents into `(inode, local, remote)` rows.
pub fn parse_proc_net_table(
    contents: &str,
    proto: TransportProto,
    ipv6: bool,
) -> Vec<(u64, Endpoint, Endpoint)> {
    let _ = proto;
    let mut out = Vec::new();
    for line in contents.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some(local) = parse_proc_endpoint(cols[1], ipv6) else {
            continue;
        };
        let Some(remote) = parse_proc_endpoint(cols[2], ipv6) else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        out.push((inode, local, remote));
    }
    out
}

fn parse_proc_endpoint(token: &str, ipv6: bool) -> Option<Endpoint> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if ipv6 {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = &ip_hex[i * 8..(i + 1) * 8];
            let word = u32::from_str_radix(chunk, 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        let [a, b, c, d] = word.to_le_bytes();
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    };
    Some(Endpoint { ip, port })
}

/// Extracts a 64-character hex container ID from Linux `/proc/<pid>/cgroup` contents.
///
/// Supports Docker cgroup v1 (`/docker/<id>`), systemd (`docker-<id>.scope`),
/// containerd (`cri-containerd-<id>.scope`), and Kubernetes (`kubepods/.../<id>`).
pub fn extract_container_id_from_cgroup(cgroup_contents: &str) -> Option<String> {
    for line in cgroup_contents.lines() {
        let Some((_, path)) = line.rsplit_once(':') else {
            continue;
        };
        for seg in path.split('/') {
            let trimmed = seg.strip_suffix(".scope").unwrap_or(seg);
            let candidate = trimmed
                .strip_prefix("docker-")
                .or_else(|| trimmed.strip_prefix("cri-containerd-"))
                .or_else(|| trimmed.strip_prefix("containerd-"))
                .or_else(|| trimmed.strip_prefix("crio-"))
                .unwrap_or(trimmed);
            if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(candidate.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Extracts the container name from Docker's `config.v2.json` (`"Name": "/foo"` -> `"foo"`).
pub fn extract_docker_container_name_from_config(config_json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(config_json).ok()?;
    let raw = val.get("Name")?.as_str()?;
    let cleaned = raw.trim().trim_start_matches('/');
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

/// Parses a single `/proc/net/nf_conntrack` (or `ip_conntrack`) line and returns `Some` ONLY
/// when DNAT or SNAT translation is present (`orig_dst != reply_src || orig_src != reply_dst`).
pub fn parse_nf_conntrack_line(line: &str) -> Option<ConntrackNatEntry> {
    let mut proto: Option<TransportProto> = None;
    let mut srcs: Vec<IpAddr> = Vec::new();
    let mut dsts: Vec<IpAddr> = Vec::new();
    let mut sports: Vec<u16> = Vec::new();
    let mut dports: Vec<u16> = Vec::new();

    for tok in line.split_whitespace() {
        if proto.is_none() {
            match tok {
                "tcp" => proto = Some(TransportProto::Tcp),
                "udp" => proto = Some(TransportProto::Udp),
                _ => {}
            }
        }
        if let Some(v) = tok.strip_prefix("src=") {
            if let Ok(ip) = v.parse::<IpAddr>() {
                srcs.push(ip);
            }
        } else if let Some(v) = tok.strip_prefix("dst=") {
            if let Ok(ip) = v.parse::<IpAddr>() {
                dsts.push(ip);
            }
        } else if let Some(v) = tok.strip_prefix("sport=") {
            if let Ok(p) = v.parse::<u16>() {
                sports.push(p);
            }
        } else if let Some(v) = tok.strip_prefix("dport=")
            && let Ok(p) = v.parse::<u16>()
        {
            dports.push(p);
        }
    }

    let proto = proto?;
    if srcs.len() < 2 || dsts.len() < 2 || sports.len() < 2 || dports.len() < 2 {
        return None;
    }
    let orig_src = Endpoint {
        ip: srcs[0],
        port: sports[0],
    };
    let orig_dst = Endpoint {
        ip: dsts[0],
        port: dports[0],
    };
    let reply_src = Endpoint {
        ip: srcs[1],
        port: sports[1],
    };
    let reply_dst = Endpoint {
        ip: dsts[1],
        port: dports[1],
    };

    if orig_dst == reply_src && orig_src == reply_dst {
        return None;
    }

    Some(ConntrackNatEntry {
        proto,
        orig_src,
        orig_dst,
        reply_src,
        reply_dst,
    })
}

/// Extracts container name, active bridge/overlay IPs, and published `(host_port, container_port)`
/// bindings from a Docker `config.v2.json` file. Returns `None` for non-running containers.
pub fn parse_docker_config_v2_catalog(
    json: &str,
) -> Option<(String, Vec<String>, Vec<(u16, u16)>)> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    let running = val
        .get("State")
        .and_then(|s| s.get("Running"))
        .and_then(|r| r.as_bool())
        .unwrap_or(true);
    if !running {
        return None;
    }
    let raw_name = val.get("Name")?.as_str()?.trim().trim_start_matches('/');
    if raw_name.is_empty() {
        return None;
    }
    let name = raw_name.to_string();
    let mut ips: Vec<String> = Vec::new();
    let mut port_bindings: Vec<(u16, u16)> = Vec::new();

    if let Some(ns) = val.get("NetworkSettings") {
        if let Some(nets) = ns.get("Networks").and_then(|n| n.as_object()) {
            for net in nets.values() {
                if let Some(ip) = net.get("IPAddress").and_then(|v| v.as_str()) {
                    let ip = ip.trim();
                    if !ip.is_empty() && !ips.iter().any(|x| x == ip) {
                        ips.push(ip.to_string());
                    }
                }
                if let Some(ip6) = net.get("GlobalIPv6Address").and_then(|v| v.as_str()) {
                    let ip6 = ip6.trim();
                    if !ip6.is_empty() && !ips.iter().any(|x| x == ip6) {
                        ips.push(ip6.to_string());
                    }
                }
            }
        }
        if let Some(ports) = ns.get("Ports").and_then(|p| p.as_object()) {
            for (cport_key, host_list) in ports {
                let cport: u16 = cport_key
                    .split('/')
                    .next()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(0);
                if cport == 0 {
                    continue;
                }
                if let Some(arr) = host_list.as_array() {
                    for binding in arr {
                        if let Some(hport) = binding
                            .get("HostPort")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.trim().parse::<u16>().ok())
                            && hport > 0
                        {
                            port_bindings.push((hport, cport));
                        }
                    }
                }
            }
        }
    }

    if ips.is_empty() && port_bindings.is_empty() {
        return None;
    }
    Some((name, ips, port_bindings))
}

/// Scans `/var/lib/docker/containers/*/config.v2.json` directly (zero subprocesses) to build
/// host-local `ip -> container_name` and `host_port -> (container_name, container_port)` tables.
#[cfg(target_os = "linux")]
pub fn scan_docker_container_catalog() -> (HashMap<String, String>, HashMap<u16, (String, u16)>) {
    let mut ip_map = HashMap::new();
    let mut port_map = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/var/lib/docker/containers") else {
        return (ip_map, port_map);
    };
    for entry in entries.flatten().take(512) {
        let cfg_path = entry.path().join("config.v2.json");
        let Ok(json) = std::fs::read_to_string(cfg_path) else {
            continue;
        };
        if let Some((name, ips, ports)) = parse_docker_config_v2_catalog(&json) {
            for ip in ips {
                ip_map.entry(ip).or_insert_with(|| name.clone());
            }
            for (hport, cport) in ports {
                port_map
                    .entry(hport)
                    .or_insert_with(|| (name.clone(), cport));
            }
        }
    }
    (ip_map, port_map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_net_table_ipv4() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 1B001BAC:C822 D70028C0:18EB 01 00000000:00000000 02:00000041 00000000     0        0 54321 2 0000000000000000 20 4 30 10 -1
   1: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
";
        let rows = parse_proc_net_table(sample, TransportProto::Tcp, false);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, 54321);
        assert_eq!(rows[0].1.ip, IpAddr::V4(Ipv4Addr::new(172, 27, 0, 27)));
        assert_eq!(rows[0].1.port, 0xC822);
        assert_eq!(rows[0].2.ip, IpAddr::V4(Ipv4Addr::new(192, 40, 0, 215)));
        assert_eq!(rows[0].2.port, 0x18EB);
        assert_eq!(rows[1].0, 12345);
        assert_eq!(rows[1].1.ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(rows[1].1.port, 80);
    }

    #[test]
    fn parse_proc_net_table_ipv6() {
        let sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 0000000000000000FFFF0000D70028C0:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 98765
";
        let rows = parse_proc_net_table(sample, TransportProto::Tcp, true);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, 98765);
        assert_eq!(rows[0].1.ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(rows[0].1.port, 8080);
        assert_eq!(
            rows[0].2.ip,
            IpAddr::V6(Ipv4Addr::new(192, 40, 0, 215).to_ipv6_mapped())
        );
        assert_eq!(rows[0].2.port, 40000);
    }

    #[test]
    fn extract_container_id_from_cgroup_variants() {
        let id = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        assert_eq!(
            extract_container_id_from_cgroup(&format!("12:pids:/docker/{id}\n")).as_deref(),
            Some(id)
        );
        assert_eq!(
            extract_container_id_from_cgroup(&format!("0::/system.slice/docker-{id}.scope\n"))
                .as_deref(),
            Some(id)
        );
        assert_eq!(
            extract_container_id_from_cgroup(&format!(
                "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-{id}.scope\n"
            ))
            .as_deref(),
            Some(id)
        );
        assert_eq!(
            extract_container_id_from_cgroup("0::/user.slice/user-1000.slice/session-1.scope\n"),
            None
        );
    }

    #[test]
    fn extract_docker_container_name_from_config_parses_name() {
        let json = r#"{"ID":"abc","Name":"/wirefin-redis-primary","State":{}}"#;
        assert_eq!(
            extract_docker_container_name_from_config(json).as_deref(),
            Some("wirefin-redis-primary")
        );
        assert_eq!(extract_docker_container_name_from_config("{}"), None);
        assert_eq!(extract_docker_container_name_from_config("not json"), None);
    }

    #[test]
    fn parse_docker_config_v2_catalog_extracts_ips_and_ports() {
        let running = r#"{
            "Name": "/nacos-server",
            "State": { "Running": true },
            "NetworkSettings": {
                "Networks": {
                    "ops_net": { "IPAddress": "172.27.0.3" }
                },
                "Ports": {
                    "8848/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8848"}],
                    "9848/tcp": [{"HostIp": "0.0.0.0", "HostPort": "9848"}]
                }
            }
        }"#;
        let (name, ips, ports) = parse_docker_config_v2_catalog(running).expect("running");
        assert_eq!(name, "nacos-server");
        assert_eq!(ips, vec!["172.27.0.3"]);
        assert!(ports.contains(&(8848, 8848)));
        assert!(ports.contains(&(9848, 9848)));

        let stopped = r#"{
            "Name": "/old-nacos",
            "State": { "Running": false },
            "NetworkSettings": { "Networks": { "ops_net": { "IPAddress": "172.27.0.3" } } }
        }"#;
        assert!(parse_docker_config_v2_catalog(stopped).is_none());
    }

    #[test]
    fn parse_nf_conntrack_line_handles_dnat_snat_and_skips_direct() {
        let dnat = "ipv4     2 tcp      6 431999 ESTABLISHED src=192.40.0.222 dst=192.40.0.232 sport=51000 dport=8080 src=172.27.0.27 dst=192.40.0.222 sport=8080 dport=51000 [ASSURED] mark=0 use=1";
        let parsed = parse_nf_conntrack_line(dnat).expect("dnat entry");
        assert_eq!(parsed.proto, TransportProto::Tcp);
        assert_eq!(
            parsed.orig_dst,
            Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(192, 40, 0, 232)),
                port: 8080
            }
        );
        assert_eq!(
            parsed.reply_src,
            Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(172, 27, 0, 27)),
                port: 8080
            }
        );

        let snat = "ipv4     2 udp      17 29 src=172.27.0.27 dst=8.8.8.8 sport=40000 dport=53 src=8.8.8.8 dst=192.40.0.232 sport=53 dport=40001 mark=0 use=1";
        let parsed_snat = parse_nf_conntrack_line(snat).expect("snat entry");
        assert_eq!(parsed_snat.proto, TransportProto::Udp);
        assert_eq!(
            parsed_snat.reply_dst,
            Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(192, 40, 0, 232)),
                port: 40001
            }
        );

        let direct = "ipv4     2 tcp      6 431999 ESTABLISHED src=192.40.0.219 dst=192.40.0.215 sport=40636 dport=6379 src=192.40.0.215 dst=192.40.0.219 sport=6379 dport=40636 [ASSURED] mark=0 use=1";
        assert!(parse_nf_conntrack_line(direct).is_none());
    }
}
