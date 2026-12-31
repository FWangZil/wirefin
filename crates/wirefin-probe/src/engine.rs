//! Bounded-memory flow dissection engine for `wirefin-probe`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use wirefin_analyzer::{analyze_packets, write_pcapng};
use wirefin_core::{AppProto, FlowChain, FlowKey, RawPacket, Severity, TransportProto};
use wirefin_protocol::{
    CaptureDedupKey, IntraNodeDedupWindow, TxSeverity, dissect_protocol_streams,
    extract_flow_tuple, reassemble_flow_streams,
};

use crate::context::{FlowProcessContext, HostContextCollector};
use crate::protocol::{
    FlowRawFrame, FlowRawStatus, PROTOCOL_VERSION, ProbeEventBatch, ProbeFindingDto,
    ProbeFlowDelta, ProbeHello, ProbeMode, ProbeStats, ProbeTraceDto, ProbeTxDto, gzip_bytes,
};
use crate::ring::PacketRingBuffer;

const MAX_TX_SUMMARIES_PER_FLOW: usize = 8;
const MAX_RING_MB: usize = 128;
/// Wrapping TCP sequence lookback threshold (16 MiB) for O(1) late retransmission tracking.
const LATE_RETRANS_WINDOW_BYTES: u32 = 16 * 1024 * 1024;

/// Reads Linux `MemAvailable` in MiB from `/proc/meminfo` using pure `std::fs`.
pub fn read_linux_mem_available_mb() -> Option<u64> {
    let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

/// Writes `1000` to `/proc/self/oom_score_adj` so the kernel kills the probe before host services.
///
/// Returns `false` on non-Linux hosts or if permission is denied.
pub fn try_apply_oom_score_adj() -> bool {
    std::fs::write("/proc/self/oom_score_adj", "1000").is_ok()
}

/// Resolves `(effective_mode, ring_cap_bytes, max_flows)` from requested mode and memory budget.
pub fn resolve_effective_mode(
    requested: ProbeMode,
    mem_avail_mb: Option<u64>,
    ring_mb_override: Option<usize>,
) -> (ProbeMode, usize, usize) {
    let mib = |n: usize| n.min(MAX_RING_MB).saturating_mul(1024 * 1024);
    match requested {
        ProbeMode::Auto => match mem_avail_mb {
            Some(mb) if mb < 256 => (ProbeMode::EventsOnly, 0, 2048),
            Some(mb) if mb < 1024 => {
                let ring_bytes = mib(ring_mb_override.unwrap_or(16));
                (ProbeMode::Anomaly, ring_bytes, 4096)
            }
            _ => {
                let ring_bytes = mib(ring_mb_override.unwrap_or(32));
                (ProbeMode::Full, ring_bytes, 8192)
            }
        },
        ProbeMode::Full => (ProbeMode::Full, mib(ring_mb_override.unwrap_or(32)), 8192),
        ProbeMode::Anomaly => (
            ProbeMode::Anomaly,
            mib(ring_mb_override.unwrap_or(16)),
            4096,
        ),
        ProbeMode::EventsOnly => (ProbeMode::EventsOnly, 0, 2048),
    }
}

/// Configuration for [`ProbeEngine`].
#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub node: String,
    pub mode: ProbeMode,
    pub ring_mb: Option<usize>,
    pub max_flows: Option<usize>,
    pub flush_ms: u64,
    pub stats_ms: u64,
    pub max_window_packets: usize,
    pub max_window_bytes: usize,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            node: "remote".to_string(),
            mode: ProbeMode::Auto,
            ring_mb: None,
            max_flows: None,
            flush_ms: 500,
            stats_ms: 1000,
            max_window_packets: 48,
            max_window_bytes: 128 * 1024,
        }
    }
}

struct FlowEntry {
    flow_id: u64,
    key: FlowKey,
    proto: TransportProto,
    start_ns: u64,
    end_ns: u64,
    packet_count: u64,
    byte_count: u64,
    closed: bool,
    /// Set whenever counters, timestamps, or L4 flags changed since the last flush.
    meta_dirty: bool,
    /// Set ONLY when a new packet was added into `window`, triggering L7 re-dissection.
    window_dirty: bool,
    /// Set once `window` reaches packet/byte cap so hot flows stay on the O(1) fast path.
    window_frozen: bool,
    /// True if a TCP RST arrived after `window` froze (ensures late resets are never missed).
    saw_late_rst: bool,
    /// Lightweight per-direction highest TCP `seq + payload_len` for O(1) late retransmission detection.
    max_tcp_end_seq: [Option<u32>; 2],
    /// TCP retransmissions observed after `window` froze.
    late_retrans_count: u32,
    /// Per-flow zero-allocation dedup window for Linux `-i any` (`veth`/`bridge`/`eth0`/`lo`).
    dedup: IntraNodeDedupWindow,
    last_update_seq: u64,
    window: Vec<RawPacket>,
    window_bytes: usize,
    /// Cached L7 dissection result reused across flushes once `window_dirty` is false.
    cached_delta: Option<ProbeFlowDelta>,
    cached_anomaly: bool,
    anomaly_committed: bool,
    proc_ctx: Option<FlowProcessContext>,
}

/// Streaming bounded-memory dissection engine powering `wirefin-probe`.
pub struct ProbeEngine {
    config: ProbeConfig,
    effective_mode: ProbeMode,
    mem_available_mb: Option<u64>,
    max_flows: usize,
    ring: PacketRingBuffer,
    flows: HashMap<FlowKey, FlowEntry>,
    context: HostContextCollector,
    next_flow_id: u64,
    update_clock: u64,
    batch_seq: u64,
    pending_removed_flow_ids: VecDeque<u64>,
    started_at: Instant,
    raw_packets_in: u64,
    raw_bytes_in: u64,
    wire_bytes_out: u64,
    dropped_packets: u64,
    evicted_flows: u64,
}

impl ProbeEngine {
    /// Creates a new engine, probing Linux `MemAvailable` automatically.
    pub fn new(config: ProbeConfig) -> Self {
        let mem_available_mb = read_linux_mem_available_mb();
        Self::with_mem_available(config, mem_available_mb)
    }

    /// Creates a new engine with an explicit `mem_available_mb` override (useful for tests).
    pub fn with_mem_available(config: ProbeConfig, mem_available_mb: Option<u64>) -> Self {
        let (effective_mode, ring_cap_bytes, default_max_flows) =
            resolve_effective_mode(config.mode, mem_available_mb, config.ring_mb);
        let max_flows = config.max_flows.unwrap_or(default_max_flows).max(1);
        Self {
            config,
            effective_mode,
            mem_available_mb,
            max_flows,
            ring: PacketRingBuffer::new(ring_cap_bytes),
            flows: HashMap::new(),
            context: HostContextCollector::new_auto(),
            next_flow_id: 1,
            update_clock: 1,
            batch_seq: 0,
            pending_removed_flow_ids: VecDeque::new(),
            started_at: Instant::now(),
            raw_packets_in: 0,
            raw_bytes_in: 0,
            wire_bytes_out: 0,
            dropped_packets: 0,
            evicted_flows: 0,
        }
    }

    pub fn effective_mode(&self) -> ProbeMode {
        self.effective_mode
    }

    pub fn max_flows(&self) -> usize {
        self.max_flows
    }

    pub fn ring_cap_bytes(&self) -> usize {
        self.ring.cap_bytes()
    }

    pub fn node(&self) -> &str {
        &self.config.node
    }

    pub fn record_wire_bytes(&mut self, bytes: usize) {
        self.wire_bytes_out = self.wire_bytes_out.saturating_add(bytes as u64);
    }

    pub fn record_dropped_packets(&mut self, count: u64) {
        self.dropped_packets = self.dropped_packets.saturating_add(count);
    }

    /// Builds the initial [`ProbeHello`] message for this engine.
    pub fn hello(&self, pid: u32, oom_adj_applied: bool, hostname: String) -> ProbeHello {
        ProbeHello {
            version: PROTOCOL_VERSION,
            probe_version: env!("CARGO_PKG_VERSION").to_string(),
            hostname,
            node: self.config.node.clone(),
            mem_available_mb: self.mem_available_mb,
            ring_cap_bytes: self.ring.cap_bytes(),
            max_flows: self.max_flows,
            effective_mode: self.effective_mode,
            pid,
            oom_adj_applied,
            context_backend: self.context.backend().as_str().to_string(),
            container_ips: self.context.container_ips().clone(),
            host_port_containers: self.context.host_port_containers().clone(),
        }
    }

    /// Returns a snapshot of current telemetry counters.
    pub fn stats(&self) -> ProbeStats {
        ProbeStats {
            raw_packets_in: self.raw_packets_in,
            raw_bytes_in: self.raw_bytes_in,
            wire_bytes_out: self.wire_bytes_out,
            dropped_packets: self.dropped_packets,
            evicted_flows: self.evicted_flows,
            evicted_ring_packets: self.ring.evicted_packets(),
            active_flows: self.flows.len(),
            ring_used_bytes: self.ring.used_bytes(),
            ring_cap_bytes: self.ring.cap_bytes(),
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
        }
    }

    /// Ingests a single raw packet into the bounded flow table and (if enabled) ring buffer.
    ///
    /// Uses the zero-allocation [`extract_flow_tuple`] fast path and avoids cloning the node
    /// string on hot-path ring packets; `capture_node` is stamped lazily on the bounded
    /// dissection window and on-demand `fetch_flow` exports.
    pub fn ingest(&mut self, pkt: RawPacket) {
        self.raw_packets_in = self.raw_packets_in.saturating_add(1);
        self.raw_bytes_in = self.raw_bytes_in.saturating_add(pkt.data.len() as u64);

        let Some(tuple) = extract_flow_tuple(&pkt.data, pkt.link_type) else {
            return;
        };
        let key = FlowKey {
            proto: tuple.transport,
            client: tuple.src,
            server: tuple.dst,
        }
        .canonical();

        let is_rst = tuple.tcp_flags.is_some_and(|f| f.rst());
        let is_fin = tuple.tcp_flags.is_some_and(|f| f.fin());

        if !self.flows.contains_key(&key) {
            while self.flows.len() >= self.max_flows {
                self.evict_lru_flow();
            }
            let flow_id = self.next_flow_id;
            self.next_flow_id = self.next_flow_id.saturating_add(1);
            let entry = FlowEntry {
                flow_id,
                key,
                proto: tuple.transport,
                start_ns: pkt.timestamp_ns,
                end_ns: pkt.timestamp_ns,
                packet_count: 0,
                byte_count: 0,
                closed: false,
                meta_dirty: true,
                window_dirty: false,
                window_frozen: false,
                saw_late_rst: false,
                max_tcp_end_seq: [None, None],
                late_retrans_count: 0,
                dedup: IntraNodeDedupWindow::new(),
                last_update_seq: 0,
                window: Vec::new(),
                window_bytes: 0,
                cached_delta: None,
                cached_anomaly: false,
                anomaly_committed: false,
                proc_ctx: None,
            };
            self.flows.insert(key, entry);
        }

        let seq = self.update_clock;
        self.update_clock = self.update_clock.saturating_add(1);
        let dir_idx = usize::from(tuple.src != key.client);

        let (flow_id, should_commit_rst, already_committed) = {
            let entry = self.flows.get_mut(&key).expect("flow just inserted");
            if let Some(dkey) = CaptureDedupKey::from_packet(&pkt.data, pkt.link_type)
                && entry.dedup.check_and_record(pkt.timestamp_ns, dkey)
            {
                return;
            }
            if pkt.timestamp_ns < entry.start_ns || entry.packet_count == 0 {
                entry.start_ns = pkt.timestamp_ns;
            }
            if pkt.timestamp_ns > entry.end_ns {
                entry.end_ns = pkt.timestamp_ns;
            }
            entry.packet_count = entry.packet_count.saturating_add(1);
            entry.byte_count = entry.byte_count.saturating_add(pkt.wire_len as u64);
            if is_rst || is_fin {
                entry.closed = true;
            }
            entry.meta_dirty = true;
            entry.last_update_seq = seq;

            let pkt_len = pkt.data.len();
            let was_frozen = entry.window_frozen;
            if !was_frozen {
                if entry.window.len() < self.config.max_window_packets
                    && entry.window_bytes.saturating_add(pkt_len) <= self.config.max_window_bytes
                {
                    let mut wp = pkt.clone();
                    if wp.capture_node.is_none() {
                        wp.capture_node = Some(self.config.node.clone());
                    }
                    entry.window_bytes = entry.window_bytes.saturating_add(pkt_len);
                    entry.window.push(wp);
                    entry.window_dirty = true;
                    if entry.window.len() >= self.config.max_window_packets
                        || entry.window_bytes >= self.config.max_window_bytes
                    {
                        entry.window_frozen = true;
                    }
                } else {
                    entry.window_frozen = true;
                }
            } else if is_rst {
                // Window is already full: track late TCP resets in O(1) without re-dissecting.
                entry.saw_late_rst = true;
            }

            // Maintain per-direction TCP sequence watermark across all packets; count late
            // retransmissions once the window has frozen so long-lived flows stay accurate.
            if let Some(tcp_seq) = tuple.tcp_seq
                && tuple.tcp_payload_len > 0
            {
                let seg_end = tcp_seq.wrapping_add(tuple.tcp_payload_len);
                match entry.max_tcp_end_seq[dir_idx] {
                    Some(prev_max) => {
                        if was_frozen {
                            let behind = prev_max.wrapping_sub(tcp_seq);
                            if behind > 0 && behind < LATE_RETRANS_WINDOW_BYTES {
                                entry.late_retrans_count =
                                    entry.late_retrans_count.saturating_add(1);
                            }
                        }
                        let advance = seg_end.wrapping_sub(prev_max);
                        if advance > 0 && advance < (1u32 << 31) {
                            entry.max_tcp_end_seq[dir_idx] = Some(seg_end);
                        }
                    }
                    None => {
                        entry.max_tcp_end_seq[dir_idx] = Some(seg_end);
                    }
                }
            }

            let commit_rst =
                self.effective_mode == ProbeMode::Anomaly && !entry.anomaly_committed && is_rst;
            if commit_rst {
                entry.anomaly_committed = true;
            }
            (entry.flow_id, commit_rst, entry.anomaly_committed)
        };

        match self.effective_mode {
            ProbeMode::Full => {
                self.ring.push(flow_id, pkt);
            }
            ProbeMode::Anomaly => {
                if should_commit_rst {
                    if let Some(entry) = self.flows.get_mut(&key) {
                        for wp in &entry.window {
                            self.ring.push(flow_id, wp.clone());
                        }
                        if entry.window_frozen && entry.cached_delta.is_some() {
                            entry.window.clear();
                            entry.window.shrink_to_fit();
                        }
                    }
                    // Also push current packet if it didn't fit in the window.
                    self.ring.push(flow_id, pkt);
                } else if already_committed {
                    self.ring.push(flow_id, pkt);
                }
            }
            ProbeMode::EventsOnly | ProbeMode::Auto => {}
        }
    }

    /// Emits an incremental batch for dirty flows.
    ///
    /// Full L2-L7 dissection runs ONLY when a flow's bounded window received new packets
    /// (`window_dirty`). Once the window freezes, subsequent flushes reuse `cached_delta` in O(1),
    /// updating counters, timestamps, `has_raw`, and late L4 anomaly signals without re-parsing.
    pub fn flush_batch(&mut self) -> Option<ProbeEventBatch> {
        let dirty_keys: Vec<FlowKey> = self
            .flows
            .iter()
            .filter_map(|(k, e)| (e.meta_dirty || e.window_dirty).then_some(*k))
            .collect();

        if dirty_keys.is_empty() && self.pending_removed_flow_ids.is_empty() {
            return None;
        }

        let mut deltas = Vec::with_capacity(dirty_keys.len());
        for key in dirty_keys {
            let Some(entry) = self.flows.get_mut(&key) else {
                continue;
            };
            entry.meta_dirty = false;
            if entry.proc_ctx.is_none() {
                entry.proc_ctx = self.context.lookup(&entry.key);
            }

            if entry.window_dirty || entry.cached_delta.is_none() {
                entry.window_dirty = false;
                let chains = if entry.window.is_empty() {
                    Vec::new()
                } else {
                    analyze_packets(&entry.window)
                };

                let (base_delta, is_anomaly) =
                    build_flow_delta(entry, chains.first(), self.ring.has_flow(entry.flow_id));
                entry.cached_delta = Some(base_delta);
                entry.cached_anomaly = is_anomaly;

                if self.effective_mode == ProbeMode::Anomaly
                    && !entry.anomaly_committed
                    && is_anomaly
                {
                    entry.anomaly_committed = true;
                    for wp in &entry.window {
                        self.ring.push(entry.flow_id, wp.clone());
                    }
                }

                // Release duplicate window packet references once frozen & no longer needed for
                // deferred anomaly commits (reclaims RAM in Full and EventsOnly modes).
                if entry.window_frozen
                    && (self.effective_mode != ProbeMode::Anomaly || entry.anomaly_committed)
                    && !entry.window.is_empty()
                {
                    entry.window.clear();
                    entry.window.shrink_to_fit();
                }
            } else if self.effective_mode == ProbeMode::Anomaly
                && !entry.anomaly_committed
                && (entry.saw_late_rst || entry.late_retrans_count > 0)
            {
                entry.anomaly_committed = true;
                for wp in &entry.window {
                    self.ring.push(entry.flow_id, wp.clone());
                }
                entry.window.clear();
                entry.window.shrink_to_fit();
            }

            let mut delta = entry
                .cached_delta
                .clone()
                .expect("cached_delta populated above");
            delta.start_ns = entry.start_ns;
            delta.end_ns = entry.end_ns;
            delta.packet_count = entry.packet_count;
            delta.byte_count = entry.byte_count;
            delta.closed = entry.closed;
            delta.has_raw = self.ring.has_flow(entry.flow_id);
            if let Some(ref pctx) = entry.proc_ctx {
                delta.pid = (pctx.pid != 0).then_some(pctx.pid);
                delta.tid = pctx.tid;
                delta.process_name =
                    (!pctx.process_name.is_empty()).then(|| pctx.process_name.clone());
                delta.container_name = pctx.container_name.clone();
                delta.nat_peer_endpoint = pctx.nat_peer_endpoint.clone();
                if let Some(ref cname) = delta.container_name
                    && is_bare_ip_or_socket_addr(&delta.service_name)
                {
                    delta.service_name = cname.clone();
                }
            }

            if entry.late_retrans_count > 0 {
                let total_retrans = delta.retrans_count.saturating_add(entry.late_retrans_count);
                delta.retrans_count = total_retrans;
                if let Some(existing) = delta
                    .findings
                    .iter_mut()
                    .find(|f| f.category == "tcp_retrans")
                {
                    existing.message = format!("{total_retrans} TCP retransmission(s)");
                } else {
                    delta.findings.push(ProbeFindingDto {
                        severity: "warn".to_string(),
                        category: "tcp_retrans".to_string(),
                        message: format!("{total_retrans} TCP retransmission(s)"),
                        packet_no: None,
                    });
                }
                if delta.severity == "ok" {
                    delta.severity = "warn".to_string();
                }
            }

            if entry.saw_late_rst {
                delta.severity = "error".to_string();
                if delta.flag_text.is_none() {
                    delta.flag_text = Some("TCP RST".to_string());
                }
                if !delta.findings.iter().any(|f| {
                    f.category == "break_event" && f.message.contains("RST")
                        || f.category == "tcp_rst"
                }) {
                    delta.findings.push(ProbeFindingDto {
                        severity: "error".to_string(),
                        category: "tcp_rst".to_string(),
                        message: "Connection reset by peer (TCP RST)".to_string(),
                        packet_no: None,
                    });
                }
            }

            deltas.push(delta);
        }

        deltas.sort_by_key(|d| d.flow_id);
        let removed_flow_ids: Vec<u64> = self.pending_removed_flow_ids.drain(..).collect();

        self.batch_seq = self.batch_seq.saturating_add(1);
        Some(ProbeEventBatch {
            seq: self.batch_seq,
            node: self.config.node.clone(),
            deltas,
            removed_flow_ids,
        })
    }

    /// Exports buffered raw packets for `flow_id` as a gzip-compressed `.pcapng` frame.
    pub fn fetch_flow(&self, req_id: u64, flow_id: u64) -> FlowRawFrame {
        let (status, mut packets) = self.ring.export_flow_packets(flow_id);
        if status != FlowRawStatus::Ok || packets.is_empty() {
            return FlowRawFrame {
                req_id,
                flow_id,
                status,
                packet_count: 0,
                pcapng_gz: Vec::new(),
            };
        }
        // Lazily stamp capture_node so hot-path ingest never allocates a per-packet String.
        for pkt in &mut packets {
            if pkt.capture_node.is_none() {
                pkt.capture_node = Some(self.config.node.clone());
            }
        }
        let pcapng = write_pcapng(&packets);
        let pcapng_gz = gzip_bytes(&pcapng).unwrap_or_default();
        FlowRawFrame {
            req_id,
            flow_id,
            status: FlowRawStatus::Ok,
            packet_count: packets.len() as u32,
            pcapng_gz,
        }
    }

    fn evict_lru_flow(&mut self) {
        let oldest_key = self
            .flows
            .iter()
            .min_by_key(|(_, e)| e.last_update_seq)
            .map(|(k, _)| *k);
        if let Some(key) = oldest_key
            && let Some(evicted) = self.flows.remove(&key)
        {
            self.evicted_flows = self.evicted_flows.saturating_add(1);
            self.pending_removed_flow_ids.push_back(evicted.flow_id);
        }
    }
}

fn severity_str(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warn => "warn",
        Severity::Ok => "ok",
    }
}

fn tx_severity_str(s: TxSeverity) -> &'static str {
    match s {
        TxSeverity::Error => "error",
        TxSeverity::Warn => "warn",
        TxSeverity::Ok => "ok",
    }
}

fn build_flow_delta(
    entry: &FlowEntry,
    chain_opt: Option<&FlowChain>,
    has_raw: bool,
) -> (ProbeFlowDelta, bool) {
    let Some(chain) = chain_opt else {
        let delta = ProbeFlowDelta {
            flow_id: entry.flow_id,
            proto: entry.proto.to_string(),
            client_ip: entry.key.client.ip.to_string(),
            client_port: entry.key.client.port,
            server_ip: entry.key.server.ip.to_string(),
            server_port: entry.key.server.port,
            app_proto: entry.proto.to_string(),
            service_name: entry.key.server.ip.to_string(),
            title: format!("{} -> {}", entry.key.client, entry.key.server),
            severity: "ok".to_string(),
            flag_text: None,
            start_ns: entry.start_ns,
            end_ns: entry.end_ns,
            packet_count: entry.packet_count,
            byte_count: entry.byte_count,
            retrans_count: 0,
            traces: Vec::new(),
            txs: Vec::new(),
            findings: Vec::new(),
            has_raw,
            closed: entry.closed,
            pid: None,
            tid: None,
            process_name: None,
            container_name: None,
            nat_peer_endpoint: None,
        };
        return (delta, false);
    };

    let sev = severity_str(chain.severity);
    let target_addr = Some(chain.key.server.to_string());
    let traces: Vec<ProbeTraceDto> = chain
        .traces
        .iter()
        .map(|t| ProbeTraceDto {
            format: t.format.code().to_string(),
            trace_id: t.trace_id.clone(),
            span_id: t.span_id.clone(),
            parent_span_id: t.parent_span_id.clone(),
            parent_service: t.parent_service.clone(),
            parent_endpoint: t.parent_endpoint.clone(),
            target_addr: target_addr.clone(),
            sampled: t.sampled,
        })
        .collect();

    let (retrans_count, stream_txs) = match chain.key.proto {
        TransportProto::Tcp | TransportProto::Udp => {
            let streams = reassemble_flow_streams(chain);
            let retrans = streams
                .outbound
                .retransmit_count
                .saturating_add(streams.inbound.retransmit_count) as u32;
            // Skip cleartext L7 stream detectors on encrypted TLS/HTTPS/SSH streams (no keylog in probe).
            let is_encrypted_stream = matches!(chain.app_proto, AppProto::Tls | AppProto::Https)
                || (chain.key.proto == TransportProto::Tcp
                    && (chain.key.client.port == 22 || chain.key.server.port == 22));
            if is_encrypted_stream {
                (retrans, Vec::new())
            } else {
                let default_scheme = match chain.app_proto {
                    AppProto::Https | AppProto::Tls => "https",
                    _ => "http",
                };
                let hint_h2 = chain.app_proto == AppProto::Grpc || chain.key.server.port == 50051;
                let stream_out = dissect_protocol_streams(
                    &streams.outbound,
                    &streams.inbound,
                    default_scheme,
                    hint_h2,
                );
                (retrans, stream_out.transactions)
            }
        }
        _ => (0, Vec::new()),
    };

    let total_txs = stream_txs.len();
    let skip_txs = total_txs.saturating_sub(MAX_TX_SUMMARIES_PER_FLOW);
    let txs: Vec<ProbeTxDto> = stream_txs
        .iter()
        .skip(skip_txs)
        .map(|tx| ProbeTxDto {
            index: tx.index,
            protocol: tx.kind.label().to_string(),
            method: tx.operation.clone(),
            target: tx.target.clone(),
            status: tx.status_text.clone(),
            latency_ms: tx.duration_ns.map(|ns| ns as f64 / 1_000_000.0),
            severity: tx_severity_str(tx.severity).to_string(),
        })
        .collect();

    let mut findings = Vec::new();
    for stage in &chain.stages {
        if let Some(ref brk) = stage.break_event {
            let last_pkt_no = stage.packets.last().map(|p| p.frame_no);
            findings.push(ProbeFindingDto {
                severity: "error".to_string(),
                category: "break_event".to_string(),
                message: brk.summary.clone(),
                packet_no: last_pkt_no,
            });
        }
    }
    for tx in &stream_txs {
        if tx.severity != TxSeverity::Ok
            && let Some(ref detail) = tx.error_detail
        {
            findings.push(ProbeFindingDto {
                severity: tx_severity_str(tx.severity).to_string(),
                category: tx.kind.label().to_string(),
                message: detail.clone(),
                packet_no: tx.first_packet().map(|p| p.0),
            });
        }
    }
    if retrans_count > 0 {
        findings.push(ProbeFindingDto {
            severity: "warn".to_string(),
            category: "tcp_retrans".to_string(),
            message: format!("{retrans_count} TCP retransmission(s)"),
            packet_no: None,
        });
    }

    let is_anomaly = matches!(chain.severity, Severity::Warn | Severity::Error)
        || chain.flag_text.is_some()
        || !findings.is_empty();

    let delta = ProbeFlowDelta {
        flow_id: entry.flow_id,
        proto: chain.key.proto.to_string(),
        client_ip: chain.key.client.ip.to_string(),
        client_port: chain.key.client.port,
        server_ip: chain.key.server.ip.to_string(),
        server_port: chain.key.server.port,
        app_proto: chain.app_proto.label().to_string(),
        service_name: chain.service_name.clone(),
        title: chain.title.clone(),
        severity: sev.to_string(),
        flag_text: chain.flag_text.clone(),
        start_ns: entry.start_ns,
        end_ns: entry.end_ns,
        packet_count: entry.packet_count,
        byte_count: entry.byte_count,
        retrans_count,
        traces,
        txs,
        findings,
        has_raw,
        closed: entry.closed,
        pid: None,
        tid: None,
        process_name: None,
        container_name: None,
        nat_peer_endpoint: None,
    };
    (delta, is_anomaly)
}

fn is_bare_ip_or_socket_addr(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok() || s.parse::<SocketAddr>().is_ok()
}
