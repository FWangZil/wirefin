//! Cross-flow distributed trace aggregation and waterfall correlation graph.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use wirefin_core::{
    AppProto, Direction, FlowChain, FlowId, HostContainerCatalog, Severity, StageKind,
    TraceContext, TraceFormat,
};
use wirefin_protocol::{
    ProtocolTransaction, TxSeverity, dissect_protocol_streams, extract_caller_service_from_headers,
    extract_otlp_service_names, is_otlp_export_target, reassemble_flow_streams,
};

const MAX_INFERRED_SPANS: usize = 24;
pub(crate) const MIN_DISPLAY_GAP_MS: f64 = 2.0;

/// How a span was correlated into a [`TraceWaterfall`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceSpanCorrelation {
    /// Explicitly matched via a distributed trace header (`traceparent`, `sw8`, `X-B3-*`, etc.).
    Explicit,
    /// Heuristically linked via a shared business key (e.g. `order_id`, `request_id`, Redis key).
    InferredBusinessKey,
    /// Heuristically matched headless downstream call (MySQL/PostgreSQL/Redis/DNS/Oracle/Kafka)
    /// initiated by a participating host inside this trace's active time window.
    InferredWindow,
    /// Same logical 5-tuple hop observed across distinct capture vantage nodes.
    DualVantageHop,
    /// Same logical hop observed on both sides of a NAT / DNAT / SNAT boundary.
    NatBridged,
}

impl TraceSpanCorrelation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::InferredBusinessKey => "inferred_key",
            Self::InferredWindow => "inferred_window",
            Self::DualVantageHop => "dual_vantage",
            Self::NatBridged => "nat_bridge",
        }
    }

    pub const fn is_inferred(self) -> bool {
        matches!(self, Self::InferredBusinessKey | Self::InferredWindow)
    }
}

/// Formats a span identifier compactly without losing SkyWalking's trailing `:span_idx`.
pub fn format_short_span_id(span_id: &str) -> String {
    let trimmed = span_id.trim();
    if let Some((seg, idx)) = trimmed.rsplit_once(':')
        && !idx.is_empty()
        && idx.len() <= 6
    {
        let seg_chars = seg.chars().count();
        if seg_chars > 8 {
            let prefix: String = seg.chars().take(6).collect();
            return format!("{prefix}…:{idx}");
        }
        return trimmed.to_string();
    }
    let count = trimmed.chars().count();
    if count > 12 {
        let head: String = trimmed.chars().take(8).collect();
        let tail: String = trimmed.chars().skip(count.saturating_sub(4)).collect();
        return format!("{head}…{tail}");
    }
    trimmed.to_string()
}

/// High-level summary of a single distributed trace across all captured flows.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceSummary {
    pub trace_id: String,
    pub formats: Vec<TraceFormat>,
    pub flow_ids: Vec<FlowId>,
    pub span_count: usize,
    pub error_spans: usize,
    pub protocols: Vec<String>,
    /// Distinct capture vantage nodes observing this trace (empty for untagged single-node captures).
    pub nodes: Vec<String>,
    pub root_operation: String,
    pub root_target: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub total_duration_ms: f64,
    pub total_retransmissions: u32,
    pub inferred: bool,
    pub avg_confidence: u8,
    pub path_services: Vec<String>,
    pub has_nat_bridge: bool,
}

/// One span row inside a cross-flow [`TraceWaterfall`].
#[derive(Debug, Clone, PartialEq)]
pub struct TraceSpanNode {
    pub flow_id: FlowId,
    pub tx_index: Option<usize>,
    /// Capture vantage node where this span's packets were observed (if multi-node / labeled).
    pub capture_node: Option<String>,
    pub correlation: TraceSpanCorrelation,
    pub confidence: u8,
    pub correlation_reason: Option<String>,
    pub protocol: String,
    pub service_name: String,
    pub caller_service: Option<String>,
    pub target_service: Option<String>,
    pub client_ip: String,
    pub endpoint: String,
    pub process_name: Option<String>,
    pub operation: String,
    pub target: String,
    pub status: String,
    pub severity: Severity,
    pub trace: TraceContext,
    pub depth: usize,
    pub start_ns: u64,
    pub end_ns: u64,
    pub offset_ms: f64,
    pub duration_ms: f64,
    pub gap_before_ms: Option<f64>,
    pub gap_start_offset_ms: Option<f64>,
    pub tcp_retransmissions: u32,
    pub tcp_resets: u32,
    pub tls_handshake_ms: Option<f64>,
    pub network_hint: Option<String>,
}

/// Ordered waterfall view of all spans sharing a single `trace_id`.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceWaterfall {
    pub trace_id: String,
    pub formats: Vec<TraceFormat>,
    pub total_flows: usize,
    pub total_spans: usize,
    pub explicit_spans: usize,
    pub inferred_spans: usize,
    pub inferred_available: usize,
    pub error_spans: usize,
    pub start_ns: u64,
    pub end_ns: u64,
    pub total_duration_ms: f64,
    pub total_gap_ms: f64,
    pub inferred_root: bool,
    pub avg_confidence: u8,
    pub flow_ids: Vec<FlowId>,
    pub spans: Vec<TraceSpanNode>,
}

/// Extracts an ordered, deduplicated summary of services/endpoints traversed by a trace (capped at 8).
pub(crate) fn extract_path_services(spans: &[TraceSpanNode]) -> Vec<String> {
    const MAX_PATH_SERVICES: usize = 8;
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_label = |raw: &str, keep_port: bool| {
        if out.len() >= MAX_PATH_SERVICES {
            return;
        }
        let cleaned = if keep_port {
            raw.trim()
        } else {
            strip_port_from_addr(raw).trim()
        };
        if cleaned.is_empty() {
            return;
        }
        let key = cleaned.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(cleaned.to_string());
        }
    };

    for (idx, span) in spans.iter().enumerate() {
        if idx == 0
            && let Some(ref caller) = span.caller_service
            && !caller.trim().is_empty()
        {
            push_label(caller, false);
        }
        if let Some(ref target) = span.target_service
            && !target.trim().is_empty()
        {
            push_label(target, false);
        } else if is_meaningful_service_name(&span.service_name) {
            push_label(&span.service_name, false);
        } else if !span.endpoint.trim().is_empty() {
            // Prefer real service endpoint (IP:port) over generic protocol labels like "HTTP/1.1".
            push_label(&span.endpoint, true);
        } else if !span.protocol.trim().is_empty() {
            push_label(&span.protocol, false);
        }
    }
    out
}

pub(crate) struct FlowNetOverlay {
    pub(crate) retransmissions: u32,
    pub(crate) resets: u32,
    pub(crate) tls_handshake_ms: Option<f64>,
    pub(crate) hint: Option<String>,
}

pub(crate) fn compute_network_overlay(flow: &FlowChain) -> FlowNetOverlay {
    let mut retransmissions = 0u32;
    let mut resets = 0u32;
    let mut tls_handshake_ms: Option<f64> = None;

    for stage in &flow.stages {
        if matches!(stage.kind, StageKind::TlsHandshake) {
            let ms = stage.duration_ms();
            tls_handshake_ms = Some(tls_handshake_ms.map_or(ms, |prev| prev + ms));
        }
        for pkt in &stage.packets {
            let has_retrans_field = pkt.layers.iter().any(|l| {
                l.fields.iter().any(|f| {
                    f.name == "TCP Analysis"
                        && f.value.to_ascii_lowercase().contains("retransmission")
                })
            });
            if pkt.direction == Direction::Retransmission
                || pkt.summary.contains("Retrans")
                || pkt.summary.contains("[RETRANS]")
                || has_retrans_field
            {
                retransmissions += 1;
            }
            if pkt.summary.contains("RST") {
                resets += 1;
            }
        }
    }

    let mut hints = Vec::new();
    if retransmissions > 0 {
        hints.push(format!("{retransmissions} retrans"));
    }
    if resets > 0 {
        hints.push(format!("{resets} RST"));
    }
    if let Some(tls_ms) = tls_handshake_ms {
        hints.push(format!("TLS {tls_ms:.1}ms"));
    }
    let hint = (!hints.is_empty()).then(|| hints.join(" · "));

    FlowNetOverlay {
        retransmissions,
        resets,
        tls_handshake_ms,
        hint,
    }
}

pub(crate) fn resolve_txs_for_flow(
    flow: &FlowChain,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
) -> Vec<ProtocolTransaction> {
    if let Some(txs) = extra_txs.get(&flow.id) {
        return txs.clone();
    }
    let streams = reassemble_flow_streams(flow);
    let scheme = match flow.app_proto {
        wirefin_core::AppProto::Https => "https",
        wirefin_core::AppProto::Sip => "sip",
        _ => "http",
    };
    let hint_h2 = matches!(flow.app_proto, wirefin_core::AppProto::Grpc);
    dissect_protocol_streams(&streams.outbound, &streams.inbound, scheme, hint_h2).transactions
}

pub(crate) fn tx_time_window(flow: &FlowChain, tx: &ProtocolTransaction) -> (u64, u64) {
    let mut req_min_ts: Option<u64> = None;
    let mut min_ts: Option<u64> = None;
    let mut max_ts: Option<u64> = None;
    if let Some(ref req) = tx.request {
        for &pid in &req.packet_ids {
            if let Some(pkt) = flow.find_packet(pid) {
                req_min_ts = Some(req_min_ts.map_or(pkt.timestamp_ns, |m| m.min(pkt.timestamp_ns)));
                min_ts = Some(min_ts.map_or(pkt.timestamp_ns, |m| m.min(pkt.timestamp_ns)));
                max_ts = Some(max_ts.map_or(pkt.timestamp_ns, |m| m.max(pkt.timestamp_ns)));
            }
        }
    }
    if let Some(ref resp) = tx.response {
        for &pid in &resp.packet_ids {
            if let Some(pkt) = flow.find_packet(pid) {
                min_ts = Some(min_ts.map_or(pkt.timestamp_ns, |m| m.min(pkt.timestamp_ns)));
                max_ts = Some(max_ts.map_or(pkt.timestamp_ns, |m| m.max(pkt.timestamp_ns)));
            }
        }
    }
    let start = req_min_ts.or(min_ts).unwrap_or(flow.start_ns);
    let end = if let Some(dur) = tx.duration_ns {
        start.saturating_add(dur).max(max_ts.unwrap_or(start))
    } else if tx.response.is_none() {
        // Never stretch an unanswered keep-alive request out to the end of the entire TCP flow.
        max_ts.unwrap_or(start)
    } else {
        max_ts.unwrap_or(flow.end_ns.max(start))
    };
    (start, end)
}

pub(crate) fn severity_from_tx(sev: TxSeverity) -> Severity {
    match sev {
        TxSeverity::Error => Severity::Error,
        TxSeverity::Warn => Severity::Warn,
        TxSeverity::Ok => Severity::Ok,
    }
}

fn decode_b64_utf8(input: &str) -> Option<String> {
    let cleaned = input.trim().trim_end_matches('=');
    if cleaned.is_empty() {
        return Some(String::new());
    }
    let mut bytes = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in cleaned.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((acc >> bits) & 0xff) as u8);
        }
    }
    String::from_utf8(bytes).ok()
}

/// Extracts a human-readable service/host name from SkyWalking `sw8` part 7 (`target_address`),
/// ignoring bare IP addresses.
fn parse_sw8_target_service(trace: &TraceContext) -> Option<String> {
    if trace.format != TraceFormat::SkyWalkingSw8 {
        return None;
    }
    let parts: Vec<&str> = trace.raw_value.trim().split('-').collect();
    if parts.len() != 8 {
        return None;
    }
    let decoded = decode_b64_utf8(parts[7])?;
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = strip_port_from_addr(trimmed);
    if is_meaningful_service_name(host) {
        Some(host.to_string())
    } else {
        None
    }
}

pub(crate) fn strip_port_from_addr(addr: &str) -> &str {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return v6;
        }
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return host;
    }
    trimmed
}

fn is_meaningful_service_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return false;
    }
    let host = strip_port_from_addr(trimmed);
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "localhost"
            | "unknown"
            | "tcp"
            | "udp"
            | "http"
            | "http/1.1"
            | "http/2"
            | "https"
            | "tls"
            | "other"
            | "-"
    )
}

fn sw8_segment_id(trace: &TraceContext) -> Option<&str> {
    if trace.format != TraceFormat::SkyWalkingSw8 {
        return None;
    }
    let sid = trace.span_id.as_deref()?;
    sid.rsplit_once(':').map(|(seg, _)| seg)
}

fn normalize_route_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_method = trimmed
        .split_once(':')
        .and_then(|(head, rest)| {
            matches!(
                head.to_ascii_uppercase().as_str(),
                "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
            )
            .then_some(rest.trim())
        })
        .unwrap_or(trimmed);
    without_method
        .split('?')
        .next()
        .unwrap_or(without_method)
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn routes_match(parent_endpoint: Option<&str>, target: &str) -> bool {
    let Some(pe) = parent_endpoint else {
        return false;
    };
    let a = normalize_route_path(pe);
    let b = normalize_route_path(target);
    if a.len() < 2 || b.len() < 2 {
        return false;
    }
    a == b || a.ends_with(&b) || b.ends_with(&a)
}

#[derive(Default, Clone)]
pub(crate) struct ServiceDirectory {
    endpoint_to_service: HashMap<String, String>,
    ip_to_services: HashMap<String, BTreeSet<String>>,
}

impl ServiceDirectory {
    pub(crate) fn learn(
        flows: &[FlowChain],
        extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    ) -> Self {
        let mut dir = Self::default();
        for flow in flows {
            let server_ep = flow.key.server.to_string();
            let client_ip = flow.key.client.ip.to_string();

            if is_meaningful_service_name(&flow.service_name) {
                dir.endpoint_to_service
                    .entry(server_ep.clone())
                    .or_insert_with(|| strip_port_from_addr(&flow.service_name).to_string());
            }

            if let Some(txs) = extra_txs.get(&flow.id) {
                for tx in txs {
                    if let Some(ref req) = tx.request {
                        if let Some(caller) = extract_caller_service_from_headers(&req.metadata)
                            && is_meaningful_service_name(&caller)
                        {
                            dir.ip_to_services
                                .entry(client_ip.clone())
                                .or_default()
                                .insert(caller);
                        }
                        if is_otlp_export_target(&tx.target) {
                            for svc in extract_otlp_service_names(&tx.target, &req.payload) {
                                if is_meaningful_service_name(&svc) {
                                    dir.ip_to_services
                                        .entry(client_ip.clone())
                                        .or_default()
                                        .insert(svc);
                                }
                            }
                        }
                    }
                }
            }

            let all_traces = flow.traces.iter().chain(
                extra_txs
                    .get(&flow.id)
                    .into_iter()
                    .flat_map(|txs| txs.iter().flat_map(|tx| tx.traces.iter())),
            );
            for trace in all_traces {
                if let Some(ref psvc) = trace.parent_service
                    && is_meaningful_service_name(psvc)
                {
                    dir.ip_to_services
                        .entry(client_ip.clone())
                        .or_default()
                        .insert(psvc.clone());
                }
                if let Some(target_svc) = parse_sw8_target_service(trace) {
                    dir.endpoint_to_service
                        .entry(server_ep.clone())
                        .or_insert(target_svc);
                }
            }
        }
        dir
    }

    fn refine_from_explicit_spans(&mut self, nodes: &mut [TraceSpanNode]) {
        // Bidirectional inference across nested explicit spans (W3C OTel, Zipkin B3, Jaeger, SW8):
        // 1. Reverse: when span P calls `server_ip:port` without a target_service and child C
        //    links via `parent_span_id` or same-host containment with a known `caller_service`,
        //    infer `server_ip:port -> C.caller_service`.
        // 2. Forward: when span P calls `target_service` at `server_ip` and child C links via
        //    `parent_span_id` or same-host containment without a `caller_service`,
        //    infer `C.caller_service = P.target_service` and `ip_to_services[C.client_ip]`.
        let mut inferred_callers: Vec<(usize, String)> = Vec::new();
        for p_idx in 0..nodes.len() {
            let p_server_ip = strip_port_from_addr(&nodes[p_idx].endpoint).to_string();
            let p_sid = nodes[p_idx]
                .trace
                .span_id
                .as_deref()
                .map(str::to_ascii_lowercase);
            let p_start = nodes[p_idx].start_ns;
            let p_end = nodes[p_idx].end_ns;
            let p_flow_id = nodes[p_idx].flow_id;
            let p_caller = nodes[p_idx].caller_service.clone();
            let p_target = nodes[p_idx].target_service.clone().or_else(|| {
                self.endpoint_to_service
                    .get(&nodes[p_idx].endpoint)
                    .cloned()
            });

            for (c_idx, c) in nodes.iter().enumerate() {
                if c_idx == p_idx || c.flow_id == p_flow_id {
                    continue;
                }
                let explicit_link = p_sid.is_some()
                    && c.trace
                        .parent_span_id
                        .as_deref()
                        .map(str::to_ascii_lowercase)
                        == p_sid;
                let host_hop = c.client_ip == p_server_ip
                    && c.start_ns.saturating_add(2_000_000) >= p_start
                    && c.start_ns <= p_end.saturating_add(5_000_000);
                if !explicit_link && !host_hop {
                    continue;
                }
                if p_target.is_none()
                    && let Some(ref c_svc) = c.caller_service
                    && p_caller.as_deref() != Some(c_svc.as_str())
                {
                    self.endpoint_to_service
                        .entry(nodes[p_idx].endpoint.clone())
                        .or_insert_with(|| c_svc.clone());
                }
                if c.caller_service.is_none()
                    && let Some(ref svc) = p_target
                    && is_meaningful_service_name(svc)
                {
                    inferred_callers.push((c_idx, svc.clone()));
                    self.ip_to_services
                        .entry(c.client_ip.clone())
                        .or_default()
                        .insert(svc.clone());
                }
            }
        }
        for (c_idx, svc) in inferred_callers {
            if nodes[c_idx].caller_service.is_none() {
                nodes[c_idx].caller_service = Some(svc);
            }
        }
    }

    pub(crate) fn resolve_target_service(
        &self,
        flow: &FlowChain,
        trace: Option<&TraceContext>,
    ) -> Option<String> {
        if let Some(tr) = trace
            && let Some(svc) = parse_sw8_target_service(tr)
        {
            return Some(svc);
        }
        let ep = flow.key.server.to_string();
        if let Some(svc) = self.endpoint_to_service.get(&ep) {
            return Some(svc.clone());
        }
        if is_meaningful_service_name(&flow.service_name) {
            return Some(strip_port_from_addr(&flow.service_name).to_string());
        }
        match flow.app_proto {
            AppProto::MySql
            | AppProto::Postgres
            | AppProto::Oracle
            | AppProto::Redis
            | AppProto::Kafka
            | AppProto::Dns => Some(flow.app_proto.label().to_string()),
            _ => None,
        }
    }

    pub(crate) fn single_service_for_ip(&self, ip: &str) -> Option<String> {
        let svcs = self.ip_to_services.get(ip)?;
        if svcs.len() == 1 {
            svcs.iter().next().cloned()
        } else {
            None
        }
    }
}

fn is_headless_infra_proto(proto: AppProto) -> bool {
    matches!(
        proto,
        AppProto::MySql
            | AppProto::Postgres
            | AppProto::Oracle
            | AppProto::Redis
            | AppProto::Dns
            | AppProto::Kafka
    )
}

fn synthetic_inferred_trace(trace_id: &str, proto: &str) -> TraceContext {
    TraceContext {
        trace_id: trace_id.to_string(),
        span_id: None,
        parent_span_id: None,
        sampled: None,
        format: TraceFormat::RequestId,
        trace_state: None,
        parent_service: None,
        parent_endpoint: None,
        source_header: format!("window:{proto}"),
        raw_value: String::new(),
    }
}

pub(crate) fn calibrate_flow_ts(
    flow: &FlowChain,
    ts_ns: u64,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> u64 {
    let Some(offsets) = node_clock_offsets else {
        return ts_ns;
    };
    let Some(node) = flow.capture_node.as_deref() else {
        return ts_ns;
    };
    let Some(&offset_ns) = offsets.get(node) else {
        return ts_ns;
    };
    crate::engine::apply_clock_offset_ns(ts_ns, offset_ns)
}

#[allow(clippy::too_many_arguments)]
fn collect_inferred_downstream_spans(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    canonical_trace_id: &str,
    explicit_flow_ids: &BTreeSet<FlowId>,
    participating_hosts: &HashSet<String>,
    window_start_ns: u64,
    window_end_ns: u64,
    dir: &ServiceDirectory,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Vec<TraceSpanNode> {
    let pre_ns = window_start_ns.saturating_sub(2_000_000);
    let post_ns = window_end_ns.saturating_add(5_000_000);
    let dns_pre_ns = window_start_ns.saturating_sub(5_000_000);

    let mut candidates: Vec<TraceSpanNode> = Vec::new();

    for flow in flows {
        if explicit_flow_ids.contains(&flow.id) || !is_headless_infra_proto(flow.app_proto) {
            continue;
        }
        let flow_start_cal = calibrate_flow_ts(flow, flow.start_ns, node_clock_offsets);
        let flow_end_cal = calibrate_flow_ts(flow, flow.end_ns, node_clock_offsets);
        // Quick coarse time overlap check on flow bounds before dissecting transactions.
        if flow_end_cal < dns_pre_ns || flow_start_cal > post_ns {
            continue;
        }
        let client_ip = flow.key.client.ip.to_string();
        if !participating_hosts.contains(&client_ip) {
            continue;
        }
        // Never steal a flow that explicitly carries a *different* trace ID.
        if !flow.traces.is_empty()
            && !flow
                .traces
                .iter()
                .any(|t| t.trace_id.eq_ignore_ascii_case(canonical_trace_id))
        {
            continue;
        }

        let overlay = compute_network_overlay(flow);
        let caller_service = dir.single_service_for_ip(&client_ip);
        let target_service = dir.resolve_target_service(flow, None);

        if flow.app_proto == AppProto::Dns {
            let mut seen_pairs: HashSet<u64> = HashSet::new();
            for stage in &flow.stages {
                for pkt in &stage.packets {
                    if pkt.direction != Direction::Outbound {
                        continue;
                    }
                    let pkt_ts = calibrate_flow_ts(flow, pkt.timestamp_ns, node_clock_offsets);
                    if pkt_ts < dns_pre_ns || pkt_ts > post_ns {
                        continue;
                    }
                    if let Some(pid) = pkt.pair_id
                        && !seen_pairs.insert(pid)
                    {
                        continue;
                    }
                    let peer = flow.find_peer(pkt.id);
                    let end_ns = peer.map_or(pkt_ts, |r| {
                        calibrate_flow_ts(flow, r.timestamp_ns, node_clock_offsets).max(pkt_ts)
                    });
                    let duration_ms = end_ns.saturating_sub(pkt_ts) as f64 / 1_000_000.0;
                    let status = peer
                        .map(|r| {
                            if r.summary.contains("NXDOMAIN") {
                                "NXDOMAIN".to_string()
                            } else if r.summary.contains("SERVFAIL") {
                                "SERVFAIL".to_string()
                            } else {
                                "OK".to_string()
                            }
                        })
                        .unwrap_or_else(|| "NO_RESP".to_string());
                    let sev = if status == "NXDOMAIN" || status == "SERVFAIL" || status == "NO_RESP"
                    {
                        Severity::Warn
                    } else {
                        Severity::Ok
                    };
                    let target = pkt
                        .summary
                        .strip_prefix("DNS Query ")
                        .or_else(|| pkt.summary.strip_prefix("DNS "))
                        .unwrap_or(&pkt.summary)
                        .trim()
                        .to_string();

                    candidates.push(TraceSpanNode {
                        flow_id: flow.id,
                        tx_index: None,
                        capture_node: flow.capture_node.clone(),
                        correlation: TraceSpanCorrelation::InferredWindow,
                        confidence: 75,
                        correlation_reason: Some("same-host window".to_string()),
                        protocol: "DNS".to_string(),
                        service_name: flow.service_name.clone(),
                        caller_service: caller_service.clone(),
                        target_service: target_service.clone(),
                        client_ip: client_ip.clone(),
                        endpoint: flow.key.server.to_string(),
                        process_name: flow.process.as_ref().map(|p| p.name.clone()),
                        operation: "DNS".to_string(),
                        target,
                        status,
                        severity: sev,
                        trace: synthetic_inferred_trace(canonical_trace_id, "dns"),
                        depth: 1,
                        start_ns: pkt_ts,
                        end_ns,
                        offset_ms: 0.0,
                        duration_ms,
                        gap_before_ms: None,
                        gap_start_offset_ms: None,
                        tcp_retransmissions: overlay.retransmissions,
                        tcp_resets: overlay.resets,
                        tls_handshake_ms: overlay.tls_handshake_ms,
                        network_hint: overlay.hint.clone(),
                    });
                }
            }
            continue;
        }

        let txs = resolve_txs_for_flow(flow, extra_txs);
        let mut emitted_tx = false;
        for (tx_idx, tx) in txs.iter().enumerate() {
            if !tx.traces.is_empty()
                && !tx
                    .traces
                    .iter()
                    .any(|t| t.trace_id.eq_ignore_ascii_case(canonical_trace_id))
            {
                continue;
            }
            let (raw_start, raw_end) = tx_time_window(flow, tx);
            let tx_start = calibrate_flow_ts(flow, raw_start, node_clock_offsets);
            let tx_end = calibrate_flow_ts(flow, raw_end, node_clock_offsets).max(tx_start);
            if tx_start < pre_ns || tx_start > post_ns {
                continue;
            }
            emitted_tx = true;
            let duration_ms = tx_end.saturating_sub(tx_start) as f64 / 1_000_000.0;
            candidates.push(TraceSpanNode {
                flow_id: flow.id,
                tx_index: Some(tx_idx),
                capture_node: flow.capture_node.clone(),
                correlation: TraceSpanCorrelation::InferredWindow,
                confidence: 75,
                correlation_reason: Some("same-host window".to_string()),
                protocol: tx.kind.label().to_string(),
                service_name: flow.service_name.clone(),
                caller_service: caller_service.clone(),
                target_service: target_service.clone(),
                client_ip: client_ip.clone(),
                endpoint: flow.key.server.to_string(),
                process_name: flow.process.as_ref().map(|p| p.name.clone()),
                operation: tx.operation.clone(),
                target: tx.target.clone(),
                status: tx.status_text.clone(),
                severity: severity_from_tx(tx.severity),
                trace: synthetic_inferred_trace(canonical_trace_id, tx.kind.label()),
                depth: 1,
                start_ns: tx_start,
                end_ns: tx_end,
                offset_ms: 0.0,
                duration_ms,
                gap_before_ms: None,
                gap_start_offset_ms: None,
                tcp_retransmissions: overlay.retransmissions,
                tcp_resets: overlay.resets,
                tls_handshake_ms: overlay.tls_handshake_ms,
                network_hint: overlay.hint.clone(),
            });
        }

        // Fallback if the DB/Redis flow started inside the window but had no structured tx dissected.
        if !emitted_tx && flow_start_cal >= pre_ns && flow_start_cal <= post_ns {
            candidates.push(TraceSpanNode {
                flow_id: flow.id,
                tx_index: None,
                capture_node: flow.capture_node.clone(),
                correlation: TraceSpanCorrelation::InferredWindow,
                confidence: 75,
                correlation_reason: Some("same-host window".to_string()),
                protocol: flow.app_proto.label().to_string(),
                service_name: flow.service_name.clone(),
                caller_service,
                target_service,
                client_ip,
                endpoint: flow.key.server.to_string(),
                process_name: flow.process.as_ref().map(|p| p.name.clone()),
                operation: flow.app_proto.label().to_string(),
                target: flow.title.clone(),
                status: flow.flag_text.clone().unwrap_or_else(|| "OK".to_string()),
                severity: flow.severity,
                trace: synthetic_inferred_trace(canonical_trace_id, flow.app_proto.label()),
                depth: 1,
                start_ns: flow_start_cal,
                end_ns: flow_end_cal.max(flow_start_cal),
                offset_ms: 0.0,
                duration_ms: flow.duration_ms(),
                gap_before_ms: None,
                gap_start_offset_ms: None,
                tcp_retransmissions: overlay.retransmissions,
                tcp_resets: overlay.resets,
                tls_handshake_ms: overlay.tls_handshake_ms,
                network_hint: overlay.hint,
            });
        }
    }

    if candidates.len() > MAX_INFERRED_SPANS {
        // Keep the most significant (longest duration) spans, then re-sort chronologically.
        candidates.sort_by(|a, b| {
            b.duration_ms
                .partial_cmp(&a.duration_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        candidates.truncate(MAX_INFERRED_SPANS);
    }
    candidates.sort_by_key(|n| (n.start_ns, n.flow_id.0, n.tx_index.unwrap_or(0)));
    candidates
}

/// Builds a hierarchical, chronologically ordered waterfall for a single `trace_id`
/// using explicit distributed trace headers only.
///
/// `extra_txs` allows callers (e.g. Desktop UI with TLS decryption) to supply decrypted
/// [`ProtocolTransaction`]s for encrypted flows that cannot be re-dissected from raw bytes alone.
pub fn build_trace_waterfall(
    flows: &[FlowChain],
    trace_id: &str,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
) -> Option<TraceWaterfall> {
    build_trace_waterfall_with_options(flows, trace_id, extra_txs, false)
}

/// Builds a hierarchical waterfall for `trace_id`, optionally merging same-host time-window
/// inferred downstream DB / Redis / DNS spans (`include_inferred = true`).
pub fn build_trace_waterfall_with_options(
    flows: &[FlowChain],
    trace_id: &str,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    include_inferred: bool,
) -> Option<TraceWaterfall> {
    build_trace_waterfall_with_clock_offsets(flows, trace_id, extra_txs, include_inferred, None)
}

/// Builds a hierarchical waterfall for `trace_id`, optionally merging inferred downstream spans
/// and applying per-node nanosecond clock offsets (`node_clock_offsets`) without mutating raw timestamps.
pub fn build_trace_waterfall_with_clock_offsets(
    flows: &[FlowChain],
    trace_id: &str,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    include_inferred: bool,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Option<TraceWaterfall> {
    if crate::causal_trace::is_auto_inferred_trace_id(trace_id) {
        return crate::causal_trace::build_causal_trace_waterfall(
            flows,
            trace_id,
            extra_txs,
            node_clock_offsets,
        );
    }
    build_trace_waterfall_inner(
        flows,
        trace_id,
        extra_txs,
        include_inferred,
        true,
        None,
        None,
        node_clock_offsets,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_trace_waterfall_inner(
    flows: &[FlowChain],
    trace_id: &str,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    include_inferred: bool,
    scan_inferred: bool,
    prelearned_dir: Option<&ServiceDirectory>,
    candidate_flow_indices: Option<&[usize]>,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Option<TraceWaterfall> {
    let target_lower = trace_id.trim().to_ascii_lowercase();
    if target_lower.is_empty() {
        return None;
    }

    let mut service_dir = match prelearned_dir {
        Some(dir) => dir.clone(),
        None => ServiceDirectory::learn(flows, extra_txs),
    };

    let mut nodes: Vec<TraceSpanNode> = Vec::new();
    let mut matched_flows: BTreeSet<FlowId> = BTreeSet::new();
    let mut formats_set: BTreeSet<TraceFormat> = BTreeSet::new();
    let mut canonical_trace_id: Option<String> = None;
    let mut participating_hosts: HashSet<String> = HashSet::new();

    let all_indices_iter = (0..flows.len()).take(if candidate_flow_indices.is_some() {
        0
    } else {
        flows.len()
    });
    let iter_indices = candidate_flow_indices
        .into_iter()
        .flatten()
        .copied()
        .chain(all_indices_iter);

    for flow_idx in iter_indices {
        let Some(flow) = flows.get(flow_idx) else {
            continue;
        };
        let flow_has_trace = flow
            .traces
            .iter()
            .any(|t| t.trace_id.eq_ignore_ascii_case(&target_lower));
        let extra_has_trace = extra_txs.get(&flow.id).is_some_and(|txs| {
            txs.iter()
                .flat_map(|tx| tx.traces.iter())
                .any(|t| t.trace_id.eq_ignore_ascii_case(&target_lower))
        });

        if !flow_has_trace && !extra_has_trace {
            continue;
        }

        let overlay = compute_network_overlay(flow);
        let txs = resolve_txs_for_flow(flow, extra_txs);
        let mut emitted_for_flow = false;
        let client_ip = flow.key.client.ip.to_string();
        let server_ip = flow.key.server.ip.to_string();

        for (tx_idx, tx) in txs.iter().enumerate() {
            let Some(trace) = tx
                .traces
                .iter()
                .find(|t| t.trace_id.eq_ignore_ascii_case(&target_lower))
            else {
                continue;
            };
            emitted_for_flow = true;
            matched_flows.insert(flow.id);
            formats_set.insert(trace.format);
            if !flow.key.client.ip.is_unspecified() {
                participating_hosts.insert(client_ip.clone());
            }
            if !flow.key.server.ip.is_unspecified() {
                participating_hosts.insert(server_ip.clone());
            }
            if canonical_trace_id.is_none() {
                canonical_trace_id = Some(trace.trace_id.clone());
            }

            let (raw_start, raw_end) = tx_time_window(flow, tx);
            let start_ns = calibrate_flow_ts(flow, raw_start, node_clock_offsets);
            let end_ns = calibrate_flow_ts(flow, raw_end, node_clock_offsets).max(start_ns);
            let duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
            let caller_service = trace
                .parent_service
                .clone()
                .or_else(|| service_dir.single_service_for_ip(&client_ip));
            let target_service = service_dir.resolve_target_service(flow, Some(trace));

            nodes.push(TraceSpanNode {
                flow_id: flow.id,
                tx_index: Some(tx_idx),
                capture_node: flow.capture_node.clone(),
                correlation: TraceSpanCorrelation::Explicit,
                confidence: 100,
                correlation_reason: None,
                protocol: tx.kind.label().to_string(),
                service_name: flow.service_name.clone(),
                caller_service,
                target_service,
                client_ip: client_ip.clone(),
                endpoint: flow.key.server.to_string(),
                process_name: flow.process.as_ref().map(|p| p.name.clone()),
                operation: tx.operation.clone(),
                target: tx.target.clone(),
                status: tx.status_text.clone(),
                severity: severity_from_tx(tx.severity),
                trace: trace.clone(),
                depth: 0,
                start_ns,
                end_ns,
                offset_ms: 0.0,
                duration_ms,
                gap_before_ms: None,
                gap_start_offset_ms: None,
                tcp_retransmissions: overlay.retransmissions,
                tcp_resets: overlay.resets,
                tls_handshake_ms: overlay.tls_handshake_ms,
                network_hint: overlay.hint.clone(),
            });
        }

        if !emitted_for_flow
            && let Some(trace) = flow
                .traces
                .iter()
                .find(|t| t.trace_id.eq_ignore_ascii_case(&target_lower))
        {
            matched_flows.insert(flow.id);
            formats_set.insert(trace.format);
            if !flow.key.client.ip.is_unspecified() {
                participating_hosts.insert(client_ip.clone());
            }
            if !flow.key.server.ip.is_unspecified() {
                participating_hosts.insert(server_ip.clone());
            }
            if canonical_trace_id.is_none() {
                canonical_trace_id = Some(trace.trace_id.clone());
            }
            let caller_service = trace
                .parent_service
                .clone()
                .or_else(|| service_dir.single_service_for_ip(&client_ip));
            let target_service = service_dir.resolve_target_service(flow, Some(trace));
            let start_ns = calibrate_flow_ts(flow, flow.start_ns, node_clock_offsets);
            let end_ns = calibrate_flow_ts(flow, flow.end_ns, node_clock_offsets).max(start_ns);
            nodes.push(TraceSpanNode {
                flow_id: flow.id,
                tx_index: None,
                capture_node: flow.capture_node.clone(),
                correlation: TraceSpanCorrelation::Explicit,
                confidence: 100,
                correlation_reason: None,
                protocol: flow.app_proto.label().to_string(),
                service_name: flow.service_name.clone(),
                caller_service,
                target_service,
                client_ip,
                endpoint: flow.key.server.to_string(),
                process_name: flow.process.as_ref().map(|p| p.name.clone()),
                operation: flow.app_proto.label().to_string(),
                target: flow.title.clone(),
                status: flow.flag_text.clone().unwrap_or_else(|| "OK".to_string()),
                severity: flow.severity,
                trace: trace.clone(),
                depth: 0,
                start_ns,
                end_ns,
                offset_ms: 0.0,
                duration_ms: flow.duration_ms(),
                gap_before_ms: None,
                gap_start_offset_ms: None,
                tcp_retransmissions: overlay.retransmissions,
                tcp_resets: overlay.resets,
                tls_handshake_ms: overlay.tls_handshake_ms,
                network_hint: overlay.hint.clone(),
            });
        }
    }

    if nodes.is_empty() {
        return None;
    }

    // Sort explicit spans chronologically, then refine endpoint->service & caller_service names from nested hops.
    nodes.sort_by_key(|n| (n.start_ns, n.flow_id.0, n.tx_index.unwrap_or(0)));
    service_dir.refine_from_explicit_spans(&mut nodes);
    for n in &mut nodes {
        if n.target_service.is_none()
            && let Some(svc) = service_dir.endpoint_to_service.get(&n.endpoint)
        {
            n.target_service = Some(svc.clone());
        }
    }

    let explicit_start_ns = nodes.iter().map(|n| n.start_ns).min().unwrap_or(0);
    let explicit_end_ns = nodes
        .iter()
        .map(|n| n.end_ns)
        .max()
        .unwrap_or(explicit_start_ns);
    let canonical_id = canonical_trace_id.unwrap_or_else(|| trace_id.to_string());

    let inferred_candidates = if scan_inferred || include_inferred {
        collect_inferred_downstream_spans(
            flows,
            extra_txs,
            &canonical_id,
            &matched_flows,
            &participating_hosts,
            explicit_start_ns,
            explicit_end_ns,
            &service_dir,
            node_clock_offsets,
        )
    } else {
        Vec::new()
    };
    let inferred_available = inferred_candidates.len();
    let explicit_count = nodes.len();

    if include_inferred {
        for cand in inferred_candidates {
            matched_flows.insert(cand.flow_id);
            nodes.push(cand);
        }
    }

    let start_ns = nodes.iter().map(|n| n.start_ns).min().unwrap_or(0);
    let end_ns = nodes.iter().map(|n| n.end_ns).max().unwrap_or(start_ns);
    let total_duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;

    // Build parent -> children links:
    // 1. Exact parent_span_id == span_id (W3C / B3 / Jaeger)
    // 2. SkyWalking sw8 / nested RPC inference (containment + host/service/route handoff)
    // 3. Inferred DB/Redis/DNS spans attach to their narrowest enclosing explicit span on same host
    let mut span_id_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        if n.correlation == TraceSpanCorrelation::Explicit
            && let Some(ref sid) = n.trace.span_id
        {
            span_id_to_idx
                .entry(sid.to_ascii_lowercase())
                .or_insert(idx);
        }
    }

    let mut children: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut has_parent: Vec<bool> = vec![false; nodes.len()];

    for idx in 0..nodes.len() {
        let n = &nodes[idx];
        if n.correlation == TraceSpanCorrelation::Explicit {
            // Rule 1: explicit parent_span_id
            if let Some(ref psid) = n.trace.parent_span_id
                && let Some(&parent_idx) = span_id_to_idx.get(&psid.to_ascii_lowercase())
                && parent_idx != idx
            {
                children[parent_idx].push(idx);
                has_parent[idx] = true;
                continue;
            }

            // Rule 2: SkyWalking sw8 / nested call containment & route/service handoff
            let c_seg = sw8_segment_id(&n.trace);
            let mut best_parent: Option<(usize, u64)> = None; // (parent_idx, parent_duration)
            for p_idx in 0..explicit_count {
                if p_idx == idx {
                    continue;
                }
                let p = &nodes[p_idx];
                if p.start_ns > n.start_ns {
                    continue;
                }
                // Same SkyWalking segment => siblings, never parent-child.
                if c_seg.is_some() && c_seg == sw8_segment_id(&p.trace) {
                    continue;
                }
                let p_server_ip = strip_port_from_addr(&p.endpoint);
                let route_hit = routes_match(n.trace.parent_endpoint.as_deref(), &p.target);
                let svc_hit = p.target_service.is_some() && p.target_service == n.caller_service;
                let host_hop = p_server_ip == n.client_ip
                    && (p.caller_service.is_none()
                        || n.caller_service.is_none()
                        || p.caller_service != n.caller_service);

                let strictly_contained = n.start_ns <= p.end_ns.saturating_add(1_000_000);
                let route_handoff = route_hit && n.start_ns <= p.end_ns.saturating_add(50_000_000);

                if (strictly_contained && (host_hop || route_hit || svc_hit)) || route_handoff {
                    let span_dur = p.end_ns.saturating_sub(p.start_ns);
                    let replace = best_parent.is_none_or(|(_, best_dur)| span_dur < best_dur);
                    if replace {
                        best_parent = Some((p_idx, span_dur));
                    }
                }
            }
            if let Some((parent_idx, _)) = best_parent {
                children[parent_idx].push(idx);
                has_parent[idx] = true;
            }
        } else {
            // Rule 3: attach inferred DB/Redis/DNS span to narrowest enclosing explicit span on same host
            let mut best_parent: Option<(usize, u64)> = None;
            for p_idx in 0..explicit_count {
                let p = &nodes[p_idx];
                let p_server_ip = strip_port_from_addr(&p.endpoint);
                let host_match = n.client_ip == p_server_ip || n.client_ip == p.client_ip;
                if host_match
                    && n.start_ns >= p.start_ns
                    && n.start_ns <= p.end_ns.saturating_add(2_000_000)
                {
                    let span_dur = p.end_ns.saturating_sub(p.start_ns);
                    if best_parent.is_none_or(|(_, best_dur)| span_dur < best_dur) {
                        best_parent = Some((p_idx, span_dur));
                    }
                }
            }
            if let Some((parent_idx, _)) = best_parent {
                children[parent_idx].push(idx);
                has_parent[idx] = true;
            }
        }
    }

    for kids in &mut children {
        kids.sort_by_key(|&i| {
            (
                nodes[i].start_ns,
                nodes[i].flow_id.0,
                nodes[i].tx_index.unwrap_or(0),
            )
        });
    }

    let mut ordered_indices: Vec<(usize, usize)> = Vec::with_capacity(nodes.len());
    let mut visited: HashSet<usize> = HashSet::new();

    fn dfs(
        idx: usize,
        depth: usize,
        children: &[Vec<usize>],
        visited: &mut HashSet<usize>,
        out: &mut Vec<(usize, usize)>,
    ) {
        if !visited.insert(idx) {
            return;
        }
        out.push((idx, depth));
        for &child in &children[idx] {
            dfs(child, depth + 1, children, visited, out);
        }
    }

    // Visit top-level items (explicit roots + gap-level inferred spans) in chronological order.
    let mut roots: Vec<usize> = (0..nodes.len()).filter(|&i| !has_parent[i]).collect();
    roots.sort_by_key(|&i| {
        (
            nodes[i].start_ns,
            nodes[i].flow_id.0,
            nodes[i].tx_index.unwrap_or(0),
        )
    });
    for root_idx in roots {
        let base_depth = if nodes[root_idx].correlation == TraceSpanCorrelation::InferredWindow {
            1
        } else {
            0
        };
        dfs(
            root_idx,
            base_depth,
            &children,
            &mut visited,
            &mut ordered_indices,
        );
    }
    // Guard against any cycle among remaining nodes.
    for idx in 0..nodes.len() {
        if !visited.contains(&idx) {
            dfs(idx, 0, &children, &mut visited, &mut ordered_indices);
        }
    }

    let error_spans = nodes
        .iter()
        .filter(|n| n.severity == Severity::Error)
        .count();

    let mut spans: Vec<TraceSpanNode> = Vec::with_capacity(ordered_indices.len());
    let mut running_max_end_ns: Option<u64> = None;
    let mut total_gap_ms = 0.0f64;

    for (idx, depth) in ordered_indices {
        let mut node = nodes[idx].clone();
        node.depth = depth;
        node.offset_ms = node.start_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
        if let Some(prev_end) = running_max_end_ns
            && node.start_ns > prev_end
        {
            let gap_ms = node.start_ns.saturating_sub(prev_end) as f64 / 1_000_000.0;
            if gap_ms >= MIN_DISPLAY_GAP_MS {
                node.gap_before_ms = Some(gap_ms);
                node.gap_start_offset_ms =
                    Some(prev_end.saturating_sub(start_ns) as f64 / 1_000_000.0);
                total_gap_ms += gap_ms;
            }
        }
        running_max_end_ns = Some(running_max_end_ns.map_or(node.end_ns, |m| m.max(node.end_ns)));
        spans.push(node);
    }

    let total_spans = spans.len();
    let inferred_spans = spans
        .iter()
        .filter(|s| s.correlation == TraceSpanCorrelation::InferredWindow)
        .count();

    Some(TraceWaterfall {
        trace_id: canonical_id,
        formats: formats_set.into_iter().collect(),
        total_flows: matched_flows.len(),
        total_spans,
        explicit_spans: total_spans.saturating_sub(inferred_spans),
        inferred_spans,
        inferred_available,
        error_spans,
        start_ns,
        end_ns,
        total_duration_ms,
        total_gap_ms,
        inferred_root: false,
        avg_confidence: 100,
        flow_ids: matched_flows.into_iter().collect(),
        spans,
    })
}

/// Aggregates all distinct distributed traces across `flows` and `extra_txs`,
/// sorted chronologically by `start_ns`.
pub fn list_all_traces(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
) -> Vec<TraceSummary> {
    list_all_traces_with_clock_offsets(flows, extra_txs, None)
}

/// Aggregates explicit distributed traces and headerless auto-inferred causal call chains
/// across `flows` and `extra_txs`, applying optional per-node clock offsets.
pub fn list_all_traces_with_clock_offsets(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Vec<TraceSummary> {
    // Single-pass index: trace_id_lower -> (original_casing, candidate flow indices).
    let mut trace_index: HashMap<String, (String, Vec<usize>)> = HashMap::new();
    let mut traced_flow_indices: HashSet<usize> = HashSet::new();

    for (idx, flow) in flows.iter().enumerate() {
        let mut seen_in_flow: HashSet<String> = HashSet::new();
        for t in &flow.traces {
            let lower = t.trace_id.to_ascii_lowercase();
            if seen_in_flow.insert(lower.clone()) {
                let entry = trace_index
                    .entry(lower)
                    .or_insert_with(|| (t.trace_id.clone(), Vec::new()));
                entry.1.push(idx);
                traced_flow_indices.insert(idx);
            }
        }
        if let Some(txs) = extra_txs.get(&flow.id) {
            for tx in txs {
                for t in &tx.traces {
                    let lower = t.trace_id.to_ascii_lowercase();
                    if seen_in_flow.insert(lower.clone()) {
                        let entry = trace_index
                            .entry(lower)
                            .or_insert_with(|| (t.trace_id.clone(), Vec::new()));
                        entry.1.push(idx);
                        traced_flow_indices.insert(idx);
                    }
                }
            }
        }
    }

    // Dissect each traced flow at most once across all traces (O(F) instead of O(T * F)).
    let mut merged_txs: HashMap<FlowId, Vec<ProtocolTransaction>> =
        HashMap::with_capacity(traced_flow_indices.len());
    for &idx in &traced_flow_indices {
        let flow = &flows[idx];
        let txs = resolve_txs_for_flow(flow, extra_txs);
        merged_txs.insert(flow.id, txs);
    }

    let service_dir = ServiceDirectory::learn(flows, &merged_txs);

    let mut summaries = Vec::with_capacity(trace_index.len());
    for (_lower, (original_tid, candidate_indices)) in trace_index {
        if let Some(wf) = build_trace_waterfall_inner(
            flows,
            &original_tid,
            &merged_txs,
            false,
            false,
            Some(&service_dir),
            Some(&candidate_indices),
            node_clock_offsets,
        ) {
            let mut flow_ids: BTreeSet<FlowId> = BTreeSet::new();
            let mut protos: BTreeSet<String> = BTreeSet::new();
            let mut nodes_set: BTreeSet<String> = BTreeSet::new();
            let mut flow_retrans_counted: HashSet<FlowId> = HashSet::new();
            let mut total_retransmissions = 0u32;

            for sp in &wf.spans {
                flow_ids.insert(sp.flow_id);
                protos.insert(sp.protocol.clone());
                if let Some(ref node) = sp.capture_node {
                    nodes_set.insert(node.clone());
                }
                if flow_retrans_counted.insert(sp.flow_id) {
                    total_retransmissions += sp.tcp_retransmissions;
                }
            }

            let (root_operation, root_target) = wf
                .spans
                .first()
                .map(|s| (s.operation.clone(), s.target.clone()))
                .unwrap_or_default();
            let path_services = extract_path_services(&wf.spans);
            let has_nat_bridge = wf.spans.iter().any(|s| {
                s.correlation == TraceSpanCorrelation::NatBridged
                    || s.correlation_reason
                        .as_deref()
                        .is_some_and(|r| r.contains("NAT"))
            });

            summaries.push(TraceSummary {
                trace_id: wf.trace_id,
                formats: wf.formats,
                flow_ids: flow_ids.into_iter().collect(),
                span_count: wf.total_spans,
                error_spans: wf.error_spans,
                protocols: protos.into_iter().collect(),
                nodes: nodes_set.into_iter().collect(),
                root_operation,
                root_target,
                start_ns: wf.start_ns,
                end_ns: wf.end_ns,
                total_duration_ms: wf.total_duration_ms,
                total_retransmissions,
                inferred: false,
                avg_confidence: 100,
                path_services,
                has_nat_bridge,
            });
        }
    }

    // Synthesize headerless causal call chains for flows/txs without explicit trace headers.
    let causal = crate::causal_trace::discover_causal_trace_summaries(
        flows,
        extra_txs,
        &service_dir,
        node_clock_offsets,
    );
    summaries.extend(causal);

    summaries.sort_by(|a, b| {
        a.start_ns
            .cmp(&b.start_ns)
            .then_with(|| a.inferred.cmp(&b.inferred))
            .then_with(|| a.trace_id.cmp(&b.trace_id))
    });
    summaries
}

fn clean_catalog_host(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_user = trimmed.rsplit('@').next().unwrap_or(trimmed);
    strip_port_from_addr(without_user)
}

fn resolve_container_ip_in_catalogs(
    ip: &str,
    capture_node: Option<&str>,
    catalogs: &HashMap<String, HostContainerCatalog>,
) -> Option<String> {
    if let Some(cn) = capture_node {
        if let Some(cat) = catalogs.get(cn)
            && let Some(name) = cat.ip_to_container.get(ip)
        {
            return Some(name.clone());
        }
        let clean_cn = clean_catalog_host(cn);
        for (k, cat) in catalogs {
            let cat_host = clean_catalog_host(if cat.capture_node.is_empty() {
                k.as_str()
            } else {
                cat.capture_node.as_str()
            });
            if cat_host == clean_cn
                && let Some(name) = cat.ip_to_container.get(ip)
            {
                return Some(name.clone());
            }
        }
    }
    let mut unique: Option<&str> = None;
    for cat in catalogs.values() {
        if let Some(name) = cat.ip_to_container.get(ip) {
            match unique {
                None => unique = Some(name.as_str()),
                Some(prev) if prev == name.as_str() => {}
                Some(_) => return None,
            }
        }
    }
    unique.map(str::to_string)
}

fn resolve_container_endpoint_in_catalogs(
    endpoint: &str,
    capture_node: Option<&str>,
    catalogs: &HashMap<String, HostContainerCatalog>,
) -> Option<String> {
    let (ip, port) = endpoint
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h, port)))
        .unwrap_or((endpoint, 0));
    if let Some(cname) = resolve_container_ip_in_catalogs(ip, capture_node, catalogs) {
        return Some(if port > 0 {
            format!("{cname}:{port}")
        } else {
            cname
        });
    }
    if port > 0 {
        for (k, cat) in catalogs {
            let cat_host = clean_catalog_host(if cat.capture_node.is_empty() {
                k.as_str()
            } else {
                cat.capture_node.as_str()
            });
            if cat_host == ip
                && let Some((cname, cport)) = cat.host_port_to_container.get(&port)
            {
                let eff_port = if *cport > 0 { *cport } else { port };
                return Some(format!("{cname}:{eff_port}"));
            }
        }
    }
    None
}

/// Enriches every span inside a [`TraceWaterfall`] with discovered Docker container names
/// (`container` for callers, `container:port` for callees / NAT host-port mappings).
pub fn apply_container_catalogs_to_waterfall(
    wf: &mut TraceWaterfall,
    catalogs: &HashMap<String, HostContainerCatalog>,
) {
    if catalogs.is_empty() {
        return;
    }
    for span in &mut wf.spans {
        let cap = span.capture_node.as_deref();
        if let Some(caller_ctr) = resolve_container_ip_in_catalogs(&span.client_ip, cap, catalogs) {
            span.caller_service = Some(caller_ctr);
        }
        if let Some(target_ctr) =
            resolve_container_endpoint_in_catalogs(&span.endpoint, cap, catalogs)
        {
            span.target_service = Some(target_ctr.clone());
            span.service_name = target_ctr;
        }
    }
}

/// Enriches `path_services` on [`TraceSummary`] items using discovered Docker container catalogs.
pub fn apply_container_catalogs_to_summaries(
    summaries: &mut [TraceSummary],
    catalogs: &HashMap<String, HostContainerCatalog>,
) {
    if catalogs.is_empty() {
        return;
    }
    for sum in summaries.iter_mut() {
        let cap = (sum.nodes.len() == 1).then(|| sum.nodes[0].as_str());
        let mut updated: Vec<String> = Vec::with_capacity(sum.path_services.len());
        for seg in &sum.path_services {
            let replaced = resolve_container_endpoint_in_catalogs(seg, cap, catalogs)
                .unwrap_or_else(|| seg.clone());
            if updated.last().is_none_or(|prev| prev != &replaced) {
                updated.push(replaced);
            }
        }
        sum.path_services = updated;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use wirefin_core::{LinkType, PacketId, RawPacket, TraceContext, TraceFormat};
    use wirefin_protocol::{
        DecodedPayload, ProtocolKind, ProtocolMessageSide, ProtocolTransaction, TcpFlags,
        TxSeverity,
    };

    use super::*;
    use crate::analyze_packets;

    fn eth_ipv4_tcp(
        id: u64,
        ts_ns: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> RawPacket {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let l4_len = 20 + payload.len();
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&((20 + l4_len) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(0x50);
        frame.push(flags);
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]);
        frame.extend_from_slice(payload);
        let len = frame.len() as u32;
        RawPacket {
            id: PacketId(id),
            timestamp_ns: ts_ns,
            link_type: LinkType::Ethernet,
            wire_len: len,
            data: Arc::from(frame),
            process: None,
            iface: Some("en0".to_string()),
            capture_node: None,
        }
    }

    fn write_zigzag_varint(out: &mut Vec<u8>, val: i64) {
        let mut z = ((val << 1) ^ (val >> 63)) as u64;
        while z >= 0x80 {
            out.push(((z as u8) & 0x7f) | 0x80);
            z >>= 7;
        }
        out.push(z as u8);
    }

    fn build_kafka_produce_with_traceparent(traceparent: &str) -> Vec<u8> {
        let mut rec_body = Vec::new();
        rec_body.push(0); // attributes
        write_zigzag_varint(&mut rec_body, 0); // ts delta
        write_zigzag_varint(&mut rec_body, 0); // off delta
        write_zigzag_varint(&mut rec_body, -1); // null key
        let val = br#"{"order_id":99}"#;
        write_zigzag_varint(&mut rec_body, val.len() as i64);
        rec_body.extend_from_slice(val);
        write_zigzag_varint(&mut rec_body, 1); // 1 header
        write_zigzag_varint(&mut rec_body, 11);
        rec_body.extend_from_slice(b"traceparent");
        write_zigzag_varint(&mut rec_body, traceparent.len() as i64);
        rec_body.extend_from_slice(traceparent.as_bytes());

        let mut records_bytes = Vec::new();
        write_zigzag_varint(&mut records_bytes, rec_body.len() as i64);
        records_bytes.extend_from_slice(&rec_body);

        let batch_len = (49 + records_bytes.len()) as i32;
        let mut batch = Vec::new();
        batch.extend_from_slice(&0i64.to_be_bytes()); // baseOffset
        batch.extend_from_slice(&batch_len.to_be_bytes());
        batch.extend_from_slice(&0i32.to_be_bytes()); // leader epoch
        batch.push(2u8); // magic = 2
        batch.extend_from_slice(&0u32.to_be_bytes()); // crc
        batch.extend_from_slice(&0i16.to_be_bytes()); // codec = none
        batch.extend_from_slice(&0i32.to_be_bytes()); // lastOffsetDelta
        batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        batch.extend_from_slice(&(-1i64).to_be_bytes());
        batch.extend_from_slice(&(-1i16).to_be_bytes());
        batch.extend_from_slice(&(-1i32).to_be_bytes());
        batch.extend_from_slice(&1i32.to_be_bytes()); // recordsCount
        batch.extend_from_slice(&records_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&0i16.to_be_bytes()); // Produce
        body.extend_from_slice(&7i16.to_be_bytes()); // v7
        body.extend_from_slice(&42i32.to_be_bytes()); // corr
        body.extend_from_slice(&9i16.to_be_bytes());
        body.extend_from_slice(b"order-svc");
        body.extend_from_slice(&(-1i16).to_be_bytes()); // txn_id null
        body.extend_from_slice(&1i16.to_be_bytes()); // acks
        body.extend_from_slice(&3000i32.to_be_bytes()); // timeout_ms
        body.extend_from_slice(&1i32.to_be_bytes()); // topics
        body.extend_from_slice(&6i16.to_be_bytes());
        body.extend_from_slice(b"orders");
        body.extend_from_slice(&1i32.to_be_bytes()); // partitions
        body.extend_from_slice(&0i32.to_be_bytes()); // p0
        body.extend_from_slice(&(batch.len() as i32).to_be_bytes());
        body.extend_from_slice(&batch);

        let mut frame = Vec::new();
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    fn build_mysql_query_packet(sql: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + sql.len());
        let len = (1 + sql.len()) as u32;
        out.push((len & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(0); // seq
        out.push(0x03); // COM_QUERY
        out.extend_from_slice(sql.as_bytes());
        out
    }

    #[test]
    fn correlates_http_grpc_kafka_mysql_trace_waterfall_with_retrans_overlay() {
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let root_span = "00f067aa0ba902b7";
        let grpc_span = "1111222233334444";
        let kafka_span = "5555666677778888";
        let mysql_span = "9999aaaabbbbcccc";

        let t0 = 1_000_000_000u64;
        let http_req = format!(
            "POST /orders HTTP/1.1\r\nHost: gateway.local\r\ntraceparent: 00-{trace_id}-{root_span}-01\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let http_resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";

        let kafka_req =
            build_kafka_produce_with_traceparent(&format!("00-{trace_id}-{kafka_span}-01"));
        let sql = format!(
            "SELECT * FROM orders /*traceparent='00-{trace_id}-{mysql_span}-01'*/ WHERE id = 99"
        );
        let mysql_req = build_mysql_query_packet(&sql);
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];

        let pkts = vec![
            // Flow 1: HTTP/1.1 root span
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                50001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                2,
                t0 + 5_000_000,
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                8080,
                50001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http_resp.as_bytes(),
            ),
            // Flow 2: Kafka Produce with RecordBatch v2 header + TCP retransmission!
            eth_ipv4_tcp(
                3,
                t0 + 10_000_000,
                [10, 0, 0, 2],
                [10, 0, 0, 3],
                50002,
                9092,
                100,
                TcpFlags::PSH | TcpFlags::ACK,
                &kafka_req,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 12_000_000,
                [10, 0, 0, 2],
                [10, 0, 0, 3],
                50002,
                9092,
                100,
                TcpFlags::PSH | TcpFlags::ACK,
                &kafka_req,
            ),
            // Flow 3: MySQL COM_QUERY with sqlcommenter traceparent
            eth_ipv4_tcp(
                5,
                t0 + 20_000_000,
                [10, 0, 0, 2],
                [10, 0, 0, 4],
                50003,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 25_000_000,
                [10, 0, 0, 4],
                [10, 0, 0, 2],
                3306,
                50003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(flows.len(), 3);

        // Inject a synthetic gRPC child span on Flow 1 via extra_txs pointing at root_span.
        let mut extra_txs: HashMap<FlowId, Vec<ProtocolTransaction>> = HashMap::new();
        let grpc_flow_id = FlowId(99);
        let mut grpc_flow = flows[0].clone();
        grpc_flow.id = grpc_flow_id;
        grpc_flow.service_name = "inventory.grpc".to_string();
        grpc_flow.app_proto = wirefin_core::AppProto::Grpc;
        grpc_flow.start_ns = t0 + 2_000_000;
        grpc_flow.end_ns = t0 + 8_000_000;
        grpc_flow.traces = Vec::new();
        let mut all_flows = flows;
        all_flows.push(grpc_flow);

        extra_txs.insert(
            grpc_flow_id,
            vec![ProtocolTransaction {
                kind: ProtocolKind::Grpc,
                index: 0,
                tag: "S1".to_string(),
                operation: "gRPC".to_string(),
                target: "/inventory.Stock/Reserve".to_string(),
                status_text: "0 OK".to_string(),
                severity: TxSeverity::Ok,
                error_detail: None,
                duration_ns: Some(6_000_000),
                response_size: 32,
                badges: vec!["gRPC".to_string()],
                curl: None,
                request: Some(ProtocolMessageSide {
                    label: "Request".to_string(),
                    summary: "POST /inventory.Stock/Reserve".to_string(),
                    metadata: Vec::new(),
                    query_params: Vec::new(),
                    payload: DecodedPayload::Empty,
                    raw_text: None,
                    note: None,
                    byte_len: 16,
                    packet_ids: Vec::new(),
                    stream_range: (0, 16),
                }),
                response: None,
                traces: vec![TraceContext {
                    trace_id: trace_id.to_string(),
                    span_id: Some(grpc_span.to_string()),
                    parent_span_id: Some(root_span.to_string()),
                    sampled: Some(true),
                    format: TraceFormat::W3c,
                    trace_state: None,
                    parent_service: None,
                    parent_endpoint: None,
                    source_header: "traceparent".to_string(),
                    raw_value: format!("00-{trace_id}-{grpc_span}-01"),
                }],
            }],
        );

        let summaries = list_all_traces(&all_flows, &extra_txs);
        assert_eq!(summaries.len(), 1);
        let summary = &summaries[0];
        assert_eq!(summary.trace_id, trace_id);
        assert_eq!(summary.flow_ids.len(), 4);
        assert_eq!(summary.span_count, 4);
        assert!(summary.total_retransmissions >= 1);
        assert!(summary.formats.contains(&TraceFormat::W3c));
        assert!(summary.formats.contains(&TraceFormat::SqlCommenter));

        let wf = build_trace_waterfall(&all_flows, trace_id, &extra_txs).expect("waterfall");
        assert_eq!(wf.total_flows, 4);
        assert_eq!(wf.total_spans, 4);

        let http_node = wf
            .spans
            .iter()
            .find(|s| s.protocol == "HTTP/1.1")
            .expect("HTTP node");
        assert_eq!(http_node.depth, 0);

        let grpc_node = wf
            .spans
            .iter()
            .find(|s| s.protocol == "gRPC")
            .expect("gRPC node");
        assert_eq!(grpc_node.depth, 1);

        let kafka_node = wf
            .spans
            .iter()
            .find(|s| s.protocol == "Kafka")
            .expect("Kafka node");
        assert!(kafka_node.tcp_retransmissions >= 1);
        assert!(
            kafka_node
                .network_hint
                .as_deref()
                .is_some_and(|h| h.contains("retrans"))
        );

        let mysql_node = wf
            .spans
            .iter()
            .find(|s| s.protocol == "MySQL")
            .expect("MySQL node");
        assert_eq!(mysql_node.trace.format, TraceFormat::SqlCommenter);
    }

    #[test]
    fn infers_sw8_hierarchy_service_map_gaps_and_headless_db_redis_spans() {
        // SkyWalking sw8 format: 1-<b64 trace>-<b64 seg>-<span_idx>-<b64 svc>-<b64 inst>-<b64 ep>-<b64 target>
        // trace = "a8a3a32fb8c4428c.189.10001"
        // seg1  = "seg-alarm-0001" -> "c2VnLWFsYXJtLTAwMDE="
        // seg2  = "seg-system-0002" -> "c2VnLXN5c3RlbS0wMDAy"
        // svc1  = "uniops-alarm" -> "dW5pb3BzLWFsYXJt"
        // svc2  = "uniops-system" -> "dW5pb3BzLXN5c3RlbQ=="
        // ep1   = "/api/alarm" -> "L2FwaS9hbGFybQ=="
        // ep2   = "POST:/inner/v1/user/list" -> "UE9TVDovSW5uZXIvdjEvdXNlci9saXN0" (use exact path)
        // target1 = "uniops-asset:8082" -> "dW5pb3BzLWFzc2V0OjgwODI="
        // target2 = "192.40.0.217:13080" -> "MTkyLjQwLjAuMjE3OjEzMDgw"
        let b64 = |s: &str| {
            const TBL: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let bytes = s.as_bytes();
            let mut out = String::new();
            let mut i = 0;
            while i < bytes.len() {
                let b0 = bytes[i];
                let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
                out.push(TBL[(b0 >> 2) as usize] as char);
                out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(if i + 1 < bytes.len() {
                    TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
                } else {
                    '='
                });
                out.push(if i + 2 < bytes.len() {
                    TBL[(b2 & 0x3f) as usize] as char
                } else {
                    '='
                });
                i += 3;
            }
            out
        };

        let tid = "a8a3a32fb8c4428c.189.10001";
        let sw8_1 = format!(
            "1-{}-{}-1-{}-{}-{}-{}",
            b64(tid),
            b64("a8a3a32fb8c4428c.189.10001"),
            b64("uniops-component-alarm"),
            b64("inst-1"),
            b64("POST:/api/v1/alarm/fire"),
            b64("uniops-component-asset:8082")
        );
        let sw8_2 = format!(
            "1-{}-{}-3-{}-{}-{}-{}",
            b64(tid),
            b64("a8a3a32fb8c4428c.189.10001"),
            b64("uniops-component-alarm"),
            b64("inst-1"),
            b64("POST:/api/v1/alarm/fire"),
            b64("192.40.0.217:13080")
        );
        // Child hop emitted by uniops-component-system (running on 192.40.0.217) while sw8_2 is active!
        let sw8_3 = format!(
            "1-{}-{}-2-{}-{}-{}-{}",
            b64(tid),
            b64("d09797653b991100.42.10002"),
            b64("uniops-component-system"),
            b64("inst-2"),
            b64("POST:/inner/v1/user/list-alarm-recipient"),
            b64("192.40.0.218:9090")
        );

        let t0 = 5_000_000_000u64;
        let http1_req = format!(
            "GET /inner/v1/asset/owner HTTP/1.1\r\nHost: 192.40.0.217:8082\r\nsw8: {sw8_1}\r\n\r\n"
        );
        let http2_req = format!(
            "POST /inner/v1/user/list-alarm-recipient HTTP/1.1\r\nHost: 192.40.0.217:13080\r\nsw8: {sw8_2}\r\n\r\n"
        );
        let http3_req = format!(
            "GET /inner/v1/role/members HTTP/1.1\r\nHost: 192.40.0.218:9090\r\nsw8: {sw8_3}\r\n\r\n"
        );
        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";

        // Headless MySQL query executed by alarm host (192.40.0.216) during the 20ms gap!
        let mysql_gap_req =
            build_mysql_query_packet("SELECT owner_id FROM alarm_rules WHERE id = 7");
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        // Unrelated MySQL query outside trace window (must NOT be correlated!)
        let mysql_late_req = build_mysql_query_packet("SELECT * FROM unrelated_table");

        let pkts = vec![
            // Span 1: 0..10ms
            eth_ipv4_tcp(
                1,
                t0,
                [192, 40, 0, 216],
                [192, 40, 0, 217],
                40001,
                8082,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http1_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                2,
                t0 + 10_000_000,
                [192, 40, 0, 217],
                [192, 40, 0, 216],
                8082,
                40001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            // Headless MySQL query during gap: 14..26ms
            eth_ipv4_tcp(
                3,
                t0 + 14_000_000,
                [192, 40, 0, 216],
                [192, 40, 0, 220],
                40002,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_gap_req,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 26_000_000,
                [192, 40, 0, 220],
                [192, 40, 0, 216],
                3306,
                40002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
            // Span 2: 35..60ms
            eth_ipv4_tcp(
                5,
                t0 + 35_000_000,
                [192, 40, 0, 216],
                [192, 40, 0, 217],
                40003,
                13080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http2_req.as_bytes(),
            ),
            // Span 3: 40..52ms (nested inside Span 2, emitted from 192.40.0.217!)
            eth_ipv4_tcp(
                6,
                t0 + 40_000_000,
                [192, 40, 0, 217],
                [192, 40, 0, 218],
                40004,
                9090,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http3_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                7,
                t0 + 52_000_000,
                [192, 40, 0, 218],
                [192, 40, 0, 217],
                9090,
                40004,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            eth_ipv4_tcp(
                8,
                t0 + 60_000_000,
                [192, 40, 0, 217],
                [192, 40, 0, 216],
                13080,
                40003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            // Unrelated late MySQL query at +500ms (must be excluded)
            eth_ipv4_tcp(
                9,
                t0 + 500_000_000,
                [192, 40, 0, 216],
                [192, 40, 0, 220],
                40005,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_late_req,
            ),
            eth_ipv4_tcp(
                10,
                t0 + 505_000_000,
                [192, 40, 0, 220],
                [192, 40, 0, 216],
                3306,
                40005,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
        ];

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();

        // 1) Explicit-only waterfall detects the 25ms gap and still reports 1 inferred DB candidate.
        let wf_explicit = build_trace_waterfall_with_options(&flows, tid, &empty, false).unwrap();
        assert_eq!(wf_explicit.explicit_spans, 3);
        assert_eq!(wf_explicit.inferred_spans, 0);
        assert_eq!(wf_explicit.inferred_available, 1);
        assert!(wf_explicit.total_gap_ms >= 24.0);
        // Span 1 learned target_service from sw8 target_address!
        assert_eq!(
            wf_explicit.spans[0].target_service.as_deref(),
            Some("uniops-component-asset")
        );
        // Span 2 learned target_service ("uniops-component-system") from nested Span 3!
        assert_eq!(
            wf_explicit.spans[1].target_service.as_deref(),
            Some("uniops-component-system")
        );
        // Span 3 must be indented under Span 2 (depth == 1)!
        assert_eq!(wf_explicit.spans[1].depth, 0);
        assert_eq!(wf_explicit.spans[2].depth, 1);

        // 2) With include_inferred = true, the headless MySQL query fills the gap cleanly!
        let wf_full = build_trace_waterfall_with_options(&flows, tid, &empty, true).unwrap();
        assert_eq!(wf_full.explicit_spans, 3);
        assert_eq!(wf_full.inferred_spans, 1);
        assert_eq!(wf_full.spans.len(), 4);
        assert_eq!(
            wf_full.spans[1].correlation,
            TraceSpanCorrelation::InferredWindow
        );
        assert_eq!(wf_full.spans[1].protocol, "MySQL");
        assert!(wf_full.spans[1].target.contains("alarm_rules"));
        assert!(wf_full.total_gap_ms < wf_explicit.total_gap_ms);

        // 3) Compact span_id formatter preserves SkyWalking `:span_idx`!
        assert_eq!(
            format_short_span_id("a8a3a32fb8c4428c9c91ab241a768d18.189.17984429377161751:3"),
            "a8a3a3…:3"
        );
    }
}
