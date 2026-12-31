//! Headerless (OTel/SW8-free) causal call chain reconstruction across flows and capture nodes.
//!
//! Reconstructs multi-hop request trees purely from wire-level signals:
//! - Semantic business keys (`order_id`, `request_id`, `job_id`, Redis `order:<id>`, SQL predicates,
//!   Kafka keys/bodies, HTTP path/query/headers/JSON)
//! - Calibrated time-window containment + host/PID affinity with concurrency penalties
//! - Multi-node dual-vantage 5-tuple coalescing
//! - Lightweight `wirefin-probe` Edge Summary fallback so Swarm Mode works without raw fetch

use std::collections::{BTreeSet, HashMap, HashSet};

use wirefin_core::{
    AppProto, Direction, FlowChain, FlowId, FlowKey, Severity, TraceContext, TraceFormat,
};
use wirefin_protocol::{DecodedPayload, ProtocolTransaction};

use crate::trace_graph::{
    MIN_DISPLAY_GAP_MS, ServiceDirectory, TraceSpanCorrelation, TraceSpanNode, TraceSummary,
    TraceWaterfall, calibrate_flow_ts, compute_network_overlay, resolve_txs_for_flow,
    severity_from_tx, strip_port_from_addr, tx_time_window,
};

const MAX_TXS_PER_FLOW: usize = 48;
const MAX_INFERRED_SPANS: usize = 24;
const MAX_AUTO_TRACES: usize = 64;

const KEY_PRE_SLACK_NS: u64 = 5_000_000;
const KEY_POST_SLACK_NS: u64 = 500_000_000;
const KAFKA_POST_SLACK_NS: u64 = 5_000_000_000;
const WINDOW_PRE_SLACK_NS: u64 = 2_000_000;
const DNS_WINDOW_PRE_SLACK_NS: u64 = 10_000_000;
const WINDOW_POST_SLACK_NS: u64 = 5_000_000;
const DUAL_VANTAGE_WINDOW_NS: u64 = 20_000_000;
const MIN_WINDOW_CONFIDENCE: u8 = 55;

const BUSINESS_KEY_WHITELIST: &[&str] = &[
    "order_id",
    "orderid",
    "order_no",
    "biz_id",
    "biz_no",
    "req_id",
    "request_id",
    "correlation_id",
    "session_id",
    "tx_id",
    "txn_id",
    "trade_no",
    "job_id",
    "task_id",
    "call_id",
    "user_id",
    "account_id",
    "device_id",
];

const PLACEHOLDER_VALUES: &[&str] = &[
    "0",
    "1",
    "true",
    "false",
    "null",
    "none",
    "undefined",
    "test",
    "admin",
    "default",
];

/// Returns `true` if `trace_id` identifies a headerless auto-inferred causal trace (`auto-*`).
pub fn is_auto_inferred_trace_id(trace_id: &str) -> bool {
    trace_id.trim().to_ascii_lowercase().starts_with("auto-")
}

#[derive(Debug, Clone)]
struct CandidateEvent {
    flow_id: FlowId,
    flow_key_canonical: FlowKey,
    tx_index: Option<usize>,
    app_proto: AppProto,
    protocol: String,
    service_name: String,
    caller_service: Option<String>,
    target_service: Option<String>,
    client_ip: String,
    server_ip: String,
    endpoint: String,
    pid: Option<u32>,
    process_name: Option<String>,
    capture_node: Option<String>,
    observed_nodes: BTreeSet<String>,
    has_dual_vantage: bool,
    operation: String,
    target: String,
    status: String,
    severity: Severity,
    start_ns: u64,
    end_ns: u64,
    duration_ms: f64,
    is_summary_flow: bool,
    is_decrypted_https: bool,
    business_keys: BTreeSet<(String, String)>,
    kafka_topic: Option<String>,
    kafka_role: Option<KafkaRole>,
    tcp_retransmissions: u32,
    tcp_resets: u32,
    tls_handshake_ms: Option<f64>,
    network_hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KafkaRole {
    Produce,
    Consume,
}

#[derive(Debug, Clone)]
struct ParentLink {
    parent_idx: usize,
    correlation: TraceSpanCorrelation,
    confidence: u8,
    reason: String,
}

/// Discovers headerless causal call chains across flows without explicit distributed trace headers.
pub(crate) fn discover_causal_trace_summaries(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    service_dir: &ServiceDirectory,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Vec<TraceSummary> {
    let forest = build_causal_forest(flows, extra_txs, service_dir, node_clock_offsets);
    let mut ranked: Vec<(TraceSummary, ChainRankKey)> = Vec::new();

    for root_idx in &forest.roots {
        if let Some((
            wf,
            nodes_set,
            protos_set,
            flow_ids_set,
            total_retrans,
            max_depth,
            key_links,
        )) = materialize_chain(&forest, *root_idx)
        {
            let (root_operation, root_target) = wf
                .spans
                .first()
                .map(|s| (s.operation.clone(), s.target.clone()))
                .unwrap_or_default();
            let rank = ChainRankKey {
                has_error: wf.error_spans > 0,
                max_depth,
                key_links,
                avg_confidence: wf.avg_confidence,
                duration_ms: wf.total_duration_ms,
                start_ns: wf.start_ns,
                trace_id: wf.trace_id.clone(),
            };
            ranked.push((
                TraceSummary {
                    trace_id: wf.trace_id,
                    formats: wf.formats,
                    flow_ids: flow_ids_set.into_iter().collect(),
                    span_count: wf.total_spans,
                    error_spans: wf.error_spans,
                    protocols: protos_set.into_iter().collect(),
                    nodes: nodes_set.into_iter().collect(),
                    root_operation,
                    root_target,
                    start_ns: wf.start_ns,
                    end_ns: wf.end_ns,
                    total_duration_ms: wf.total_duration_ms,
                    total_retransmissions: total_retrans,
                    inferred: true,
                    avg_confidence: wf.avg_confidence,
                },
                rank,
            ));
        }
    }

    ranked.sort_by(|a, b| b.1.cmp_desc(&a.1));
    ranked.truncate(MAX_AUTO_TRACES);

    let mut summaries: Vec<TraceSummary> = ranked.into_iter().map(|(s, _)| s).collect();
    summaries.sort_by(|a, b| {
        a.start_ns
            .cmp(&b.start_ns)
            .then_with(|| a.trace_id.cmp(&b.trace_id))
    });
    summaries
}

/// Builds a single headerless causal [`TraceWaterfall`] for an `auto-f{flow_id}-t{tx_idx}` ID.
pub(crate) fn build_causal_trace_waterfall(
    flows: &[FlowChain],
    trace_id: &str,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Option<TraceWaterfall> {
    let target_lower = trace_id.trim().to_ascii_lowercase();
    let service_dir = ServiceDirectory::learn(flows, extra_txs);
    let forest = build_causal_forest(flows, extra_txs, &service_dir, node_clock_offsets);

    for root_idx in &forest.roots {
        let ev = &forest.events[*root_idx];
        let id = format_auto_trace_id(ev.flow_id, ev.tx_index);
        if id.eq_ignore_ascii_case(&target_lower)
            && let Some((wf, _, _, _, _, _, _)) = materialize_chain(&forest, *root_idx)
        {
            return Some(wf);
        }
    }
    None
}

#[derive(Debug, Clone)]
struct ChainRankKey {
    has_error: bool,
    max_depth: usize,
    key_links: usize,
    avg_confidence: u8,
    duration_ms: f64,
    start_ns: u64,
    trace_id: String,
}

impl ChainRankKey {
    fn cmp_desc(&self, other: &Self) -> std::cmp::Ordering {
        self.has_error
            .cmp(&other.has_error)
            .then_with(|| self.max_depth.cmp(&other.max_depth))
            .then_with(|| self.key_links.cmp(&other.key_links))
            .then_with(|| self.avg_confidence.cmp(&other.avg_confidence))
            .then_with(|| {
                self.duration_ms
                    .partial_cmp(&other.duration_ms)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| other.start_ns.cmp(&self.start_ns))
            .then_with(|| other.trace_id.cmp(&self.trace_id))
    }
}

struct CausalForest {
    events: Vec<CandidateEvent>,
    parent_of: Vec<Option<ParentLink>>,
    children_of: Vec<Vec<usize>>,
    roots: Vec<usize>,
}

fn format_auto_trace_id(flow_id: FlowId, tx_index: Option<usize>) -> String {
    format!("auto-f{}-t{}", flow_id.0, tx_index.unwrap_or(0))
}

fn is_noise_flow(flow: &FlowChain) -> bool {
    if matches!(
        flow.app_proto,
        AppProto::Arp
            | AppProto::Icmp
            | AppProto::Icmpv6
            | AppProto::Igmp
            | AppProto::Lldp
            | AppProto::Stp
            | AppProto::Ospf
            | AppProto::Bgp
            | AppProto::Isis
            | AppProto::Bfd
            | AppProto::Vrrp
            | AppProto::Eigrp
            | AppProto::Pim
    ) {
        return true;
    }
    flow.key.server.port == 22 || flow.key.client.port == 22
}

fn is_noise_target(target: &str) -> bool {
    let path = target
        .split('?')
        .next()
        .unwrap_or(target)
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    matches!(
        path.as_str(),
        "/v1/traces"
            | "/v1/metrics"
            | "/metrics"
            | "/health"
            | "/healthz"
            | "/readyz"
            | "/ping"
            | "/actuator/health"
    )
}

fn is_probe_summary_flow(flow: &FlowChain) -> bool {
    flow.stages.iter().any(|st| {
        st.packets.iter().any(|pkt| {
            pkt.layers
                .iter()
                .any(|l| l.title == "Edge Probe Summary" || l.title == "Edge Summary")
        })
    })
}

fn normalize_key_name(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase().replace('-', "_");
    let stripped = lower.strip_prefix("x_").unwrap_or(&lower);
    let canonical = match stripped {
        "orderid" => "order_id",
        "req_id" => "request_id",
        "txn_id" => "tx_id",
        other => other,
    };
    BUSINESS_KEY_WHITELIST
        .iter()
        .copied()
        .find(|&w| w == canonical)
}

fn is_valid_key_value(raw: &str) -> bool {
    let v = raw.trim();
    if v.len() < 4 || v.len() > 64 {
        return false;
    }
    if !v
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    !PLACEHOLDER_VALUES.contains(&lower.as_str())
}

fn insert_bkey(out: &mut BTreeSet<(String, String)>, raw_key: &str, raw_val: &str) {
    if let Some(norm_key) = normalize_key_name(raw_key) {
        let val = raw_val.trim();
        if is_valid_key_value(val) {
            out.insert((norm_key.to_string(), val.to_string()));
        }
    }
}

fn extract_colon_tokens(text: &str, out: &mut BTreeSet<(String, String)>) {
    const PREFIXES: &[(&str, &str)] = &[
        ("order:", "order_id"),
        ("task:", "task_id"),
        ("job:", "job_id"),
        ("session:", "session_id"),
        ("user:", "user_id"),
    ];
    let lower = text.to_ascii_lowercase();
    for (prefix, norm_key) in PREFIXES {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(prefix) {
            let pos = start + rel + prefix.len();
            let boundary_ok =
                start + rel == 0 || !text.as_bytes()[start + rel - 1].is_ascii_alphanumeric();
            if boundary_ok && pos < text.len() {
                let tail = &text[pos..];
                let end = tail
                    .bytes()
                    .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    .count();
                if end > 0 {
                    let val = &tail[..end];
                    if is_valid_key_value(val) {
                        out.insert(((*norm_key).to_string(), val.to_string()));
                    }
                }
            }
            start = pos;
        }
    }
}

fn extract_path_segment_keys(target: &str, out: &mut BTreeSet<(String, String)>) {
    const SEG_KEYS: &[(&str, &str)] = &[
        ("orders", "order_id"),
        ("order", "order_id"),
        ("tasks", "task_id"),
        ("task", "task_id"),
        ("jobs", "job_id"),
        ("job", "job_id"),
        ("sessions", "session_id"),
        ("session", "session_id"),
        ("users", "user_id"),
        ("user", "user_id"),
        ("accounts", "account_id"),
        ("account", "account_id"),
        ("devices", "device_id"),
        ("device", "device_id"),
        ("trades", "trade_no"),
        ("trade", "trade_no"),
        ("tx", "tx_id"),
    ];
    let path = target.split('?').next().unwrap_or(target);
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for pair in segs.windows(2) {
        let seg_lower = pair[0].to_ascii_lowercase();
        if let Some(&(_, norm_key)) = SEG_KEYS.iter().find(|(s, _)| *s == seg_lower) {
            let val = pair[1];
            if is_valid_key_value(val) && val.bytes().any(|b| b.is_ascii_digit()) {
                out.insert((norm_key.to_string(), val.to_string()));
            }
        }
    }
}

fn extract_kv_from_text(text: &str, out: &mut BTreeSet<(String, String)>) {
    if text.is_empty() {
        return;
    }
    extract_colon_tokens(text, out);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let k_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            let key = &text[k_start..i];
            if normalize_key_name(key).is_none() {
                continue;
            }
            let mut j = i;
            // Skip optional quote closing key in JSON: "order_id":"..."
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                j += 1;
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let quote = if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    Some(q)
                } else {
                    None
                };
                let v_start = j;
                while j < bytes.len() {
                    let b = bytes[j];
                    if let Some(q) = quote {
                        if b == q {
                            break;
                        }
                    } else if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
                        break;
                    }
                    j += 1;
                }
                if j > v_start {
                    insert_bkey(out, key, &text[v_start..j]);
                }
                i = j;
            }
        } else {
            i += 1;
        }
    }
}

fn extract_business_keys_from_tx(tx: &ProtocolTransaction) -> BTreeSet<(String, String)> {
    let mut keys = BTreeSet::new();
    extract_path_segment_keys(&tx.target, &mut keys);
    extract_kv_from_text(&tx.target, &mut keys);

    if let Some(q_idx) = tx.target.find('?') {
        for part in tx.target[q_idx + 1..].split('&') {
            if let Some((k, v)) = part.split_once('=') {
                insert_bkey(&mut keys, k, v);
            }
        }
    }

    if let Some(ref req) = tx.request {
        for (k, v) in &req.query_params {
            insert_bkey(&mut keys, k, v);
        }
        for (k, v) in &req.metadata {
            insert_bkey(&mut keys, k, v);
            if k.eq_ignore_ascii_case("key") || k.eq_ignore_ascii_case("message-key") {
                extract_kv_from_text(v, &mut keys);
            }
        }
        if let Some(ref raw) = req.raw_text {
            extract_kv_from_text(raw, &mut keys);
        }
        match &req.payload {
            DecodedPayload::Json { pretty, .. } => {
                extract_kv_from_text(pretty, &mut keys);
            }
            DecodedPayload::FormUrlEncoded { pairs, .. } => {
                for (k, v) in pairs {
                    insert_bkey(&mut keys, k, v);
                }
            }
            DecodedPayload::Multipart { summary_json, .. } => {
                extract_kv_from_text(summary_json, &mut keys);
            }
            DecodedPayload::Text { text, .. } => {
                extract_kv_from_text(text, &mut keys);
            }
            DecodedPayload::Empty | DecodedPayload::Binary { .. } => {}
        }
    }

    keys
}

fn detect_kafka_info(
    app_proto: AppProto,
    operation: &str,
    target: &str,
    tx: Option<&ProtocolTransaction>,
) -> (Option<String>, Option<KafkaRole>) {
    if app_proto != AppProto::Kafka {
        return (None, None);
    }
    let op_lower = operation.to_ascii_lowercase();
    let role = if op_lower.contains("produce") {
        Some(KafkaRole::Produce)
    } else if op_lower.contains("fetch") || op_lower.contains("consume") {
        Some(KafkaRole::Consume)
    } else {
        None
    };

    let mut topic = tx.and_then(|t| {
        t.request.as_ref().and_then(|req| {
            req.metadata
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("topic"))
                .map(|(_, v)| v.trim().to_string())
        })
    });
    if topic.is_none() {
        let trimmed = target.trim();
        let candidate = trimmed
            .split([' ', ':', '?', '['])
            .next()
            .unwrap_or(trimmed)
            .trim();
        if !candidate.is_empty() && !candidate.eq_ignore_ascii_case("kafka") {
            topic = Some(candidate.to_string());
        }
    }
    (topic, role)
}

fn parse_probe_summary_txs(flow: &FlowChain) -> Vec<(usize, String, String, String, String, f64)> {
    let mut parsed = Vec::new();
    for stage in &flow.stages {
        for pkt in &stage.packets {
            for layer in &pkt.layers {
                if layer.title != "Edge Probe Summary" && layer.title != "Edge Summary" {
                    continue;
                }
                for field in &layer.fields {
                    let Some((proto, idx_str)) = field.name.rsplit_once(" #") else {
                        continue;
                    };
                    let Ok(idx) = idx_str.trim().parse::<usize>() else {
                        continue;
                    };
                    let val = field.value.trim();
                    let (lhs, rhs) = val.split_once(" -> ").unwrap_or((val, "OK"));
                    let (method, target) = lhs.split_once(' ').unwrap_or((proto, lhs));
                    let (status, lat_ms) = if let Some((st, rest)) = rhs.rsplit_once(" (") {
                        let ms = rest
                            .trim_end_matches(')')
                            .trim_end_matches("ms")
                            .trim()
                            .parse::<f64>()
                            .unwrap_or_else(|_| flow.duration_ms());
                        (st.trim(), ms)
                    } else {
                        (rhs.trim(), flow.duration_ms())
                    };
                    parsed.push((
                        idx,
                        proto.trim().to_string(),
                        method.trim().to_string(),
                        target.trim().to_string(),
                        status.to_string(),
                        lat_ms.max(0.0),
                    ));
                }
            }
        }
    }
    parsed
}

fn select_representative_indices(txs: &[ProtocolTransaction], flow: &FlowChain) -> Vec<usize> {
    if txs.len() <= MAX_TXS_PER_FLOW {
        return (0..txs.len()).collect();
    }
    let mut indices: Vec<usize> = (0..txs.len()).collect();
    indices.sort_by(|&a, &b| {
        let ta = &txs[a];
        let tb = &txs[b];
        let err_a = matches!(ta.severity, wirefin_protocol::TxSeverity::Error);
        let err_b = matches!(tb.severity, wirefin_protocol::TxSeverity::Error);
        let (_, end_a) = tx_time_window(flow, ta);
        let (_, end_b) = tx_time_window(flow, tb);
        let dur_a = ta
            .duration_ns
            .unwrap_or_else(|| end_a.saturating_sub(flow.start_ns));
        let dur_b = tb
            .duration_ns
            .unwrap_or_else(|| end_b.saturating_sub(flow.start_ns));
        err_b
            .cmp(&err_a)
            .then_with(|| dur_b.cmp(&dur_a))
            .then_with(|| a.cmp(&b))
    });
    indices.truncate(MAX_TXS_PER_FLOW);
    indices.sort_unstable();
    indices
}

fn collect_candidate_events(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    service_dir: &ServiceDirectory,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> Vec<CandidateEvent> {
    let mut events = Vec::new();

    for flow in flows {
        if !flow.traces.is_empty() || is_noise_flow(flow) {
            continue;
        }
        let client_ip = flow.key.client.ip.to_string();
        let server_ip = flow.key.server.ip.to_string();
        let endpoint = flow.key.server.to_string();
        let pid = flow.process.as_ref().map(|p| p.pid);
        let process_name = flow.process.as_ref().map(|p| p.name.clone());
        let caller_service = service_dir.single_service_for_ip(&client_ip);
        let target_service = service_dir.resolve_target_service(flow, None);
        let overlay = compute_network_overlay(flow);
        let is_summary = is_probe_summary_flow(flow);
        let mut observed_nodes = BTreeSet::new();
        if let Some(ref cn) = flow.capture_node
            && !cn.trim().is_empty()
        {
            observed_nodes.insert(cn.clone());
        }

        // DNS flows emit one event per outbound DNS query pair.
        if flow.app_proto == AppProto::Dns && !is_summary {
            let mut seen_pairs: HashSet<u64> = HashSet::new();
            let mut dns_count = 0usize;
            for stage in &flow.stages {
                for pkt in &stage.packets {
                    if pkt.direction != Direction::Outbound || dns_count >= MAX_TXS_PER_FLOW {
                        continue;
                    }
                    if let Some(pair_id) = pkt.pair_id
                        && !seen_pairs.insert(pair_id)
                    {
                        continue;
                    }
                    dns_count += 1;
                    let start_ns = calibrate_flow_ts(flow, pkt.timestamp_ns, node_clock_offsets);
                    let peer = flow.find_peer(pkt.id);
                    let end_ns = peer.map_or(start_ns, |r| {
                        calibrate_flow_ts(flow, r.timestamp_ns, node_clock_offsets).max(start_ns)
                    });
                    let duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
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
                    let severity = if status == "OK" {
                        Severity::Ok
                    } else {
                        Severity::Warn
                    };
                    let target = pkt
                        .summary
                        .strip_prefix("DNS Query ")
                        .or_else(|| pkt.summary.strip_prefix("DNS "))
                        .unwrap_or(&pkt.summary)
                        .trim()
                        .to_string();
                    events.push(CandidateEvent {
                        flow_id: flow.id,
                        flow_key_canonical: flow.key.canonical(),
                        tx_index: Some(dns_count - 1),
                        app_proto: AppProto::Dns,
                        protocol: "DNS".to_string(),
                        service_name: flow.service_name.clone(),
                        caller_service: caller_service.clone(),
                        target_service: target_service.clone(),
                        client_ip: client_ip.clone(),
                        server_ip: server_ip.clone(),
                        endpoint: endpoint.clone(),
                        pid,
                        process_name: process_name.clone(),
                        capture_node: flow.capture_node.clone(),
                        observed_nodes: observed_nodes.clone(),
                        has_dual_vantage: false,
                        operation: "DNS".to_string(),
                        target,
                        status,
                        severity,
                        start_ns,
                        end_ns,
                        duration_ms,
                        is_summary_flow: false,
                        is_decrypted_https: false,
                        business_keys: BTreeSet::new(),
                        kafka_topic: None,
                        kafka_role: None,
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
        if !txs.is_empty() {
            let is_decrypted_https =
                flow.app_proto == AppProto::Https && extra_txs.contains_key(&flow.id);
            let selected = select_representative_indices(&txs, flow);
            for tx_idx in selected {
                let tx = &txs[tx_idx];
                if !tx.traces.is_empty() || is_noise_target(&tx.target) {
                    continue;
                }
                let (raw_start, raw_end) = tx_time_window(flow, tx);
                let start_ns = calibrate_flow_ts(flow, raw_start, node_clock_offsets);
                let end_ns = calibrate_flow_ts(flow, raw_end, node_clock_offsets).max(start_ns);
                let duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
                let business_keys = extract_business_keys_from_tx(tx);
                let (kafka_topic, kafka_role) =
                    detect_kafka_info(flow.app_proto, &tx.operation, &tx.target, Some(tx));
                events.push(CandidateEvent {
                    flow_id: flow.id,
                    flow_key_canonical: flow.key.canonical(),
                    tx_index: Some(tx_idx),
                    app_proto: flow.app_proto,
                    protocol: tx.kind.label().to_string(),
                    service_name: flow.service_name.clone(),
                    caller_service: caller_service.clone(),
                    target_service: target_service.clone(),
                    client_ip: client_ip.clone(),
                    server_ip: server_ip.clone(),
                    endpoint: endpoint.clone(),
                    pid,
                    process_name: process_name.clone(),
                    capture_node: flow.capture_node.clone(),
                    observed_nodes: observed_nodes.clone(),
                    has_dual_vantage: false,
                    operation: tx.operation.clone(),
                    target: tx.target.clone(),
                    status: tx.status_text.clone(),
                    severity: severity_from_tx(tx.severity),
                    start_ns,
                    end_ns,
                    duration_ms,
                    is_summary_flow: is_summary,
                    is_decrypted_https,
                    business_keys,
                    kafka_topic,
                    kafka_role,
                    tcp_retransmissions: overlay.retransmissions,
                    tcp_resets: overlay.resets,
                    tls_handshake_ms: overlay.tls_handshake_ms,
                    network_hint: overlay.hint.clone(),
                });
            }
            continue;
        }

        // Unhydrated `wirefin-probe` Edge Summary fallback.
        if is_summary {
            let summary_txs = parse_probe_summary_txs(flow);
            let flow_start = calibrate_flow_ts(flow, flow.start_ns, node_clock_offsets);
            let flow_end = calibrate_flow_ts(flow, flow.end_ns, node_clock_offsets).max(flow_start);
            if !summary_txs.is_empty() {
                for (idx, proto, method, target, status, lat_ms) in
                    summary_txs.into_iter().take(MAX_TXS_PER_FLOW)
                {
                    if is_noise_target(&target) {
                        continue;
                    }
                    let mut business_keys = BTreeSet::new();
                    extract_path_segment_keys(&target, &mut business_keys);
                    extract_kv_from_text(&target, &mut business_keys);
                    let dur_ns = (lat_ms * 1_000_000.0) as u64;
                    let end_ns = if dur_ns > 0 {
                        flow_start
                            .saturating_add(dur_ns)
                            .min(flow_end.max(flow_start.saturating_add(dur_ns)))
                    } else {
                        flow_end
                    };
                    let duration_ms = end_ns.saturating_sub(flow_start) as f64 / 1_000_000.0;
                    let (kafka_topic, kafka_role) =
                        detect_kafka_info(flow.app_proto, &method, &target, None);
                    events.push(CandidateEvent {
                        flow_id: flow.id,
                        flow_key_canonical: flow.key.canonical(),
                        tx_index: Some(idx),
                        app_proto: flow.app_proto,
                        protocol: proto,
                        service_name: flow.service_name.clone(),
                        caller_service: caller_service.clone(),
                        target_service: target_service.clone(),
                        client_ip: client_ip.clone(),
                        server_ip: server_ip.clone(),
                        endpoint: endpoint.clone(),
                        pid,
                        process_name: process_name.clone(),
                        capture_node: flow.capture_node.clone(),
                        observed_nodes: observed_nodes.clone(),
                        has_dual_vantage: false,
                        operation: method,
                        target,
                        status,
                        severity: flow.severity,
                        start_ns: flow_start,
                        end_ns,
                        duration_ms,
                        is_summary_flow: true,
                        is_decrypted_https: false,
                        business_keys,
                        kafka_topic,
                        kafka_role,
                        tcp_retransmissions: overlay.retransmissions,
                        tcp_resets: overlay.resets,
                        tls_handshake_ms: overlay.tls_handshake_ms,
                        network_hint: overlay.hint.clone(),
                    });
                }
            } else if !is_noise_target(&flow.title) {
                let mut business_keys = BTreeSet::new();
                extract_path_segment_keys(&flow.title, &mut business_keys);
                extract_kv_from_text(&flow.title, &mut business_keys);
                let (kafka_topic, kafka_role) =
                    detect_kafka_info(flow.app_proto, flow.app_proto.label(), &flow.title, None);
                events.push(CandidateEvent {
                    flow_id: flow.id,
                    flow_key_canonical: flow.key.canonical(),
                    tx_index: None,
                    app_proto: flow.app_proto,
                    protocol: flow.app_proto.label().to_string(),
                    service_name: flow.service_name.clone(),
                    caller_service,
                    target_service,
                    client_ip,
                    server_ip,
                    endpoint,
                    pid,
                    process_name,
                    capture_node: flow.capture_node.clone(),
                    observed_nodes,
                    has_dual_vantage: false,
                    operation: flow.app_proto.label().to_string(),
                    target: flow.title.clone(),
                    status: flow.flag_text.clone().unwrap_or_else(|| "OK".to_string()),
                    severity: flow.severity,
                    start_ns: flow_start,
                    end_ns: flow_end,
                    duration_ms: flow_end.saturating_sub(flow_start) as f64 / 1_000_000.0,
                    is_summary_flow: true,
                    is_decrypted_https: false,
                    business_keys,
                    kafka_topic,
                    kafka_role,
                    tcp_retransmissions: overlay.retransmissions,
                    tcp_resets: overlay.resets,
                    tls_handshake_ms: overlay.tls_handshake_ms,
                    network_hint: overlay.hint,
                });
            }
        }
    }

    events.sort_by_key(|e| (e.start_ns, e.flow_id.0, e.tx_index.unwrap_or(0)));
    coalesce_dual_vantage_events(events)
}

fn coalesce_dual_vantage_events(events: Vec<CandidateEvent>) -> Vec<CandidateEvent> {
    let mut kept: Vec<CandidateEvent> = Vec::with_capacity(events.len());
    let mut by_key: HashMap<(FlowKey, String), Vec<usize>> = HashMap::new();

    for ev in events {
        let lookup = (
            ev.flow_key_canonical.clone(),
            ev.operation.to_ascii_lowercase(),
        );
        let mut merged = false;
        if let Some(ref node) = ev.capture_node
            && let Some(bucket) = by_key.get(&lookup)
        {
            for &idx in bucket {
                let existing = &mut kept[idx];
                let distinct_node = existing
                    .capture_node
                    .as_deref()
                    .is_some_and(|en| en != node.as_str());
                let dt = existing.start_ns.abs_diff(ev.start_ns);
                if distinct_node && dt <= DUAL_VANTAGE_WINDOW_NS {
                    existing.has_dual_vantage = true;
                    existing
                        .observed_nodes
                        .extend(ev.observed_nodes.iter().cloned());
                    if ev.business_keys.len() > existing.business_keys.len() {
                        existing.business_keys = ev.business_keys.clone();
                    }
                    if existing.is_summary_flow && !ev.is_summary_flow {
                        existing.is_summary_flow = false;
                    }
                    if existing.pid.is_none() {
                        existing.pid = ev.pid;
                    }
                    if existing.process_name.is_none() {
                        existing.process_name = ev.process_name.clone();
                    }
                    existing.tcp_retransmissions =
                        existing.tcp_retransmissions.max(ev.tcp_retransmissions);
                    existing.tcp_resets = existing.tcp_resets.max(ev.tcp_resets);
                    merged = true;
                    break;
                }
            }
        }
        if !merged {
            let idx = kept.len();
            by_key.entry(lookup).or_default().push(idx);
            kept.push(ev);
        }
    }

    kept
}

fn is_eligible_parent(ev: &CandidateEvent) -> bool {
    matches!(
        ev.app_proto,
        AppProto::Http1 | AppProto::Grpc | AppProto::WebSocket | AppProto::Sip
    ) || (ev.app_proto == AppProto::Https && (ev.is_decrypted_https || ev.is_summary_flow))
        || (ev.app_proto == AppProto::Kafka && ev.kafka_role == Some(KafkaRole::Produce))
}

fn first_shared_business_key(
    parent: &CandidateEvent,
    child: &CandidateEvent,
) -> Option<(String, String)> {
    if parent.business_keys.is_empty() || child.business_keys.is_empty() {
        return None;
    }
    parent
        .business_keys
        .intersection(&child.business_keys)
        .next()
        .cloned()
}

fn is_kafka_pair(parent: &CandidateEvent, child: &CandidateEvent) -> bool {
    parent.app_proto == AppProto::Kafka
        && child.app_proto == AppProto::Kafka
        && parent.kafka_role == Some(KafkaRole::Produce)
        && child.kafka_role == Some(KafkaRole::Consume)
        && parent.kafka_topic.is_some()
        && parent.kafka_topic == child.kafka_topic
}

fn window_encloses(parent: &CandidateEvent, child: &CandidateEvent) -> bool {
    let pre_slack = if child.app_proto == AppProto::Dns {
        DNS_WINDOW_PRE_SLACK_NS
    } else {
        WINDOW_PRE_SLACK_NS
    };
    child.start_ns.saturating_add(pre_slack) >= parent.start_ns
        && child.end_ns <= parent.end_ns.saturating_add(WINDOW_POST_SLACK_NS)
        && child.duration_ms <= parent.duration_ms + 5.0
}

fn would_create_cycle(
    parent_of: &[Option<ParentLink>],
    parent_idx: usize,
    child_idx: usize,
) -> bool {
    let mut cur = Some(parent_idx);
    let mut steps = 0;
    while let Some(idx) = cur {
        if idx == child_idx || steps > parent_of.len() {
            return true;
        }
        cur = parent_of[idx].as_ref().map(|l| l.parent_idx);
        steps += 1;
    }
    false
}

fn build_causal_forest(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
    service_dir: &ServiceDirectory,
    node_clock_offsets: Option<&HashMap<String, i64>>,
) -> CausalForest {
    let events = collect_candidate_events(flows, extra_txs, service_dir, node_clock_offsets);
    let n = events.len();

    // Index eligible parents by their server_ip for fast lookup.
    let mut parents_by_server_ip: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut kafka_producers_by_topic: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, ev) in events.iter().enumerate() {
        if !is_eligible_parent(ev) {
            continue;
        }
        if ev.app_proto == AppProto::Kafka
            && let Some(ref topic) = ev.kafka_topic
        {
            kafka_producers_by_topic
                .entry(topic.as_str())
                .or_default()
                .push(idx);
        } else if ev.server_ip != "0.0.0.0" && ev.server_ip != "::" {
            parents_by_server_ip
                .entry(ev.server_ip.as_str())
                .or_default()
                .push(idx);
        }
    }

    let mut parent_of: Vec<Option<ParentLink>> = vec![None; n];

    for c_idx in 0..n {
        let child = &events[c_idx];

        let mut candidate_parents: Vec<usize> = Vec::new();
        if let Some(list) = parents_by_server_ip.get(child.client_ip.as_str()) {
            candidate_parents.extend(list.iter().copied());
        }
        if child.app_proto == AppProto::Kafka
            && child.kafka_role == Some(KafkaRole::Consume)
            && let Some(ref topic) = child.kafka_topic
            && let Some(list) = kafka_producers_by_topic.get(topic.as_str())
        {
            candidate_parents.extend(list.iter().copied());
        }
        if candidate_parents.is_empty() {
            continue;
        }

        // Count concurrent window-enclosing parents on the same host (used for concurrency penalty).
        let concurrent_window_parents = candidate_parents
            .iter()
            .filter(|&&p_idx| {
                let p = &events[p_idx];
                p.flow_id != child.flow_id
                    && !is_kafka_pair(p, child)
                    && window_encloses(p, child)
                    && !(p.pid.is_some() && child.pid.is_some() && p.pid != child.pid)
            })
            .count();

        let mut best: Option<(ParentLink, u8, f64, u64)> = None; // (link, is_key_score, parent_dur, start_diff)

        for p_idx in candidate_parents {
            let parent = &events[p_idx];
            if parent.flow_id == child.flow_id {
                continue;
            }
            let kafka_link = is_kafka_pair(parent, child);
            let shared_key = first_shared_business_key(parent, child);

            // Disqualify different PIDs unless linked across Kafka or via shared business key.
            if !kafka_link
                && shared_key.is_none()
                && let (Some(pp), Some(cp)) = (parent.pid, child.pid)
                && pp != cp
            {
                continue;
            }

            let candidate_link = if let Some((k, v)) = shared_key {
                let post_slack = if kafka_link {
                    KAFKA_POST_SLACK_NS
                } else {
                    KEY_POST_SLACK_NS
                };
                if child.start_ns.saturating_add(KEY_PRE_SLACK_NS) >= parent.start_ns
                    && child.start_ns <= parent.end_ns.saturating_add(post_slack)
                {
                    let mut conf: i32 = 92;
                    if parent.pid.is_some() && parent.pid == child.pid {
                        conf += 2;
                    }
                    if kafka_link
                        || parent
                            .business_keys
                            .intersection(&child.business_keys)
                            .count()
                            > 1
                    {
                        conf += 2;
                    }
                    let conf = conf.clamp(90, 96) as u8;
                    Some((
                        ParentLink {
                            parent_idx: p_idx,
                            correlation: TraceSpanCorrelation::InferredBusinessKey,
                            confidence: conf,
                            reason: format!("key:{k}={v}"),
                        },
                        1u8,
                    ))
                } else {
                    None
                }
            } else if !kafka_link && window_encloses(parent, child) {
                let pid_matched = parent.pid.is_some() && parent.pid == child.pid;
                let proc_matched = !pid_matched
                    && parent.process_name.is_some()
                    && parent.process_name == child.process_name;
                let strictly_interior = child.start_ns > parent.start_ns
                    && child.end_ns < parent.end_ns
                    && child.duration_ms >= 0.05 * parent.duration_ms;

                let mut conf: i32 = 82;
                if pid_matched {
                    conf += 10;
                } else if proc_matched {
                    conf += 6;
                }
                if strictly_interior {
                    conf += 4;
                }
                let penalty = 8 * (concurrent_window_parents.saturating_sub(1).min(4) as i32);
                conf -= penalty;
                let conf = conf.clamp(0, 94) as u8;
                if conf >= MIN_WINDOW_CONFIDENCE {
                    let reason = if pid_matched {
                        format!("host+pid window ({conf}%)")
                    } else {
                        format!("host window ({conf}%)")
                    };
                    Some((
                        ParentLink {
                            parent_idx: p_idx,
                            correlation: TraceSpanCorrelation::InferredWindow,
                            confidence: conf,
                            reason,
                        },
                        0u8,
                    ))
                } else {
                    None
                }
            } else {
                None
            };

            if let Some((link, is_key)) = candidate_link {
                let start_diff = child.start_ns.abs_diff(parent.start_ns);
                let replace = match &best {
                    None => true,
                    Some((b_link, b_key, b_dur, b_diff)) => (is_key, link.confidence)
                        .cmp(&(*b_key, b_link.confidence))
                        .then_with(|| {
                            b_dur
                                .partial_cmp(&parent.duration_ms)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .then_with(|| b_diff.cmp(&start_diff))
                        .is_gt(),
                };
                if replace {
                    best = Some((link, is_key, parent.duration_ms, start_diff));
                }
            }
        }

        if let Some((link, _, _, _)) = best
            && !would_create_cycle(&parent_of, link.parent_idx, c_idx)
        {
            parent_of[c_idx] = Some(link);
        }
    }

    let mut children_of: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut roots = Vec::new();
    for (idx, link) in parent_of.iter().enumerate() {
        if let Some(l) = link {
            children_of[l.parent_idx].push(idx);
        } else {
            roots.push(idx);
        }
    }
    for kids in &mut children_of {
        kids.sort_by_key(|&i| {
            (
                events[i].start_ns,
                events[i].flow_id.0,
                events[i].tx_index.unwrap_or(0),
            )
        });
    }
    roots.sort_by_key(|&i| {
        (
            events[i].start_ns,
            events[i].flow_id.0,
            events[i].tx_index.unwrap_or(0),
        )
    });

    CausalForest {
        events,
        parent_of,
        children_of,
        roots,
    }
}

type MaterializedChain = (
    TraceWaterfall,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<FlowId>,
    u32,
    usize,
    usize,
);

fn materialize_chain(forest: &CausalForest, root_idx: usize) -> Option<MaterializedChain> {
    // Collect full DFS subtree.
    let mut raw_nodes: Vec<(usize, usize)> = Vec::new();
    fn dfs_collect(
        idx: usize,
        depth: usize,
        children_of: &[Vec<usize>],
        out: &mut Vec<(usize, usize)>,
    ) {
        out.push((idx, depth));
        for &c in &children_of[idx] {
            dfs_collect(c, depth + 1, children_of, out);
        }
    }
    dfs_collect(root_idx, 0, &forest.children_of, &mut raw_nodes);

    let distinct_flows: HashSet<FlowId> = raw_nodes
        .iter()
        .map(|&(idx, _)| forest.events[idx].flow_id)
        .collect();
    if raw_nodes.len() < 2 || distinct_flows.len() < 2 {
        return None;
    }

    // Cap children per chain at MAX_INFERRED_SPANS (always keep root).
    let selected_set: HashSet<usize> = if raw_nodes.len() > MAX_INFERRED_SPANS {
        let mut kids: Vec<(usize, usize)> = raw_nodes[1..].to_vec();
        kids.sort_by(|&(ia, _), &(ib, _)| {
            let ea = &forest.events[ia];
            let eb = &forest.events[ib];
            let err_a = ea.severity == Severity::Error;
            let err_b = eb.severity == Severity::Error;
            let la = forest.parent_of[ia].as_ref();
            let lb = forest.parent_of[ib].as_ref();
            let key_a =
                la.is_some_and(|l| l.correlation == TraceSpanCorrelation::InferredBusinessKey);
            let key_b =
                lb.is_some_and(|l| l.correlation == TraceSpanCorrelation::InferredBusinessKey);
            let conf_a = la.map_or(100, |l| l.confidence);
            let conf_b = lb.map_or(100, |l| l.confidence);
            err_b
                .cmp(&err_a)
                .then_with(|| key_b.cmp(&key_a))
                .then_with(|| conf_b.cmp(&conf_a))
                .then_with(|| {
                    eb.duration_ms
                        .partial_cmp(&ea.duration_ms)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });
        kids.truncate(MAX_INFERRED_SPANS - 1);
        let mut s: HashSet<usize> = kids.into_iter().map(|(i, _)| i).collect();
        s.insert(root_idx);
        s
    } else {
        raw_nodes.iter().map(|&(i, _)| i).collect()
    };

    let ordered: Vec<(usize, usize)> = raw_nodes
        .into_iter()
        .filter(|&(i, _)| selected_set.contains(&i))
        .collect();

    let root_ev = &forest.events[root_idx];
    let trace_id = format_auto_trace_id(root_ev.flow_id, root_ev.tx_index);

    let start_ns = ordered
        .iter()
        .map(|&(i, _)| forest.events[i].start_ns)
        .min()
        .unwrap_or(root_ev.start_ns);
    let end_ns = ordered
        .iter()
        .map(|&(i, _)| forest.events[i].end_ns)
        .max()
        .unwrap_or(start_ns);
    let total_duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;

    let mut spans = Vec::with_capacity(ordered.len());
    let mut nodes_set = BTreeSet::new();
    let mut protos_set = BTreeSet::new();
    let mut flow_ids_set = BTreeSet::new();
    let mut counted_retrans = HashSet::new();
    let mut total_retrans = 0u32;
    let mut max_depth = 0usize;
    let mut key_links = 0usize;
    let mut conf_sum: u64 = 0;
    let mut error_spans = 0usize;
    let mut running_max_end_ns: Option<u64> = None;
    let mut total_gap_ms = 0.0f64;

    for (idx, depth) in ordered {
        let ev = &forest.events[idx];
        max_depth = max_depth.max(depth);
        flow_ids_set.insert(ev.flow_id);
        protos_set.insert(ev.protocol.clone());
        nodes_set.extend(ev.observed_nodes.iter().cloned());
        if counted_retrans.insert(ev.flow_id) {
            total_retrans += ev.tcp_retransmissions;
        }
        if ev.severity == Severity::Error {
            error_spans += 1;
        }

        let (correlation, confidence, reason) = if idx == root_idx {
            if ev.has_dual_vantage {
                (
                    TraceSpanCorrelation::DualVantageHop,
                    100u8,
                    Some("dual-vantage 5-tuple".to_string()),
                )
            } else {
                (
                    TraceSpanCorrelation::InferredWindow,
                    100u8,
                    Some("causal root".to_string()),
                )
            }
        } else if let Some(link) = &forest.parent_of[idx] {
            if link.correlation == TraceSpanCorrelation::InferredBusinessKey {
                key_links += 1;
            }
            if ev.has_dual_vantage {
                (
                    TraceSpanCorrelation::DualVantageHop,
                    100u8,
                    Some("dual-vantage 5-tuple".to_string()),
                )
            } else {
                (link.correlation, link.confidence, Some(link.reason.clone()))
            }
        } else {
            (TraceSpanCorrelation::InferredWindow, 75u8, None)
        };

        conf_sum += confidence as u64;

        let offset_ms = ev.start_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
        let (gap_before_ms, gap_start_offset_ms) = if let Some(prev_end) = running_max_end_ns
            && ev.start_ns > prev_end
        {
            let gap_ms = ev.start_ns.saturating_sub(prev_end) as f64 / 1_000_000.0;
            if gap_ms >= MIN_DISPLAY_GAP_MS {
                total_gap_ms += gap_ms;
                (
                    Some(gap_ms),
                    Some(prev_end.saturating_sub(start_ns) as f64 / 1_000_000.0),
                )
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        running_max_end_ns = Some(running_max_end_ns.map_or(ev.end_ns, |m| m.max(ev.end_ns)));

        let parent_service = forest.parent_of[idx].as_ref().and_then(|l| {
            let p = &forest.events[l.parent_idx];
            p.target_service.clone().or_else(|| {
                let s = strip_port_from_addr(&p.endpoint);
                (!s.is_empty()).then(|| s.to_string())
            })
        });

        spans.push(TraceSpanNode {
            flow_id: ev.flow_id,
            tx_index: ev.tx_index,
            capture_node: ev.capture_node.clone(),
            correlation,
            confidence,
            correlation_reason: reason,
            protocol: ev.protocol.clone(),
            service_name: ev.service_name.clone(),
            caller_service: ev.caller_service.clone().or(parent_service),
            target_service: ev.target_service.clone(),
            client_ip: ev.client_ip.clone(),
            endpoint: ev.endpoint.clone(),
            process_name: ev.process_name.clone(),
            operation: ev.operation.clone(),
            target: ev.target.clone(),
            status: ev.status.clone(),
            severity: ev.severity,
            trace: TraceContext {
                trace_id: trace_id.clone(),
                span_id: Some(format!("f{}-t{}", ev.flow_id.0, ev.tx_index.unwrap_or(0))),
                parent_span_id: forest.parent_of[idx].as_ref().map(|l| {
                    let p = &forest.events[l.parent_idx];
                    format!("f{}-t{}", p.flow_id.0, p.tx_index.unwrap_or(0))
                }),
                sampled: Some(true),
                format: TraceFormat::InferredCausal,
                trace_state: None,
                parent_service: None,
                parent_endpoint: None,
                source_header: correlation.as_str().to_string(),
                raw_value: trace_id.clone(),
            },
            depth,
            start_ns: ev.start_ns,
            end_ns: ev.end_ns,
            offset_ms,
            duration_ms: ev.duration_ms,
            gap_before_ms,
            gap_start_offset_ms,
            tcp_retransmissions: ev.tcp_retransmissions,
            tcp_resets: ev.tcp_resets,
            tls_handshake_ms: ev.tls_handshake_ms,
            network_hint: ev.network_hint.clone(),
        });
    }

    let total_spans = spans.len();
    let avg_confidence = ((conf_sum as f64) / (total_spans as f64)).round() as u8;
    let inferred_spans = spans.iter().filter(|s| s.correlation.is_inferred()).count();

    let wf = TraceWaterfall {
        trace_id,
        formats: vec![TraceFormat::InferredCausal],
        total_flows: flow_ids_set.len(),
        total_spans,
        explicit_spans: 0,
        inferred_spans,
        inferred_available: 0,
        error_spans,
        start_ns,
        end_ns,
        total_duration_ms,
        total_gap_ms,
        inferred_root: true,
        avg_confidence,
        spans,
    };

    Some((
        wf,
        nodes_set,
        protos_set,
        flow_ids_set,
        total_retrans,
        max_depth,
        key_links,
    ))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use wirefin_core::{
        ByteRange, ByteSource, DecodedPacket, Endpoint, FieldSpan, FlowStage, LayerLevel,
        LayerNode, LinkType, PacketId, ProcessInfo, RawPacket, StageId, StageKind, TransportProto,
    };
    use wirefin_protocol::TcpFlags;

    use super::*;
    use crate::analyze_packets;
    use crate::topology::{TopologyOptions, build_service_topology};
    use crate::trace_graph::{
        build_trace_waterfall_with_clock_offsets, list_all_traces,
        list_all_traces_with_clock_offsets,
    };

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

    fn eth_ipv4_udp_dns(
        id: u64,
        ts_ns: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        txid: u16,
        is_resp: bool,
    ) -> RawPacket {
        let mut dns = Vec::new();
        dns.extend_from_slice(&txid.to_be_bytes());
        dns.extend_from_slice(&(if is_resp { 0x8180u16 } else { 0x0100u16 }).to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&[0, 0, 0, 0]);
        dns.extend_from_slice(&[2, b'd', b'b', 5, b'l', b'o', b'c', b'a', b'l', 0]);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());

        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);

        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&udp);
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

    fn build_mysql_query_packet(sql: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + sql.len());
        let len = (1 + sql.len()) as u32;
        out.push((len & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(0);
        out.push(0x03);
        out.extend_from_slice(sql.as_bytes());
        out
    }

    fn build_redis_cmd(args: &[&str]) -> Vec<u8> {
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for arg in args {
            out.extend_from_slice(format!("${}\r\n{}\r\n", arg.len(), arg).as_bytes());
        }
        out
    }

    #[test]
    fn test_three_hop_headerless_chain_with_db_redis_dns() {
        let t0 = 1_000_000_000u64;
        let gw_req = b"GET /checkout HTTP/1.1\r\nHost: gateway.local\r\n\r\n";
        let gw_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let ord_req = b"POST /internal/create HTTP/1.1\r\nHost: order-svc.local\r\nContent-Length: 2\r\n\r\n{}";
        let ord_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let mysql_req = build_mysql_query_packet("INSERT INTO orders (amount) VALUES (42)");
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let redis_req = build_redis_cmd(&["SET", "cart:active", "1"]);
        let redis_ok = b"+OK\r\n";

        let pkts = vec![
            // Hop 0: Client -> Gateway (10.0.0.10): 0..100ms
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                40001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                gw_req,
            ),
            // Hop 1: Gateway (10.0.0.10) -> OrderSvc (10.0.0.20): 5..85ms
            eth_ipv4_tcp(
                2,
                t0 + 5_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 20],
                40002,
                8081,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ord_req,
            ),
            // Hop 2a: OrderSvc -> DNS: 10..15ms
            eth_ipv4_udp_dns(
                3,
                t0 + 10_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 53],
                51000,
                53,
                0x1234,
                false,
            ),
            eth_ipv4_udp_dns(
                4,
                t0 + 15_000_000,
                [10, 0, 0, 53],
                [10, 0, 0, 20],
                53,
                51000,
                0x1234,
                true,
            ),
            // Hop 2b: OrderSvc -> MySQL: 20..55ms
            eth_ipv4_tcp(
                5,
                t0 + 20_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 30],
                40003,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 55_000_000,
                [10, 0, 0, 30],
                [10, 0, 0, 20],
                3306,
                40003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
            // Hop 2c: OrderSvc -> Redis: 60..75ms
            eth_ipv4_tcp(
                7,
                t0 + 60_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 40],
                40004,
                6379,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &redis_req,
            ),
            eth_ipv4_tcp(
                8,
                t0 + 75_000_000,
                [10, 0, 0, 40],
                [10, 0, 0, 20],
                6379,
                40004,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_ok,
            ),
            // End Hop 1 & Hop 0
            eth_ipv4_tcp(
                9,
                t0 + 85_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 10],
                8081,
                40002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ord_resp,
            ),
            eth_ipv4_tcp(
                10,
                t0 + 100_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                40001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                gw_resp,
            ),
        ];

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].inferred);
        assert!(summaries[0].trace_id.starts_with("auto-"));
        assert_eq!(summaries[0].formats, vec![TraceFormat::InferredCausal]);
        assert_eq!(summaries[0].span_count, 5);

        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .expect("auto waterfall");
        assert!(wf.inferred_root);
        assert_eq!(wf.spans.len(), 5);
        assert_eq!(wf.spans[0].depth, 0);
        assert_eq!(wf.spans[1].depth, 1);
        assert!(
            wf.spans
                .iter()
                .any(|s| s.protocol == "MySQL" && s.depth == 2)
        );
        assert!(
            wf.spans
                .iter()
                .any(|s| s.protocol == "Redis" && s.depth == 2)
        );
        assert!(wf.spans.iter().any(|s| s.protocol == "DNS" && s.depth == 2));
    }

    #[test]
    fn test_business_key_correlation_across_http_sql_redis() {
        let t0 = 2_000_000_000u64;
        let http_body = r#"{"order_id":"ORD-9821","amount":199}"#;
        let http_req = format!(
            "POST /orders/ORD-9821 HTTP/1.1\r\nHost: order-svc.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{http_body}",
            http_body.len()
        );
        let http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let mysql_req =
            build_mysql_query_packet("SELECT * FROM orders WHERE order_id = 'ORD-9821'");
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let redis_req = build_redis_cmd(&["GET", "order:ORD-9821"]);
        let redis_ok = b"$4\r\npaid\r\n";

        let pkts = vec![
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 20],
                41001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                2,
                t0 + 15_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 30],
                41002,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            eth_ipv4_tcp(
                3,
                t0 + 25_000_000,
                [10, 0, 0, 30],
                [10, 0, 0, 20],
                3306,
                41002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 30_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 40],
                41003,
                6379,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &redis_req,
            ),
            eth_ipv4_tcp(
                5,
                t0 + 35_000_000,
                [10, 0, 0, 40],
                [10, 0, 0, 20],
                6379,
                41003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_ok,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 40_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 1],
                8080,
                41001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http_resp,
            ),
        ];

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 1);
        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();

        let mysql = wf.spans.iter().find(|s| s.protocol == "MySQL").unwrap();
        assert_eq!(mysql.correlation, TraceSpanCorrelation::InferredBusinessKey);
        assert!(mysql.confidence >= 90);
        assert_eq!(
            mysql.correlation_reason.as_deref(),
            Some("key:order_id=ORD-9821")
        );

        let redis = wf.spans.iter().find(|s| s.protocol == "Redis").unwrap();
        assert_eq!(redis.correlation, TraceSpanCorrelation::InferredBusinessKey);
        assert!(redis.confidence >= 90);
        assert_eq!(
            redis.correlation_reason.as_deref(),
            Some("key:order_id=ORD-9821")
        );
    }

    #[test]
    fn test_concurrent_disambiguation_pid_affinity_and_no_duplicate_child() {
        let t0 = 3_000_000_000u64;
        let req = b"GET /api/work HTTP/1.1\r\nHost: worker.local\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let mysql_req = build_mysql_query_packet("SELECT 1 FROM tasks");
        let mysql_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];

        let p_a = Some(ProcessInfo {
            pid: 1001,
            name: "svc-a".into(),
            exe_path: None,
        });
        let p_b = Some(ProcessInfo {
            pid: 2002,
            name: "svc-b".into(),
            exe_path: None,
        });

        let mut pkts = vec![
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                42001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                req,
            ),
            eth_ipv4_tcp(
                2,
                t0 + 50_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                42001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                resp,
            ),
            eth_ipv4_tcp(
                3,
                t0,
                [10, 0, 0, 2],
                [10, 0, 0, 10],
                42002,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                req,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 50_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 2],
                8080,
                42002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                resp,
            ),
            eth_ipv4_tcp(
                5,
                t0 + 10_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 30],
                42003,
                3306,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 25_000_000,
                [10, 0, 0, 30],
                [10, 0, 0, 10],
                3306,
                42003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_ok,
            ),
        ];
        pkts[0].process = p_a.clone();
        pkts[1].process = p_a.clone();
        pkts[2].process = p_b.clone();
        pkts[3].process = p_b.clone();
        pkts[4].process = p_a.clone();
        pkts[5].process = p_a;

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        // Only the PID 1001 parent claims the MySQL child; PID 2002 has no children and is filtered out!
        assert_eq!(summaries.len(), 1);
        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();
        let mysql = wf.spans.iter().find(|s| s.protocol == "MySQL").unwrap();
        assert!(
            mysql
                .correlation_reason
                .as_deref()
                .is_some_and(|r| r.contains("host+pid"))
        );
    }

    #[test]
    fn test_dual_vantage_deduplication_and_clock_offset() {
        let t0 = 4_000_000_000u64;
        let gw_req = b"GET /pay HTTP/1.1\r\nHost: gw.local\r\n\r\n";
        let gw_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let db_req = build_mysql_query_packet("UPDATE accounts SET bal = 10");
        let db_ok = [7, 0, 0, 1, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];

        let mut p1 = eth_ipv4_tcp(
            1,
            t0,
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            43001,
            8080,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            gw_req,
        );
        p1.capture_node = Some("node-a".into());
        let mut p2 = eth_ipv4_tcp(
            2,
            t0 + 80_000_000,
            [10, 0, 0, 10],
            [10, 0, 0, 1],
            8080,
            43001,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            gw_resp,
        );
        p2.capture_node = Some("node-a".into());

        // Same gateway flow observed on node-b with +500ms clock skew!
        let mut p3 = eth_ipv4_tcp(
            3,
            t0 + 500_000_000,
            [10, 0, 0, 1],
            [10, 0, 0, 10],
            43001,
            8080,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            gw_req,
        );
        p3.capture_node = Some("node-b".into());
        let mut p4 = eth_ipv4_tcp(
            4,
            t0 + 580_000_000,
            [10, 0, 0, 10],
            [10, 0, 0, 1],
            8080,
            43001,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            gw_resp,
        );
        p4.capture_node = Some("node-b".into());

        // DB flow on node-b with the same +500ms skew (actually 20..40ms in calibrated time).
        let mut p5 = eth_ipv4_tcp(
            5,
            t0 + 520_000_000,
            [10, 0, 0, 10],
            [10, 0, 0, 30],
            43002,
            3306,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            &db_req,
        );
        p5.capture_node = Some("node-b".into());
        let mut p6 = eth_ipv4_tcp(
            6,
            t0 + 540_000_000,
            [10, 0, 0, 30],
            [10, 0, 0, 10],
            3306,
            43002,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            &db_ok,
        );
        p6.capture_node = Some("node-b".into());

        let flows = analyze_packets(&[p1, p2, p3, p4, p5, p6]);
        let mut offsets = HashMap::new();
        offsets.insert("node-b".to_string(), -500_000_000i64);

        let empty = HashMap::new();
        let summaries = list_all_traces_with_clock_offsets(&flows, &empty, Some(&offsets));
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].span_count, 2); // Dual-vantage gateway hop coalesced into 1!
        assert_eq!(summaries[0].nodes, vec!["node-a", "node-b"]);

        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            Some(&offsets),
        )
        .unwrap();
        assert_eq!(
            wf.spans[0].correlation,
            TraceSpanCorrelation::DualVantageHop
        );
        assert_eq!(wf.spans[0].confidence, 100);
        assert_eq!(
            wf.spans[0].correlation_reason.as_deref(),
            Some("dual-vantage 5-tuple")
        );
    }

    #[test]
    fn test_unhydrated_probe_edge_summary_synthesis() {
        let t0 = 5_000_000_000u64;
        let make_summary_flow = |id: u64,
                                 proto: AppProto,
                                 c: [u8; 4],
                                 s: [u8; 4],
                                 sp: u16,
                                 dp: u16,
                                 start: u64,
                                 end: u64,
                                 field_name: &str,
                                 field_val: &str| {
            let pkt = DecodedPacket {
                id: PacketId(id * 100),
                frame_no: 1,
                timestamp_ns: start,
                link_type: LinkType::Ethernet,
                rel_ns: 0,
                delta_prev_ns: end - start,
                wire_len: 120,
                direction: Direction::Outbound,
                summary: field_val.to_string(),
                pair_id: None,
                layers: vec![LayerNode {
                    level: LayerLevel::L7,
                    title: "Edge Probe Summary".to_string(),
                    byte_range: ByteRange::new(0, 0),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: field_name.to_string(),
                        value: field_val.to_string(),
                        byte_range: ByteRange::new(0, 0),
                        source: ByteSource::Frame,
                    }],
                }],
                payload_preview: None,
                curl: None,
                raw_bytes: Arc::from([]),
                capture_node: Some("edge-1".to_string()),
            };
            FlowChain {
                id: FlowId(id),
                key: wirefin_core::FlowKey {
                    proto: TransportProto::Tcp,
                    client: Endpoint {
                        ip: IpAddr::from(c),
                        port: sp,
                    },
                    server: Endpoint {
                        ip: IpAddr::from(s),
                        port: dp,
                    },
                },
                app_proto: proto,
                service_name: "svc".to_string(),
                title: field_val.to_string(),
                process: None,
                severity: Severity::Ok,
                flag_text: None,
                start_ns: start,
                end_ns: end,
                stages: vec![FlowStage {
                    id: StageId(1),
                    kind: StageKind::DataTransfer,
                    title: "Edge Summary".to_string(),
                    start_ns: start,
                    end_ns: end,
                    packets: vec![pkt],
                    break_event: None,
                }],
                ai_summary: String::new(),
                traces: Vec::new(),
                capture_node: Some("edge-1".to_string()),
            }
        };

        let flows = vec![
            make_summary_flow(
                10,
                AppProto::Http1,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                50001,
                8080,
                t0,
                t0 + 40_000_000,
                "HTTP/1.1 #1",
                "POST /orders/ORD-7788 -> 200 (40.0ms)",
            ),
            make_summary_flow(
                11,
                AppProto::MySql,
                [10, 0, 0, 2],
                [10, 0, 0, 3],
                50002,
                3306,
                t0 + 10_000_000,
                t0 + 25_000_000,
                "MySQL #1",
                "QUERY orders?order_id=ORD-7788 -> OK (15.0ms)",
            ),
        ];

        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].span_count, 2);
        let wf = build_trace_waterfall_with_clock_offsets(
            &flows,
            &summaries[0].trace_id,
            &empty,
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            wf.spans[1].correlation,
            TraceSpanCorrelation::InferredBusinessKey
        );
        assert!(wf.spans[1].confidence >= 90);
    }

    #[test]
    fn test_explicit_traces_untouched_and_topology_scopes_auto_trace() {
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let t0 = 6_000_000_000u64;
        let explicit_req = format!(
            "GET /explicit HTTP/1.1\r\nHost: exp.local\r\ntraceparent: 00-{trace_id}-00f067aa0ba902b7-01\r\n\r\n"
        );
        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let auto_req = b"GET /auto HTTP/1.1\r\nHost: auto.local\r\n\r\n";
        let redis_req = build_redis_cmd(&["GET", "session:ABC-1234"]);
        let redis_ok = b"+OK\r\n";

        let pkts = vec![
            // Explicit flow
            eth_ipv4_tcp(
                1,
                t0,
                [10, 0, 0, 1],
                [10, 0, 0, 5],
                44001,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                explicit_req.as_bytes(),
            ),
            eth_ipv4_tcp(
                2,
                t0 + 10_000_000,
                [10, 0, 0, 5],
                [10, 0, 0, 1],
                8080,
                44001,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
            // Auto chain (2 flows)
            eth_ipv4_tcp(
                3,
                t0 + 100_000_000,
                [10, 0, 0, 1],
                [10, 0, 0, 10],
                44002,
                8080,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                auto_req,
            ),
            eth_ipv4_tcp(
                4,
                t0 + 110_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 40],
                44003,
                6379,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &redis_req,
            ),
            eth_ipv4_tcp(
                5,
                t0 + 115_000_000,
                [10, 0, 0, 40],
                [10, 0, 0, 10],
                6379,
                44003,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_ok,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 120_000_000,
                [10, 0, 0, 10],
                [10, 0, 0, 1],
                8080,
                44002,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                ok_resp,
            ),
        ];

        let flows = analyze_packets(&pkts);
        let empty = HashMap::new();
        let summaries = list_all_traces(&flows, &empty);
        assert_eq!(summaries.len(), 2);

        let exp = summaries.iter().find(|s| s.trace_id == trace_id).unwrap();
        assert!(!exp.inferred);
        assert_eq!(exp.avg_confidence, 100);

        let auto_s = summaries.iter().find(|s| s.inferred).unwrap();
        assert!(is_auto_inferred_trace_id(&auto_s.trace_id));

        // Topology scoped to the auto trace must include only the auto flows (2 flows, not exp.local).
        let topo = build_service_topology(
            &flows,
            &empty,
            &TopologyOptions {
                trace_id: Some(auto_s.trace_id.clone()),
                ..Default::default()
            },
        );
        assert_eq!(topo.total_flows_considered, 2);
        assert!(topo.nodes.iter().any(|n| n.label.contains("auto.local")));
        assert!(!topo.nodes.iter().any(|n| n.label.contains("exp.local")));
    }
}
