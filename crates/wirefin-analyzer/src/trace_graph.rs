//! Cross-flow distributed trace aggregation and waterfall correlation graph.

use std::collections::{BTreeSet, HashMap, HashSet};

use wirefin_core::{Direction, FlowChain, FlowId, Severity, StageKind, TraceContext, TraceFormat};
use wirefin_protocol::{
    ProtocolTransaction, TxSeverity, dissect_protocol_streams, reassemble_flow_streams,
};

/// High-level summary of a single distributed trace across all captured flows.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceSummary {
    pub trace_id: String,
    pub formats: Vec<TraceFormat>,
    pub flow_ids: Vec<FlowId>,
    pub span_count: usize,
    pub error_spans: usize,
    pub protocols: Vec<String>,
    pub root_operation: String,
    pub root_target: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub total_duration_ms: f64,
    pub total_retransmissions: u32,
}

/// One span row inside a cross-flow [`TraceWaterfall`].
#[derive(Debug, Clone, PartialEq)]
pub struct TraceSpanNode {
    pub flow_id: FlowId,
    pub tx_index: Option<usize>,
    pub protocol: String,
    pub service_name: String,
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
    pub error_spans: usize,
    pub start_ns: u64,
    pub end_ns: u64,
    pub total_duration_ms: f64,
    pub spans: Vec<TraceSpanNode>,
}

struct FlowNetOverlay {
    retransmissions: u32,
    resets: u32,
    tls_handshake_ms: Option<f64>,
    hint: Option<String>,
}

fn compute_network_overlay(flow: &FlowChain) -> FlowNetOverlay {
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

fn resolve_txs_for_flow(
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

fn tx_time_window(flow: &FlowChain, tx: &ProtocolTransaction) -> (u64, u64) {
    let mut min_ts: Option<u64> = None;
    let mut max_ts: Option<u64> = None;
    for side in [&tx.request, &tx.response].into_iter().flatten() {
        for &pid in &side.packet_ids {
            if let Some(pkt) = flow.find_packet(pid) {
                min_ts = Some(min_ts.map_or(pkt.timestamp_ns, |m| m.min(pkt.timestamp_ns)));
                max_ts = Some(max_ts.map_or(pkt.timestamp_ns, |m| m.max(pkt.timestamp_ns)));
            }
        }
    }
    let start = min_ts.unwrap_or(flow.start_ns);
    let end = if let Some(dur) = tx.duration_ns {
        start.saturating_add(dur).max(max_ts.unwrap_or(start))
    } else {
        max_ts.unwrap_or(flow.end_ns.max(start))
    };
    (start, end)
}

fn severity_from_tx(sev: TxSeverity) -> Severity {
    match sev {
        TxSeverity::Error => Severity::Error,
        TxSeverity::Warn => Severity::Warn,
        TxSeverity::Ok => Severity::Ok,
    }
}

/// Builds a hierarchical, chronologically ordered waterfall for a single `trace_id`.
///
/// `extra_txs` allows callers (e.g. Desktop UI with TLS decryption) to supply decrypted
/// [`ProtocolTransaction`]s for encrypted flows that cannot be re-dissected from raw bytes alone.
pub fn build_trace_waterfall(
    flows: &[FlowChain],
    trace_id: &str,
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
) -> Option<TraceWaterfall> {
    let target_lower = trace_id.trim().to_ascii_lowercase();
    if target_lower.is_empty() {
        return None;
    }

    let mut nodes: Vec<TraceSpanNode> = Vec::new();
    let mut matched_flows: BTreeSet<FlowId> = BTreeSet::new();
    let mut formats_set: BTreeSet<TraceFormat> = BTreeSet::new();
    let mut canonical_trace_id: Option<String> = None;

    for flow in flows {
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
            if canonical_trace_id.is_none() {
                canonical_trace_id = Some(trace.trace_id.clone());
            }

            let (start_ns, end_ns) = tx_time_window(flow, tx);
            let duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;

            nodes.push(TraceSpanNode {
                flow_id: flow.id,
                tx_index: Some(tx_idx),
                protocol: tx.kind.label().to_string(),
                service_name: flow.service_name.clone(),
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
            if canonical_trace_id.is_none() {
                canonical_trace_id = Some(trace.trace_id.clone());
            }
            nodes.push(TraceSpanNode {
                flow_id: flow.id,
                tx_index: None,
                protocol: flow.app_proto.label().to_string(),
                service_name: flow.service_name.clone(),
                endpoint: flow.key.server.to_string(),
                process_name: flow.process.as_ref().map(|p| p.name.clone()),
                operation: flow.app_proto.label().to_string(),
                target: flow.title.clone(),
                status: flow.flag_text.clone().unwrap_or_else(|| "OK".to_string()),
                severity: flow.severity,
                trace: trace.clone(),
                depth: 0,
                start_ns: flow.start_ns,
                end_ns: flow.end_ns,
                offset_ms: 0.0,
                duration_ms: flow.duration_ms(),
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

    // Sort initially by start_ns ascending for deterministic tree ordering.
    nodes.sort_by_key(|n| (n.start_ns, n.flow_id.0, n.tx_index.unwrap_or(0)));

    let start_ns = nodes.iter().map(|n| n.start_ns).min().unwrap_or(0);
    let end_ns = nodes.iter().map(|n| n.end_ns).max().unwrap_or(start_ns);
    let total_duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;

    // Build parent_span_id -> child indices map (guarding against cycles with a visited set).
    let mut span_id_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        if let Some(ref sid) = n.trace.span_id {
            span_id_to_idx
                .entry(sid.to_ascii_lowercase())
                .or_insert(idx);
        }
    }

    let mut children: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut has_parent: Vec<bool> = vec![false; nodes.len()];
    for (idx, n) in nodes.iter().enumerate() {
        if let Some(ref psid) = n.trace.parent_span_id
            && let Some(&parent_idx) = span_id_to_idx.get(&psid.to_ascii_lowercase())
            && parent_idx != idx
        {
            children[parent_idx].push(idx);
            has_parent[idx] = true;
        }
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

    // Visit roots first (chronological order).
    for (idx, _) in nodes.iter().enumerate() {
        if !has_parent[idx] {
            dfs(idx, 0, &children, &mut visited, &mut ordered_indices);
        }
    }
    // Visit any remaining nodes involved in cycles.
    for (idx, _) in nodes.iter().enumerate() {
        if !visited.contains(&idx) {
            dfs(idx, 0, &children, &mut visited, &mut ordered_indices);
        }
    }

    let error_spans = nodes
        .iter()
        .filter(|n| n.severity == Severity::Error)
        .count();

    let mut spans: Vec<TraceSpanNode> = Vec::with_capacity(ordered_indices.len());
    for (idx, depth) in ordered_indices {
        let mut node = nodes[idx].clone();
        node.depth = depth;
        node.offset_ms = node.start_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
        spans.push(node);
    }

    let total_spans = spans.len();
    Some(TraceWaterfall {
        trace_id: canonical_trace_id.unwrap_or_else(|| trace_id.to_string()),
        formats: formats_set.into_iter().collect(),
        total_flows: matched_flows.len(),
        total_spans,
        error_spans,
        start_ns,
        end_ns,
        total_duration_ms,
        spans,
    })
}

/// Aggregates all distinct distributed traces across `flows` and `extra_txs`,
/// sorted chronologically by `start_ns`.
pub fn list_all_traces(
    flows: &[FlowChain],
    extra_txs: &HashMap<FlowId, Vec<ProtocolTransaction>>,
) -> Vec<TraceSummary> {
    let mut trace_keys: HashMap<String, String> = HashMap::new(); // lower -> original casing

    for flow in flows {
        for t in &flow.traces {
            trace_keys
                .entry(t.trace_id.to_ascii_lowercase())
                .or_insert_with(|| t.trace_id.clone());
        }
        if let Some(txs) = extra_txs.get(&flow.id) {
            for tx in txs {
                for t in &tx.traces {
                    trace_keys
                        .entry(t.trace_id.to_ascii_lowercase())
                        .or_insert_with(|| t.trace_id.clone());
                }
            }
        }
    }

    let mut summaries = Vec::with_capacity(trace_keys.len());
    for (_lower, original_tid) in trace_keys {
        if let Some(wf) = build_trace_waterfall(flows, &original_tid, extra_txs) {
            let mut flow_ids: BTreeSet<FlowId> = BTreeSet::new();
            let mut protos: BTreeSet<String> = BTreeSet::new();
            let mut flow_retrans_counted: HashSet<FlowId> = HashSet::new();
            let mut total_retransmissions = 0u32;

            for sp in &wf.spans {
                flow_ids.insert(sp.flow_id);
                protos.insert(sp.protocol.clone());
                if flow_retrans_counted.insert(sp.flow_id) {
                    total_retransmissions += sp.tcp_retransmissions;
                }
            }

            let (root_operation, root_target) = wf
                .spans
                .first()
                .map(|s| (s.operation.clone(), s.target.clone()))
                .unwrap_or_default();

            summaries.push(TraceSummary {
                trace_id: wf.trace_id,
                formats: wf.formats,
                flow_ids: flow_ids.into_iter().collect(),
                span_count: wf.total_spans,
                error_spans: wf.error_spans,
                protocols: protos.into_iter().collect(),
                root_operation,
                root_target,
                start_ns: wf.start_ns,
                end_ns: wf.end_ns,
                total_duration_ms: wf.total_duration_ms,
                total_retransmissions,
            });
        }
    }

    summaries.sort_by(|a, b| {
        a.start_ns
            .cmp(&b.start_ns)
            .then_with(|| a.trace_id.cmp(&b.trace_id))
    });
    summaries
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
}
