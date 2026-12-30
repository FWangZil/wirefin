//! Wirefin edge-dissection probe library (`WFP1` framing, bounded ring buffer, and engine).

pub mod client;
pub mod engine;
pub mod protocol;
pub mod ring;

pub use client::{
    PROBE_SUMMARY_LAYER_TITLE, ProbeClientEvent, ProbeCommandSender, is_probe_summary_flow,
    probe_delta_to_flow_chain, spawn_probe_client,
};
pub use engine::{
    ProbeConfig, ProbeEngine, read_linux_mem_available_mb, resolve_effective_mode,
    try_apply_oom_score_adj,
};
pub use protocol::{
    FLOW_RAW_HEADER_BYTES, FRAME_BATCH_GZ, FRAME_BYE, FRAME_CMD_FETCH_FLOW, FRAME_CMD_FLUSH,
    FRAME_CMD_STOP, FRAME_ERROR, FRAME_FLOW_RAW_GZ, FRAME_HELLO, FRAME_STATS, FetchFlowCmd,
    FlowRawFrame, FlowRawStatus, MAX_FRAME_BYTES, PROBE_MAGIC, PROTOCOL_VERSION, ProbeBye,
    ProbeError, ProbeEventBatch, ProbeFindingDto, ProbeFlowDelta, ProbeHello, ProbeMode,
    ProbeStats, ProbeTraceDto, ProbeTxDto, decode_flow_raw_frame, encode_flow_raw_frame,
    gunzip_bytes, gzip_bytes, read_frame, write_frame,
};
pub use ring::PacketRingBuffer;

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::Arc;

    use wirefin_analyzer::{build_demo_topology_packets, read_capture};
    use wirefin_core::{LinkType, PacketId, RawPacket};

    use super::*;

    fn dummy_pkt(id: u64, payload_len: usize) -> RawPacket {
        RawPacket {
            id: PacketId(id),
            timestamp_ns: 1_000_000 * id,
            link_type: LinkType::Ethernet,
            wire_len: payload_len as u32,
            data: Arc::from(vec![0xaa; payload_len]),
            process: None,
            iface: Some("eth0".to_string()),
            capture_node: Some("test-node".to_string()),
        }
    }

    #[test]
    fn protocol_frame_round_trip_and_limits() {
        let mut buf = Vec::new();
        let hello = ProbeHello {
            version: PROTOCOL_VERSION,
            probe_version: "0.1.12".to_string(),
            hostname: "edge-1".to_string(),
            node: "edge-1".to_string(),
            mem_available_mb: Some(512),
            ring_cap_bytes: 16 * 1024 * 1024,
            max_flows: 4096,
            effective_mode: ProbeMode::Anomaly,
            pid: 1234,
            oom_adj_applied: false,
        };
        let payload = serde_json::to_vec(&hello).unwrap();
        let written = write_frame(&mut buf, FRAME_HELLO, &payload).unwrap();
        assert_eq!(written, 5 + payload.len());

        let mut cursor = Cursor::new(buf);
        let (ft, raw) = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(ft, FRAME_HELLO);
        let decoded: ProbeHello = serde_json::from_slice(&raw).unwrap();
        assert_eq!(decoded, hello);
        assert!(read_frame(&mut cursor).unwrap().is_none());

        // Reject oversized frame length header.
        let mut bad = Vec::new();
        bad.push(FRAME_STATS);
        bad.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes());
        assert!(read_frame(&mut Cursor::new(bad)).is_err());
    }

    #[test]
    fn protocol_gzip_and_bomb_cap() {
        let original = "hello wirefin probe ".repeat(500);
        let gz = gzip_bytes(original.as_bytes()).unwrap();
        assert!(gz.len() < original.len() / 5);

        let decompressed = gunzip_bytes(&gz, MAX_FRAME_BYTES).unwrap();
        assert_eq!(decompressed, original.as_bytes());

        // Enforce tight decompression cap.
        assert!(gunzip_bytes(&gz, 64).is_err());
    }

    #[test]
    fn protocol_flow_raw_frame_binary_round_trip() {
        let frame = FlowRawFrame {
            req_id: 99,
            flow_id: 42,
            status: FlowRawStatus::Ok,
            packet_count: 7,
            pcapng_gz: vec![1, 2, 3, 4, 5],
        };
        let encoded = encode_flow_raw_frame(&frame);
        let decoded = decode_flow_raw_frame(&encoded).unwrap();
        assert_eq!(decoded, frame);

        assert!(decode_flow_raw_frame(&[0u8; 4]).is_err());
    }

    #[test]
    fn ring_buffer_fifo_eviction_and_statuses() {
        let mut disabled = PacketRingBuffer::new(0);
        assert!(!disabled.push(1, dummy_pkt(1, 32)));
        assert_eq!(disabled.export_flow_packets(1).0, FlowRawStatus::Disabled);

        // Each 100B packet estimates as 228B. Cap 500B holds 2 packets.
        let mut ring = PacketRingBuffer::new(500);
        assert_eq!(ring.export_flow_packets(1).0, FlowRawStatus::NotFound);

        assert!(ring.push(1, dummy_pkt(1, 100)));
        assert!(ring.push(1, dummy_pkt(2, 100)));
        assert_eq!(ring.packet_count(), 2);

        // Pushing a 3rd evicts packet 1 (oldest).
        assert!(ring.push(2, dummy_pkt(3, 100)));
        assert_eq!(ring.evicted_packets(), 1);

        let (st1, pkts1) = ring.export_flow_packets(1);
        assert_eq!(st1, FlowRawStatus::Ok);
        assert_eq!(pkts1.len(), 1);
        assert_eq!(pkts1[0].id, PacketId(2));

        // Evict packet 2 as well so flow 1 becomes Evicted.
        assert!(ring.push(2, dummy_pkt(4, 100)));
        assert_eq!(ring.export_flow_packets(1).0, FlowRawStatus::Evicted);

        let (st2, pkts2) = ring.export_flow_packets(2);
        assert_eq!(st2, FlowRawStatus::Ok);
        assert_eq!(pkts2.iter().map(|p| p.id.0).collect::<Vec<_>>(), vec![3, 4]);
    }

    #[test]
    fn resolve_mode_tiering() {
        assert_eq!(
            resolve_effective_mode(ProbeMode::Auto, Some(128), None),
            (ProbeMode::EventsOnly, 0, 2048)
        );
        assert_eq!(
            resolve_effective_mode(ProbeMode::Auto, Some(512), None),
            (ProbeMode::Anomaly, 16 * 1024 * 1024, 4096)
        );
        assert_eq!(
            resolve_effective_mode(ProbeMode::Auto, Some(2048), None),
            (ProbeMode::Full, 32 * 1024 * 1024, 8192)
        );
        assert_eq!(
            resolve_effective_mode(ProbeMode::Full, Some(128), Some(200)),
            (ProbeMode::Full, 128 * 1024 * 1024, 8192)
        );
        assert_eq!(
            resolve_effective_mode(ProbeMode::EventsOnly, Some(4096), Some(32)),
            (ProbeMode::EventsOnly, 0, 2048)
        );
    }

    #[test]
    fn engine_evicts_lru_flows_and_bounds_window() {
        let cfg = ProbeConfig {
            node: "n1".to_string(),
            mode: ProbeMode::Full,
            ring_mb: Some(1),
            max_flows: Some(2),
            max_window_packets: 3,
            max_window_bytes: 128 * 1024,
            ..ProbeConfig::default()
        };
        let mut engine = ProbeEngine::with_mem_available(cfg, Some(2048));
        let demo = build_demo_topology_packets();
        for pkt in demo {
            engine.ingest(pkt);
        }
        let stats = engine.stats();
        assert!(stats.active_flows <= 2);
        assert!(stats.evicted_flows > 0);

        let batch = engine.flush_batch().expect("should emit batch");
        assert!(!batch.removed_flow_ids.is_empty());
        assert!(!batch.deltas.is_empty());
    }

    #[test]
    fn engine_analyzes_demo_topology_and_fetches_raw_pcapng() {
        let cfg = ProbeConfig {
            node: "edge-demo".to_string(),
            mode: ProbeMode::Full,
            ring_mb: Some(4),
            ..ProbeConfig::default()
        };
        let mut engine = ProbeEngine::with_mem_available(cfg, Some(2048));
        let demo = build_demo_topology_packets();
        let raw_total: usize = demo.iter().map(|p| p.data.len()).sum();
        for pkt in demo {
            engine.ingest(pkt);
        }

        let batch = engine.flush_batch().expect("expected flow batch");
        assert!(!batch.deltas.is_empty());
        assert!(batch.deltas.iter().any(|d| !d.traces.is_empty()));
        assert!(batch.deltas.iter().any(|d| !d.txs.is_empty()));
        assert!(batch.deltas.iter().any(|d| !d.findings.is_empty()));

        let json = serde_json::to_vec(&batch).unwrap();
        let gz = gzip_bytes(&json).unwrap();
        eprintln!(
            "demo-topology compression: raw={}B, json={}B, gz={}B ({:.1}% of raw)",
            raw_total,
            json.len(),
            gz.len(),
            (gz.len() as f64 / raw_total as f64) * 100.0
        );
        assert!(
            gz.len() < raw_total,
            "compressed event batch ({}) should be smaller than raw packets ({})",
            gz.len(),
            raw_total
        );

        let flow_id = batch.deltas.iter().find(|d| d.has_raw).unwrap().flow_id;
        let raw_frame = engine.fetch_flow(7, flow_id);
        assert_eq!(raw_frame.status, FlowRawStatus::Ok);
        assert!(raw_frame.packet_count > 0);

        let pcapng_bytes = gunzip_bytes(&raw_frame.pcapng_gz, MAX_FRAME_BYTES).unwrap();
        let decoded_pkts = read_capture(&pcapng_bytes).expect("valid pcapng");
        assert_eq!(decoded_pkts.len(), raw_frame.packet_count as usize);
    }
}
