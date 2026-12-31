//! Wirefin edge-dissection probe library (`WFP1` framing, bounded ring buffer, and engine).

pub mod client;
pub mod context;
pub mod engine;
pub mod protocol;
pub mod ring;

pub use client::{
    PROBE_SUMMARY_LAYER_TITLE, ProbeClientEvent, ProbeCommandSender, is_probe_summary_flow,
    probe_delta_to_flow_chain, spawn_probe_client,
};
pub use context::{
    ConntrackNatEntry, ContextBackendKind, FlowProcessContext, HostContextCollector,
    extract_container_id_from_cgroup, extract_docker_container_name_from_config,
    parse_nf_conntrack_line, parse_proc_net_table,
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
            context_backend: "procfs".to_string(),
            container_ips: std::collections::HashMap::new(),
            host_port_containers: std::collections::HashMap::new(),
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
        assert!(decoded_pkts.iter().all(|p| p.capture_node.is_some()));
    }

    fn build_tcp_ipv4_sll_packet(
        id: u64,
        ts_ns: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> RawPacket {
        let total_ip_len = 20 + 20 + payload.len();
        let mut buf = vec![0u8; 16 + total_ip_len];
        buf[14..16].copy_from_slice(&0x0800u16.to_be_bytes());
        buf[16] = 0x45;
        buf[18..20].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
        buf[24] = 64;
        buf[25] = 6;
        buf[28..32].copy_from_slice(&src_ip);
        buf[32..36].copy_from_slice(&dst_ip);
        buf[36..38].copy_from_slice(&sport.to_be_bytes());
        buf[38..40].copy_from_slice(&dport.to_be_bytes());
        buf[40..44].copy_from_slice(&seq.to_be_bytes());
        buf[44..48].copy_from_slice(&ack.to_be_bytes());
        buf[48] = 0x50;
        buf[49] = flags;
        buf[50..52].copy_from_slice(&65535u16.to_be_bytes());
        buf[56..].copy_from_slice(payload);
        RawPacket {
            id: PacketId(id),
            timestamp_ns: ts_ns,
            link_type: LinkType::LinuxSll,
            wire_len: buf.len() as u32,
            data: Arc::from(buf),
            process: None,
            iface: None,
            capture_node: None,
        }
    }

    #[test]
    fn engine_caches_frozen_window_and_tracks_late_retrans_and_rst() {
        let cfg = ProbeConfig {
            node: "redis-node".to_string(),
            mode: ProbeMode::Full,
            ring_mb: Some(8),
            max_window_packets: 16,
            ..ProbeConfig::default()
        };
        let mut engine = ProbeEngine::with_mem_available(cfg, Some(4096));

        let req = b"*3\r\n$7\r\nEVALSHA\r\n$8\r\nabcd1234\r\n$1\r\n0\r\n";
        let resp = b":1\r\n";
        let mut c_seq = 1000u32;
        let mut s_seq = 5000u32;
        let mut id = 1u64;

        // Push 200 Redis request/response pairs (400 packets >> 16-packet window).
        for round in 0..200u64 {
            let t = 1_000_000_000 + round * 1_000_000;
            engine.ingest(build_tcp_ipv4_sll_packet(
                id,
                t,
                [192, 40, 0, 219],
                [192, 40, 0, 215],
                40636,
                6379,
                c_seq,
                s_seq,
                0x18,
                req,
            ));
            c_seq = c_seq.wrapping_add(req.len() as u32);
            id += 1;

            engine.ingest(build_tcp_ipv4_sll_packet(
                id,
                t + 200_000,
                [192, 40, 0, 215],
                [192, 40, 0, 219],
                6379,
                40636,
                s_seq,
                c_seq,
                0x18,
                resp,
            ));
            s_seq = s_seq.wrapping_add(resp.len() as u32);
            id += 1;

            if round % 25 == 24 {
                let batch = engine.flush_batch().expect("dirty batch");
                assert_eq!(batch.deltas.len(), 1);
                assert_eq!(batch.deltas[0].app_proto, "Redis");
                assert!(!batch.deltas[0].txs.is_empty());
            }
        }

        // Inject a late TCP retransmission + late TCP RST well after window froze.
        engine.ingest(build_tcp_ipv4_sll_packet(
            id,
            2_000_000_000,
            [192, 40, 0, 219],
            [192, 40, 0, 215],
            40636,
            6379,
            c_seq.wrapping_sub(req.len() as u32),
            s_seq,
            0x18,
            req,
        ));
        id += 1;
        engine.ingest(build_tcp_ipv4_sll_packet(
            id,
            2_001_000_000,
            [192, 40, 0, 215],
            [192, 40, 0, 219],
            6379,
            40636,
            s_seq,
            c_seq,
            0x14, // RST + ACK
            &[],
        ));

        let final_batch = engine.flush_batch().expect("final batch");
        let delta = &final_batch.deltas[0];
        assert_eq!(delta.packet_count, 402);
        assert_eq!(delta.app_proto, "Redis");
        assert!(
            delta.retrans_count >= 1,
            "should detect late TCP retransmission"
        );
        assert_eq!(
            delta.severity, "error",
            "should upgrade severity on late RST"
        );
        assert!(delta.closed);
        assert!(delta.findings.iter().any(|f| f.category == "tcp_rst"));
        assert!(delta.findings.iter().any(|f| f.category == "tcp_retrans"));

        // On-demand fetch should export all 402 packets with capture_node stamped.
        let raw = engine.fetch_flow(1, delta.flow_id);
        assert_eq!(raw.status, FlowRawStatus::Ok);
        assert_eq!(raw.packet_count, 402);
        let decoded =
            read_capture(&gunzip_bytes(&raw.pcapng_gz, MAX_FRAME_BYTES).unwrap()).unwrap();
        assert_eq!(decoded.len(), 402);
        assert!(
            decoded
                .iter()
                .all(|p| p.capture_node.as_deref() == Some("redis-node"))
        );
    }

    #[test]
    fn engine_busy_redis_workload_benchmark() {
        let cfg = ProbeConfig {
            node: "bench-215".to_string(),
            mode: ProbeMode::Full,
            ring_mb: Some(32),
            ..ProbeConfig::default()
        };
        let mut engine = ProbeEngine::with_mem_available(cfg, Some(4096));

        let req = b"*3\r\n$7\r\nEVALSHA\r\n$40\r\n833b860df4a359b7c90e5443c0b0c4894250c265\r\n$1\r\n0\r\n";
        let resp = b":1\r\n";
        let mut packets = Vec::with_capacity(12_000);
        let mut seqs = vec![(1000u32, 5000u32); 55];

        // 55 active flows, 12,000 packets (~6 seconds at 2,000 pkt/s), flushed every 1,000 pkts (500ms).
        for i in 0..12_000u64 {
            let flow_idx = if i % 4 != 0 {
                0usize // Hot Redis flow gets 75% of packets (~9,000 pkts)
            } else {
                ((i / 4) as usize) % 55
            };
            let sport = 40000 + flow_idx as u16;
            let (c_seq, s_seq) = &mut seqs[flow_idx];
            let is_req = i % 2 == 0;
            let pkt = if is_req {
                let p = build_tcp_ipv4_sll_packet(
                    i + 1,
                    1_000_000_000 + i * 500_000,
                    [192, 40, 0, 219],
                    [192, 40, 0, 215],
                    sport,
                    6379,
                    *c_seq,
                    *s_seq,
                    0x18,
                    req,
                );
                *c_seq = c_seq.wrapping_add(req.len() as u32);
                p
            } else {
                let p = build_tcp_ipv4_sll_packet(
                    i + 1,
                    1_000_000_000 + i * 500_000,
                    [192, 40, 0, 215],
                    [192, 40, 0, 219],
                    6379,
                    sport,
                    *s_seq,
                    *c_seq,
                    0x18,
                    resp,
                );
                *s_seq = s_seq.wrapping_add(resp.len() as u32);
                p
            };
            packets.push(pkt);
        }

        let start = std::time::Instant::now();
        for (idx, pkt) in packets.into_iter().enumerate() {
            engine.ingest(pkt);
            if idx % 1000 == 999
                && let Some(batch) = engine.flush_batch()
            {
                let json = serde_json::to_vec(&batch).unwrap();
                let gz = gzip_bytes(&json).unwrap();
                engine.record_wire_bytes(gz.len());
            }
        }
        let cold_elapsed = start.elapsed();

        // Steady-state phase: another 12,000 pkts (6s @ 2,000 pkt/s) across the same active flows.
        let mut steady_packets = Vec::with_capacity(12_000);
        for i in 12_000u64..24_000u64 {
            let flow_idx = if i % 4 != 0 {
                0usize
            } else {
                ((i / 4) as usize) % 55
            };
            let sport = 40000 + flow_idx as u16;
            let (c_seq, s_seq) = &mut seqs[flow_idx];
            let is_req = i % 2 == 0;
            let pkt = if is_req {
                let p = build_tcp_ipv4_sll_packet(
                    i + 1,
                    1_000_000_000 + i * 500_000,
                    [192, 40, 0, 219],
                    [192, 40, 0, 215],
                    sport,
                    6379,
                    *c_seq,
                    *s_seq,
                    0x18,
                    req,
                );
                *c_seq = c_seq.wrapping_add(req.len() as u32);
                p
            } else {
                let p = build_tcp_ipv4_sll_packet(
                    i + 1,
                    1_000_000_000 + i * 500_000,
                    [192, 40, 0, 215],
                    [192, 40, 0, 219],
                    6379,
                    sport,
                    *s_seq,
                    *c_seq,
                    0x18,
                    resp,
                );
                *s_seq = s_seq.wrapping_add(resp.len() as u32);
                p
            };
            steady_packets.push(pkt);
        }
        let steady_start = std::time::Instant::now();
        for (idx, pkt) in steady_packets.into_iter().enumerate() {
            engine.ingest(pkt);
            if idx % 1000 == 999
                && let Some(batch) = engine.flush_batch()
            {
                let json = serde_json::to_vec(&batch).unwrap();
                let gz = gzip_bytes(&json).unwrap();
                engine.record_wire_bytes(gz.len());
            }
        }
        let steady_elapsed = steady_start.elapsed();

        let st = engine.stats();
        assert_eq!(st.raw_packets_in, 24_000);
        assert_eq!(st.active_flows, 55);
        let cold_cpu_pct = (cold_elapsed.as_secs_f64() / 6.0) * 100.0;
        let steady_cpu_pct = (steady_elapsed.as_secs_f64() / 6.0) * 100.0;
        eprintln!(
            "[probe bench] cold(12k pkts/55 new flows): {:?} ({:.2}% of 1 core @ 2k pkt/s) | steady(12k pkts): {:?} ({:.2}% of 1 core @ 2k pkt/s) | wire={}B",
            cold_elapsed, cold_cpu_pct, steady_elapsed, steady_cpu_pct, st.wire_bytes_out
        );
    }

    #[test]
    fn engine_dedups_docker_veth_bridge_sll2_duplicates_on_live_and_frozen_windows() {
        fn build_sll2_tcp(
            id: u64,
            ts_ns: u64,
            ifindex: u32,
            pkt_type: u8,
            ttl: u8,
            ip_id: u16,
            src_ip: [u8; 4],
            dst_ip: [u8; 4],
            sport: u16,
            dport: u16,
            seq: u32,
            ack: u32,
            flags: u8,
            payload: &[u8],
        ) -> RawPacket {
            let ip_len = 20 + 20 + payload.len();
            let mut buf = vec![0u8; 20 + ip_len];
            buf[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
            buf[4..8].copy_from_slice(&ifindex.to_be_bytes());
            buf[10] = pkt_type;
            buf[20] = 0x45;
            buf[22..24].copy_from_slice(&(ip_len as u16).to_be_bytes());
            buf[24..26].copy_from_slice(&ip_id.to_be_bytes());
            buf[28] = ttl;
            buf[29] = 6;
            buf[32..36].copy_from_slice(&src_ip);
            buf[36..40].copy_from_slice(&dst_ip);
            buf[40..42].copy_from_slice(&sport.to_be_bytes());
            buf[42..44].copy_from_slice(&dport.to_be_bytes());
            buf[44..48].copy_from_slice(&seq.to_be_bytes());
            buf[48..52].copy_from_slice(&ack.to_be_bytes());
            buf[52] = 0x50;
            buf[53] = flags;
            buf[54..56].copy_from_slice(&65535u16.to_be_bytes());
            buf[60..].copy_from_slice(payload);
            RawPacket {
                id: PacketId(id),
                timestamp_ns: ts_ns,
                link_type: LinkType::LinuxSll2,
                wire_len: buf.len() as u32,
                data: Arc::from(buf),
                process: None,
                iface: Some("any".to_string()),
                capture_node: None,
            }
        }

        let cfg = ProbeConfig {
            node: "docker-host".to_string(),
            mode: ProbeMode::Full,
            ring_mb: Some(8),
            max_window_packets: 8,
            ..ProbeConfig::default()
        };
        let mut engine = ProbeEngine::with_mem_available(cfg, Some(4096));
        let req = b"*1\r\n$4\r\nPING\r\n";
        let resp = b"+PONG\r\n";
        let mut c_seq = 1000u32;
        let mut s_seq = 5000u32;
        let mut id = 1u64;

        // 20 rounds (40 logical packets >> 8-packet window), every packet duplicated across veth(12)+br0(5).
        for round in 0..20u64 {
            let t = 1_000_000_000 + round * 5_000_000;
            let ip_id = (round as u16) + 1;
            engine.ingest(build_sll2_tcp(
                id,
                t,
                12,
                0,
                64,
                ip_id,
                [172, 27, 0, 27],
                [172, 27, 0, 9],
                51234,
                6379,
                c_seq,
                s_seq,
                0x18,
                req,
            ));
            id += 1;
            engine.ingest(build_sll2_tcp(
                id,
                t + 25_000,
                5,
                0,
                64,
                ip_id,
                [172, 27, 0, 27],
                [172, 27, 0, 9],
                51234,
                6379,
                c_seq,
                s_seq,
                0x18,
                req,
            ));
            id += 1;
            c_seq = c_seq.wrapping_add(req.len() as u32);

            engine.ingest(build_sll2_tcp(
                id,
                t + 200_000,
                12,
                4,
                64,
                ip_id + 100,
                [172, 27, 0, 9],
                [172, 27, 0, 27],
                6379,
                51234,
                s_seq,
                c_seq,
                0x18,
                resp,
            ));
            id += 1;
            engine.ingest(build_sll2_tcp(
                id,
                t + 225_000,
                5,
                4,
                64,
                ip_id + 100,
                [172, 27, 0, 9],
                [172, 27, 0, 27],
                6379,
                51234,
                s_seq,
                c_seq,
                0x18,
                resp,
            ));
            id += 1;
            s_seq = s_seq.wrapping_add(resp.len() as u32);
        }

        let batch = engine.flush_batch().expect("batch");
        assert_eq!(batch.deltas.len(), 1);
        assert_eq!(
            batch.deltas[0].packet_count, 40,
            "duplicates must not double packet count"
        );
        assert_eq!(
            batch.deltas[0].retrans_count, 0,
            "veth+br0 duplicates must not count as retransmissions"
        );

        // Now inject a real late retransmission on the same veth(12) interface 50ms later.
        engine.ingest(build_sll2_tcp(
            id,
            2_000_000_000,
            12,
            0,
            64,
            999,
            [172, 27, 0, 27],
            [172, 27, 0, 9],
            51234,
            6379,
            c_seq.wrapping_sub(req.len() as u32),
            s_seq,
            0x18,
            req,
        ));
        let batch2 = engine.flush_batch().expect("batch2");
        assert_eq!(batch2.deltas[0].packet_count, 41);
        assert_eq!(
            batch2.deltas[0].retrans_count, 1,
            "genuine late retrans must still be detected"
        );
    }
}
