//! WFP1 wire framing and serialization types for `wirefin-probe`.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};

/// Magic banner emitted once at the start of stdout.
pub const PROBE_MAGIC: &[u8; 4] = b"WFP1";

/// Current WFP1 protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum allowed frame payload size (both directions) and gzip decompression cap.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Binary header size for [`FRAME_FLOW_RAW_GZ`]:
/// `[req_id: u64 BE][flow_id: u64 BE][status: u8][packet_count: u32 BE]`.
pub const FLOW_RAW_HEADER_BYTES: usize = 21;

// Server -> Client frame types.
pub const FRAME_HELLO: u8 = 0x01;
pub const FRAME_BATCH_GZ: u8 = 0x02;
pub const FRAME_FLOW_RAW_GZ: u8 = 0x03;
pub const FRAME_STATS: u8 = 0x04;
pub const FRAME_BYE: u8 = 0x05;
pub const FRAME_ERROR: u8 = 0x06;

// Client -> Server frame types.
pub const FRAME_CMD_FETCH_FLOW: u8 = 0x10;
pub const FRAME_CMD_FLUSH: u8 = 0x11;
pub const FRAME_CMD_STOP: u8 = 0x12;

/// Probe operating mode controlling raw packet retention in the ring buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMode {
    #[default]
    Auto,
    Full,
    Anomaly,
    EventsOnly,
}

impl ProbeMode {
    /// Parses a CLI mode string (`auto`, `full`, `anomaly`, `events_only` / `events-only`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "full" => Some(Self::Full),
            "anomaly" => Some(Self::Anomaly),
            "events_only" | "events-only" => Some(Self::EventsOnly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Full => "full",
            Self::Anomaly => "anomaly",
            Self::EventsOnly => "events_only",
        }
    }
}

/// Handshake payload emitted once immediately after [`PROBE_MAGIC`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeHello {
    pub version: u32,
    pub probe_version: String,
    pub hostname: String,
    pub node: String,
    pub mem_available_mb: Option<u64>,
    pub ring_cap_bytes: usize,
    pub max_flows: usize,
    pub effective_mode: ProbeMode,
    pub pid: u32,
    pub oom_adj_applied: bool,
    #[serde(default)]
    pub context_backend: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub container_ips: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub host_port_containers: HashMap<u16, (String, u16)>,
}

/// Periodic telemetry counters reported via [`FRAME_STATS`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProbeStats {
    pub raw_packets_in: u64,
    pub raw_bytes_in: u64,
    pub wire_bytes_out: u64,
    pub dropped_packets: u64,
    pub evicted_flows: u64,
    pub evicted_ring_packets: u64,
    pub active_flows: usize,
    pub ring_used_bytes: usize,
    pub ring_cap_bytes: usize,
    pub uptime_ms: u64,
}

/// Incremental batch of updated/new flows and evicted flow IDs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProbeEventBatch {
    pub seq: u64,
    pub node: String,
    pub deltas: Vec<ProbeFlowDelta>,
    pub removed_flow_ids: Vec<u64>,
}

/// Compact summary delta for a single bidirectional flow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProbeFlowDelta {
    pub flow_id: u64,
    pub proto: String,
    pub client_ip: String,
    pub client_port: u16,
    pub server_ip: String,
    pub server_port: u16,
    pub app_proto: String,
    pub service_name: String,
    pub title: String,
    pub severity: String,
    pub flag_text: Option<String>,
    pub start_ns: u64,
    pub end_ns: u64,
    pub packet_count: u64,
    pub byte_count: u64,
    pub retrans_count: u32,
    pub traces: Vec<ProbeTraceDto>,
    pub txs: Vec<ProbeTxDto>,
    pub findings: Vec<ProbeFindingDto>,
    pub has_raw: bool,
    pub closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_peer_endpoint: Option<String>,
}

/// Compact DTO for an extracted distributed trace context.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeTraceDto {
    pub format: String,
    pub trace_id: String,
    pub span_id: Option<String>,
    pub parent_span_id: Option<String>,
    pub parent_service: Option<String>,
    pub parent_endpoint: Option<String>,
    pub target_addr: Option<String>,
    pub sampled: Option<bool>,
}

/// Compact DTO for a decoded L7 transaction summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProbeTxDto {
    pub index: usize,
    pub protocol: String,
    pub method: String,
    pub target: String,
    pub status: String,
    pub latency_ms: Option<f64>,
    pub severity: String,
}

/// Compact DTO for a diagnostic finding or break event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeFindingDto {
    pub severity: String,
    pub category: String,
    pub message: String,
    pub packet_no: Option<u64>,
}

/// Graceful shutdown payload for [`FRAME_BYE`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeBye {
    pub reason: String,
}

/// Error notification payload for [`FRAME_ERROR`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeError {
    pub message: String,
}

/// Client request payload for [`FRAME_CMD_FETCH_FLOW`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FetchFlowCmd {
    pub req_id: u64,
    pub flow_id: u64,
}

/// Status byte inside [`FRAME_FLOW_RAW_GZ`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowRawStatus {
    Ok = 0,
    NotFound = 1,
    Evicted = 2,
    Disabled = 3,
}

impl FlowRawStatus {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Ok),
            1 => Some(Self::NotFound),
            2 => Some(Self::Evicted),
            3 => Some(Self::Disabled),
            _ => None,
        }
    }
}

/// Response payload for [`FRAME_FLOW_RAW_GZ`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRawFrame {
    pub req_id: u64,
    pub flow_id: u64,
    pub status: FlowRawStatus,
    pub packet_count: u32,
    pub pcapng_gz: Vec<u8>,
}

/// Writes a single WFP1 frame `[type: u8][len: u32 BE][payload]` and returns total bytes written.
pub fn write_frame<W: Write>(writer: &mut W, frame_type: u8, payload: &[u8]) -> io::Result<usize> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "frame payload length {} exceeds max {MAX_FRAME_BYTES}",
                payload.len()
            ),
        ));
    }
    let len = payload.len() as u32;
    let mut header = [0u8; 5];
    header[0] = frame_type;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()?;
    Ok(header.len() + payload.len())
}

/// Reads a single WFP1 frame. Returns `Ok(None)` on a clean EOF at byte 0 of the header.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    let mut read_total = 0usize;
    while read_total < header.len() {
        match reader.read(&mut header[read_total..]) {
            Ok(0) => {
                if read_total == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF in WFP1 frame header",
                ));
            }
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::UnexpectedEof && read_total == 0 => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }
    }

    let frame_type = header[0];
    let payload_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if payload_len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("WFP1 frame payload length {payload_len} exceeds max {MAX_FRAME_BYTES}"),
        ));
    }

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok(Some((frame_type, payload)))
}

/// Compresses `input` with gzip (`Compression::fast()`).
pub fn gzip_bytes(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(
        Vec::with_capacity((input.len() / 4).max(256)),
        Compression::fast(),
    );
    encoder.write_all(input)?;
    encoder.finish()
}

/// Decompresses gzip bytes while enforcing a hard output cap `max_out` to prevent gzip bombs.
pub fn gunzip_bytes(input: &[u8], max_out: usize) -> io::Result<Vec<u8>> {
    let cap = max_out.min(MAX_FRAME_BYTES);
    let decoder = GzDecoder::new(input);
    let mut limited = decoder.take((cap as u64).saturating_add(1));
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() > cap {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("gzip payload exceeds max decompressed limit of {cap} bytes"),
        ));
    }
    Ok(out)
}

/// Encodes a [`FlowRawFrame`] into its binary payload for [`FRAME_FLOW_RAW_GZ`].
pub fn encode_flow_raw_frame(frame: &FlowRawFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(FLOW_RAW_HEADER_BYTES + frame.pcapng_gz.len());
    out.extend_from_slice(&frame.req_id.to_be_bytes());
    out.extend_from_slice(&frame.flow_id.to_be_bytes());
    out.push(frame.status as u8);
    out.extend_from_slice(&frame.packet_count.to_be_bytes());
    out.extend_from_slice(&frame.pcapng_gz);
    out
}

/// Decodes a [`FlowRawFrame`] from its binary payload.
pub fn decode_flow_raw_frame(payload: &[u8]) -> io::Result<FlowRawFrame> {
    if payload.len() < FLOW_RAW_HEADER_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "FlowRawFrame payload too short: {} bytes (expected >= {FLOW_RAW_HEADER_BYTES})",
                payload.len()
            ),
        ));
    }
    let req_id = u64::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]);
    let flow_id = u64::from_be_bytes([
        payload[8],
        payload[9],
        payload[10],
        payload[11],
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ]);
    let status = FlowRawStatus::from_u8(payload[16]).ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid FlowRawStatus byte: {}", payload[16]),
        )
    })?;
    let packet_count = u32::from_be_bytes([payload[17], payload[18], payload[19], payload[20]]);
    let pcapng_gz = payload[FLOW_RAW_HEADER_BYTES..].to_vec();
    Ok(FlowRawFrame {
        req_id,
        flow_id,
        status,
        packet_count,
        pcapng_gz,
    })
}
