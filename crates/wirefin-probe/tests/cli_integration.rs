use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use wirefin_analyzer::read_capture;
use wirefin_probe::{
    FRAME_BATCH_GZ, FRAME_BYE, FRAME_CMD_FETCH_FLOW, FRAME_CMD_FLUSH, FRAME_CMD_STOP,
    FRAME_FLOW_RAW_GZ, FRAME_HELLO, FRAME_STATS, FetchFlowCmd, FlowRawStatus, MAX_FRAME_BYTES,
    PROBE_MAGIC, ProbeBye, ProbeEventBatch, ProbeHello, ProbeMode, ProbeStats,
    decode_flow_raw_frame, gunzip_bytes, read_frame, write_frame,
};

fn probe_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wirefin-probe"))
}

fn demo_pcapng_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo-topology.pcapng")
}

#[test]
fn cli_one_shot_streams_wfp1_and_compresses_demo_topology() {
    let fixture = demo_pcapng_path();
    let raw_file_len = std::fs::metadata(&fixture).expect("fixture exists").len();

    let mut child = Command::new(probe_bin())
        .args([
            "--input",
            fixture.to_str().unwrap(),
            "--node",
            "edge-ci",
            "--mode",
            "full",
            "--no-control",
            "--flush-ms",
            "50",
            "--stats-ms",
            "200",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wirefin-probe");

    let mut stdout = child.stdout.take().unwrap();
    let mut magic = [0u8; 4];
    stdout.read_exact(&mut magic).expect("read magic");
    assert_eq!(&magic, PROBE_MAGIC);

    let mut saw_hello = false;
    let mut saw_stats = false;
    let mut saw_bye = false;
    let mut batch_gz_bytes = 0usize;
    let mut all_flows = Vec::new();
    let mut final_stats: Option<ProbeStats> = None;

    while let Some((ft, payload)) = read_frame(&mut stdout).expect("read frame") {
        match ft {
            FRAME_HELLO => {
                let hello: ProbeHello = serde_json::from_slice(&payload).unwrap();
                assert_eq!(hello.node, "edge-ci");
                assert_eq!(hello.effective_mode, ProbeMode::Full);
                saw_hello = true;
            }
            FRAME_BATCH_GZ => {
                batch_gz_bytes += payload.len();
                let json = gunzip_bytes(&payload, MAX_FRAME_BYTES).unwrap();
                let batch: ProbeEventBatch = serde_json::from_slice(&json).unwrap();
                assert_eq!(batch.node, "edge-ci");
                all_flows.extend(batch.deltas);
            }
            FRAME_STATS => {
                let stats: ProbeStats = serde_json::from_slice(&payload).unwrap();
                final_stats = Some(stats);
                saw_stats = true;
            }
            FRAME_BYE => {
                let bye: ProbeBye = serde_json::from_slice(&payload).unwrap();
                assert_eq!(bye.reason, "input_eof");
                saw_bye = true;
            }
            other => panic!("unexpected frame type: 0x{other:02x}"),
        }
    }

    let status = child.wait().expect("wait child");
    assert!(status.success(), "wirefin-probe exited with {status}");
    assert!(saw_hello, "missing HELLO frame");
    assert!(saw_stats, "missing STATS frame");
    assert!(saw_bye, "missing BYE frame");
    assert!(!all_flows.is_empty(), "expected decoded flows");

    let stats = final_stats.unwrap();
    assert!(stats.raw_packets_in > 0);
    assert!(
        (batch_gz_bytes as u64) < raw_file_len,
        "expected gzipped event bytes ({batch_gz_bytes}) < raw file bytes ({raw_file_len})"
    );
}

#[test]
fn cli_interactive_fetch_flow_returns_valid_pcapng() {
    let fixture = demo_pcapng_path();

    let mut child = Command::new(probe_bin())
        .args([
            "--input",
            fixture.to_str().unwrap(),
            "--node",
            "edge-fetch",
            "--mode",
            "full",
            "--ring-mb",
            "8",
            "--flush-ms",
            "50",
            "--stats-ms",
            "500",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wirefin-probe");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();

    let mut magic = [0u8; 4];
    stdout.read_exact(&mut magic).expect("read magic");
    assert_eq!(&magic, PROBE_MAGIC);

    // First frame must be HELLO.
    let (ft, payload) = read_frame(&mut stdout).unwrap().unwrap();
    assert_eq!(ft, FRAME_HELLO);
    let hello: ProbeHello = serde_json::from_slice(&payload).unwrap();
    assert_eq!(hello.effective_mode, ProbeMode::Full);

    // Trigger an immediate flush so we get a flow_id with buffered raw packets.
    write_frame(&mut stdin, FRAME_CMD_FLUSH, &[]).unwrap();

    let mut target_flow_id: Option<u64> = None;
    let mut fetched_ok = false;
    let mut saw_bye = false;

    while let Some((ft, payload)) = read_frame(&mut stdout).unwrap() {
        match ft {
            FRAME_BATCH_GZ => {
                let json = gunzip_bytes(&payload, MAX_FRAME_BYTES).unwrap();
                let batch: ProbeEventBatch = serde_json::from_slice(&json).unwrap();
                if target_flow_id.is_none()
                    && let Some(flow) = batch.deltas.iter().find(|d| d.has_raw)
                {
                    target_flow_id = Some(flow.flow_id);
                    let cmd = FetchFlowCmd {
                        req_id: 42,
                        flow_id: flow.flow_id,
                    };
                    let cmd_json = serde_json::to_vec(&cmd).unwrap();
                    write_frame(&mut stdin, FRAME_CMD_FETCH_FLOW, &cmd_json).unwrap();
                }
            }
            FRAME_FLOW_RAW_GZ => {
                let raw = decode_flow_raw_frame(&payload).unwrap();
                assert_eq!(raw.req_id, 42);
                assert_eq!(Some(raw.flow_id), target_flow_id);
                assert_eq!(raw.status, FlowRawStatus::Ok);
                assert!(raw.packet_count > 0);
                let pcapng = gunzip_bytes(&raw.pcapng_gz, MAX_FRAME_BYTES).unwrap();
                let pkts = read_capture(&pcapng).expect("valid pcapng bytes");
                assert_eq!(pkts.len(), raw.packet_count as usize);
                fetched_ok = true;
                write_frame(&mut stdin, FRAME_CMD_STOP, &[]).unwrap();
            }
            FRAME_BYE => {
                let bye: ProbeBye = serde_json::from_slice(&payload).unwrap();
                assert_eq!(bye.reason, "stop_cmd");
                saw_bye = true;
            }
            _ => {}
        }
    }

    let status = child.wait().expect("wait child");
    assert!(status.success(), "wirefin-probe exited with {status}");
    assert!(fetched_ok, "never received valid FRAME_FLOW_RAW_GZ");
    assert!(saw_bye, "missing BYE frame after stop_cmd");
}
