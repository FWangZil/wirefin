//! `wirefin-probe`: bounded-memory edge-dissection probe speaking WFP1 over stdout/stdin.
//!
//! For remote SSH deployments, pass a FIFO or capture file via `--input <path>` so that
//! `stdin` remains dedicated to bidirectional WFP1 control commands (`fetch_flow`, `flush`,
//! `stop`). Passing `--input -` reads PCAP/PCAPNG bytes from `stdin` and implies `--no-control`.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::sync::mpsc::{self, RecvTimeoutError, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use wirefin_analyzer::read_capture;
use wirefin_capture::pcap_stream::StreamingPcapReader;
use wirefin_core::RawPacket;
use wirefin_probe::{
    FRAME_BATCH_GZ, FRAME_BYE, FRAME_CMD_FETCH_FLOW, FRAME_CMD_FLUSH, FRAME_CMD_STOP, FRAME_ERROR,
    FRAME_FLOW_RAW_GZ, FRAME_HELLO, FRAME_STATS, FetchFlowCmd, PROBE_MAGIC, ProbeBye, ProbeConfig,
    ProbeEngine, ProbeError, ProbeMode, encode_flow_raw_frame, gzip_bytes, read_frame,
    try_apply_oom_score_adj, write_frame,
};

const PACKET_CHANNEL_CAP: usize = 4096;
const READER_BUF_BYTES: usize = 64 * 1024;
const BURST_DRAIN_LIMIT: usize = 1024;

struct CliArgs {
    input: String,
    node: String,
    mode: ProbeMode,
    ring_mb: Option<usize>,
    max_flows: Option<usize>,
    flush_ms: u64,
    stats_ms: u64,
    timeout_secs: u64,
    no_control: bool,
}

enum ControlMsg {
    FetchFlow(FetchFlowCmd),
    Flush,
    Stop,
    Eof,
    Error(String),
}

enum InputEvent {
    Packet(RawPacket),
    Dropped,
    Eof,
    Error(String),
}

fn default_hostname() -> String {
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "remote".to_string()
}

fn print_help() {
    eprintln!(
        "wirefin-probe {}\n\
         \n\
         USAGE:\n\
         \twirefin-probe [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--input <path|->         PCAP/PCAPNG source file/FIFO, or '-' for stdin (implies --no-control) [default: -]\n\
         \t--node <label>           Capture vantage node label [default: hostname]\n\
         \t--mode <mode>            auto | full | anomaly | events_only [default: auto]\n\
         \t--ring-mb <N>            Ring buffer cap in MiB (max 128)\n\
         \t--max-flows <N>          Maximum concurrent tracked flows\n\
         \t--flush-ms <N>           Event batch flush interval in ms (50..=5000) [default: 500]\n\
         \t--stats-ms <N>           Stats frame interval in ms (200..=10000) [default: 1000]\n\
         \t--timeout-secs <N>       Maximum runtime in seconds (10..=3600) [default: 300]\n\
         \t--no-control             Do not read WFP1 control commands from stdin\n\
         \t--check, --check-env     Check host eBPF socket-context tier & embedded BPF objects and exit\n\
         \t-V, --version            Print version and exit\n\
         \t-h, --help               Print this help message",
        env!("CARGO_PKG_VERSION")
    );
}

fn print_check() {
    let status = wirefin_ebpf::check_ebpf_sock_capability();
    let modern_bytes = wirefin_ebpf::EMBEDDED_SOCK_BPF_OBJ.map_or(0, |b| b.len());
    let legacy_bytes = wirefin_ebpf::EMBEDDED_SOCK_LEGACY_BPF_OBJ.map_or(0, |b| b.len());
    println!("version:              {}", env!("CARGO_PKG_VERSION"));
    println!("kernel:               {}", status.kernel_release);
    println!("btf_available:        {}", status.btf_available);
    println!("ebpf_sock_available:  {}", status.available);
    println!("ebpf_sock_tier:       {}", status.tier.as_backend_str());
    println!("ebpf_sock_reason:     {}", status.reason);
    println!("embedded_sock_modern: {modern_bytes} bytes");
    println!("embedded_sock_legacy: {legacy_bytes} bytes");
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let host = default_hostname();
    let mut args = CliArgs {
        input: "-".to_string(),
        node: host,
        mode: ProbeMode::Auto,
        ring_mb: None,
        max_flows: None,
        flush_ms: 500,
        stats_ms: 1000,
        timeout_secs: 300,
        no_control: false,
    };

    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("wirefin-probe {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--check" | "--check-env" => {
                print_check();
                return Ok(None);
            }
            "--input" => {
                args.input = iter
                    .next()
                    .ok_or_else(|| "missing value for --input".to_string())?;
            }
            "--node" => {
                args.node = iter
                    .next()
                    .ok_or_else(|| "missing value for --node".to_string())?;
            }
            "--mode" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "missing value for --mode".to_string())?;
                args.mode =
                    ProbeMode::parse(&raw).ok_or_else(|| format!("invalid --mode value: {raw}"))?;
            }
            "--ring-mb" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "missing value for --ring-mb".to_string())?;
                let val: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --ring-mb value: {raw}"))?;
                args.ring_mb = Some(val.min(128));
            }
            "--max-flows" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "missing value for --max-flows".to_string())?;
                let val: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --max-flows value: {raw}"))?;
                args.max_flows = Some(val.max(1));
            }
            "--flush-ms" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "missing value for --flush-ms".to_string())?;
                let val: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --flush-ms value: {raw}"))?;
                args.flush_ms = val.clamp(50, 5000);
            }
            "--stats-ms" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "missing value for --stats-ms".to_string())?;
                let val: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --stats-ms value: {raw}"))?;
                args.stats_ms = val.clamp(200, 10000);
            }
            "--timeout-secs" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "missing value for --timeout-secs".to_string())?;
                let val: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --timeout-secs value: {raw}"))?;
                args.timeout_secs = val.clamp(10, 3600);
            }
            "--no-control" => {
                args.no_control = true;
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    if args.input == "-" {
        args.no_control = true;
    }

    Ok(Some(args))
}

fn spawn_packet_reader(input_path: String, node: String) -> mpsc::Receiver<InputEvent> {
    let (tx, rx) = mpsc::sync_channel::<InputEvent>(PACKET_CHANNEL_CAP);
    thread::spawn(move || {
        let send_pkt = |pkt: RawPacket| match tx.try_send(InputEvent::Packet(pkt)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                let _ = tx.try_send(InputEvent::Dropped);
                true
            }
            Err(TrySendError::Disconnected(_)) => false,
        };

        if input_path == "-" {
            let stdin = io::stdin();
            let reader = BufReader::with_capacity(READER_BUF_BYTES, stdin.lock());
            stream_packets(reader, &send_pkt, &tx);
            return;
        }

        // For regular files, `read_capture` handles both classic PCAP and PCAPNG cleanly.
        // For FIFOs / pipes, use the incremental `StreamingPcapReader`.
        let meta = std::fs::metadata(&input_path);
        let is_regular_file = meta.as_ref().is_ok_and(|m| m.is_file());
        if is_regular_file {
            match std::fs::read(&input_path) {
                Ok(bytes) => match read_capture(&bytes) {
                    Ok(packets) => {
                        for mut pkt in packets {
                            if pkt.capture_node.is_none() {
                                pkt.capture_node = Some(node.clone());
                            }
                            if !send_pkt(pkt) {
                                return;
                            }
                        }
                        let _ = tx.send(InputEvent::Eof);
                    }
                    Err(err) => {
                        let _ =
                            tx.send(InputEvent::Error(format!("failed to parse capture: {err}")));
                    }
                },
                Err(err) => {
                    let _ = tx.send(InputEvent::Error(format!(
                        "failed to read {input_path}: {err}"
                    )));
                }
            }
            return;
        }

        match File::open(&input_path) {
            Ok(file) => {
                let reader = BufReader::with_capacity(READER_BUF_BYTES, file);
                stream_packets(reader, &send_pkt, &tx);
            }
            Err(err) => {
                let _ = tx.send(InputEvent::Error(format!(
                    "failed to open {input_path}: {err}"
                )));
            }
        }
    });
    rx
}

fn stream_packets<R: Read>(
    reader: R,
    send_pkt: &impl Fn(RawPacket) -> bool,
    tx: &mpsc::SyncSender<InputEvent>,
) {
    // Leave capture_node unset on the hot streaming path; ProbeEngine stamps it lazily on
    // window analysis and on-demand fetch_flow exports to avoid a per-packet String allocation.
    let mut decoder = StreamingPcapReader::new(reader, 1, None);
    loop {
        match decoder.next_packet() {
            Ok(Some(pkt)) => {
                if !send_pkt(pkt) {
                    return;
                }
            }
            Ok(None) => {
                let _ = tx.send(InputEvent::Eof);
                return;
            }
            Err(err) => {
                let _ = tx.send(InputEvent::Error(format!("stream decode error: {err}")));
                return;
            }
        }
    }
}

fn spawn_control_reader() -> mpsc::Receiver<ControlMsg> {
    let (tx, rx) = mpsc::channel::<ControlMsg>();
    thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        loop {
            match read_frame(&mut reader) {
                Ok(Some((FRAME_CMD_FETCH_FLOW, payload))) => {
                    match serde_json::from_slice::<FetchFlowCmd>(&payload) {
                        Ok(cmd) => {
                            if tx.send(ControlMsg::FetchFlow(cmd)).is_err() {
                                return;
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(ControlMsg::Error(format!(
                                "invalid fetch_flow command JSON: {err}"
                            )));
                        }
                    }
                }
                Ok(Some((FRAME_CMD_FLUSH, _))) => {
                    if tx.send(ControlMsg::Flush).is_err() {
                        return;
                    }
                }
                Ok(Some((FRAME_CMD_STOP, _))) => {
                    let _ = tx.send(ControlMsg::Stop);
                    return;
                }
                Ok(Some((other, _))) => {
                    let _ = tx.send(ControlMsg::Error(format!(
                        "unknown control frame type: 0x{other:02x}"
                    )));
                }
                Ok(None) => {
                    let _ = tx.send(ControlMsg::Eof);
                    return;
                }
                Err(err) => {
                    let _ = tx.send(ControlMsg::Error(format!("control read error: {err}")));
                    return;
                }
            }
        }
    });
    rx
}

fn emit_json_frame<W: Write, T: serde::Serialize>(
    out: &mut W,
    engine: &mut ProbeEngine,
    frame_type: u8,
    value: &T,
) -> io::Result<()> {
    let json =
        serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let written = write_frame(out, frame_type, &json)?;
    engine.record_wire_bytes(written);
    Ok(())
}

fn emit_batch<W: Write>(out: &mut W, engine: &mut ProbeEngine) -> io::Result<()> {
    let Some(batch) = engine.flush_batch() else {
        return Ok(());
    };
    let json =
        serde_json::to_vec(&batch).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let gz = gzip_bytes(&json)?;
    let written = write_frame(out, FRAME_BATCH_GZ, &gz)?;
    engine.record_wire_bytes(written);
    Ok(())
}

fn main() {
    let Some(args) = parse_args().unwrap_or_else(|msg| {
        eprintln!("wirefin-probe error: {msg}");
        std::process::exit(2);
    }) else {
        return;
    };

    let oom_adj_applied = try_apply_oom_score_adj();
    let hostname = default_hostname();

    let cfg = ProbeConfig {
        node: args.node.clone(),
        mode: args.mode,
        ring_mb: args.ring_mb,
        max_flows: args.max_flows,
        flush_ms: args.flush_ms,
        stats_ms: args.stats_ms,
        ..ProbeConfig::default()
    };
    let mut engine = ProbeEngine::new(cfg);

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    if out
        .write_all(PROBE_MAGIC)
        .and_then(|_| out.flush())
        .is_err()
    {
        return;
    }
    engine.record_wire_bytes(PROBE_MAGIC.len());

    let hello = engine.hello(std::process::id(), oom_adj_applied, hostname);
    if emit_json_frame(&mut out, &mut engine, FRAME_HELLO, &hello).is_err() {
        return;
    }

    let pkt_rx = spawn_packet_reader(args.input.clone(), args.node.clone());
    let ctrl_rx = (!args.no_control).then(spawn_control_reader);

    let flush_interval = Duration::from_millis(args.flush_ms);
    let stats_interval = Duration::from_millis(args.stats_ms);
    let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);
    let mut last_flush = Instant::now();
    let mut last_stats = Instant::now();
    let mut input_eof = false;
    let bye_reason: String;

    loop {
        if Instant::now() >= deadline {
            bye_reason = "timeout".to_string();
            break;
        }

        // Handle any pending control commands first so fetch_flow stays responsive.
        let mut stop_requested = None;
        if let Some(ref rx) = ctrl_rx {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    ControlMsg::FetchFlow(cmd) => {
                        let frame = engine.fetch_flow(cmd.req_id, cmd.flow_id);
                        let payload = encode_flow_raw_frame(&frame);
                        if let Ok(written) = write_frame(&mut out, FRAME_FLOW_RAW_GZ, &payload) {
                            engine.record_wire_bytes(written);
                        } else {
                            return;
                        }
                    }
                    ControlMsg::Flush => {
                        if emit_batch(&mut out, &mut engine).is_err() {
                            return;
                        }
                        last_flush = Instant::now();
                    }
                    ControlMsg::Stop => {
                        stop_requested = Some("stop_cmd".to_string());
                        break;
                    }
                    ControlMsg::Eof => {
                        stop_requested = Some("control_eof".to_string());
                        break;
                    }
                    ControlMsg::Error(message) => {
                        let _ = emit_json_frame(
                            &mut out,
                            &mut engine,
                            FRAME_ERROR,
                            &ProbeError { message },
                        );
                    }
                }
            }
        }
        if let Some(reason) = stop_requested {
            bye_reason = reason;
            break;
        }

        // Drain incoming packets with a bounded timeout to keep timers & control responsive
        // while minimizing idle wakeups.
        if !input_eof {
            let now = Instant::now();
            let until_flush = flush_interval.saturating_sub(now.duration_since(last_flush));
            let until_stats = stats_interval.saturating_sub(now.duration_since(last_stats));
            let wait = until_flush.min(until_stats).min(Duration::from_millis(50));
            match pkt_rx.recv_timeout(wait) {
                Ok(InputEvent::Packet(pkt)) => {
                    engine.ingest(pkt);
                    // Drain any already-queued packets in a tight burst.
                    for _ in 0..BURST_DRAIN_LIMIT {
                        match pkt_rx.try_recv() {
                            Ok(InputEvent::Packet(p)) => engine.ingest(p),
                            Ok(InputEvent::Dropped) => engine.record_dropped_packets(1),
                            Ok(InputEvent::Eof) => {
                                input_eof = true;
                                break;
                            }
                            Ok(InputEvent::Error(message)) => {
                                let _ = emit_json_frame(
                                    &mut out,
                                    &mut engine,
                                    FRAME_ERROR,
                                    &ProbeError { message },
                                );
                                input_eof = true;
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                }
                Ok(InputEvent::Dropped) => engine.record_dropped_packets(1),
                Ok(InputEvent::Eof) => input_eof = true,
                Ok(InputEvent::Error(message)) => {
                    let _ = emit_json_frame(
                        &mut out,
                        &mut engine,
                        FRAME_ERROR,
                        &ProbeError { message },
                    );
                    input_eof = true;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => input_eof = true,
            }
        } else if ctrl_rx.is_some() {
            // Input finished; keep serving control commands (e.g. fetch_flow) briefly.
            thread::sleep(Duration::from_millis(25));
        }

        let now = Instant::now();
        if now.duration_since(last_flush) >= flush_interval {
            if emit_batch(&mut out, &mut engine).is_err() {
                return;
            }
            last_flush = now;
        }
        if now.duration_since(last_stats) >= stats_interval {
            let stats = engine.stats();
            if emit_json_frame(&mut out, &mut engine, FRAME_STATS, &stats).is_err() {
                return;
            }
            last_stats = now;
        }

        if input_eof && ctrl_rx.is_none() {
            bye_reason = "input_eof".to_string();
            break;
        }
    }

    let _ = emit_batch(&mut out, &mut engine);
    let stats = engine.stats();
    let _ = emit_json_frame(&mut out, &mut engine, FRAME_STATS, &stats);
    let _ = emit_json_frame(
        &mut out,
        &mut engine,
        FRAME_BYE,
        &ProbeBye { reason: bye_reason },
    );
}
