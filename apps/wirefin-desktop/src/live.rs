//! Reader -> bounded queue -> rolling history + analysis -> UI deltas.
//! The reader never waits for dissection, process lookup, filesystem or GPUI.
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
        mpsc::{self, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use wirefin_analyzer::engine::{FlowChanges, LiveAnalyzer};
use wirefin_core::RawPacket;

const MIB: usize = 1024 * 1024;
const QUEUE_BYTES: usize = 32 * MIB;
use crate::history::Store;
#[derive(Default)]
struct Shared {
    background: AtomicBool,
    captured_bytes: AtomicU64,
    queue_bytes: AtomicUsize,
    lost: AtomicU64,
    pending: Mutex<Vec<Update>>,
}

#[derive(Default, Clone)]
pub struct Metrics {
    pub total: u64,
    pub kernel: Option<u64>,
    pub queue: u64,
    pub cpu: f32,
    pub rss: u64,
    pub disk: usize,
    pub disk_error: bool,
    pub rotated: bool,
}

impl Metrics {
    pub fn drops(&self) -> u64 {
        self.kernel.unwrap_or(0) + self.queue
    }
    pub fn loss_percent(&self) -> f64 {
        100. * self.drops() as f64 / (self.total + self.drops()).max(1) as f64
    }
}

pub struct Update {
    pub metrics: Metrics,
    pub changes: FlowChanges,
}

/// Sample on the existing UI timer even when idle analysis publishes less often.
/// The counter and its window follow the session across capture rollback.
#[derive(Default)]
pub struct Traffic {
    samples: VecDeque<(Instant, u64)>,
    pub total: u64,
    pub bytes_per_sec: f64,
}

impl Traffic {
    fn observe(&mut self, now: Instant, total: u64, running: bool) {
        self.total = total;
        if !running {
            self.bytes_per_sec = 0.;
            self.samples.clear();
            return;
        }
        self.samples.push_back((now, total));
        while self.samples.len() > 2
            && now.saturating_duration_since(self.samples[1].0) >= Duration::from_secs(2)
        {
            self.samples.pop_front();
        }
        let (start, previous) = self.samples[0];
        let dt = now.saturating_duration_since(start).as_secs_f64();
        self.bytes_per_sec = if dt >= 0.05 {
            total.saturating_sub(previous) as f64 / dt
        } else {
            0.
        };
    }
}

#[derive(Default)]
pub struct Live {
    shared: Arc<Shared>,
    pub traffic: Traffic,
    pub metrics: Metrics,
    pub diagnostics: std::collections::HashMap<wirefin_core::FlowId, (usize, usize, usize)>,
}

struct Batch {
    packets: Vec<RawPacket>,
    bytes: usize,
    kernel: Option<u64>,
}

pub struct Feed {
    local: bool,
    shared: Arc<Shared>,
    sender: Option<SyncSender<Batch>>,
    worker: Option<thread::JoinHandle<()>>,
    kernel: u64,
}

impl Live {
    pub fn start(local: bool, archive: Option<Store>) -> (Self, Feed) {
        let mut live = Self::default();
        live.sample_traffic(true);
        let shared = live.shared.clone();
        let output = shared.clone();
        let (sender, rx) = mpsc::sync_channel(128);
        let worker = thread::spawn(move || run(rx, output, archive, local));
        (
            live,
            Feed {
                local,
                shared,
                sender: Some(sender),
                worker: Some(worker),
                kernel: 0,
            },
        )
    }

    pub fn sample_traffic(&mut self, running: bool) {
        self.traffic.observe(
            Instant::now(),
            self.shared.captured_bytes.load(Relaxed),
            running,
        );
    }
    pub fn set_background(&self, background: bool) {
        self.shared.background.store(background, Relaxed);
    }
    pub fn drain(&mut self) -> Vec<Update> {
        let mut pending = self.shared.pending.lock().unwrap();
        std::mem::take(&mut *pending)
    }
}

impl Feed {
    // The SSH stream also contains capture headers and framing.
    pub fn set_remote_bytes(&self, total: u64) {
        self.shared.captured_bytes.store(total, Relaxed);
    }

    pub fn send(&mut self, packets: Vec<RawPacket>, drops: Option<u32>) {
        let kernel = drops.map(|n| {
            self.kernel += n.wrapping_sub(self.kernel as u32) as u64;
            self.kernel
        });
        let n = packets.len();
        let captured: usize = packets.iter().map(|p| p.data.len()).sum();
        let bytes = captured + n * std::mem::size_of::<RawPacket>();
        // Local capture counts captured bytes before any queue loss, including
        // both interfaces. Remote readers supply their own stream counter.
        if self.local {
            self.shared
                .captured_bytes
                .fetch_add(captured as u64, Relaxed);
        }
        let prev = self.shared.queue_bytes.fetch_add(bytes, Relaxed);
        if prev + bytes > QUEUE_BYTES
            || self
                .sender
                .as_ref()
                .unwrap()
                .try_send(Batch {
                    packets,
                    bytes,
                    kernel,
                })
                .is_err()
        {
            self.shared.queue_bytes.fetch_sub(bytes, Relaxed);
            self.shared.lost.fetch_add(n as u64, Relaxed);
        }
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Coalesce small libpcap reads before taking the file lock and updating the
// ring header. A normal stop or quit drains the final partial batch.
struct DiskBatch {
    packets: Vec<RawPacket>,
    bytes: usize,
    since: Instant,
    written: bool,
}
impl Default for DiskBatch {
    fn default() -> Self {
        Self {
            packets: vec![],
            bytes: 0,
            since: Instant::now(),
            written: false,
        }
    }
}
impl DiskBatch {
    fn ready(&self, publish: bool) -> bool {
        !self.packets.is_empty()
            && (publish
                || self.bytes >= 512 * 1024
                || self.since.elapsed() >= Duration::from_millis(500))
    }
    fn reset(&mut self) {
        self.packets.clear();
        self.bytes = 0;
        self.written = true;
        self.since = Instant::now();
    }
}
fn run(rx: mpsc::Receiver<Batch>, shared: Arc<Shared>, mut archive: Option<Store>, local: bool) {
    let mut analyzer = LiveAnalyzer::default();
    let mut stats = Metrics::default();
    let mut system = System::new();
    let pid = sysinfo::Pid::from_u32(std::process::id());
    #[cfg(target_os = "macos")]
    let mut index = local.then(|| wirefin_capture::ProcessIndex::new(Duration::from_secs(1)));
    #[cfg(not(target_os = "macos"))]
    let _ = local;
    let mut last = Instant::now();
    let mut resource_time = last - Duration::from_secs(2);
    let mut recent = 0;
    let mut was_background = false;
    let mut disk_batch = DiskBatch::default();
    let mut interval = Duration::from_millis(400);
    loop {
        let end = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(batch) => {
                shared.queue_bytes.fetch_sub(batch.bytes, Relaxed);
                stats.kernel = batch.kernel.or(stats.kernel);
                let mut batch = batch;
                #[cfg(target_os = "macos")]
                if let Some(index) = &mut index {
                    index.refresh_after(Duration::from_secs(if shared.background.load(Relaxed) {
                        4
                    } else {
                        1
                    }));
                    for p in &mut batch.packets {
                        p.process = index.lookup_for_frame(&p.data, p.link_type);
                    }
                }
                for p in &mut batch.packets {
                    stats.total += 1;
                    // Each interface and reconnected SSH reader starts numbering at one.
                    p.id = wirefin_core::PacketId(stats.total);
                    analyzer.push(p, stats.total);
                }
                if archive.is_some() {
                    disk_batch.bytes += batch.bytes;
                    disk_batch.packets.extend(batch.packets);
                }
                false
            }
            Err(mpsc::RecvTimeoutError::Timeout) => false,
            Err(mpsc::RecvTimeoutError::Disconnected) => true,
        };
        let background = shared.background.load(Relaxed);
        // Keep the first result fast and refresh immediately on activation.
        let publish = end || (was_background && !background) || last.elapsed() >= interval;
        if disk_batch.ready(publish) {
            if let Some(store) = &archive {
                let result = store
                    .lock()
                    .unwrap()
                    .append(&disk_batch.packets, !disk_batch.written);
                match result {
                    Ok((bytes, rotated)) => {
                        stats.disk = bytes / MIB;
                        stats.rotated = rotated;
                    }
                    Err(_) => archive = None,
                }
            }
            disk_batch.reset();
        }
        if !publish {
            continue;
        }
        was_background = background;
        let rate = (stats.total - recent) as f64 / last.elapsed().as_secs_f64();
        recent = stats.total;
        last = Instant::now();
        interval = Duration::from_millis(if background {
            8000
        } else if rate > 1500. {
            1200
        } else {
            800
        });
        if !end && !shared.pending.lock().unwrap().is_empty() {
            continue;
        }
        if resource_time.elapsed() >= Duration::from_secs(2) {
            system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                ProcessRefreshKind::new().with_cpu().with_memory(),
            );
            if let Some(p) = system.process(pid) {
                stats.cpu = p.cpu_usage();
                stats.rss = p.memory() / MIB as u64;
            }
            resource_time = Instant::now();
        }
        stats.queue = shared.lost.load(Relaxed);
        stats.disk_error = archive.is_none();
        let update = Update {
            metrics: stats.clone(),
            changes: analyzer.changes(),
        };
        // At most one outstanding delta plus a final drain on disconnect.
        shared.pending.lock().unwrap().push(update);
        if end {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn throughput_tracks_two_seconds_and_keeps_final_total() {
        let mut traffic = Traffic::default();
        let start = Instant::now();
        for (secs, bytes, rate) in [
            (0, 0, 0.),
            (1, 1024, 1024.),
            (2, 4096, 2048.),
            (3, 4096, 1536.),
            (5, 4096, 0.),
        ] {
            traffic.observe(start + Duration::from_secs(secs), bytes, true);
            assert_eq!(traffic.bytes_per_sec, rate);
        }
        traffic.observe(start + Duration::from_secs(6), 8192, false);
        assert_eq!(traffic.total, 8192);
        assert_eq!(traffic.bytes_per_sec, 0.);
        assert!(traffic.samples.is_empty());
    }

    #[test]
    fn full_reader_queue_counts_drops_without_blocking() {
        let (sender, rx) = mpsc::sync_channel(1);
        let shared = Arc::new(Shared::default());
        let mut feed = Feed {
            local: true,
            shared: shared.clone(),
            sender: Some(sender),
            worker: None,
            kernel: 0,
        };
        let packets = wirefin_analyzer::build_demo_packets();
        feed.send(packets.clone(), Some(u32::MAX));
        let queued = shared.queue_bytes.load(Relaxed);
        feed.send(packets.clone(), Some(2));
        assert_eq!(
            shared.captured_bytes.load(Relaxed),
            2 * packets.iter().map(|p| p.data.len() as u64).sum::<u64>()
        );
        assert_eq!(feed.kernel, u32::MAX as u64 + 3);
        assert_eq!(shared.lost.load(Relaxed), packets.len() as u64);
        assert_eq!(shared.queue_bytes.load(Relaxed), queued);
        assert_eq!(rx.try_recv().unwrap().packets.len(), packets.len());
    }

    #[test]
    fn shared_feed_separates_nodes_and_assigns_session_packet_ids() {
        let (mut live, mut feed) = Live::start(false, None);
        let mut packets = wirefin_analyzer::build_demo_packets();
        for node in ["gateway", "backend"] {
            for pkt in &mut packets {
                pkt.capture_node = Some(node.to_string());
                pkt.iface = Some("eth0".into());
            }
            feed.send(packets.clone(), None);
        }
        drop(feed);
        let updates = live.drain();
        let mut nodes = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        for flow in updates.iter().flat_map(|u| &u.changes.updated) {
            nodes.insert(flow.capture_node.as_deref().unwrap());
            for pkt in flow.stages.iter().flat_map(|s| &s.packets) {
                assert!(ids.insert(pkt.id));
            }
        }
        assert_eq!(nodes.len(), 2);
        assert!(!ids.is_empty());
        assert_eq!(
            updates.last().unwrap().metrics.total,
            packets.len() as u64 * 2
        );
    }

    #[test]
    fn disk_batch_flushes_on_limit_deadline_and_publish() {
        let mut buf = DiskBatch::default();
        assert!(!buf.ready(true));
        buf.packets = wirefin_analyzer::build_demo_packets();
        buf.since = Instant::now();
        assert!(!buf.ready(false));
        assert!(buf.ready(true));
        buf.bytes = 512 * 1024;
        assert!(buf.ready(false));
        buf.bytes = 1;
        buf.since -= Duration::from_millis(501);
        assert!(buf.ready(false));
        buf.reset();
        assert!(!buf.ready(true));
        assert!(buf.written);
    }

    #[test]
    fn final_drain_and_private_multisection_archive() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::history::Archive::open(dir.path().join("frames"), 1048576).unwrap();
        let (mut live, mut feed) = Live::start(false, Some(store));
        let demo = wirefin_analyzer::build_demo_packets();
        live.set_background(true);
        feed.set_remote_bytes(123456);
        feed.send(demo.clone(), Some(3));
        feed.send(demo.clone(), Some(4));
        drop(feed);
        live.sample_traffic(false);
        assert_eq!(live.traffic.total, 123456);
        let updates = live.drain();
        let last = &updates.last().unwrap().metrics;
        assert_eq!(last.total, 2 * demo.len() as u64);
        assert_eq!(last.drops(), 4);
        drop(live);
        let path = dir.path().join("frames");
        let store = crate::history::Archive::open(path.clone(), 1048576).unwrap();
        let out = dir.path().join("dump.pcapng");
        crate::history::scan(&store, None, false, Some(&out), |_| true, false).unwrap();
        assert_eq!(
            wirefin_analyzer::read_capture(&std::fs::read(out).unwrap())
                .unwrap()
                .len(),
            demo.len() * 2
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub fn read_local(
    names: Vec<String>,
    filter: String,
    stop: &std::sync::atomic::AtomicBool,
    feed: &mut Feed,
) -> Result<(), String> {
    let mut group = wirefin_capture::local::LocalSources::start(
        names,
        filter,
        wirefin_capture::CaptureConfig::default().snaplen,
        true,
    )?;
    // Drain full queues without sleeping. Let the OS batch sparse traffic.
    let mut wait_ms = 16;
    while !stop.load(Relaxed) {
        let (batch, drops) = group.poll()?;
        if batch.is_empty() {
            thread::sleep(Duration::from_millis(wait_ms));
            wait_ms = (wait_ms * 2).min(64);
        } else {
            wait_ms = if batch.len() >= wirefin_capture::DEFAULT_MAX_BATCH_SIZE {
                2
            } else {
                24
            };
            feed.send(batch, drops)
        }
    }
    Ok(())
}
