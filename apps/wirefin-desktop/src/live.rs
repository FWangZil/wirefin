//! Reader -> bounded queue -> rolling PCAPNG + analysis -> UI deltas.
//! The reader never waits for dissection, process lookup, filesystem or GPUI.
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
        mpsc::{self, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use wirefin_analyzer::{
    engine::{FlowChanges, LiveAnalyzer},
    write_pcapng,
};
use wirefin_core::RawPacket;

const MIB: usize = 1024 * 1024;
const QUEUE_BYTES: usize = 32 * MIB;
const SEGMENT_BYTES: usize = 32 * MIB;
const SEGMENTS: usize = 32;

#[derive(Default)]
struct Shared {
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

#[derive(Default)]
pub struct Live {
    shared: Arc<Shared>,
    pub metrics: Metrics,
    dir: Option<tempfile::TempDir>,
}

struct Batch {
    packets: Vec<RawPacket>,
    bytes: usize,
    kernel: Option<u64>,
}

pub struct Feed {
    shared: Arc<Shared>,
    sender: Option<SyncSender<Batch>>,
    worker: Option<thread::JoinHandle<()>>,
    kernel: u64,
}

impl Live {
    pub fn start(local: bool) -> (Self, Feed) {
        let mut builder = tempfile::Builder::new();
        builder.prefix("wirefin-live-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let dir = builder.tempdir().ok();
        let path = dir.as_ref().map(|d| d.path().to_owned());
        let live = Self {
            dir,
            ..Default::default()
        };
        let shared = live.shared.clone();
        let output = shared.clone();
        let (sender, rx) = mpsc::sync_channel(128);
        let worker = thread::spawn(move || run(rx, output, path, local));
        (
            live,
            Feed {
                shared,
                sender: Some(sender),
                worker: Some(worker),
                kernel: 0,
            },
        )
    }

    pub fn directory(&self) -> Option<&Path> {
        self.dir.as_ref().map(|d| d.path())
    }
    pub fn drain(&mut self) -> Vec<Update> {
        let mut pending = self.shared.pending.lock().unwrap();
        std::mem::take(&mut *pending)
    }
}

impl Feed {
    pub fn send(&mut self, packets: Vec<RawPacket>, drops: Option<u32>) {
        let kernel = drops.map(|n| {
            self.kernel += n.wrapping_sub(self.kernel as u32) as u64;
            self.kernel
        });
        let n = packets.len();
        let bytes = packets
            .iter()
            .map(|p| p.data.len() + std::mem::size_of::<RawPacket>())
            .sum();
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

struct Archive {
    dir: PathBuf,
    files: VecDeque<(PathBuf, usize)>,
    current: Option<File>,
    seq: u64,
    bytes: usize,
}

impl Archive {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            files: VecDeque::new(),
            current: None,
            seq: 0,
            bytes: 0,
        }
    }

    fn append(&mut self, packets: &[RawPacket]) -> io::Result<()> {
        // Each batch is an independent PCAPNG section, including its interface data.
        let data = write_pcapng(packets);
        if self
            .files
            .back()
            .is_none_or(|(_, n)| n + data.len() > SEGMENT_BYTES)
        {
            if self.files.len() >= SEGMENTS {
                let (old, len) = self.files.pop_front().unwrap();
                std::fs::remove_file(old)?;
                self.bytes -= len;
            }
            self.seq += 1;
            let path = self.dir.join(format!("capture-{:06}.pcapng", self.seq));
            let mut opts = File::options();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            self.current = Some(opts.open(&path)?);
            self.files.push_back((path, 0));
        }
        let file = self.current.as_mut().unwrap();
        if let Err(e) = file.write_all(&data) {
            let _ = file.set_len(self.files.back().unwrap().1 as u64);
            return Err(e);
        }
        self.files.back_mut().unwrap().1 += data.len();
        self.bytes += data.len();
        Ok(())
    }
}

fn run(rx: mpsc::Receiver<Batch>, shared: Arc<Shared>, dir: Option<PathBuf>, local: bool) {
    let mut analyzer = LiveAnalyzer::default();
    let mut archive = dir.map(Archive::new);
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
    let mut interval = Duration::from_millis(400);
    loop {
        let end = match rx.recv_timeout(
            interval
                .saturating_sub(last.elapsed())
                .max(Duration::from_millis(5)),
        ) {
            Ok(batch) => {
                shared.queue_bytes.fetch_sub(batch.bytes, Relaxed);
                stats.kernel = batch.kernel.or(stats.kernel);
                #[cfg(target_os = "macos")]
                let mut batch = batch;
                #[cfg(target_os = "macos")]
                if let Some(index) = &mut index {
                    index.refresh_if_stale();
                    for p in &mut batch.packets {
                        p.process = index.lookup_for_frame(&p.data, p.link_type);
                    }
                }
                if let Some(writer) = archive.as_mut() {
                    if writer.append(&batch.packets).is_err() {
                        archive = None;
                    } else {
                        stats.disk = writer.bytes / MIB;
                        stats.rotated = writer.seq > SEGMENTS as u64;
                    }
                }
                for p in &batch.packets {
                    stats.total += 1;
                    analyzer.push(p, stats.total);
                }
                false
            }
            Err(mpsc::RecvTimeoutError::Timeout) => false,
            Err(mpsc::RecvTimeoutError::Disconnected) => true,
        };
        if !end && last.elapsed() < interval {
            continue;
        }
        let rate = (stats.total - recent) as f64 / last.elapsed().as_secs_f64();
        recent = stats.total;
        last = Instant::now();
        interval = Duration::from_millis(if rate > 1500. {
            1200
        } else if rate > 250. {
            800
        } else {
            400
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
    fn rotation_retires_only_the_oldest_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = Archive::new(dir.path().to_owned());
        for i in 1..=SEGMENTS + 1 {
            // Force a boundary without allocating a gigabyte in the test.
            if let Some((_, size)) = writer.files.back_mut() {
                writer.bytes += SEGMENT_BYTES - *size;
                *size = SEGMENT_BYTES;
            }
            writer
                .append(&wirefin_analyzer::build_demo_packets())
                .unwrap();
            assert!(writer.files.len() <= SEGMENTS && writer.bytes <= SEGMENTS * SEGMENT_BYTES);
            assert_eq!(writer.seq, i as u64);
        }
        assert!(!dir.path().join("capture-000001.pcapng").exists());
        assert!(dir.path().join("capture-000002.pcapng").exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), SEGMENTS);
    }

    #[test]
    fn full_reader_queue_counts_drops_without_blocking() {
        let (sender, rx) = mpsc::sync_channel(1);
        let shared = Arc::new(Shared::default());
        let mut feed = Feed {
            shared: shared.clone(),
            sender: Some(sender),
            worker: None,
            kernel: 0,
        };
        let packets = wirefin_analyzer::build_demo_packets();
        feed.send(packets.clone(), Some(u32::MAX));
        let queued = shared.queue_bytes.load(Relaxed);
        feed.send(packets.clone(), Some(2));
        assert_eq!(feed.kernel, u32::MAX as u64 + 3);
        assert_eq!(shared.lost.load(Relaxed), packets.len() as u64);
        assert_eq!(shared.queue_bytes.load(Relaxed), queued);
        assert_eq!(rx.try_recv().unwrap().packets.len(), packets.len());
    }

    #[test]
    fn final_drain_and_private_multisection_archive() {
        let (mut live, mut feed) = Live::start(false);
        let demo = wirefin_analyzer::build_demo_packets();
        feed.send(demo.clone(), Some(3));
        feed.send(demo.clone(), Some(4));
        drop(feed);
        let updates = live.drain();
        let last = &updates.last().unwrap().metrics;
        assert_eq!(last.total, 2 * demo.len() as u64);
        assert_eq!(last.drops(), 4);
        let path = live.directory().unwrap().join("capture-000001.pcapng");
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            wirefin_analyzer::read_capture(&bytes).unwrap().len(),
            2 * demo.len()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        drop(live);
        assert!(!path.exists());
    }
}
