//! Routine Linux process/container/socket context collection via tiered eBPF kprobes.
//!
//! Completely independent from TLS key extraction (`wirefin_tls.bpf.c`). Uses a
//! capability-tiered architecture so older 4.x/5.4 production servers get full eBPF
//! socket/PID attribution while modern 5.8+ BTF hosts unlock RingBuf & CO-RE/BTF enhancements:
//! - **Tier 2 (`RingBufBtf` / `RingBuf`)**: Linux ≥ 5.8 (`wirefin_sock.bpf.o`), shared
//!   lock-free `BPF_MAP_TYPE_RINGBUF` + `bpf_get_current_cgroup_id` + optional BTF/CO-RE ready.
//! - **Tier 1 (`PerfLegacy`)**: Linux ≥ 4.14 (`wirefin_sock_legacy.bpf.o`), zero BTF required,
//!   per-CPU `BPF_MAP_TYPE_PERF_EVENT_ARRAY` + `bpf_probe_read`, with PMU (≥ 4.17) and
//!   tracefs `kprobe_events` (4.14–4.16) attachment fallback.
//! - **Fallback**: `/proc` + `nf_conntrack` on Linux `< 4.14` (e.g. CentOS 7 `3.10`) or
//!   unprivileged environments.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::linux_runtime::{kernel_supports_ebpf_perf, kernel_supports_ebpf_ringbuf};

/// Optional compiled modern `wirefin_sock.bpf.o` (Linux ≥ 5.8 RingBuf + cgroup_id)
/// embedded when built with `WIREFIN_SOCK_BPF_OBJ_PATH=<path>`.
#[cfg(wirefin_embedded_sock_bpf)]
pub const EMBEDDED_SOCK_BPF_OBJ: Option<&[u8]> =
    Some(include_bytes!(env!("WIREFIN_EMBEDDED_SOCK_BPF_OBJ")));
#[cfg(not(wirefin_embedded_sock_bpf))]
pub const EMBEDDED_SOCK_BPF_OBJ: Option<&[u8]> = None;

/// Optional compiled universal legacy `wirefin_sock_legacy.bpf.o` (Linux ≥ 4.14 PerfEventArray,
/// zero BTF required) embedded when built with `WIREFIN_SOCK_LEGACY_BPF_OBJ_PATH=<path>`.
#[cfg(wirefin_embedded_sock_legacy_bpf)]
pub const EMBEDDED_SOCK_LEGACY_BPF_OBJ: Option<&[u8]> =
    Some(include_bytes!(env!("WIREFIN_EMBEDDED_SOCK_LEGACY_BPF_OBJ")));
#[cfg(not(wirefin_embedded_sock_legacy_bpf))]
pub const EMBEDDED_SOCK_LEGACY_BPF_OBJ: Option<&[u8]> = None;

/// Fixed ABI size of `struct sock_ctx_event_t` in `ebpf/wirefin_sock.bpf.c`.
pub const SOCK_CTX_EVENT_SIZE: usize = 72;

const PERF_HEADER_SIZE: usize = 8;
const PERF_RECORD_SAMPLE: u32 = 9;

/// Selected eBPF socket-context execution tier on the current host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfSockTier {
    /// Linux ≥ 5.8 + `/sys/kernel/btf/vmlinux`: RingBuf + cgroup_id + CO-RE/BTF-enhanced ready.
    RingBufBtf,
    /// Linux ≥ 5.8 without BTF: RingBuf + cgroup_id via stable ABI kprobes.
    RingBuf,
    /// Linux 4.14–5.7 (or RingBuf fallback), zero BTF required: PerfEventArray + PMU/tracefs kprobes.
    PerfLegacy,
    /// Unavailable (non-Linux, kernel < 4.14, missing caps, or no embedded BPF object).
    Unavailable,
}

impl EbpfSockTier {
    /// Compact machine-readable backend label reported in `ProbeHello.context_backend`.
    pub fn as_backend_str(self) -> &'static str {
        match self {
            Self::RingBufBtf => "ebpf-ringbuf-btf",
            Self::RingBuf => "ebpf-ringbuf",
            Self::PerfLegacy => "ebpf-perf",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn is_available(self) -> bool {
        !matches!(self, Self::Unavailable)
    }
}

/// Selects the highest supported eBPF socket-context tier from kernel release, BTF availability,
/// and embedded BPF object presence.
pub fn select_ebpf_sock_tier(
    kernel_release: &str,
    btf_available: bool,
    has_modern_obj: bool,
    has_legacy_obj: bool,
) -> EbpfSockTier {
    if kernel_supports_ebpf_ringbuf(kernel_release) && has_modern_obj {
        if btf_available {
            EbpfSockTier::RingBufBtf
        } else {
            EbpfSockTier::RingBuf
        }
    } else if kernel_supports_ebpf_perf(kernel_release) && has_legacy_obj {
        EbpfSockTier::PerfLegacy
    } else {
        EbpfSockTier::Unavailable
    }
}

/// Decoded socket/process/cgroup context event emitted by `wirefin_sock.bpf.c`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockCtxEvent {
    pub pid: u32,
    pub tid: u32,
    pub cgroup_id: u64,
    pub proto: u8,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub comm: String,
}

/// Decodes a single 72-byte `sock_ctx_event_t` record from either BPF RingBuf or PerfEventArray.
pub fn decode_sock_ctx_event(bytes: &[u8]) -> Option<SockCtxEvent> {
    if bytes.len() < SOCK_CTX_EVENT_SIZE {
        return None;
    }
    let pid = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let tid = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let cgroup_id = u64::from_ne_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let proto = bytes[16];
    let family = bytes[17];
    let local_port = u16::from_ne_bytes([bytes[18], bytes[19]]);
    let remote_port = u16::from_ne_bytes([bytes[20], bytes[21]]);

    let (local_ip, remote_ip) = match family {
        4 => (
            IpAddr::V4(Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27])),
            IpAddr::V4(Ipv4Addr::new(bytes[40], bytes[41], bytes[42], bytes[43])),
        ),
        6 => {
            let mut l = [0u8; 16];
            let mut r = [0u8; 16];
            l.copy_from_slice(&bytes[24..40]);
            r.copy_from_slice(&bytes[40..56]);
            (IpAddr::V6(Ipv6Addr::from(l)), IpAddr::V6(Ipv6Addr::from(r)))
        }
        _ => return None,
    };

    let comm_slice = &bytes[56..72];
    let comm_end = comm_slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(comm_slice.len());
    let comm = String::from_utf8_lossy(&comm_slice[..comm_end]).into_owned();

    Some(SockCtxEvent {
        pid,
        tid,
        cgroup_id,
        proto,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        comm,
    })
}

/// Parses Linux sysfs CPU range strings such as `"0-7"` or `"0,2-3,7"` into sorted CPU IDs.
pub fn parse_cpu_list(text: &str) -> Vec<u32> {
    let mut cpus = Vec::new();
    for part in text.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) =
                (start_s.trim().parse::<u32>(), end_s.trim().parse::<u32>())
                && start <= end
                && end.saturating_sub(start) < 4096
            {
                cpus.extend(start..=end);
            }
        } else if let Ok(cpu) = part.parse::<u32>() {
            cpus.push(cpu);
        }
    }
    cpus.sort_unstable();
    cpus.dedup();
    cpus
}

/// Drains `PERF_RECORD_SAMPLE` raw payloads from a circular perf_event data ring `[tail, head)`.
///
/// Pure-Rust cross-platform implementation so wrap-around handling and header validation are
/// unit-tested on all platforms. Returns the updated `data_tail`.
pub fn extract_perf_ring_samples<F: FnMut(&[u8])>(
    ring: &[u8],
    head: u64,
    tail: u64,
    scratch: &mut Vec<u8>,
    mut on_sample: F,
) -> u64 {
    let ring_len = ring.len();
    if ring_len == 0 || !ring_len.is_power_of_two() || head == tail {
        return tail;
    }
    let mask = ring_len - 1;
    let avail = head.wrapping_sub(tail);
    let mut cur = if avail > ring_len as u64 {
        head.wrapping_sub(ring_len as u64)
    } else {
        tail
    };

    while head.wrapping_sub(cur) >= PERF_HEADER_SIZE as u64 {
        let mut hdr = [0u8; PERF_HEADER_SIZE];
        let start = (cur as usize) & mask;
        let first_hdr = (ring_len - start).min(PERF_HEADER_SIZE);
        hdr[..first_hdr].copy_from_slice(&ring[start..start + first_hdr]);
        if first_hdr < PERF_HEADER_SIZE {
            hdr[first_hdr..].copy_from_slice(&ring[..PERF_HEADER_SIZE - first_hdr]);
        }

        let rec_type = u32::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let rec_size = u16::from_ne_bytes([hdr[6], hdr[7]]) as usize;
        if rec_size < PERF_HEADER_SIZE {
            // Corrupt/zero header — advance to head to avoid stalling.
            return head;
        }
        if (rec_size as u64) > head.wrapping_sub(cur) {
            break;
        }

        if rec_type == PERF_RECORD_SAMPLE && rec_size >= PERF_HEADER_SIZE + 4 {
            scratch.clear();
            let first = (ring_len - start).min(rec_size);
            scratch.extend_from_slice(&ring[start..start + first]);
            if first < rec_size {
                scratch.extend_from_slice(&ring[..rec_size - first]);
            }
            let raw_size =
                u32::from_ne_bytes([scratch[8], scratch[9], scratch[10], scratch[11]]) as usize;
            let payload_end = 12usize.saturating_add(raw_size);
            if payload_end <= scratch.len() {
                on_sample(&scratch[12..payload_end]);
            }
        }

        cur = cur.wrapping_add(rec_size as u64);
    }

    cur
}

/// Result of probing whether the current host can attach `wirefin_sock` eBPF kprobes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbpfSockProbeStatus {
    pub available: bool,
    pub tier: EbpfSockTier,
    pub kernel_release: String,
    pub btf_available: bool,
    pub reason: String,
}

/// Checks whether the current host meets prerequisites for tiered eBPF socket context collection.
pub fn check_ebpf_sock_capability() -> EbpfSockProbeStatus {
    #[cfg(not(target_os = "linux"))]
    {
        EbpfSockProbeStatus {
            available: false,
            tier: EbpfSockTier::Unavailable,
            kernel_release: std::env::consts::OS.to_string(),
            btf_available: false,
            reason: "requires Linux".to_string(),
        }
    }

    #[cfg(target_os = "linux")]
    {
        linux_sock::check_capability()
    }
}

/// Background eBPF socket/process context collector backed by tiered `wirefin_sock` BPF objects.
pub struct EbpfSockCollector {
    tier: EbpfSockTier,
    #[cfg(target_os = "linux")]
    rx: std::sync::mpsc::Receiver<SockCtxEvent>,
    #[cfg(target_os = "linux")]
    stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    worker: Option<std::thread::JoinHandle<()>>,
}

impl EbpfSockCollector {
    /// Attempts to load and attach the highest supported `wirefin_sock` eBPF tier and start
    /// the background reader thread.
    ///
    /// Automatically negotiates `RingBufBtf` / `RingBuf` (Linux ≥ 5.8) → `PerfLegacy`
    /// (Linux ≥ 4.14, zero BTF required), returning `Err(reason)` cleanly when unsupported so
    /// callers can immediately fall back to `/proc`.
    pub fn try_start() -> Result<Self, String> {
        #[cfg(not(target_os = "linux"))]
        {
            Err("eBPF socket context requires Linux".to_string())
        }

        #[cfg(target_os = "linux")]
        {
            linux_sock::try_start()
        }
    }

    /// Returns the active eBPF execution tier (`RingBufBtf`, `RingBuf`, or `PerfLegacy`).
    pub fn tier(&self) -> EbpfSockTier {
        self.tier
    }

    /// Drains up to `max` queued [`SockCtxEvent`] records without blocking.
    pub fn drain_events(&self, max: usize) -> Vec<SockCtxEvent> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = max;
            Vec::new()
        }

        #[cfg(target_os = "linux")]
        {
            let mut out = Vec::new();
            while out.len() < max {
                match self.rx.try_recv() {
                    Ok(evt) => out.push(evt),
                    Err(_) => break,
                }
            }
            out
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for EbpfSockCollector {
    fn drop(&mut self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_sock {
    use super::*;
    use crate::elf_inspect::{parse_bpf_elf64, patch_bpf_map_relocations};
    use crate::linux_runtime::{
        kernel_supports_ebpf_perf, kernel_supports_ebpf_ringbuf, parse_linux_version_code,
    };
    use std::ffi::{CStr, CString};
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::os::raw::{c_char, c_int, c_long, c_ulong, c_void};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    const SYS_BPF: c_long = {
        #[cfg(target_arch = "x86_64")]
        {
            321
        }
        #[cfg(target_arch = "aarch64")]
        {
            280
        }
    };
    const SYS_PERF_EVENT_OPEN: c_long = {
        #[cfg(target_arch = "x86_64")]
        {
            298
        }
        #[cfg(target_arch = "aarch64")]
        {
            241
        }
    };

    const BPF_MAP_CREATE: u32 = 0;
    const BPF_MAP_UPDATE_ELEM: u32 = 2;
    const BPF_PROG_LOAD: u32 = 5;

    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_MAP_TYPE_PERF_EVENT_ARRAY: u32 = 4;
    const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
    const BPF_MAP_TYPE_RINGBUF: u32 = 27;
    const BPF_PROG_TYPE_KPROBE: u32 = 2;
    const BPF_ANY: u64 = 0;

    const PERF_TYPE_SOFTWARE: u32 = 1;
    const PERF_TYPE_TRACEPOINT: u32 = 2;
    const PERF_COUNT_SW_BPF_OUTPUT: u64 = 10;
    const PERF_SAMPLE_RAW: u64 = 1 << 10;
    const PERF_FLAG_FD_CLOEXEC: c_ulong = 1 << 3;

    const PERF_EVENT_IOC_ENABLE: c_ulong = 0x2400;
    const PERF_EVENT_IOC_SET_BPF: c_ulong = 0x4004_2408;

    const PROT_READ: c_int = 1;
    const PROT_WRITE: c_int = 2;
    const MAP_SHARED: c_int = 1;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
    const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
    const BPF_RINGBUF_HDR_SZ: usize = 8;

    const PERF_RING_PAGES: usize = 4;
    const PERF_MMAP_DATA_HEAD_OFFSET: usize = 1024;
    const PERF_MMAP_DATA_TAIL_OFFSET: usize = 1032;

    const E2BIG: i32 = 7;
    const EINVAL: i32 = 22;

    const EVENT_CHANNEL_CAP: usize = 2048;

    unsafe extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        fn close(fd: c_int) -> c_int;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn mmap(
            addr: *mut c_void,
            length: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, length: usize) -> c_int;
        fn uname(buf: *mut UtsName) -> c_int;
        fn getpagesize() -> c_int;
    }

    #[repr(C)]
    struct UtsName {
        sysname: [c_char; 65],
        nodename: [c_char; 65],
        release: [c_char; 65],
        version: [c_char; 65],
        machine: [c_char; 65],
        domainname: [c_char; 65],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfMapCreateAttr {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
        inner_map_fd: u32,
        numa_node: u32,
        map_name: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfMapUpdateAttr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfProgLoadAttr {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PerfEventAttr {
        attr_type: u32,
        size: u32,
        config: u64,
        sample_period: u64,
        sample_type: u64,
        read_format: u64,
        flags: u64,
        wakeup_events: u32,
        bp_type: u32,
        kprobe_func: u64,
        probe_offset: u64,
        branch_sample_type: u64,
        sample_regs_user: u64,
        sample_stack_user: u32,
        clockid: i32,
        sample_regs_intr: u64,
        aux_watermark: u32,
        sample_max_stack: u16,
        reserved2: u16,
    }

    struct OwnedFd(c_int);

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    close(self.0);
                }
            }
        }
    }

    enum KprobeAttachment {
        Pmu(#[allow(dead_code)] OwnedFd),
        Tracefs {
            perf_fd: Option<OwnedFd>,
            kprobe_events_path: PathBuf,
            event_name: String,
        },
    }

    impl Drop for KprobeAttachment {
        fn drop(&mut self) {
            if let Self::Tracefs {
                perf_fd,
                kprobe_events_path,
                event_name,
            } = self
            {
                // Close perf FD first so tracefs does not reject removal with EBUSY.
                let _ = perf_fd.take();
                if let Ok(mut f) = OpenOptions::new().append(true).open(&*kprobe_events_path) {
                    let _ = writeln!(f, "-:kprobes/{event_name}");
                }
            }
        }
    }

    struct SockRingBuf {
        _map_fd: OwnedFd,
        consumer_ptr: *mut c_void,
        producer_ptr: *mut c_void,
        page_size: usize,
        data_size: usize,
        mask: u64,
    }

    unsafe impl Send for SockRingBuf {}

    impl Drop for SockRingBuf {
        fn drop(&mut self) {
            unsafe {
                munmap(self.producer_ptr, self.page_size + self.data_size * 2);
                munmap(self.consumer_ptr, self.page_size);
            }
        }
    }

    impl SockRingBuf {
        fn new(map_fd: c_int, data_size: usize) -> Result<Self, String> {
            let map_fd = OwnedFd(map_fd);
            unsafe {
                let page_size = getpagesize().max(4096) as usize;
                let consumer_ptr = mmap(
                    std::ptr::null_mut(),
                    page_size,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    map_fd.0,
                    0,
                );
                if consumer_ptr == MAP_FAILED {
                    return Err(format!(
                        "mmap sock ringbuf consumer page failed: {}",
                        io::Error::last_os_error()
                    ));
                }
                let producer_ptr = mmap(
                    std::ptr::null_mut(),
                    page_size + data_size * 2,
                    PROT_READ,
                    MAP_SHARED,
                    map_fd.0,
                    page_size as i64,
                );
                if producer_ptr == MAP_FAILED {
                    munmap(consumer_ptr, page_size);
                    return Err(format!(
                        "mmap sock ringbuf producer pages failed: {}",
                        io::Error::last_os_error()
                    ));
                }
                Ok(Self {
                    _map_fd: map_fd,
                    consumer_ptr,
                    producer_ptr,
                    page_size,
                    data_size,
                    mask: (data_size - 1) as u64,
                })
            }
        }

        fn drain<F: FnMut(&[u8])>(&self, mut on_record: F) {
            unsafe {
                let cons_pos_atomic = &*(self.consumer_ptr as *const AtomicU64);
                let prod_pos_atomic = &*(self.producer_ptr as *const AtomicU64);
                let data_base = (self.producer_ptr as *const u8).add(self.page_size);

                let mut cons_pos = cons_pos_atomic.load(Ordering::Relaxed);
                let prod_pos = prod_pos_atomic.load(Ordering::Acquire);

                while cons_pos < prod_pos {
                    let off = (cons_pos & self.mask) as usize;
                    let hdr_atomic = &*(data_base.add(off) as *const AtomicU32);
                    let len = hdr_atomic.load(Ordering::Acquire);
                    if (len & BPF_RINGBUF_BUSY_BIT) != 0 {
                        break;
                    }
                    let rec_len =
                        (len & !(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT)) as usize;
                    let step = ((rec_len + BPF_RINGBUF_HDR_SZ + 7) & !7) as u64;
                    if (len & BPF_RINGBUF_DISCARD_BIT) == 0 && rec_len >= SOCK_CTX_EVENT_SIZE {
                        let payload = std::slice::from_raw_parts(
                            data_base.add(off + BPF_RINGBUF_HDR_SZ),
                            rec_len,
                        );
                        on_record(payload);
                    }
                    cons_pos = cons_pos.wrapping_add(step);
                }
                cons_pos_atomic.store(cons_pos, Ordering::Release);
            }
        }
    }

    struct CpuPerfRing {
        _perf_fd: OwnedFd,
        base: *mut c_void,
        mmap_len: usize,
        page_size: usize,
        ring_size: usize,
    }

    unsafe impl Send for CpuPerfRing {}

    impl Drop for CpuPerfRing {
        fn drop(&mut self) {
            unsafe {
                munmap(self.base, self.mmap_len);
            }
        }
    }

    struct SockPerfBuf {
        _map_fd: OwnedFd,
        rings: Vec<CpuPerfRing>,
        scratch: Vec<u8>,
    }

    impl SockPerfBuf {
        fn new() -> Result<Self, String> {
            let possible_cpus = read_cpu_list("/sys/devices/system/cpu/possible");
            let online_cpus = read_cpu_list("/sys/devices/system/cpu/online");
            let max_entries = possible_cpus
                .iter()
                .chain(online_cpus.iter())
                .copied()
                .max()
                .map_or(1, |m| m.saturating_add(1))
                .max(1);
            let target_cpus = if online_cpus.is_empty() {
                (0..max_entries).collect::<Vec<u32>>()
            } else {
                online_cpus
            };

            let map_fd = OwnedFd(bpf_map_create(
                BPF_MAP_TYPE_PERF_EVENT_ARRAY,
                4,
                4,
                max_entries,
                "sock_events",
            )?);

            let page_size = unsafe { getpagesize().max(4096) as usize };
            let ring_size = PERF_RING_PAGES * page_size;
            let mmap_len = page_size + ring_size;
            let mut rings = Vec::with_capacity(target_cpus.len());

            for cpu in target_cpus {
                let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
                attr.attr_type = PERF_TYPE_SOFTWARE;
                attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
                attr.config = PERF_COUNT_SW_BPF_OUTPUT;
                attr.sample_period = 1;
                attr.sample_type = PERF_SAMPLE_RAW;
                attr.wakeup_events = 1;

                let perf_fd_raw = unsafe {
                    syscall(
                        SYS_PERF_EVENT_OPEN,
                        &attr as *const _ as c_long,
                        -1 as c_long,
                        cpu as c_long,
                        -1 as c_long,
                        PERF_FLAG_FD_CLOEXEC as c_long,
                    )
                };
                if perf_fd_raw < 0 {
                    return Err(format!(
                        "perf_event_open(BPF_OUTPUT, cpu={cpu}) failed: {}",
                        io::Error::last_os_error()
                    ));
                }
                let perf_fd = OwnedFd(perf_fd_raw as c_int);
                let base = unsafe {
                    mmap(
                        std::ptr::null_mut(),
                        mmap_len,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED,
                        perf_fd.0,
                        0,
                    )
                };
                if base == MAP_FAILED {
                    return Err(format!(
                        "mmap perf buffer (cpu={cpu}) failed: {}",
                        io::Error::last_os_error()
                    ));
                }

                let cpu_key = cpu.to_ne_bytes();
                let fd_val = (perf_fd.0 as u32).to_ne_bytes();
                if let Err(err) = bpf_map_update_elem(map_fd.0, &cpu_key, &fd_val, BPF_ANY) {
                    unsafe {
                        munmap(base, mmap_len);
                    }
                    return Err(err);
                }

                if unsafe { ioctl(perf_fd.0, PERF_EVENT_IOC_ENABLE, 0) } < 0 {
                    let err = io::Error::last_os_error();
                    unsafe {
                        munmap(base, mmap_len);
                    }
                    return Err(format!("PERF_EVENT_IOC_ENABLE(cpu={cpu}) failed: {err}"));
                }

                rings.push(CpuPerfRing {
                    _perf_fd: perf_fd,
                    base,
                    mmap_len,
                    page_size,
                    ring_size,
                });
            }

            Ok(Self {
                _map_fd: map_fd,
                rings,
                scratch: Vec::with_capacity(128),
            })
        }

        fn map_fd(&self) -> c_int {
            self._map_fd.0
        }

        fn drain<F: FnMut(&[u8])>(&mut self, mut on_record: F) {
            for ring in &self.rings {
                unsafe {
                    let head_atomic = &*((ring.base as *const u8).add(PERF_MMAP_DATA_HEAD_OFFSET)
                        as *const AtomicU64);
                    let tail_atomic = &*((ring.base as *const u8).add(PERF_MMAP_DATA_TAIL_OFFSET)
                        as *const AtomicU64);
                    let head = head_atomic.load(Ordering::Acquire);
                    let tail = tail_atomic.load(Ordering::Relaxed);
                    if head == tail {
                        continue;
                    }
                    let data = std::slice::from_raw_parts(
                        (ring.base as *const u8).add(ring.page_size),
                        ring.ring_size,
                    );
                    let new_tail = extract_perf_ring_samples(
                        data,
                        head,
                        tail,
                        &mut self.scratch,
                        &mut on_record,
                    );
                    tail_atomic.store(new_tail, Ordering::Release);
                }
            }
        }
    }

    enum SockEventBuffer {
        Ring(SockRingBuf),
        Perf(SockPerfBuf),
    }

    impl SockEventBuffer {
        fn drain<F: FnMut(&[u8])>(&mut self, on_record: F) {
            match self {
                Self::Ring(rb) => rb.drain(on_record),
                Self::Perf(pb) => pb.drain(on_record),
            }
        }
    }

    fn read_cpu_list(path: &str) -> Vec<u32> {
        if let Ok(text) = fs::read_to_string(path) {
            let parsed = parse_cpu_list(&text);
            if !parsed.is_empty() {
                return parsed;
            }
        }
        let n = thread::available_parallelism()
            .map(|p| p.get() as u32)
            .unwrap_or(1);
        (0..n).collect()
    }

    fn read_kernel_release() -> Option<String> {
        unsafe {
            let mut uts: UtsName = std::mem::zeroed();
            if uname(&mut uts) != 0 {
                return None;
            }
            Some(
                CStr::from_ptr(uts.release.as_ptr())
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }

    fn read_linux_version_code(rel: &str) -> u32 {
        let sig = fs::read_to_string("/proc/version_signature").ok();
        let ver = fs::read_to_string("/proc/version").ok();
        parse_linux_version_code(rel, sig.as_deref(), ver.as_deref())
    }

    fn has_effective_bpf_caps() -> bool {
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return false;
        };
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("CapEff:")
                && let Ok(mask) = u64::from_str_radix(hex.trim(), 16)
            {
                const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;
                const CAP_BPF_BIT: u64 = 1 << 39;
                return (mask & (CAP_BPF_BIT | CAP_SYS_ADMIN_BIT)) != 0;
            }
        }
        false
    }

    pub fn check_capability() -> EbpfSockProbeStatus {
        let rel = read_kernel_release().unwrap_or_else(|| "unknown".to_string());
        let btf_available = Path::new("/sys/kernel/btf/vmlinux").exists();
        let has_modern = EMBEDDED_SOCK_BPF_OBJ.is_some();
        let has_legacy = EMBEDDED_SOCK_LEGACY_BPF_OBJ.is_some();

        if !kernel_supports_ebpf_perf(&rel) {
            return EbpfSockProbeStatus {
                available: false,
                tier: EbpfSockTier::Unavailable,
                kernel_release: rel.clone(),
                btf_available,
                reason: format!("kernel {rel} < 4.14"),
            };
        }

        let tier = select_ebpf_sock_tier(&rel, btf_available, has_modern, has_legacy);
        if !tier.is_available() {
            return EbpfSockProbeStatus {
                available: false,
                tier,
                kernel_release: rel,
                btf_available,
                reason: "no compatible embedded wirefin_sock BPF object".to_string(),
            };
        }

        if !has_effective_bpf_caps() {
            return EbpfSockProbeStatus {
                available: false,
                tier: EbpfSockTier::Unavailable,
                kernel_release: rel,
                btf_available,
                reason: "missing CAP_BPF or CAP_SYS_ADMIN".to_string(),
            };
        }

        let reason = match tier {
            EbpfSockTier::RingBufBtf => "ready (ringbuf + btf/co-re)",
            EbpfSockTier::RingBuf => "ready (ringbuf)",
            EbpfSockTier::PerfLegacy => "ready (perf legacy >= 4.14, no BTF required)",
            EbpfSockTier::Unavailable => "unavailable",
        };
        EbpfSockProbeStatus {
            available: true,
            tier,
            kernel_release: rel,
            btf_available,
            reason: reason.to_string(),
        }
    }

    fn bpf_map_create(
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        name: &str,
    ) -> Result<c_int, String> {
        let mut attr = BpfMapCreateAttr {
            map_type,
            key_size,
            value_size,
            max_entries,
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name: [0u8; 16],
        };
        let nb = name.as_bytes();
        let copy_len = nb.len().min(15);
        attr.map_name[..copy_len].copy_from_slice(&nb[..copy_len]);
        let fd = unsafe {
            syscall(
                SYS_BPF,
                BPF_MAP_CREATE as c_long,
                &attr as *const _ as c_long,
                std::mem::size_of::<BpfMapCreateAttr>() as c_long,
            )
        };
        if fd >= 0 {
            return Ok(fd as c_int);
        }
        let err = io::Error::last_os_error();
        // Linux 4.14 predates `map_name` (added in 4.15) and rejects non-zero trailing fields
        // with E2BIG/EINVAL. Retry once with zeroed `map_name`.
        if matches!(err.raw_os_error(), Some(E2BIG) | Some(EINVAL)) {
            attr.map_name = [0u8; 16];
            let retry_fd = unsafe {
                syscall(
                    SYS_BPF,
                    BPF_MAP_CREATE as c_long,
                    &attr as *const _ as c_long,
                    std::mem::size_of::<BpfMapCreateAttr>() as c_long,
                )
            };
            if retry_fd >= 0 {
                return Ok(retry_fd as c_int);
            }
            return Err(format!(
                "BPF_MAP_CREATE({name}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        Err(format!("BPF_MAP_CREATE({name}) failed: {err}"))
    }

    fn bpf_map_update_elem(
        map_fd: c_int,
        key: &[u8],
        value: &[u8],
        flags: u64,
    ) -> Result<(), String> {
        let attr = BpfMapUpdateAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: key.as_ptr() as u64,
            value: value.as_ptr() as u64,
            flags,
        };
        let rc = unsafe {
            syscall(
                SYS_BPF,
                BPF_MAP_UPDATE_ELEM as c_long,
                &attr as *const _ as c_long,
                std::mem::size_of::<BpfMapUpdateAttr>() as c_long,
            )
        };
        if rc < 0 {
            return Err(format!(
                "BPF_MAP_UPDATE_ELEM failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn bpf_prog_load(name: &str, insns: &[u8], kern_version: u32) -> Result<OwnedFd, String> {
        let license = CString::new("Dual BSD/GPL").expect("static license");
        let mut log_buf = vec![0u8; 16 * 1024];
        let mut attr = BpfProgLoadAttr {
            prog_type: BPF_PROG_TYPE_KPROBE,
            insn_cnt: (insns.len() / 8) as u32,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 1,
            log_size: log_buf.len() as u32,
            log_buf: log_buf.as_mut_ptr() as u64,
            kern_version,
            prog_flags: 0,
            prog_name: [0u8; 16],
            prog_ifindex: 0,
            expected_attach_type: 0,
        };
        for (dst, &b) in attr.prog_name[..15].iter_mut().zip(name.as_bytes().iter()) {
            *dst = if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
                b
            } else {
                b'_'
            };
        }
        let mut fd = unsafe {
            syscall(
                SYS_BPF,
                BPF_PROG_LOAD as c_long,
                &attr as *const _ as c_long,
                std::mem::size_of::<BpfProgLoadAttr>() as c_long,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            // Linux 4.14 predates `prog_name` (added in 4.15); retry once with zeroed `prog_name`.
            if matches!(err.raw_os_error(), Some(E2BIG) | Some(EINVAL)) {
                attr.prog_name = [0u8; 16];
                log_buf.fill(0);
                fd = unsafe {
                    syscall(
                        SYS_BPF,
                        BPF_PROG_LOAD as c_long,
                        &attr as *const _ as c_long,
                        std::mem::size_of::<BpfProgLoadAttr>() as c_long,
                    )
                };
            }
        }
        if fd < 0 {
            let err = io::Error::last_os_error();
            let log_end = log_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(log_buf.len());
            let verifier = String::from_utf8_lossy(&log_buf[..log_end]);
            return Err(format!("BPF_PROG_LOAD({name}) failed: {err}\n{verifier}"));
        }
        Ok(OwnedFd(fd as c_int))
    }

    fn read_kprobe_pmu_type() -> Option<u32> {
        let text = fs::read_to_string("/sys/bus/event_source/devices/kprobe/type").ok()?;
        text.trim().parse::<u32>().ok()
    }

    fn find_tracefs_root() -> Option<PathBuf> {
        for candidate in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
            let p = Path::new(candidate);
            if p.join("kprobe_events").exists() {
                return Some(p.to_path_buf());
            }
        }
        None
    }

    fn attach_kprobe_pmu(
        kprobe_type: u32,
        prog_fd: c_int,
        func_name: &str,
    ) -> Result<KprobeAttachment, String> {
        let func_c = CString::new(func_name)
            .map_err(|_| format!("Invalid kprobe symbol name: {func_name}"))?;
        let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
        attr.attr_type = kprobe_type;
        attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
        attr.kprobe_func = func_c.as_ptr() as u64;
        attr.probe_offset = 0;

        let perf_fd = unsafe {
            syscall(
                SYS_PERF_EVENT_OPEN,
                &attr as *const _ as c_long,
                -1 as c_long,
                0 as c_long,
                -1 as c_long,
                PERF_FLAG_FD_CLOEXEC as c_long,
            )
        };
        if perf_fd < 0 {
            return Err(format!(
                "perf_event_open kprobe({func_name}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let owned = OwnedFd(perf_fd as c_int);
        unsafe {
            if ioctl(owned.0, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 {
                return Err(format!(
                    "PERF_EVENT_IOC_SET_BPF({func_name}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if ioctl(owned.0, PERF_EVENT_IOC_ENABLE, 0) < 0 {
                return Err(format!(
                    "PERF_EVENT_IOC_ENABLE({func_name}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        Ok(KprobeAttachment::Pmu(owned))
    }

    fn attach_kprobe_tracefs(
        tracefs: &Path,
        prog_fd: c_int,
        func_name: &str,
        hook_idx: usize,
    ) -> Result<KprobeAttachment, String> {
        let pid = std::process::id();
        let event_name = format!("wf_sock_{pid}_{hook_idx}_{func_name}");
        let kprobe_events_path = tracefs.join("kprobe_events");
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&kprobe_events_path)
                .map_err(|e| format!("open {} failed: {e}", kprobe_events_path.display()))?;
            writeln!(f, "p:kprobes/{event_name} {func_name}")
                .map_err(|e| format!("register tracefs kprobe({func_name}) failed: {e}"))?;
        }

        // Guard ensures the tracefs entry is unregistered if subsequent steps fail.
        let mut guard = KprobeAttachment::Tracefs {
            perf_fd: None,
            kprobe_events_path: kprobe_events_path.clone(),
            event_name: event_name.clone(),
        };

        let id_path = tracefs
            .join("events")
            .join("kprobes")
            .join(&event_name)
            .join("id");
        let id_text = fs::read_to_string(&id_path)
            .map_err(|e| format!("read {} failed: {e}", id_path.display()))?;
        let event_id: u64 = id_text
            .trim()
            .parse()
            .map_err(|e| format!("parse tracefs kprobe id({func_name}) failed: {e}"))?;

        let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
        attr.attr_type = PERF_TYPE_TRACEPOINT;
        attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
        attr.config = event_id;
        attr.wakeup_events = 1;

        let perf_fd_raw = unsafe {
            syscall(
                SYS_PERF_EVENT_OPEN,
                &attr as *const _ as c_long,
                -1 as c_long,
                0 as c_long,
                -1 as c_long,
                PERF_FLAG_FD_CLOEXEC as c_long,
            )
        };
        if perf_fd_raw < 0 {
            return Err(format!(
                "perf_event_open tracefs kprobe({func_name}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let owned = OwnedFd(perf_fd_raw as c_int);
        unsafe {
            if ioctl(owned.0, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 {
                return Err(format!(
                    "PERF_EVENT_IOC_SET_BPF(tracefs {func_name}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if ioctl(owned.0, PERF_EVENT_IOC_ENABLE, 0) < 0 {
                return Err(format!(
                    "PERF_EVENT_IOC_ENABLE(tracefs {func_name}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        if let KprobeAttachment::Tracefs {
            ref mut perf_fd, ..
        } = guard
        {
            *perf_fd = Some(owned);
        }
        Ok(guard)
    }

    fn attach_kprobe(
        kprobe_pmu: Option<u32>,
        tracefs: Option<&Path>,
        prog_fd: c_int,
        func_name: &str,
        hook_idx: usize,
    ) -> Result<KprobeAttachment, String> {
        if let Some(pmu_type) = kprobe_pmu
            && let Ok(att) = attach_kprobe_pmu(pmu_type, prog_fd, func_name)
        {
            return Ok(att);
        }
        if let Some(tf) = tracefs {
            return attach_kprobe_tracefs(tf, prog_fd, func_name, hook_idx);
        }
        Err(format!(
            "cannot attach kprobe({func_name}): neither kprobe PMU nor tracefs kprobe_events is available"
        ))
    }

    fn create_throttle_map() -> Result<OwnedFd, String> {
        if let Ok(fd) = bpf_map_create(BPF_MAP_TYPE_LRU_HASH, 16, 8, 8192, "sock_throttle") {
            return Ok(OwnedFd(fd));
        }
        // Fallback to plain HASH map if an older kernel build disables LRU_HASH.
        let fd = bpf_map_create(BPF_MAP_TYPE_HASH, 16, 8, 8192, "sock_throttle")?;
        Ok(OwnedFd(fd))
    }

    fn start_with_tier(
        tier: EbpfSockTier,
        obj_bytes: &[u8],
        kern_version: u32,
        kprobe_pmu: Option<u32>,
        tracefs: Option<&Path>,
    ) -> Result<EbpfSockCollector, String> {
        let obj_elf = parse_bpf_elf64(obj_bytes)?;
        let throttle_fd = create_throttle_map()?;

        let (mut event_buf, events_map_fd) = match tier {
            EbpfSockTier::RingBufBtf | EbpfSockTier::RingBuf => {
                let ringbuf_size = 256 * 1024usize;
                let ringbuf_fd = bpf_map_create(
                    BPF_MAP_TYPE_RINGBUF,
                    0,
                    0,
                    ringbuf_size as u32,
                    "sock_events",
                )?;
                let rb = SockRingBuf::new(ringbuf_fd, ringbuf_size)?;
                let fd = rb._map_fd.0;
                (SockEventBuffer::Ring(rb), fd)
            }
            EbpfSockTier::PerfLegacy => {
                let pb = SockPerfBuf::new()?;
                let fd = pb.map_fd();
                (SockEventBuffer::Perf(pb), fd)
            }
            EbpfSockTier::Unavailable => return Err("eBPF tier unavailable".to_string()),
        };

        let hooks = [
            ("kprobe/tcp_sendmsg", "tcp_sendmsg"),
            ("kprobe/tcp_cleanup_rbuf", "tcp_cleanup_rbuf"),
            ("kprobe/udp_sendmsg", "udp_sendmsg"),
        ];

        let mut progs = Vec::with_capacity(hooks.len());
        let mut links = Vec::with_capacity(hooks.len());
        let map_fds = [
            ("sock_events", events_map_fd),
            ("sock_throttle", throttle_fd.0),
        ];

        for (idx, (sec_name, kfunc)) in hooks.into_iter().enumerate() {
            let patched = patch_bpf_map_relocations(&obj_elf, sec_name, &map_fds)?;
            let prog = bpf_prog_load(sec_name, &patched, kern_version)?;
            let link = attach_kprobe(kprobe_pmu, tracefs, prog.0, kfunc, idx)?;
            progs.push(prog);
            links.push(link);
        }

        let (tx, rx) = mpsc::sync_channel::<SockCtxEvent>(EVENT_CHANNEL_CAP);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop_flag);

        let worker = thread::spawn(move || {
            let _keep_throttle = throttle_fd;
            let _keep_progs = progs;
            let _keep_links = links;
            while !stop_worker.load(Ordering::Relaxed) {
                event_buf.drain(|payload| {
                    if let Some(evt) = decode_sock_ctx_event(payload) {
                        let _ = tx.try_send(evt);
                    }
                });
                thread::sleep(Duration::from_millis(50));
            }
        });

        Ok(EbpfSockCollector {
            tier,
            rx,
            stop_flag,
            worker: Some(worker),
        })
    }

    pub fn try_start() -> Result<EbpfSockCollector, String> {
        let status = check_capability();
        if !status.available {
            return Err(status.reason);
        }

        let kern_version = read_linux_version_code(&status.kernel_release);
        let kprobe_pmu = read_kprobe_pmu_type();
        let tracefs = find_tracefs_root();
        if kprobe_pmu.is_none() && tracefs.is_none() {
            return Err(
                "neither /sys/bus/event_source/devices/kprobe/type nor tracefs kprobe_events exists"
                    .to_string(),
            );
        }

        let mut last_err = String::new();
        // Tier 2 (Modern >= 5.8 RingBuf, BTF/CO-RE ready) first when supported.
        if kernel_supports_ebpf_ringbuf(&status.kernel_release)
            && let Some(modern_obj) = EMBEDDED_SOCK_BPF_OBJ
        {
            let modern_tier = if status.btf_available {
                EbpfSockTier::RingBufBtf
            } else {
                EbpfSockTier::RingBuf
            };
            match start_with_tier(
                modern_tier,
                modern_obj,
                kern_version,
                kprobe_pmu,
                tracefs.as_deref(),
            ) {
                Ok(collector) => return Ok(collector),
                Err(err) => last_err = err,
            }
        }

        // Tier 1 (Universal >= 4.14 PerfEventArray, zero BTF required) for 4.x / 5.4 or RingBuf fallback.
        if kernel_supports_ebpf_perf(&status.kernel_release)
            && let Some(legacy_obj) = EMBEDDED_SOCK_LEGACY_BPF_OBJ
        {
            return start_with_tier(
                EbpfSockTier::PerfLegacy,
                legacy_obj,
                kern_version,
                kprobe_pmu,
                tracefs.as_deref(),
            )
            .map_err(|legacy_err| {
                if last_err.is_empty() {
                    legacy_err
                } else {
                    format!("modern tier failed ({last_err}); legacy tier failed ({legacy_err})")
                }
            });
        }

        Err(if last_err.is_empty() {
            "no compatible embedded wirefin_sock BPF object".to_string()
        } else {
            last_err
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_test_event(
        pid: u32,
        tid: u32,
        cgroup_id: u64,
        proto: u8,
        family: u8,
        local_port: u16,
        remote_port: u16,
        local_ip: [u8; 16],
        remote_ip: [u8; 16],
        comm: &[u8],
    ) -> [u8; SOCK_CTX_EVENT_SIZE] {
        let mut buf = [0u8; SOCK_CTX_EVENT_SIZE];
        buf[0..4].copy_from_slice(&pid.to_ne_bytes());
        buf[4..8].copy_from_slice(&tid.to_ne_bytes());
        buf[8..16].copy_from_slice(&cgroup_id.to_ne_bytes());
        buf[16] = proto;
        buf[17] = family;
        buf[18..20].copy_from_slice(&local_port.to_ne_bytes());
        buf[20..22].copy_from_slice(&remote_port.to_ne_bytes());
        buf[24..40].copy_from_slice(&local_ip);
        buf[40..56].copy_from_slice(&remote_ip);
        let n = comm.len().min(16);
        buf[56..56 + n].copy_from_slice(&comm[..n]);
        buf
    }

    fn build_perf_sample_record(payload: &[u8]) -> Vec<u8> {
        let raw_size = payload.len() as u32;
        let unpadded = PERF_HEADER_SIZE + 4 + payload.len();
        let rec_size = (unpadded + 7) & !7;
        let mut rec = vec![0u8; rec_size];
        rec[0..4].copy_from_slice(&PERF_RECORD_SAMPLE.to_ne_bytes());
        rec[4..6].copy_from_slice(&0u16.to_ne_bytes());
        rec[6..8].copy_from_slice(&(rec_size as u16).to_ne_bytes());
        rec[8..12].copy_from_slice(&raw_size.to_ne_bytes());
        rec[12..12 + payload.len()].copy_from_slice(payload);
        rec
    }

    #[test]
    fn decode_sock_ctx_event_ipv4() {
        let mut local = [0u8; 16];
        let mut remote = [0u8; 16];
        local[0..4].copy_from_slice(&[172, 27, 0, 27]);
        remote[0..4].copy_from_slice(&[192, 40, 0, 215]);
        let raw = encode_test_event(
            4242,
            4243,
            999_001,
            6,
            4,
            51234,
            6379,
            local,
            remote,
            b"java\0garbage",
        );
        let evt = decode_sock_ctx_event(&raw).expect("valid ipv4 event");
        assert_eq!(evt.pid, 4242);
        assert_eq!(evt.tid, 4243);
        assert_eq!(evt.cgroup_id, 999_001);
        assert_eq!(evt.proto, 6);
        assert_eq!(evt.local_ip, IpAddr::V4(Ipv4Addr::new(172, 27, 0, 27)));
        assert_eq!(evt.local_port, 51234);
        assert_eq!(evt.remote_ip, IpAddr::V4(Ipv4Addr::new(192, 40, 0, 215)));
        assert_eq!(evt.remote_port, 6379);
        assert_eq!(evt.comm, "java");
    }

    #[test]
    fn decode_sock_ctx_event_ipv6() {
        let local = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let remote = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let raw = encode_test_event(
            100,
            101,
            777,
            17,
            6,
            40000,
            53,
            local,
            remote,
            b"coredns-server12",
        );
        let evt = decode_sock_ctx_event(&raw).expect("valid ipv6 event");
        assert_eq!(evt.proto, 17);
        assert_eq!(evt.local_ip, IpAddr::V6(Ipv6Addr::from(local)));
        assert_eq!(evt.remote_ip, IpAddr::V6(Ipv6Addr::from(remote)));
        assert_eq!(evt.comm, "coredns-server12");
    }

    #[test]
    fn decode_sock_ctx_event_rejects_truncated_and_invalid_family() {
        assert!(decode_sock_ctx_event(&[0u8; SOCK_CTX_EVENT_SIZE - 1]).is_none());
        let bad = encode_test_event(1, 2, 3, 6, 99, 80, 443, [0; 16], [0; 16], b"x");
        assert!(decode_sock_ctx_event(&bad).is_none());
    }

    #[test]
    fn select_ebpf_sock_tier_respects_kernel_btf_and_fallbacks() {
        // Modern 5.8+ with BTF -> RingBuf + CO-RE/BTF enhanced tier.
        assert_eq!(
            select_ebpf_sock_tier("5.15.0-105-generic", true, true, true),
            EbpfSockTier::RingBufBtf
        );
        // Modern 5.8+ without BTF -> RingBuf tier still works!
        assert_eq!(
            select_ebpf_sock_tier("5.10.0-28-amd64", false, true, true),
            EbpfSockTier::RingBuf
        );
        // 5.4 / 4.19 / 4.18 / 4.14 without BTF -> Universal PerfLegacy tier!
        assert_eq!(
            select_ebpf_sock_tier("5.4.0-174-generic", false, true, true),
            EbpfSockTier::PerfLegacy
        );
        assert_eq!(
            select_ebpf_sock_tier("4.18.0-477.el8.x86_64", false, true, true),
            EbpfSockTier::PerfLegacy
        );
        assert_eq!(
            select_ebpf_sock_tier("4.14.326-245.539.amzn2.x86_64", false, true, true),
            EbpfSockTier::PerfLegacy
        );
        // Modern kernel with only legacy object embedded -> gracefully uses PerfLegacy.
        assert_eq!(
            select_ebpf_sock_tier("6.1.0", true, false, true),
            EbpfSockTier::PerfLegacy
        );
        // CentOS 7 3.10 -> Unavailable (falls back to /proc).
        assert_eq!(
            select_ebpf_sock_tier("3.10.0-1160.el7.x86_64", false, true, true),
            EbpfSockTier::Unavailable
        );
    }

    #[test]
    fn parse_cpu_list_handles_ranges_and_singles() {
        assert_eq!(parse_cpu_list("0-3\n"), vec![0, 1, 2, 3]);
        assert_eq!(parse_cpu_list("0,2-4,7"), vec![0, 2, 3, 4, 7]);
        assert_eq!(parse_cpu_list("0"), vec![0]);
        assert!(parse_cpu_list("").is_empty());
    }

    #[test]
    fn extract_perf_ring_samples_handles_wraparound_and_lost_records() {
        let mut ring = vec![0u8; 256]; // power of 2
        let mut local = [0u8; 16];
        let mut remote = [0u8; 16];
        local[0..4].copy_from_slice(&[172, 28, 0, 4]);
        remote[0..4].copy_from_slice(&[192, 40, 0, 232]);
        let ev1 = encode_test_event(1001, 1002, 0, 6, 4, 54000, 8848, local, remote, b"java");
        let ev2 = encode_test_event(2001, 2002, 0, 6, 4, 54001, 9200, local, remote, b"go-svc");
        let rec1 = build_perf_sample_record(&ev1); // 88 bytes
        let rec2 = build_perf_sample_record(&ev2); // 88 bytes

        // Place a PERF_RECORD_LOST (type=2, size=24) followed by rec1 and rec2 wrapping past 256!
        let mut lost = vec![0u8; 24];
        lost[0..4].copy_from_slice(&2u32.to_ne_bytes());
        lost[6..8].copy_from_slice(&24u16.to_ne_bytes());

        let tail = 200u64;
        let mut write_pos = tail as usize;
        for chunk in [&lost[..], &rec1[..], &rec2[..]] {
            for &b in chunk {
                ring[write_pos & 255] = b;
                write_pos += 1;
            }
        }
        let head = write_pos as u64;

        let mut scratch = Vec::new();
        let mut decoded = Vec::new();
        let new_tail = extract_perf_ring_samples(&ring, head, tail, &mut scratch, |raw| {
            if let Some(evt) = decode_sock_ctx_event(raw) {
                decoded.push(evt);
            }
        });
        assert_eq!(new_tail, head);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].pid, 1001);
        assert_eq!(decoded[0].comm, "java");
        assert_eq!(decoded[0].remote_port, 8848);
        assert_eq!(decoded[1].pid, 2001);
        assert_eq!(decoded[1].comm, "go-svc");
        assert_eq!(decoded[1].remote_port, 9200);
    }

    #[test]
    fn check_ebpf_sock_capability_returns_well_formed_status() {
        let status = check_ebpf_sock_capability();
        assert!(!status.reason.is_empty());
        assert!(!status.kernel_release.is_empty());
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!status.available);
            assert_eq!(status.tier, EbpfSockTier::Unavailable);
            assert!(status.reason.contains("Linux"));
            assert!(EbpfSockCollector::try_start().is_err());
        }
    }
}
