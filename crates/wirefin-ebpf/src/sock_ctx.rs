//! Routine Linux process/container/socket context collection via eBPF kprobes.
//!
//! Completely independent from TLS key extraction (`wirefin_tls.bpf.c`). When the
//! kernel, BTF, permissions, or embedded BPF object are unavailable, callers fall
//! back gracefully to `/proc` + `nf_conntrack`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Optional compiled `wirefin_sock.bpf.o` embedded directly into `wirefin-ebpf`
/// when built with `WIREFIN_SOCK_BPF_OBJ_PATH=<path>`.
#[cfg(wirefin_embedded_sock_bpf)]
pub const EMBEDDED_SOCK_BPF_OBJ: Option<&[u8]> =
    Some(include_bytes!(env!("WIREFIN_EMBEDDED_SOCK_BPF_OBJ")));
#[cfg(not(wirefin_embedded_sock_bpf))]
pub const EMBEDDED_SOCK_BPF_OBJ: Option<&[u8]> = None;

/// Fixed ABI size of `struct sock_ctx_event_t` in `ebpf/wirefin_sock.bpf.c`.
pub const SOCK_CTX_EVENT_SIZE: usize = 72;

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

/// Decodes a single 72-byte `sock_ctx_event_t` record from the eBPF ring buffer.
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

/// Result of probing whether the current host can attach `wirefin_sock.bpf.o`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbpfSockProbeStatus {
    pub available: bool,
    pub reason: String,
}

/// Checks whether the current host meets all prerequisites for eBPF socket context collection.
pub fn check_ebpf_sock_capability() -> EbpfSockProbeStatus {
    #[cfg(not(target_os = "linux"))]
    {
        EbpfSockProbeStatus {
            available: false,
            reason: "requires Linux".to_string(),
        }
    }

    #[cfg(target_os = "linux")]
    {
        linux_sock::check_capability()
    }
}

/// Background eBPF socket/process context collector backed by `wirefin_sock.bpf.o`.
pub struct EbpfSockCollector {
    #[cfg(target_os = "linux")]
    rx: std::sync::mpsc::Receiver<SockCtxEvent>,
    #[cfg(target_os = "linux")]
    stop_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    worker: Option<std::thread::JoinHandle<()>>,
}

impl EbpfSockCollector {
    /// Attempts to load and attach `wirefin_sock.bpf.o` and start the ring-buffer reader thread.
    ///
    /// Returns `Err(reason)` cleanly on non-Linux hosts, older kernels, missing BTF, missing
    /// permissions, missing embedded BPF object, or verifier/kprobe attach failure so callers
    /// can immediately fall back to `/proc`.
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
    use crate::linux_runtime::kernel_supports_ebpf_ringbuf;
    use std::ffi::{CStr, CString};
    use std::fs;
    use std::io;
    use std::os::raw::{c_char, c_int, c_long, c_ulong, c_void};
    use std::path::Path;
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
    const BPF_PROG_LOAD: u32 = 5;

    const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
    const BPF_MAP_TYPE_RINGBUF: u32 = 27;
    const BPF_PROG_TYPE_KPROBE: u32 = 2;

    const PERF_EVENT_IOC_ENABLE: c_ulong = 0x2400;
    const PERF_EVENT_IOC_SET_BPF: c_ulong = 0x4004_2408;

    const PROT_READ: c_int = 1;
    const PROT_WRITE: c_int = 2;
    const MAP_SHARED: c_int = 1;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
    const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
    const BPF_RINGBUF_HDR_SZ: usize = 8;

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
            unsafe {
                let page_size = getpagesize().max(4096) as usize;
                let consumer_ptr = mmap(
                    std::ptr::null_mut(),
                    page_size,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    map_fd,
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
                    map_fd,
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
                    _map_fd: OwnedFd(map_fd),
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
        if !kernel_supports_ebpf_ringbuf(&rel) {
            return EbpfSockProbeStatus {
                available: false,
                reason: format!("kernel {rel} < 5.8"),
            };
        }
        if !Path::new("/sys/kernel/btf/vmlinux").exists() {
            return EbpfSockProbeStatus {
                available: false,
                reason: "missing /sys/kernel/btf/vmlinux".to_string(),
            };
        }
        if EMBEDDED_SOCK_BPF_OBJ.is_none() {
            return EbpfSockProbeStatus {
                available: false,
                reason: "no embedded wirefin_sock.bpf.o".to_string(),
            };
        }
        if !has_effective_bpf_caps() {
            return EbpfSockProbeStatus {
                available: false,
                reason: "missing CAP_BPF or CAP_SYS_ADMIN".to_string(),
            };
        }
        EbpfSockProbeStatus {
            available: true,
            reason: "ready".to_string(),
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
        if fd < 0 {
            return Err(format!(
                "BPF_MAP_CREATE({name}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(fd as c_int)
    }

    fn bpf_prog_load(name: &str, insns: &[u8]) -> Result<OwnedFd, String> {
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
            kern_version: 0,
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
        let fd = unsafe {
            syscall(
                SYS_BPF,
                BPF_PROG_LOAD as c_long,
                &attr as *const _ as c_long,
                std::mem::size_of::<BpfProgLoadAttr>() as c_long,
            )
        };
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

    fn read_kprobe_pmu_type() -> Result<u32, String> {
        let text = fs::read_to_string("/sys/bus/event_source/devices/kprobe/type")
            .map_err(|e| format!("Failed reading kprobe PMU type: {e}"))?;
        text.trim()
            .parse::<u32>()
            .map_err(|e| format!("Invalid kprobe PMU type: {e}"))
    }

    fn attach_kprobe(kprobe_type: u32, prog_fd: c_int, func_name: &str) -> Result<OwnedFd, String> {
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
                0 as c_long,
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
        Ok(owned)
    }

    pub fn try_start() -> Result<EbpfSockCollector, String> {
        let status = check_capability();
        if !status.available {
            return Err(status.reason);
        }
        let obj_bytes =
            EMBEDDED_SOCK_BPF_OBJ.ok_or_else(|| "no embedded wirefin_sock.bpf.o".to_string())?;
        let obj_elf = parse_bpf_elf64(obj_bytes)?;
        let kprobe_pmu = read_kprobe_pmu_type()?;

        let ringbuf_size = 256 * 1024usize;
        let ringbuf_fd = bpf_map_create(
            BPF_MAP_TYPE_RINGBUF,
            0,
            0,
            ringbuf_size as u32,
            "sock_events",
        )?;
        let throttle_fd = OwnedFd(bpf_map_create(
            BPF_MAP_TYPE_LRU_HASH,
            16,
            8,
            8192,
            "sock_throttle",
        )?);

        let ringbuf = SockRingBuf::new(ringbuf_fd, ringbuf_size)?;

        let hooks = [
            ("kprobe/tcp_sendmsg", "tcp_sendmsg"),
            ("kprobe/tcp_cleanup_rbuf", "tcp_cleanup_rbuf"),
            ("kprobe/udp_sendmsg", "udp_sendmsg"),
        ];

        let mut progs = Vec::with_capacity(hooks.len());
        let mut links = Vec::with_capacity(hooks.len());
        let map_fds = [
            ("sock_events", ringbuf._map_fd.0),
            ("sock_throttle", throttle_fd.0),
        ];

        for (sec_name, kfunc) in hooks {
            let patched = patch_bpf_map_relocations(&obj_elf, sec_name, &map_fds)?;
            let prog = bpf_prog_load(sec_name, &patched)?;
            let link = attach_kprobe(kprobe_pmu, prog.0, kfunc)?;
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
                ringbuf.drain(|payload| {
                    if let Some(evt) = decode_sock_ctx_event(payload) {
                        let _ = tx.try_send(evt);
                    }
                });
                thread::sleep(Duration::from_millis(50));
            }
        });

        Ok(EbpfSockCollector {
            rx,
            stop_flag,
            worker: Some(worker),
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
    fn check_ebpf_sock_capability_returns_well_formed_status() {
        let status = check_ebpf_sock_capability();
        assert!(!status.reason.is_empty());
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!status.available);
            assert!(status.reason.contains("Linux"));
            assert!(EbpfSockCollector::try_start().is_err());
        }
    }
}
