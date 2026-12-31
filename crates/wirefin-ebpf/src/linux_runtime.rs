//! Cross-platform runtime planning and Linux eBPF uprobe execution engine.

use std::path::PathBuf;

/// Optional compiled CO-RE `wirefin_tls.bpf.o` embedded directly into `wirefin-ebpf`
/// when built with `WIREFIN_BPF_OBJ_PATH=<path>` (making `wirefin-ebpf` a zero-companion
/// single static binary suitable for `/dev/shm` SSH RAM injection).
#[cfg(wirefin_embedded_bpf)]
pub const EMBEDDED_BPF_OBJ: Option<&[u8]> = Some(include_bytes!(env!("WIREFIN_EMBEDDED_BPF_OBJ")));
#[cfg(not(wirefin_embedded_bpf))]
pub const EMBEDDED_BPF_OBJ: Option<&[u8]> = None;

/// TLS runtime stack filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetStack {
    All,
    OpenSsl,
    Go,
}

impl TargetStack {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" | "auto" => Some(Self::All),
            "openssl" | "boringssl" | "ssl" => Some(Self::OpenSsl),
            "go" | "golang" | "go-tls" => Some(Self::Go),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::OpenSsl => "openssl",
            Self::Go => "go",
        }
    }
}

/// CLI / caller target configuration for `wirefin-ebpf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    pub pid: Option<u32>,
    pub comm: Option<String>,
    pub stack: TargetStack,
    pub timeout_secs: u32,
    pub bpf_obj: Option<PathBuf>,
    pub format_wirefin: bool,
}

impl Default for ProbeTarget {
    fn default() -> Self {
        Self {
            pid: None,
            comm: None,
            stack: TargetStack::All,
            timeout_secs: 0,
            bpf_obj: None,
            format_wirefin: true,
        }
    }
}

/// Cross-platform summary of a planned probe attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRuntimePlan {
    pub stack: &'static str,
    pub binary_path: PathBuf,
    pub symbol_name: &'static str,
    pub file_offset: u64,
    pub pid_filter: u32,
    pub profile: String,
}

/// Parses a Linux kernel release string (e.g. `"5.15.0-105-generic"`, `"6.8.12"`) into `(major, minor)`.
pub fn parse_kernel_release(rel: &str) -> Option<(u32, u32)> {
    let (major, minor, _) = parse_kernel_release_triple(rel)?;
    Some((major, minor))
}

/// Parses a Linux kernel release string into `(major, minor, patch)`.
pub fn parse_kernel_release_triple(rel: &str) -> Option<(u32, u32, u32)> {
    let mut parts = rel.trim().split(['.', '-', '+', '_', ' ']);
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    Some((major, minor, patch))
}

/// Computes `LINUX_VERSION_CODE` (`(major << 16) | (minor << 8) | patch.min(255)`) required by
/// `BPF_PROG_LOAD` for kprobes on Linux `< 5.0`.
///
/// Resolution order matches libbpf/BCC:
/// 1. Upstream version token at the end of `/proc/version_signature` on Ubuntu
///    (e.g. `"Ubuntu 4.15.0-213.224-generic 4.15.18"` -> `4.15.18`)
/// 2. `"Debian X.Y.Z"` token in `/proc/version` on Debian 10 (`4.19.x`)
/// 3. Fallback to `uname().release`
pub fn parse_linux_version_code(
    uname_rel: &str,
    proc_version_sig: Option<&str>,
    proc_version: Option<&str>,
) -> u32 {
    let sig_triple = proc_version_sig
        .and_then(|sig| sig.split_whitespace().last())
        .and_then(parse_kernel_release_triple);
    let debian_triple = proc_version.and_then(|pv| {
        let idx = pv.find("Debian ")?;
        let rest = &pv[idx + "Debian ".len()..];
        let token = rest.split_whitespace().next()?;
        parse_kernel_release_triple(token)
    });
    let triple = sig_triple
        .or(debian_triple)
        .or_else(|| parse_kernel_release_triple(uname_rel));
    match triple {
        Some((maj, min, patch)) => (maj << 16) | ((min & 0xff) << 8) | patch.min(255),
        None => 0,
    }
}

/// Returns `true` if the kernel release supports `BPF_MAP_TYPE_RINGBUF` (Linux ≥ 5.8).
pub fn kernel_supports_ebpf_ringbuf(rel: &str) -> bool {
    parse_kernel_release(rel).is_some_and(|v| v >= (5, 8))
}

/// Returns `true` if the kernel release supports Wirefin's universal PerfEventArray eBPF
/// socket-context tier (Linux ≥ 4.14, zero BTF required).
pub fn kernel_supports_ebpf_perf(rel: &str) -> bool {
    parse_kernel_release(rel).is_some_and(|v| v >= (4, 14))
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use crate::elf_inspect::{
        extract_openssl_version_from_elf, inspect_go_elf, inspect_openssl_elf_with_version_hint,
        parse_bpf_elf64, patch_bpf_map_relocations,
    };
    use crate::keylog::{
        KEYLOG_EVENT_SIZE, KeyLogDeduplicator, KeyLogEvent, WIREFIN_EBPF_STATUS_PREFIX,
    };
    use std::collections::{HashMap, HashSet};
    use std::ffi::{CStr, CString};
    use std::fs;
    use std::io::{self, Read, Write};
    use std::os::raw::{c_char, c_int, c_long, c_ulong, c_void};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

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

    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
    const BPF_MAP_TYPE_RINGBUF: u32 = 27;
    const BPF_PROG_TYPE_KPROBE: u32 = 2;
    const BPF_ANY: u64 = 0;

    const PERF_EVENT_IOC_ENABLE: c_ulong = 0x2400;
    const PROT_READ: c_int = 1;
    const PROT_WRITE: c_int = 2;
    const MAP_SHARED: c_int = 1;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;
    const SIGHUP: c_int = 1;

    const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
    const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
    const BPF_RINGBUF_HDR_SZ: usize = 8;

    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_stop_signal(_sig: c_int) {
        STOP_REQUESTED.store(true, Ordering::SeqCst);
    }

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
        fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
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

    /// Snapshot of Linux kernel / BTF / capability / target readiness.
    #[derive(Debug, Clone)]
    pub struct LinuxEnvReport {
        pub kernel_release: String,
        pub ringbuf_supported: bool,
        pub btf_available: bool,
        pub has_cap_bpf: bool,
        pub has_cap_sys_admin: bool,
        pub targets: Vec<DiscoveredTarget>,
    }

    /// Discovered OpenSSL/BoringSSL library or Go executable in `/proc`.
    #[derive(Debug, Clone)]
    pub struct DiscoveredTarget {
        pub stack: &'static str,
        pub binary_path: PathBuf,
        pub symbol_name: &'static str,
        pub file_offset: u64,
        pub profile: String,
        pub is_ssl_log_secret: bool,
        pub config_bytes: Option<[u8; crate::offsets::PROBE_CONFIG_SIZE]>,
    }

    /// Checks kernel release, BTF availability, capabilities, and scans `/proc`.
    pub fn check_linux_environment(target: &ProbeTarget) -> LinuxEnvReport {
        let kernel_release = read_kernel_release().unwrap_or_else(|| "unknown".to_string());
        let ringbuf_supported = kernel_supports_ebpf_ringbuf(&kernel_release);
        let btf_available = Path::new("/sys/kernel/btf/vmlinux").exists();
        let (has_cap_bpf, has_cap_sys_admin) = read_effective_caps();
        let targets = scan_linux_targets(target);
        LinuxEnvReport {
            kernel_release,
            ringbuf_supported,
            btf_available,
            has_cap_bpf,
            has_cap_sys_admin,
            targets,
        }
    }

    fn read_kernel_release() -> Option<String> {
        unsafe {
            let mut uts: UtsName = std::mem::zeroed();
            if uname(&mut uts) != 0 {
                return None;
            }
            let s = CStr::from_ptr(uts.release.as_ptr())
                .to_string_lossy()
                .into_owned();
            Some(s)
        }
    }

    fn read_effective_caps() -> (bool, bool) {
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return (false, false);
        };
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("CapEff:") {
                if let Ok(mask) = u64::from_str_radix(hex.trim(), 16) {
                    const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;
                    const CAP_BPF_BIT: u64 = 1 << 39;
                    return ((mask & CAP_BPF_BIT) != 0, (mask & CAP_SYS_ADMIN_BIT) != 0);
                }
            }
        }
        (false, false)
    }

    const MAX_INSPECT_ELF_BYTES: u64 = 160 * 1024 * 1024;

    /// Returns `(dev, ino)` if `path` is an existing regular ELF file within size bounds.
    fn elf_file_key(path: &Path) -> Option<(u64, u64)> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() < 64 || meta.len() > MAX_INSPECT_ELF_BYTES {
            return None;
        }
        let mut magic = [0u8; 4];
        let mut f = fs::File::open(path).ok()?;
        f.read_exact(&mut magic).ok()?;
        if &magic != b"\x7fELF" {
            return None;
        }
        Some((meta.dev(), meta.ino()))
    }

    /// Resolves a mapped path for `pid` across host AND Docker container mount namespaces.
    ///
    /// Prefers the canonical host path when its `(dev, ino)` matches `/proc/<pid>/root<path>`,
    /// otherwise keeps `/proc/<pid>/root<path>` so uprobes attach to the container's overlayfs inode.
    fn resolve_proc_path(pid: u32, mapped_path: &str) -> Option<(PathBuf, (u64, u64))> {
        let clean = mapped_path.trim();
        if !clean.starts_with('/') || clean.ends_with("(deleted)") {
            return None;
        }
        let ns_path = PathBuf::from(format!("/proc/{pid}/root{clean}"));
        let host_path = PathBuf::from(clean);
        if let Some(ns_key) = elf_file_key(&ns_path) {
            if let Some(host_key) = elf_file_key(&host_path)
                && host_key == ns_key
            {
                return Some((host_path, host_key));
            }
            return Some((ns_path, ns_key));
        }
        elf_file_key(&host_path).map(|k| (host_path, k))
    }

    /// Attempts to read an OpenSSL version string from a sibling `libcrypto.so*` in the same
    /// directory (critical on Ubuntu/Debian/Alpine where `libssl.so.3` omits `OPENSSL_VERSION_TEXT`).
    fn sibling_libcrypto_version(
        ssl_path: &Path,
        cache: &mut HashMap<PathBuf, Option<String>>,
    ) -> Option<String> {
        let dir = ssl_path.parent()?.to_path_buf();
        if let Some(cached) = cache.get(&dir) {
            return cached.clone();
        }
        let ssl_name = ssl_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let mut candidates = Vec::new();
        if ssl_name.starts_with("libssl.so") {
            candidates.push(dir.join(ssl_name.replacen("libssl.so", "libcrypto.so", 1)));
        }
        candidates.push(dir.join("libcrypto.so.3"));
        candidates.push(dir.join("libcrypto.so.1.1"));

        let mut found = None;
        for cand in candidates {
            if elf_file_key(&cand).is_some()
                && let Ok(bytes) = fs::read(&cand)
                && let Some(ver) = extract_openssl_version_from_elf(&bytes)
            {
                found = Some(ver);
                break;
            }
        }
        cache.insert(dir, found.clone());
        found
    }

    fn inspect_and_push_openssl(
        path: PathBuf,
        pid_filter: u32,
        crypto_ver_cache: &mut HashMap<PathBuf, Option<String>>,
        results: &mut Vec<DiscoveredTarget>,
    ) {
        let Ok(bytes) = fs::read(&path) else {
            return;
        };
        let hint = sibling_libcrypto_version(&path, crypto_ver_cache);
        let Ok(probe) = inspect_openssl_elf_with_version_hint(&bytes, hint.as_deref()) else {
            return;
        };
        let cfg = probe.offsets.to_config_bytes(pid_filter);
        for (sym, offset, is_log_secret) in probe.all_hooks() {
            results.push(DiscoveredTarget {
                stack: "openssl",
                binary_path: path.clone(),
                symbol_name: sym,
                file_offset: offset,
                profile: probe.profile_name.to_string(),
                is_ssl_log_secret: is_log_secret,
                config_bytes: Some(cfg),
            });
        }
    }

    /// Scans `/proc/<pid>/maps` (penetrating Docker mount namespaces via `/proc/<pid>/root`),
    /// `/proc/<pid>/exe`, and standard host `libssl.so` locations for attachable OpenSSL/BoringSSL
    /// and Go TLS binaries, deduplicated by `(st_dev, st_ino)`.
    pub fn scan_linux_targets(target: &ProbeTarget) -> Vec<DiscoveredTarget> {
        let mut seen_inodes = HashSet::<(u64, u64)>::new();
        let mut crypto_ver_cache = HashMap::<PathBuf, Option<String>>::new();
        let mut results = Vec::new();
        let pid_filter = target.pid.unwrap_or(0);

        let pids: Vec<u32> = if let Some(pid) = target.pid {
            vec![pid]
        } else {
            let Ok(entries) = fs::read_dir("/proc") else {
                return results;
            };
            entries
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
                .collect()
        };

        for pid in pids {
            if let Some(ref want_comm) = target.comm {
                let comm_path = format!("/proc/{pid}/comm");
                let Ok(comm) = fs::read_to_string(comm_path) else {
                    continue;
                };
                if !comm.trim().eq_ignore_ascii_case(want_comm.trim()) {
                    continue;
                }
            }

            if matches!(target.stack, TargetStack::All | TargetStack::OpenSsl) {
                let maps_path = format!("/proc/{pid}/maps");
                if let Ok(maps) = fs::read_to_string(maps_path) {
                    for line in maps.lines() {
                        let Some(path_str) = line.split_whitespace().last() else {
                            continue;
                        };
                        if !path_str.contains("libssl.so") || !path_str.starts_with('/') {
                            continue;
                        }
                        if let Some((resolved, key)) = resolve_proc_path(pid, path_str)
                            && seen_inodes.insert(key)
                        {
                            inspect_and_push_openssl(
                                resolved,
                                pid_filter,
                                &mut crypto_ver_cache,
                                &mut results,
                            );
                        }
                    }
                }
            }

            if matches!(target.stack, TargetStack::All | TargetStack::Go) {
                let exe_link = format!("/proc/{pid}/exe");
                if let Ok(target_path) = fs::read_link(&exe_link) {
                    let mapped_str = target_path.to_string_lossy();
                    let resolved_opt = resolve_proc_path(pid, &mapped_str).or_else(|| {
                        let proc_exe = PathBuf::from(&exe_link);
                        elf_file_key(&proc_exe).map(|k| (proc_exe, k))
                    });
                    if let Some((resolved, key)) = resolved_opt
                        && seen_inodes.insert(key)
                        && let Ok(bytes) = fs::read(&resolved)
                        && let Ok(probe) = inspect_go_elf(&bytes)
                    {
                        results.push(DiscoveredTarget {
                            stack: "go-tls",
                            binary_path: resolved,
                            symbol_name: probe.symbol_name,
                            file_offset: probe.write_key_log_offset,
                            profile: probe.go_version.unwrap_or_else(|| "Go TLS".to_string()),
                            is_ssl_log_secret: false,
                            config_bytes: None,
                        });
                    }
                }
            }
        }

        // Also attach to default host `libssl.so` when scanning globally so short-lived
        // processes launched *after* capture starts (e.g. `curl`, `python`, `openssl`) are caught.
        if target.pid.is_none()
            && target.comm.is_none()
            && matches!(target.stack, TargetStack::All | TargetStack::OpenSsl)
        {
            const DEFAULT_LIBSSL_PATHS: &[&str] = &[
                "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "/lib/x86_64-linux-gnu/libssl.so.3",
                "/usr/lib/aarch64-linux-gnu/libssl.so.3",
                "/lib/aarch64-linux-gnu/libssl.so.3",
                "/usr/lib64/libssl.so.3",
                "/usr/lib/libssl.so.3",
                "/lib/libssl.so.3",
                "/usr/lib/x86_64-linux-gnu/libssl.so.1.1",
                "/lib/x86_64-linux-gnu/libssl.so.1.1",
                "/usr/lib/aarch64-linux-gnu/libssl.so.1.1",
                "/lib/aarch64-linux-gnu/libssl.so.1.1",
                "/usr/lib64/libssl.so.1.1",
                "/usr/lib/libssl.so.1.1",
                "/lib/libssl.so.1.1",
            ];
            for p in DEFAULT_LIBSSL_PATHS {
                let path = PathBuf::from(p);
                if let Some(key) = elf_file_key(&path)
                    && seen_inodes.insert(key)
                {
                    inspect_and_push_openssl(path, pid_filter, &mut crypto_ver_cache, &mut results);
                }
            }
        }

        results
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

    struct RingBufConsumer {
        _map_fd: OwnedFd,
        consumer_ptr: *mut c_void,
        producer_ptr: *mut c_void,
        page_size: usize,
        data_size: usize,
        mask: u64,
    }

    impl Drop for RingBufConsumer {
        fn drop(&mut self) {
            unsafe {
                if !self.consumer_ptr.is_null() && self.consumer_ptr != MAP_FAILED {
                    munmap(self.consumer_ptr, self.page_size);
                }
                if !self.producer_ptr.is_null() && self.producer_ptr != MAP_FAILED {
                    munmap(self.producer_ptr, self.page_size + self.data_size * 2);
                }
            }
        }
    }

    impl RingBufConsumer {
        fn open(map_fd: c_int, data_size: usize) -> Result<Self, String> {
            let page_size = unsafe {
                let ps = getpagesize();
                if ps > 0 { ps as usize } else { 4096usize }
            };
            unsafe {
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
                        "mmap consumer page failed: {}",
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
                        "mmap producer pages failed: {}",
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
            use std::sync::atomic::{AtomicU32, AtomicU64};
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
                    if (len & BPF_RINGBUF_DISCARD_BIT) == 0 && rec_len >= KEYLOG_EVENT_SIZE {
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
        pad0: u32,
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
        uprobe_path: u64,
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

    fn bpf_map_update_elem(map_fd: c_int, key: &[u8], value: &[u8]) -> Result<(), String> {
        let attr = BpfMapUpdateAttr {
            map_fd: map_fd as u32,
            pad0: 0,
            key: key.as_ptr() as u64,
            value: value.as_ptr() as u64,
            flags: BPF_ANY,
        };
        let ret = unsafe {
            syscall(
                SYS_BPF,
                BPF_MAP_UPDATE_ELEM as c_long,
                &attr as *const _ as c_long,
                std::mem::size_of::<BpfMapUpdateAttr>() as c_long,
            )
        };
        if ret < 0 {
            return Err(format!(
                "BPF_MAP_UPDATE_ELEM failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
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
        // Linux kernel bpf_obj_name_cpy() only accepts [A-Za-z0-9_.] (otherwise returns -EINVAL).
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

    fn read_uprobe_pmu_type() -> Result<u32, String> {
        let text = fs::read_to_string("/sys/bus/event_source/devices/uprobe/type")
            .map_err(|e| format!("Failed reading uprobe PMU type: {e}"))?;
        text.trim()
            .parse::<u32>()
            .map_err(|e| format!("Invalid uprobe PMU type: {e}"))
    }

    fn attach_uprobe(
        uprobe_type: u32,
        prog_fd: c_int,
        binary_path: &Path,
        file_offset: u64,
        pid: Option<u32>,
    ) -> Result<OwnedFd, String> {
        let path_c = CString::new(binary_path.to_string_lossy().as_bytes())
            .map_err(|_| "Invalid binary path containing NUL".to_string())?;
        let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
        attr.attr_type = uprobe_type;
        attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
        attr.uprobe_path = path_c.as_ptr() as u64;
        attr.probe_offset = file_offset;

        let pid_arg = pid.map(|p| p as c_int).unwrap_or(-1);
        let cpu_arg: c_int = if pid.is_some() { -1 } else { 0 };
        let perf_fd = unsafe {
            syscall(
                SYS_PERF_EVENT_OPEN,
                &attr as *const _ as c_long,
                pid_arg as c_long,
                cpu_arg as c_long,
                -1 as c_long,
                0 as c_long,
            )
        };
        if perf_fd < 0 {
            return Err(format!(
                "perf_event_open uprobe failed for {}: {}",
                binary_path.display(),
                io::Error::last_os_error()
            ));
        }
        let owned = OwnedFd(perf_fd as c_int);
        const PERF_EVENT_IOC_SET_BPF: c_ulong = 0x4004_2408;
        unsafe {
            if ioctl(owned.0, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0 {
                return Err(format!(
                    "PERF_EVENT_IOC_SET_BPF failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if ioctl(owned.0, PERF_EVENT_IOC_ENABLE, 0) < 0 {
                return Err(format!(
                    "PERF_EVENT_IOC_ENABLE failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        Ok(owned)
    }

    /// Runs the Linux eBPF uprobe capture loop until signal or `timeout_secs`.
    pub fn run_live_capture(target: &ProbeTarget) -> Result<(), String> {
        let env = check_linux_environment(target);
        if !env.ringbuf_supported {
            return Err(format!(
                "Linux kernel {} is older than 5.8 (BPF_MAP_TYPE_RINGBUF required)",
                env.kernel_release
            ));
        }
        if !env.has_cap_bpf && !env.has_cap_sys_admin {
            return Err("Insufficient privileges: CAP_BPF or CAP_SYS_ADMIN required".to_string());
        }
        let obj_bytes: Vec<u8> = if let Some(ref explicit) = target.bpf_obj {
            fs::read(explicit)
                .map_err(|e| format!("Failed to read BPF object {}: {e}", explicit.display()))?
        } else if let Some(embedded) = super::EMBEDDED_BPF_OBJ {
            embedded.to_vec()
        } else {
            let sibling = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("wirefin_tls.bpf.o")))
                .filter(|p| p.is_file());
            let fallback =
                sibling.unwrap_or_else(|| PathBuf::from("target/ebpf/wirefin_tls.bpf.o"));
            fs::read(&fallback).map_err(|e| {
                format!(
                    "Failed to read BPF object {}: {e} (build standalone single binary with scripts/build-ebpf.sh)",
                    fallback.display()
                )
            })?
        };
        let obj_elf = parse_bpf_elf64(&obj_bytes)?;
        let uprobe_pmu = read_uprobe_pmu_type()?;

        if env.targets.is_empty() {
            println!("{WIREFIN_EBPF_STATUS_PREFIX}no-targets");
            return Err(
                "No matching OpenSSL/BoringSSL or Go TLS targets found in /proc".to_string(),
            );
        }

        // Create shared ringbuf & dedup maps + per-profile `probe_config` array maps so
        // mixed host + Docker OpenSSL versions (e.g. 1.1.1, 3.0.13, 3.2.x, 3.5.x) work concurrently.
        let ringbuf_size = 256 * 1024usize;
        let ringbuf_fd = bpf_map_create(
            BPF_MAP_TYPE_RINGBUF,
            0,
            0,
            ringbuf_size as u32,
            "keylog_events",
        )?;
        let seen_fd = OwnedFd(bpf_map_create(
            BPF_MAP_TYPE_LRU_HASH,
            36,
            1,
            8192,
            "seen_secrets",
        )?);

        let mut default_cfg = [0u8; crate::offsets::PROBE_CONFIG_SIZE];
        if let Some(pid) = target.pid {
            default_cfg[0..4].copy_from_slice(&pid.to_le_bytes());
        }
        let mut cfg_maps: HashMap<[u8; crate::offsets::PROBE_CONFIG_SIZE], OwnedFd> =
            HashMap::new();

        // Relocate BPF map FDs, load BPF programs, and attach uprobes
        let mut _progs = Vec::new();
        let mut _links = Vec::new();
        let mut last_err: Option<String> = None;
        for disc in &env.targets {
            let section_name = if disc.stack == "go-tls" {
                "uprobe/go_tls_write_key_log"
            } else if disc.is_ssl_log_secret {
                "uprobe/ssl_log_secret"
            } else {
                "uprobe/ssl_master_key"
            };
            let cfg_key = disc.config_bytes.unwrap_or(default_cfg);
            let cfg_fd = if let Some(existing) = cfg_maps.get(&cfg_key) {
                existing.0
            } else {
                let fd = bpf_map_create(
                    BPF_MAP_TYPE_ARRAY,
                    4,
                    crate::offsets::PROBE_CONFIG_SIZE as u32,
                    1,
                    "probe_config",
                )?;
                bpf_map_update_elem(fd, &0u32.to_le_bytes(), &cfg_key)?;
                cfg_maps.insert(cfg_key, OwnedFd(fd));
                fd
            };
            let map_fds = [
                ("keylog_events", ringbuf_fd),
                ("probe_config", cfg_fd),
                ("seen_secrets", seen_fd.0),
            ];
            let insns = match patch_bpf_map_relocations(&obj_elf, section_name, &map_fds) {
                Ok(patched) => patched,
                Err(err) => {
                    eprintln!(
                        "{WIREFIN_EBPF_STATUS_PREFIX}warn relocate_failed section={section_name} err={err}"
                    );
                    last_err = Some(err);
                    continue;
                }
            };
            let prog = match bpf_prog_load(disc.symbol_name, &insns) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!(
                        "{WIREFIN_EBPF_STATUS_PREFIX}warn prog_load_failed sym={} err={err}",
                        disc.symbol_name
                    );
                    last_err = Some(err);
                    continue;
                }
            };
            let link = match attach_uprobe(
                uprobe_pmu,
                prog.0,
                &disc.binary_path,
                disc.file_offset,
                target.pid,
            ) {
                Ok(l) => l,
                Err(err) => {
                    eprintln!(
                        "{WIREFIN_EBPF_STATUS_PREFIX}warn attach_failed sym={} path={} err={err}",
                        disc.symbol_name,
                        disc.binary_path.display()
                    );
                    last_err = Some(err);
                    continue;
                }
            };
            _progs.push(prog);
            _links.push(link);
            println!(
                "{WIREFIN_EBPF_STATUS_PREFIX}attached stack={} profile={} sym={} path={} offset=0x{:x}",
                disc.stack,
                disc.profile,
                disc.symbol_name,
                disc.binary_path.display(),
                disc.file_offset
            );
        }
        let _ = io::stdout().flush();

        if _links.is_empty() {
            let detail = last_err.unwrap_or_else(|| "unknown error".to_string());
            println!("{WIREFIN_EBPF_STATUS_PREFIX}ERROR:{detail}");
            let _ = io::stdout().flush();
            return Err(format!("No uprobes could be attached: {detail}"));
        }

        STOP_REQUESTED.store(false, Ordering::SeqCst);
        unsafe {
            signal(SIGINT, handle_stop_signal);
            signal(SIGTERM, handle_stop_signal);
            signal(SIGHUP, handle_stop_signal);
        }

        let consumer = RingBufConsumer::open(ringbuf_fd, ringbuf_size)?;
        let mut dedup = KeyLogDeduplicator::default();
        let start = Instant::now();
        let deadline = if target.timeout_secs > 0 {
            Some(Duration::from_secs(u64::from(target.timeout_secs)))
        } else {
            None
        };

        println!("{WIREFIN_EBPF_STATUS_PREFIX}ready hooks={}", _links.len());
        let _ = io::stdout().flush();

        while !STOP_REQUESTED.load(Ordering::SeqCst) {
            consumer.drain(|raw| {
                if let Some(evt) = KeyLogEvent::from_ringbuf_bytes(raw) {
                    if let Some(nss) = evt.to_nss_line() {
                        if dedup.insert_if_new(&nss) {
                            if target.format_wirefin {
                                println!("{}{nss}", crate::keylog::WIREFIN_KEYLOG_PREFIX);
                            } else {
                                println!("{nss}");
                            }
                            let _ = io::stdout().flush();
                        }
                    }
                }
            });
            if let Some(limit) = deadline {
                if start.elapsed() >= limit {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        println!("{WIREFIN_EBPF_STATUS_PREFIX}stopped");
        let _ = io::stdout().flush();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_releases_and_ringbuf_support() {
        assert_eq!(parse_kernel_release("5.15.0-105-generic"), Some((5, 15)));
        assert_eq!(parse_kernel_release("6.8.12"), Some((6, 8)));
        assert_eq!(parse_kernel_release("5.7.19"), Some((5, 7)));
        assert!(!kernel_supports_ebpf_ringbuf("5.7.19"));
        assert!(kernel_supports_ebpf_ringbuf("5.8.0"));
        assert!(kernel_supports_ebpf_ringbuf("6.1.0-21-amd64"));
        assert!(!kernel_supports_ebpf_ringbuf("invalid"));

        assert!(!kernel_supports_ebpf_perf("3.10.0-1160.el7.x86_64"));
        assert!(!kernel_supports_ebpf_perf("4.13.16"));
        assert!(kernel_supports_ebpf_perf("4.14.326-245.539.amzn2.x86_64"));
        assert!(kernel_supports_ebpf_perf("4.18.0-477.el8.x86_64"));
        assert!(kernel_supports_ebpf_perf("5.4.0-174-generic"));

        assert_eq!(
            parse_linux_version_code(
                "4.15.0-213-generic",
                Some("Ubuntu 4.15.0-213.224-generic 4.15.18\n"),
                None,
            ),
            (4 << 16) | (15 << 8) | 18
        );
        assert_eq!(
            parse_linux_version_code(
                "4.19.0-25-amd64",
                None,
                Some(
                    "Linux version 4.19.0-25-amd64 (debian-kernel@lists.debian.org) #1 SMP Debian 4.19.289-2 (2023-08-08)"
                ),
            ),
            (4 << 16) | (19 << 8) | 255
        );
        assert_eq!(
            parse_linux_version_code("4.14.326-245.539.amzn2.x86_64", None, None),
            (4 << 16) | (14 << 8) | 255
        );
        assert_eq!(
            parse_linux_version_code("4.18.0-477.el8.x86_64", None, None),
            (4 << 16) | (18 << 8)
        );
    }

    #[test]
    fn parses_target_stack_aliases() {
        assert_eq!(TargetStack::parse("all"), Some(TargetStack::All));
        assert_eq!(TargetStack::parse("openssl"), Some(TargetStack::OpenSsl));
        assert_eq!(TargetStack::parse("boringssl"), Some(TargetStack::OpenSsl));
        assert_eq!(TargetStack::parse("go-tls"), Some(TargetStack::Go));
        assert_eq!(TargetStack::parse("unknown"), None);
    }
}
