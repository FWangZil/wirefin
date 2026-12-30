//! Remote SSH eBPF HTTPS decryption orchestration and `/dev/shm` RAM-only probe injection.
//!
//! Pure `std` implementation (zero external crates). Coordinates single-SSH multiplexed
//! packet capture (`stdout`) with live TLS keylog streaming (`stderr` prefixed `WF_KEYLOG:`).

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wirefin_core::CoreError;

use crate::remote::{
    RemoteCaptureConfig, RemoteExecTransport, RemotePrivilegeMode, SshRuntimeAuth, SshTargetConfig,
    posix_shell_quote, validate_and_parse_remote_ifaces,
};

/// Prefix emitted on remote `stderr` for live TLS keylog lines.
pub const WF_KEYLOG_PREFIX: &str = "WF_KEYLOG:";
/// Prefix emitted on remote `stderr` for eBPF lifecycle status updates.
pub const WF_EBPF_STATUS_PREFIX: &str = "WF_EBPF_STATUS:";

/// Maximum number of queued keylog lines kept in memory.
pub const MAX_KEYLOG_QUEUE_LINES: usize = 16_384;
/// Maximum size of the buffered stderr diagnostic tail.
pub const STDERR_TAIL_CAP: usize = 4096;
/// Maximum allowed probe binary size (32 MiB).
pub const MAX_PROBE_BINARY_BYTES: usize = 32 * 1024 * 1024;
/// Raw chunk size for `/dev/shm` base64 transfer (multiple of 3 => exact 32 KiB base64).
const INJECT_RAW_CHUNK_BYTES: usize = 24_576;
const INJECT_CMD_TIMEOUT: Duration = Duration::from_secs(30);

/// TLS library stack targeted by the remote eBPF uprobe engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EbpfTlsStack {
    #[default]
    Auto,
    OpenSsl,
    GoTls,
}

impl EbpfTlsStack {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::OpenSsl => "openssl",
            Self::GoTls => "go",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openssl" | "ssl" | "libssl" => Self::OpenSsl,
            "go" | "gotls" | "golang" => Self::GoTls,
            _ => Self::Auto,
        }
    }
}

/// Selected remote eBPF engine strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfEngineKind {
    RemoteWirefinEbpf,
    RemoteEcapture,
    InjectedWirefinEbpf,
}

impl EbpfEngineKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RemoteWirefinEbpf => "wirefin-ebpf",
            Self::RemoteEcapture => "ecapture",
            Self::InjectedWirefinEbpf => "wirefin-ebpf-shm",
        }
    }
}

/// Configuration for remote SSH eBPF TLS key extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEbpfConfig {
    pub enabled: bool,
    pub target_proc: String,
    pub stack: EbpfTlsStack,
    pub timeout_secs: u32,
    pub auto_inject: bool,
    pub local_probe_override: Option<PathBuf>,
    /// Optional pre-probed capability snapshot (avoids a duplicate SSH probe handshake on start).
    pub cached_capability: Option<RemoteEbpfCapability>,
}

impl Default for RemoteEbpfConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            target_proc: String::new(),
            stack: EbpfTlsStack::Auto,
            timeout_secs: 300,
            auto_inject: true,
            local_probe_override: None,
            cached_capability: None,
        }
    }
}

impl RemoteEbpfConfig {
    /// Returns `timeout_secs` clamped to the safe range `30..=3600`.
    pub fn effective_timeout_secs(&self) -> u32 {
        self.timeout_secs.clamp(30, 3600)
    }
}

/// Remote host eBPF readiness capability discovered by the SSH probe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteEbpfCapability {
    pub is_linux: bool,
    pub arch: String,
    pub kernel_release: String,
    pub kernel_supported: bool,
    pub btf_available: bool,
    pub shm_writable: bool,
    pub remote_wirefin_ebpf: Option<String>,
    pub remote_ecapture: Option<String>,
    pub libssl_path: Option<String>,
}

impl RemoteEbpfCapability {
    /// Returns `true` if remote eBPF decryption can run with or without local probe injection.
    pub fn can_run(&self, local_probe_available: bool) -> bool {
        if !self.is_linux || !self.kernel_supported || !self.btf_available {
            return false;
        }
        if self.remote_wirefin_ebpf.is_some() || self.remote_ecapture.is_some() {
            return true;
        }
        self.shm_writable && local_probe_available
    }

    /// Returns a concise human-readable readiness summary.
    pub fn readiness_summary(&self, local_probe_available: bool) -> String {
        if !self.is_linux {
            return format!(
                "unsupported OS (Linux required, got {})",
                if self.arch.is_empty() {
                    "non-linux"
                } else {
                    &self.arch
                }
            );
        }
        if !self.kernel_supported {
            return format!(
                "unsupported kernel {} (Linux >= 5.8 required)",
                self.kernel_release
            );
        }
        if !self.btf_available {
            return "kernel BTF (/sys/kernel/btf/vmlinux) not available".to_string();
        }
        if let Some(ref bin) = self.remote_wirefin_ebpf {
            return format!("ready (remote wirefin-ebpf: {bin})");
        }
        if let Some(ref bin) = self.remote_ecapture {
            return format!("ready (remote ecapture: {bin})");
        }
        if self.shm_writable && local_probe_available {
            return format!("ready (auto-inject via /dev/shm for {})", self.arch);
        }
        if !self.shm_writable {
            return "no remote eBPF engine and /dev/shm is not writable".to_string();
        }
        format!(
            "no remote eBPF engine and local probe missing for {}",
            self.arch
        )
    }
}

/// Checks whether a Linux kernel release string represents version `>= 5.8`.
pub fn parse_kernel_version_ok(release: &str) -> bool {
    let trimmed = release.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut parts = trimmed.split('.');
    let major_str = parts.next().unwrap_or("");
    let minor_str = parts.next().unwrap_or("");
    let major: u32 = match major_str
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
    {
        Ok(v) => v,
        Err(_) => return false,
    };
    let minor: u32 = minor_str
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0);
    (major, minor) >= (5, 8)
}

/// Validates an optional target process name or PID against shell injection.
pub fn validate_target_proc(raw: &str) -> Result<&str, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("");
    }
    if trimmed.len() > 64 {
        return Err(CoreError::Capture(format!(
            "invalid eBPF target process length ({}): must be <= 64 chars",
            trimmed.len()
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-'))
    {
        return Err(CoreError::Capture(format!(
            "invalid characters in eBPF target process: '{trimmed}'"
        )));
    }
    Ok(trimmed)
}

fn arch_candidates(arch: &str) -> Vec<&'static str> {
    match arch.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => vec!["x86_64", "amd64"],
        "aarch64" | "arm64" => vec!["aarch64", "arm64"],
        _ => Vec::new(),
    }
}

fn probe_filenames_for_arch(arch: &str) -> Vec<String> {
    let trimmed = arch.trim();
    let aliases = arch_candidates(trimmed);
    let mut names = Vec::new();
    if aliases.is_empty() {
        if !trimmed.is_empty() {
            names.push(format!("wirefin-ebpf-linux-{trimmed}"));
        }
    } else {
        for a in aliases {
            names.push(format!("wirefin-ebpf-linux-{a}"));
        }
    }
    names
}

fn user_ebpf_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("wirefin")
                .join("ebpf")
        })
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("wirefin").join("ebpf"))
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("wirefin").join("ebpf"));
        }
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join(".config")
                .join("wirefin")
                .join("ebpf")
        })
    }
}

/// Returns the expected user-directory install path for a local Linux eBPF probe binary.
pub fn default_local_ebpf_probe_hint(arch: &str) -> PathBuf {
    let lowered = arch.trim().to_ascii_lowercase();
    let canonical = match lowered.as_str() {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other if !other.is_empty() => other,
        _ => "x86_64",
    };
    let filename = format!("wirefin-ebpf-linux-{canonical}");
    user_ebpf_dir()
        .unwrap_or_else(|| PathBuf::from("ebpf"))
        .join(filename)
}

/// Discovers a pre-built local Linux eBPF probe binary matching the remote CPU architecture.
pub fn discover_local_ebpf_probe(arch: &str, override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_path
        && p.is_file()
    {
        return Some(p.to_path_buf());
    }

    let names = probe_filenames_for_arch(arch);

    // 2. WIREFIN_EBPF_PROBE_DIR env var
    if let Some(dir) = std::env::var_os("WIREFIN_EBPF_PROBE_DIR")
        && !dir.is_empty()
    {
        let dir_path = PathBuf::from(dir);
        for name in &names {
            let candidate = dir_path.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        let fallback = dir_path.join("wirefin-ebpf");
        if fallback.is_file() {
            return Some(fallback);
        }
    }

    // 3. Relative to current executable (.app/Contents/Resources/ebpf, /usr/share/wirefin/ebpf, or sibling ebpf/)
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let mut search_dirs = Vec::new();
        if let Some(parent) = exe_dir.parent() {
            search_dirs.push(parent.join("Resources").join("ebpf"));
            search_dirs.push(parent.join("share").join("wirefin").join("ebpf"));
        }
        search_dirs.push(exe_dir.join("ebpf"));
        for dir in search_dirs {
            for name in &names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    // 4. User config dir
    if let Some(dir) = user_ebpf_dir() {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Pure-Rust standard Base64 encoder (RFC 4648, with `=` padding).
pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub(crate) fn sanitize_session_tag(tag: &str) -> String {
    let sanitized: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if sanitized.is_empty() {
        "session".to_string()
    } else {
        sanitized
    }
}

/// Injects a local Linux eBPF probe binary strictly into remote `/dev/shm` RAM tmpfs.
///
/// Transfers in chunked Base64 commands so POSIX `ARG_MAX` is never exceeded. On any
/// failure, performs a best-effort `rm -f` cleanup on the remote host before returning `Err`.
pub fn inject_ebpf_probe_to_shm(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
    local_probe: &Path,
    session_tag: &str,
) -> Result<String, CoreError> {
    let bytes = fs::read(local_probe).map_err(|err| {
        CoreError::Capture(format!(
            "failed to read local eBPF probe '{}': {err}",
            local_probe.display()
        ))
    })?;
    if bytes.is_empty() {
        return Err(CoreError::Capture(format!(
            "local eBPF probe '{}' is empty",
            local_probe.display()
        )));
    }
    if bytes.len() > MAX_PROBE_BINARY_BYTES {
        return Err(CoreError::Capture(format!(
            "local eBPF probe '{}' exceeds max size ({} > {MAX_PROBE_BINARY_BYTES} bytes)",
            local_probe.display(),
            bytes.len()
        )));
    }

    let safe_tag = sanitize_session_tag(session_tag);
    let remote_path = format!("/dev/shm/.wirefin-ebpf-{safe_tag}");
    let quoted_path = posix_shell_quote(&remote_path);

    // Fast path: stream the entire binary in ONE compressed SSH stdin pipe (~0.2s vs ~8s chunked).
    let single_shot_cmd = format!(
        "umask 077 && cat > {quoted_path} && chmod 700 {quoted_path} && wc -c < {quoted_path}"
    );
    if let Some(res) =
        transport.exec_with_stdin(target, auth, &single_shot_cmd, &bytes, INJECT_CMD_TIMEOUT)?
    {
        match res {
            (0, stdout, _) => {
                let remote_len = stdout.trim().parse::<usize>().unwrap_or(0);
                if remote_len != bytes.len() {
                    cleanup_remote_temp_file(transport, target, auth, &remote_path);
                    return Err(CoreError::Capture(format!(
                        "eBPF probe size mismatch on remote '{remote_path}': expected {} bytes, got {remote_len}",
                        bytes.len()
                    )));
                }
                return Ok(remote_path);
            }
            (c, _, e) => {
                cleanup_remote_temp_file(transport, target, auth, &remote_path);
                return Err(CoreError::Capture(format!(
                    "failed streaming eBPF probe to '{remote_path}': {}",
                    if e.trim().is_empty() {
                        format!("exit status {c}")
                    } else {
                        e.trim().to_string()
                    }
                )));
            }
        }
    }

    // Fallback for transports without raw stdin streaming (e.g. unit-test mocks):
    // initialize empty file with restrictive permissions.
    let init_cmd = format!("umask 077 && : > {quoted_path}");
    let (code, _out, err) = transport.exec_once(target, auth, &init_cmd, INJECT_CMD_TIMEOUT)?;
    if code != 0 {
        return Err(CoreError::Capture(format!(
            "failed to initialize remote RAM probe '{remote_path}': {}",
            if err.trim().is_empty() {
                format!("exit status {code}")
            } else {
                err.trim().to_string()
            }
        )));
    }

    // Stream chunks of raw bytes (multiple of 3) so each base64 chunk decodes independently.
    for (idx, chunk) in bytes.chunks(INJECT_RAW_CHUNK_BYTES).enumerate() {
        let b64 = encode_base64(chunk);
        let cmd = format!("printf '%s' '{b64}' | base64 -d >> {quoted_path}");
        let res = transport.exec_once(target, auth, &cmd, INJECT_CMD_TIMEOUT);
        match res {
            Ok((0, _, _)) => {}
            Ok((c, _, e)) => {
                cleanup_remote_temp_file(transport, target, auth, &remote_path);
                return Err(CoreError::Capture(format!(
                    "failed transferring eBPF probe chunk {idx} to '{remote_path}': {}",
                    if e.trim().is_empty() {
                        format!("exit status {c}")
                    } else {
                        e.trim().to_string()
                    }
                )));
            }
            Err(e) => {
                cleanup_remote_temp_file(transport, target, auth, &remote_path);
                return Err(e);
            }
        }
    }

    // Finalize executable mode and verify exact byte length.
    let verify_cmd = format!("chmod 700 {quoted_path} && wc -c < {quoted_path}");
    match transport.exec_once(target, auth, &verify_cmd, INJECT_CMD_TIMEOUT) {
        Ok((0, stdout, _)) => {
            let remote_len = stdout.trim().parse::<usize>().unwrap_or(0);
            if remote_len != bytes.len() {
                cleanup_remote_temp_file(transport, target, auth, &remote_path);
                return Err(CoreError::Capture(format!(
                    "eBPF probe size mismatch on remote '{remote_path}': expected {} bytes, got {remote_len}",
                    bytes.len()
                )));
            }
        }
        Ok((c, _, e)) => {
            cleanup_remote_temp_file(transport, target, auth, &remote_path);
            return Err(CoreError::Capture(format!(
                "failed to finalize remote eBPF probe '{remote_path}': {}",
                if e.trim().is_empty() {
                    format!("exit status {c}")
                } else {
                    e.trim().to_string()
                }
            )));
        }
        Err(e) => {
            cleanup_remote_temp_file(transport, target, auth, &remote_path);
            return Err(e);
        }
    }

    Ok(remote_path)
}

/// Best-effort deletion of a temporary remote file (e.g. injected `/dev/shm` probe).
pub fn cleanup_remote_temp_file(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
    remote_path: &str,
) {
    let quoted = posix_shell_quote(remote_path);
    let cmd = format!("rm -f {quoted}");
    let _ = transport.exec_once(target, auth, &cmd, Duration::from_secs(10));
}

/// Line-buffered SSH `stderr` router isolating TLS keylog secrets from diagnostic tails.
///
/// Security invariant: any line prefixed with `WF_KEYLOG:` is routed exclusively into
/// `keylog_queue` and NEVER appended to `stderr_tail`.
#[derive(Debug, Default)]
pub struct StderrKeylogRouter {
    line_buf: Vec<u8>,
}

impl StderrKeylogRouter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes an incoming byte chunk from SSH `stderr`, processing complete lines.
    pub fn push_chunk(
        &mut self,
        chunk: &[u8],
        stderr_tail: &Arc<Mutex<String>>,
        keylog_queue: &Arc<Mutex<VecDeque<String>>>,
        ebpf_status: &Arc<Mutex<Option<String>>>,
    ) {
        self.line_buf.extend_from_slice(chunk);
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.line_buf.drain(..=pos).collect();
            self.route_line(&line_bytes, stderr_tail, keylog_queue, ebpf_status);
        }
        // Guard against unbounded memory growth if a remote process never emits '\n'.
        if self.line_buf.len() > 64 * 1024 {
            let overflow = std::mem::take(&mut self.line_buf);
            self.route_line(&overflow, stderr_tail, keylog_queue, ebpf_status);
        }
    }

    /// Flushes any trailing partial line when the `stderr` pipe closes.
    pub fn flush(
        &mut self,
        stderr_tail: &Arc<Mutex<String>>,
        keylog_queue: &Arc<Mutex<VecDeque<String>>>,
        ebpf_status: &Arc<Mutex<Option<String>>>,
    ) {
        if !self.line_buf.is_empty() {
            let remaining = std::mem::take(&mut self.line_buf);
            self.route_line(&remaining, stderr_tail, keylog_queue, ebpf_status);
        }
    }

    fn route_line(
        &self,
        raw: &[u8],
        stderr_tail: &Arc<Mutex<String>>,
        keylog_queue: &Arc<Mutex<VecDeque<String>>>,
        ebpf_status: &Arc<Mutex<Option<String>>>,
    ) {
        let text = String::from_utf8_lossy(raw);
        let stripped = text.trim_end_matches(&['\r', '\n'][..]);
        if let Some(secret) = stripped.strip_prefix(WF_KEYLOG_PREFIX) {
            let trimmed = secret.trim();
            if !trimmed.is_empty()
                && let Ok(mut q) = keylog_queue.lock()
            {
                if q.len() >= MAX_KEYLOG_QUEUE_LINES {
                    q.pop_front();
                }
                q.push_back(trimmed.to_string());
            }
            return;
        }
        if let Some(status) = stripped.strip_prefix(WF_EBPF_STATUS_PREFIX) {
            let trimmed = status.trim();
            if !trimmed.is_empty() {
                if let Ok(mut st) = ebpf_status.lock() {
                    let keep_existing_err = st.as_deref().is_some_and(|cur| {
                        cur.starts_with("ERROR:") && !trimmed.starts_with("ready")
                    });
                    if !keep_existing_err {
                        *st = Some(trimmed.to_string());
                    }
                }
                if trimmed.starts_with("ERROR:") || trimmed.starts_with("warn ") {
                    append_stderr_tail(stderr_tail, trimmed.as_bytes());
                    append_stderr_tail(stderr_tail, b"\n");
                }
            }
            return;
        }
        if let Some(err_msg) = stripped.strip_prefix("error:") {
            let msg = err_msg.trim();
            if !msg.is_empty()
                && let Ok(mut st) = ebpf_status.lock()
            {
                *st = Some(format!("ERROR:{msg}"));
            }
        }
        append_stderr_tail(stderr_tail, raw);
    }
}

fn append_stderr_tail(tail: &Arc<Mutex<String>>, chunk: &[u8]) {
    if let Ok(mut s) = tail.lock() {
        let text = String::from_utf8_lossy(chunk);
        s.push_str(&text);
        if s.len() > STDERR_TAIL_CAP {
            let mut cut = s.len() - STDERR_TAIL_CAP;
            while !s.is_char_boundary(cut) {
                cut += 1;
            }
            s.drain(..cut);
        }
    }
}

/// Builds a strict POSIX `sh` command that multiplexes `tcpdump`/`dumpcap` (`stdout`)
/// alongside a background eBPF TLS keylog probe (`stderr` prefixed `WF_KEYLOG:`).
pub fn build_remote_ebpf_capture_command(
    config: &RemoteCaptureConfig,
    has_sudo_password: bool,
    engine: EbpfEngineKind,
    engine_bin: &str,
    temp_cleanup_path: Option<&str>,
) -> Result<String, CoreError> {
    let ifaces = validate_and_parse_remote_ifaces(&config.iface)?;
    // `tcpdump` accepts only a single `-i`; `dumpcap` accepts repeated `-i` flags.
    let tcpdump_iface_flag = format!("-i {}", posix_shell_quote(&ifaces[0]));
    let dumpcap_iface_flags = ifaces
        .iter()
        .map(|iface| format!("-i {}", posix_shell_quote(iface)))
        .collect::<Vec<_>>()
        .join(" ");
    let target_proc = validate_target_proc(&config.ebpf_tls.target_proc)?;
    let quoted_bpf = posix_shell_quote(config.bpf_filter.trim());
    let quoted_engine_bin = posix_shell_quote(engine_bin);
    let snaplen = config.snaplen.max(64);
    let timeout_secs = config.ebpf_tls.effective_timeout_secs();
    let count_flag = config
        .max_packets
        .map(|n| format!(" -c {n}"))
        .unwrap_or_default();
    let ssh_port = config.target.port.unwrap_or(22);

    let privilege_snippet = if has_sudo_password {
        // Read password ONCE from stdin, prime sudo timestamp, then clear WF_PW immediately.
        "IFS= read -r WF_PW; printf '%s\\n' \"$WF_PW\" | sudo -S -p '' -v >/dev/null 2>&1 || true; unset WF_PW; WF_SUDO=\"sudo -n\"".to_string()
    } else {
        match config.privilege_mode {
            RemotePrivilegeMode::Direct => "WF_SUDO=\"\"".to_string(),
            RemotePrivilegeMode::Sudo => "WF_SUDO=\"sudo -n\"".to_string(),
            RemotePrivilegeMode::Auto => "if [ \"$(id -u)\" = \"0\" ]; then WF_SUDO=\"\"; \
elif sudo -n true 2>/dev/null; then WF_SUDO=\"sudo -n\"; \
else WF_SUDO=\"\"; fi"
                .to_string(),
        }
    };

    let filter_snippet = if config.exclude_ssh_session {
        format!(
            "WF_USER_BPF={quoted_bpf}; \
WF_EXCL=\"not (tcp and port {ssh_port})\"; \
if [ -n \"$SSH_CONNECTION\" ]; then \
set -- $SSH_CONNECTION; \
if [ \"$#\" -ge 4 ]; then \
WF_EXCL=\"not (tcp and ((src host $1 and src port $2 and dst host $3 and dst port $4) or (src host $3 and src port $4 and dst host $1 and dst port $2)))\"; \
fi; \
fi; \
if [ -n \"$WF_USER_BPF\" ] && [ -n \"$WF_EXCL\" ]; then \
WF_BPF=\"($WF_USER_BPF) and ($WF_EXCL)\"; \
elif [ -n \"$WF_USER_BPF\" ]; then \
WF_BPF=\"$WF_USER_BPF\"; \
else \
WF_BPF=\"$WF_EXCL\"; \
fi"
        )
    } else {
        format!("WF_BPF={quoted_bpf}")
    };

    let tmp_bin_assign = match temp_cleanup_path {
        Some(p) => format!("WF_TMP_BIN={}", posix_shell_quote(p)),
        None => "WF_TMP_BIN=\"\"".to_string(),
    };

    let proc_is_pid = !target_proc.is_empty() && target_proc.bytes().all(|b| b.is_ascii_digit());
    let ebpf_launch = match engine {
        EbpfEngineKind::RemoteWirefinEbpf | EbpfEngineKind::InjectedWirefinEbpf => {
            let proc_arg = if target_proc.is_empty() {
                String::new()
            } else if proc_is_pid {
                format!(" --pid {target_proc}")
            } else {
                format!(" --comm {}", posix_shell_quote(target_proc))
            };
            format!(
                "WF_TIMEOUT_CMD=\"\"; \
if command -v timeout >/dev/null 2>&1; then WF_TIMEOUT_CMD=\"timeout {timeout_secs}\"; fi; \
$WF_SUDO $WF_TIMEOUT_CMD {quoted_engine_bin} --format wirefin --stack {stack} --timeout {timeout_secs}{proc_arg} >&2 & \
WF_EBPF_PID=$!; \
printf 'WF_EBPF_STATUS:started:{label}\\n' >&2",
                stack = config.ebpf_tls.stack.as_str(),
                label = engine.label()
            )
        }
        EbpfEngineKind::RemoteEcapture => {
            let subcmd = match config.ebpf_tls.stack {
                EbpfTlsStack::GoTls => "gotls",
                EbpfTlsStack::Auto | EbpfTlsStack::OpenSsl => "tls",
            };
            let pid_arg = if proc_is_pid {
                format!(" -p {target_proc}")
            } else {
                String::new()
            };
            format!(
                "WF_FIFO=\"/dev/shm/.wf-kl-$$\"; \
rm -f \"$WF_FIFO\"; \
mkfifo -m 600 \"$WF_FIFO\" && \
(while IFS= read -r WF_L; do printf 'WF_KEYLOG:%s\\n' \"$WF_L\" >&2; done < \"$WF_FIFO\") & \
WF_FIFO_PID=$!; \
WF_TIMEOUT_CMD=\"\"; \
if command -v timeout >/dev/null 2>&1; then WF_TIMEOUT_CMD=\"timeout {timeout_secs}\"; fi; \
$WF_SUDO $WF_TIMEOUT_CMD {quoted_engine_bin} {subcmd} -m keylog --keylogfile \"$WF_FIFO\"{pid_arg} >/dev/null 2>&2 & \
WF_EBPF_PID=$!; \
printf 'WF_EBPF_STATUS:attached:ecapture\\n' >&2; \
printf 'WF_EBPF_STATUS:started:{label}\\n' >&2",
                label = engine.label()
            )
        }
    };

    // Note: intentionally do NOT `exec` tcpdump/dumpcap so the POSIX trap ALWAYS cleans up
    // the background eBPF process, FIFO, and injected /dev/shm binary when SSH exits.
    let cmd = format!(
        "WF_EBPF_PID=\"\"; WF_FIFO_PID=\"\"; WF_FIFO=\"\"; {tmp_bin_assign}; \
WF_CLEANUP() {{ \
if [ -n \"$WF_EBPF_PID\" ]; then kill \"$WF_EBPF_PID\" 2>/dev/null || true; fi; \
if [ -n \"$WF_FIFO_PID\" ]; then kill \"$WF_FIFO_PID\" 2>/dev/null || true; fi; \
if [ -n \"$WF_FIFO\" ]; then rm -f \"$WF_FIFO\" 2>/dev/null || true; fi; \
if [ -n \"$WF_TMP_BIN\" ]; then rm -f \"$WF_TMP_BIN\" 2>/dev/null || true; fi; \
}}; \
trap WF_CLEANUP EXIT INT TERM HUP; \
WF_TOOL=tcpdump; \
WF_BIN=$(command -v tcpdump 2>/dev/null || true); \
if [ -z \"$WF_BIN\" ] && [ -x /usr/sbin/tcpdump ]; then WF_BIN=/usr/sbin/tcpdump; fi; \
if [ -z \"$WF_BIN\" ] && [ -x /sbin/tcpdump ]; then WF_BIN=/sbin/tcpdump; fi; \
if [ -z \"$WF_BIN\" ]; then WF_BIN=$(command -v dumpcap 2>/dev/null || true); WF_TOOL=dumpcap; fi; \
if [ -z \"$WF_BIN\" ]; then echo 'wirefin: neither tcpdump nor dumpcap found on remote host' >&2; exit 127; fi; \
WF_NICE=\"\"; if command -v nice >/dev/null 2>&1; then WF_NICE=\"nice -n 10\"; fi; \
{privilege_snippet}; \
{filter_snippet}; \
{ebpf_launch}; \
if [ \"$WF_TOOL\" = \"tcpdump\" ]; then \
if [ -n \"$WF_BPF\" ]; then \
$WF_NICE $WF_SUDO \"$WF_BIN\" -U -n -w - -s {snaplen}{count_flag} {tcpdump_iface_flag} \"$WF_BPF\"; \
else \
$WF_NICE $WF_SUDO \"$WF_BIN\" -U -n -w - -s {snaplen}{count_flag} {tcpdump_iface_flag}; \
fi; \
else \
if [ -n \"$WF_BPF\" ]; then \
$WF_NICE $WF_SUDO \"$WF_BIN\" -q -w - -s {snaplen}{count_flag} {dumpcap_iface_flags} -f \"$WF_BPF\"; \
else \
$WF_NICE $WF_SUDO \"$WF_BIN\" -q -w - -s {snaplen}{count_flag} {dumpcap_iface_flags}; \
fi; \
fi; \
WF_RC=$?; WF_CLEANUP; exit $WF_RC"
    );

    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kernel_version_checks_minimum_5_8() {
        assert!(!parse_kernel_version_ok(""));
        assert!(!parse_kernel_version_ok("4.19.0-21-amd64"));
        assert!(!parse_kernel_version_ok("5.4.0-150-generic"));
        assert!(!parse_kernel_version_ok("5.7.19"));
        assert!(parse_kernel_version_ok("5.8.0-63-generic"));
        assert!(parse_kernel_version_ok("5.15.0-91-generic"));
        assert!(parse_kernel_version_ok("6.1.0-18-amd64"));
        assert!(parse_kernel_version_ok("6.8.12-arch1-1"));
        assert!(parse_kernel_version_ok("7.0.0"));
    }

    #[test]
    fn validate_target_proc_rejects_shell_injection() {
        assert_eq!(validate_target_proc("").unwrap(), "");
        assert_eq!(validate_target_proc("nginx").unwrap(), "nginx");
        assert_eq!(validate_target_proc("12345").unwrap(), "12345");
        assert_eq!(
            validate_target_proc("my-app_v2.1:main").unwrap(),
            "my-app_v2.1:main"
        );
        assert!(validate_target_proc("nginx; id").is_err());
        assert!(validate_target_proc("$(whoami)").is_err());
        assert!(validate_target_proc("nginx'").is_err());
        assert!(validate_target_proc("nginx|cat").is_err());
        assert!(validate_target_proc(&"a".repeat(65)).is_err());
    }

    #[test]
    fn stderr_keylog_router_isolates_secrets_across_chunk_boundaries() {
        let mut router = StderrKeylogRouter::new();
        let stderr_tail = Arc::new(Mutex::new(String::new()));
        let keylog_queue = Arc::new(Mutex::new(VecDeque::new()));
        let ebpf_status = Arc::new(Mutex::new(None));

        let secret = "CLIENT_RANDOM aabbcc ddeeff112233";
        let chunks: [&[u8]; 5] = [
            b"tcpdump: listening on eth0\nWF_KEY",
            b"LOG:CLIENT_RANDOM aabbcc ",
            b"ddeeff112233\nWF_EBPF_STATUS:att",
            b"ached:wirefin-ebpf\nWF_EBPF_STATUS:ERROR:uprobe failed\n",
            b"WF_KEYLOG:SERVER_HANDSHAKE_TRAFFIC_SECRET aa bb",
        ];
        for c in chunks {
            router.push_chunk(c, &stderr_tail, &keylog_queue, &ebpf_status);
        }
        router.flush(&stderr_tail, &keylog_queue, &ebpf_status);

        let tail = stderr_tail.lock().unwrap().clone();
        assert!(!tail.contains("WF_KEYLOG"));
        assert!(!tail.contains(secret));
        assert!(!tail.contains("SERVER_HANDSHAKE_TRAFFIC_SECRET"));
        assert!(tail.contains("tcpdump: listening on eth0"));
        assert!(tail.contains("ERROR:uprobe failed"));

        let keys: Vec<String> = keylog_queue.lock().unwrap().iter().cloned().collect();
        assert_eq!(
            keys,
            vec![
                secret.to_string(),
                "SERVER_HANDSHAKE_TRAFFIC_SECRET aa bb".to_string()
            ]
        );
        assert_eq!(
            ebpf_status.lock().unwrap().as_deref(),
            Some("ERROR:uprobe failed")
        );
    }

    #[test]
    fn encode_base64_matches_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    struct RecordingTransport {
        commands: Mutex<Vec<String>>,
        fail_on_call: Option<usize>,
        reported_size: Option<usize>,
    }

    impl RemoteExecTransport for RecordingTransport {
        fn exec_once(
            &self,
            _target: &SshTargetConfig,
            _auth: &SshRuntimeAuth,
            remote_command: &str,
            _timeout: Duration,
        ) -> Result<(i32, String, String), CoreError> {
            let mut cmds = self.commands.lock().unwrap();
            let idx = cmds.len();
            cmds.push(remote_command.to_string());
            if self.fail_on_call == Some(idx) {
                return Ok((1, String::new(), "permission denied".to_string()));
            }
            if remote_command.contains("wc -c") {
                let sz = self.reported_size.unwrap_or(0);
                return Ok((0, format!("{sz}\n"), String::new()));
            }
            Ok((0, String::new(), String::new()))
        }

        fn spawn_capture_stream(
            &self,
            _target: &SshTargetConfig,
            _auth: &SshRuntimeAuth,
            _remote_command: &str,
            _initial_stdin: Option<String>,
        ) -> Result<crate::remote::RemoteCaptureStream, CoreError> {
            Err(CoreError::Capture("unused".into()))
        }
    }

    #[test]
    fn inject_ebpf_probe_to_shm_transfers_chunks_and_cleans_up_on_error() {
        let dir = std::env::temp_dir().join(format!("wirefin-ebpf-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let probe_path = dir.join("wirefin-ebpf-linux-x86_64");
        let payload = vec![0x7fu8; INJECT_RAW_CHUNK_BYTES + 17];
        fs::write(&probe_path, &payload).unwrap();

        let target = SshTargetConfig::parse_target_spec("root@10.0.0.1");
        let auth = SshRuntimeAuth::default();

        // Success case: init + 2 chunks + chmod/wc verify
        let ok_transport = RecordingTransport {
            commands: Mutex::new(Vec::new()),
            fail_on_call: None,
            reported_size: Some(payload.len()),
        };
        let remote_path =
            inject_ebpf_probe_to_shm(&ok_transport, &target, &auth, &probe_path, "abc!123")
                .unwrap();
        assert_eq!(remote_path, "/dev/shm/.wirefin-ebpf-abc123");
        let cmds = ok_transport.commands.lock().unwrap();
        assert_eq!(cmds.len(), 4);
        assert!(cmds[0].contains(": > '/dev/shm/.wirefin-ebpf-abc123'"));
        assert!(cmds[1].contains("base64 -d >> '/dev/shm/.wirefin-ebpf-abc123'"));
        assert!(cmds[2].contains("base64 -d >> '/dev/shm/.wirefin-ebpf-abc123'"));
        assert!(cmds[3].contains("chmod 700 '/dev/shm/.wirefin-ebpf-abc123'"));

        // Failure case: chunk 1 fails -> best-effort rm -f issued
        let fail_transport = RecordingTransport {
            commands: Mutex::new(Vec::new()),
            fail_on_call: Some(2),
            reported_size: Some(payload.len()),
        };
        let err =
            inject_ebpf_probe_to_shm(&fail_transport, &target, &auth, &probe_path, "fail_tag")
                .unwrap_err();
        assert!(err.to_string().contains("permission denied"));
        let fail_cmds = fail_transport.commands.lock().unwrap();
        assert!(
            fail_cmds
                .last()
                .unwrap()
                .contains("rm -f '/dev/shm/.wirefin-ebpf-fail_tag'")
        );

        let _ = fs::remove_file(&probe_path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn build_remote_ebpf_capture_command_supports_wirefin_and_ecapture_with_trap() {
        let mut cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("ops@10.0.0.5"),
            iface: "eth0".into(),
            ..RemoteCaptureConfig::default()
        };
        cfg.ebpf_tls.enabled = true;
        cfg.ebpf_tls.target_proc = "nginx".into();
        cfg.ebpf_tls.timeout_secs = 120;

        let cmd = build_remote_ebpf_capture_command(
            &cfg,
            true,
            EbpfEngineKind::InjectedWirefinEbpf,
            "/dev/shm/.wirefin-ebpf-test",
            Some("/dev/shm/.wirefin-ebpf-test"),
        )
        .unwrap();
        assert!(cmd.contains("IFS= read -r WF_PW"));
        assert!(cmd.contains("unset WF_PW"));
        assert!(cmd.contains("trap WF_CLEANUP EXIT INT TERM HUP"));
        assert!(cmd.contains("--format wirefin --stack auto --timeout 120 --comm 'nginx'"));
        assert!(cmd.contains("WF_EBPF_STATUS:started:wirefin-ebpf-shm"));
        assert!(cmd.contains("WF_TMP_BIN='/dev/shm/.wirefin-ebpf-test'"));
        assert!(cmd.contains("nice -n 10"));
        assert!(cmd.contains("not (tcp and port 22)"));
        assert!(!cmd.contains("exec $WF_SUDO"));

        cfg.ebpf_tls.stack = EbpfTlsStack::GoTls;
        cfg.ebpf_tls.target_proc = "4321".into();
        let ecap_cmd = build_remote_ebpf_capture_command(
            &cfg,
            false,
            EbpfEngineKind::RemoteEcapture,
            "/usr/local/bin/ecapture",
            None,
        )
        .unwrap();
        assert!(ecap_cmd.contains("mkfifo -m 600"));
        assert!(ecap_cmd.contains("gotls -m keylog --keylogfile \"$WF_FIFO\" -p 4321"));
        assert!(ecap_cmd.contains("WF_EBPF_STATUS:attached:ecapture"));
    }

    #[test]
    fn inject_ebpf_probe_to_shm_prefers_single_shot_stdin_stream() {
        struct StdinStreamTransport {
            received: Mutex<Vec<u8>>,
            cmds: Mutex<Vec<String>>,
        }
        impl RemoteExecTransport for StdinStreamTransport {
            fn exec_once(
                &self,
                _target: &SshTargetConfig,
                _auth: &SshRuntimeAuth,
                _remote_command: &str,
                _timeout: Duration,
            ) -> Result<(i32, String, String), CoreError> {
                panic!("exec_once should not be called when exec_with_stdin succeeds");
            }
            fn exec_with_stdin(
                &self,
                _target: &SshTargetConfig,
                _auth: &SshRuntimeAuth,
                remote_command: &str,
                stdin_bytes: &[u8],
                _timeout: Duration,
            ) -> Result<Option<(i32, String, String)>, CoreError> {
                self.cmds.lock().unwrap().push(remote_command.to_string());
                *self.received.lock().unwrap() = stdin_bytes.to_vec();
                Ok(Some((0, format!("{}\n", stdin_bytes.len()), String::new())))
            }
            fn spawn_capture_stream(
                &self,
                _target: &SshTargetConfig,
                _auth: &SshRuntimeAuth,
                _remote_command: &str,
                _initial_stdin: Option<String>,
            ) -> Result<crate::remote::RemoteCaptureStream, CoreError> {
                Err(CoreError::Capture("unused".into()))
            }
        }

        let dir =
            std::env::temp_dir().join(format!("wirefin-ebpf-stream-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let probe_path = dir.join("wirefin-ebpf-linux-x86_64");
        let payload = vec![0xab; 100_000];
        fs::write(&probe_path, &payload).unwrap();

        let transport = StdinStreamTransport {
            received: Mutex::new(Vec::new()),
            cmds: Mutex::new(Vec::new()),
        };
        let target = SshTargetConfig::parse_target_spec("root@10.0.0.1");
        let auth = SshRuntimeAuth::default();
        let remote =
            inject_ebpf_probe_to_shm(&transport, &target, &auth, &probe_path, "fast1").unwrap();
        assert_eq!(remote, "/dev/shm/.wirefin-ebpf-fast1");
        assert_eq!(transport.cmds.lock().unwrap().len(), 1);
        assert_eq!(transport.received.lock().unwrap().len(), payload.len());

        let _ = fs::remove_file(&probe_path);
        let _ = fs::remove_dir(&dir);
    }
}
