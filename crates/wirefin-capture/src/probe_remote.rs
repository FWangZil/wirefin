//! Remote SSH `/dev/shm` orchestration for `wirefin-probe` (Plan 2 edge dissection).
//!
//! Pure `std` implementation (zero external crates, `#![forbid(unsafe_code)]` compatible).
//! Reuses the same single-SSH compressed stdin upload and `/dev/shm` auto-cleanup trap pattern
//! as `ebpf_remote`, keeping remote disk untouched and separating `tcpdump`/`dumpcap` PCAP input
//! (written into a `0600` `/dev/shm` FIFO) from the bidirectional `WFP1` control channel on SSH
//! `stdin`/`stdout`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use wirefin_core::CoreError;

#[cfg(feature = "ebpf-remote")]
use crate::ebpf_remote::{MAX_PROBE_BINARY_BYTES, encode_base64, sanitize_session_tag};
use crate::remote::{
    RemoteCaptureConfig, RemoteDuplexStream, RemoteExecTransport, RemotePrivilegeMode,
    SshRuntimeAuth, SshTargetConfig, posix_shell_quote, validate_and_parse_remote_ifaces,
};

const EDGE_PROBE_UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const EDGE_PROBE_MAX_BYTES: usize = {
    #[cfg(feature = "ebpf-remote")]
    {
        MAX_PROBE_BINARY_BYTES
    }
    #[cfg(not(feature = "ebpf-remote"))]
    {
        32 * 1024 * 1024
    }
};
const EDGE_PROBE_RAW_CHUNK: usize = 24_576;

/// Standard remote installation target used only when the user explicitly installs `wirefin-probe`.
pub const REMOTE_EDGE_PROBE_INSTALL_PATH: &str = "/usr/local/bin/wirefin-probe";

/// Configuration for Plan 2 edge-dissection probe capture over SSH (`WFP1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEdgeProbeConfig {
    pub enabled: bool,
    /// `"auto" | "full" | "anomaly" | "events_only"`.
    pub mode: String,
    pub ring_mb: Option<usize>,
    pub timeout_secs: u32,
    pub auto_inject: bool,
    pub local_probe_override: Option<PathBuf>,
}

impl Default for RemoteEdgeProbeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "auto".to_string(),
            ring_mb: None,
            timeout_secs: 300,
            auto_inject: true,
            local_probe_override: None,
        }
    }
}

impl RemoteEdgeProbeConfig {
    pub fn normalized_mode(&self) -> &'static str {
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "full" => "full",
            "anomaly" => "anomaly",
            "events_only" | "events" | "events-only" => "events_only",
            _ => "auto",
        }
    }

    pub fn effective_timeout_secs(&self) -> u32 {
        self.timeout_secs.clamp(30, 3600)
    }
}

/// Discovered remote readiness for `wirefin-probe`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteEdgeProbeCapability {
    pub is_linux: bool,
    pub arch: String,
    pub remote_probe_path: Option<String>,
    pub remote_probe_version: Option<String>,
    pub shm_writable: bool,
}

/// Active launched edge-probe SSH duplex session.
pub struct LaunchedEdgeProbeSession {
    pub duplex: RemoteDuplexStream,
    pub probe_path: String,
    pub injected_temp_bin: bool,
}

fn edge_probe_filenames_for_arch(arch: &str) -> Vec<String> {
    let lower = arch.trim().to_ascii_lowercase();
    let norm = match lower.as_str() {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        other => other,
    };
    vec![
        format!("wirefin-probe-linux-{norm}"),
        format!("wirefin-probe-{norm}"),
    ]
}

/// Locates a local static Linux `wirefin-probe` binary matching remote `arch`.
pub fn discover_local_edge_probe(arch: &str, override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_path
        && p.is_file()
    {
        return Some(p.to_path_buf());
    }

    let names = edge_probe_filenames_for_arch(arch);

    if let Some(dir) = std::env::var_os("WIREFIN_EDGE_PROBE_DIR")
        && !dir.is_empty()
    {
        let dir_path = PathBuf::from(dir);
        for name in &names {
            let candidate = dir_path.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        let fallback = dir_path.join("wirefin-probe");
        if fallback.is_file() {
            return Some(fallback);
        }
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let mut search_dirs = Vec::new();
        if let Some(parent) = exe_dir.parent() {
            search_dirs.push(parent.join("Resources").join("probe"));
            search_dirs.push(parent.join("share").join("wirefin").join("probe"));
        }
        search_dirs.push(exe_dir.join("probe"));
        for dir in search_dirs {
            for name in &names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    let lower = arch.trim().to_ascii_lowercase();
    let norm = match lower.as_str() {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        other => other,
    };
    let dev_candidate = PathBuf::from("target")
        .join("probe")
        .join(norm)
        .join("wirefin-probe");
    if dev_candidate.is_file() {
        return Some(dev_candidate);
    }

    None
}

/// Probes remote OS, CPU arch, pre-installed `wirefin-probe`, and `/dev/shm` writability.
pub fn probe_remote_edge_support(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
) -> Result<RemoteEdgeProbeCapability, CoreError> {
    let cmd = "printf 'OS=%s\\n' \"$(uname -s 2>/dev/null)\"; \
printf 'ARCH=%s\\n' \"$(uname -m 2>/dev/null)\"; \
WF_PB=$(command -v wirefin-probe 2>/dev/null || true); \
if [ -z \"$WF_PB\" ] && [ -x /usr/local/bin/wirefin-probe ]; then WF_PB=/usr/local/bin/wirefin-probe; fi; \
printf 'PROBE=%s\\n' \"$WF_PB\"; \
if [ -n \"$WF_PB\" ]; then printf 'VER=%s\\n' \"$(\"$WF_PB\" --version 2>/dev/null | head -n 1 || true)\"; fi; \
if [ -d /dev/shm ] && [ -w /dev/shm ]; then printf 'SHM=1\\n'; else printf 'SHM=0\\n'; fi";
    let (code, stdout, stderr) = transport.exec_once(target, auth, cmd, Duration::from_secs(10))?;
    if code != 0 {
        return Err(CoreError::Capture(format!(
            "remote edge-probe capability check failed: {}",
            if stderr.trim().is_empty() {
                format!("exit status {code}")
            } else {
                stderr.trim().to_string()
            }
        )));
    }
    let mut cap = RemoteEdgeProbeCapability::default();
    for line in stdout.lines() {
        if let Some(val) = line.strip_prefix("OS=") {
            cap.is_linux = val.trim().eq_ignore_ascii_case("linux");
        } else if let Some(val) = line.strip_prefix("ARCH=") {
            cap.arch = val.trim().to_string();
        } else if let Some(val) = line.strip_prefix("PROBE=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cap.remote_probe_path = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("VER=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cap.remote_probe_version = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("SHM=") {
            cap.shm_writable = val.trim() == "1";
        }
    }
    Ok(cap)
}

#[cfg(feature = "ebpf-remote")]
fn sanitize_tag(tag: &str) -> String {
    sanitize_session_tag(tag)
}

#[cfg(not(feature = "ebpf-remote"))]
fn sanitize_tag(tag: &str) -> String {
    let clean: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(40)
        .collect();
    if clean.is_empty() {
        "session".to_string()
    } else {
        clean
    }
}

#[cfg(not(feature = "ebpf-remote"))]
fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Streams a local static `wirefin-probe` binary into `/dev/shm/.wirefin-probe-<tag>` (`0700`).
pub fn upload_edge_probe_to_shm(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
    local_probe: &Path,
    session_tag: &str,
) -> Result<String, CoreError> {
    let bytes = fs::read(local_probe).map_err(|e| {
        CoreError::Capture(format!(
            "failed reading local edge probe '{}': {e}",
            local_probe.display()
        ))
    })?;
    if bytes.is_empty() || bytes.len() > EDGE_PROBE_MAX_BYTES {
        return Err(CoreError::Capture(format!(
            "local edge probe '{}' has invalid size ({} bytes)",
            local_probe.display(),
            bytes.len()
        )));
    }

    let safe_tag = sanitize_tag(session_tag);
    let remote_path = format!("/dev/shm/.wirefin-probe-{safe_tag}");
    let quoted_path = posix_shell_quote(&remote_path);

    let single_shot_cmd = format!(
        "umask 077 && cat > {quoted_path} && chmod 700 {quoted_path} && wc -c < {quoted_path}"
    );
    if let Some(res) = transport.exec_with_stdin(
        target,
        auth,
        &single_shot_cmd,
        &bytes,
        EDGE_PROBE_UPLOAD_TIMEOUT,
    )? {
        match res {
            (0, stdout, _) => {
                let remote_len = stdout.trim().parse::<usize>().unwrap_or(0);
                if remote_len != bytes.len() {
                    cleanup_temp_probe(transport, target, auth, &remote_path);
                    return Err(CoreError::Capture(format!(
                        "edge probe size mismatch on remote '{remote_path}': expected {}, got {remote_len}",
                        bytes.len()
                    )));
                }
                return Ok(remote_path);
            }
            (c, _, e) => {
                cleanup_temp_probe(transport, target, auth, &remote_path);
                return Err(CoreError::Capture(format!(
                    "failed streaming edge probe to '{remote_path}': {}",
                    if e.trim().is_empty() {
                        format!("exit status {c}")
                    } else {
                        e.trim().to_string()
                    }
                )));
            }
        }
    }

    // Fallback for transports without raw stdin streaming.
    let init_cmd = format!("umask 077 && : > {quoted_path}");
    let (code, _, err) = transport.exec_once(target, auth, &init_cmd, EDGE_PROBE_UPLOAD_TIMEOUT)?;
    if code != 0 {
        return Err(CoreError::Capture(format!(
            "failed initializing remote edge probe '{remote_path}': {}",
            err.trim()
        )));
    }
    for (idx, chunk) in bytes.chunks(EDGE_PROBE_RAW_CHUNK).enumerate() {
        let b64 = encode_base64(chunk);
        let cmd = format!("printf '%s' '{b64}' | base64 -d >> {quoted_path}");
        match transport.exec_once(target, auth, &cmd, EDGE_PROBE_UPLOAD_TIMEOUT) {
            Ok((0, _, _)) => {}
            Ok((c, _, e)) => {
                cleanup_temp_probe(transport, target, auth, &remote_path);
                return Err(CoreError::Capture(format!(
                    "failed uploading edge probe chunk {idx}: {}",
                    if e.trim().is_empty() {
                        format!("exit status {c}")
                    } else {
                        e.trim().to_string()
                    }
                )));
            }
            Err(e) => {
                cleanup_temp_probe(transport, target, auth, &remote_path);
                return Err(e);
            }
        }
    }
    let verify_cmd = format!("chmod 700 {quoted_path} && wc -c < {quoted_path}");
    let (code, stdout, stderr) =
        transport.exec_once(target, auth, &verify_cmd, EDGE_PROBE_UPLOAD_TIMEOUT)?;
    let remote_len = stdout.trim().parse::<usize>().unwrap_or(0);
    if code != 0 || remote_len != bytes.len() {
        cleanup_temp_probe(transport, target, auth, &remote_path);
        return Err(CoreError::Capture(format!(
            "failed finalizing edge probe '{remote_path}' (rc={code}, len={remote_len}, err={})",
            stderr.trim()
        )));
    }
    Ok(remote_path)
}

fn cleanup_temp_probe(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
    remote_path: &str,
) {
    let quoted = posix_shell_quote(remote_path);
    let _ = transport.exec_once(
        target,
        auth,
        &format!("rm -f {quoted}"),
        Duration::from_secs(10),
    );
}

/// Explicitly installs or upgrades `wirefin-probe` to `/usr/local/bin/wirefin-probe` over the
/// configured SSH channel. Only called on explicit user action (never during normal capture).
///
/// Uses compressed stdin upload into `/dev/shm` first, then atomically installs to
/// `/usr/local/bin/wirefin-probe` (`0755`), using `sudo -S` via stdin when non-root and
/// `auth.sudo_password` is provided, and verifies `--version` before returning.
pub fn install_remote_edge_probe(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
    privilege_mode: RemotePrivilegeMode,
    local_override: Option<&Path>,
    session_tag: &str,
) -> Result<(String, String), CoreError> {
    let cap = probe_remote_edge_support(transport, target, auth)?;
    if !cap.is_linux {
        return Err(CoreError::Capture(
            "wirefin-probe installation requires a Linux remote host".to_string(),
        ));
    }
    let local_bin = discover_local_edge_probe(&cap.arch, local_override).ok_or_else(|| {
        CoreError::Capture(format!(
            "local wirefin-probe-linux-{} binary not found (build via ./scripts/build-probe.sh or download from Releases)",
            cap.arch
        ))
    })?;

    // Stage in /dev/shm when writable, otherwise /tmp.
    let staging_dir = if cap.shm_writable { "/dev/shm" } else { "/tmp" };
    let safe_tag = sanitize_tag(session_tag);
    let temp_path = format!("{staging_dir}/.wirefin-probe-install-{safe_tag}");
    let bytes = fs::read(&local_bin).map_err(|e| {
        CoreError::Capture(format!(
            "failed reading local edge probe '{}': {e}",
            local_bin.display()
        ))
    })?;
    if bytes.is_empty() || bytes.len() > EDGE_PROBE_MAX_BYTES {
        return Err(CoreError::Capture(format!(
            "local edge probe '{}' has invalid size ({} bytes)",
            local_bin.display(),
            bytes.len()
        )));
    }

    let q_tmp = posix_shell_quote(&temp_path);
    let upload_cmd = format!("umask 077 && cat > {q_tmp} && chmod 755 {q_tmp} && wc -c < {q_tmp}");
    let uploaded_ok = if let Some((code, stdout, stderr)) =
        transport.exec_with_stdin(target, auth, &upload_cmd, &bytes, EDGE_PROBE_UPLOAD_TIMEOUT)?
    {
        let len = stdout.trim().parse::<usize>().unwrap_or(0);
        if code != 0 || len != bytes.len() {
            cleanup_temp_probe(transport, target, auth, &temp_path);
            return Err(CoreError::Capture(format!(
                "failed staging wirefin-probe ({len}/{} bytes): {}",
                bytes.len(),
                stderr.trim()
            )));
        }
        true
    } else {
        false
    };
    if !uploaded_ok {
        let init_cmd = format!("umask 077 && : > {q_tmp}");
        let (c, _, e) = transport.exec_once(target, auth, &init_cmd, EDGE_PROBE_UPLOAD_TIMEOUT)?;
        if c != 0 {
            return Err(CoreError::Capture(format!(
                "failed staging wirefin-probe: {}",
                e.trim()
            )));
        }
        for chunk in bytes.chunks(EDGE_PROBE_RAW_CHUNK) {
            let b64 = encode_base64(chunk);
            let cmd = format!("printf '%s' '{b64}' | base64 -d >> {q_tmp}");
            let (rc, _, err) =
                transport.exec_once(target, auth, &cmd, EDGE_PROBE_UPLOAD_TIMEOUT)?;
            if rc != 0 {
                cleanup_temp_probe(transport, target, auth, &temp_path);
                return Err(CoreError::Capture(format!(
                    "failed uploading wirefin-probe chunk: {}",
                    err.trim()
                )));
            }
        }
    }

    let q_dest = posix_shell_quote(REMOTE_EDGE_PROBE_INSTALL_PATH);
    let has_sudo_pw = auth.sudo_password.is_some();
    let sudo_setup = build_install_sudo_snippet(privilege_mode, has_sudo_pw);
    let install_cmd = format!(
        "{sudo_setup}; \
$WF_SUDO mkdir -p /usr/local/bin && \
$WF_SUDO mv -f {q_tmp} {q_dest} && \
$WF_SUDO chmod 755 {q_dest} && \
{q_dest} --version"
    );

    let res = if has_sudo_pw {
        let pw_bytes = format!("{}\n", auth.sudo_password.as_deref().unwrap_or("")).into_bytes();
        match transport.exec_with_stdin(
            target,
            auth,
            &install_cmd,
            &pw_bytes,
            Duration::from_secs(20),
        )? {
            Some(r) => r,
            None => transport.exec_once(target, auth, &install_cmd, Duration::from_secs(20))?,
        }
    } else {
        transport.exec_once(target, auth, &install_cmd, Duration::from_secs(20))?
    };

    let (rc, stdout, stderr) = res;
    if rc != 0 {
        cleanup_temp_probe(transport, target, auth, &temp_path);
        return Err(CoreError::Capture(format!(
            "failed installing wirefin-probe to {REMOTE_EDGE_PROBE_INSTALL_PATH}: {}",
            if stderr.trim().is_empty() {
                format!("exit status {rc}")
            } else {
                stderr.trim().to_string()
            }
        )));
    }
    let version = stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
        .unwrap_or_else(|| "wirefin-probe".to_string());
    Ok((REMOTE_EDGE_PROBE_INSTALL_PATH.to_string(), version))
}

/// Explicitly uninstalls `/usr/local/bin/wirefin-probe` from the remote host over SSH.
pub fn uninstall_remote_edge_probe(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
    privilege_mode: RemotePrivilegeMode,
) -> Result<(), CoreError> {
    let q_dest = posix_shell_quote(REMOTE_EDGE_PROBE_INSTALL_PATH);
    let has_sudo_pw = auth.sudo_password.is_some();
    let sudo_setup = build_install_sudo_snippet(privilege_mode, has_sudo_pw);
    let cmd = format!("{sudo_setup}; $WF_SUDO rm -f {q_dest} && test ! -e {q_dest}");
    let res = if has_sudo_pw {
        let pw_bytes = format!("{}\n", auth.sudo_password.as_deref().unwrap_or("")).into_bytes();
        match transport.exec_with_stdin(target, auth, &cmd, &pw_bytes, Duration::from_secs(15))? {
            Some(r) => r,
            None => transport.exec_once(target, auth, &cmd, Duration::from_secs(15))?,
        }
    } else {
        transport.exec_once(target, auth, &cmd, Duration::from_secs(15))?
    };
    let (rc, _, stderr) = res;
    if rc != 0 {
        return Err(CoreError::Capture(format!(
            "failed uninstalling {REMOTE_EDGE_PROBE_INSTALL_PATH}: {}",
            if stderr.trim().is_empty() {
                format!("exit status {rc}")
            } else {
                stderr.trim().to_string()
            }
        )));
    }
    Ok(())
}

fn build_install_sudo_snippet(privilege_mode: RemotePrivilegeMode, has_sudo_pw: bool) -> String {
    match privilege_mode {
        RemotePrivilegeMode::Direct => "WF_SUDO=\"\"".to_string(),
        RemotePrivilegeMode::Sudo => {
            if has_sudo_pw {
                "WF_SUDO=\"sudo -S -p ''\"".to_string()
            } else {
                "WF_SUDO=\"sudo -n\"".to_string()
            }
        }
        RemotePrivilegeMode::Auto => {
            if has_sudo_pw {
                "if [ \"$(id -u)\" = \"0\" ] || [ -w /usr/local/bin ]; then WF_SUDO=\"\"; else WF_SUDO=\"sudo -S -p ''\"; fi".to_string()
            } else {
                "if [ \"$(id -u)\" = \"0\" ] || [ -w /usr/local/bin ]; then WF_SUDO=\"\"; elif sudo -n true 2>/dev/null; then WF_SUDO=\"sudo -n\"; else WF_SUDO=\"\"; fi".to_string()
            }
        }
    }
}

/// Builds the non-interactive POSIX shell command that pipes `tcpdump`/`dumpcap` into a `0600`
/// `/dev/shm` FIFO consumed by `wirefin-probe`, leaving SSH `stdin`/`stdout` strictly dedicated to
/// bidirectional `WFP1` control and compressed incremental event streaming.
///
/// When `has_sudo_password` is `true`, the client writes `sudo_password + "\n"` first before any
/// `WFP1` control frame; the shell reads that line once into memory for `sudo -S`.
#[allow(clippy::too_many_arguments)]
pub fn build_remote_edge_probe_command(
    config: &RemoteCaptureConfig,
    probe_cfg: &RemoteEdgeProbeConfig,
    probe_bin_path: &str,
    is_temp_bin: bool,
    has_sudo_password: bool,
    node_label: &str,
) -> Result<String, CoreError> {
    let ifaces = validate_and_parse_remote_ifaces(&config.iface)?;
    let tcpdump_iface_flag = format!("-i {}", posix_shell_quote(&ifaces[0]));
    let dumpcap_iface_flags = ifaces
        .iter()
        .map(|iface| format!("-i {}", posix_shell_quote(iface)))
        .collect::<Vec<_>>()
        .join(" ");
    let quoted_bpf = posix_shell_quote(config.bpf_filter.trim());
    let snaplen = config.snaplen.max(128);
    let count_flag = config
        .max_packets
        .map(|n| format!(" -c {n}"))
        .unwrap_or_default();
    let ssh_port = config.target.port.unwrap_or(22);
    let quoted_probe = posix_shell_quote(probe_bin_path);
    let quoted_node = posix_shell_quote(node_label);
    let mode = probe_cfg.normalized_mode();
    let ring_flag = probe_cfg
        .ring_mb
        .map(|mb| format!(" --ring-mb {}", mb.min(128)))
        .unwrap_or_default();
    let timeout_secs = probe_cfg.effective_timeout_secs();
    let tmp_bin_assign = if is_temp_bin {
        format!("WF_TMP_BIN={quoted_probe}")
    } else {
        "WF_TMP_BIN=\"\"".to_string()
    };

    let (pw_read_snippet, privilege_snippet) = match config.privilege_mode {
        RemotePrivilegeMode::Direct => ("", "WF_SUDO=\"\"".to_string()),
        RemotePrivilegeMode::Sudo => {
            if has_sudo_password {
                (
                    "IFS= read -r WF_PW || WF_PW=\"\"; ",
                    "WF_SUDO=\"sudo -S -p ''\"".to_string(),
                )
            } else {
                ("", "WF_SUDO=\"sudo -n\"".to_string())
            }
        }
        RemotePrivilegeMode::Auto => {
            if has_sudo_password {
                (
                    "IFS= read -r WF_PW || WF_PW=\"\"; ",
                    "if [ \"$(id -u)\" = \"0\" ]; then WF_SUDO=\"\"; \
else WF_SUDO=\"sudo -S -p ''\"; fi"
                        .to_string(),
                )
            } else {
                (
                    "",
                    "if [ \"$(id -u)\" = \"0\" ]; then WF_SUDO=\"\"; \
elif sudo -n true 2>/dev/null; then WF_SUDO=\"sudo -n\"; \
else WF_SUDO=\"\"; fi"
                        .to_string(),
                )
            }
        }
    };

    let feed_sudo_pw = if has_sudo_password {
        "printf '%s\\n' \"$WF_PW\" | "
    } else {
        ""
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

    let cmd = format!(
        "WF_CAP_PID=\"\"; WF_FIFO=\"\"; {tmp_bin_assign}; \
WF_CLEANUP() {{ \
if [ -n \"$WF_CAP_PID\" ]; then kill \"$WF_CAP_PID\" 2>/dev/null || true; fi; \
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
{pw_read_snippet}{privilege_snippet}; \
{filter_snippet}; \
WF_FIFO=\"/dev/shm/.wf-probe-fifo-$$\"; \
rm -f \"$WF_FIFO\"; \
mkfifo -m 600 \"$WF_FIFO\" || exit 1; \
if [ \"$WF_TOOL\" = \"tcpdump\" ]; then \
if [ -n \"$WF_BPF\" ]; then \
({feed_sudo_pw}$WF_NICE $WF_SUDO \"$WF_BIN\" -U -n -w - -s {snaplen}{count_flag} {tcpdump_iface_flag} \"$WF_BPF\" > \"$WF_FIFO\") & \
else \
({feed_sudo_pw}$WF_NICE $WF_SUDO \"$WF_BIN\" -U -n -w - -s {snaplen}{count_flag} {tcpdump_iface_flag} > \"$WF_FIFO\") & \
fi; \
else \
if [ -n \"$WF_BPF\" ]; then \
({feed_sudo_pw}$WF_NICE $WF_SUDO \"$WF_BIN\" -q -w - -s {snaplen}{count_flag} {dumpcap_iface_flags} -f \"$WF_BPF\" > \"$WF_FIFO\") & \
else \
({feed_sudo_pw}$WF_NICE $WF_SUDO \"$WF_BIN\" -q -w - -s {snaplen}{count_flag} {dumpcap_iface_flags} > \"$WF_FIFO\") & \
fi; \
fi; \
WF_CAP_PID=$!; \
unset WF_PW 2>/dev/null || true; \
$WF_NICE {quoted_probe} --input \"$WF_FIFO\" --node {quoted_node} --mode {mode}{ring_flag} --timeout-secs {timeout_secs}; \
WF_RC=$?; WF_CLEANUP; exit $WF_RC"
    );
    Ok(cmd)
}

/// Ensures a `wirefin-probe` binary is available on the remote host (reusing pre-installed binary
/// or ephemerally streaming into `/dev/shm`), then opens a bidirectional `WFP1` SSH stream.
pub fn start_remote_edge_probe_duplex(
    transport: &dyn RemoteExecTransport,
    config: &RemoteCaptureConfig,
    probe_cfg: &RemoteEdgeProbeConfig,
    auth: &SshRuntimeAuth,
    node_label: &str,
    session_tag: &str,
) -> Result<LaunchedEdgeProbeSession, CoreError> {
    let cap = probe_remote_edge_support(transport, &config.target, auth)?;
    if !cap.is_linux {
        return Err(CoreError::Capture(
            "wirefin-probe edge dissection requires a Linux remote host".to_string(),
        ));
    }

    let (probe_path, injected_temp_bin) = if let Some(existing) = cap.remote_probe_path {
        (existing, false)
    } else {
        if !probe_cfg.auto_inject {
            return Err(CoreError::Capture(
                "remote wirefin-probe not found and auto-inject is disabled".to_string(),
            ));
        }
        if !cap.shm_writable {
            return Err(CoreError::Capture(
                "remote wirefin-probe not found and /dev/shm is not writable".to_string(),
            ));
        }
        let local_bin =
            discover_local_edge_probe(&cap.arch, probe_cfg.local_probe_override.as_deref())
                .ok_or_else(|| {
                    CoreError::Capture(format!(
                        "local wirefin-probe-linux-{} binary not found (build via ./scripts/build-probe.sh)",
                        cap.arch
                    ))
                })?;
        let uploaded =
            upload_edge_probe_to_shm(transport, &config.target, auth, &local_bin, session_tag)?;
        (uploaded, true)
    };

    let has_sudo_pw = auth.sudo_password.is_some();
    let cmd = build_remote_edge_probe_command(
        config,
        probe_cfg,
        &probe_path,
        injected_temp_bin,
        has_sudo_pw,
        node_label,
    )?;
    let initial_stdin = auth.sudo_password.as_deref().map(|pw| format!("{pw}\n"));

    let duplex = match transport.spawn_duplex_stream(&config.target, auth, &cmd, initial_stdin) {
        Ok(Some(stream)) => stream,
        Ok(None) => {
            if injected_temp_bin {
                cleanup_temp_probe(transport, &config.target, auth, &probe_path);
            }
            return Err(CoreError::Capture(
                "active SSH transport does not support duplex stdin/stdout streams".to_string(),
            ));
        }
        Err(err) => {
            if injected_temp_bin {
                cleanup_temp_probe(transport, &config.target, auth, &probe_path);
            }
            return Err(err);
        }
    };

    Ok(LaunchedEdgeProbeSession {
        duplex,
        probe_path,
        injected_temp_bin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_remote_edge_probe_command_wires_fifo_cleanup_and_sudo() {
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig {
                host: "10.0.0.8".into(),
                ..Default::default()
            },
            iface: "eth0".into(),
            bpf_filter: "tcp port 8080".into(),
            snaplen: 2048,
            privilege_mode: RemotePrivilegeMode::Sudo,
            ..Default::default()
        };
        let pcfg = RemoteEdgeProbeConfig {
            enabled: true,
            mode: "anomaly".into(),
            ring_mb: Some(16),
            timeout_secs: 180,
            ..Default::default()
        };
        let cmd = build_remote_edge_probe_command(
            &cfg,
            &pcfg,
            "/dev/shm/.wirefin-probe-abc",
            true,
            true,
            "order-01",
        )
        .unwrap();
        assert!(cmd.contains("trap WF_CLEANUP EXIT INT TERM HUP"));
        assert!(cmd.contains("mkfifo -m 600"));
        assert!(cmd.contains("IFS= read -r WF_PW"));
        assert!(cmd.contains("--mode anomaly --ring-mb 16 --timeout-secs 180"));
        assert!(cmd.contains("--node 'order-01'"));
        assert!(cmd.contains("WF_TMP_BIN='/dev/shm/.wirefin-probe-abc'"));
    }

    #[test]
    fn edge_probe_config_clamps_timeout_and_mode() {
        let pcfg = RemoteEdgeProbeConfig {
            mode: "events-only".into(),
            timeout_secs: 5,
            ..Default::default()
        };
        assert_eq!(pcfg.normalized_mode(), "events_only");
        assert_eq!(pcfg.effective_timeout_secs(), 30);
    }

    #[test]
    fn install_and_uninstall_remote_edge_probe_work_with_mock_transport() {
        use std::sync::Mutex;

        struct MockTransport {
            commands: Mutex<Vec<String>>,
            uploaded_len: Mutex<usize>,
        }

        impl RemoteExecTransport for MockTransport {
            fn exec_once(
                &self,
                _target: &SshTargetConfig,
                _auth: &SshRuntimeAuth,
                remote_command: &str,
                _timeout: Duration,
            ) -> Result<(i32, String, String), CoreError> {
                self.commands
                    .lock()
                    .unwrap()
                    .push(remote_command.to_string());
                if remote_command.contains("OS=%s") {
                    return Ok((
                        0,
                        "OS=Linux\nARCH=x86_64\nPROBE=\nSHM=1\n".to_string(),
                        String::new(),
                    ));
                }
                if remote_command.contains("--version") {
                    return Ok((0, "wirefin-probe 0.1.12\n".to_string(), String::new()));
                }
                Ok((0, String::new(), String::new()))
            }

            fn exec_with_stdin(
                &self,
                _target: &SshTargetConfig,
                _auth: &SshRuntimeAuth,
                remote_command: &str,
                stdin_bytes: &[u8],
                _timeout: Duration,
            ) -> Result<Option<(i32, String, String)>, CoreError> {
                self.commands
                    .lock()
                    .unwrap()
                    .push(remote_command.to_string());
                if remote_command.contains("wc -c") {
                    *self.uploaded_len.lock().unwrap() = stdin_bytes.len();
                    return Ok(Some((0, format!("{}\n", stdin_bytes.len()), String::new())));
                }
                if remote_command.contains("--version") {
                    return Ok(Some((
                        0,
                        "wirefin-probe 0.1.12\n".to_string(),
                        String::new(),
                    )));
                }
                Ok(Some((0, String::new(), String::new())))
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

        let tmp =
            std::env::temp_dir().join(format!("wirefin-probe-mock-bin-{}", std::process::id()));
        std::fs::write(&tmp, b"\x7fELFwirefin-probe-mock").unwrap();

        let mock = MockTransport {
            commands: Mutex::new(Vec::new()),
            uploaded_len: Mutex::new(0),
        };
        let target = SshTargetConfig {
            host: "10.0.0.12".into(),
            ..Default::default()
        };
        let auth = SshRuntimeAuth::default();

        let (dest, ver) = install_remote_edge_probe(
            &mock,
            &target,
            &auth,
            RemotePrivilegeMode::Auto,
            Some(&tmp),
            "test-1",
        )
        .expect("install should succeed");
        assert_eq!(dest, REMOTE_EDGE_PROBE_INSTALL_PATH);
        assert_eq!(ver, "wirefin-probe 0.1.12");
        assert_eq!(*mock.uploaded_len.lock().unwrap(), 22);

        uninstall_remote_edge_probe(&mock, &target, &auth, RemotePrivilegeMode::Auto)
            .expect("uninstall should succeed");
        let cmds = mock.commands.lock().unwrap();
        assert!(
            cmds.iter()
                .any(|c| c.contains("mv -f") && c.contains("/usr/local/bin/wirefin-probe"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.contains("rm -f") && c.contains("/usr/local/bin/wirefin-probe"))
        );

        let _ = std::fs::remove_file(&tmp);
    }
}
