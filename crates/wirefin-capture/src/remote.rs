//! Transport-agnostic zero-deployment SSH remote packet capture abstraction.
//!
//! Designed so external SSH hosts (such as Motty's session pool) can plug directly
//! into [`RemoteExecTransport`] without coupling to the local `ssh` CLI binary.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use wirefin_core::{CoreError, RawPacket};

use crate::pcap_stream::StreamingPcapReader;
use crate::platform::InterfaceInfo;
use crate::source::{CaptureStatus, PacketSource};

const MAX_QUEUE_PACKETS: usize = 65_536;
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Optional jump host (bastion) SSH connection parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshJumpConfig {
    pub host: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_file: Option<String>,
}

impl SshJumpConfig {
    /// Parses a jump spec such as `"bastion"`, `"ops@jump"`, or `"ops@jump:2222"`.
    pub fn from_spec(spec: &str) -> Option<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed = SshTargetConfig::parse_target_spec(trimmed);
        if parsed.host.is_empty() {
            return None;
        }
        Some(Self {
            host: parsed.host,
            port: parsed.port,
            username: parsed.username,
            identity_file: None,
        })
    }

    /// Formats as `[user@]host[:port]` suitable for `-J`.
    pub fn to_jump_spec(&self) -> String {
        let mut out = String::new();
        if let Some(user) = self.username.as_deref().filter(|u| !u.is_empty()) {
            out.push_str(user);
            out.push('@');
        }
        if self.host.contains(':') && !self.host.starts_with('[') {
            out.push('[');
            out.push_str(&self.host);
            out.push(']');
        } else {
            out.push_str(&self.host);
        }
        if let Some(port) = self.port {
            out.push(':');
            out.push_str(&port.to_string());
        }
        out
    }
}

/// Target host connection parameters for a remote SSH capture session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTargetConfig {
    pub host: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    pub jump: Option<SshJumpConfig>,
    pub use_ssh_config: bool,
    pub label: Option<String>,
}

impl Default for SshTargetConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: None,
            username: None,
            identity_file: None,
            proxy_jump: None,
            jump: None,
            use_ssh_config: true,
            label: None,
        }
    }
}

impl SshTargetConfig {
    /// Parses a target spec such as `"host"`, `"user@host"`, `"user@host:2222"`, or `"[::1]:2222"`.
    pub fn parse_target_spec(spec: &str) -> Self {
        let trimmed = spec.trim();
        let (username, host_port) = match trimmed.rsplit_once('@') {
            Some((user, rest)) if !user.is_empty() && !rest.is_empty() => {
                (Some(user.to_string()), rest)
            }
            _ => (None, trimmed),
        };

        let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
            if let Some((ipv6, after)) = bracketed.split_once(']') {
                let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                (ipv6.to_string(), port)
            } else {
                (host_port.to_string(), None)
            }
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            // Only treat trailing `:digits` as port if `h` has no other colons (avoid bare IPv6).
            if !h.contains(':')
                && let Ok(p) = p_str.parse::<u16>()
            {
                (h.to_string(), Some(p))
            } else {
                (host_port.to_string(), None)
            }
        } else {
            (host_port.to_string(), None)
        };

        Self {
            host,
            port,
            username,
            ..Self::default()
        }
    }

    /// Resolves structured jump host parameters, falling back to parsing `proxy_jump`.
    pub fn resolved_jump(&self) -> Option<SshJumpConfig> {
        if let Some(ref jump) = self.jump
            && !jump.host.trim().is_empty()
        {
            return Some(jump.clone());
        }
        self.proxy_jump
            .as_deref()
            .and_then(SshJumpConfig::from_spec)
    }

    /// Returns a human-readable display label for the target host.
    pub fn effective_label(&self) -> String {
        if let Some(label) = self.label.as_deref().map(str::trim)
            && !label.is_empty()
        {
            return label.to_string();
        }
        let mut out = String::new();
        if let Some(user) = self.username.as_deref().filter(|u| !u.is_empty()) {
            out.push_str(user);
            out.push('@');
        }
        out.push_str(&self.host);
        if let Some(port) = self.port
            && port != 22
        {
            out.push(':');
            out.push_str(&port.to_string());
        }
        out
    }
}

/// Ephemeral runtime credentials held only in memory (never serialized to disk).
#[derive(Clone, Default)]
pub struct SshRuntimeAuth {
    pub ssh_password: Option<String>,
    pub sudo_password: Option<String>,
    pub jump_password: Option<String>,
}

impl fmt::Debug for SshRuntimeAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshRuntimeAuth")
            .field("ssh_password", &self.ssh_password.as_ref().map(|_| "***"))
            .field("sudo_password", &self.sudo_password.as_ref().map(|_| "***"))
            .field("jump_password", &self.jump_password.as_ref().map(|_| "***"))
            .finish()
    }
}

/// Privilege escalation strategy used when launching the remote capture tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RemotePrivilegeMode {
    #[default]
    Auto,
    Direct,
    Sudo,
}

/// Configuration for a remote SSH packet capture session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCaptureConfig {
    pub target: SshTargetConfig,
    pub iface: String,
    pub bpf_filter: String,
    pub snaplen: u32,
    pub max_packets: Option<u64>,
    pub privilege_mode: RemotePrivilegeMode,
    pub exclude_ssh_session: bool,
}

impl Default for RemoteCaptureConfig {
    fn default() -> Self {
        Self {
            target: SshTargetConfig::default(),
            iface: "any".to_string(),
            bpf_filter: String::new(),
            snaplen: 2048,
            max_packets: None,
            privilege_mode: RemotePrivilegeMode::Auto,
            exclude_ssh_session: true,
        }
    }
}

/// Result of probing a remote host's OS, capture tools, privileges, and network interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteProbeResult {
    pub hostname: String,
    pub os_hint: String,
    pub capture_tool: Option<String>,
    pub is_root: bool,
    pub can_sudo_nopasswd: bool,
    pub interfaces: Vec<InterfaceInfo>,
}

/// Active streaming handle returned by [`RemoteExecTransport::spawn_capture_stream`].
pub struct RemoteCaptureStream {
    pub reader: Box<dyn Read + Send>,
    pub stderr_tail: Arc<Mutex<String>>,
    pub stop_fn: Box<dyn FnOnce() + Send>,
}

/// Pluggable non-interactive remote command execution backend.
pub trait RemoteExecTransport: Send + Sync {
    /// Executes a short read-only command and returns `(exit_code, stdout, stderr)`.
    fn exec_once(
        &self,
        target: &SshTargetConfig,
        auth: &SshRuntimeAuth,
        remote_command: &str,
        timeout: Duration,
    ) -> Result<(i32, String, String), CoreError>;

    /// Launches a long-running streaming capture command whose stdout emits PCAP/PCAPNG bytes.
    fn spawn_capture_stream(
        &self,
        target: &SshTargetConfig,
        auth: &SshRuntimeAuth,
        remote_command: &str,
        initial_stdin: Option<String>,
    ) -> Result<RemoteCaptureStream, CoreError>;
}

/// Safely wraps a string in POSIX single quotes (`'` -> `'\''`).
pub fn posix_shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Validates a remote network interface name against shell/argument injection.
pub fn validate_remote_iface(iface: &str) -> Result<&str, CoreError> {
    if iface.is_empty() || iface.len() > 64 {
        return Err(CoreError::InvalidPacket(format!(
            "invalid remote interface name length: '{}'",
            iface
        )));
    }
    if !iface
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'-'))
    {
        return Err(CoreError::InvalidPacket(format!(
            "invalid characters in remote interface name: '{}'",
            iface
        )));
    }
    Ok(iface)
}

/// Builds the fast, read-only POSIX `sh` probe script executed over `ssh -T`.
pub fn build_remote_probe_command() -> String {
    [
        "printf 'WF_HOST:%s\\n' \"$(hostname 2>/dev/null || uname -n)\"",
        "printf 'WF_OS:%s %s\\n' \"$(uname -s 2>/dev/null)\" \"$(uname -r 2>/dev/null)\"",
        "printf 'WF_UID:%s\\n' \"$(id -u 2>/dev/null)\"",
        "WF_TD=$(command -v tcpdump 2>/dev/null || true); [ -z \"$WF_TD\" ] && [ -x /usr/sbin/tcpdump ] && WF_TD=/usr/sbin/tcpdump; [ -z \"$WF_TD\" ] && [ -x /sbin/tcpdump ] && WF_TD=/sbin/tcpdump; printf 'WF_TCPDUMP:%s\\n' \"$WF_TD\"",
        "WF_DC=$(command -v dumpcap 2>/dev/null || true); printf 'WF_DUMPCAP:%s\\n' \"$WF_DC\"",
        "if sudo -n true 2>/dev/null; then printf 'WF_SUDO_NP:yes\\n'; else printf 'WF_SUDO_NP:no\\n'; fi",
        "printf 'WF_IP_LINK_BEGIN\\n'; ip -o link show 2>/dev/null || true; printf 'WF_IP_LINK_END\\n'",
        "printf 'WF_IP_ADDR_BEGIN\\n'; ip -o addr show 2>/dev/null || true; printf 'WF_IP_ADDR_END\\n'",
        "printf 'WF_TCPDUMP_D_BEGIN\\n'; (tcpdump -D 2>/dev/null || /usr/sbin/tcpdump -D 2>/dev/null || sudo -n tcpdump -D 2>/dev/null || true); printf 'WF_TCPDUMP_D_END\\n'",
    ]
    .join("; ")
}

/// Parses stdout produced by [`build_remote_probe_command`].
pub fn parse_remote_probe_output(stdout: &str) -> RemoteProbeResult {
    let mut hostname = String::new();
    let mut os_hint = String::new();
    let mut is_root = false;
    let mut tcpdump_path = String::new();
    let mut dumpcap_path = String::new();
    let mut can_sudo_nopasswd = false;

    let mut section: Option<&str> = None;
    let mut ip_link_lines = Vec::new();
    let mut ip_addr_lines = Vec::new();
    let mut tcpdump_d_lines = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        match trimmed {
            "WF_IP_LINK_BEGIN" => {
                section = Some("ip_link");
                continue;
            }
            "WF_IP_LINK_END" | "WF_IP_ADDR_END" | "WF_TCPDUMP_D_END" => {
                section = None;
                continue;
            }
            "WF_IP_ADDR_BEGIN" => {
                section = Some("ip_addr");
                continue;
            }
            "WF_TCPDUMP_D_BEGIN" => {
                section = Some("tcpdump_d");
                continue;
            }
            _ => {}
        }

        match section {
            Some("ip_link") => {
                ip_link_lines.push(trimmed);
                continue;
            }
            Some("ip_addr") => {
                ip_addr_lines.push(trimmed);
                continue;
            }
            Some("tcpdump_d") => {
                tcpdump_d_lines.push(trimmed);
                continue;
            }
            _ => {}
        }

        if let Some(val) = trimmed.strip_prefix("WF_HOST:") {
            hostname = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_OS:") {
            os_hint = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_UID:") {
            is_root = val.trim() == "0";
        } else if let Some(val) = trimmed.strip_prefix("WF_TCPDUMP:") {
            tcpdump_path = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_DUMPCAP:") {
            dumpcap_path = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_SUDO_NP:") {
            can_sudo_nopasswd = val.trim().eq_ignore_ascii_case("yes");
        }
    }

    let capture_tool = if !tcpdump_path.is_empty() {
        Some("tcpdump".to_string())
    } else if !dumpcap_path.is_empty() {
        Some("dumpcap".to_string())
    } else {
        None
    };

    let mut ifaces: BTreeMap<String, InterfaceInfo> = BTreeMap::new();

    // Parse `ip -o link show`: e.g. `2: eth0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> ...`
    for line in ip_link_lines {
        let Some((_, rest)) = line.split_once(':') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some((raw_name, after_name)) = rest.split_once(':') else {
            continue;
        };
        let name = raw_name
            .trim()
            .split('@')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let flags_str = after_name
            .split('<')
            .nth(1)
            .and_then(|s| s.split('>').next())
            .unwrap_or("");
        let is_up = flags_str.split(',').any(|f| f == "UP");
        let is_running = flags_str
            .split(',')
            .any(|f| f == "LOWER_UP" || f == "RUNNING");
        let is_loopback = flags_str.split(',').any(|f| f == "LOOPBACK") || name == "lo";
        let label = name.clone();
        ifaces.insert(
            name.clone(),
            InterfaceInfo {
                name,
                label,
                is_loopback,
                is_up,
                is_running: is_running || is_up,
                has_address: false,
                addresses: Vec::new(),
            },
        );
    }

    // Parse `ip -o addr show`: e.g. `2: eth0 inet 10.0.0.5/24 ...`
    for line in ip_addr_lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let name = parts[1].split('@').next().unwrap_or("").trim();
        let family = parts[2];
        if family != "inet" && family != "inet6" {
            continue;
        }
        let addr = parts[3].split('/').next().unwrap_or("").trim();
        if name.is_empty() || addr.is_empty() {
            continue;
        }
        let entry = ifaces
            .entry(name.to_string())
            .or_insert_with(|| InterfaceInfo {
                name: name.to_string(),
                label: name.to_string(),
                is_loopback: name == "lo" || name == "lo0",
                is_up: true,
                is_running: true,
                has_address: false,
                addresses: Vec::new(),
            });
        if !entry.addresses.iter().any(|existing| existing == addr) {
            entry.addresses.push(addr.to_string());
        }
        entry.has_address = !entry.addresses.is_empty();
    }

    // Parse `tcpdump -D`: e.g. `1.eth0 [Up, Running, Connected]` or `5.any (Pseudo-device ...)`
    let mut saw_any = false;
    for line in tcpdump_d_lines {
        let Some((_, rest)) = line.split_once('.') else {
            continue;
        };
        let rest = rest.trim();
        let name = rest.split_whitespace().next().unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        if name == "any" {
            saw_any = true;
        }
        let lower = rest.to_ascii_lowercase();
        let is_up = lower.contains("up") || name == "any";
        let is_running = lower.contains("running") || name == "any";
        let is_loopback = lower.contains("loopback") || name == "lo" || name == "lo0";
        let desc = rest
            .split_once('(')
            .and_then(|(_, d)| d.split_once(')').map(|(inner, _)| inner.trim()))
            .filter(|s| !s.is_empty());

        let entry = ifaces
            .entry(name.to_string())
            .or_insert_with(|| InterfaceInfo {
                name: name.to_string(),
                label: match desc {
                    Some(d) => format!("{name} ({d})"),
                    None => name.to_string(),
                },
                is_loopback,
                is_up,
                is_running,
                has_address: false,
                addresses: Vec::new(),
            });
        if let Some(d) = desc
            && entry.label == entry.name
        {
            entry.label = format!("{name} ({d})");
        }
        if is_up {
            entry.is_up = true;
        }
        if is_running {
            entry.is_running = true;
        }
        if is_loopback {
            entry.is_loopback = true;
        }
    }

    // Always offer `"any"` on Linux when tcpdump -D or Linux OS is detected.
    if !saw_any && !ifaces.contains_key("any") && os_hint.to_ascii_lowercase().contains("linux") {
        ifaces.insert(
            "any".to_string(),
            InterfaceInfo {
                name: "any".to_string(),
                label: "any (Pseudo-device that captures on all interfaces)".to_string(),
                is_loopback: false,
                is_up: true,
                is_running: true,
                has_address: false,
                addresses: Vec::new(),
            },
        );
    }

    let mut interfaces: Vec<InterfaceInfo> = ifaces.into_values().collect();
    interfaces.sort_by(|a, b| {
        let rank = |iface: &InterfaceInfo| -> (u8, u8, u8) {
            let active_non_lo = u8::from(
                !(!iface.is_loopback && iface.name != "any" && iface.is_up && iface.is_running),
            );
            let is_any = u8::from(iface.name != "any");
            let is_lo = u8::from(iface.is_loopback);
            (active_non_lo, is_lo, is_any)
        };
        rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name))
    });

    RemoteProbeResult {
        hostname,
        os_hint,
        capture_tool,
        is_root,
        can_sudo_nopasswd,
        interfaces,
    }
}

/// Probes a remote host over the provided transport.
pub fn probe_remote_host(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
) -> Result<RemoteProbeResult, CoreError> {
    let cmd = build_remote_probe_command();
    let (code, stdout, stderr) = transport.exec_once(target, auth, &cmd, PROBE_TIMEOUT)?;
    let result = parse_remote_probe_output(&stdout);
    if code != 0 && result.hostname.is_empty() && result.interfaces.is_empty() {
        let msg = if stderr.trim().is_empty() {
            format!("remote probe exited with status {code}")
        } else {
            stderr.trim().to_string()
        };
        return Err(CoreError::InvalidPacket(msg));
    }
    Ok(result)
}

/// Builds the non-interactive POSIX shell command that streams PCAP/PCAPNG bytes to stdout.
pub fn build_remote_capture_command(
    config: &RemoteCaptureConfig,
    has_sudo_password: bool,
) -> Result<String, CoreError> {
    let iface = validate_remote_iface(&config.iface)?;
    let quoted_iface = posix_shell_quote(iface);
    let quoted_bpf = posix_shell_quote(config.bpf_filter.trim());
    let snaplen = config.snaplen.max(64);
    let count_flag = config
        .max_packets
        .map(|n| format!(" -c {n}"))
        .unwrap_or_default();

    let privilege_snippet = match config.privilege_mode {
        RemotePrivilegeMode::Direct => "WF_SUDO=\"\"".to_string(),
        RemotePrivilegeMode::Sudo => {
            if has_sudo_password {
                "WF_SUDO=\"sudo -S -p ''\"".to_string()
            } else {
                "WF_SUDO=\"sudo -n\"".to_string()
            }
        }
        RemotePrivilegeMode::Auto => {
            let pw_branch = if has_sudo_password {
                "WF_SUDO=\"sudo -S -p ''\""
            } else {
                "WF_SUDO=\"sudo -n\""
            };
            format!(
                "if [ \"$(id -u)\" = \"0\" ]; then WF_SUDO=\"\"; \
elif [ \"{has_pw}\" = \"1\" ]; then {pw_branch}; \
elif sudo -n true 2>/dev/null; then WF_SUDO=\"sudo -n\"; \
else WF_SUDO=\"\"; fi",
                has_pw = u8::from(has_sudo_password)
            )
        }
    };

    let filter_snippet = if config.exclude_ssh_session {
        format!(
            "WF_USER_BPF={quoted_bpf}; \
WF_EXCL=\"\"; \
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
        "WF_TOOL=tcpdump; \
WF_BIN=$(command -v tcpdump 2>/dev/null || true); \
if [ -z \"$WF_BIN\" ] && [ -x /usr/sbin/tcpdump ]; then WF_BIN=/usr/sbin/tcpdump; fi; \
if [ -z \"$WF_BIN\" ] && [ -x /sbin/tcpdump ]; then WF_BIN=/sbin/tcpdump; fi; \
if [ -z \"$WF_BIN\" ]; then WF_BIN=$(command -v dumpcap 2>/dev/null || true); WF_TOOL=dumpcap; fi; \
if [ -z \"$WF_BIN\" ]; then echo 'wirefin: neither tcpdump nor dumpcap found on remote host' >&2; exit 127; fi; \
{privilege_snippet}; \
{filter_snippet}; \
if [ \"$WF_TOOL\" = \"tcpdump\" ]; then \
if [ -n \"$WF_BPF\" ]; then \
exec $WF_SUDO \"$WF_BIN\" -U -n -w - -s {snaplen}{count_flag} -i {quoted_iface} \"$WF_BPF\"; \
else \
exec $WF_SUDO \"$WF_BIN\" -U -n -w - -s {snaplen}{count_flag} -i {quoted_iface}; \
fi; \
else \
if [ -n \"$WF_BPF\" ]; then \
exec $WF_SUDO \"$WF_BIN\" -q -w - -s {snaplen}{count_flag} -i {quoted_iface} -f \"$WF_BPF\"; \
else \
exec $WF_SUDO \"$WF_BIN\" -q -w - -s {snaplen}{count_flag} -i {quoted_iface}; \
fi; \
fi"
    );

    Ok(cmd)
}

/// Live `PacketSource` backed by a streaming remote SSH capture command.
pub struct RemotePacketSource {
    name: String,
    transport: Arc<dyn RemoteExecTransport>,
    config: RemoteCaptureConfig,
    auth: SshRuntimeAuth,
    status: CaptureStatus,
    shared_status: Arc<Mutex<CaptureStatus>>,
    queue: Arc<Mutex<VecDeque<RawPacket>>>,
    stop_flag: Arc<AtomicBool>,
    stop_fn: Option<Box<dyn FnOnce() + Send>>,
    reader_thread: Option<JoinHandle<()>>,
}

impl RemotePacketSource {
    pub fn new(
        transport: Arc<dyn RemoteExecTransport>,
        config: RemoteCaptureConfig,
        auth: SshRuntimeAuth,
    ) -> Self {
        let name = format!("ssh:{}:{}", config.target.effective_label(), config.iface);
        Self {
            name,
            transport,
            config,
            auth,
            status: CaptureStatus::Idle,
            shared_status: Arc::new(Mutex::new(CaptureStatus::Idle)),
            queue: Arc::new(Mutex::new(VecDeque::new())),
            stop_flag: Arc::new(AtomicBool::new(false)),
            stop_fn: None,
            reader_thread: None,
        }
    }

    fn sync_status(&mut self) {
        if let Ok(guard) = self.shared_status.lock() {
            self.status = guard.clone();
        }
    }
}

impl PacketSource for RemotePacketSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn start(&mut self) -> Result<(), CoreError> {
        self.stop();

        let use_sudo_pw = matches!(
            self.config.privilege_mode,
            RemotePrivilegeMode::Auto | RemotePrivilegeMode::Sudo
        ) && self.auth.sudo_password.is_some();

        let command = build_remote_capture_command(&self.config, use_sudo_pw)?;
        let initial_stdin = if use_sudo_pw {
            self.auth.sudo_password.as_ref().map(|p| format!("{p}\n"))
        } else {
            None
        };

        let stream = self.transport.spawn_capture_stream(
            &self.config.target,
            &self.auth,
            &command,
            initial_stdin,
        )?;

        self.stop_flag.store(false, Ordering::SeqCst);
        if let Ok(mut q) = self.queue.lock() {
            q.clear();
        }

        let stop_flag = Arc::clone(&self.stop_flag);
        let queue = Arc::clone(&self.queue);
        let shared_status = Arc::clone(&self.shared_status);
        let iface_label = Some(format!(
            "{}:{}",
            self.config.target.effective_label(),
            self.config.iface
        ));
        let stderr_tail = stream.stderr_tail;
        let reader = stream.reader;
        self.stop_fn = Some(stream.stop_fn);

        if let Ok(mut s) = shared_status.lock() {
            *s = CaptureStatus::Running;
        }
        self.status = CaptureStatus::Running;

        let handle = thread::Builder::new()
            .name("wirefin-ssh-capture".to_string())
            .spawn(move || {
                let mut pcap = StreamingPcapReader::new(reader, 1, iface_label);
                let mut count: u64 = 0;

                let read_stderr_settled = |tail: &Arc<Mutex<String>>, wait_if_empty: bool| {
                    let read_now = || {
                        tail.lock()
                            .map(|s| s.trim().to_string())
                            .unwrap_or_default()
                    };
                    let mut msg = read_now();
                    if wait_if_empty && msg.is_empty() {
                        // Allow the concurrent stderr drain thread to collect final SSH diagnostics
                        // before classifying an early stdout EOF as an error vs clean stop.
                        for _ in 0..15 {
                            thread::sleep(Duration::from_millis(10));
                            msg = read_now();
                            if !msg.is_empty() {
                                break;
                            }
                        }
                    }
                    msg
                };

                loop {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    match pcap.next_packet() {
                        Ok(Some(pkt)) => {
                            count = count.saturating_add(1);
                            if let Ok(mut q) = queue.lock() {
                                if q.len() >= MAX_QUEUE_PACKETS {
                                    q.pop_front();
                                }
                                q.push_back(pkt);
                            }
                        }
                        Ok(None) => {
                            if stop_flag.load(Ordering::SeqCst) {
                                break;
                            }
                            let stderr_msg = read_stderr_settled(&stderr_tail, count == 0);
                            if !stderr_msg.is_empty() && count == 0 {
                                if let Ok(mut s) = shared_status.lock() {
                                    *s = CaptureStatus::Error(stderr_msg);
                                }
                            } else if !pcap.has_header() {
                                if let Ok(mut s) = shared_status.lock() {
                                    *s = CaptureStatus::Error(
                                        "remote capture stream closed before PCAP header (check SSH login, tcpdump/dumpcap, or sudo privileges)"
                                            .to_string(),
                                    );
                                }
                            } else if let Ok(mut s) = shared_status.lock() {
                                *s = CaptureStatus::Stopped;
                            }
                            break;
                        }
                        Err(err) => {
                            if stop_flag.load(Ordering::SeqCst) {
                                break;
                            }
                            let stderr_msg = read_stderr_settled(&stderr_tail, count == 0);
                            let msg = if stderr_msg.is_empty() {
                                err.to_string()
                            } else {
                                format!("{err}: {stderr_msg}")
                            };
                            if let Ok(mut s) = shared_status.lock() {
                                *s = CaptureStatus::Error(msg);
                            }
                            break;
                        }
                    }
                }
            })
            .map_err(CoreError::Io)?;

        self.reader_thread = Some(handle);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(stop_fn) = self.stop_fn.take() {
            stop_fn();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut s) = self.shared_status.lock() {
            *s = CaptureStatus::Stopped;
        }
        self.status = CaptureStatus::Stopped;
    }

    fn status(&self) -> &CaptureStatus {
        &self.status
    }

    fn poll_batch(&mut self, max_packets: usize) -> Vec<RawPacket> {
        let mut out = Vec::new();
        if max_packets > 0
            && let Ok(mut q) = self.queue.lock()
        {
            let take = max_packets.min(q.len());
            out.reserve(take);
            for _ in 0..take {
                if let Some(pkt) = q.pop_front() {
                    out.push(pkt);
                }
            }
        }
        self.sync_status();
        out
    }
}

impl Drop for RemotePacketSource {
    fn drop(&mut self) {
        if self.stop_fn.is_some() || self.reader_thread.is_some() {
            self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct MockRemoteTransport {
        stdout: Vec<u8>,
        stderr: String,
    }

    impl RemoteExecTransport for MockRemoteTransport {
        fn exec_once(
            &self,
            _target: &SshTargetConfig,
            _auth: &SshRuntimeAuth,
            _remote_command: &str,
            _timeout: Duration,
        ) -> Result<(i32, String, String), CoreError> {
            Ok((
                0,
                String::from_utf8_lossy(&self.stdout).into_owned(),
                self.stderr.clone(),
            ))
        }

        fn spawn_capture_stream(
            &self,
            _target: &SshTargetConfig,
            _auth: &SshRuntimeAuth,
            _remote_command: &str,
            _initial_stdin: Option<String>,
        ) -> Result<RemoteCaptureStream, CoreError> {
            Ok(RemoteCaptureStream {
                reader: Box::new(Cursor::new(self.stdout.clone())),
                stderr_tail: Arc::new(Mutex::new(self.stderr.clone())),
                stop_fn: Box::new(|| {}),
            })
        }
    }

    fn sample_classic_pcap() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // LE usec
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&2048u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // DLT_EN10MB

        for i in 0..2u32 {
            let payload = [0xaa, 0xbb, 0xcc, i as u8];
            out.extend_from_slice(&(10 + i).to_le_bytes());
            out.extend_from_slice(&500u32.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&payload);
        }
        out
    }

    #[test]
    fn parse_target_spec_handles_common_forms() {
        let t1 = SshTargetConfig::parse_target_spec("prod.example.com");
        assert_eq!(t1.host, "prod.example.com");
        assert_eq!(t1.username, None);
        assert_eq!(t1.port, None);

        let t2 = SshTargetConfig::parse_target_spec("root@10.0.0.2");
        assert_eq!(t2.username.as_deref(), Some("root"));
        assert_eq!(t2.host, "10.0.0.2");
        assert_eq!(t2.port, None);

        let t3 = SshTargetConfig::parse_target_spec("ops@bastion.internal:2222");
        assert_eq!(t3.username.as_deref(), Some("ops"));
        assert_eq!(t3.host, "bastion.internal");
        assert_eq!(t3.port, Some(2222));
        assert_eq!(t3.effective_label(), "ops@bastion.internal:2222");

        let t4 = SshTargetConfig::parse_target_spec("[::1]:2222");
        assert_eq!(t4.host, "::1");
        assert_eq!(t4.port, Some(2222));
    }

    #[test]
    fn auth_debug_redacts_passwords() {
        let auth = SshRuntimeAuth {
            ssh_password: Some("super-secret".into()),
            sudo_password: Some("root-secret".into()),
            jump_password: Some("jump-secret".into()),
        };
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(!dbg.contains("root-secret"));
        assert!(!dbg.contains("jump-secret"));
        assert!(dbg.contains("***"));
    }

    #[test]
    fn validate_remote_iface_blocks_injection() {
        assert!(validate_remote_iface("eth0").is_ok());
        assert!(validate_remote_iface("br-abc123").is_ok());
        assert!(validate_remote_iface("enp0s3.100").is_ok());
        assert!(validate_remote_iface("any").is_ok());
        assert!(validate_remote_iface("").is_err());
        assert!(validate_remote_iface("eth0; id").is_err());
        assert!(validate_remote_iface("eth0$(whoami)").is_err());
        assert!(validate_remote_iface("eth0'").is_err());
    }

    #[test]
    fn build_remote_capture_command_includes_anti_echo_and_quoting() {
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("ops@10.0.0.5"),
            iface: "eth0".into(),
            bpf_filter: "tcp port 443 and host 'example'".into(),
            snaplen: 1024,
            max_packets: Some(100),
            privilege_mode: RemotePrivilegeMode::Sudo,
            exclude_ssh_session: true,
        };
        let cmd = build_remote_capture_command(&cfg, true).unwrap();
        assert!(cmd.contains("sudo -S -p ''"));
        assert!(cmd.contains("SSH_CONNECTION"));
        assert!(cmd.contains("-s 1024"));
        assert!(cmd.contains("-c 100"));
        assert!(cmd.contains("-i 'eth0'"));
        assert!(cmd.contains("'tcp port 443 and host '\\''example'\\'''"));
        assert!(cmd.contains("exec $WF_SUDO"));
    }

    #[test]
    fn parse_remote_probe_output_merges_and_sorts_interfaces() {
        let sample = "\
WF_HOST:web-01
WF_OS:Linux 6.1.0-18-amd64
WF_UID:1000
WF_TCPDUMP:/usr/sbin/tcpdump
WF_DUMPCAP:
WF_SUDO_NP:yes
WF_IP_LINK_BEGIN
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default
3: veth123@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
WF_IP_LINK_END
WF_IP_ADDR_BEGIN
1: lo    inet 127.0.0.1/8 scope host lo
2: eth0    inet 10.0.1.42/24 brd 10.0.1.255 scope global eth0
2: eth0    inet6 fe80::1/64 scope link
WF_IP_ADDR_END
WF_TCPDUMP_D_BEGIN
1.eth0 [Up, Running, Connected]
2.any (Pseudo-device that captures on all interfaces) [Up, Running]
3.lo [Up, Running, Loopback]
WF_TCPDUMP_D_END
";
        let res = parse_remote_probe_output(sample);
        assert_eq!(res.hostname, "web-01");
        assert_eq!(res.capture_tool.as_deref(), Some("tcpdump"));
        assert!(!res.is_root);
        assert!(res.can_sudo_nopasswd);
        assert_eq!(res.interfaces[0].name, "eth0");
        assert_eq!(res.interfaces[0].addresses, vec!["10.0.1.42", "fe80::1"]);
        assert!(res.interfaces.iter().any(|i| i.name == "veth123"));
        assert!(res.interfaces.iter().any(|i| i.name == "any"));
        assert_eq!(res.interfaces.last().unwrap().name, "lo");
    }

    #[test]
    fn remote_packet_source_streams_packets_from_mock_transport() {
        let transport = Arc::new(MockRemoteTransport {
            stdout: sample_classic_pcap(),
            stderr: String::new(),
        });
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("root@192.0.2.1"),
            iface: "eth0".into(),
            ..RemoteCaptureConfig::default()
        };
        let mut src = RemotePacketSource::new(transport, cfg, SshRuntimeAuth::default());
        assert_eq!(src.name(), "ssh:root@192.0.2.1:eth0");
        src.start().unwrap();

        let mut received = Vec::new();
        for _ in 0..50 {
            received.extend(src.poll_batch(16));
            if received.len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].data.as_ref(), &[0xaa, 0xbb, 0xcc, 0]);
        assert_eq!(received[1].data.as_ref(), &[0xaa, 0xbb, 0xcc, 1]);
        src.stop();
        assert_eq!(src.status(), &CaptureStatus::Stopped);
    }

    #[test]
    fn remote_packet_source_reports_error_on_empty_eof_before_header() {
        let transport = Arc::new(MockRemoteTransport {
            stdout: Vec::new(),
            stderr: String::new(),
        });
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("root@192.0.2.1"),
            iface: "eth0".into(),
            ..RemoteCaptureConfig::default()
        };
        let mut src = RemotePacketSource::new(transport, cfg, SshRuntimeAuth::default());
        src.start().unwrap();

        let mut saw_error = false;
        for _ in 0..40 {
            let _ = src.poll_batch(16);
            if matches!(src.status(), CaptureStatus::Error(_)) {
                saw_error = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            saw_error,
            "expected early empty EOF before PCAP header to report Error, got {:?}",
            src.status()
        );
        src.stop();
    }
}
