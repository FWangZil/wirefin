//! Cross-platform capture interface metadata and permission probing.

use std::collections::HashMap;

/// Metadata for a selectable network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub label: String,
    pub is_loopback: bool,
    pub is_up: bool,
    pub is_running: bool,
    pub has_address: bool,
    pub addresses: Vec<String>,
}

impl InterfaceInfo {
    /// Returns the preferred display IP (IPv4 first, then non-link-local IPv6).
    /// Skips auto-assigned `fe80::` link-local IPv6 addresses to keep interface pickers clean.
    pub fn primary_address(&self) -> Option<&str> {
        self.addresses
            .iter()
            .find(|ip| !ip.contains(':'))
            .or_else(|| {
                self.addresses
                    .iter()
                    .find(|ip| !ip.to_ascii_lowercase().starts_with("fe80:"))
            })
            .map(String::as_str)
    }

    /// Returns `true` when the interface has a usable IPv4 or non-link-local IPv6 address.
    pub fn has_routable_ip(&self) -> bool {
        self.primary_address().is_some()
    }

    /// Returns `true` for physical Ethernet / Wi-Fi adapters (excluding loopback, tunnels,
    /// bridges, Apple peer-to-peer interfaces, container veths, and Windows miniports).
    pub fn is_physical(&self) -> bool {
        if self.is_loopback {
            return false;
        }
        let name_lower = self.name.to_ascii_lowercase();
        const VIRTUAL_PREFIXES: &[&str] = &[
            "utun",
            "tun",
            "tap",
            "wg",
            "tailscale",
            "ppp",
            "ipsec",
            "awdl",
            "llw",
            "anpi",
            "ap",
            "bridge",
            "gif",
            "stf",
            "xhc",
            "pktap",
            "docker",
            "br-",
            "veth",
            "virbr",
            "vmnet",
            "vboxnet",
            "zt",
            "cni",
            "flannel",
            "cali",
            "kube",
            "vxlan",
            "dummy",
            "lo",
        ];
        if name_lower == "any" || VIRTUAL_PREFIXES.iter().any(|p| name_lower.starts_with(p)) {
            return false;
        }
        let label_lower = self.label.to_ascii_lowercase();
        const VIRTUAL_LABEL_KEYWORDS: &[&str] = &[
            "miniport",
            "bluetooth",
            "tunnel",
            "vpn",
            "virtual",
            "vmware",
            "virtualbox",
            "hyper-v",
            "docker",
            "tailscale",
            "wireguard",
            "wintun",
            "tap-windows",
            "loopback",
            "thunderbolt bridge",
            "wireless direct link",
            "low-latency wlan",
            "peer injection",
        ];
        !VIRTUAL_LABEL_KEYWORDS
            .iter()
            .any(|kw| label_lower.contains(kw))
    }

    /// Returns `true` for non-loopback interfaces that are UP, RUNNING, and carry a real IP
    /// address (link-local `fe80::`-only tunnels are excluded).
    pub fn is_active(&self) -> bool {
        !self.is_loopback
            && self.is_up
            && self.is_running
            && (self.has_routable_ip() || (self.has_address && self.addresses.is_empty()))
    }
}

/// Best-effort OS default-route hint used to rank the primary outbound interface first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultRouteHint {
    /// OS default-route interface name (e.g. from `/proc/net/route` on Linux or `route` on macOS).
    pub iface_name: Option<String>,
    /// Primary outbound local IP resolved via kernel route lookup (sends zero packets).
    pub local_ip: Option<String>,
}

impl DefaultRouteHint {
    pub fn matches(&self, iface: &InterfaceInfo) -> bool {
        if let Some(ref name) = self.iface_name
            && iface.name == *name
        {
            return true;
        }
        if let Some(ref ip) = self.local_ip
            && iface.addresses.iter().any(|a| a == ip)
        {
            return true;
        }
        false
    }
}

/// Probes the OS routing table without sending any network traffic to identify the default
/// outbound interface or its local IP.
pub fn detect_default_route_hint() -> DefaultRouteHint {
    let local_ip = probe_udp_default_local_ip("0.0.0.0:0", "1.1.1.1:53")
        .or_else(|| probe_udp_default_local_ip("[::]:0", "[2606:4700:4700::1111]:53"));

    #[cfg(target_os = "linux")]
    let iface_name = std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|txt| parse_linux_default_route_iface(&txt));

    #[cfg(target_os = "macos")]
    let iface_name = if local_ip.is_none() {
        std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_macos_default_route_iface(&String::from_utf8_lossy(&o.stdout)))
    } else {
        None
    };

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let iface_name = None;

    DefaultRouteHint {
        iface_name,
        local_ip,
    }
}

fn probe_udp_default_local_ip(bind_addr: &str, target_addr: &str) -> Option<String> {
    let sock = std::net::UdpSocket::bind(bind_addr).ok()?;
    sock.connect(target_addr).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip.to_string())
}

/// Parses `/proc/net/route` and returns the interface name with the lowest-metric default route.
pub fn parse_linux_default_route_iface(contents: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in contents.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 7 && cols[1] == "00000000" {
            let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
            if best.as_ref().is_none_or(|(m, _)| metric < *m) {
                best = Some((metric, cols[0].to_string()));
            }
        }
    }
    best.map(|(_, iface)| iface)
}

/// Parses `route -n get default` output on macOS/BSD to extract `interface: <name>`.
pub fn parse_macos_default_route_iface(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        let trimmed = line.trim();
        let rest = trimmed.strip_prefix("interface:")?;
        let name = rest.trim();
        (!name.is_empty()).then(|| name.to_string())
    })
}

fn interface_sort_key(iface: &InterfaceInfo, hint: &DefaultRouteHint) -> (u8, u8, String) {
    let is_up_running = iface.is_up && iface.is_running;
    let primary_ip = iface.primary_address();
    let has_real_ip = primary_ip.is_some();
    let is_apipa = primary_ip.is_some_and(|ip| ip.starts_with("169.254."));
    let is_phys = iface.is_physical();
    let is_def = hint.matches(iface);

    let (tier, sub_tier) = if is_phys && is_up_running && has_real_ip && !is_apipa && is_def {
        (0u8, 0u8)
    } else if is_phys && is_up_running && has_real_ip && !is_apipa {
        // Prefer en0 slightly among tied secondary active physical NICs on macOS.
        (1u8, if iface.name == "en0" { 0u8 } else { 1u8 })
    } else if !is_phys && !iface.is_loopback && is_up_running && has_real_ip && !is_apipa && is_def
    {
        (2u8, 0u8)
    } else if !is_phys && !iface.is_loopback && is_up_running && has_real_ip && !is_apipa {
        (3u8, 0u8)
    } else if iface.is_loopback && is_up_running && has_real_ip {
        (4u8, 0u8)
    } else if has_real_ip {
        (5u8, u8::from(!is_up_running))
    } else if is_up_running {
        let sub = if is_phys {
            0u8
        } else if iface.is_loopback {
            1u8
        } else {
            2u8
        };
        (6u8, sub)
    } else {
        (7u8, u8::from(!is_phys))
    };

    (tier, sub_tier, iface.name.clone())
}

/// Sorts capture interfaces in place:
/// 1. Default-route physical NIC with real IP
/// 2. Other active physical NICs with real IP
/// 3. Default-route / active virtual & VPN NICs with real IP
/// 4. Active loopback with IP (`127.0.0.1`)
/// 5. Remaining interfaces with a real IP
/// 6. Online interfaces without a real IP (e.g. empty `utun`/`awdl`/`llw`)
/// 7. Offline interfaces without an IP
pub fn sort_interfaces_with_hint(ifaces: &mut [InterfaceInfo], hint: &DefaultRouteHint) {
    ifaces.sort_by_key(|i| interface_sort_key(i, hint));
}

/// Sorts capture interfaces using live OS default-route detection.
pub fn sort_interfaces_for_display(ifaces: &mut [InterfaceInfo]) {
    let hint = detect_default_route_hint();
    sort_interfaces_with_hint(ifaces, &hint);
}

/// Picks the best default capture interface using an explicit [`DefaultRouteHint`].
pub fn pick_default_interface_with_hint(
    ifaces: &[InterfaceInfo],
    hint: &DefaultRouteHint,
) -> String {
    ifaces
        .iter()
        .min_by_key(|i| interface_sort_key(i, hint))
        .map(|i| i.name.clone())
        .unwrap_or_else(|| "en0".to_string())
}

/// Picks the best default capture interface (default-route physical NIC with real IP first).
pub fn pick_default_interface(ifaces: &[InterfaceInfo]) -> String {
    let hint = detect_default_route_hint();
    pick_default_interface_with_hint(ifaces, &hint)
}

/// Parses macOS `/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist` XML
/// to map BSD interface names (e.g. `en0`, `en9`) to Apple's user-defined hardware port names
/// (e.g. `Wi-Fi`, `USB 10/100/1000 LAN`, `Thunderbolt 1`).
pub fn parse_macos_network_interfaces_plist(xml: &str) -> HashMap<String, String> {
    fn unescape_xml(s: &str) -> String {
        s.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
    }

    let mut map = HashMap::new();
    let mut dict_depth: usize = 0;
    let mut cur_bsd: Option<String> = None;
    let mut cur_name: Option<String> = None;
    let mut pending_key: Option<&'static str> = None;

    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        let Some(gt) = rest.find('>') else {
            break;
        };
        let tag = rest[..gt].trim();
        rest = &rest[gt + 1..];

        if tag == "dict" {
            dict_depth += 1;
            if dict_depth == 2 {
                cur_bsd = None;
                cur_name = None;
            }
            pending_key = None;
        } else if tag == "/dict" {
            if dict_depth == 2
                && let (Some(bsd), Some(name)) = (cur_bsd.take(), cur_name.take())
            {
                map.entry(bsd).or_insert(name);
            }
            dict_depth = dict_depth.saturating_sub(1);
            pending_key = None;
        } else if tag == "key" {
            if let Some(end) = rest.find("</key>") {
                let key_text = rest[..end].trim();
                rest = &rest[end + 6..];
                pending_key = match (dict_depth, key_text) {
                    (2, "BSD Name") => Some("bsd"),
                    (3, "UserDefinedName") => Some("name"),
                    _ => None,
                };
            }
        } else if tag == "string" {
            if let Some(end) = rest.find("</string>") {
                let val_raw = rest[..end].trim();
                rest = &rest[end + 9..];
                if let Some(key) = pending_key.take() {
                    let val = unescape_xml(val_raw);
                    let clean = val.trim();
                    if !clean.is_empty() {
                        match key {
                            "bsd" => cur_bsd = Some(clean.to_string()),
                            "name" => cur_name = Some(clean.to_string()),
                            _ => {}
                        }
                    }
                }
            }
        } else if !tag.starts_with('/') {
            pending_key = None;
        }
    }
    map
}

/// Loads the macOS hardware-port name table directly from SystemConfiguration's plist
/// (no subprocess or authorization prompt required).
#[cfg(target_os = "macos")]
pub fn load_macos_hardware_port_map() -> HashMap<String, String> {
    match std::fs::read_to_string(
        "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist",
    ) {
        Ok(xml) => parse_macos_network_interfaces_plist(&xml),
        Err(_) => HashMap::new(),
    }
}

/// Builds a Wireshark-style friendly label (`<Category / Hardware Name>: <device>`) for Unix
/// interfaces on macOS and Linux.
pub fn friendly_unix_interface_label(
    name: &str,
    pcap_desc: &str,
    hw_map: &HashMap<String, String>,
    is_loopback: bool,
) -> String {
    if let Some(hw_name) = hw_map.get(name) {
        let trimmed = hw_name.trim();
        let suffix = format!("({name})");
        let clean = trimmed
            .strip_suffix(&suffix)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(trimmed);
        return format!("{clean}: {name}");
    }

    let desc_trim = pcap_desc.trim();
    if name == "any" {
        return "All Interfaces: any".to_string();
    }
    if is_loopback || name == "lo" || name.starts_with("lo") {
        return format!("Loopback: {name}");
    }

    let category = if name.starts_with("utun") {
        Some("Tunnel (System Services, VPN)")
    } else if name.starts_with("awdl") {
        Some("Apple Wireless Direct Link")
    } else if name.starts_with("llw") {
        Some("Low-Latency WLAN")
    } else if name.starts_with("anpi") {
        Some("Apple Network Peer Injection")
    } else if name.starts_with("anri") {
        Some("Apple Network Remote Interface")
    } else if name.starts_with("ap") && name[2..].bytes().all(|b| b.is_ascii_digit()) {
        Some("Access Point")
    } else if name == "bridge0" && cfg!(target_os = "macos") {
        Some("Thunderbolt Bridge")
    } else if name.starts_with("bridge") {
        Some("Bridge")
    } else if name.starts_with("ipsec") {
        Some("IPsec VPN")
    } else if name.starts_with("gif") {
        Some("Generic Tunnel")
    } else if name.starts_with("stf") {
        Some("6to4 Tunnel")
    } else if name.starts_with("feth") {
        Some("Fake Ethernet")
    } else if name.starts_with("vmenet") {
        Some("Virtual Machine Network")
    } else if name.starts_with("pktap") {
        Some("Packet Tap")
    } else if name.starts_with("iptap") {
        Some("IP Tap")
    } else if name.starts_with("XHC") || name.starts_with("VHC") {
        Some("USB Capture")
    } else if name.starts_with("wg")
        || name.starts_with("tailscale")
        || name.starts_with("tun")
        || name.starts_with("tap")
    {
        Some("Tunnel (VPN)")
    } else if name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("cni")
        || name.starts_with("flannel")
    {
        Some("Container Bridge")
    } else if name.starts_with("veth") {
        Some("Container Virtual Ethernet")
    } else if name.starts_with("virbr") || name.starts_with("vnet") {
        Some("Virtual Machine Bridge")
    } else if name.starts_with("wl")
        || (cfg!(target_os = "linux")
            && std::path::Path::new(&format!("/sys/class/net/{name}/wireless")).exists())
    {
        Some("Wi-Fi")
    } else if name.starts_with("eth")
        || name.starts_with("enp")
        || name.starts_with("eno")
        || name.starts_with("ens")
    {
        Some("Ethernet")
    } else {
        None
    };

    if let Some(cat) = category {
        format!("{cat}: {name}")
    } else if !desc_trim.is_empty() && desc_trim != name {
        format!("{desc_trim}: {name}")
    } else {
        name.to_string()
    }
}

/// Builds a Wireshark-style friendly label (`<Connection Name>: <Hardware Model>`) for Windows
/// Npcap interfaces.
pub fn format_windows_interface_label(
    name: &str,
    connection_name: Option<&str>,
    hardware_desc: &str,
    is_loopback: bool,
) -> String {
    let conn = connection_name.map(str::trim).filter(|s| !s.is_empty());
    let desc = hardware_desc.trim();
    match (conn, desc.is_empty()) {
        (Some(c), false) if !c.eq_ignore_ascii_case(desc) => format!("{c}: {desc}"),
        (Some(c), _) => c.to_string(),
        (None, false) if is_loopback => format!("Loopback: {desc}"),
        (None, false) => desc.to_string(),
        (None, true) if is_loopback => "Loopback (Npcap)".to_string(),
        (None, true) => name.to_string(),
    }
}

/// Result of checking whether live capture can start without elevating the GUI process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionState {
    Ready,
    NeedsBpfAccess {
        device: String,
        install_hint: String,
    },
    NeedsCapNetRaw {
        install_hint: String,
    },
    NeedsNpcap {
        install_hint: String,
    },
}

impl PermissionState {
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    pub fn hint(&self) -> Option<&str> {
        match self {
            Self::Ready => None,
            Self::NeedsBpfAccess { install_hint, .. }
            | Self::NeedsCapNetRaw { install_hint }
            | Self::NeedsNpcap { install_hint } => Some(install_hint.as_str()),
        }
    }
}

/// Probes live capture permission on the current platform without modifying system state.
pub fn check_capture_permission() -> PermissionState {
    #[cfg(target_os = "macos")]
    {
        use std::fs::File;
        use std::io::ErrorKind;
        let mut saw_busy = false;
        let mut saw_perm_denied = false;
        for idx in 0..16 {
            let path = format!("/dev/bpf{idx}");
            match File::open(&path) {
                Ok(_) => return PermissionState::Ready,
                Err(err) if err.raw_os_error() == Some(16) => {
                    // EBUSY means the device exists and permission passed, just in use.
                    saw_busy = true;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    saw_perm_denied = true;
                }
                Err(_) => {}
            }
        }
        if saw_busy && !saw_perm_denied {
            return PermissionState::Ready;
        }
        let daemon_installed =
            std::path::Path::new("/Library/LaunchDaemons/com.wirefin.ChmodBPF.plist").exists()
                || std::path::Path::new("/Library/LaunchDaemons/org.wireshark.ChmodBPF.plist")
                    .exists();
        let install_hint = if daemon_installed {
            "ChmodBPF 已安装，但当前进程尚未获得 access_bpf 组；请重启应用/终端或重新登录后重试"
                .to_string()
        } else {
            "需 /dev/bpf 权限，点击「授权 BPF」可一键授权".to_string()
        };
        PermissionState::NeedsBpfAccess {
            device: "/dev/bpf0".to_string(),
            install_hint,
        }
    }
    #[cfg(all(target_os = "windows", feature = "local-pcap"))]
    {
        if crate::windows::is_npcap_available() {
            PermissionState::Ready
        } else {
            PermissionState::NeedsNpcap {
                install_hint: "未检测到 Npcap 驱动：请安装 Npcap（建议取消勾选「仅管理员」以允许普通用户实时抓包）；离线 .pcapng 分析不受影响".to_string(),
            }
        }
    }
    #[cfg(all(target_os = "windows", not(feature = "local-pcap")))]
    {
        PermissionState::NeedsNpcap {
            install_hint: "当前构建未启用 local-pcap 本地抓包特性（仅支持远程 SSH 抓包与离线分析）"
                .to_string(),
        }
    }
    #[cfg(target_os = "linux")]
    {
        if linux_has_capture_capability() {
            PermissionState::Ready
        } else {
            PermissionState::NeedsCapNetRaw {
                install_hint: "需要 CAP_NET_RAW 抓包权限：执行 `sudo setcap cap_net_raw,cap_net_admin=eip /path/to/wirefin-desktop`（或 `wirefin`）即可免 root 实时抓包".to_string(),
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        PermissionState::Ready
    }
}

#[cfg(target_os = "linux")]
fn linux_has_capture_capability() -> bool {
    const CAP_NET_RAW_BIT: u64 = 1u64 << 13;
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(euid) = rest.split_whitespace().nth(1)
                && euid == "0"
            {
                return true;
            }
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex = rest.trim();
            if let Ok(mask) = u64::from_str_radix(hex, 16)
                && (mask & CAP_NET_RAW_BIT) != 0
            {
                return true;
            }
        }
    }
    false
}

/// Returns default platform interface descriptors for the capture selector UI.
pub fn default_interfaces() -> Vec<InterfaceInfo> {
    #[cfg(target_os = "macos")]
    {
        vec![
            InterfaceInfo {
                name: "en0".to_string(),
                label: "Wi-Fi: en0".to_string(),
                is_loopback: false,
                is_up: true,
                is_running: true,
                has_address: true,
                addresses: Vec::new(),
            },
            InterfaceInfo {
                name: "lo0".to_string(),
                label: "Loopback: lo0".to_string(),
                is_loopback: true,
                is_up: true,
                is_running: true,
                has_address: true,
                addresses: vec!["127.0.0.1".to_string()],
            },
        ]
    }
    #[cfg(target_os = "windows")]
    {
        vec![InterfaceInfo {
            name: "\\Device\\NPF_Loopback".to_string(),
            label: "Loopback (Npcap)".to_string(),
            is_loopback: true,
            is_up: true,
            is_running: true,
            has_address: true,
            addresses: vec!["127.0.0.1".to_string()],
        }]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        vec![InterfaceInfo {
            name: "any".to_string(),
            label: "All Interfaces: any".to_string(),
            is_loopback: false,
            is_up: true,
            is_running: true,
            has_address: true,
            addresses: Vec::new(),
        }]
    }
}

/// Installs a lightweight `com.wirefin.ChmodBPF` LaunchDaemon (~600B) via macOS native
/// administrator authorization so `/dev/bpf*` stays readable by `access_bpf` across reboots.
#[cfg(all(target_os = "macos", feature = "local-pcap"))]
pub fn request_bpf_permission_persistent() -> Result<(), String> {
    use std::process::Command;

    let user = std::env::var("USER").unwrap_or_default();
    if user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("无法校验当前用户名".to_string());
    }

    let plist_path = "/Library/LaunchDaemons/com.wirefin.ChmodBPF.plist";
    let plist_content = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.wirefin.ChmodBPF</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>chgrp access_bpf /dev/bpf* &amp;&amp; chmod 640 /dev/bpf*</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
"#;

    // Write directly to /Library/LaunchDaemons inside the elevated root script via single-line
    // base64 so there is no `/tmp` TOCTOU race and no AppleScript multiline quoting hazard.
    let plist_b64 = encode_base64(plist_content.as_bytes());
    let shell_cmd = format!(
        "dseditgroup -o read access_bpf >/dev/null 2>&1 || dseditgroup -o create access_bpf; \
         dseditgroup -o edit -a {user} -t user access_bpf; \
         printf %s '{plist_b64}' | /usr/bin/base64 -d > {plist_path}; \
         chown root:wheel {plist_path}; \
         chmod 644 {plist_path}; \
         chgrp access_bpf /dev/bpf* && chmod 640 /dev/bpf*; \
         launchctl bootstrap system {plist_path} >/dev/null 2>&1 || true"
    );
    let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped}\" with administrator privileges");
    let output = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| format!("拉起系统授权失败：{e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") {
            return Err("已取消系统授权".to_string());
        }
        return Err(format!("授权失败：{}", stderr.trim()));
    }
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "local-pcap"))]
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_iface(
        name: &str,
        label: &str,
        is_loopback: bool,
        is_up: bool,
        addrs: &[&str],
    ) -> InterfaceInfo {
        InterfaceInfo {
            name: name.to_string(),
            label: label.to_string(),
            is_loopback,
            is_up,
            is_running: is_up,
            has_address: !addrs.is_empty(),
            addresses: addrs.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn sort_and_pick_prioritize_default_route_physical_then_real_ip_before_no_ip() {
        let mut ifaces = vec![
            mk_iface(
                "utun0",
                "Tunnel (System Services, VPN): utun0",
                false,
                true,
                &["fe80::1"],
            ),
            mk_iface(
                "awdl0",
                "Apple Wireless Direct Link: awdl0",
                false,
                true,
                &[],
            ),
            mk_iface("lo0", "Loopback: lo0", true, true, &["127.0.0.1", "::1"]),
            mk_iface("en0", "Wi-Fi: en0", false, true, &["192.168.50.121"]),
            mk_iface(
                "en7",
                "USB 10/100/1000 LAN: en7",
                false,
                true,
                &["10.0.0.42"],
            ),
            mk_iface(
                "utun4",
                "Tunnel (System Services, VPN): utun4",
                false,
                true,
                &["198.18.0.1"],
            ),
            mk_iface("en5", "Thunderbolt 1: en5", false, false, &[]),
        ];

        // Case 1: Wired Ethernet en7 holds the default route -> en7 beats Wi-Fi en0,
        // real-IP VPN & loopback come before empty fe80-only utun0 & awdl0.
        let hint_wired = DefaultRouteHint {
            iface_name: None,
            local_ip: Some("10.0.0.42".to_string()),
        };
        sort_interfaces_with_hint(&mut ifaces, &hint_wired);
        let names: Vec<&str> = ifaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["en7", "en0", "utun4", "lo0", "awdl0", "utun0", "en5"]
        );
        assert_eq!(
            pick_default_interface_with_hint(&ifaces, &hint_wired),
            "en7"
        );

        // Case 2: VPN utun4 hijacks default route -> active physical NICs (en0, en7) still
        // take precedence over virtual VPN tunnel, with utun4 right behind them.
        let hint_vpn = DefaultRouteHint {
            iface_name: Some("utun4".to_string()),
            local_ip: Some("198.18.0.1".to_string()),
        };
        sort_interfaces_with_hint(&mut ifaces, &hint_vpn);
        let names_vpn: Vec<&str> = ifaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names_vpn,
            vec!["en0", "en7", "utun4", "lo0", "awdl0", "utun0", "en5"]
        );
        assert_eq!(pick_default_interface_with_hint(&ifaces, &hint_vpn), "en0");
    }

    #[test]
    fn route_table_parsers_extract_default_route_iface() {
        let linux_route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0100000A\t0003\t0\t0\t200\t00000000\t0\t0\t0
ens192\t00000000\t010128C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
ens192\t000028C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_linux_default_route_iface(linux_route).as_deref(),
            Some("ens192")
        );

        let mac_route = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.50.1
  interface: en7
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            parse_macos_default_route_iface(mac_route).as_deref(),
            Some("en7")
        );
    }
}
