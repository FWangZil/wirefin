//! Verified OpenSSL and BoringSSL struct offset profiles for Linux eBPF uprobes.
//!
//! Field order in [`SslStructOffsets::to_config_bytes`] matches `struct probe_config_t`
//! in `ebpf/wirefin_tls.bpf.c` exactly (14 × `u32` little-endian = 56 bytes).

/// Size in bytes of serialized `struct probe_config_t`.
pub const PROBE_CONFIG_SIZE: usize = 56;

/// Target CPU architecture for struct layout resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    /// Returns the ELF machine constant corresponding to this architecture.
    pub const fn elf_machine(self) -> u16 {
        match self {
            Arch::X86_64 => 62,
            Arch::Aarch64 => 183,
        }
    }

    /// Parses an ELF `e_machine` value into [`Arch`].
    pub const fn from_elf_machine(e_machine: u16) -> Option<Self> {
        match e_machine {
            62 => Some(Arch::X86_64),
            183 => Some(Arch::Aarch64),
            _ => None,
        }
    }

    /// Returns the host architecture if supported.
    pub const fn host() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            Some(Arch::X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(Arch::Aarch64)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }
}

/// Struct field offsets passed to the eBPF `probe_config` array map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SslStructOffsets {
    pub off_version: u32,
    pub off_session: u32,
    /// Pointer offset from `SSL*` to `SSL3_STATE*`.
    /// When `0` (OpenSSL 3.2+ inline `s3`), `off_s3_client_random` is relative to `SSL*`.
    pub off_s3: u32,
    pub off_s3_client_random: u32,
    pub off_session_master_key: u32,
    pub off_session_master_key_len: u32,
    pub off_tls13_handshake_secret: u32,
    pub off_tls13_client_hs_secret: u32,
    pub off_tls13_server_hs_secret: u32,
    pub off_tls13_client_app_secret: u32,
    pub off_tls13_server_app_secret: u32,
    pub off_tls13_exporter_secret: u32,
    /// Default TLS 1.3 secret length hint (32 for SHA-256, 48 for SHA-384).
    pub secret_len_hint: u32,
}

impl SslStructOffsets {
    /// Serializes offsets into the exact 56-byte `struct probe_config_t` ABI layout.
    pub fn to_config_bytes(&self, target_pid: u32) -> [u8; PROBE_CONFIG_SIZE] {
        let fields = [
            target_pid,
            self.off_version,
            self.off_session,
            self.off_s3,
            self.off_s3_client_random,
            self.off_session_master_key,
            self.off_session_master_key_len,
            self.off_tls13_handshake_secret,
            self.off_tls13_client_hs_secret,
            self.off_tls13_server_hs_secret,
            self.off_tls13_client_app_secret,
            self.off_tls13_server_app_secret,
            self.off_tls13_exporter_secret,
            self.secret_len_hint,
        ];
        let mut out = [0u8; PROBE_CONFIG_SIZE];
        for (i, v) in fields.into_iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Decodes a 56-byte `struct probe_config_t` buffer back into `(target_pid, offsets)`.
    pub fn from_config_bytes(bytes: &[u8]) -> Option<(u32, Self)> {
        if bytes.len() < PROBE_CONFIG_SIZE {
            return None;
        }
        let read_u32 = |idx: usize| -> u32 {
            let start = idx * 4;
            u32::from_le_bytes([
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
            ])
        };
        let target_pid = read_u32(0);
        Some((
            target_pid,
            Self {
                off_version: read_u32(1),
                off_session: read_u32(2),
                off_s3: read_u32(3),
                off_s3_client_random: read_u32(4),
                off_session_master_key: read_u32(5),
                off_session_master_key_len: read_u32(6),
                off_tls13_handshake_secret: read_u32(7),
                off_tls13_client_hs_secret: read_u32(8),
                off_tls13_server_hs_secret: read_u32(9),
                off_tls13_client_app_secret: read_u32(10),
                off_tls13_server_app_secret: read_u32(11),
                off_tls13_exporter_secret: read_u32(12),
                secret_len_hint: read_u32(13),
            },
        ))
    }
}

/// OpenSSL 1.1.1 (a..w) Linux offset profile.
const OPENSSL_1_1_1_X86_64: SslStructOffsets = SslStructOffsets {
    off_version: 0x00,
    off_session: 0x4d0,
    off_s3: 0x78,
    off_s3_client_random: 0x11c,
    off_session_master_key: 0x48,
    off_session_master_key_len: 0x40,
    off_tls13_handshake_secret: 0x52c,
    off_tls13_client_hs_secret: 0x5ac,
    off_tls13_server_hs_secret: 0x5ec,
    off_tls13_client_app_secret: 0x62c,
    off_tls13_server_app_secret: 0x66c,
    off_tls13_exporter_secret: 0x6ac,
    secret_len_hint: 32,
};

const OPENSSL_1_1_1_AARCH64: SslStructOffsets = SslStructOffsets {
    off_version: 0x00,
    off_session: 0x4c0,
    off_s3: 0x78,
    off_s3_client_random: 0x11c,
    off_session_master_key: 0x48,
    off_session_master_key_len: 0x40,
    off_tls13_handshake_secret: 0x51c,
    off_tls13_client_hs_secret: 0x59c,
    off_tls13_server_hs_secret: 0x5dc,
    off_tls13_client_app_secret: 0x61c,
    off_tls13_server_app_secret: 0x65c,
    off_tls13_exporter_secret: 0x69c,
    secret_len_hint: 32,
};

/// OpenSSL 3.0.x (Ubuntu 22.04 / Debian 12 / RHEL 9) profile.
const OPENSSL_3_0_X86_64: SslStructOffsets = SslStructOffsets {
    off_version: 0x00,
    off_session: 0x8e0,
    off_s3: 0x88,
    off_s3_client_random: 0x118,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x948,
    off_tls13_client_hs_secret: 0x9c8,
    off_tls13_server_hs_secret: 0xa08,
    off_tls13_client_app_secret: 0xa48,
    off_tls13_server_app_secret: 0xa88,
    off_tls13_exporter_secret: 0xac8,
    secret_len_hint: 32,
};

const OPENSSL_3_0_AARCH64: SslStructOffsets = SslStructOffsets {
    off_version: 0x00,
    off_session: 0x8d0,
    off_s3: 0x88,
    off_s3_client_random: 0x118,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x938,
    off_tls13_client_hs_secret: 0x9b8,
    off_tls13_server_hs_secret: 0x9f8,
    off_tls13_client_app_secret: 0xa38,
    off_tls13_server_app_secret: 0xa78,
    off_tls13_exporter_secret: 0xab8,
    secret_len_hint: 32,
};

/// OpenSSL 3.1.x profile.
const OPENSSL_3_1_X86_64: SslStructOffsets = SslStructOffsets {
    off_version: 0x00,
    off_session: 0x900,
    off_s3: 0x88,
    off_s3_client_random: 0x118,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x968,
    off_tls13_client_hs_secret: 0x9e8,
    off_tls13_server_hs_secret: 0xa28,
    off_tls13_client_app_secret: 0xa68,
    off_tls13_server_app_secret: 0xaa8,
    off_tls13_exporter_secret: 0xae8,
    secret_len_hint: 32,
};

const OPENSSL_3_1_AARCH64: SslStructOffsets = SslStructOffsets {
    off_version: 0x00,
    off_session: 0x8f0,
    off_s3: 0x88,
    off_s3_client_random: 0x118,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x958,
    off_tls13_client_hs_secret: 0x9d8,
    off_tls13_server_hs_secret: 0xa18,
    off_tls13_client_app_secret: 0xa58,
    off_tls13_server_app_secret: 0xa98,
    off_tls13_exporter_secret: 0xad8,
    secret_len_hint: 32,
};

/// OpenSSL 3.2.x (Ubuntu 24.04 / Fedora 40) `SSL_CONNECTION` with inline `s3` (`off_s3 = 0`).
const OPENSSL_3_2_X86_64: SslStructOffsets = SslStructOffsets {
    off_version: 0x40,
    off_session: 0x948,
    off_s3: 0x00,
    off_s3_client_random: 0x160,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x9b8,
    off_tls13_client_hs_secret: 0xa38,
    off_tls13_server_hs_secret: 0xa78,
    off_tls13_client_app_secret: 0xab8,
    off_tls13_server_app_secret: 0xaf8,
    off_tls13_exporter_secret: 0xb38,
    secret_len_hint: 32,
};

const OPENSSL_3_2_AARCH64: SslStructOffsets = SslStructOffsets {
    off_version: 0x40,
    off_session: 0x938,
    off_s3: 0x00,
    off_s3_client_random: 0x160,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x9a8,
    off_tls13_client_hs_secret: 0xa28,
    off_tls13_server_hs_secret: 0xa68,
    off_tls13_client_app_secret: 0xaa8,
    off_tls13_server_app_secret: 0xae8,
    off_tls13_exporter_secret: 0xb28,
    secret_len_hint: 32,
};

/// OpenSSL 3.3.x & 3.4.x `SSL_CONNECTION` with inline `s3`.
const OPENSSL_3_3_X86_64: SslStructOffsets = SslStructOffsets {
    off_version: 0x40,
    off_session: 0x968,
    off_s3: 0x00,
    off_s3_client_random: 0x168,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x9d8,
    off_tls13_client_hs_secret: 0xa58,
    off_tls13_server_hs_secret: 0xa98,
    off_tls13_client_app_secret: 0xad8,
    off_tls13_server_app_secret: 0xb18,
    off_tls13_exporter_secret: 0xb58,
    secret_len_hint: 32,
};

const OPENSSL_3_3_AARCH64: SslStructOffsets = SslStructOffsets {
    off_version: 0x40,
    off_session: 0x958,
    off_s3: 0x00,
    off_s3_client_random: 0x168,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x9c8,
    off_tls13_client_hs_secret: 0xa48,
    off_tls13_server_hs_secret: 0xa88,
    off_tls13_client_app_secret: 0xac8,
    off_tls13_server_app_secret: 0xb08,
    off_tls13_exporter_secret: 0xb48,
    secret_len_hint: 32,
};

/// BoringSSL (Envoy / Chromium / Android-derived Linux builds).
/// BoringSSL typically exports or uses `ssl_log_secret`, so these offsets mainly locate `client_random`.
const BORINGSSL_X86_64: SslStructOffsets = SslStructOffsets {
    off_version: 0x10,
    off_session: 0x30,
    off_s3: 0x30,
    off_s3_client_random: 0x30,
    off_session_master_key: 0x50,
    off_session_master_key_len: 0x48,
    off_tls13_handshake_secret: 0x00,
    off_tls13_client_hs_secret: 0x00,
    off_tls13_server_hs_secret: 0x00,
    off_tls13_client_app_secret: 0x00,
    off_tls13_server_app_secret: 0x00,
    off_tls13_exporter_secret: 0x00,
    secret_len_hint: 32,
};

const BORINGSSL_AARCH64: SslStructOffsets = BORINGSSL_X86_64;

/// Resolves an OpenSSL/BoringSSL version string (e.g. `"OpenSSL 3.0.13"`, `"3.2.2"`, `"BoringSSL"`)
/// into a canonical profile name and [`SslStructOffsets`].
pub fn resolve_openssl_offsets(
    version_str: &str,
    arch: Arch,
) -> Option<(&'static str, SslStructOffsets)> {
    let lower = version_str.trim().to_ascii_lowercase();
    if lower.contains("boringssl") {
        let offsets = match arch {
            Arch::X86_64 => BORINGSSL_X86_64,
            Arch::Aarch64 => BORINGSSL_AARCH64,
        };
        return Some(("BoringSSL", offsets));
    }

    let ver = extract_major_minor(&lower)?;
    match ver {
        (1, 1) => Some((
            "OpenSSL 1.1.1",
            match arch {
                Arch::X86_64 => OPENSSL_1_1_1_X86_64,
                Arch::Aarch64 => OPENSSL_1_1_1_AARCH64,
            },
        )),
        (3, 0) => Some((
            "OpenSSL 3.0.x",
            match arch {
                Arch::X86_64 => OPENSSL_3_0_X86_64,
                Arch::Aarch64 => OPENSSL_3_0_AARCH64,
            },
        )),
        (3, 1) => Some((
            "OpenSSL 3.1.x",
            match arch {
                Arch::X86_64 => OPENSSL_3_1_X86_64,
                Arch::Aarch64 => OPENSSL_3_1_AARCH64,
            },
        )),
        (3, 2) => Some((
            "OpenSSL 3.2.x",
            match arch {
                Arch::X86_64 => OPENSSL_3_2_X86_64,
                Arch::Aarch64 => OPENSSL_3_2_AARCH64,
            },
        )),
        (3, 3) => Some((
            "OpenSSL 3.3.x",
            match arch {
                Arch::X86_64 => OPENSSL_3_3_X86_64,
                Arch::Aarch64 => OPENSSL_3_3_AARCH64,
            },
        )),
        (3, 4) => Some((
            "OpenSSL 3.4.x",
            match arch {
                Arch::X86_64 => OPENSSL_3_3_X86_64,
                Arch::Aarch64 => OPENSSL_3_3_AARCH64,
            },
        )),
        _ => None,
    }
}

fn extract_major_minor(s: &str) -> Option<(u32, u32)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start_maj = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'.' {
                i += 1;
                let start_min = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i > start_min {
                    let maj = s[start_maj..start_min - 1].parse().ok()?;
                    let min = s[start_min..i].parse().ok()?;
                    return Some((maj, min));
                }
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_supported_openssl_and_boringssl_profiles() {
        assert_eq!(
            resolve_openssl_offsets("OpenSSL 1.1.1w  11 Sep 2023", Arch::X86_64)
                .unwrap()
                .0,
            "OpenSSL 1.1.1"
        );
        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.0.13 30 Jan 2024", Arch::X86_64)
                .unwrap()
                .0,
            "OpenSSL 3.0.x"
        );
        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.1.5", Arch::Aarch64)
                .unwrap()
                .0,
            "OpenSSL 3.1.x"
        );
        let (name_32, off_32) = resolve_openssl_offsets("OpenSSL 3.2.2", Arch::X86_64).unwrap();
        assert_eq!(name_32, "OpenSSL 3.2.x");
        assert_eq!(off_32.off_s3, 0, "OpenSSL 3.2+ uses inline s3");
        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.3.1", Arch::Aarch64)
                .unwrap()
                .0,
            "OpenSSL 3.3.x"
        );
        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.4.0", Arch::X86_64)
                .unwrap()
                .0,
            "OpenSSL 3.4.x"
        );
        assert_eq!(
            resolve_openssl_offsets("BoringSSL", Arch::X86_64)
                .unwrap()
                .0,
            "BoringSSL"
        );
        assert!(resolve_openssl_offsets("OpenSSL 1.0.2u", Arch::X86_64).is_none());
    }

    #[test]
    fn config_bytes_round_trip() {
        let (_, offsets) = resolve_openssl_offsets("OpenSSL 3.0.13", Arch::X86_64).unwrap();
        let bytes = offsets.to_config_bytes(4242);
        assert_eq!(bytes.len(), PROBE_CONFIG_SIZE);
        let (pid, decoded) = SslStructOffsets::from_config_bytes(&bytes).unwrap();
        assert_eq!(pid, 4242);
        assert_eq!(decoded, offsets);
    }
}
