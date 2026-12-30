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
    /// Pointer offset from `SSL*` to `SSL3_STATE*` (OpenSSL 1.1.1 / BoringSSL).
    /// When `0` (OpenSSL 3.0+ inline `s3`), `off_s3_client_random` is relative to `SSL*`.
    pub off_s3: u32,
    pub off_s3_client_random: u32,
    pub off_session_master_key: u32,
    /// Offset of `id` inside `struct ssl_cipher_st` (`0x18` across OpenSSL 1.1.1–3.5.x).
    pub off_cipher_id: u32,
    pub off_tls13_handshake_secret: u32,
    /// Offset of `cipher` pointer inside `struct ssl_session_st`.
    pub off_session_cipher: u32,
    /// Fallback offset of `cipher_id` inside `struct ssl_session_st`.
    pub off_session_cipher_id: u32,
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
            self.off_cipher_id,
            self.off_tls13_handshake_secret,
            self.off_session_cipher,
            self.off_session_cipher_id,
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
                off_cipher_id: read_u32(6),
                off_tls13_handshake_secret: read_u32(7),
                off_session_cipher: read_u32(8),
                off_session_cipher_id: read_u32(9),
                off_tls13_client_app_secret: read_u32(10),
                off_tls13_server_app_secret: read_u32(11),
                off_tls13_exporter_secret: read_u32(12),
                secret_len_hint: read_u32(13),
            },
        ))
    }
}

/// Verified OpenSSL 1.1.1 (a..w) Linux 64-bit (`x86_64` & `aarch64`) offset profile.
/// `ssl->s3` is a pointer at `0xa8`; `s3->client_random` is at `0xb8`.
const OPENSSL_1_1_1_LP64: SslStructOffsets = SslStructOffsets {
    off_version: 0x00,
    off_session: 0x510,
    off_s3: 0xa8,
    off_s3_client_random: 0xb8,
    off_session_master_key: 0x50,
    off_cipher_id: 0x18,
    off_tls13_handshake_secret: 0x17c,
    off_session_cipher: 0x1f0,
    off_session_cipher_id: 0x1f8,
    off_tls13_client_app_secret: 0x33c,
    off_tls13_server_app_secret: 0x37c,
    off_tls13_exporter_secret: 0x3bc,
    secret_len_hint: 32,
};

/// Verified OpenSSL 3.0.0–3.0.11 & 3.1.x Linux 64-bit profile (inline `s3`, `off_s3 = 0`).
/// Ubuntu 22.04 (`3.0.2`), Debian 12 (`3.0.11`), OpenSSL `3.1.x`.
const OPENSSL_3_0_0_LP64: SslStructOffsets = SslStructOffsets {
    off_version: 0x00,
    off_session: 0x918,
    off_s3: 0x00,
    off_s3_client_random: 0x160,
    off_session_master_key: 0x50,
    off_cipher_id: 0x18,
    off_tls13_handshake_secret: 0x584,
    off_session_cipher: 0x2f8,
    off_session_cipher_id: 0x300,
    off_tls13_client_app_secret: 0x744,
    off_tls13_server_app_secret: 0x784,
    off_tls13_exporter_secret: 0x7c4,
    secret_len_hint: 32,
};

/// Verified OpenSSL 3.0.12+ Linux 64-bit profile (Ubuntu 24.04 `3.0.13`, RHEL 9, Debian 12 updates).
/// Identical to 3.0.0 except `ssl_st->session` shifted from `0x918` to `0x938`.
const OPENSSL_3_0_12_LP64: SslStructOffsets = SslStructOffsets {
    off_session: 0x938,
    ..OPENSSL_3_0_0_LP64
};

/// Verified OpenSSL 3.2.0–3.2.3 & 3.3.0–3.3.1 `SSL_CONNECTION` profile (inline `s3`).
const OPENSSL_3_2_0_LP64: SslStructOffsets = SslStructOffsets {
    off_version: 0x40,
    off_session: 0x880,
    off_s3: 0x00,
    off_s3_client_random: 0x140,
    off_session_master_key: 0x50,
    off_cipher_id: 0x18,
    off_tls13_handshake_secret: 0x53c,
    off_session_cipher: 0x300,
    off_session_cipher_id: 0x308,
    off_tls13_client_app_secret: 0x6fc,
    off_tls13_server_app_secret: 0x73c,
    off_tls13_exporter_secret: 0x77c,
    secret_len_hint: 32,
};

/// Verified OpenSSL 3.3.2 & 3.4.0 `SSL_CONNECTION` profile (`session->cipher` shifted to `0x2f8`).
const OPENSSL_3_3_2_LP64: SslStructOffsets = SslStructOffsets {
    off_session_cipher: 0x2f8,
    off_session_cipher_id: 0x300,
    ..OPENSSL_3_2_0_LP64
};

/// Verified OpenSSL 3.2.4+, 3.3.3+, and 3.4.1+ `SSL_CONNECTION` profile (`version` at `0x48`).
const OPENSSL_3_2_4_LP64: SslStructOffsets = SslStructOffsets {
    off_version: 0x48,
    off_session: 0x888,
    off_s3: 0x00,
    off_s3_client_random: 0x148,
    off_session_master_key: 0x50,
    off_cipher_id: 0x18,
    off_tls13_handshake_secret: 0x544,
    off_session_cipher: 0x2f8,
    off_session_cipher_id: 0x300,
    off_tls13_client_app_secret: 0x704,
    off_tls13_server_app_secret: 0x744,
    off_tls13_exporter_secret: 0x784,
    secret_len_hint: 32,
};

/// Verified OpenSSL 3.5.x `SSL_CONNECTION` profile.
const OPENSSL_3_5_0_LP64: SslStructOffsets = SslStructOffsets {
    off_version: 0x48,
    off_session: 0x900,
    off_s3: 0x00,
    off_s3_client_random: 0x188,
    off_session_master_key: 0x50,
    off_cipher_id: 0x18,
    off_tls13_handshake_secret: 0x5bc,
    off_session_cipher: 0x2f8,
    off_session_cipher_id: 0x300,
    off_tls13_client_app_secret: 0x77c,
    off_tls13_server_app_secret: 0x7bc,
    off_tls13_exporter_secret: 0x7fc,
    secret_len_hint: 32,
};

/// BoringSSL (Envoy / Chromium / Android-derived Linux builds).
/// BoringSSL typically uses `ssl_log_secret`, so these offsets locate `client_random`.
const BORINGSSL_LP64: SslStructOffsets = SslStructOffsets {
    off_version: 0x10,
    off_session: 0x30,
    off_s3: 0x30,
    off_s3_client_random: 0x30,
    off_session_master_key: 0x50,
    off_cipher_id: 0x18,
    off_tls13_handshake_secret: 0x00,
    off_session_cipher: 0x00,
    off_session_cipher_id: 0x00,
    off_tls13_client_app_secret: 0x00,
    off_tls13_server_app_secret: 0x00,
    off_tls13_exporter_secret: 0x00,
    secret_len_hint: 32,
};

/// Resolves an OpenSSL/BoringSSL version string (e.g. `"OpenSSL 3.0.13"`, `"3.2.4"`, `"BoringSSL"`)
/// into a canonical profile name and verified [`SslStructOffsets`].
pub fn resolve_openssl_offsets(
    version_str: &str,
    _arch: Arch,
) -> Option<(&'static str, SslStructOffsets)> {
    let lower = version_str.trim().to_ascii_lowercase();
    if lower.contains("boringssl") {
        return Some(("BoringSSL", BORINGSSL_LP64));
    }

    let (maj, min, patch) = extract_major_minor_patch(&lower)?;
    match (maj, min) {
        (1, 1) => Some(("OpenSSL 1.1.1", OPENSSL_1_1_1_LP64)),
        (3, 0) => {
            if patch >= 12 {
                Some(("OpenSSL 3.0.12+", OPENSSL_3_0_12_LP64))
            } else {
                Some(("OpenSSL 3.0.0-11", OPENSSL_3_0_0_LP64))
            }
        }
        (3, 1) => Some(("OpenSSL 3.1.x", OPENSSL_3_0_0_LP64)),
        (3, 2) => {
            if patch >= 4 {
                Some(("OpenSSL 3.2.4+", OPENSSL_3_2_4_LP64))
            } else {
                Some(("OpenSSL 3.2.0-3", OPENSSL_3_2_0_LP64))
            }
        }
        (3, 3) => {
            if patch >= 3 {
                Some(("OpenSSL 3.3.3+", OPENSSL_3_2_4_LP64))
            } else if patch == 2 {
                Some(("OpenSSL 3.3.2", OPENSSL_3_3_2_LP64))
            } else {
                Some(("OpenSSL 3.3.0-1", OPENSSL_3_2_0_LP64))
            }
        }
        (3, 4) => {
            if patch >= 1 {
                Some(("OpenSSL 3.4.1+", OPENSSL_3_2_4_LP64))
            } else {
                Some(("OpenSSL 3.4.0", OPENSSL_3_3_2_LP64))
            }
        }
        (3, 5) => Some(("OpenSSL 3.5.x", OPENSSL_3_5_0_LP64)),
        _ => None,
    }
}

fn extract_major_minor_patch(s: &str) -> Option<(u32, u32, u32)> {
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
                    let patch = if i < bytes.len() && bytes[i] == b'.' {
                        let start_patch = i + 1;
                        let mut j = start_patch;
                        while j < bytes.len() && bytes[j].is_ascii_digit() {
                            j += 1;
                        }
                        if j > start_patch {
                            s[start_patch..j].parse().unwrap_or(0)
                        } else {
                            0
                        }
                    } else {
                        0
                    };
                    return Some((maj, min, patch));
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
        let (n111, o111) =
            resolve_openssl_offsets("OpenSSL 1.1.1w  11 Sep 2023", Arch::X86_64).unwrap();
        assert_eq!(n111, "OpenSSL 1.1.1");
        assert_eq!(o111.off_s3, 0xa8);
        assert_eq!(o111.off_s3_client_random, 0xb8);

        let (n302, o302) =
            resolve_openssl_offsets("OpenSSL 3.0.2 15 Mar 2022", Arch::X86_64).unwrap();
        assert_eq!(n302, "OpenSSL 3.0.0-11");
        assert_eq!(o302.off_s3, 0, "OpenSSL 3.0+ uses inline s3");
        assert_eq!(o302.off_s3_client_random, 0x160);
        assert_eq!(o302.off_session, 0x918);

        let (n3013, o3013) =
            resolve_openssl_offsets("OpenSSL 3.0.13 30 Jan 2024", Arch::X86_64).unwrap();
        assert_eq!(n3013, "OpenSSL 3.0.12+");
        assert_eq!(o3013.off_s3, 0);
        assert_eq!(o3013.off_session, 0x938);
        assert_eq!(o3013.off_tls13_client_app_secret, 0x744);
        assert_eq!(o3013.off_tls13_server_app_secret, 0x784);

        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.1.5", Arch::Aarch64)
                .unwrap()
                .0,
            "OpenSSL 3.1.x"
        );
        let (n322, o322) = resolve_openssl_offsets("OpenSSL 3.2.2", Arch::X86_64).unwrap();
        assert_eq!(n322, "OpenSSL 3.2.0-3");
        assert_eq!(o322.off_version, 0x40);
        assert_eq!(o322.off_s3_client_random, 0x140);

        let (n326, o326) = resolve_openssl_offsets("OpenSSL 3.2.6", Arch::X86_64).unwrap();
        assert_eq!(n326, "OpenSSL 3.2.4+");
        assert_eq!(o326.off_version, 0x48);
        assert_eq!(o326.off_s3_client_random, 0x148);

        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.3.1", Arch::Aarch64)
                .unwrap()
                .0,
            "OpenSSL 3.3.0-1"
        );
        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.3.3", Arch::X86_64)
                .unwrap()
                .0,
            "OpenSSL 3.3.3+"
        );
        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.4.0", Arch::X86_64)
                .unwrap()
                .0,
            "OpenSSL 3.4.0"
        );
        assert_eq!(
            resolve_openssl_offsets("OpenSSL 3.5.0", Arch::X86_64)
                .unwrap()
                .0,
            "OpenSSL 3.5.x"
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
