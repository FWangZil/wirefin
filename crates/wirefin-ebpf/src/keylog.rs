//! Keylog ring-buffer event decoding, NSS keylog formatting, and bounded deduplication.
//!
//! Layout of `struct keylog_event_t` in `ebpf/wirefin_tls.bpf.c` (164 bytes):
//! - `0..4`:   `pid` (`u32`)
//! - `4..8`:   `uid` (`u32`)
//! - `8`:      `label_len` (`u8`)
//! - `9`:      `random_len` (`u8`)
//! - `10`:     `secret_len` (`u8`)
//! - `11`:     `stack_kind` (`u8`: 1=openssl, 2=boringssl, 3=go-tls)
//! - `12..52`: `label` (`[u8; 40]`)
//! - `52..84`: `client_random` (`[u8; 32]`)
//! - `84..148`:`secret` (`[u8; 64]`)
//! - `148..164`: `comm` (`[u8; 16]`)

use std::collections::{HashSet, VecDeque};

pub const WIREFIN_KEYLOG_PREFIX: &str = "WF_KEYLOG:";
pub const WIREFIN_EBPF_STATUS_PREFIX: &str = "WF_EBPF_STATUS:";

pub const KEYLOG_LABEL_MAX: usize = 40;
pub const KEYLOG_RANDOM_LEN: usize = 32;
pub const KEYLOG_SECRET_MAX: usize = 64;
pub const KEYLOG_COMM_LEN: usize = 16;
pub const KEYLOG_EVENT_SIZE: usize = 164;

const DEFAULT_DEDUP_CAPACITY: usize = 16_384;

/// Decoded TLS keylog event emitted by the eBPF ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLogEvent {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub stack: &'static str,
    pub label: String,
    pub client_random: Vec<u8>,
    pub secret: Vec<u8>,
}

/// Decodes compact label tags emitted by `wirefin_tls.bpf.c` (`label_len == 0, label[0] == tag`),
/// avoiding `.rodata` string relocations inside CO-RE BPF objects.
fn decode_label_tag(tag: u8) -> Option<&'static str> {
    match tag {
        1 => Some("CLIENT_RANDOM"),
        2 => Some("CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
        3 => Some("SERVER_HANDSHAKE_TRAFFIC_SECRET"),
        4 => Some("CLIENT_TRAFFIC_SECRET_0"),
        5 => Some("SERVER_TRAFFIC_SECRET_0"),
        6 => Some("EXPORTER_SECRET"),
        _ => None,
    }
}

impl KeyLogEvent {
    /// Decodes a raw `struct keylog_event_t` ring-buffer record.
    pub fn from_ringbuf_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < KEYLOG_EVENT_SIZE {
            return None;
        }
        let pid = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let uid = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let label_len = bytes[8] as usize;
        let random_len = bytes[9] as usize;
        let secret_len = bytes[10] as usize;
        let stack_kind = bytes[11];

        if label_len > KEYLOG_LABEL_MAX {
            return None;
        }
        if random_len != KEYLOG_RANDOM_LEN {
            return None;
        }
        if !(32..=KEYLOG_SECRET_MAX).contains(&secret_len) {
            return None;
        }

        let label = if label_len == 0 {
            decode_label_tag(bytes[12])?.to_string()
        } else {
            let label_raw = &bytes[12..12 + label_len];
            let label_trim = match label_raw.iter().position(|&b| b == 0) {
                Some(pos) => &label_raw[..pos],
                None => label_raw,
            };
            let s = std::str::from_utf8(label_trim).ok()?.trim().to_string();
            if s.is_empty() {
                return None;
            }
            s
        };

        let client_random = bytes[52..52 + random_len].to_vec();
        let secret = bytes[84..84 + secret_len].to_vec();

        let comm_raw = &bytes[148..148 + KEYLOG_COMM_LEN];
        let comm_trim = match comm_raw.iter().position(|&b| b == 0) {
            Some(pos) => &comm_raw[..pos],
            None => comm_raw,
        };
        let comm = String::from_utf8_lossy(comm_trim).into_owned();

        let stack = match stack_kind {
            1 => "openssl",
            2 => "boringssl",
            3 => "go-tls",
            _ => "unknown",
        };

        Some(Self {
            pid,
            uid,
            comm,
            stack,
            label,
            client_random,
            secret,
        })
    }

    /// Formats the event as a standard NSS Key Log line:
    /// `<LABEL> <64-hex client_random> <hex secret>`.
    ///
    /// Returns `None` if the label is empty, `client_random` is not 32 bytes,
    /// `secret` is outside `32..=64` bytes, or `secret` is all zeroes.
    pub fn to_nss_line(&self) -> Option<String> {
        let label = self.label.trim();
        if label.is_empty() || label.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        if self.client_random.len() != KEYLOG_RANDOM_LEN {
            return None;
        }
        if !(32..=KEYLOG_SECRET_MAX).contains(&self.secret.len()) {
            return None;
        }
        if self.secret.iter().all(|&b| b == 0) {
            return None;
        }
        let random_hex = encode_hex(&self.client_random);
        let secret_hex = encode_hex(&self.secret);
        Some(format!("{label} {random_hex} {secret_hex}"))
    }

    /// Formats the event using the Wirefin IPC prefix (`WF_KEYLOG:<nss_line>`).
    pub fn to_wirefin_line(&self) -> Option<String> {
        self.to_nss_line()
            .map(|nss| format!("{WIREFIN_KEYLOG_PREFIX}{nss}"))
    }
}

/// Bounded FIFO deduplicator for NSS keylog lines in userspace.
pub struct KeyLogDeduplicator {
    max_entries: usize,
    seen: HashSet<String>,
    order: VecDeque<String>,
}

impl Default for KeyLogDeduplicator {
    fn default() -> Self {
        Self::new(DEFAULT_DEDUP_CAPACITY)
    }
}

impl KeyLogDeduplicator {
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `true` if `nss_line` has not been seen recently and records it.
    pub fn insert_if_new(&mut self, nss_line: &str) -> bool {
        if self.seen.contains(nss_line) {
            return false;
        }
        if self.order.len() >= self.max_entries {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        let owned = nss_line.to_string();
        self.seen.insert(owned.clone());
        self.order.push_back(owned);
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_ringbuf_event(
        label: &str,
        stack_kind: u8,
        secret: &[u8],
    ) -> [u8; KEYLOG_EVENT_SIZE] {
        let mut buf = [0u8; KEYLOG_EVENT_SIZE];
        buf[0..4].copy_from_slice(&1234u32.to_le_bytes());
        buf[4..8].copy_from_slice(&1000u32.to_le_bytes());
        buf[8] = label.len() as u8;
        buf[9] = KEYLOG_RANDOM_LEN as u8;
        buf[10] = secret.len() as u8;
        buf[11] = stack_kind;
        buf[12..12 + label.len()].copy_from_slice(label.as_bytes());
        for i in 0..KEYLOG_RANDOM_LEN {
            buf[52 + i] = i as u8;
        }
        buf[84..84 + secret.len()].copy_from_slice(secret);
        buf[148..152].copy_from_slice(b"curl");
        buf
    }

    #[test]
    fn decodes_ringbuf_event_and_formats_nss_line() {
        let secret = vec![0xabu8; 32];
        let raw = build_sample_ringbuf_event("CLIENT_TRAFFIC_SECRET_0", 1, &secret);
        let evt = KeyLogEvent::from_ringbuf_bytes(&raw).expect("valid event");
        assert_eq!(evt.pid, 1234);
        assert_eq!(evt.uid, 1000);
        assert_eq!(evt.comm, "curl");
        assert_eq!(evt.stack, "openssl");
        assert_eq!(evt.label, "CLIENT_TRAFFIC_SECRET_0");

        let nss = evt.to_nss_line().expect("valid nss line");
        assert!(nss.starts_with("CLIENT_TRAFFIC_SECRET_0 00010203"));
        assert!(nss.ends_with(&"ab".repeat(32)));

        let wf = evt.to_wirefin_line().expect("valid wirefin line");
        assert_eq!(wf, format!("{WIREFIN_KEYLOG_PREFIX}{nss}"));
    }

    #[test]
    fn rejects_all_zero_secret_and_short_buffers() {
        assert!(KeyLogEvent::from_ringbuf_bytes(&[0u8; 16]).is_none());
        let zero_secret = vec![0u8; 32];
        let raw = build_sample_ringbuf_event("CLIENT_RANDOM", 3, &zero_secret);
        let evt = KeyLogEvent::from_ringbuf_bytes(&raw).expect("struct decodes");
        assert!(evt.to_nss_line().is_none());
        assert!(evt.to_wirefin_line().is_none());
    }

    #[test]
    fn decodes_tag_encoded_ringbuf_label() {
        let secret = vec![0x42u8; 48];
        let cases = [
            (1u8, "CLIENT_RANDOM"),
            (2u8, "CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
            (3u8, "SERVER_HANDSHAKE_TRAFFIC_SECRET"),
            (4u8, "CLIENT_TRAFFIC_SECRET_0"),
            (5u8, "SERVER_TRAFFIC_SECRET_0"),
            (6u8, "EXPORTER_SECRET"),
        ];
        for (tag, expected_label) in cases {
            let mut raw = build_sample_ringbuf_event("", 1, &secret);
            raw[8] = 0; // label_len == 0 => tag-encoded label
            raw[12] = tag;
            let evt = KeyLogEvent::from_ringbuf_bytes(&raw).expect("valid tag event");
            assert_eq!(evt.label, expected_label);
            let nss = evt.to_nss_line().expect("valid nss line");
            assert!(nss.starts_with(expected_label));
        }

        let mut bad = build_sample_ringbuf_event("", 1, &secret);
        bad[8] = 0;
        bad[12] = 99;
        assert!(KeyLogEvent::from_ringbuf_bytes(&bad).is_none());
    }

    #[test]
    fn deduplicator_is_bounded_and_evicts_oldest() {
        let mut dedup = KeyLogDeduplicator::new(2);
        assert!(dedup.insert_if_new("a"));
        assert!(!dedup.insert_if_new("a"));
        assert!(dedup.insert_if_new("b"));
        assert!(dedup.insert_if_new("c"));
        assert_eq!(dedup.len(), 2);
        assert!(dedup.insert_if_new("a"));
    }
}
