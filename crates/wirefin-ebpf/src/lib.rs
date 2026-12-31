//! Wirefin Linux eBPF uprobe HTTPS key-extraction crate.
//!
//! Provides:
//! - [`offsets`]: OpenSSL / BoringSSL struct offset profiles for x86_64 and aarch64.
//! - [`elf_inspect`]: Pure-Rust ELF64 + Go `.gopclntab` parser for offline/online symbol lookup.
//! - [`keylog`]: Ring-buffer wire-format decoder, NSS keylog formatter, and bounded deduplicator.
//! - [`linux_runtime`]: Cross-platform runtime planning + Linux `/proc` scanner, BPF loader, and uprobe runner.

pub mod elf_inspect;
pub mod keylog;
pub mod linux_runtime;
pub mod offsets;
pub mod sock_ctx;

pub use elf_inspect::{
    BpfElf64, GoTlsElfProbe, OpenSslElfProbe, extract_openssl_version_from_elf, inspect_go_elf,
    inspect_openssl_elf, inspect_openssl_elf_with_version_hint, parse_bpf_elf64,
    patch_bpf_map_relocations,
};
pub use keylog::{
    KEYLOG_COMM_LEN, KEYLOG_EVENT_SIZE, KEYLOG_LABEL_MAX, KEYLOG_RANDOM_LEN, KEYLOG_SECRET_MAX,
    KeyLogDeduplicator, KeyLogEvent, WIREFIN_EBPF_STATUS_PREFIX, WIREFIN_KEYLOG_PREFIX,
};
pub use linux_runtime::{
    EMBEDDED_BPF_OBJ, ProbeRuntimePlan, ProbeTarget, TargetStack, kernel_supports_ebpf_perf,
    kernel_supports_ebpf_ringbuf, parse_kernel_release, parse_linux_version_code,
};
pub use offsets::{Arch, PROBE_CONFIG_SIZE, SslStructOffsets, resolve_openssl_offsets};
pub use sock_ctx::{
    EMBEDDED_SOCK_BPF_OBJ, EMBEDDED_SOCK_LEGACY_BPF_OBJ, EbpfSockCollector, EbpfSockProbeStatus,
    EbpfSockTier, SOCK_CTX_EVENT_SIZE, SockCtxEvent, check_ebpf_sock_capability,
    decode_sock_ctx_event, select_ebpf_sock_tier,
};
