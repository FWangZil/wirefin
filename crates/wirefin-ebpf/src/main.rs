//! `wirefin-ebpf` CLI binary for Linux live TLS key extraction and cross-platform ELF inspection.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;
use wirefin_ebpf::{ProbeTarget, TargetStack, inspect_go_elf, inspect_openssl_elf};

fn print_usage() {
    eprintln!(
        "wirefin-ebpf — Wirefin eBPF uprobe TLS key-extraction sidecar\n\n\
USAGE:\n\
    wirefin-ebpf [OPTIONS]\n\n\
OPTIONS:\n\
    --pid <PID>             Filter uprobes to a specific process ID\n\
    --comm <NAME>           Filter discovered processes by /proc/<pid>/comm\n\
    --stack <all|openssl|go> Target TLS stack (default: all)\n\
    --timeout <SECS>        Stop capture after N seconds (0 = unlimited)\n\
    --bpf-obj <PATH>        Path to compiled wirefin_tls.bpf.o\n\
    --format <wirefin|nss>  Output format (default: wirefin)\n\
    --raw-nss               Emit raw NSS keylog lines without WF_KEYLOG: prefix\n\
    --check, --check-env    Check Linux kernel/BTF/capabilities/targets and exit\n\
    --inspect-elf <PATH>    Inspect an ELF64 OpenSSL or Go binary offline (any OS)\n\
    -h, --help              Show this help message"
    );
}

fn run_inspect_elf(path: &PathBuf) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    println!("Inspecting ELF64: {}", path.display());

    let mut found_any = false;
    match inspect_openssl_elf(&bytes) {
        Ok(probe) => {
            found_any = true;
            println!("  [OpenSSL/BoringSSL]");
            println!("    arch:    {}", probe.arch.as_str());
            println!("    profile: {}", probe.profile_name);
            if let Some(ref v) = probe.version_string {
                println!("    version: {v}");
            }
            if let Some(off) = probe.ssl_log_secret_offset {
                println!("    ssl_log_secret: 0x{off:x}");
            }
            if let Some(off) = probe.ssl_write_offset {
                println!("    SSL_write:      0x{off:x}");
            }
            if let Some(off) = probe.ssl_read_offset {
                println!("    SSL_read:       0x{off:x}");
            }
            if let Some(off) = probe.ssl_do_handshake_offset {
                println!("    SSL_do_handshake: 0x{off:x}");
            }
        }
        Err(e) => {
            println!("  [OpenSSL/BoringSSL] not matched ({e})");
        }
    }

    match inspect_go_elf(&bytes) {
        Ok(probe) => {
            found_any = true;
            println!("  [Go TLS]");
            println!("    arch:     {}", probe.arch.as_str());
            if let Some(ref v) = probe.go_version {
                println!("    version:  {v}");
            }
            println!("    symbol:   {}", probe.symbol_name);
            println!("    vaddr:    0x{:x}", probe.write_key_log_vaddr);
            println!("    offset:   0x{:x}", probe.write_key_log_offset);
            println!(
                "    source:   {}",
                if probe.recovered_from_gopclntab {
                    ".gopclntab (stripped)"
                } else {
                    ".symtab"
                }
            );
        }
        Err(e) => {
            println!("  [Go TLS] not matched ({e})");
        }
    }

    if !found_any {
        return Err("No supported OpenSSL/BoringSSL or Go TLS symbols found".to_string());
    }
    Ok(())
}

fn main() {
    let mut args = env::args().skip(1);
    let mut target = ProbeTarget::default();
    let mut inspect_elf_path: Option<PathBuf> = None;
    let mut check_env = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "--pid" => {
                let val = args.next().unwrap_or_else(|| {
                    eprintln!("Missing value for --pid");
                    process::exit(2);
                });
                target.pid = Some(val.parse().unwrap_or_else(|_| {
                    eprintln!("Invalid --pid value: {val}");
                    process::exit(2);
                }));
            }
            "--comm" => {
                target.comm = Some(args.next().unwrap_or_else(|| {
                    eprintln!("Missing value for --comm");
                    process::exit(2);
                }));
            }
            "--stack" => {
                let val = args.next().unwrap_or_else(|| {
                    eprintln!("Missing value for --stack");
                    process::exit(2);
                });
                target.stack = TargetStack::parse(&val).unwrap_or_else(|| {
                    eprintln!("Invalid --stack value: {val} (expected all|openssl|go)");
                    process::exit(2);
                });
            }
            "--timeout" => {
                let val = args.next().unwrap_or_else(|| {
                    eprintln!("Missing value for --timeout");
                    process::exit(2);
                });
                target.timeout_secs = val.parse().unwrap_or_else(|_| {
                    eprintln!("Invalid --timeout value: {val}");
                    process::exit(2);
                });
            }
            "--bpf-obj" => {
                let val = args.next().unwrap_or_else(|| {
                    eprintln!("Missing value for --bpf-obj");
                    process::exit(2);
                });
                target.bpf_obj = Some(PathBuf::from(val));
            }
            "--format" => {
                let val = args.next().unwrap_or_else(|| {
                    eprintln!("Missing value for --format");
                    process::exit(2);
                });
                match val.trim().to_ascii_lowercase().as_str() {
                    "wirefin" => target.format_wirefin = true,
                    "nss" | "raw" | "keylog" => target.format_wirefin = false,
                    _ => {
                        eprintln!("Invalid --format value: {val} (expected wirefin|nss)");
                        process::exit(2);
                    }
                }
            }
            "--raw-nss" => {
                target.format_wirefin = false;
            }
            "--check" | "--check-env" => {
                check_env = true;
            }
            "--inspect-elf" => {
                let val = args.next().unwrap_or_else(|| {
                    eprintln!("Missing value for --inspect-elf");
                    process::exit(2);
                });
                inspect_elf_path = Some(PathBuf::from(val));
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_usage();
                process::exit(2);
            }
        }
    }

    if let Some(ref path) = inspect_elf_path {
        if let Err(e) = run_inspect_elf(path) {
            eprintln!("error: {e}");
            process::exit(1);
        }
        return;
    }

    #[cfg(target_os = "linux")]
    {
        if check_env {
            let report = wirefin_ebpf::linux_runtime::linux::check_linux_environment(&target);
            println!("kernel:        {}", report.kernel_release);
            println!("ringbuf_ok:    {}", report.ringbuf_supported);
            println!("btf_vmlinux:   {}", report.btf_available);
            println!("cap_bpf:       {}", report.has_cap_bpf);
            println!("cap_sys_admin: {}", report.has_cap_sys_admin);
            println!(
                "embedded_bpf:  {} bytes",
                wirefin_ebpf::EMBEDDED_BPF_OBJ.map(|b| b.len()).unwrap_or(0)
            );
            println!("targets_found: {}", report.targets.len());
            for t in &report.targets {
                println!(
                    "  - stack={} sym={} offset=0x{:x} profile={} path={}",
                    t.stack,
                    t.symbol_name,
                    t.file_offset,
                    t.profile,
                    t.binary_path.display()
                );
            }
            return;
        }

        if let Err(e) = wirefin_ebpf::linux_runtime::linux::run_live_capture(&target) {
            eprintln!("error: {e}");
            process::exit(1);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (check_env, target);
        eprintln!(
            "wirefin-ebpf live uprobe execution requires Linux kernel >= 5.8 with BTF enabled.\n\
             Use `--inspect-elf <path>` to inspect Linux ELF64 OpenSSL/Go binaries on this OS."
        );
        process::exit(1);
    }
}
