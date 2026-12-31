use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(wirefin_embedded_bpf)");
    println!("cargo:rerun-if-env-changed=WIREFIN_BPF_OBJ_PATH");
    println!("cargo::rustc-check-cfg=cfg(wirefin_embedded_sock_bpf)");
    println!("cargo:rerun-if-env-changed=WIREFIN_SOCK_BPF_OBJ_PATH");
    println!("cargo::rustc-check-cfg=cfg(wirefin_embedded_sock_legacy_bpf)");
    println!("cargo:rerun-if-env-changed=WIREFIN_SOCK_LEGACY_BPF_OBJ_PATH");

    let candidate = env::var_os("WIREFIN_BPF_OBJ_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    if let Some(path) = candidate {
        let abs = fs::canonicalize(&path).unwrap_or(path);
        if abs.is_file() && fs::metadata(&abs).map(|m| m.len() > 0).unwrap_or(false) {
            println!("cargo:rerun-if-changed={}", abs.display());
            println!("cargo:rustc-cfg=wirefin_embedded_bpf");
            println!("cargo:rustc-env=WIREFIN_EMBEDDED_BPF_OBJ={}", abs.display());
        } else {
            panic!(
                "WIREFIN_BPF_OBJ_PATH was set to '{}', but that file does not exist or is empty",
                abs.display()
            );
        }
    }

    let sock_candidate = env::var_os("WIREFIN_SOCK_BPF_OBJ_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    if let Some(path) = sock_candidate {
        let abs = fs::canonicalize(&path).unwrap_or(path);
        if abs.is_file() && fs::metadata(&abs).map(|m| m.len() > 0).unwrap_or(false) {
            println!("cargo:rerun-if-changed={}", abs.display());
            println!("cargo:rustc-cfg=wirefin_embedded_sock_bpf");
            println!(
                "cargo:rustc-env=WIREFIN_EMBEDDED_SOCK_BPF_OBJ={}",
                abs.display()
            );
        } else {
            panic!(
                "WIREFIN_SOCK_BPF_OBJ_PATH was set to '{}', but that file does not exist or is empty",
                abs.display()
            );
        }
    }

    let sock_legacy_candidate = env::var_os("WIREFIN_SOCK_LEGACY_BPF_OBJ_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    if let Some(path) = sock_legacy_candidate {
        let abs = fs::canonicalize(&path).unwrap_or(path);
        if abs.is_file() && fs::metadata(&abs).map(|m| m.len() > 0).unwrap_or(false) {
            println!("cargo:rerun-if-changed={}", abs.display());
            println!("cargo:rustc-cfg=wirefin_embedded_sock_legacy_bpf");
            println!(
                "cargo:rustc-env=WIREFIN_EMBEDDED_SOCK_LEGACY_BPF_OBJ={}",
                abs.display()
            );
        } else {
            panic!(
                "WIREFIN_SOCK_LEGACY_BPF_OBJ_PATH was set to '{}', but that file does not exist or is empty",
                abs.display()
            );
        }
    }
}
