//! Cross-platform OpenSSH CLI transport implementing [`RemoteExecTransport`].
//!
//! Uses strictly non-interactive `ssh -T` execution with optional ephemeral
//! `SSH_ASKPASS` helpers (deleted immediately on drop; passwords never hit disk).

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use wirefin_core::CoreError;

#[cfg(feature = "ebpf-remote")]
use crate::ebpf_remote::StderrKeylogRouter;
use crate::remote::{
    RemoteCaptureStream, RemoteExecTransport, SshJumpConfig, SshRuntimeAuth, SshTargetConfig,
    posix_shell_quote,
};

static ASKPASS_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Default `RemoteExecTransport` backed by the system `ssh` / `ssh.exe` binary.
#[derive(Debug, Default, Clone)]
pub struct OpenSshCliTransport {
    ssh_binary: Option<String>,
}

impl OpenSshCliTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            ssh_binary: Some(binary.into()),
        }
    }

    fn resolve_binary(&self) -> &str {
        if let Some(bin) = self.ssh_binary.as_deref() {
            return bin;
        }
        #[cfg(target_os = "windows")]
        {
            "ssh.exe"
        }
        #[cfg(not(target_os = "windows"))]
        {
            "ssh"
        }
    }
}

/// Builds non-interactive `ssh` CLI arguments for a target host.
///
/// Always includes `-T` (no PTY/shell), connection timeout, and keepalive flags.
pub fn build_ssh_args(target: &SshTargetConfig, has_ssh_password: bool) -> Vec<String> {
    build_ssh_args_with_auth(target, has_ssh_password, false)
}

fn quote_proxy_arg(s: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        let escaped = s.replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
    #[cfg(not(target_os = "windows"))]
    {
        posix_shell_quote(s)
    }
}

fn build_jump_proxy_command(
    ssh_binary: &str,
    jump: &SshJumpConfig,
    use_ssh_config: bool,
    has_jump_password: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    #[cfg(not(target_os = "windows"))]
    if has_jump_password {
        parts.push("env".to_string());
        parts.push("WIREFIN_SSH_PW_VAL=\"$WIREFIN_SSH_JUMP_PW_VAL\"".to_string());
    }
    #[cfg(target_os = "windows")]
    if has_jump_password {
        parts.push("cmd /C set WIREFIN_SSH_PW_VAL=%WIREFIN_SSH_JUMP_PW_VAL% &&".to_string());
    }

    parts.push(quote_proxy_arg(ssh_binary));
    parts.push("-T".to_string());
    parts.push("-W".to_string());
    parts.push("%h:%p".to_string());
    parts.push("-o".to_string());
    parts.push("StrictHostKeyChecking=accept-new".to_string());
    parts.push("-o".to_string());
    parts.push("ConnectTimeout=10".to_string());

    if !has_jump_password {
        parts.push("-o".to_string());
        parts.push("BatchMode=yes".to_string());
    }
    if !use_ssh_config {
        parts.push("-F".to_string());
        #[cfg(target_os = "windows")]
        parts.push("NUL".to_string());
        #[cfg(not(target_os = "windows"))]
        parts.push("/dev/null".to_string());
    }
    if let Some(port) = jump.port {
        parts.push("-p".to_string());
        parts.push(port.to_string());
    }
    if let Some(user) = jump.username.as_deref().filter(|u| !u.is_empty()) {
        parts.push("-l".to_string());
        parts.push(quote_proxy_arg(user));
    }
    if let Some(key) = jump.identity_file.as_deref().filter(|k| !k.is_empty()) {
        parts.push("-i".to_string());
        parts.push(quote_proxy_arg(key));
    }
    parts.push(quote_proxy_arg(jump.host.trim()));
    parts.join(" ")
}

/// Builds non-interactive `ssh` CLI arguments with independent target & jump-host auth options.
pub fn build_ssh_args_with_auth(
    target: &SshTargetConfig,
    has_ssh_password: bool,
    has_jump_password: bool,
) -> Vec<String> {
    build_ssh_args_for_binary(
        #[cfg(target_os = "windows")]
        "ssh.exe",
        #[cfg(not(target_os = "windows"))]
        "ssh",
        target,
        has_ssh_password,
        has_jump_password,
    )
}

/// Inserts `-o Compression=yes` immediately before the target host argument so OpenSSH
/// compresses real-time packet streams / ELF uploads at the transport layer without extra framing.
fn enable_ssh_compression(args: &mut Vec<String>) {
    if let Some(host_pos) = args.len().checked_sub(1) {
        args.insert(host_pos, "Compression=yes".to_string());
        args.insert(host_pos, "-o".to_string());
    }
}

fn build_ssh_args_for_binary(
    ssh_binary: &str,
    target: &SshTargetConfig,
    has_ssh_password: bool,
    has_jump_password: bool,
) -> Vec<String> {
    let mut args = vec![
        "-T".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=15".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
    ];

    if !has_ssh_password {
        args.push("-o".to_string());
        args.push("BatchMode=yes".to_string());
    }

    if !target.use_ssh_config {
        args.push("-F".to_string());
        #[cfg(target_os = "windows")]
        args.push("NUL".to_string());
        #[cfg(not(target_os = "windows"))]
        args.push("/dev/null".to_string());
    }

    if let Some(port) = target.port {
        args.push("-p".to_string());
        args.push(port.to_string());
    }
    if let Some(username) = target.username.as_deref().filter(|u| !u.is_empty()) {
        args.push("-l".to_string());
        args.push(username.to_string());
    }
    if let Some(identity) = target.identity_file.as_deref().filter(|i| !i.is_empty()) {
        args.push("-i".to_string());
        args.push(identity.to_string());
    }
    if let Some(jump) = target.resolved_jump() {
        let has_jump_key = jump
            .identity_file
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty());
        // Use ProxyCommand when jump host carries its own key/password or when target uses a
        // password so each hop keeps isolated BatchMode / askpass / identity settings.
        if has_jump_key || has_jump_password || has_ssh_password {
            let proxy_cmd = build_jump_proxy_command(
                ssh_binary,
                &jump,
                target.use_ssh_config,
                has_jump_password,
            );
            args.push("-o".to_string());
            args.push(format!("ProxyCommand={proxy_cmd}"));
        } else {
            args.push("-J".to_string());
            args.push(jump.to_jump_spec());
        }
    }

    args.push(target.host.clone());
    args
}

/// RAII guard for an ephemeral `SSH_ASKPASS` helper script.
///
/// The script never contains the password itself; it echoes `$WIREFIN_SSH_PW_VAL`
/// passed strictly via the child process environment.
struct EphemeralAskpass {
    path: PathBuf,
}

impl EphemeralAskpass {
    fn create() -> Result<Self, CoreError> {
        let seq = ASKPASS_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        #[cfg(target_os = "windows")]
        let file_name = format!("wirefin-askpass-{pid}-{seq}.cmd");
        #[cfg(not(target_os = "windows"))]
        let file_name = format!("wirefin-askpass-{pid}-{seq}.sh");

        let path = std::env::temp_dir().join(file_name);
        let mut file = File::create(&path).map_err(CoreError::Io)?;

        #[cfg(target_os = "windows")]
        file.write_all(b"@echo off\r\necho %WIREFIN_SSH_PW_VAL%\r\n")
            .map_err(CoreError::Io)?;
        #[cfg(not(target_os = "windows"))]
        {
            use std::os::unix::fs::PermissionsExt;
            file.write_all(b"#!/bin/sh\nprintf '%s\\n' \"$WIREFIN_SSH_PW_VAL\"\n")
                .map_err(CoreError::Io)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(CoreError::Io)?;
        }

        drop(file);
        Ok(Self { path })
    }

    fn apply(&self, cmd: &mut Command, target_password: Option<&str>, jump_password: Option<&str>) {
        cmd.env("SSH_ASKPASS", &self.path)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "wirefin:0");
        if let Some(pw) = target_password {
            cmd.env("WIREFIN_SSH_PW_VAL", pw);
        }
        if let Some(jpw) = jump_password {
            cmd.env("WIREFIN_SSH_JUMP_PW_VAL", jpw);
        }
    }
}

impl Drop for EphemeralAskpass {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl RemoteExecTransport for OpenSshCliTransport {
    fn exec_once(
        &self,
        target: &SshTargetConfig,
        auth: &SshRuntimeAuth,
        remote_command: &str,
        timeout: Duration,
    ) -> Result<(i32, String, String), CoreError> {
        let has_pw = auth.ssh_password.is_some();
        let has_jump_pw = auth.jump_password.is_some();
        let ssh_bin = self.resolve_binary();
        let mut args = build_ssh_args_for_binary(ssh_bin, target, has_pw, has_jump_pw);
        enable_ssh_compression(&mut args);
        let mut cmd = Command::new(ssh_bin);
        cmd.args(args)
            .arg(remote_command)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let _askpass = if has_pw || has_jump_pw {
            let guard = EphemeralAskpass::create()?;
            guard.apply(
                &mut cmd,
                auth.ssh_password.as_deref(),
                auth.jump_password.as_deref(),
            );
            Some(guard)
        } else {
            None
        };

        let mut child = cmd.spawn().map_err(CoreError::Io)?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let _ = out.read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).into_owned()
        });

        let stderr_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let _ = err.read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).into_owned()
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait().map_err(CoreError::Io)? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(CoreError::Capture(format!(
                        "SSH command timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                None => thread::sleep(Duration::from_millis(20)),
            }
        };

        let stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();
        Ok((status.code().unwrap_or(-1), stdout, stderr))
    }

    fn exec_with_stdin(
        &self,
        target: &SshTargetConfig,
        auth: &SshRuntimeAuth,
        remote_command: &str,
        stdin_bytes: &[u8],
        timeout: Duration,
    ) -> Result<Option<(i32, String, String)>, CoreError> {
        let has_pw = auth.ssh_password.is_some();
        let has_jump_pw = auth.jump_password.is_some();
        let ssh_bin = self.resolve_binary();
        let mut args = build_ssh_args_for_binary(ssh_bin, target, has_pw, has_jump_pw);
        enable_ssh_compression(&mut args);

        let mut cmd = Command::new(ssh_bin);
        cmd.args(args)
            .arg(remote_command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let _askpass = if has_pw || has_jump_pw {
            let guard = EphemeralAskpass::create()?;
            guard.apply(
                &mut cmd,
                auth.ssh_password.as_deref(),
                auth.jump_password.as_deref(),
            );
            Some(guard)
        } else {
            None
        };

        let mut child = cmd.spawn().map_err(CoreError::Io)?;
        let stdin_pipe = child.stdin.take();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let payload = stdin_bytes.to_vec();
        let stdin_handle = thread::spawn(move || {
            if let Some(mut inp) = stdin_pipe {
                for chunk in payload.chunks(32 * 1024) {
                    if inp.write_all(chunk).is_err() {
                        break;
                    }
                }
                let _ = inp.flush();
            }
        });

        let stdout_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let _ = out.read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).into_owned()
        });

        let stderr_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let _ = err.read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).into_owned()
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait().map_err(CoreError::Io)? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdin_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(CoreError::Capture(format!(
                        "SSH binary upload timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                None => thread::sleep(Duration::from_millis(15)),
            }
        };

        let _ = stdin_handle.join();
        let stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();
        Ok(Some((status.code().unwrap_or(-1), stdout, stderr)))
    }

    fn spawn_capture_stream(
        &self,
        target: &SshTargetConfig,
        auth: &SshRuntimeAuth,
        remote_command: &str,
        initial_stdin: Option<String>,
    ) -> Result<RemoteCaptureStream, CoreError> {
        let has_pw = auth.ssh_password.is_some();
        let has_jump_pw = auth.jump_password.is_some();
        let ssh_bin = self.resolve_binary();
        let mut args = build_ssh_args_for_binary(ssh_bin, target, has_pw, has_jump_pw);
        enable_ssh_compression(&mut args);
        let mut cmd = Command::new(ssh_bin);
        cmd.args(args)
            .arg(remote_command)
            .stdin(if initial_stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let askpass = if has_pw || has_jump_pw {
            let guard = EphemeralAskpass::create()?;
            guard.apply(
                &mut cmd,
                auth.ssh_password.as_deref(),
                auth.jump_password.as_deref(),
            );
            Some(guard)
        } else {
            None
        };

        let mut child: Child = cmd.spawn().map_err(CoreError::Io)?;

        if let Some(payload) = initial_stdin
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = stdin.write_all(payload.as_bytes());
            let _ = stdin.flush();
            // Explicitly drop stdin so EOF reaches the remote process after password delivery.
        }

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| CoreError::Capture("ssh stdout pipe unavailable".to_string()))?;
        let stderr = child.stderr.take();
        let stderr_tail = Arc::new(Mutex::new(String::new()));
        let keylog_queue = Arc::new(Mutex::new(VecDeque::new()));
        #[cfg(feature = "ebpf-remote")]
        let ebpf_status = Arc::new(Mutex::new(None));

        if let Some(mut err_pipe) = stderr {
            let tail_clone = Arc::clone(&stderr_tail);
            #[cfg(feature = "ebpf-remote")]
            let keylog_clone = Arc::clone(&keylog_queue);
            #[cfg(feature = "ebpf-remote")]
            let status_clone = Arc::clone(&ebpf_status);
            thread::Builder::new()
                .name("wirefin-ssh-stderr".to_string())
                .spawn(move || {
                    #[cfg(feature = "ebpf-remote")]
                    let mut router = StderrKeylogRouter::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        match err_pipe.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                #[cfg(feature = "ebpf-remote")]
                                router.push_chunk(
                                    &buf[..n],
                                    &tail_clone,
                                    &keylog_clone,
                                    &status_clone,
                                );
                                #[cfg(not(feature = "ebpf-remote"))]
                                if let Ok(mut tail) = tail_clone.lock() {
                                    tail.push_str(&String::from_utf8_lossy(&buf[..n]));
                                    if tail.len() > 8192 {
                                        let drop_to = tail.len() - 4096;
                                        let mut idx = drop_to;
                                        while !tail.is_char_boundary(idx) && idx < tail.len() {
                                            idx += 1;
                                        }
                                        tail.drain(..idx);
                                    }
                                }
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                    #[cfg(feature = "ebpf-remote")]
                    router.flush(&tail_clone, &keylog_clone, &status_clone);
                })
                .ok();
        }

        let stop_fn = Box::new(move || {
            let _ = child.kill();
            let _ = child.wait();
            drop(askpass);
        });

        Ok(RemoteCaptureStream {
            reader: Box::new(stdout),
            stderr_tail,
            keylog_queue,
            #[cfg(feature = "ebpf-remote")]
            ebpf_status,
            stop_fn,
        })
    }

    fn spawn_duplex_stream(
        &self,
        target: &SshTargetConfig,
        auth: &SshRuntimeAuth,
        remote_command: &str,
        initial_stdin: Option<String>,
    ) -> Result<Option<crate::remote::RemoteDuplexStream>, CoreError> {
        let has_pw = auth.ssh_password.is_some();
        let has_jump_pw = auth.jump_password.is_some();
        let ssh_bin = self.resolve_binary();
        let mut args = build_ssh_args_for_binary(ssh_bin, target, has_pw, has_jump_pw);
        enable_ssh_compression(&mut args);
        let mut cmd = Command::new(ssh_bin);
        cmd.args(args)
            .arg(remote_command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let askpass = if has_pw || has_jump_pw {
            let guard = EphemeralAskpass::create()?;
            guard.apply(
                &mut cmd,
                auth.ssh_password.as_deref(),
                auth.jump_password.as_deref(),
            );
            Some(guard)
        } else {
            None
        };

        let mut child = cmd.spawn().map_err(CoreError::Io)?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| CoreError::Capture("failed to capture ssh stdin pipe".to_string()))?;
        if let Some(secret_line) = initial_stdin {
            stdin
                .write_all(secret_line.as_bytes())
                .map_err(CoreError::Io)?;
            stdin.flush().map_err(CoreError::Io)?;
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| CoreError::Capture("failed to capture ssh stdout pipe".to_string()))?;
        let stderr_tail = Arc::new(Mutex::new(String::new()));
        if let Some(mut stderr) = child.stderr.take() {
            let tail_ref = Arc::clone(&stderr_tail);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stderr.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let txt = String::from_utf8_lossy(&buf[..n]);
                    if let Ok(mut tail) = tail_ref.lock() {
                        tail.push_str(&txt);
                        if tail.len() > 4096 {
                            let trim = tail.len() - 4096;
                            let mut cut = trim;
                            while !tail.is_char_boundary(cut) && cut < tail.len() {
                                cut += 1;
                            }
                            tail.drain(..cut);
                        }
                    }
                }
            });
        }

        let stop_fn = Box::new(move || {
            let _ = child.kill();
            let _ = child.wait();
            drop(askpass);
        });

        Ok(Some(crate::remote::RemoteDuplexStream {
            writer: Box::new(stdin),
            reader: Box::new(stdout),
            stderr_tail,
            stop_fn,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ssh_args_sets_batch_mode_and_options() {
        let target = SshTargetConfig {
            host: "10.0.0.8".into(),
            port: Some(2222),
            username: Some("ops".into()),
            identity_file: Some("/tmp/id_ed25519".into()),
            proxy_jump: Some("bastion.example.com".into()),
            jump: None,
            use_ssh_config: false,
            label: None,
        };

        let args = build_ssh_args(&target, false);
        assert!(args.contains(&"-T".to_string()));
        assert!(args.contains(&"BatchMode=yes".to_string()));
        assert!(args.contains(&"-F".to_string()));
        assert!(args.contains(&"-p".to_string()));
        assert!(args.contains(&"2222".to_string()));
        assert!(args.contains(&"-l".to_string()));
        assert!(args.contains(&"ops".to_string()));
        assert!(args.contains(&"-i".to_string()));
        assert!(args.contains(&"/tmp/id_ed25519".to_string()));
        assert!(args.contains(&"-J".to_string()));
        assert!(args.contains(&"bastion.example.com".to_string()));
        assert_eq!(args.last().map(String::as_str), Some("10.0.0.8"));

        let pw_args = build_ssh_args(&target, true);
        assert!(!pw_args.contains(&"BatchMode=yes".to_string()));
    }

    #[test]
    fn ephemeral_askpass_cleans_up_on_drop() {
        let path = {
            let guard = EphemeralAskpass::create().unwrap();
            assert!(guard.path.exists());
            let content = fs::read_to_string(&guard.path).unwrap();
            assert!(content.contains("WIREFIN_SSH_PW_VAL"));
            guard.path.clone()
        };
        assert!(!path.exists());
    }

    #[test]
    fn jump_host_with_custom_key_and_password_uses_isolated_proxy_command() {
        let target = SshTargetConfig {
            host: "10.0.0.9".into(),
            port: Some(22),
            username: Some("root".into()),
            identity_file: Some("/tmp/id_target".into()),
            proxy_jump: None,
            jump: Some(SshJumpConfig {
                host: "bastion.internal".into(),
                port: Some(2222),
                username: Some("jumpuser".into()),
                identity_file: Some("/tmp/id_jump".into()),
            }),
            use_ssh_config: true,
            label: None,
        };

        // Jump uses key + password, target uses key only: outer has BatchMode=yes, inner omits it
        let args = build_ssh_args_with_auth(&target, false, true);
        assert!(args.contains(&"BatchMode=yes".to_string()));
        let proxy = args
            .iter()
            .find(|a| a.starts_with("ProxyCommand="))
            .expect("expected ProxyCommand");
        assert!(proxy.contains("bastion.internal"));
        assert!(proxy.contains("2222"));
        assert!(proxy.contains("jumpuser"));
        assert!(proxy.contains("/tmp/id_jump"));
        assert!(proxy.contains("WIREFIN_SSH_JUMP_PW_VAL"));
        assert!(!proxy.contains("BatchMode=yes"));

        // Jump uses key only, target uses password: outer omits BatchMode, inner sets BatchMode=yes
        let args_target_pw = build_ssh_args_with_auth(&target, true, false);
        assert!(!args_target_pw.contains(&"BatchMode=yes".to_string()));
        let proxy2 = args_target_pw
            .iter()
            .find(|a| a.starts_with("ProxyCommand="))
            .expect("expected ProxyCommand");
        assert!(proxy2.contains("BatchMode=yes"));
        assert!(!proxy2.contains("WIREFIN_SSH_JUMP_PW_VAL"));
    }

    #[test]
    fn enable_ssh_compression_inserts_before_host() {
        let target = SshTargetConfig {
            host: "10.0.0.10".into(),
            ..Default::default()
        };
        let mut args = build_ssh_args(&target, false);
        enable_ssh_compression(&mut args);
        let len = args.len();
        assert_eq!(args[len - 3], "-o");
        assert_eq!(args[len - 2], "Compression=yes");
        assert_eq!(args[len - 1], "10.0.0.10");
    }
}
