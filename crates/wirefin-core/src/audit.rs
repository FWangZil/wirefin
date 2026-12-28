//! Structured NDJSON operational and security audit logger (pure `std`, zero external crates).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default maximum size per log file before rotation (5 MiB).
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// Default maximum number of rotated backup files (`.1` .. `.5`).
pub const MAX_ROTATED_FILES: usize = 5;

const AUDIT_FILE_NAME: &str = "audit.jsonl";
const APP_FILE_NAME: &str = "wirefin.log.jsonl";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogCategory {
    Audit,
    App,
}

impl LogCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::App => "app",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub ts: String,
    pub ts_ms: u64,
    pub level: String,
    pub category: String,
    pub event: String,
    pub component: String,
    pub actor: String,
    pub summary: String,
    pub fields: Vec<(String, String)>,
}

/// Resolves the default Wirefin log directory.
///
/// Precedence:
/// 1. `WIREFIN_LOG_DIR` if set and non-empty.
/// 2. Platform config/data directory:
///    - macOS: `$HOME/Library/Application Support/wirefin/logs`
///    - Windows: `%APPDATA%\wirefin\logs` (or `%LOCALAPPDATA%\wirefin\logs`)
///    - Linux/other: `$XDG_CONFIG_HOME/wirefin/logs` or `$HOME/.config/wirefin/logs`
/// 3. Fallback: `std::env::temp_dir().join("wirefin-logs")`
pub fn default_log_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("WIREFIN_LOG_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    // Prevent `cargo test` binaries from writing mock audit events into the user's real log dir.
    if let Ok(exe) = std::env::current_exe()
        && is_test_runner_exe(&exe)
    {
        return std::env::temp_dir().join("wirefin-test-logs");
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("wirefin")
                .join("logs");
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return PathBuf::from(appdata).join("wirefin").join("logs");
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local).join("wirefin").join("logs");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("wirefin").join("logs");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".config")
                .join("wirefin")
                .join("logs");
        }
    }

    std::env::temp_dir().join("wirefin-logs")
}

/// Thread-safe file writer for structured NDJSON operational & security audit logs.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    dir: PathBuf,
    component: String,
    actor: String,
    max_bytes: u64,
    max_files: usize,
}

impl AuditLogger {
    pub fn new(component: impl Into<String>) -> Self {
        Self::with_dir_and_limits(
            default_log_dir(),
            component,
            MAX_LOG_FILE_BYTES,
            MAX_ROTATED_FILES,
        )
    }

    pub fn with_dir_and_limits(
        dir: PathBuf,
        component: impl Into<String>,
        max_bytes: u64,
        max_files: usize,
    ) -> Self {
        Self {
            dir,
            component: sanitize_control_chars(&component.into()),
            actor: detect_actor(),
            max_bytes,
            max_files,
        }
    }

    pub fn set_component(&mut self, component: impl Into<String>) {
        self.component = sanitize_control_chars(&component.into());
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn audit_path(&self) -> PathBuf {
        self.dir.join(AUDIT_FILE_NAME)
    }

    pub fn app_path(&self) -> PathBuf {
        self.dir.join(APP_FILE_NAME)
    }

    pub fn audit(&self, event: &str, level: LogLevel, summary: &str, fields: &[(&str, &str)]) {
        let record = self.build_record(LogCategory::Audit, level, event, summary, fields);
        let line = format_record_json(&record);
        let _ = self.append_line(&self.audit_path(), &line);
        if matches!(level, LogLevel::Warn | LogLevel::Error) {
            let _ = self.append_line(&self.app_path(), &line);
        }
    }

    pub fn app(&self, level: LogLevel, event: &str, summary: &str, fields: &[(&str, &str)]) {
        let record = self.build_record(LogCategory::App, level, event, summary, fields);
        let line = format_record_json(&record);
        let _ = self.append_line(&self.app_path(), &line);
    }

    pub fn read_recent_audit(&self, limit: usize) -> Vec<AuditRecord> {
        read_recent_from_path(&self.audit_path(), limit)
    }

    pub fn read_recent_app(&self, limit: usize) -> Vec<AuditRecord> {
        read_recent_from_path(&self.app_path(), limit)
    }

    pub fn clear(&self) -> std::io::Result<()> {
        for base in [self.audit_path(), self.app_path()] {
            if base.exists() {
                fs::remove_file(&base)?;
            }
            for i in 1..=self.max_files {
                let rotated = rotated_path(&base, i);
                if rotated.exists() {
                    let _ = fs::remove_file(&rotated);
                }
            }
        }
        Ok(())
    }

    fn build_record(
        &self,
        category: LogCategory,
        level: LogLevel,
        event: &str,
        summary: &str,
        fields: &[(&str, &str)],
    ) -> AuditRecord {
        let (ts, ts_ms) = current_timestamp();
        let sanitized_fields = fields
            .iter()
            .map(|(k, v)| {
                let clean_key = sanitize_control_chars(k);
                let clean_val = if is_secret_log_key(&clean_key) {
                    "[REDACTED]".to_string()
                } else {
                    sanitize_control_chars(v)
                };
                (clean_key, clean_val)
            })
            .collect();

        AuditRecord {
            ts,
            ts_ms,
            level: level.as_str().to_string(),
            category: category.as_str().to_string(),
            event: sanitize_control_chars(event),
            component: self.component.clone(),
            actor: self.actor.clone(),
            summary: sanitize_control_chars(summary),
            fields: sanitized_fields,
        }
    }

    fn append_line(&self, path: &Path, line: &str) -> std::io::Result<()> {
        ensure_log_dir(&self.dir)?;
        let needed = line.len() as u64 + 1;
        if self.max_bytes > 0
            && let Ok(meta) = fs::metadata(path)
            && meta.len() > 0
            && meta.len().saturating_add(needed) > self.max_bytes
        {
            rotate_file(path, self.max_files)?;
        }

        let mut file = open_log_file(path)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.flush()?;
        Ok(())
    }
}

static GLOBAL_LOGGER: OnceLock<Mutex<AuditLogger>> = OnceLock::new();

fn global_logger() -> &'static Mutex<AuditLogger> {
    GLOBAL_LOGGER.get_or_init(|| Mutex::new(AuditLogger::new("wirefin")))
}

/// Initializes (or updates the component name of) the global default logger.
pub fn init_default_logger(component: &str) {
    if let Ok(mut guard) = global_logger().lock() {
        guard.set_component(component);
    }
}

/// Returns the active global log directory path.
pub fn log_dir_path() -> PathBuf {
    global_logger()
        .lock()
        .map(|g| g.dir().to_path_buf())
        .unwrap_or_else(|_| default_log_dir())
}

/// Returns the path to `audit.jsonl`.
pub fn audit_log_path() -> PathBuf {
    global_logger()
        .lock()
        .map(|g| g.audit_path())
        .unwrap_or_else(|_| default_log_dir().join(AUDIT_FILE_NAME))
}

/// Returns the path to `wirefin.log.jsonl`.
pub fn app_log_path() -> PathBuf {
    global_logger()
        .lock()
        .map(|g| g.app_path())
        .unwrap_or_else(|_| default_log_dir().join(APP_FILE_NAME))
}

/// Records a security/operational audit event to `audit.jsonl`.
///
/// Events with level `Warn` or `Error` are also mirrored to `wirefin.log.jsonl`.
pub fn audit_event(event: &str, level: LogLevel, summary: &str, fields: &[(&str, &str)]) {
    if let Ok(guard) = global_logger().lock() {
        guard.audit(event, level, summary, fields);
    }
}

/// Records an operational diagnostic log entry to `wirefin.log.jsonl`.
pub fn app_log(level: LogLevel, event: &str, summary: &str, fields: &[(&str, &str)]) {
    if let Ok(guard) = global_logger().lock() {
        guard.app(level, event, summary, fields);
    }
}

/// Reads up to `limit` most recent valid audit records from `audit.jsonl`, newest-first.
pub fn read_recent_audit_events(limit: usize) -> Vec<AuditRecord> {
    global_logger()
        .lock()
        .map(|g| g.read_recent_audit(limit))
        .unwrap_or_default()
}

/// Reads up to `limit` most recent operational log records from `wirefin.log.jsonl`, newest-first.
pub fn read_recent_app_logs(limit: usize) -> Vec<AuditRecord> {
    global_logger()
        .lock()
        .map(|g| g.read_recent_app(limit))
        .unwrap_or_default()
}

fn read_recent_from_path(path: &Path, limit: usize) -> Vec<AuditRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for line_res in reader.lines() {
        let Ok(line) = line_res else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rec) = parse_audit_record_json(trimmed) {
            records.push(rec);
        }
    }
    records.reverse();
    records.truncate(limit);
    records
}

fn is_test_runner_exe(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let in_cargo_test_dir = normalized.contains("/target/")
        && (normalized.contains("/deps/") || normalized.contains("/build/"));
    if !in_cargo_test_dir {
        return false;
    }
    let stem = path.file_stem().and_then(|n| n.to_str()).unwrap_or("");
    if let Some((_, suffix)) = stem.rsplit_once('-') {
        suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        false
    }
}

/// Clears active and rotated log files in the global log directory.
pub fn clear_audit_logs() -> std::io::Result<()> {
    let guard = global_logger()
        .lock()
        .map_err(|_| std::io::Error::other("audit logger mutex poisoned"))?;
    guard.clear()
}

fn ensure_log_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn open_log_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let name = base
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wirefin.log");
    base.with_file_name(format!("{name}.{index}"))
}

fn rotate_file(base: &Path, max_files: usize) -> std::io::Result<()> {
    if max_files == 0 {
        let _ = fs::remove_file(base);
        return Ok(());
    }
    let oldest = rotated_path(base, max_files);
    if oldest.exists() {
        let _ = fs::remove_file(&oldest);
    }
    for i in (1..max_files).rev() {
        let src = rotated_path(base, i);
        let dst = rotated_path(base, i + 1);
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    if base.exists() {
        fs::rename(base, rotated_path(base, 1))?;
    }
    Ok(())
}

fn detect_actor() -> String {
    for var in ["USER", "USERNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return sanitize_control_chars(trimmed);
            }
        }
    }
    "local".to_string()
}

fn is_secret_log_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .flat_map(|c| c.to_lowercase())
        .collect();
    matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "passphrase"
            | "secret"
            | "token"
            | "apikey"
            | "xapikey"
            | "xauthtoken"
            | "xaccesstoken"
            | "xrefreshtoken"
            | "xsecretkey"
            | "xsessiontoken"
            | "xvaulttoken"
            | "xgoogapikey"
            | "xamzsecuritytoken"
            | "authorization"
            | "proxyauthorization"
            | "cookie"
            | "setcookie"
            | "privatekey"
            | "sshpassword"
            | "sudopassword"
            | "jumppassword"
            | "clientsecret"
            | "appsecret"
            | "apisecret"
            | "secretkey"
            | "accesskeysecret"
            | "authtoken"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "sessiontoken"
            | "csrftoken"
            | "xsrftoken"
            | "credential"
            | "credentials"
            | "dbpassword"
            | "redispassword"
            | "smtppassword"
            | "mysqlpwd"
            | "pgpassword"
    )
}

fn sanitize_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\r' | '\n' | '\0') || (ch as u32) < 0x20 {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn current_timestamp() -> (String, u64) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let ts_ms = dur.as_millis() as u64;
    (format_utc_iso8601(secs), ts_ms)
}

/// Formats Unix epoch seconds as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) using
/// Howard Hinnant's civil-from-days algorithm (zero external crates).
fn format_utc_iso8601(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn format_record_json(rec: &AuditRecord) -> String {
    let mut out = String::with_capacity(256);
    out.push('{');
    push_json_kv_str(&mut out, "ts", &rec.ts, false);
    out.push_str(",\"ts_ms\":");
    out.push_str(&rec.ts_ms.to_string());
    push_json_kv_str(&mut out, "level", &rec.level, true);
    push_json_kv_str(&mut out, "category", &rec.category, true);
    push_json_kv_str(&mut out, "event", &rec.event, true);
    push_json_kv_str(&mut out, "component", &rec.component, true);
    push_json_kv_str(&mut out, "actor", &rec.actor, true);
    push_json_kv_str(&mut out, "summary", &rec.summary, true);
    out.push_str(",\"fields\":{");
    for (idx, (k, v)) in rec.fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, k);
        out.push(':');
        push_json_str(&mut out, v);
    }
    out.push_str("}}");
    out
}

fn push_json_kv_str(out: &mut String, key: &str, val: &str, leading_comma: bool) {
    if leading_comma {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    push_json_str(out, val);
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Minimal pure-std JSON object parser for reading back AuditRecord NDJSON
// ---------------------------------------------------------------------------

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn consume(&mut self, expected: u8) -> bool {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if !self.consume(b'"') {
            return None;
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Some(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return None;
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).ok()?;
                        self.pos += 4;
                        let code = u16::from_str_radix(hex, 16).ok()?;
                        if (0xD800..=0xDBFF).contains(&code)
                            && self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u")
                            && self.pos + 6 <= self.bytes.len()
                        {
                            let low_hex =
                                std::str::from_utf8(&self.bytes[self.pos + 2..self.pos + 6])
                                    .ok()?;
                            let low = u16::from_str_radix(low_hex, 16).ok()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                self.pos += 6;
                                let scalar = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                out.push(char::from_u32(scalar).unwrap_or('\u{FFFD}'));
                                continue;
                            }
                        }
                        out.push(char::from_u32(code as u32).unwrap_or('\u{FFFD}'));
                    }
                    _ => return None,
                }
            } else {
                // Decode UTF-8 sequence starting at self.pos - 1.
                let start = self.pos - 1;
                let s = std::str::from_utf8(&self.bytes[start..]).ok();
                if let Some(valid) = s {
                    let ch = valid.chars().next()?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                } else {
                    // Find length of current UTF-8 character manually.
                    let len = match b {
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        0xF0..=0xF7 => 4,
                        _ => return None,
                    };
                    if start + len > self.bytes.len() {
                        return None;
                    }
                    let ch_str = std::str::from_utf8(&self.bytes[start..start + len]).ok()?;
                    out.push_str(ch_str);
                    self.pos = start + len;
                }
            }
        }
        None
    }

    fn parse_u64(&mut self) -> Option<u64> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .parse()
            .ok()
    }

    fn skip_value(&mut self) -> Option<()> {
        match self.peek()? {
            b'"' => {
                self.parse_string()?;
                Some(())
            }
            b'{' => {
                self.consume(b'{');
                if self.consume(b'}') {
                    return Some(());
                }
                loop {
                    self.parse_string()?;
                    if !self.consume(b':') {
                        return None;
                    }
                    self.skip_value()?;
                    if self.consume(b',') {
                        continue;
                    }
                    return self.consume(b'}').then_some(());
                }
            }
            b'[' => {
                self.consume(b'[');
                if self.consume(b']') {
                    return Some(());
                }
                loop {
                    self.skip_value()?;
                    if self.consume(b',') {
                        continue;
                    }
                    return self.consume(b']').then_some(());
                }
            }
            b't' => self.consume_literal(b"true"),
            b'f' => self.consume_literal(b"false"),
            b'n' => self.consume_literal(b"null"),
            b'-' | b'0'..=b'9' => {
                while self.pos < self.bytes.len()
                    && !matches!(self.bytes[self.pos], b',' | b'}' | b']')
                    && !self.bytes[self.pos].is_ascii_whitespace()
                {
                    self.pos += 1;
                }
                Some(())
            }
            _ => None,
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Option<()> {
        self.skip_ws();
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_fields_object(&mut self) -> Option<Vec<(String, String)>> {
        if !self.consume(b'{') {
            return None;
        }
        let mut fields = Vec::new();
        if self.consume(b'}') {
            return Some(fields);
        }
        loop {
            let k = self.parse_string()?;
            if !self.consume(b':') {
                return None;
            }
            let v = match self.peek()? {
                b'"' => self.parse_string()?,
                _ => {
                    let start = self.pos;
                    self.skip_value()?;
                    std::str::from_utf8(&self.bytes[start..self.pos])
                        .ok()?
                        .trim()
                        .to_string()
                }
            };
            fields.push((k, v));
            if self.consume(b',') {
                continue;
            }
            return self.consume(b'}').then_some(fields);
        }
    }
}

fn parse_audit_record_json(line: &str) -> Option<AuditRecord> {
    let mut cur = JsonCursor::new(line);
    if !cur.consume(b'{') {
        return None;
    }
    let mut ts = String::new();
    let mut ts_ms = 0u64;
    let mut level = String::new();
    let mut category = String::new();
    let mut event = String::new();
    let mut component = String::new();
    let mut actor = String::new();
    let mut summary = String::new();
    let mut fields = Vec::new();

    if !cur.consume(b'}') {
        loop {
            let key = cur.parse_string()?;
            if !cur.consume(b':') {
                return None;
            }
            match key.as_str() {
                "ts" => ts = cur.parse_string()?,
                "ts_ms" => ts_ms = cur.parse_u64()?,
                "level" => level = cur.parse_string()?,
                "category" => category = cur.parse_string()?,
                "event" => event = cur.parse_string()?,
                "component" => component = cur.parse_string()?,
                "actor" => actor = cur.parse_string()?,
                "summary" => summary = cur.parse_string()?,
                "fields" => fields = cur.parse_fields_object()?,
                _ => cur.skip_value()?,
            }
            if cur.consume(b',') {
                continue;
            }
            if !cur.consume(b'}') {
                return None;
            }
            break;
        }
    }

    if event.is_empty() {
        return None;
    }
    Some(AuditRecord {
        ts,
        ts_ms,
        level,
        category,
        event,
        component,
        actor,
        summary,
        fields,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_log_dir(tag: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "wirefin_audit_test_{tag}_{}_{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn utc_iso8601_formatting_is_exact() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_utc_iso8601(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn ndjson_escaping_secret_redaction_and_roundtrip() {
        let dir = temp_log_dir("escaping");
        let logger = AuditLogger::with_dir_and_limits(dir.clone(), "test-comp", 1024 * 1024, 3);

        logger.audit(
            "ssh.connect",
            LogLevel::Info,
            "Connected to \"prod\"\nline2\\path\0end",
            &[
                ("host", "10.0.0.1"),
                ("ssh_password", "hunter2"),
                ("Authorization", "Bearer abc"),
                ("x-api-key", "sk-1234"),
                ("note", "ok\t\"quoted\"中文"),
            ],
        );

        let raw = fs::read_to_string(logger.audit_path()).expect("read audit.jsonl");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(!raw.contains("hunter2"));
        assert!(!raw.contains("sk-1234"));
        assert!(!raw.contains("Bearer abc"));
        assert!(raw.contains("[REDACTED]"));

        let parsed = logger.read_recent_audit(10);
        assert_eq!(parsed.len(), 1);
        let rec = &parsed[0];
        assert_eq!(rec.event, "ssh.connect");
        assert_eq!(rec.level, "INFO");
        assert_eq!(rec.category, "audit");
        assert_eq!(rec.component, "test-comp");
        assert!(rec.summary.contains("Connected to \"prod\""));
        assert!(!rec.summary.contains('\n'));
        assert!(!rec.summary.contains('\0'));

        let field_map: std::collections::HashMap<_, _> = rec.fields.iter().cloned().collect();
        assert_eq!(field_map.get("host").map(String::as_str), Some("10.0.0.1"));
        assert_eq!(
            field_map.get("ssh_password").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            field_map.get("Authorization").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            field_map.get("x-api-key").map(String::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            field_map.get("note").map(String::as_str),
            Some("ok \"quoted\"中文")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn warn_and_error_audit_events_mirror_to_app_log() {
        let dir = temp_log_dir("mirror");
        let logger = AuditLogger::with_dir_and_limits(dir.clone(), "mcp", 1024 * 1024, 3);

        logger.audit("evt.info", LogLevel::Info, "info only", &[]);
        logger.audit("evt.warn", LogLevel::Warn, "warn mirrored", &[]);
        logger.audit("evt.err", LogLevel::Error, "err mirrored", &[]);

        let audit_raw = fs::read_to_string(logger.audit_path()).unwrap();
        let app_raw = fs::read_to_string(logger.app_path()).unwrap();
        assert_eq!(audit_raw.lines().count(), 3);
        assert_eq!(app_raw.lines().count(), 2);
        assert!(app_raw.contains("evt.warn"));
        assert!(app_raw.contains("evt.err"));
        assert!(!app_raw.contains("evt.info"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_and_recent_audit_ordering() {
        let dir = temp_log_dir("rotate");
        let logger = AuditLogger::with_dir_and_limits(dir.clone(), "rot", 420, 2);

        for i in 0..8 {
            logger.audit(
                &format!("evt.{i}"),
                LogLevel::Info,
                &format!("Event number {i} with padding payload to trigger rotation"),
                &[("seq", &i.to_string())],
            );
        }

        assert!(logger.audit_path().exists());
        assert!(rotated_path(&logger.audit_path(), 1).exists());
        assert!(rotated_path(&logger.audit_path(), 2).exists());
        assert!(!rotated_path(&logger.audit_path(), 3).exists());

        // Write a few more entries without rotating and verify newest-first truncation
        let dir2 = temp_log_dir("order");
        let logger2 = AuditLogger::with_dir_and_limits(dir2.clone(), "ord", 1024 * 1024, 2);
        for i in 1..=5 {
            logger2.audit(&format!("step.{i}"), LogLevel::Info, "ok", &[]);
        }
        let recent = logger2.read_recent_audit(3);
        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0].event, "step.5");
        assert_eq!(recent[1].event, "step.4");
        assert_eq!(recent[2].event, "step.3");

        let _ = logger2.clear();
        assert!(!logger2.audit_path().exists());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[cfg(unix)]
    #[test]
    fn unix_log_dir_and_file_permissions_are_strict() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_log_dir("perms");
        let logger = AuditLogger::with_dir_and_limits(dir.clone(), "perm", 1024 * 1024, 2);
        logger.audit("perm.check", LogLevel::Info, "hello", &[]);

        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(logger.audit_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_runner_exe_detection_isolates_cargo_tests() {
        assert!(is_test_runner_exe(Path::new(
            "/work/wirefin/target/debug/deps/wirefin_mcp-a928e8e3a9d003aa"
        )));
        assert!(is_test_runner_exe(Path::new(
            "/work/wirefin/target/debug/build/wirefin-mcp/a928e8e3a9d003aa/out/wirefin_mcp-a928e8e3a9d003aa"
        )));
        assert!(!is_test_runner_exe(Path::new(
            "/work/wirefin/target/release/wirefin"
        )));
        assert!(!is_test_runner_exe(Path::new(
            "/Applications/Wirefin.app/Contents/MacOS/wirefin-desktop"
        )));
    }
}
