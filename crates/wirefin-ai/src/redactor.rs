//! Enterprise secret and PII redaction applied before packet/header data leaves the host
//! (cloud LLM prompts, MCP tool outputs, hex dumps, and search snippets).

/// Enterprise secret & PII redactor with zero external dependencies.
#[derive(Debug, Clone)]
pub struct SecretRedactor {
    pub enabled: bool,
    pub redact_pii: bool,
}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self {
            enabled: true,
            redact_pii: true,
        }
    }
}

impl SecretRedactor {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            redact_pii: enabled,
        }
    }

    pub fn with_pii(enabled: bool, redact_pii: bool) -> Self {
        Self {
            enabled,
            redact_pii,
        }
    }

    pub fn redact_header(&self, name: &str, value: &str) -> String {
        if !self.enabled {
            return value.to_string();
        }
        if is_sensitive_key(name) {
            return "[REDACTED]".to_string();
        }
        self.redact_text(value)
    }

    pub fn redact_text(&self, input: &str) -> String {
        if !self.enabled {
            return input.to_string();
        }

        let mut lines = Vec::new();
        let mut in_pem_private_key = false;

        for line in input.lines() {
            if in_pem_private_key {
                if is_pem_private_key_end(line) {
                    in_pem_private_key = false;
                }
                continue;
            }
            if is_pem_private_key_begin(line) {
                lines.push("[REDACTED_PRIVATE_KEY]".to_string());
                if !is_pem_private_key_end(line) {
                    in_pem_private_key = true;
                }
                continue;
            }

            // Full-line sensitive HTTP header or single-pair JSON line.
            if let Some((k, v)) = line.split_once(':') {
                let raw_key = k.trim();
                let is_header_or_single_json_key = !raw_key.is_empty()
                    && !raw_key.contains('{')
                    && !raw_key.contains(' ')
                    && is_sensitive_key(raw_key);
                if is_header_or_single_json_key {
                    let is_json_pair = raw_key.starts_with('"')
                        && raw_key.ends_with('"')
                        && v.trim_start().starts_with('"');
                    if is_json_pair {
                        // Guard against single-line multi-field JSON where `v` contains more pairs after closing quote.
                        let v_trim = v.trim_start();
                        if let Some(end_q) = find_json_string_end(v_trim, 1) {
                            let after_q = v_trim[end_q + 1..].trim();
                            if after_q.is_empty() || after_q == "," {
                                let trailing_comma = if after_q == "," { "," } else { "" };
                                lines.push(format!(
                                    "{}: \"[REDACTED]\"{trailing_comma}",
                                    k.trim_end()
                                ));
                                continue;
                            }
                        }
                    } else {
                        lines.push(format!("{}: [REDACTED]", k.trim_end()));
                        continue;
                    }
                }
            }

            lines.push(redact_tokens_in_line(line, self.redact_pii));
        }

        lines.join("\n")
    }

    /// Masks sensitive values in-place inside raw bytes with `b'*'`, preserving exact length and offsets.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        if !self.enabled {
            return input.to_vec();
        }

        let mut out = input.to_vec();
        let mut ranges: Vec<(usize, usize)> = Vec::new();

        // Scan contiguous ASCII runs (newlines allowed so PEM blocks & HTTP headers are seen together).
        let mut pos = 0usize;
        while pos < out.len() {
            while pos < out.len() && !is_scan_byte(out[pos]) {
                pos += 1;
            }
            let start = pos;
            while pos < out.len() && is_scan_byte(out[pos]) {
                pos += 1;
            }
            if pos > start {
                collect_sensitive_byte_spans(&out[start..pos], start, self.redact_pii, &mut ranges);
            }
        }

        for (s, e) in ranges {
            let s = s.min(out.len());
            let e = e.min(out.len());
            for b in &mut out[s..e] {
                *b = b'*';
            }
        }
        out
    }
}

fn is_scan_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t')
}

/// Exact normalized match against enterprise sensitive HTTP headers, JSON/query/form keys, and PII keys.
pub fn is_sensitive_key(name: &str) -> bool {
    let normalized: String = name
        .trim()
        .trim_matches(|c: char| matches!(c, '"' | '\''))
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .flat_map(|c| c.to_lowercase())
        .collect();

    matches!(
        normalized.as_str(),
        // Headers & Auth tokens
        "authorization"
            | "proxyauthorization"
            | "cookie"
            | "setcookie"
            | "xapikey"
            | "apikey"
            | "xauthtoken"
            | "xaccesstoken"
            | "xrefreshtoken"
            | "xsecretkey"
            | "xcsrftoken"
            | "xxsrftoken"
            | "xsessiontoken"
            | "xsessionid"
            | "sessionid"
            | "privatetoken"
            | "xtoken"
            | "xamzsecuritytoken"
            | "xgoogapikey"
            | "xvaulttoken"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "authtoken"
            | "sessiontoken"
            | "csrftoken"
            | "xsrftoken"
            // Body / JSON / Query / Form secret keys
            | "password"
            | "passwd"
            | "pwd"
            | "passphrase"
            | "secret"
            | "clientsecret"
            | "appsecret"
            | "apisecret"
            | "secretkey"
            | "accesskeysecret"
            | "privatekey"
            | "signingkey"
            | "encryptionkey"
            | "masterkey"
            | "sessionsecret"
            | "token"
            | "credential"
            | "credentials"
            | "dbpassword"
            | "redispassword"
            | "smtppassword"
            | "sshpassword"
            | "sudopassword"
            | "jumppassword"
            | "mysqlpwd"
            | "pgpassword"
            | "cardnumber"
            | "creditcard"
            | "cvv"
            | "cvc"
            | "bankcard"
            | "idcard"
            | "idnumber"
    )
}

fn is_pem_private_key_begin(line: &str) -> bool {
    let up = line.to_ascii_uppercase();
    up.contains("-----BEGIN ") && up.contains("PRIVATE KEY-----")
}

fn is_pem_private_key_end(line: &str) -> bool {
    let up = line.to_ascii_uppercase();
    up.contains("-----END ") && up.contains("PRIVATE KEY-----")
}

fn find_json_string_end(s: &str, start_after_open_quote: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start_after_open_quote;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn redact_tokens_in_line(line: &str, redact_pii: bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let bytes = line.as_bytes();

    while i < bytes.len() {
        // 1. Inline JSON sensitive string pair: `"<sensitive_key>": "<value>"`
        if bytes[i] == b'"'
            && let Some(key_end) = find_json_string_end(line, i + 1)
        {
            let key = &line[i + 1..key_end];
            if is_sensitive_key(key) {
                let mut cur = key_end + 1;
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && bytes[cur] == b':' {
                    cur += 1;
                    while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                        cur += 1;
                    }
                    if cur < bytes.len()
                        && bytes[cur] == b'"'
                        && let Some(val_end) = find_json_string_end(line, cur + 1)
                    {
                        let inner = &line[cur + 1..val_end];
                        out.push_str(&line[i..=cur]);
                        if let Some(jwt_len) = match_jwt_prefix(inner)
                            && jwt_len == inner.len()
                        {
                            out.push_str("[REDACTED_JWT]\"");
                        } else if inner.starts_with("Bearer ")
                            || inner.starts_with("bearer ")
                            || inner.starts_with("Basic ")
                            || inner.starts_with("basic ")
                        {
                            let scheme_end = inner.find(' ').unwrap();
                            out.push_str(&inner[..=scheme_end]);
                            out.push_str("[REDACTED]\"");
                        } else {
                            out.push_str("[REDACTED]\"");
                        }
                        i = val_end + 1;
                        continue;
                    }
                }
            }
        }

        // 2. URL embedded credentials: `scheme://user:pass@host`
        if bytes[i..].starts_with(b"://")
            && let Some((pass_start, pass_end)) = find_url_password_span(line, i)
        {
            out.push_str(&line[i..pass_start]);
            out.push_str("[REDACTED]");
            i = pass_end;
            continue;
        }

        // 3. Case-insensitive `Bearer <token>` or `Basic <base64>`
        if let Some((ws_end, tok_end)) = match_auth_scheme_token(bytes, i) {
            out.push_str(&line[i..ws_end]);
            out.push_str("[REDACTED]");
            i = tok_end;
            continue;
        }

        // 4. Redis `AUTH <pass>` or `AUTH <user> <pass>`
        if let Some((mask_start, mask_end)) = match_redis_auth(bytes, i) {
            out.push_str(&line[i..mask_start]);
            out.push_str("[REDACTED]");
            i = mask_end;
            continue;
        }

        // 5. SQL `IDENTIFIED BY '<secret>'` / `WITH PASSWORD '<secret>'`
        if let Some((val_start, val_end)) = match_sql_secret_clause(bytes, i) {
            out.push_str(&line[i..val_start]);
            out.push_str("[REDACTED]");
            i = val_end;
            continue;
        }

        // 6. SDP SRTP inline keying material (`inline:<base64key>`)
        if bytes[i..].len() >= 7
            && line[i..].is_char_boundary(7)
            && line[i..i + 7].eq_ignore_ascii_case("inline:")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let key_start = i + 7;
            let mut key_end = key_start;
            while key_end < bytes.len()
                && !bytes[key_end].is_ascii_whitespace()
                && !matches!(
                    bytes[key_end],
                    b'"' | b'\'' | b'|' | b';' | b',' | b'}' | b']'
                )
            {
                key_end += 1;
            }
            if key_end > key_start {
                out.push_str(&line[i..key_start]);
                out.push_str("[REDACTED]");
                i = key_end;
                continue;
            }
        }

        // 7. SIP Digest auth response (`response="<hex>"`)
        if bytes[i..].len() >= 10
            && line[i..].is_char_boundary(10)
            && line[i..i + 10].eq_ignore_ascii_case("response=\"")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let val_start = i + 10;
            if let Some(rel_end) = line[val_start..].find('"')
                && rel_end >= 8
            {
                out.push_str(&line[i..val_start]);
                out.push_str("[REDACTED]\"");
                i = val_start + rel_end + 1;
                continue;
            }
        }

        // 8. Inline Query / Form / KV pairs: `(<sensitive_key>)=([^&\s"'#;,}]+)`
        if (i == 0
            || matches!(
                bytes[i - 1],
                b'?' | b'&' | b';' | b',' | b'(' | b' ' | b'\t' | b'"' | b'\''
            ))
            && let Some((val_start, val_end)) = match_kv_secret(bytes, i)
        {
            out.push_str(&line[i..val_start]);
            let val = &line[val_start..val_end];
            if let Some(jwt_len) = match_jwt_prefix(val)
                && jwt_len == val.len()
            {
                out.push_str("[REDACTED_JWT]");
            } else {
                out.push_str("[REDACTED]");
            }
            i = val_end;
            continue;
        }

        // 9. Well-known credential prefixes anywhere in text
        if (i == 0 || !is_prefix_boundary_char(bytes[i - 1]))
            && let Some(tok_len) = match_known_credential_prefix(&bytes[i..])
        {
            out.push_str("[REDACTED]");
            i += tok_len;
            continue;
        }

        // 10. Inline JWT starting with `eyJ`
        if bytes[i..].starts_with(b"eyJ")
            && (i == 0 || !is_jwt_char(bytes[i - 1]))
            && let Some(jwt_end) = match_jwt_prefix(&line[i..])
        {
            out.push_str("[REDACTED_JWT]");
            i += jwt_end;
            continue;
        }

        // 11. High-precision PII masking
        if redact_pii && let Some((masked, consumed)) = match_pii_at(bytes, i) {
            out.push_str(&masked);
            i += consumed;
            continue;
        }

        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn collect_sensitive_byte_spans(
    chunk: &[u8],
    base_offset: usize,
    redact_pii: bool,
    out: &mut Vec<(usize, usize)>,
) {
    // Pass 1: Line-by-line scan for PEM private key blocks and sensitive HTTP headers.
    let mut line_start = 0usize;
    let mut in_pem = false;
    while line_start < chunk.len() {
        let rel_nl = chunk[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| line_start + p);
        let line_end = rel_nl.unwrap_or(chunk.len());
        let content_end = if line_end > line_start && chunk[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        let line = &chunk[line_start..content_end];

        if let Ok(line_str) = std::str::from_utf8(line) {
            if in_pem {
                if is_pem_private_key_end(line_str) {
                    in_pem = false;
                } else if !line.is_empty() {
                    out.push((base_offset + line_start, base_offset + content_end));
                }
            } else if is_pem_private_key_begin(line_str) {
                if !is_pem_private_key_end(line_str) {
                    in_pem = true;
                }
            } else if let Some(colon_rel) = line.iter().position(|&b| b == b':') {
                let raw_key = &line_str[..colon_rel];
                let trimmed_key = raw_key.trim();
                if !trimmed_key.is_empty()
                    && !trimmed_key.contains('{')
                    && !trimmed_key.contains(' ')
                    && is_sensitive_key(trimmed_key)
                {
                    let mut val_start = colon_rel + 1;
                    while val_start < line.len() && line[val_start].is_ascii_whitespace() {
                        val_start += 1;
                    }
                    if val_start < line.len() {
                        // Trim trailing quote if this looks like a single-line JSON pair `"key": "val",`
                        let is_json = trimmed_key.starts_with('"')
                            && trimmed_key.ends_with('"')
                            && line[val_start] == b'"';
                        if is_json {
                            if let Some(end_q) = find_json_string_end(line_str, val_start + 1) {
                                let after_q = line_str[end_q + 1..].trim();
                                if after_q.is_empty() || after_q == "," {
                                    out.push((
                                        base_offset + line_start + val_start + 1,
                                        base_offset + line_start + end_q,
                                    ));
                                }
                            }
                        } else {
                            out.push((
                                base_offset + line_start + val_start,
                                base_offset + content_end,
                            ));
                        }
                    }
                }
            }
        }

        line_start = match rel_nl {
            Some(nl) => nl + 1,
            None => chunk.len(),
        };
    }

    // Pass 2: Inline token scan across the entire ASCII run.
    let mut i = 0usize;
    while i < chunk.len() {
        // Inline JSON `"<sensitive_key>":"<value>"`
        if chunk[i] == b'"'
            && let Some(key_end) = find_json_string_end_bytes(chunk, i + 1)
            && let Ok(key) = std::str::from_utf8(&chunk[i + 1..key_end])
            && is_sensitive_key(key)
        {
            let mut cur = key_end + 1;
            while cur < chunk.len() && chunk[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur < chunk.len() && chunk[cur] == b':' {
                cur += 1;
                while cur < chunk.len() && chunk[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < chunk.len()
                    && chunk[cur] == b'"'
                    && let Some(val_end) = find_json_string_end_bytes(chunk, cur + 1)
                {
                    if val_end > cur + 1 {
                        out.push((base_offset + cur + 1, base_offset + val_end));
                    }
                    i = val_end + 1;
                    continue;
                }
            }
        }

        // URL credentials
        if chunk[i..].starts_with(b"://")
            && let Ok(s) = std::str::from_utf8(chunk)
            && let Some((ps, pe)) = find_url_password_span(s, i)
        {
            out.push((base_offset + ps, base_offset + pe));
            i = pe;
            continue;
        }

        // Bearer / Basic
        if let Some((ws_end, tok_end)) = match_auth_scheme_token(chunk, i) {
            out.push((base_offset + ws_end, base_offset + tok_end));
            i = tok_end;
            continue;
        }

        // Query / form KV
        if (i == 0
            || matches!(
                chunk[i - 1],
                b'?' | b'&' | b';' | b',' | b'(' | b' ' | b'\t' | b'"' | b'\''
            ))
            && let Some((vs, ve)) = match_kv_secret(chunk, i)
        {
            out.push((base_offset + vs, base_offset + ve));
            i = ve;
            continue;
        }

        // Known credential prefixes
        if (i == 0 || !is_prefix_boundary_char(chunk[i - 1]))
            && let Some(tok_len) = match_known_credential_prefix(&chunk[i..])
        {
            out.push((base_offset + i, base_offset + i + tok_len));
            i += tok_len;
            continue;
        }

        // JWT
        if chunk[i..].starts_with(b"eyJ")
            && (i == 0 || !is_jwt_char(chunk[i - 1]))
            && let Ok(s) = std::str::from_utf8(&chunk[i..])
            && let Some(jwt_len) = match_jwt_prefix(s)
        {
            out.push((base_offset + i, base_offset + i + jwt_len));
            i += jwt_len;
            continue;
        }

        // Redis AUTH
        if let Some((ms, me)) = match_redis_auth(chunk, i) {
            out.push((base_offset + ms, base_offset + me));
            i = me;
            continue;
        }

        // SQL IDENTIFIED BY / WITH PASSWORD
        if let Some((vs, ve)) = match_sql_secret_clause(chunk, i) {
            out.push((base_offset + vs, base_offset + ve));
            i = ve;
            continue;
        }

        // PII (keep non-sensitive prefix/suffix unmasked just like text mode)
        if redact_pii
            && let Some((mask_rel_start, mask_rel_end, consumed)) = match_pii_span(chunk, i)
        {
            out.push((base_offset + mask_rel_start, base_offset + mask_rel_end));
            i += consumed;
            continue;
        }

        i += 1;
    }
}

fn find_json_string_end_bytes(bytes: &[u8], start_after_open_quote: usize) -> Option<usize> {
    let mut i = start_after_open_quote;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn match_auth_scheme_token(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let scheme_len = if bytes[i..].len() >= 6
        && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
        && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
    {
        6
    } else if bytes[i..].len() >= 5
        && bytes[i..i + 5].eq_ignore_ascii_case(b"basic")
        && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
    {
        5
    } else {
        return None;
    };

    let after = i + scheme_len;
    let mut ws_end = after;
    while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
        ws_end += 1;
    }
    if ws_end == after || ws_end >= bytes.len() {
        return None;
    }
    // Avoid double-redacting already masked marker.
    if bytes[ws_end..].starts_with(b"[REDACTED]") {
        return None;
    }
    let mut tok_end = ws_end;
    while tok_end < bytes.len()
        && !bytes[tok_end].is_ascii_whitespace()
        && !matches!(bytes[tok_end], b'"' | b'\'' | b',' | b';' | b'}' | b']')
    {
        tok_end += 1;
    }
    (tok_end > ws_end).then_some((ws_end, tok_end))
}

fn find_url_password_span(s: &str, colon_slash_slash: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    // Extract scheme immediately preceding `://`
    let mut scheme_start = colon_slash_slash;
    while scheme_start > 0
        && (bytes[scheme_start - 1].is_ascii_alphanumeric()
            || matches!(bytes[scheme_start - 1], b'+' | b'-' | b'.'))
    {
        scheme_start -= 1;
    }
    let scheme = &s[scheme_start..colon_slash_slash].to_ascii_lowercase();
    let known = matches!(
        scheme.as_str(),
        "http"
            | "https"
            | "postgres"
            | "postgresql"
            | "mysql"
            | "redis"
            | "amqp"
            | "mongodb"
            | "ftp"
            | "sftp"
            | "ssh"
            | "ws"
            | "wss"
            | "ldap"
    );
    if !known {
        return None;
    }
    let auth_start = colon_slash_slash + 3;
    let mut auth_end = auth_start;
    while auth_end < bytes.len()
        && !bytes[auth_end].is_ascii_whitespace()
        && !matches!(bytes[auth_end], b'/' | b'?' | b'#' | b'"' | b'\'' | b'>')
    {
        auth_end += 1;
    }
    let authority = &s[auth_start..auth_end];
    let at_rel = authority.rfind('@')?;
    let userinfo = &authority[..at_rel];
    let colon_rel = userinfo.find(':')?;
    let pass_start = auth_start + colon_rel + 1;
    let pass_end = auth_start + at_rel;
    if pass_end > pass_start {
        Some((pass_start, pass_end))
    } else {
        None
    }
}

fn match_kv_secret(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut key_end = i;
    while key_end < bytes.len()
        && (bytes[key_end].is_ascii_alphanumeric() || matches!(bytes[key_end], b'_' | b'-'))
    {
        key_end += 1;
    }
    if key_end == i || key_end >= bytes.len() || bytes[key_end] != b'=' {
        return None;
    }
    let key = std::str::from_utf8(&bytes[i..key_end]).ok()?;
    if !is_sensitive_key(key) {
        return None;
    }
    let val_start = key_end + 1;
    let mut val_end = val_start;
    while val_end < bytes.len()
        && !bytes[val_end].is_ascii_whitespace()
        && !matches!(
            bytes[val_end],
            b'&' | b'"' | b'\'' | b'#' | b';' | b',' | b'}' | b')'
        )
    {
        val_end += 1;
    }
    if val_end > val_start {
        Some((val_start, val_end))
    } else {
        None
    }
}

fn match_redis_auth(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if bytes[i..].len() < 5 || !bytes[i..i + 4].eq_ignore_ascii_case(b"auth") {
        return None;
    }
    // Require start-of-line or command boundary (`$` / whitespace / `\r` / `\n`).
    if i > 0
        && !matches!(
            bytes[i - 1],
            b' ' | b'\t' | b'\n' | b'\r' | b';' | b'"' | b'\'' | b'>'
        )
    {
        return None;
    }
    let mut p = i + 4;
    if p >= bytes.len() || !matches!(bytes[p], b' ' | b'\t') {
        return None;
    }
    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    let arg1_start = p;
    while p < bytes.len()
        && !bytes[p].is_ascii_whitespace()
        && !matches!(bytes[p], b'\r' | b'\n' | b'"' | b'\'')
    {
        p += 1;
    }
    let arg1_end = p;
    if arg1_end == arg1_start {
        return None;
    }

    // Check if there is a second argument (`AUTH <user> <pass>`).
    let mut p2 = arg1_end;
    while p2 < bytes.len() && matches!(bytes[p2], b' ' | b'\t') {
        p2 += 1;
    }
    if p2 > arg1_end && p2 < bytes.len() && !matches!(bytes[p2], b'\r' | b'\n' | b'"' | b'\'') {
        let arg2_start = p2;
        let mut arg2_end = arg2_start;
        while arg2_end < bytes.len()
            && !bytes[arg2_end].is_ascii_whitespace()
            && !matches!(bytes[arg2_end], b'\r' | b'\n' | b'"' | b'\'')
        {
            arg2_end += 1;
        }
        if arg2_end > arg2_start {
            return Some((arg2_start, arg2_end));
        }
    }
    Some((arg1_start, arg1_end))
}

fn match_sql_secret_clause(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let kw_len = if starts_with_ci_word(bytes, i, b"identified by") {
        13
    } else if starts_with_ci_word(bytes, i, b"with password") {
        13
    } else {
        return None;
    };
    let mut p = i + kw_len;
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    if p >= bytes.len() || !matches!(bytes[p], b'\'' | b'"') {
        return None;
    }
    let quote = bytes[p];
    let val_start = p + 1;
    let mut val_end = val_start;
    while val_end < bytes.len() && bytes[val_end] != quote {
        if bytes[val_end] == b'\\' && val_end + 1 < bytes.len() {
            val_end += 2;
            continue;
        }
        val_end += 1;
    }
    (val_end < bytes.len() && val_end > val_start).then_some((val_start, val_end))
}

fn starts_with_ci_word(bytes: &[u8], i: usize, pat: &[u8]) -> bool {
    if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
        return false;
    }
    if bytes[i..].len() < pat.len() {
        return false;
    }
    bytes[i..i + pat.len()].eq_ignore_ascii_case(pat)
}

fn is_prefix_boundary_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn match_known_credential_prefix(bytes: &[u8]) -> Option<usize> {
    if bytes.starts_with(b"sk-proj-") {
        return match_token_min(bytes, 8, 12, is_token_b64url);
    }
    if bytes.starts_with(b"sk-ant-") {
        return match_token_min(bytes, 7, 12, is_token_b64url);
    }
    if bytes.starts_with(b"sk-") {
        return match_token_min(bytes, 3, 16, is_token_b64url);
    }
    if (bytes.starts_with(b"AKIA") || bytes.starts_with(b"ASIA")) && bytes.len() >= 20 {
        let rest = &bytes[4..20];
        if rest
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            let after_ok = bytes.len() == 20 || !bytes[20].is_ascii_alphanumeric();
            if after_ok {
                return Some(20);
            }
        }
    }
    if bytes.starts_with(b"LTAI") {
        return match_token_min(bytes, 4, 12, |b| b.is_ascii_alphanumeric());
    }
    if bytes.starts_with(b"ghp_")
        || bytes.starts_with(b"gho_")
        || bytes.starts_with(b"ghu_")
        || bytes.starts_with(b"ghs_")
    {
        return match_token_min(bytes, 4, 20, |b| b.is_ascii_alphanumeric());
    }
    if bytes.starts_with(b"github_pat_") {
        return match_token_min(bytes, 11, 20, |b| b.is_ascii_alphanumeric() || b == b'_');
    }
    if bytes.len() >= 5
        && bytes.starts_with(b"xox")
        && matches!(bytes[3], b'b' | b'a' | b'p' | b'r' | b's')
        && bytes[4] == b'-'
    {
        return match_token_min(bytes, 5, 10, |b| b.is_ascii_alphanumeric() || b == b'-');
    }
    if bytes.starts_with(b"AIza") {
        return match_token_min(bytes, 4, 20, is_token_b64url);
    }
    None
}

fn is_token_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn match_token_min<F: Fn(u8) -> bool>(
    bytes: &[u8],
    prefix_len: usize,
    min_rest: usize,
    pred: F,
) -> Option<usize> {
    let mut end = prefix_len;
    while end < bytes.len() && pred(bytes[end]) {
        end += 1;
    }
    if end - prefix_len >= min_rest {
        Some(end)
    } else {
        None
    }
}

fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn match_jwt_prefix(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() && is_jwt_char(bytes[end]) {
        end += 1;
    }
    let candidate = &s[..end];
    if looks_like_jwt(candidate) {
        Some(end)
    } else {
        None
    }
}

fn looks_like_jwt(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'));
    if !trimmed.starts_with("eyJ") {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| p.len() >= 8)
}

// ---------------------------------------------------------------------------
// High-precision PII detection & masking
// ---------------------------------------------------------------------------

fn match_pii_at(bytes: &[u8], i: usize) -> Option<(String, usize)> {
    // 1. Chinese 18-digit ID card
    if let Some(len) = match_cn_id_card(bytes, i) {
        let prefix = std::str::from_utf8(&bytes[i..i + 6]).ok()?;
        let suffix = std::str::from_utf8(&bytes[i + 16..i + 18]).ok()?;
        return Some((format!("{prefix}**********{suffix}"), len));
    }
    // 2. Bank / Credit card (16-19 digits, Luhn)
    if let Some(len) = match_bank_card(bytes, i) {
        let prefix = std::str::from_utf8(&bytes[i..i + 4]).ok()?;
        let suffix = std::str::from_utf8(&bytes[i + len - 4..i + len]).ok()?;
        let stars = "*".repeat(len - 8);
        return Some((format!("{prefix}{stars}{suffix}"), len));
    }
    // 3. Chinese 11-digit mobile phone
    if let Some(len) = match_cn_mobile(bytes, i) {
        let prefix = std::str::from_utf8(&bytes[i..i + 3]).ok()?;
        let suffix = std::str::from_utf8(&bytes[i + 7..i + 11]).ok()?;
        return Some((format!("{prefix}****{suffix}"), len));
    }
    None
}

fn match_pii_span(bytes: &[u8], i: usize) -> Option<(usize, usize, usize)> {
    if let Some(len) = match_cn_id_card(bytes, i) {
        return Some((i + 6, i + 16, len));
    }
    if let Some(len) = match_bank_card(bytes, i) {
        return Some((i + 4, i + len - 4, len));
    }
    if let Some(len) = match_cn_mobile(bytes, i) {
        return Some((i + 3, i + 7, len));
    }
    None
}

fn is_pii_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx >= bytes.len() {
        return true;
    }
    !bytes[idx].is_ascii_alphanumeric()
}

fn is_mobile_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx >= bytes.len() {
        return true;
    }
    let b = bytes[idx];
    !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b':')
}

fn match_cn_id_card(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && !is_pii_boundary(bytes, i - 1) {
        return None;
    }
    if bytes.len() - i < 18 {
        return None;
    }
    if i + 18 < bytes.len() && !is_pii_boundary(bytes, i + 18) {
        return None;
    }
    let cand = &bytes[i..i + 18];
    if !cand[..17].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let last = cand[17];
    if !last.is_ascii_digit() && !matches!(last, b'X' | b'x') {
        return None;
    }

    // Province code validation
    let prov = ((cand[0] - b'0') as u16) * 10 + (cand[1] - b'0') as u16;
    if !((11..=65).contains(&prov) || matches!(prov, 71 | 81 | 82)) {
        return None;
    }

    // Birth date validation (YYYYMMDD)
    let year = parse_digits_u32(&cand[6..10]);
    let month = parse_digits_u32(&cand[10..12]);
    let day = parse_digits_u32(&cand[12..14]);
    if !(1900..=2099).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    // GB 11643-1999 / ISO 7064 MOD 11-2 checksum
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK_MAP: [u8; 11] = [
        b'1', b'0', b'X', b'9', b'8', b'7', b'6', b'5', b'4', b'3', b'2',
    ];
    let mut sum = 0u32;
    for k in 0..17 {
        sum += (cand[k] - b'0') as u32 * WEIGHTS[k];
    }
    let expected = CHECK_MAP[(sum % 11) as usize];
    if last.to_ascii_uppercase() == expected {
        Some(18)
    } else {
        None
    }
}

fn match_cn_mobile(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && !is_mobile_boundary(bytes, i - 1) {
        return None;
    }
    if bytes.len() - i < 11 {
        return None;
    }
    if i + 11 < bytes.len() && !is_mobile_boundary(bytes, i + 11) {
        return None;
    }
    let cand = &bytes[i..i + 11];
    if cand[0] != b'1' || !matches!(cand[1], b'3'..=b'9') {
        return None;
    }
    if !cand.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Avoid matching `-` hex-like neighbor on either side if preceded/followed by hyphen + hex
    if i >= 2 && bytes[i - 1] == b'-' && bytes[i - 2].is_ascii_hexdigit() {
        return None;
    }
    if i + 12 < bytes.len() && bytes[i + 11] == b'-' && bytes[i + 12].is_ascii_hexdigit() {
        return None;
    }
    Some(11)
}

fn match_bank_card(bytes: &[u8], i: usize) -> Option<usize> {
    if i > 0 && !is_pii_boundary(bytes, i - 1) {
        return None;
    }
    let mut len = 0usize;
    while i + len < bytes.len() && bytes[i + len].is_ascii_digit() {
        len += 1;
        if len > 19 {
            return None;
        }
    }
    if !(16..=19).contains(&len) {
        return None;
    }
    if i + len < bytes.len() && !is_pii_boundary(bytes, i + len) {
        return None;
    }
    let cand = &bytes[i..i + len];
    let prefix_ok = cand[0] == b'4'
        || (cand[0] == b'5' && matches!(cand[1], b'1'..=b'5'))
        || (cand[0] == b'6' && cand[1] == b'2')
        || (cand[0] == b'3' && matches!(cand[1], b'4' | b'7'));
    if !prefix_ok {
        return None;
    }
    luhn_valid(cand).then_some(len)
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.iter().rev() {
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn parse_digits_u32(slice: &[u8]) -> u32 {
    let mut val = 0u32;
    for &b in slice {
        val = val * 10 + (b - b'0') as u32;
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_json_quoted_headers_bearer_and_inline_jwts() {
        let r = SecretRedactor::default();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";

        // JSON-quoted Authorization and x-api-key headers
        let json_hdr = r#"  "Authorization": "Bearer super_secret_tok","#;
        let out_hdr = r.redact_text(json_hdr);
        assert!(!out_hdr.contains("super_secret_tok"));
        assert!(out_hdr.contains("[REDACTED]"));

        assert_eq!(r.redact_header("\"x-api-key\"", "sk-123456"), "[REDACTED]");
        assert_eq!(r.redact_header("X-Amz-Security-Token", "tok"), "[REDACTED]");
        assert_eq!(r.redact_header("ssh_password", "pass"), "[REDACTED]");

        // Quoted Bearer & Basic tokens inside JSON value
        let quoted_bearer = r#"{"auth":"Bearer my_quoted_secret"}"#;
        let out_qb = r.redact_text(quoted_bearer);
        assert!(!out_qb.contains("my_quoted_secret"));
        assert!(out_qb.contains("Bearer [REDACTED]"));

        let quoted_basic = r#"{"auth":"Basic dXNlcjpwYXNz"}"#;
        let out_basic = r.redact_text(quoted_basic);
        assert!(!out_basic.contains("dXNlcjpwYXNz"));
        assert!(out_basic.contains("Basic [REDACTED]"));

        // Inline JWT inside URL query and JSON string
        let url = format!("GET /api/me?token={jwt}&page=1 HTTP/1.1");
        let out_url = r.redact_text(&url);
        assert!(!out_url.contains("eyJhbGci"));
        assert!(out_url.contains("token=[REDACTED_JWT]&page=1"));

        let json_jwt = format!(r#"{{"token":"{jwt}"}}"#);
        let out_jj = r.redact_text(&json_jwt);
        assert!(!out_jj.contains("eyJhbGci"));
        assert!(out_jj.contains(r#"{"token":"[REDACTED_JWT]"}"#));

        // SIP Digest auth & SDP SRTP inline keying material
        let sip_auth = "Authorization: Digest username=\"1002\", realm=\"pbx.local\", nonce=\"abc123\", response=\"deadbeef0123456789abcdef01234567\"";
        let out_sip = r.redact_text(sip_auth);
        assert!(!out_sip.contains("deadbeef"));
        assert!(out_sip.contains("Authorization: [REDACTED]"));

        let sdp_crypto = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20";
        let out_sdp = r.redact_text(sdp_crypto);
        assert!(!out_sdp.contains("WVNfX19"));
        assert!(out_sdp.contains("inline:[REDACTED]|2^20"));

        let inline_digest =
            "Digest username=\"alice\", response=\"0123456789abcdef0123456789abcdef\"";
        let out_digest = r.redact_text(inline_digest);
        assert!(!out_digest.contains("0123456789abcdef"));
        assert!(out_digest.contains("response=\"[REDACTED]\""));
    }

    #[test]
    fn redacts_pem_urls_json_kv_prefixes_redis_and_sql() {
        let r = SecretRedactor::default();

        // Multiline PEM private key
        let pem = "header\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA12345\nABCDE67890\n-----END RSA PRIVATE KEY-----\nfooter";
        let out_pem = r.redact_text(pem);
        assert!(out_pem.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(!out_pem.contains("MIIEowIBAAKCAQEA12345"));
        assert!(out_pem.contains("header"));
        assert!(out_pem.contains("footer"));

        // URL embedded credentials
        let dsn = "postgres://admin:s3cr3tPass@db.internal:5432/app";
        assert_eq!(
            r.redact_text(dsn),
            "postgres://admin:[REDACTED]@db.internal:5432/app"
        );
        let redis_url = "redis://default:myRedisPwd@127.0.0.1:6379/0";
        assert_eq!(
            r.redact_text(redis_url),
            "redis://default:[REDACTED]@127.0.0.1:6379/0"
        );

        // Compact multi-field JSON
        let compact = r#"{"user":"alice","password":"my-db-password-99","apiKey":"xyz-999","token_type":"Bearer"}"#;
        let out_compact = r.redact_text(compact);
        assert!(out_compact.contains(r#""user":"alice""#));
        assert!(!out_compact.contains("my-db-password-99"));
        assert!(!out_compact.contains("xyz-999"));
        assert!(out_compact.contains(r#""password":"[REDACTED]""#));
        assert!(out_compact.contains(r#""apiKey":"[REDACTED]""#));
        assert!(out_compact.contains(r#""token_type":"Bearer""#));

        // Escaped quote inside JSON secret value
        let escaped = r#"{"password":"ab\"cd","ok":true}"#;
        let out_esc = r.redact_text(escaped);
        assert!(!out_esc.contains(r#"ab\"cd"#));
        assert!(out_esc.contains(r#""ok":true"#));

        // Query/form KV
        let qs = "https://api.example.com/hook?client_secret=topsecret&page=2&api_key=k123";
        let out_qs = r.redact_text(qs);
        assert!(!out_qs.contains("topsecret"));
        assert!(!out_qs.contains("k123"));
        assert!(out_qs.contains("page=2"));

        // Known credential prefixes
        let samples = [
            "sk-proj-1234567890abcdef",
            "sk-ant-1234567890abcdef",
            "sk-1234567890abcdef1234",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "LTAI5t1234567890abcdef",
            "ghp_1234567890abcdefghij",
            "gho_1234567890abcdefghij",
            "github_pat_1234567890abcdefghij",
            "xoxb-1234567890-abcdef",
            "AIzaSyD1234567890abcdefghij",
        ];
        for tok in samples {
            let masked = r.redact_text(&format!("key={tok}"));
            assert!(
                !masked.contains(tok),
                "failed to redact prefix token {tok}: {masked}"
            );
        }

        // Redis AUTH
        assert_eq!(r.redact_text("AUTH superpass"), "AUTH [REDACTED]");
        assert_eq!(
            r.redact_text("AUTH default superpass"),
            "AUTH default [REDACTED]"
        );

        // SQL IDENTIFIED BY / WITH PASSWORD
        let sql1 = "CREATE USER 'app'@'%' IDENTIFIED BY 'Str0ngPwd!';";
        assert_eq!(
            r.redact_text(sql1),
            "CREATE USER 'app'@'%' IDENTIFIED BY '[REDACTED]';"
        );
        let sql2 = "ALTER ROLE app WITH PASSWORD 'AnotherSecret!';";
        assert_eq!(
            r.redact_text(sql2),
            "ALTER ROLE app WITH PASSWORD '[REDACTED]';"
        );
    }

    #[test]
    fn pii_masking_and_false_positive_resistance() {
        let r = SecretRedactor::default();
        let no_pii = SecretRedactor::with_pii(true, false);

        // Valid GB 11643-1999 ID card: 11010519491231002X
        let id_card = "id=11010519491231002X end";
        let masked_id = r.redact_text(id_card);
        assert_eq!(masked_id, "id=110105**********2X end");
        assert_eq!(no_pii.redact_text(id_card), id_card);

        // Invalid checksum 18-digit order ID must NOT be masked
        let order_id = "order=110105194912310021 end";
        assert_eq!(r.redact_text(order_id), order_id);

        // Chinese 11-digit mobile
        let phone = "tel=13812345678 ok";
        assert_eq!(r.redact_text(phone), "tel=138****5678 ok");
        assert_eq!(no_pii.redact_text(phone), phone);

        // Valid Luhn Visa card: 4111111111111111
        let card = "card 4111111111111111 done";
        assert_eq!(r.redact_text(card), "card 4111********1111 done");
        assert_eq!(no_pii.redact_text(card), card);

        // Metadata keys & timestamps & IPv4/ports must NOT trigger false positives
        let safe = r#"{"token_type":"Bearer","token_count":12,"max_tokens":4096,"password_expired":false,"has_password":true,"secret_version":"v2","key_id":"kid-1","ts":1700000000000,"unix":1700000000,"addr":"192.168.10.2:8080"}"#;
        let out_safe = r.redact_text(safe);
        assert_eq!(out_safe, safe);
    }

    #[test]
    fn redact_bytes_preserves_length_and_masks_secrets() {
        let r = SecretRedactor::default();
        let raw = concat!(
            "POST /v1/login HTTP/1.1\r\n",
            "Host: api.local\r\n",
            "Authorization: Bearer super-secret-token\r\n",
            "Cookie: session=abcdef123456\r\n",
            "X-Api-Key: sk-proj-1234567890abcdef\r\n",
            "\r\n",
            "{\"password\":\"my-db-password-99\",\"ok\":true}"
        )
        .as_bytes();

        let masked = r.redact_bytes(raw);
        assert_eq!(masked.len(), raw.len());
        let text = String::from_utf8(masked).unwrap();
        assert!(!text.contains("super-secret-token"));
        assert!(!text.contains("abcdef123456"));
        assert!(!text.contains("sk-proj-1234567890abcdef"));
        assert!(!text.contains("my-db-password-99"));
        assert!(text.contains("POST /v1/login HTTP/1.1"));
        assert!(text.contains("\"ok\":true"));

        let disabled = SecretRedactor::new(false);
        assert_eq!(disabled.redact_bytes(raw), raw);
    }
}
