//! Distributed TraceContext extraction from HTTP/gRPC/Kafka headers, SQL comments, and SIP Call-ID.

use std::collections::HashSet;
use std::net::IpAddr;

use percent_encoding::percent_decode_str;
use serde_json::Value;
use wirefin_core::{TraceContext, TraceFormat};

use crate::payload::DecodedPayload;
use crate::protobuf::decode_protobuf_to_json;

/// Pure-Rust Base64 decoder supporting standard (`+/`) and URL-safe (`-_`) alphabets,
/// with or without trailing `=` padding.
fn decode_base64_utf8(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = decode_base64(trimmed)?;
    String::from_utf8(bytes).ok()
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|&b| !b.is_ascii_whitespace() && b != b'=')
        .collect();
    if clean.is_empty() {
        return None;
    }

    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in clean {
        let v = val(b)? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_all_zeros(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b == b'0')
}

fn apply_prefix(header_name: &str, prefix: Option<&str>) -> String {
    match prefix {
        Some(pfx) if !pfx.is_empty() => format!("{pfx}{header_name}"),
        _ => header_name.to_string(),
    }
}

fn find_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

fn parse_w3c_traceparent(
    raw: &str,
    trace_state: Option<String>,
    source_header: String,
) -> Option<TraceContext> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() < 4 {
        return None;
    }
    let version = parts[0];
    let trace_id = parts[1];
    let span_id = parts[2];
    let flags = parts[3];
    if version.len() != 2 || !is_hex(version) {
        return None;
    }
    if trace_id.len() != 32 || !is_hex(trace_id) || is_all_zeros(trace_id) {
        return None;
    }
    if span_id.len() != 16 || !is_hex(span_id) || is_all_zeros(span_id) {
        return None;
    }
    if flags.len() != 2 || !is_hex(flags) {
        return None;
    }
    let flags_val = u8::from_str_radix(flags, 16).ok()?;
    Some(TraceContext {
        trace_id: trace_id.to_ascii_lowercase(),
        span_id: Some(span_id.to_ascii_lowercase()),
        parent_span_id: None,
        sampled: Some((flags_val & 0x01) != 0),
        format: TraceFormat::W3c,
        trace_state,
        parent_service: None,
        parent_endpoint: None,
        source_header,
        raw_value: trimmed.to_string(),
    })
}

fn parse_b3_single(raw: &str, source_header: String) -> Option<TraceContext> {
    let trimmed = raw.trim();
    // Ignore bare deny/accept/debug markers ("0", "1", "d").
    if matches!(trimmed, "0" | "1" | "d" | "D") {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return None;
    }
    let trace_id = parts[0];
    let span_id = parts[1];
    if !matches!(trace_id.len(), 16 | 32) || !is_hex(trace_id) || is_all_zeros(trace_id) {
        return None;
    }
    if span_id.len() != 16 || !is_hex(span_id) || is_all_zeros(span_id) {
        return None;
    }
    let sampled = match parts.get(2).copied() {
        Some("1") | Some("d") | Some("D") => Some(true),
        Some("0") => Some(false),
        _ => None,
    };
    let parent_span_id = match parts.get(3).copied() {
        Some(p) if p.len() == 16 && is_hex(p) && !is_all_zeros(p) => Some(p.to_ascii_lowercase()),
        _ => None,
    };
    Some(TraceContext {
        trace_id: trace_id.to_ascii_lowercase(),
        span_id: Some(span_id.to_ascii_lowercase()),
        parent_span_id,
        sampled,
        format: TraceFormat::B3,
        trace_state: None,
        parent_service: None,
        parent_endpoint: None,
        source_header,
        raw_value: trimmed.to_string(),
    })
}

fn parse_sw8(raw: &str, source_header: String) -> Option<TraceContext> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 8 {
        return None;
    }
    let sample = parts[0];
    let trace_id = decode_base64_utf8(parts[1])?;
    if trace_id.is_empty() {
        return None;
    }
    let segment_id = decode_base64_utf8(parts[2]).unwrap_or_default();
    let span_idx = parts[3].trim();
    let span_id = if !span_idx.is_empty() {
        if !segment_id.is_empty() {
            Some(format!("{segment_id}:{span_idx}"))
        } else {
            Some(span_idx.to_string())
        }
    } else if !segment_id.is_empty() {
        Some(segment_id)
    } else {
        None
    };
    let parent_service = decode_base64_utf8(parts[4]).filter(|s| !s.is_empty());
    let parent_endpoint = decode_base64_utf8(parts[6]).filter(|s| !s.is_empty());
    let sampled = match sample {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    };
    Some(TraceContext {
        trace_id,
        span_id,
        parent_span_id: None,
        sampled,
        format: TraceFormat::SkyWalkingSw8,
        trace_state: None,
        parent_service,
        parent_endpoint,
        source_header,
        raw_value: trimmed.to_string(),
    })
}

fn parse_jaeger(raw: &str, source_header: String) -> Option<TraceContext> {
    let trimmed = raw.trim();
    let decoded = percent_decode_str(trimmed).decode_utf8_lossy();
    let parts: Vec<&str> = decoded.split(':').collect();
    if parts.len() != 4 {
        return None;
    }
    let trace_id = parts[0].trim();
    let span_id = parts[1].trim();
    let parent_id = parts[2].trim();
    let flags = parts[3].trim();
    if trace_id.is_empty() || !is_hex(trace_id) || is_all_zeros(trace_id) {
        return None;
    }
    if span_id.is_empty() || !is_hex(span_id) {
        return None;
    }
    let parent_span_id = (!parent_id.is_empty()
        && parent_id != "0"
        && is_hex(parent_id)
        && !is_all_zeros(parent_id))
    .then(|| parent_id.to_ascii_lowercase());
    let flags_val = u8::from_str_radix(flags, 16)
        .ok()
        .or_else(|| flags.parse::<u8>().ok());
    let sampled = flags_val.map(|v| (v & 0x01) != 0);
    Some(TraceContext {
        trace_id: trace_id.to_ascii_lowercase(),
        span_id: Some(span_id.to_ascii_lowercase()),
        parent_span_id,
        sampled,
        format: TraceFormat::Jaeger,
        trace_state: None,
        parent_service: None,
        parent_endpoint: None,
        source_header,
        raw_value: trimmed.to_string(),
    })
}

fn parse_aws_xray(raw: &str, source_header: String) -> Option<TraceContext> {
    let trimmed = raw.trim();
    let mut root: Option<String> = None;
    let mut parent: Option<String> = None;
    let mut sampled: Option<bool> = None;
    for part in trimmed.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("Root") && !val.is_empty() {
            root = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("Parent") && !val.is_empty() {
            parent = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("Sampled") {
            sampled = match val {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            };
        }
    }
    let trace_id = root?;
    Some(TraceContext {
        trace_id,
        span_id: None,
        parent_span_id: parent,
        sampled,
        format: TraceFormat::AwsXray,
        trace_state: None,
        parent_service: None,
        parent_endpoint: None,
        source_header,
        raw_value: trimmed.to_string(),
    })
}

fn sanitize_service_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    // Strip optional :port suffix before checking IP.
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map(|(v6, _)| v6).unwrap_or(trimmed)
    } else if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && p.chars().all(|c| c.is_ascii_digit())
    {
        h
    } else {
        trimmed
    };
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "localhost"
            | "unknown"
            | "unknown_service"
            | "unknown_service:java"
            | "unknown_service:node"
            | "unknown_service:go"
            | "unknown_service:python"
            | "tcp"
            | "udp"
            | "http"
            | "https"
            | "tls"
            | "other"
            | "null"
            | "none"
            | "-"
    ) {
        return None;
    }
    Some(host.to_string())
}

fn parse_baggage_service(raw: &str) -> Option<String> {
    // W3C Baggage format: `key1=value1;prop=val, key2=value2`
    const PRIORITY_KEYS: &[&str] = &[
        "service.name",
        "otel.service.name",
        "service_name",
        "client.service",
        "caller.service",
        "source.service",
        "caller",
        "service",
        "app.name",
        "app",
        "k8s.deployment.name",
        "k8s.app",
    ];
    let mut found: Vec<(usize, String)> = Vec::new();
    for member in raw.split(',') {
        let kv = member.split(';').next().unwrap_or("").trim();
        let Some((raw_k, raw_v)) = kv.split_once('=') else {
            continue;
        };
        let key = percent_decode_str(raw_k.trim())
            .decode_utf8_lossy()
            .trim()
            .to_ascii_lowercase();
        let Some(prio) = PRIORITY_KEYS.iter().position(|&p| p == key) else {
            continue;
        };
        let decoded_val = percent_decode_str(raw_v.trim()).decode_utf8_lossy();
        if let Some(clean) = sanitize_service_name(&decoded_val) {
            found.push((prio, clean));
        }
    }
    found.sort_by_key(|(prio, _)| *prio);
    found.into_iter().next().map(|(_, s)| s)
}

fn parse_envoy_peer_metadata_service(raw: &str) -> Option<String> {
    // Envoy/Istio `x-envoy-peer-metadata` is Base64-encoded `google.protobuf.Struct`:
    // Struct { repeated MapEntry fields = 1; }
    // MapEntry { string key = 1; Value value = 2; }
    // Value { string string_value = 3; }
    let bytes = decode_base64(raw)?;
    let root = decode_protobuf_to_json(&bytes)?;
    let entries = root.get("1")?;
    let iter_slice: Vec<&Value> = match entries {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![entries],
        _ => return None,
    };
    const KEYS: &[&str] = &["WORKLOAD_NAME", "APP", "NAME", "SERVICE_NAME"];
    let mut best: Option<(usize, String)> = None;
    for entry in iter_slice {
        let Some(k) = entry.get("1").and_then(Value::as_str) else {
            continue;
        };
        let Some(prio) = KEYS.iter().position(|&p| p.eq_ignore_ascii_case(k)) else {
            continue;
        };
        let val_str = entry
            .get("2")
            .and_then(|v| v.get("3").or_else(|| v.get("1")))
            .and_then(Value::as_str);
        if let Some(s) = val_str.and_then(sanitize_service_name)
            && best.as_ref().is_none_or(|(bp, _)| prio < *bp)
        {
            best = Some((prio, s));
        }
    }
    best.map(|(_, s)| s)
}

fn parse_tracestate_service(raw: &str) -> Option<String> {
    for member in raw.split(',') {
        let Some((k, v)) = member.trim().split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        // Match explicit service/app vendor keys such as `service=order-svc`, `otel@svc=pay-api`
        let key_tail = key.rsplit_once('@').map(|(_, t)| t).unwrap_or(key.as_str());
        if matches!(
            key_tail,
            "service" | "svc" | "service.name" | "app" | "caller"
        ) && val.chars().any(|c| c.is_ascii_alphabetic())
            && !is_hex(val)
            && let Some(clean) = sanitize_service_name(val)
        {
            return Some(clean);
        }
    }
    None
}

/// Extracts an upstream caller service name from standard cloud-native / OpenTelemetry /
/// service-mesh HTTP or gRPC headers (`X-Caller-Service`, `baggage`, `x-envoy-peer-metadata`,
/// `ot-baggage-*`, `tracestate`, etc.).
pub fn extract_caller_service_from_headers(headers: &[(String, String)]) -> Option<String> {
    // 1. Explicit gateway / microservice caller headers
    const EXPLICIT_HEADERS: &[&str] = &[
        "x-caller-service",
        "x-source-service",
        "x-service-name",
        "x-client-service",
        "x-origin-service",
        "x-from-service",
        "x-source-app",
        "x-app-name",
        "x-client-name",
        "x-consumer-username",
    ];
    for name in EXPLICIT_HEADERS {
        if let Some(val) = find_header_ci(headers, name)
            && let Some(clean) = sanitize_service_name(val)
        {
            return Some(clean);
        }
    }

    // 2. W3C Baggage header (OpenTelemetry standard context propagation)
    for (k, v) in headers {
        if k.trim().eq_ignore_ascii_case("baggage")
            && let Some(svc) = parse_baggage_service(v)
        {
            return Some(svc);
        }
    }

    // 3. OpenTracing / Jaeger baggage prefix headers (`ot-baggage-service.name`, `uberctx-service`)
    for (k, v) in headers {
        let lower = k.trim().to_ascii_lowercase();
        if let Some(tail) = lower
            .strip_prefix("ot-baggage-")
            .or_else(|| lower.strip_prefix("uberctx-"))
            && matches!(
                tail,
                "service.name" | "service_name" | "service" | "app" | "app.name" | "caller"
            )
            && let Some(clean) = sanitize_service_name(v)
        {
            return Some(clean);
        }
    }

    // 4. Istio / Envoy peer metadata protobuf header
    if let Some(raw_peer) = find_header_ci(headers, "x-envoy-peer-metadata")
        && let Some(svc) = parse_envoy_peer_metadata_service(raw_peer)
    {
        return Some(svc);
    }

    // 5. W3C tracestate vendor service hint
    if let Some(ts) = find_header_ci(headers, "tracestate")
        && let Some(svc) = parse_tracestate_service(ts)
    {
        return Some(svc);
    }

    None
}

/// Returns `true` when an HTTP/gRPC request path targets an OpenTelemetry OTLP export endpoint
/// (`/v1/traces`, `/v1/metrics`, `/v1/logs`, or `opentelemetry.proto.collector.*Service/Export`).
pub fn is_otlp_export_target(target_path: &str) -> bool {
    let path = target_path
        .split('?')
        .next()
        .unwrap_or(target_path)
        .trim()
        .to_ascii_lowercase();
    path.ends_with("/v1/traces")
        || path.ends_with("/v1/metrics")
        || path.ends_with("/v1/logs")
        || path.contains("opentelemetry.proto.collector.")
}

fn push_unique_service(out: &mut Vec<String>, raw: &str) {
    if let Some(clean) = sanitize_service_name(raw)
        && !out.iter().any(|existing| existing == &clean)
    {
        out.push(clean);
    }
}

fn extract_otlp_json_resource_services(root: &Value, out: &mut Vec<String>) {
    // OTLP/HTTP JSON shape:
    // { "resourceSpans" | "resourceMetrics" | "resourceLogs": [
    //     { "resource": { "attributes": [
    //         { "key": "service.name", "value": { "stringValue": "order-svc" } }
    //     ] } }
    // ] }
    for key in ["resourceSpans", "resourceMetrics", "resourceLogs"] {
        let Some(items) = root.get(key).and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            let Some(attrs) = item
                .get("resource")
                .and_then(|r| r.get("attributes"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            let mut found_svc = false;
            let mut fallback_k8s: Option<&str> = None;
            for attr in attrs {
                let Some(ak) = attr.get("key").and_then(Value::as_str) else {
                    continue;
                };
                let val_str = attr
                    .get("value")
                    .and_then(|v| v.get("stringValue").or_else(|| v.get("string_value")))
                    .and_then(Value::as_str);
                if ak == "service.name"
                    && let Some(s) = val_str
                {
                    push_unique_service(out, s);
                    found_svc = true;
                } else if matches!(
                    ak,
                    "k8s.deployment.name" | "k8s.statefulset.name" | "faas.name"
                ) && fallback_k8s.is_none()
                {
                    fallback_k8s = val_str;
                }
            }
            if !found_svc && let Some(s) = fallback_k8s {
                push_unique_service(out, s);
            }
        }
    }
}

fn extract_otlp_protobuf_resource_services(root: &Value, out: &mut Vec<String>) {
    // Schema-less OTLP Protobuf JSON decoded by `decode_protobuf_to_json`:
    // Export{Trace,Metrics,Logs}ServiceRequest { repeated Resource* = 1; }
    // Resource* { Resource resource = 1; }
    // Resource { repeated KeyValue attributes = 1; }
    // KeyValue { string key = 1; AnyValue value = 2; }
    // AnyValue { string string_value = 1; }
    let Some(res_list) = root.get("1") else {
        return;
    };
    let items: Vec<&Value> = match res_list {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![res_list],
        _ => return,
    };
    for item in items {
        let Some(attrs_val) = item.get("1").and_then(|res| res.get("1")) else {
            continue;
        };
        let attrs: Vec<&Value> = match attrs_val {
            Value::Array(arr) => arr.iter().collect(),
            Value::Object(_) => vec![attrs_val],
            _ => continue,
        };
        let mut found_svc = false;
        let mut fallback_k8s: Option<&str> = None;
        for kv in attrs {
            let Some(ak) = kv.get("1").and_then(Value::as_str) else {
                continue;
            };
            let val_str = kv.get("2").and_then(|v| v.get("1")).and_then(Value::as_str);
            if ak == "service.name"
                && let Some(s) = val_str
            {
                push_unique_service(out, s);
                found_svc = true;
            } else if matches!(
                ak,
                "k8s.deployment.name" | "k8s.statefulset.name" | "faas.name"
            ) && fallback_k8s.is_none()
            {
                fallback_k8s = val_str;
            }
        }
        if !found_svc && let Some(s) = fallback_k8s {
            push_unique_service(out, s);
        }
    }
}

/// Passively extracts OpenTelemetry `service.name` resource attributes from OTLP/HTTP JSON,
/// OTLP/HTTP Protobuf, or OTLP/gRPC export requests.
pub fn extract_otlp_service_names(target_path: &str, payload: &DecodedPayload) -> Vec<String> {
    if !is_otlp_export_target(target_path) {
        return Vec::new();
    }
    let DecodedPayload::Json { value, .. } = payload else {
        return Vec::new();
    };
    let mut out = Vec::new();
    extract_otlp_json_resource_services(value, &mut out);
    if out.is_empty() {
        extract_otlp_protobuf_resource_services(value, &mut out);
    }
    out
}

/// Extracts all recognized distributed tracing & correlation contexts from header key-value pairs.
///
/// When `source_prefix` is `Some(pfx)` (e.g. `"kafka.header."`), `source_header` is prefixed accordingly.
pub fn extract_traces_from_headers(
    headers: &[(String, String)],
    source_prefix: Option<&str>,
) -> Vec<TraceContext> {
    let mut traces = Vec::new();
    let trace_state = find_header_ci(headers, "tracestate").map(|s| s.to_string());

    let mut b3_trace_id: Option<&str> = None;
    let mut b3_span_id: Option<&str> = None;
    let mut b3_parent_id: Option<&str> = None;
    let mut b3_sampled: Option<bool> = None;
    let mut b3_flags_debug = false;

    for (k, v) in headers {
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "traceparent" => {
                if let Some(ctx) = parse_w3c_traceparent(
                    val,
                    trace_state.clone(),
                    apply_prefix("traceparent", source_prefix),
                ) {
                    traces.push(ctx);
                }
            }
            "b3" => {
                if let Some(ctx) = parse_b3_single(val, apply_prefix("b3", source_prefix)) {
                    traces.push(ctx);
                }
            }
            "x-b3-traceid" => b3_trace_id = Some(val),
            "x-b3-spanid" => b3_span_id = Some(val),
            "x-b3-parentspanid" => b3_parent_id = Some(val),
            "x-b3-sampled" => {
                if val == "1" || val.eq_ignore_ascii_case("true") {
                    b3_sampled = Some(true);
                } else if val == "0" || val.eq_ignore_ascii_case("false") {
                    b3_sampled = Some(false);
                }
            }
            "x-b3-flags" => {
                if val == "1" {
                    b3_flags_debug = true;
                }
            }
            "sw8" => {
                if let Some(ctx) = parse_sw8(val, apply_prefix("sw8", source_prefix)) {
                    traces.push(ctx);
                }
            }
            "uber-trace-id" => {
                if let Some(ctx) = parse_jaeger(val, apply_prefix("uber-trace-id", source_prefix)) {
                    traces.push(ctx);
                }
            }
            "x-amzn-trace-id" => {
                if let Some(ctx) =
                    parse_aws_xray(val, apply_prefix("x-amzn-trace-id", source_prefix))
                {
                    traces.push(ctx);
                }
            }
            "x-request-id" | "x-correlation-id" | "x-trace-id" | "trace-id"
            | "x-amzn-requestid" => {
                if val.len() <= 128 && !val.chars().any(char::is_whitespace) {
                    traces.push(TraceContext {
                        trace_id: val.to_string(),
                        span_id: None,
                        parent_span_id: None,
                        sampled: None,
                        format: TraceFormat::RequestId,
                        trace_state: None,
                        parent_service: None,
                        parent_endpoint: None,
                        source_header: apply_prefix(&key, source_prefix),
                        raw_value: val.to_string(),
                    });
                }
            }
            _ => {}
        }
    }

    if let Some(tid) = b3_trace_id
        && matches!(tid.len(), 16 | 32)
        && is_hex(tid)
        && !is_all_zeros(tid)
    {
        let span_id = b3_span_id
            .filter(|s| s.len() == 16 && is_hex(s) && !is_all_zeros(s))
            .map(|s| s.to_ascii_lowercase());
        let parent_span_id = b3_parent_id
            .filter(|s| s.len() == 16 && is_hex(s) && !is_all_zeros(s))
            .map(|s| s.to_ascii_lowercase());
        let sampled = if b3_flags_debug {
            Some(true)
        } else {
            b3_sampled
        };
        traces.push(TraceContext {
            trace_id: tid.to_ascii_lowercase(),
            span_id,
            parent_span_id,
            sampled,
            format: TraceFormat::B3,
            trace_state: None,
            parent_service: None,
            parent_endpoint: None,
            source_header: apply_prefix("x-b3-traceid", source_prefix),
            raw_value: tid.to_string(),
        });
    }

    // Enrich OTel W3C / B3 / Jaeger / X-Ray / Request-Id contexts with caller service identity
    // extracted from W3C `baggage`, explicit gateway headers, or Envoy peer metadata.
    if !traces.is_empty()
        && let Some(caller_svc) = extract_caller_service_from_headers(headers)
    {
        for ctx in &mut traces {
            if ctx.parent_service.is_none() {
                ctx.parent_service = Some(caller_svc.clone());
            }
        }
    }

    dedup_traces(&mut traces);
    traces
}

/// Extracts `sqlcommenter` trace contexts from `/* ... */` comments inside a SQL statement.
pub fn extract_traces_from_sql(sql: &str) -> Vec<TraceContext> {
    let mut traces = Vec::new();
    let mut rest = sql;
    while let Some(start) = rest.find("/*") {
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find("*/") else {
            break;
        };
        let comment = after_start[..end].trim();
        rest = &after_start[end + 2..];

        let mut pairs: Vec<(String, String)> = Vec::new();
        for token in comment.split(',') {
            let Some((raw_k, raw_v)) = token.trim().split_once('=') else {
                continue;
            };
            let key = raw_k.trim().to_ascii_lowercase();
            let val_unquoted = raw_v.trim().trim_matches('\'').trim_matches('"').trim();
            let decoded_val = percent_decode_str(val_unquoted)
                .decode_utf8_lossy()
                .into_owned();
            if !key.is_empty() && !decoded_val.is_empty() {
                pairs.push((key, decoded_val));
            }
        }

        let sql_caller = pairs.iter().find_map(|(k, v)| {
            matches!(
                k.as_str(),
                "application" | "service" | "service.name" | "app" | "caller"
            )
            .then(|| sanitize_service_name(v))
            .flatten()
        });

        let before_len = traces.len();
        for (k, v) in &pairs {
            match k.as_str() {
                "traceparent" => {
                    if let Some(mut ctx) =
                        parse_w3c_traceparent(v, None, "sqlcommenter".to_string())
                    {
                        ctx.format = TraceFormat::SqlCommenter;
                        traces.push(ctx);
                    }
                }
                "b3" => {
                    if let Some(mut ctx) = parse_b3_single(v, "sqlcommenter".to_string()) {
                        ctx.format = TraceFormat::SqlCommenter;
                        traces.push(ctx);
                    }
                }
                "x-b3-traceid" => {
                    if matches!(v.len(), 16 | 32) && is_hex(v) && !is_all_zeros(v) {
                        traces.push(TraceContext {
                            trace_id: v.to_ascii_lowercase(),
                            span_id: None,
                            parent_span_id: None,
                            sampled: None,
                            format: TraceFormat::SqlCommenter,
                            trace_state: None,
                            parent_service: None,
                            parent_endpoint: None,
                            source_header: "sqlcommenter".to_string(),
                            raw_value: v.clone(),
                        });
                    }
                }
                "sw8" => {
                    if let Some(mut ctx) = parse_sw8(v, "sqlcommenter".to_string()) {
                        ctx.format = TraceFormat::SqlCommenter;
                        traces.push(ctx);
                    }
                }
                "x-request-id" | "request_id" => {
                    if v.len() <= 128 && !v.chars().any(char::is_whitespace) {
                        traces.push(TraceContext {
                            trace_id: v.clone(),
                            span_id: None,
                            parent_span_id: None,
                            sampled: None,
                            format: TraceFormat::SqlCommenter,
                            trace_state: None,
                            parent_service: None,
                            parent_endpoint: None,
                            source_header: "sqlcommenter".to_string(),
                            raw_value: v.clone(),
                        });
                    }
                }
                _ => {}
            }
        }
        if let Some(ref svc) = sql_caller {
            for ctx in &mut traces[before_len..] {
                if ctx.parent_service.is_none() {
                    ctx.parent_service = Some(svc.clone());
                }
            }
        }
    }
    dedup_traces(&mut traces);
    traces
}

/// Wraps a non-empty SIP `Call-ID` header value as a [`TraceContext`].
pub fn trace_from_sip_call_id(call_id: &str) -> Option<TraceContext> {
    let trimmed = call_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(TraceContext {
        trace_id: trimmed.to_string(),
        span_id: None,
        parent_span_id: None,
        sampled: None,
        format: TraceFormat::SipCallId,
        trace_state: None,
        parent_service: None,
        parent_endpoint: None,
        source_header: "Call-ID".to_string(),
        raw_value: trimmed.to_string(),
    })
}

/// Sorts traces deterministically by `(format priority, trace_id)` and deduplicates by
/// `(format, trace_id.to_ascii_lowercase(), span_id.as_deref())`.
pub fn dedup_traces(traces: &mut Vec<TraceContext>) {
    traces.sort_by(|a, b| {
        a.format
            .cmp(&b.format)
            .then_with(|| {
                a.trace_id
                    .to_ascii_lowercase()
                    .cmp(&b.trace_id.to_ascii_lowercase())
            })
            .then_with(|| a.span_id.cmp(&b.span_id))
    });
    let mut seen: HashSet<(TraceFormat, String, Option<String>)> = HashSet::new();
    traces.retain(|t| seen.insert((t.format, t.trace_id.to_ascii_lowercase(), t.span_id.clone())));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    #[test]
    fn parses_w3c_traceparent_with_tracestate_and_rejects_zeros() {
        let headers = vec![
            h(
                "Traceparent",
                "00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01",
            ),
            h("tracestate", "congo=t61rcWkgMzE"),
        ];
        let traces = extract_traces_from_headers(&headers, None);
        assert_eq!(traces.len(), 1);
        let t = &traces[0];
        assert_eq!(t.format, TraceFormat::W3c);
        assert_eq!(t.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(t.span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(t.sampled, Some(true));
        assert_eq!(t.trace_state.as_deref(), Some("congo=t61rcWkgMzE"));
        assert_eq!(t.source_header, "traceparent");

        // All-zero trace_id or span_id must be rejected.
        let bad = vec![
            h(
                "traceparent",
                "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            ),
            h(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-00",
            ),
        ];
        assert!(extract_traces_from_headers(&bad, None).is_empty());
    }

    #[test]
    fn parses_b3_single_and_multi_headers() {
        let single = vec![h(
            "b3",
            "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1-05e3ac9a4f6e3b90",
        )];
        let traces = extract_traces_from_headers(&single, None);
        assert_eq!(traces.len(), 1);
        assert_eq!(traces[0].format, TraceFormat::B3);
        assert_eq!(traces[0].trace_id, "80f198ee56343ba864fe8b2a57d3eff7");
        assert_eq!(traces[0].span_id.as_deref(), Some("e457b5a2e4d86bd1"));
        assert_eq!(
            traces[0].parent_span_id.as_deref(),
            Some("05e3ac9a4f6e3b90")
        );
        assert_eq!(traces[0].sampled, Some(true));

        // Bare markers are ignored.
        assert!(extract_traces_from_headers(&[h("b3", "0")], None).is_empty());
        assert!(extract_traces_from_headers(&[h("b3", "1")], None).is_empty());
        assert!(extract_traces_from_headers(&[h("b3", "d")], None).is_empty());

        // Multi-header B3 with flags=1 overriding sampled=0.
        let multi = vec![
            h("X-B3-TraceId", "463ac35c9f6413ad48485a3953bb6124"),
            h("X-B3-SpanId", "a2fb4a1d1a96d312"),
            h("X-B3-ParentSpanId", "0020000000000001"),
            h("X-B3-Sampled", "0"),
            h("X-B3-Flags", "1"),
        ];
        let mtraces = extract_traces_from_headers(&multi, Some("kafka.header."));
        assert_eq!(mtraces.len(), 1);
        assert_eq!(mtraces[0].source_header, "kafka.header.x-b3-traceid");
        assert_eq!(mtraces[0].sampled, Some(true));
        assert_eq!(
            mtraces[0].parent_span_id.as_deref(),
            Some("0020000000000001")
        );
    }

    #[test]
    fn parses_skywalking_sw8_base64() {
        // sample=1, trace_id="trace-123", segment_id="seg-456", span_id=2,
        // parent_service="order-api", parent_instance="inst-1",
        // parent_endpoint="/checkout", target_addr="payment:8080"
        let sw8 =
            "1-dHJhY2UtMTIz-c2VnLTQ1Ng==-2-b3JkZXItYXBp-aW5zdC0x-L2NoZWNrb3V0-cGF5bWVudDo4MDgw";
        let traces = extract_traces_from_headers(&[h("sw8", sw8)], None);
        assert_eq!(traces.len(), 1);
        let t = &traces[0];
        assert_eq!(t.format, TraceFormat::SkyWalkingSw8);
        assert_eq!(t.trace_id, "trace-123");
        assert_eq!(t.span_id.as_deref(), Some("seg-456:2"));
        assert_eq!(t.parent_service.as_deref(), Some("order-api"));
        assert_eq!(t.parent_endpoint.as_deref(), Some("/checkout"));
        assert_eq!(t.sampled, Some(true));
    }

    #[test]
    fn parses_jaeger_raw_and_percent_encoded() {
        let raw = extract_traces_from_headers(&[h("uber-trace-id", "1234abcd:5678ef01:0:1")], None);
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].format, TraceFormat::Jaeger);
        assert_eq!(raw[0].trace_id, "1234abcd");
        assert_eq!(raw[0].span_id.as_deref(), Some("5678ef01"));
        assert!(raw[0].parent_span_id.is_none());
        assert_eq!(raw[0].sampled, Some(true));

        let enc = extract_traces_from_headers(
            &[h("uber-trace-id", "1234abcd%3A5678ef01%3A9999aaaa%3A0")],
            None,
        );
        assert_eq!(enc.len(), 1);
        assert_eq!(enc[0].parent_span_id.as_deref(), Some("9999aaaa"));
        assert_eq!(enc[0].sampled, Some(false));
    }

    #[test]
    fn parses_aws_xray_and_request_id() {
        let headers = vec![
            h(
                "x-amzn-trace-id",
                "Root=1-67891233-abcdef012345678912345678;Parent=53995c3f42cd8ad8;Sampled=1",
            ),
            h("x-request-id", "req-998877"),
            h("x-correlation-id", "invalid with spaces"),
        ];
        let traces = extract_traces_from_headers(&headers, None);
        assert_eq!(traces.len(), 2);
        assert_eq!(traces[0].format, TraceFormat::AwsXray);
        assert_eq!(traces[0].trace_id, "1-67891233-abcdef012345678912345678");
        assert_eq!(
            traces[0].parent_span_id.as_deref(),
            Some("53995c3f42cd8ad8")
        );
        assert_eq!(traces[0].sampled, Some(true));

        assert_eq!(traces[1].format, TraceFormat::RequestId);
        assert_eq!(traces[1].trace_id, "req-998877");
    }

    #[test]
    fn parses_sqlcommenter_and_sip_call_id_and_dedups_by_priority() {
        let sql = "SELECT * FROM orders /*traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',action='list%20orders'*/ WHERE id = 1";
        let sql_traces = extract_traces_from_sql(sql);
        assert_eq!(sql_traces.len(), 1);
        assert_eq!(sql_traces[0].format, TraceFormat::SqlCommenter);
        assert_eq!(sql_traces[0].trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(sql_traces[0].span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(sql_traces[0].source_header, "sqlcommenter");

        let sip = trace_from_sip_call_id("dialog-42@pbx.local").expect("SIP call id");
        assert_eq!(sip.format, TraceFormat::SipCallId);
        assert_eq!(sip.trace_id, "dialog-42@pbx.local");

        let mut mixed = vec![
            sip,
            TraceContext {
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
                span_id: Some("00f067aa0ba902b7".to_string()),
                parent_span_id: None,
                sampled: Some(true),
                format: TraceFormat::W3c,
                trace_state: None,
                parent_service: None,
                parent_endpoint: None,
                source_header: "traceparent".to_string(),
                raw_value: String::new(),
            },
            sql_traces[0].clone(),
            TraceContext {
                trace_id: "4BF92F3577B34DA6A3CE929D0E0E4736".to_string(),
                span_id: Some("00f067aa0ba902b7".to_string()),
                parent_span_id: None,
                sampled: Some(true),
                format: TraceFormat::W3c,
                trace_state: None,
                parent_service: None,
                parent_endpoint: None,
                source_header: "traceparent".to_string(),
                raw_value: String::new(),
            },
        ];
        dedup_traces(&mut mixed);
        assert_eq!(mixed.len(), 3);
        assert_eq!(mixed[0].format, TraceFormat::W3c);
        assert_eq!(mixed[1].format, TraceFormat::SqlCommenter);
        assert_eq!(mixed[2].format, TraceFormat::SipCallId);
    }

    #[test]
    fn enriches_w3c_b3_and_sqlcommenter_with_baggage_caller_and_otlp_service_names() {
        // 1. W3C traceparent + baggage service.name
        let h_bag = vec![
            (
                "traceparent".to_string(),
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
            ),
            (
                "baggage".to_string(),
                "env=prod, service.name=checkout-svc;tier=core, user=42".to_string(),
            ),
        ];
        let t_bag = extract_traces_from_headers(&h_bag, None);
        assert_eq!(t_bag.len(), 1);
        assert_eq!(t_bag[0].format, TraceFormat::W3c);
        assert_eq!(t_bag[0].parent_service.as_deref(), Some("checkout-svc"));

        // 2. Zipkin B3 + X-Caller-Service
        let h_b3 = vec![
            (
                "b3".to_string(),
                "4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1-1111222233334444".to_string(),
            ),
            ("X-Caller-Service".to_string(), "api-gateway".to_string()),
        ];
        let t_b3 = extract_traces_from_headers(&h_b3, None);
        assert_eq!(t_b3[0].parent_service.as_deref(), Some("api-gateway"));

        // 3. SQLCommenter application='order-svc'
        let sql = "SELECT 1 /*application='order-svc',traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'*/";
        let t_sql = extract_traces_from_sql(sql);
        assert_eq!(t_sql[0].parent_service.as_deref(), Some("order-svc"));

        // 4. OTLP/HTTP JSON service.name extraction
        let otlp_json = serde_json::json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "inventory-api" } },
                        { "key": "service.version", "value": { "stringValue": "1.2.3" } }
                    ]
                }
            }]
        });
        let p_json = DecodedPayload::Json {
            pretty: String::new(),
            value: otlp_json,
            key_count: 1,
        };
        assert_eq!(
            extract_otlp_service_names("/v1/traces", &p_json),
            vec!["inventory-api"]
        );

        // 5. OTLP/gRPC Protobuf schema-less JSON service.name extraction
        let otlp_pb = serde_json::json!({
            "1": {
                "1": {
                    "1": [
                        { "1": "service.name", "2": { "1": "payment-worker" } }
                    ]
                }
            }
        });
        let p_pb = DecodedPayload::Json {
            pretty: String::new(),
            value: otlp_pb,
            key_count: 1,
        };
        assert_eq!(
            extract_otlp_service_names(
                "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
                &p_pb
            ),
            vec!["payment-worker"]
        );
    }
}
