//! Single-trace horizontal Call-Path DAG strip and APM endpoint-path trace clustering.
//!
//! Renders a compact left-to-right causal flow graph above the millisecond waterfall so users
//! can immediately see how a multi-hop request traverses hosts, containers, NAT bridges, and
//! downstream middleware, with bidirectional click-to-highlight sync against waterfall spans.

use std::collections::{HashMap, HashSet};

use gpui_kit::assets::IconName;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{
    Context, Div, FontWeight, Hsla, MouseButton, MouseDownEvent, PathBuilder, SharedString, Window,
    canvas, div, point, px,
};
use wirefin_analyzer::{TraceSpanCorrelation, TraceSpanNode, TraceSummary, TraceWaterfall};
use wirefin_core::{Severity, TraceFormat};

use crate::app::WirefinApp;
use crate::ui_kit::badge::{pill_badge, wf_help_tooltip};
use crate::ui_kit::icon::wf_icon;
use crate::ui_tokens::{UiPalette, node_badge_colors, node_color_index, tokens};

const DAG_NODE_W: f32 = 168.0;
const DAG_NODE_H: f32 = 54.0;
const DAG_COL_GAP: f32 = 96.0;
const DAG_ROW_GAP: f32 = 14.0;
const DAG_PAD_X: f32 = 16.0;
const DAG_PAD_Y: f32 = 14.0;

#[derive(Debug, Clone)]
pub(crate) struct TraceDagNode {
    pub id: String,
    pub label: String,
    pub capture_node: Option<String>,
    pub col: usize,
    pub row: usize,
    pub x: f32,
    pub y: f32,
    pub call_count: usize,
    pub error_count: usize,
    pub total_ms: f64,
    pub span_indices: Vec<usize>,
    pub is_root_caller: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct TraceDagEdge {
    pub source: String,
    pub target: String,
    pub step_order: usize,
    pub call_count: usize,
    pub total_ms: f64,
    pub protocol: String,
    pub has_error: bool,
    pub is_dashed: bool,
    pub is_biz_key: bool,
    pub is_nat_bridged: bool,
    pub span_indices: Vec<usize>,
}

#[derive(Debug, Clone)]
pub(crate) struct TraceDag {
    pub nodes: Vec<TraceDagNode>,
    pub edges: Vec<TraceDagEdge>,
    pub canvas_w: f32,
    pub canvas_h: f32,
}

#[derive(Debug, Clone)]
pub(crate) struct TracePatternGroup {
    pub group_key: String,
    pub root_operation: String,
    pub normalized_target: String,
    pub path_services: Vec<String>,
    pub formats: Vec<TraceFormat>,
    pub inferred: bool,
    pub has_nat_bridge: bool,
    pub error_traces: usize,
    pub total_retransmissions: u32,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub member_indices: Vec<usize>,
}

fn span_target_node_label(span: &TraceSpanNode) -> String {
    if let Some(ref ts) = span.target_service {
        let trimmed = ts.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let svc = span.service_name.trim();
    let svc_lower = svc.to_ascii_lowercase();
    if !svc.is_empty()
        && !matches!(
            svc_lower.as_str(),
            "unknown" | "tcp" | "udp" | "http" | "http/1.1" | "http/2" | "https" | "tls" | "-"
        )
    {
        return svc.to_string();
    }
    let ep = span.endpoint.trim();
    if !ep.is_empty() {
        return ep.to_string();
    }
    span.protocol.clone()
}

fn short_proto_tag(proto: &str) -> &str {
    match proto {
        "HTTP/1.1" => "HTTP",
        "HTTP/2" => "H2",
        "PostgreSQL" => "PG",
        "WebSocket" => "WS",
        "MySQL" => "MySQL",
        "Oracle" => "ORA",
        _ => proto,
    }
}

fn clean_host_addr(node: &str) -> &str {
    let trimmed = node.trim();
    let without_user = trimmed.rsplit('@').next().unwrap_or(trimmed);
    without_user.split(':').next().unwrap_or(without_user)
}

fn is_container_or_loopback_ip_str(s: &str) -> bool {
    let host = s.split(':').next().unwrap_or(s);
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 10 && matches!(o[1], 88 | 244 | 253))
        }
        std::net::IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn short_host_tag(node: &str) -> String {
    let host = clean_host_addr(node);
    if host.chars().filter(|&c| c == '.').count() == 3 {
        host.rsplit('.')
            .next()
            .map(|last| format!(".{last}"))
            .unwrap_or_else(|| host.to_string())
    } else {
        host.chars().take(10).collect()
    }
}

/// Builds a compact left-to-right causal DAG from a single [`TraceWaterfall`].
pub(crate) fn build_trace_dag(wf: &TraceWaterfall) -> TraceDag {
    if wf.spans.is_empty() {
        return TraceDag {
            nodes: Vec::new(),
            edges: Vec::new(),
            canvas_w: 320.0,
            canvas_h: 96.0,
        };
    }

    let mut span_id_to_target: HashMap<String, String> = HashMap::new();
    for span in &wf.spans {
        if let Some(ref sid) = span.trace.span_id {
            span_id_to_target.insert(sid.clone(), span_target_node_label(span));
        }
    }

    let mut node_order: Vec<String> = Vec::new();
    let mut node_map: HashMap<String, TraceDagNode> = HashMap::new();
    let mut edge_order: Vec<(String, String)> = Vec::new();
    let mut edge_map: HashMap<(String, String), TraceDagEdge> = HashMap::new();

    let ensure_node = |id: &str,
                       col: usize,
                       capture_node: Option<String>,
                       is_root_caller: bool,
                       node_order: &mut Vec<String>,
                       node_map: &mut HashMap<String, TraceDagNode>| {
        if let Some(existing) = node_map.get_mut(id) {
            if !existing.is_root_caller {
                existing.col = existing.col.max(col).min(6);
            }
            if existing.capture_node.is_none() && capture_node.is_some() {
                existing.capture_node = capture_node;
            }
            return;
        }
        node_order.push(id.to_string());
        node_map.insert(
            id.to_string(),
            TraceDagNode {
                id: id.to_string(),
                label: id.to_string(),
                capture_node,
                col: col.min(6),
                row: 0,
                x: 0.0,
                y: 0.0,
                call_count: 0,
                error_count: 0,
                total_ms: 0.0,
                span_indices: Vec::new(),
                is_root_caller,
            },
        );
    };

    // Determine whether the root span has a distinct caller node so column 0 can show entry -> root.
    let root_caller_id = wf.spans.first().and_then(|root| {
        let tgt = span_target_node_label(root);
        let caller = root
            .caller_service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let cip = root.client_ip.trim();
                (!cip.is_empty() && cip != "0.0.0.0" && cip != "::").then_some(cip)
            })?;
        (caller != tgt).then(|| caller.to_string())
    });
    let depth_shift = usize::from(root_caller_id.is_some());

    if let Some(ref caller_id) = root_caller_id {
        // Never stamp the receiver's capture host onto a remote physical caller IP
        // (e.g. `192.40.0.222` captured on `.232` must NOT display a `.232` host badge!).
        let cap = wf
            .spans
            .first()
            .and_then(|s| s.capture_node.as_deref())
            .and_then(|cn| {
                let cap_host = clean_host_addr(cn);
                let caller_host = caller_id.split(':').next().unwrap_or(caller_id);
                let caller_is_ip = caller_host.parse::<std::net::IpAddr>().is_ok();
                if !caller_is_ip
                    || caller_host == cap_host
                    || is_container_or_loopback_ip_str(caller_host)
                {
                    Some(cn.to_string())
                } else {
                    None
                }
            });
        ensure_node(caller_id, 0, cap, true, &mut node_order, &mut node_map);
    }

    let mut next_step = 1usize;

    for (idx, span) in wf.spans.iter().enumerate() {
        let tgt_id = span_target_node_label(span);
        let tgt_col = (span.depth + depth_shift).min(6);
        ensure_node(
            &tgt_id,
            tgt_col,
            span.capture_node.clone(),
            false,
            &mut node_order,
            &mut node_map,
        );
        if let Some(n) = node_map.get_mut(&tgt_id) {
            n.call_count += 1;
            if span.severity == Severity::Error {
                n.error_count += 1;
            }
            n.total_ms += span.duration_ms;
            n.span_indices.push(idx);
        }

        let src_id = if idx == 0 {
            root_caller_id.clone()
        } else {
            span.trace
                .parent_span_id
                .as_ref()
                .and_then(|psid| span_id_to_target.get(psid).cloned())
                .or_else(|| {
                    span.caller_service
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .or_else(|| wf.spans.first().map(span_target_node_label))
        };

        if let Some(src) = src_id
            && src != tgt_id
        {
            if !node_map.contains_key(&src) {
                let src_col = tgt_col.saturating_sub(1);
                ensure_node(
                    &src,
                    src_col,
                    span.capture_node.clone(),
                    false,
                    &mut node_order,
                    &mut node_map,
                );
            }
            if let Some(sn) = node_map.get_mut(&src)
                && sn.is_root_caller
                && !sn.span_indices.contains(&idx)
            {
                sn.call_count += 1;
                sn.total_ms += span.duration_ms;
                sn.span_indices.push(idx);
            }

            let ekey = (src.clone(), tgt_id.clone());
            let is_dashed = span.correlation == TraceSpanCorrelation::InferredWindow
                && !(wf.inferred_root && span.depth == 0);
            let is_biz_key = span.correlation == TraceSpanCorrelation::InferredBusinessKey;
            let is_nat = span.correlation == TraceSpanCorrelation::NatBridged
                || span
                    .correlation_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("NAT"));

            if let Some(edge) = edge_map.get_mut(&ekey) {
                edge.call_count += 1;
                edge.total_ms += span.duration_ms;
                edge.has_error |= span.severity == Severity::Error;
                // Upgrade from dashed to solid if any span on this edge has a stronger link.
                if !is_dashed {
                    edge.is_dashed = false;
                }
                edge.is_biz_key |= is_biz_key;
                edge.is_nat_bridged |= is_nat;
                edge.span_indices.push(idx);
            } else {
                edge_order.push(ekey.clone());
                edge_map.insert(
                    ekey,
                    TraceDagEdge {
                        source: src,
                        target: tgt_id,
                        step_order: next_step,
                        call_count: 1,
                        total_ms: span.duration_ms,
                        protocol: span.protocol.clone(),
                        has_error: span.severity == Severity::Error,
                        is_dashed,
                        is_biz_key,
                        is_nat_bridged: is_nat,
                        span_indices: vec![idx],
                    },
                );
                next_step += 1;
            }
        }
    }

    // Ensure every directed edge moves forward left-to-right when possible (relax columns once).
    for ekey in &edge_order {
        if let Some(edge) = edge_map.get(ekey) {
            let src_col = node_map.get(&edge.source).map(|n| n.col).unwrap_or(0);
            if let Some(tgt_node) = node_map.get_mut(&edge.target)
                && tgt_node.col <= src_col
                && !tgt_node.is_root_caller
            {
                tgt_node.col = (src_col + 1).min(6);
            }
        }
    }

    // Compact occupied columns so there are no empty gaps, then assign rows within each column.
    let mut used_cols: Vec<usize> = node_map.values().map(|n| n.col).collect();
    used_cols.sort_unstable();
    used_cols.dedup();
    let col_remap: HashMap<usize, usize> = used_cols
        .iter()
        .enumerate()
        .map(|(new_c, &old_c)| (old_c, new_c))
        .collect();

    let mut per_col: HashMap<usize, Vec<String>> = HashMap::new();
    for nid in &node_order {
        if let Some(node) = node_map.get_mut(nid) {
            node.col = *col_remap.get(&node.col).unwrap_or(&0);
            per_col.entry(node.col).or_default().push(nid.clone());
        }
    }

    let max_rows = per_col.values().map(Vec::len).max().unwrap_or(1);
    let col_count = used_cols.len().max(1);
    let content_h =
        (max_rows as f32) * DAG_NODE_H + ((max_rows.saturating_sub(1)) as f32) * DAG_ROW_GAP;

    for (col, ids) in &per_col {
        let col_h =
            (ids.len() as f32) * DAG_NODE_H + ((ids.len().saturating_sub(1)) as f32) * DAG_ROW_GAP;
        let top_offset = DAG_PAD_Y + ((content_h - col_h) * 0.5).max(0.0);
        for (row, nid) in ids.iter().enumerate() {
            if let Some(node) = node_map.get_mut(nid) {
                node.row = row;
                node.x = DAG_PAD_X + (*col as f32) * (DAG_NODE_W + DAG_COL_GAP);
                node.y = top_offset + (row as f32) * (DAG_NODE_H + DAG_ROW_GAP);
            }
        }
    }

    let nodes: Vec<TraceDagNode> = node_order
        .into_iter()
        .filter_map(|id| node_map.remove(&id))
        .collect();
    let edges: Vec<TraceDagEdge> = edge_order
        .into_iter()
        .filter_map(|k| edge_map.remove(&k))
        .collect();

    let canvas_w = (DAG_PAD_X * 2.0
        + (col_count as f32) * DAG_NODE_W
        + ((col_count.saturating_sub(1)) as f32) * DAG_COL_GAP)
        .max(360.0);
    let canvas_h = (DAG_PAD_Y * 2.0 + content_h).max(76.0);

    TraceDag {
        nodes,
        edges,
        canvas_w,
        canvas_h,
    }
}

/// Returns `true` if waterfall span `span_idx` matches the currently selected DAG node or edge.
pub(crate) fn span_matches_dag_filter(
    dag: &TraceDag,
    span_idx: usize,
    sel_node: Option<&str>,
    sel_edge: Option<&(String, String)>,
) -> bool {
    if let Some((src, tgt)) = sel_edge {
        return dag
            .edges
            .iter()
            .find(|e| e.source == *src && e.target == *tgt)
            .is_some_and(|e| e.span_indices.contains(&span_idx));
    }
    if let Some(nid) = sel_node {
        return dag
            .nodes
            .iter()
            .find(|n| n.id == nid)
            .is_some_and(|n| n.span_indices.contains(&span_idx));
    }
    true
}

/// Normalizes a root target path for APM endpoint clustering by stripping query parameters and
/// replacing UUIDs or purely numeric path segments with `:id`.
pub(crate) fn normalize_trace_group_target(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let base = trimmed.split('?').next().unwrap_or(trimmed);
    if !base.starts_with('/') {
        return base.chars().take(64).collect();
    }
    let mut out = String::with_capacity(base.len());
    for seg in base.split('/') {
        if seg.is_empty() {
            continue;
        }
        out.push('/');
        if is_dynamic_id_segment(seg) {
            out.push_str(":id");
        } else {
            out.push_str(seg);
        }
    }
    if out.is_empty() { "/".to_string() } else { out }
}

fn is_dynamic_id_segment(seg: &str) -> bool {
    if seg.len() >= 2 && seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // 36-char hyphenated UUID
    if seg.len() == 36 {
        let b = seg.as_bytes();
        if b[8] == b'-'
            && b[13] == b'-'
            && b[18] == b'-'
            && b[23] == b'-'
            && seg
                .bytes()
                .enumerate()
                .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
        {
            return true;
        }
    }
    // Long hex token (>= 16 hex chars with at least one digit)
    seg.len() >= 16
        && seg.bytes().all(|b| b.is_ascii_hexdigit())
        && seg.bytes().any(|b| b.is_ascii_digit())
}

/// Clusters trace summaries by `(root_operation, normalized_root_target, path_services)` for
/// APM endpoint-path overview, sorting groups by error presence, hop depth, count, and P95.
pub(crate) fn group_trace_summaries(traces: &[TraceSummary]) -> Vec<TracePatternGroup> {
    let mut group_order: Vec<String> = Vec::new();
    let mut buckets: HashMap<String, Vec<usize>> = HashMap::new();

    for (idx, t) in traces.iter().enumerate() {
        let norm_target = normalize_trace_group_target(&t.root_target);
        let path_sig = if t.path_services.is_empty() {
            t.protocols.join("->")
        } else {
            t.path_services.join("->")
        };
        let key = format!(
            "{} {} | {} | {}",
            t.root_operation,
            norm_target,
            path_sig,
            if t.inferred { "auto" } else { "explicit" }
        );
        if !buckets.contains_key(&key) {
            group_order.push(key.clone());
        }
        buckets.entry(key).or_default().push(idx);
    }

    let mut groups: Vec<TracePatternGroup> = Vec::with_capacity(group_order.len());
    for key in group_order {
        let mut indices = buckets.remove(&key).unwrap_or_default();
        if indices.is_empty() {
            continue;
        }
        // Sort members within each group: errors first, then slowest first.
        indices.sort_by(|&a, &b| {
            let ta = &traces[a];
            let tb = &traces[b];
            (tb.error_spans > 0)
                .cmp(&(ta.error_spans > 0))
                .then_with(|| {
                    tb.total_duration_ms
                        .partial_cmp(&ta.total_duration_ms)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        let first = &traces[indices[0]];
        let norm_target = normalize_trace_group_target(&first.root_target);
        let mut durations: Vec<f64> = indices
            .iter()
            .map(|&i| traces[i].total_duration_ms)
            .collect();
        durations.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let p95_idx = (((durations.len() as f64) * 0.95).ceil() as usize).saturating_sub(1);
        let p95_ms = durations
            .get(p95_idx.min(durations.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0.0);
        let max_ms = durations.last().copied().unwrap_or(0.0);

        let error_traces = indices
            .iter()
            .filter(|&&i| traces[i].error_spans > 0)
            .count();
        let total_retransmissions: u32 = indices
            .iter()
            .map(|&i| traces[i].total_retransmissions)
            .sum();
        let has_nat_bridge = indices.iter().any(|&i| traces[i].has_nat_bridge);
        let inferred = first.inferred;

        let mut fmts: Vec<TraceFormat> = Vec::new();
        for &i in &indices {
            for &f in &traces[i].formats {
                if !fmts.contains(&f) {
                    fmts.push(f);
                }
            }
        }

        groups.push(TracePatternGroup {
            group_key: key,
            root_operation: first.root_operation.clone(),
            normalized_target: norm_target,
            path_services: first.path_services.clone(),
            formats: fmts,
            inferred,
            has_nat_bridge,
            error_traces,
            total_retransmissions,
            p95_ms,
            max_ms,
            member_indices: indices,
        });
    }

    groups.sort_by(|a, b| {
        (b.error_traces > 0)
            .cmp(&(a.error_traces > 0))
            .then_with(|| b.path_services.len().cmp(&a.path_services.len()))
            .then_with(|| b.member_indices.len().cmp(&a.member_indices.len()))
            .then_with(|| {
                b.p95_ms
                    .partial_cmp(&a.p95_ms)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    groups
}

struct PaintedDagEdge {
    sx: f32,
    sy: f32,
    tx: f32,
    ty: f32,
    color: Hsla,
    width: f32,
    dashed: bool,
}

fn paint_dag_connector(window: &mut Window, ox: f32, oy: f32, edge: &PaintedDagEdge) {
    let sx = ox + edge.sx;
    let sy = oy + edge.sy;
    let tx = ox + edge.tx;
    let ty = oy + edge.ty;
    let mid_x = (sx + tx) * 0.5;
    let arrow_len = 6.5_f32;
    let arrow_half_w = 3.2_f32;
    let stem_tx = if tx - sx > arrow_len + 4.0 {
        tx - arrow_len * 0.7
    } else {
        tx
    };

    if edge.dashed {
        // Sample the horizontal cubic curve into crisp dash segments.
        let steps = 20usize;
        let mut pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let t = (i as f32) / (steps as f32);
            let u = 1.0 - t;
            let x = u * u * u * sx
                + 3.0 * u * u * t * mid_x
                + 3.0 * u * t * t * mid_x
                + t * t * t * stem_tx;
            let y = u * u * u * sy + 3.0 * u * u * t * sy + 3.0 * u * t * t * ty + t * t * t * ty;
            pts.push((x, y));
        }
        let mut pb = PathBuilder::stroke(px(edge.width));
        let mut i = 0;
        while i + 1 < pts.len() {
            pb.move_to(point(px(pts[i].0), px(pts[i].1)));
            let end_i = (i + 1).min(pts.len() - 1);
            pb.line_to(point(px(pts[end_i].0), px(pts[end_i].1)));
            i += 2;
        }
        if let Ok(path) = pb.build() {
            window.paint_path(path, edge.color);
        }
    } else {
        let mut pb = PathBuilder::stroke(px(edge.width));
        pb.move_to(point(px(sx), px(sy)));
        pb.cubic_bezier_to(
            point(px(stem_tx), px(ty)),
            point(px(mid_x), px(sy)),
            point(px(mid_x), px(ty)),
        );
        if let Ok(path) = pb.build() {
            window.paint_path(path, edge.color);
        }
    }

    // Solid arrowhead pointing right into the target card.
    if tx > sx + 2.0 {
        let mut ah = PathBuilder::fill();
        ah.move_to(point(px(tx), px(ty)));
        ah.line_to(point(px(tx - arrow_len), px(ty - arrow_half_w)));
        ah.line_to(point(px(tx - arrow_len), px(ty + arrow_half_w)));
        ah.close();
        if let Ok(path) = ah.build() {
            window.paint_path(path, edge.color);
        }
    }
}

/// Renders the compact interactive horizontal Trace Call-Path DAG strip above the waterfall.
pub(crate) fn render_trace_dag_strip(
    app: &WirefinApp,
    dag: &TraceDag,
    pal: UiPalette,
    mono: SharedString,
    dark: bool,
    cx: &mut Context<WirefinApp>,
) -> Div {
    let sel_node = app.trace_dag_selected_node.as_deref();
    let sel_edge = app.trace_dag_selected_edge.as_ref();
    let has_filter = sel_node.is_some() || sel_edge.is_some();

    let node_pos: HashMap<&str, &TraceDagNode> =
        dag.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let mut active_nodes: HashSet<&str> = HashSet::new();
    let mut active_edges: HashSet<(&str, &str)> = HashSet::new();
    if let Some((es, et)) = sel_edge {
        active_edges.insert((es.as_str(), et.as_str()));
        active_nodes.insert(es.as_str());
        active_nodes.insert(et.as_str());
    } else if let Some(nid) = sel_node {
        active_nodes.insert(nid);
        for e in &dag.edges {
            if e.source == nid || e.target == nid {
                active_edges.insert((e.source.as_str(), e.target.as_str()));
                active_nodes.insert(e.source.as_str());
                active_nodes.insert(e.target.as_str());
            }
        }
    }

    let mut painted_edges: Vec<PaintedDagEdge> = Vec::with_capacity(dag.edges.len());
    let mut edge_pills: Vec<(&TraceDagEdge, f32, f32, Hsla, bool)> =
        Vec::with_capacity(dag.edges.len());

    for edge in &dag.edges {
        let (Some(sn), Some(tn)) = (
            node_pos.get(edge.source.as_str()),
            node_pos.get(edge.target.as_str()),
        ) else {
            continue;
        };
        let sx = sn.x + DAG_NODE_W;
        let sy = sn.y + DAG_NODE_H * 0.5;
        let tx = tn.x;
        let ty = tn.y + DAG_NODE_H * 0.5;
        let is_lit =
            !has_filter || active_edges.contains(&(edge.source.as_str(), edge.target.as_str()));
        let base_col = if edge.has_error {
            pal.red
        } else if edge.is_biz_key {
            pal.green
        } else if edge.is_dashed {
            pal.amber
        } else {
            pal.primary
        };
        let draw_col = if is_lit {
            base_col
        } else {
            base_col.opacity(0.22)
        };
        painted_edges.push(PaintedDagEdge {
            sx,
            sy,
            tx,
            ty,
            color: draw_col,
            width: if is_lit && has_filter { 2.2 } else { 1.7 },
            dashed: edge.is_dashed,
        });
        edge_pills.push((edge, (sx + tx) * 0.5, (sy + ty) * 0.5, base_col, is_lit));
    }

    let canvas_w = dag.canvas_w;
    let canvas_h = dag.canvas_h;
    let strip_h = canvas_h.clamp(92.0, 200.0);

    let mut graph_plane = div()
        .relative()
        .w(px(canvas_w))
        .h(px(canvas_h))
        .flex_shrink_0()
        .child(
            canvas(
                |_, _, _| {},
                move |bounds, _, window, _| {
                    let ox = f32::from(bounds.origin.x);
                    let oy = f32::from(bounds.origin.y);
                    for edge in &painted_edges {
                        paint_dag_connector(window, ox, oy, edge);
                    }
                },
            )
            .absolute()
            .inset_0(),
        );

    // Only stamp host badges on DAG nodes when this trace actually crosses 2+ capture hosts.
    let distinct_dag_hosts: HashSet<&str> = dag
        .nodes
        .iter()
        .filter_map(|n| n.capture_node.as_deref())
        .collect();
    let show_host_badges = distinct_dag_hosts.len() >= 2;

    // Interactive step pills centered on each directed edge.
    for (ei, (edge, mx, my, col, is_lit)) in edge_pills.into_iter().enumerate() {
        let is_sel = sel_edge.is_some_and(|(s, t)| *s == edge.source && *t == edge.target);
        let short_proto = short_proto_tag(&edge.protocol);
        let label = if edge.call_count > 1 {
            format!("#{} {} ×{}", edge.step_order, short_proto, edge.call_count)
        } else {
            format!("#{} {}", edge.step_order, short_proto)
        };
        let pill_w = ((label.chars().count() as f32) * 6.2 + 14.0).clamp(48.0, 96.0);
        let pill_h = 18.0_f32;
        let esrc = edge.source.clone();
        let etgt = edge.target.clone();
        let tip = format!(
            "#{} {} → {}\n{} · {}× · {:.1}ms{}",
            edge.step_order,
            edge.source,
            edge.target,
            edge.protocol,
            edge.call_count,
            edge.total_ms,
            if edge.is_nat_bridged {
                " · NAT"
            } else if edge.is_biz_key {
                " · Key"
            } else if edge.is_dashed {
                " · Window"
            } else {
                ""
            }
        );

        graph_plane = graph_plane.child(
            h_flex()
                .id(("trace-dag-edge-pill", ei))
                .absolute()
                .left(px((mx - pill_w * 0.5).max(2.0)))
                .top(px((my - pill_h * 0.5).max(2.0)))
                .w(px(pill_w))
                .h(px(pill_h))
                .px(tokens::SPACE_1)
                .items_center()
                .justify_center()
                .rounded(tokens::RADIUS_SM)
                .border_1()
                .border_color(if is_sel {
                    pal.primary
                } else {
                    col.opacity(0.6)
                })
                .bg(if is_sel { pal.primary_bg } else { pal.surface })
                .when(!is_lit, |el| el.opacity(0.32))
                .cursor_pointer()
                .hover(|s| s.bg(pal.surface_hover))
                .tooltip(move |window, cx| wf_help_tooltip(tip.clone(), pal, window, cx))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseDownEvent, _window, cx| {
                        cx.stop_propagation();
                        let key = (esrc.clone(), etgt.clone());
                        if this.trace_dag_selected_edge.as_ref() == Some(&key) {
                            this.trace_dag_selected_edge = None;
                        } else {
                            this.trace_dag_selected_node = None;
                            this.trace_dag_selected_edge = Some(key);
                        }
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::FONT_MICRO)
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(if is_sel { pal.primary } else { col })
                        .truncate()
                        .child(SharedString::from(label)),
                ),
        );
    }

    let is_zh = app.lang() == crate::i18n::UiLang::ZhCn;

    // Compact node cards laid out left-to-right.
    for (ni, node) in dag.nodes.iter().enumerate() {
        let is_sel = sel_node == Some(node.id.as_str());
        let is_lit = !has_filter || active_nodes.contains(node.id.as_str());
        let accent = if node.error_count > 0 {
            pal.red
        } else if node.is_root_caller {
            pal.muted
        } else {
            pal.primary
        };
        let nid = node.id.clone();
        let dur_part = if node.call_count > 1 && is_zh {
            format!("共 {:.1}ms", node.total_ms)
        } else {
            format!("{:.1}ms", node.total_ms)
        };
        let sub_text = if node.error_count > 0 {
            format!(
                "{}× · {} {} · {}",
                node.call_count,
                node.error_count,
                if is_zh { "错" } else { "err" },
                dur_part
            )
        } else {
            format!("{}× · {}", node.call_count, dur_part)
        };
        // Suppress host pill if the node label ALREADY names that host IP (e.g. `192.40.0.222:9200`),
        // or if the trace is single-host. Only show it on named services/containers across hosts.
        let distinct_host_info = node.capture_node.as_deref().and_then(|cn| {
            let cap_host = clean_host_addr(cn);
            let label_host = node.label.split(':').next().unwrap_or(&node.label);
            if label_host == cap_host || node.label.contains(cap_host) {
                None
            } else {
                Some((cn, cap_host))
            }
        });
        let host_pill = show_host_badges
            .then_some(distinct_host_info)
            .flatten()
            .map(|(cn, _)| {
                let (nfg, nbg, nbd) = node_badge_colors(node_color_index(cn), dark);
                (short_host_tag(cn), nfg, nbg, nbd)
            });
        let node_tip = match distinct_host_info {
            Some((_, cap_host)) => format!(
                "{}\n{}: {} · {}",
                node.label,
                if is_zh { "宿主机" } else { "Host" },
                cap_host,
                sub_text
            ),
            None => format!("{}\n{}", node.label, sub_text),
        };

        graph_plane = graph_plane.child(
            h_flex()
                .id(("trace-dag-node", ni))
                .absolute()
                .left(px(node.x))
                .top(px(node.y))
                .w(px(DAG_NODE_W))
                .h(px(DAG_NODE_H))
                .overflow_hidden()
                .items_stretch()
                .rounded(tokens::RADIUS_MD)
                .border_1()
                .border_color(if is_sel {
                    pal.primary
                } else if node.error_count > 0 {
                    pal.red_bd
                } else {
                    pal.border
                })
                .bg(if is_sel { pal.primary_bg } else { pal.surface })
                .when(!is_lit, |el| el.opacity(0.32))
                .cursor_pointer()
                .hover(|s| s.bg(pal.surface_hover))
                .tooltip(move |window, cx| wf_help_tooltip(node_tip.clone(), pal, window, cx))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _: &MouseDownEvent, _window, cx| {
                        cx.stop_propagation();
                        if this.trace_dag_selected_node.as_deref() == Some(nid.as_str()) {
                            this.trace_dag_selected_node = None;
                        } else {
                            this.trace_dag_selected_edge = None;
                            this.trace_dag_selected_node = Some(nid.clone());
                        }
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .w(px(3.))
                        .h_full()
                        .flex_shrink_0()
                        .rounded_l(tokens::RADIUS_SM)
                        .bg(accent),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .px(tokens::SPACE_2)
                        .py(tokens::SPACE_1)
                        .justify_center()
                        .gap(tokens::SPACE_0_5)
                        .child(
                            h_flex()
                                .items_center()
                                .gap(tokens::SPACE_1)
                                .min_w_0()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(tokens::FONT_CAPTION)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(node.label.clone())),
                                )
                                .when_some(host_pill, |row, (tag, fg, bg, bd)| {
                                    row.child(pill_badge(tag, fg, bg, bd))
                                }),
                        )
                        .child(
                            div()
                                .truncate()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(if node.error_count > 0 {
                                    pal.red
                                } else {
                                    pal.muted
                                })
                                .child(SharedString::from(sub_text)),
                        ),
                ),
        );
    }

    let legend_lbl = app.t("trace.dag.legend");
    let clear_lbl = app.t("trace.dag.clear_filter");

    v_flex()
        .w_full()
        .flex_shrink_0()
        .border_b_1()
        .border_color(pal.border)
        .bg(pal.workspace)
        .child(
            h_flex()
                .px_4()
                .py(tokens::SPACE_1)
                .items_center()
                .justify_between()
                .gap(tokens::SPACE_2)
                .border_b_1()
                .border_color(pal.border)
                .child(
                    h_flex()
                        .items_center()
                        .gap(tokens::SPACE_1_5)
                        .child(wf_icon(IconName::Network, tokens::ICON_XS))
                        .child(
                            div()
                                .text_size(tokens::FONT_MICRO)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.fg)
                                .child(app.t("trace.dag.title")),
                        )
                        .child(
                            div()
                                .id("trace-dag-help")
                                .flex_shrink_0()
                                .text_color(pal.placeholder)
                                .hover(|s| s.text_color(pal.muted))
                                .tooltip(move |window, cx| {
                                    wf_help_tooltip(legend_lbl, pal, window, cx)
                                })
                                .child(wf_icon(IconName::Info, tokens::ICON_XS)),
                        ),
                )
                .when(has_filter, |bar| {
                    bar.child(
                        h_flex()
                            .id("trace-dag-clear-filter")
                            .px(tokens::SPACE_1_5)
                            .py(tokens::SPACE_0_5)
                            .items_center()
                            .gap(tokens::SPACE_1)
                            .rounded(tokens::RADIUS_SM)
                            .border_1()
                            .border_color(pal.primary_bd)
                            .bg(pal.primary_bg)
                            .cursor_pointer()
                            .hover(|s| s.bg(pal.surface_hover))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.trace_dag_selected_node = None;
                                    this.trace_dag_selected_edge = None;
                                    cx.notify();
                                }),
                            )
                            .child(
                                div()
                                    .text_size(tokens::FONT_MICRO)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.primary)
                                    .child(clear_lbl),
                            ),
                    )
                }),
        )
        .child(
            div()
                .id("trace-dag-scroll")
                .w_full()
                .h(px(strip_h))
                .overflow_x_scroll()
                .overflow_y_scroll()
                .child(graph_plane),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirefin_core::{FlowId, TraceContext};

    fn make_span(
        flow_id: u64,
        depth: usize,
        span_id: &str,
        parent_span_id: Option<&str>,
        caller: Option<&str>,
        target: &str,
        proto: &str,
        corr: TraceSpanCorrelation,
        dur_ms: f64,
        sev: Severity,
    ) -> TraceSpanNode {
        TraceSpanNode {
            flow_id: FlowId(flow_id),
            tx_index: Some(0),
            capture_node: Some("root@192.40.0.232".to_string()),
            correlation: corr,
            confidence: 92,
            correlation_reason: None,
            protocol: proto.to_string(),
            service_name: target.to_string(),
            caller_service: caller.map(str::to_string),
            target_service: Some(target.to_string()),
            client_ip: "10.0.0.1".to_string(),
            endpoint: "10.0.0.2:8080".to_string(),
            process_name: None,
            operation: "POST".to_string(),
            target: "/api/run".to_string(),
            status: "200".to_string(),
            severity: sev,
            trace: TraceContext {
                trace_id: "auto-f1-t0".to_string(),
                span_id: Some(span_id.to_string()),
                parent_span_id: parent_span_id.map(str::to_string),
                sampled: Some(true),
                format: TraceFormat::InferredCausal,
                trace_state: None,
                parent_service: None,
                parent_endpoint: None,
                source_header: corr.as_str().to_string(),
                raw_value: "auto-f1-t0".to_string(),
            },
            depth,
            start_ns: 0,
            end_ns: (dur_ms * 1_000_000.0) as u64,
            offset_ms: 0.0,
            duration_ms: dur_ms,
            gap_before_ms: None,
            gap_start_offset_ms: None,
            tcp_retransmissions: 0,
            tcp_resets: 0,
            tls_handshake_ms: None,
            network_hint: None,
        }
    }

    #[test]
    fn builds_trace_dag_collapsing_repeated_downstream_calls_and_filtering_spans() {
        let wf = TraceWaterfall {
            trace_id: "auto-f1-t0".to_string(),
            formats: vec![TraceFormat::InferredCausal],
            total_flows: 3,
            total_spans: 3,
            explicit_spans: 0,
            inferred_spans: 2,
            inferred_available: 0,
            error_spans: 1,
            start_ns: 0,
            end_ns: 30_000_000,
            total_duration_ms: 30.0,
            total_gap_ms: 0.0,
            inferred_root: true,
            avg_confidence: 92,
            flow_ids: vec![FlowId(1), FlowId(2), FlowId(3)],
            spans: vec![
                make_span(
                    1,
                    0,
                    "f1-t0",
                    None,
                    Some("gateway"),
                    "lineage-svc",
                    "HTTP/1.1",
                    TraceSpanCorrelation::NatBridged,
                    30.0,
                    Severity::Ok,
                ),
                make_span(
                    2,
                    1,
                    "f2-t0",
                    Some("f1-t0"),
                    Some("lineage-svc"),
                    "postgres",
                    "PostgreSQL",
                    TraceSpanCorrelation::InferredBusinessKey,
                    8.0,
                    Severity::Ok,
                ),
                make_span(
                    3,
                    1,
                    "f3-t0",
                    Some("f1-t0"),
                    Some("lineage-svc"),
                    "postgres",
                    "PostgreSQL",
                    TraceSpanCorrelation::InferredWindow,
                    12.0,
                    Severity::Error,
                ),
            ],
        };

        let dag = build_trace_dag(&wf);
        assert_eq!(dag.nodes.len(), 3, "gateway -> lineage-svc -> postgres");
        assert_eq!(dag.edges.len(), 2);
        let pg_edge = dag
            .edges
            .iter()
            .find(|e| e.source == "lineage-svc" && e.target == "postgres")
            .expect("lineage-svc -> postgres edge");
        assert_eq!(pg_edge.call_count, 2);
        assert_eq!(pg_edge.step_order, 2);
        assert!(pg_edge.has_error);
        let pg_node = dag
            .nodes
            .iter()
            .find(|n| n.id == "postgres")
            .expect("postgres node");
        assert!(
            (pg_node.total_ms - 20.0).abs() < 0.01,
            "node total_ms should sum spans (8 + 12 = 20ms), got {}",
            pg_node.total_ms
        );
        assert!(
            !pg_edge.is_dashed,
            "business-key span upgrades edge to solid"
        );
        assert!(span_matches_dag_filter(
            &dag,
            1,
            None,
            Some(&("lineage-svc".to_string(), "postgres".to_string()))
        ));
        assert!(!span_matches_dag_filter(
            &dag,
            0,
            None,
            Some(&("lineage-svc".to_string(), "postgres".to_string()))
        ));
    }

    #[test]
    fn normalizes_targets_and_clusters_trace_summaries_by_endpoint_and_path() {
        assert_eq!(
            normalize_trace_group_target(
                "/inner/v1/orders/57d32d35-540a-46bf-b5c7-a4c6464ef2b1/items/42?foo=1"
            ),
            "/inner/v1/orders/:id/items/:id"
        );

        let make_sum = |id: &str, target: &str, dur: f64, errs: usize| TraceSummary {
            trace_id: id.to_string(),
            formats: vec![TraceFormat::InferredCausal],
            flow_ids: vec![FlowId(1), FlowId(2)],
            span_count: 2,
            error_spans: errs,
            protocols: vec!["HTTP/1.1".to_string(), "PostgreSQL".to_string()],
            nodes: vec!["node-a".to_string()],
            root_operation: "GET".to_string(),
            root_target: target.to_string(),
            start_ns: 0,
            end_ns: (dur * 1_000_000.0) as u64,
            total_duration_ms: dur,
            total_retransmissions: 0,
            inferred: true,
            avg_confidence: 90,
            path_services: vec!["gateway".to_string(), "postgres".to_string()],
            has_nat_bridge: true,
        };

        let summaries = vec![
            make_sum("auto-f1-t0", "/orders/1001?a=1", 8.0, 0),
            make_sum("auto-f1-t1", "/orders/1002?a=2", 22.0, 1),
            make_sum("auto-f2-t0", "/health", 3.0, 0),
        ];
        let groups = group_trace_summaries(&summaries);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].normalized_target, "/orders/:id");
        assert_eq!(groups[0].member_indices.len(), 2);
        assert_eq!(groups[0].error_traces, 1);
        assert_eq!(groups[0].member_indices[0], 1, "error sample sorted first");
        assert!(groups[0].has_nat_bridge);
    }
}
