//! Interactive Service & Node Call Topology Modal (`⌘⇧N` / `Ctrl+Shift+N`).
//!
//! Renders an architectural dual-layer vector + native UI call graph:
//! - Bottom layer: GPUI `canvas` + `PathBuilder` orthogonal rounded-corner channel wires & arrowheads
//! - Top layer: minimalist GPUI `div` node cards with left health status bar, clean multi-node
//!   `Hybrid` host containers, direct wire hit-testing, 1-hop neighborhood highlight, node dragging,
//!   pan/zoom, 8-direction modal resizing, and a collapsible detail drawer surfacing concrete error
//!   root causes and folded node members.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use gpui_kit::assets::IconName;
use gpui_kit::component::{ActiveTheme as _, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{
    Context, FontWeight, Hsla, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    PathBuilder, PinchEvent, ScrollEvent, SharedString, Window, canvas, deferred, div, point, px,
};
use wirefin_analyzer::{
    TopologyAnomalyItem, TopologyEdge, TopologyGranularity, TopologyGraph, TopologyNode,
    TopologyNodeKind, TopologyOptions, TraceSummary, build_service_topology,
    compute_orthogonal_routes,
};
use wirefin_core::{FlowId, Severity};

use crate::app::{TraceTabParts, WirefinApp, copy_text_to_clipboard};
use crate::stats::format_bytes;
use crate::ui_kit::badge::{pill_badge, status_dot, wf_help_tooltip};
use crate::ui_kit::button::{
    action_btn_ghost, action_btn_primary, action_btn_secondary, mac_switch, segmented_item,
    segmented_track,
};
use crate::ui_kit::icon::{wf_icon, wf_icon_colored};
use crate::ui_kit::modal::{
    ModalTier, modal_card, modal_close_btn, modal_footer_bar, modal_header_bar, modal_overlay,
    modal_title,
};
use crate::ui_tokens::{UiPalette, node_badge_colors, node_color_index, tokens, ui_palette};

const TOPO_NODE_W: f32 = 216.0;
const TOPO_NODE_H: f32 = 48.0;
const TOPO_MODAL_MIN_W: f32 = 760.0;
const TOPO_MODAL_MIN_H: f32 = 500.0;
const TOPO_TOP_SAFE_INSET: f32 = if cfg!(target_os = "macos") {
    40.0
} else {
    16.0
};
const ZOOM_MIN: f32 = 0.25;
const ZOOM_MAX: f32 = 2.25;
const COLLAPSED_ID: &str = "__collapsed__";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum TopologyModalTab {
    #[default]
    Topology,
    Trace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TopoResizeEdge {
    E,
    W,
    N,
    S,
    Se,
    Sw,
    Ne,
    Nw,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TopoModalResizeDrag {
    pub edge: TopoResizeEdge,
    pub start_mx: f32,
    pub start_my: f32,
    pub start_w: f32,
    pub start_h: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum TopologyMetricMode {
    #[default]
    Health,
    Latency,
    Traffic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum TopologyScope {
    #[default]
    All,
    Filtered,
    Trace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TopologyCacheKey {
    epoch: u64,
    flow_count: usize,
    pkt_count: usize,
    granularity: TopologyGranularity,
    scope: TopologyScope,
    only_anomalies: bool,
    include_dns: bool,
    max_nodes: usize,
    trace_id: Option<String>,
    filter_sig: String,
    selected_capture_nodes: Vec<String>,
}

pub(crate) struct TopologyViewState {
    pub active_tab: TopologyModalTab,
    pub granularity: TopologyGranularity,
    pub metric_mode: TopologyMetricMode,
    pub scope: TopologyScope,
    pub selected_capture_nodes: BTreeSet<String>,
    pub scope_menu_open: bool,
    pub only_anomalies: bool,
    pub include_dns: bool,
    pub max_nodes: usize,
    pub zoom: f32,
    pub pan_x: f32,
    pub pan_y: f32,
    pub needs_fit: bool,
    pub modal_w: f32,
    pub modal_h: f32,
    pub maximized: bool,
    pub resizing_modal: Option<TopoModalResizeDrag>,
    pub selected_node: Option<String>,
    pub selected_edge: Option<String>,
    pub hovered_node: Option<String>,
    pub hovered_edge: Option<String>,
    /// Optional Trace ID overlaid directly onto the full global topology with step badges (`#1`, `#2`, ...).
    pub overlay_trace_id: Option<String>,
    pub node_offsets: HashMap<String, (f32, f32)>,
    pub dragging_node: Option<(String, f32, f32, f32, f32)>,
    pub panning: Option<(f32, f32, f32, f32)>,
    /// Live screen origin of `topo-canvas-viewport`, updated each paint for exact wire hit-testing.
    pub canvas_origin: Arc<Mutex<(f32, f32)>>,
    cached: Option<(TopologyCacheKey, TopologyGraph)>,
}

impl Default for TopologyViewState {
    fn default() -> Self {
        Self {
            active_tab: TopologyModalTab::Topology,
            granularity: TopologyGranularity::Service,
            metric_mode: TopologyMetricMode::Health,
            scope: TopologyScope::All,
            selected_capture_nodes: BTreeSet::new(),
            scope_menu_open: false,
            only_anomalies: false,
            include_dns: false,
            max_nodes: 24,
            zoom: 1.0,
            pan_x: 0.0,
            pan_y: 0.0,
            needs_fit: true,
            modal_w: f32::from(tokens::MODAL_CANVAS_W),
            modal_h: f32::from(tokens::MODAL_CANVAS_H),
            maximized: false,
            resizing_modal: None,
            selected_node: None,
            selected_edge: None,
            hovered_node: None,
            hovered_edge: None,
            overlay_trace_id: None,
            node_offsets: HashMap::new(),
            dragging_node: None,
            panning: None,
            canvas_origin: Arc::new(Mutex::new((0.0, 0.0))),
            cached: None,
        }
    }
}

impl TopologyViewState {
    pub fn invalidate_cache(&mut self) {
        self.cached = None;
    }

    pub fn reset_viewport(&mut self) {
        self.zoom = 1.0;
        self.pan_x = 0.0;
        self.pan_y = 0.0;
        self.needs_fit = true;
        self.node_offsets.clear();
        self.dragging_node = None;
        self.panning = None;
    }

    pub fn effective_modal_size(&self, win_w: f32, win_h: f32) -> (f32, f32) {
        let max_w = (win_w - 32.0).max(TOPO_MODAL_MIN_W);
        let max_h = (win_h - TOPO_TOP_SAFE_INSET - 16.0).max(TOPO_MODAL_MIN_H);
        if self.maximized {
            (max_w, max_h)
        } else {
            (
                self.modal_w.clamp(TOPO_MODAL_MIN_W, max_w),
                self.modal_h.clamp(TOPO_MODAL_MIN_H, max_h),
            )
        }
    }

    /// Computes automatic zoom & pan so the graph (including orthogonal bypass buses)
    /// fits cleanly inside the live topology canvas viewport.
    pub fn fit_viewport(&mut self, graph: &TopologyGraph, win_w: f32, win_h: f32) {
        self.needs_fit = false;
        self.node_offsets.clear();
        self.dragging_node = None;
        self.panning = None;
        if graph.nodes.is_empty() {
            self.zoom = 1.0;
            self.pan_x = 0.0;
            self.pan_y = 0.0;
            return;
        }
        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for n in &graph.nodes {
            min_x = min_x.min(n.x);
            min_y = min_y.min(n.y);
            max_x = max_x.max(n.x + TOPO_NODE_W);
            max_y = max_y.max(n.y + TOPO_NODE_H);
        }
        for grp in &graph.groups {
            min_x = min_x.min(grp.x);
            min_y = min_y.min(grp.y);
            max_x = max_x.max(grp.x + grp.width);
            max_y = max_y.max(grp.y + grp.height);
        }
        for e in &graph.edges {
            for &(rx, ry) in &e.route_points {
                min_x = min_x.min(rx);
                min_y = min_y.min(ry);
                max_x = max_x.max(rx);
                max_y = max_y.max(ry);
            }
        }
        let content_w = (max_x - min_x).max(TOPO_NODE_W);
        let content_h = (max_y - min_y).max(TOPO_NODE_H);

        let (card_w, card_h) = self.effective_modal_size(win_w, win_h);
        let drawer_w = if self.selected_node.is_some() || self.selected_edge.is_some() {
            320.0
        } else {
            0.0
        };
        let vp_w = (card_w - drawer_w - 2.0).max(400.0);
        let vp_h =
            (card_h - f32::from(tokens::MODAL_HEADER_H) - f32::from(tokens::MODAL_FOOTER_H) - 2.0)
                .max(300.0);

        let fit_z = ((vp_w - 40.0) / content_w)
            .min((vp_h - 44.0) / content_h)
            .clamp(0.38, 1.15);
        self.zoom = fit_z;

        let scaled_w = content_w * fit_z;
        let scaled_h = content_h * fit_z;
        self.pan_x = if scaled_w <= vp_w - 24.0 {
            (vp_w - scaled_w) * 0.5 - min_x * fit_z
        } else {
            20.0 - min_x * fit_z
        };
        self.pan_y = if scaled_h <= vp_h - 24.0 {
            (vp_h - scaled_h) * 0.5 - min_y * fit_z
        } else {
            20.0 - min_y * fit_z
        };
    }

    pub fn graph(&self) -> Option<&TopologyGraph> {
        self.cached.as_ref().map(|(_, g)| g)
    }
}

#[derive(Clone)]
struct PaintedOrthogonalEdge {
    points: Vec<(f32, f32)>,
    color: Hsla,
    width: f32,
}

fn node_kind_icon(kind: TopologyNodeKind) -> IconName {
    match kind {
        TopologyNodeKind::Client => IconName::Monitor,
        TopologyNodeKind::Gateway => IconName::Shield,
        TopologyNodeKind::Service => IconName::Layers,
        TopologyNodeKind::Database => IconName::Binary,
        TopologyNodeKind::Cache => IconName::Activity,
        TopologyNodeKind::Queue => IconName::TrendingUp,
        TopologyNodeKind::Dns => IconName::Search,
        TopologyNodeKind::External => IconName::Globe,
        TopologyNodeKind::CollapsedGroup => IconName::Plus,
    }
}

fn node_kind_accent(kind: TopologyNodeKind, pal: UiPalette) -> (Hsla, Hsla, Hsla) {
    match kind {
        TopologyNodeKind::Client => (pal.blue, pal.blue_bg, pal.blue_bd),
        TopologyNodeKind::Gateway => (pal.violet, pal.violet_bg, pal.violet_bd),
        TopologyNodeKind::Service => (pal.primary, pal.primary_bg, pal.primary_bd),
        TopologyNodeKind::Database => (pal.amber, pal.amber_bg, pal.amber_bd),
        TopologyNodeKind::Cache => (pal.red, pal.red_bg, pal.red_bd),
        TopologyNodeKind::Queue => (pal.violet, pal.violet_bg, pal.violet_bd),
        TopologyNodeKind::Dns => (pal.green, pal.green_bg, pal.green_bd),
        TopologyNodeKind::External => (pal.muted, pal.surface, pal.border_strong),
        TopologyNodeKind::CollapsedGroup => (pal.muted, pal.shell, pal.border_strong),
    }
}

fn node_health_bar_color(node: &TopologyNode, pal: UiPalette) -> Hsla {
    if node.severity == Severity::Error || node.error_count > 0 {
        pal.red
    } else if node.severity == Severity::Warn || node.warn_count > 0 {
        pal.amber
    } else if node.inbound_requests + node.outbound_requests == 0 {
        pal.border_strong
    } else {
        pal.green
    }
}

fn clean_host_display(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.rsplit('@').next().unwrap_or(trimmed)
}

fn short_host_suffix(raw: &str) -> String {
    let host = clean_host_display(raw);
    let host_no_port = host.split(':').next().unwrap_or(host);
    if host_no_port.chars().filter(|&c| c == '.').count() == 3 {
        host_no_port
            .rsplit('.')
            .next()
            .map(|last| format!(".{last}"))
            .unwrap_or_else(|| host_no_port.to_string())
    } else {
        host_no_port.chars().take(10).collect()
    }
}

fn resolve_node_label<'a>(graph: Option<&'a TopologyGraph>, id: &'a str) -> &'a str {
    if let Some(g) = graph
        && let Some(n) = g.nodes.iter().find(|n| n.id == id)
    {
        return n.label.as_str();
    }
    id.strip_prefix("svc:")
        .or_else(|| id.strip_prefix("proc:"))
        .or_else(|| id.strip_prefix("infra:"))
        .or_else(|| id.strip_prefix("otlp:"))
        .unwrap_or(id)
}

fn edge_color_for_mode(edge: &TopologyEdge, mode: TopologyMetricMode, pal: UiPalette) -> Hsla {
    match mode {
        TopologyMetricMode::Health => {
            if edge.severity == Severity::Error
                || edge.error_rate_pct >= 5.0
                || edge.tcp_resets > 0
                || edge.packet_drop_suspected
            {
                pal.red
            } else if edge.severity == Severity::Warn
                || edge.error_count > 0
                || edge.tcp_retransmissions > 0
                || edge.p95_ms.is_some_and(|p| p >= 100.0)
            {
                pal.amber
            } else {
                // Keep healthy background wires calm neutral slate so only warnings,
                // errors, and hovered/selected paths draw immediate visual attention.
                pal.border_strong
            }
        }
        TopologyMetricMode::Latency => {
            let p95 = edge.p95_ms.or(edge.avg_ms).unwrap_or(0.0);
            if p95 >= 500.0 {
                pal.red
            } else if p95 >= 100.0 {
                pal.amber
            } else {
                pal.border_strong
            }
        }
        TopologyMetricMode::Traffic => {
            if edge.total_bytes >= 1_000_000 || edge.request_count >= 50 {
                pal.violet
            } else if edge.total_bytes >= 64_000 || edge.request_count >= 10 {
                pal.primary
            } else {
                pal.border_strong
            }
        }
    }
}

fn localized_node_label(node: &TopologyNode, is_zh: bool) -> String {
    if node.id == COLLAPSED_ID {
        let count = node
            .collapsed_member_count
            .max(node.collapsed_members.len());
        if is_zh {
            format!("其余低频节点 ({count})")
        } else {
            format!("Other Nodes ({count})")
        }
    } else {
        node.label.clone()
    }
}

fn localized_node_subtitle(node: &TopologyNode, gran: TopologyGranularity, is_zh: bool) -> String {
    if node.id == COLLAPSED_ID {
        let count = node
            .collapsed_member_count
            .max(node.collapsed_members.len());
        if is_zh {
            format!("已折叠 {count} 个低流量节点")
        } else {
            format!("{count} low-traffic nodes folded")
        }
    } else {
        let total_reqs = node.inbound_requests + node.outbound_requests;
        let total_flows = node.inbound_flows + node.outbound_flows;
        let mut parts: Vec<String> = Vec::new();
        if gran == TopologyGranularity::Host && !node.hosted_services.is_empty() {
            let n = node.hosted_services.len();
            parts.push(if is_zh {
                format!("{n} 服务")
            } else {
                format!("{n} svcs")
            });
        }
        if total_reqs > 0 {
            parts.push(format!("{} req", format_compact_count(total_reqs)));
        } else if total_flows > 0 {
            parts.push(format!("{} flows", format_compact_count(total_flows)));
        }
        if let Some(p95) = node.p95_ms {
            parts.push(format!("P95 {}", format_ms_opt(Some(p95))));
        } else if node.total_bytes > 0 && parts.len() < 2 {
            parts.push(format_bytes(node.total_bytes));
        }
        if parts.is_empty() {
            node.subtitle.clone()
        } else {
            parts.join(" · ")
        }
    }
}

fn short_proto_label(proto: &str) -> &str {
    match proto {
        "PostgreSQL" => "PG",
        "HTTP/1.1" => "HTTP",
        "HTTP/2" => "H2",
        "WebSocket" => "WS",
        "MySQL" => "SQL",
        "Oracle" => "ORA",
        "Kafka" => "KFK",
        _ => proto,
    }
}

fn format_compact_count(n: usize) -> String {
    if n >= 10_000 {
        format!("{:.0}k", n as f64 / 1000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else {
        n.to_string()
    }
}

fn edge_pill_summary(edge: &TopologyEdge, mode: TopologyMetricMode, compact: bool) -> String {
    let proto = if compact {
        short_proto_label(&edge.primary_protocol)
    } else {
        edge.primary_protocol.as_str()
    };
    let req_txt = if compact {
        format_compact_count(edge.request_count)
    } else {
        edge.request_count.to_string()
    };
    match mode {
        TopologyMetricMode::Health => {
            if edge.error_count > 0 {
                if let Some(first) = edge.error_reasons.first() {
                    let short_reason: String = first.reason.chars().take(18).collect();
                    format!("{proto} · {short_reason}")
                } else {
                    format!("{proto} · {} err", edge.error_count)
                }
            } else if let Some(p95) = edge.p95_ms {
                format!("{proto} · {req_txt} · {:.0}ms", p95)
            } else {
                format!("{proto} · {req_txt}")
            }
        }
        TopologyMetricMode::Latency => {
            if let Some(p95) = edge.p95_ms {
                if compact {
                    format!("{proto} · {:.0}ms", p95)
                } else {
                    format!("{proto} · P95 {:.1}ms", p95)
                }
            } else if let Some(avg) = edge.avg_ms {
                format!("{proto} · {:.1}ms", avg)
            } else {
                proto.to_string()
            }
        }
        TopologyMetricMode::Traffic => {
            format!("{proto} · {req_txt} · {}", format_bytes(edge.total_bytes))
        }
    }
}

fn edge_tooltip_text(edge: &TopologyEdge, graph: Option<&TopologyGraph>, is_zh: bool) -> String {
    let src_lbl = resolve_node_label(graph, &edge.source);
    let dst_lbl = resolve_node_label(graph, &edge.target);
    let mut lines = vec![
        format!("{src_lbl} → {dst_lbl}"),
        format!(
            "{} · {} req / {} flows · {}",
            edge.primary_protocol,
            edge.request_count,
            edge.flow_count,
            format_bytes(edge.total_bytes)
        ),
        format!(
            "P50 {} · P95 {} · Err {} ({:.1}%)",
            format_ms_opt(edge.p50_ms),
            format_ms_opt(edge.p95_ms),
            edge.error_count,
            edge.error_rate_pct
        ),
    ];
    if !edge.error_reasons.is_empty() {
        let hdr = if is_zh {
            "异常原因:"
        } else {
            "Error reasons:"
        };
        lines.push(hdr.to_string());
        for item in edge.error_reasons.iter().take(3) {
            lines.push(format!("  • {} (×{})", item.reason, item.count));
        }
    }
    if edge.tcp_retransmissions > 0 || edge.tcp_resets > 0 {
        lines.push(format!(
            "TCP: {} retrans · {} RST",
            edge.tcp_retransmissions, edge.tcp_resets
        ));
    }
    if let Some(transit) = edge.net_transit_ms {
        lines.push(format!("Transit: {transit:.2}ms"));
    }
    lines.join("\n")
}

fn node_tooltip_text(
    node: &TopologyNode,
    gran: TopologyGranularity,
    can_drill_host: bool,
    is_zh: bool,
) -> String {
    let mut lines = vec![format!(
        "{} ({})",
        localized_node_label(node, is_zh),
        localized_node_subtitle(node, gran, is_zh)
    )];
    if !node.subtitle.is_empty()
        && node.subtitle != node.label
        && !node.label.contains(&node.subtitle)
        && node.id != COLLAPSED_ID
    {
        lines.push(format!("Endpoint: {}", node.subtitle));
    } else if !node.ips.is_empty() && !node.label.contains(&node.ips[0]) {
        lines.push(format!("IP: {}", node.ips.join(", ")));
    }
    if gran == TopologyGranularity::Host && !node.hosted_services.is_empty() {
        let preview = node
            .hosted_services
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let hdr = if is_zh { "运行服务" } else { "Services" };
        lines.push(format!("{hdr}: {preview}"));
    }
    lines.push(format!(
        "In: {} req · Out: {} req · {}",
        node.inbound_requests,
        node.outbound_requests,
        format_bytes(node.total_bytes)
    ));
    if !node.error_reasons.is_empty() {
        let hdr = if is_zh { "异常原因:" } else { "Errors:" };
        lines.push(hdr.to_string());
        for item in node.error_reasons.iter().take(3) {
            lines.push(format!("  • {} (×{})", item.reason, item.count));
        }
    }
    if let Some(ref cn) = node.capture_node {
        lines.push(format!("Host: {}", clean_host_display(cn)));
    }
    if can_drill_host {
        lines.push(if is_zh {
            "双击查看该主机内服务拓扑".to_string()
        } else {
            "Double-click to inspect services on this host".to_string()
        });
    }
    lines.join("\n")
}

fn format_ms_opt(ms: Option<f64>) -> String {
    match ms {
        Some(v) if v >= 1000.0 => format!("{:.2}s", v / 1000.0),
        Some(v) => format!("{v:.1}ms"),
        None => "—".to_string(),
    }
}

fn rects_overlap(a: (f32, f32, f32, f32), b: (f32, f32, f32, f32), margin: f32) -> bool {
    a.0 < b.2 + margin && a.2 + margin > b.0 && a.1 < b.3 + margin && a.3 + margin > b.1
}

/// Evaluates a point at normalized arc-length `frac ∈ [0, 1]` along an orthogonal polyline.
fn sample_polyline_at(pts: &[(f32, f32)], frac: f32) -> Option<(f32, f32)> {
    if pts.len() < 2 {
        return pts.first().copied();
    }
    let total: f32 = pts
        .windows(2)
        .map(|w| ((w[1].0 - w[0].0).powi(2) + (w[1].1 - w[0].1).powi(2)).sqrt())
        .sum();
    if total < 0.001 {
        return Some(pts[0]);
    }
    let target = total * frac.clamp(0.0, 1.0);
    let mut acc = 0.0_f32;
    for w in pts.windows(2) {
        let seg = ((w[1].0 - w[0].0).powi(2) + (w[1].1 - w[0].1).powi(2)).sqrt();
        if acc + seg >= target && seg > 0.001 {
            let t = (target - acc) / seg;
            return Some((
                w[0].0 + (w[1].0 - w[0].0) * t,
                w[0].1 + (w[1].1 - w[0].1) * t,
            ));
        }
        acc += seg;
    }
    pts.last().copied()
}

/// Shortest Euclidean distance from point `(px, py)` to line segment `(a, b)`.
fn point_to_segment_dist(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let dx = b.0 - a.0;
    let dy = b.1 - a.1;
    let len_sq = dx * dx + dy * dy;
    if len_sq < 0.0001 {
        return ((px - a.0).powi(2) + (py - a.1).powi(2)).sqrt();
    }
    let t = (((px - a.0) * dx + (py - a.1) * dy) / len_sq).clamp(0.0, 1.0);
    let proj_x = a.0 + t * dx;
    let proj_y = a.1 + t * dy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}

fn point_to_polyline_dist(px: f32, py: f32, pts: &[(f32, f32)]) -> f32 {
    pts.windows(2)
        .map(|w| point_to_segment_dist(px, py, w[0], w[1]))
        .fold(f32::INFINITY, f32::min)
}

/// Finds a collision-free `(left, top)` for a focused edge metric pill along its polyline.
fn find_pill_pos_on_polyline(
    pts: &[(f32, f32)],
    pill_w: f32,
    pill_h: f32,
    occupied: &[(f32, f32, f32, f32)],
) -> Option<(f32, f32)> {
    const FRACS: &[f32] = &[0.50, 0.35, 0.65, 0.24, 0.76, 0.42, 0.58];
    const DYS: &[f32] = &[0.0, -14.0, 14.0];
    for &dy in DYS {
        for &f in FRACS {
            let Some((cx, cy)) = sample_polyline_at(pts, f) else {
                continue;
            };
            let left = cx - pill_w * 0.5;
            let top = cy + dy - pill_h * 0.5;
            let rect = (left, top, left + pill_w, top + pill_h);
            if !occupied.iter().any(|&o| rects_overlap(rect, o, 4.0)) {
                return Some((left, top));
            }
        }
    }
    None
}

/// Computes live screen-space orthogonal routes for every edge, dynamically re-routing
/// cleanly whenever the user has dragged any node out of its default layout position.
fn resolve_screen_routes(
    graph: &TopologyGraph,
    node_offsets: &HashMap<String, (f32, f32)>,
    zoom: f32,
    pan_x: f32,
    pan_y: f32,
) -> HashMap<String, Vec<(f32, f32)>> {
    let mut out = HashMap::with_capacity(graph.edges.len());
    if node_offsets.is_empty() {
        for e in &graph.edges {
            let pts: Vec<(f32, f32)> = e
                .route_points
                .iter()
                .map(|&(x, y)| (x * zoom + pan_x, y * zoom + pan_y))
                .collect();
            out.insert(e.id.clone(), pts);
        }
        return out;
    }

    let mut shifted_nodes = graph.nodes.clone();
    for n in &mut shifted_nodes {
        if let Some(&(dx, dy)) = node_offsets.get(&n.id) {
            n.x += dx;
            n.y += dy;
        }
    }
    let mut shifted_edges = graph.edges.clone();
    let _ = compute_orthogonal_routes(&shifted_nodes, &mut shifted_edges, TOPO_NODE_W, TOPO_NODE_H);
    for e in shifted_edges {
        let pts: Vec<(f32, f32)> = e
            .route_points
            .into_iter()
            .map(|(x, y)| (x * zoom + pan_x, y * zoom + pan_y))
            .collect();
        out.insert(e.id, pts);
    }
    out
}

/// Paints an orthogonal polyline with smooth circular-arc rounded 90-degree corners (`r`)
/// and a crisp directional arrowhead at the destination endpoint.
fn paint_orthogonal_wire(
    window: &mut Window,
    ox: f32,
    oy: f32,
    pts: &[(f32, f32)],
    color: Hsla,
    width: f32,
    corner_radius: f32,
    arrow_len: f32,
    arrow_half_w: f32,
) {
    if pts.len() < 2 {
        return;
    }
    const K: f32 = 0.552_284_8;
    let mut pb = PathBuilder::stroke(px(width));
    pb.move_to(point(px(ox + pts[0].0), px(oy + pts[0].1)));

    for i in 1..(pts.len() - 1) {
        let prev = pts[i - 1];
        let curr = pts[i];
        let next = pts[i + 1];
        let in_dx = curr.0 - prev.0;
        let in_dy = curr.1 - prev.1;
        let out_dx = next.0 - curr.0;
        let out_dy = next.1 - curr.1;
        let len1 = (in_dx * in_dx + in_dy * in_dy).sqrt();
        let len2 = (out_dx * out_dx + out_dy * out_dy).sqrt();
        if len1 < 0.5 || len2 < 0.5 {
            pb.line_to(point(px(ox + curr.0), px(oy + curr.1)));
            continue;
        }
        let r = corner_radius.min(len1 * 0.45).min(len2 * 0.45);
        let u1x = in_dx / len1;
        let u1y = in_dy / len1;
        let u2x = out_dx / len2;
        let u2y = out_dy / len2;
        let enter = (curr.0 - u1x * r, curr.1 - u1y * r);
        let leave = (curr.0 + u2x * r, curr.1 + u2y * r);
        let c1 = (
            enter.0 + (curr.0 - enter.0) * K,
            enter.1 + (curr.1 - enter.1) * K,
        );
        let c2 = (
            leave.0 + (curr.0 - leave.0) * K,
            leave.1 + (curr.1 - leave.1) * K,
        );
        pb.line_to(point(px(ox + enter.0), px(oy + enter.1)));
        pb.cubic_bezier_to(
            point(px(ox + leave.0), px(oy + leave.1)),
            point(px(ox + c1.0), px(oy + c1.1)),
            point(px(ox + c2.0), px(oy + c2.1)),
        );
    }

    let last = pts[pts.len() - 1];
    let prev = pts[pts.len() - 2];
    let tx = last.0 - prev.0;
    let ty = last.1 - prev.1;
    let tlen = (tx * tx + ty * ty).sqrt();

    // Stop the stroke slightly before the arrowhead tip so stroke caps don't poke past the point.
    if tlen > arrow_len * 0.6 {
        let ux = tx / tlen;
        let uy = ty / tlen;
        let stem_end = (
            last.0 - ux * (arrow_len * 0.65),
            last.1 - uy * (arrow_len * 0.65),
        );
        pb.line_to(point(px(ox + stem_end.0), px(oy + stem_end.1)));
    } else {
        pb.line_to(point(px(ox + last.0), px(oy + last.1)));
    }

    if let Ok(path) = pb.build() {
        window.paint_path(path, color);
    }

    if tlen > 0.001 {
        let ux = tx / tlen;
        let uy = ty / tlen;
        let px_perp = -uy;
        let py_perp = ux;
        let tip = (ox + last.0, oy + last.1);
        let base = (tip.0 - ux * arrow_len, tip.1 - uy * arrow_len);
        let left = (
            base.0 + px_perp * arrow_half_w,
            base.1 + py_perp * arrow_half_w,
        );
        let right = (
            base.0 - px_perp * arrow_half_w,
            base.1 - py_perp * arrow_half_w,
        );
        let mut ab = PathBuilder::fill();
        ab.move_to(point(px(tip.0), px(tip.1)));
        ab.line_to(point(px(left.0), px(left.1)));
        ab.line_to(point(px(right.0), px(right.1)));
        ab.line_to(point(px(tip.0), px(tip.1)));
        if let Ok(arrow) = ab.build() {
            window.paint_path(arrow, color);
        }
    }
}

impl WirefinApp {
    pub(crate) fn open_topology_modal(&mut self, trace_id: Option<String>, cx: &mut Context<Self>) {
        if self.flows.is_empty() {
            return;
        }
        if let Some(tid) = trace_id {
            self.topology_trace_id = Some(tid);
            self.topology_state.scope = TopologyScope::Trace;
            self.topology_state.granularity = TopologyGranularity::Service;
        } else {
            self.topology_trace_id = None;
            if self.topology_state.scope == TopologyScope::Trace {
                self.topology_state.scope = TopologyScope::All;
            }
            // Start multi-node captures at L1 Host Topology for a clean top-down overview
            // (Host -> Service -> Trace) rather than jumping straight into a dense Hybrid wall.
            if self.is_multi_node_session()
                && self.topology_state.granularity == TopologyGranularity::Service
                && self.topology_state.cached.is_none()
            {
                self.topology_state.granularity = TopologyGranularity::Host;
            }
        }
        self.topology_state.active_tab = TopologyModalTab::Topology;
        self.topology_state.scope_menu_open = false;
        self.topology_state.selected_node = None;
        self.topology_state.selected_edge = None;
        self.topology_state.needs_fit = true;
        self.trace_waterfall_open = false;
        self.topology_open = true;
        cx.notify();
    }

    fn zoom_topology_at(&mut self, next_zoom: f32, screen_x: f32, screen_y: f32) {
        let old_zoom = self.topology_state.zoom.max(0.05);
        let new_zoom = next_zoom.clamp(ZOOM_MIN, ZOOM_MAX);
        if (new_zoom - old_zoom).abs() < 0.0005 {
            return;
        }
        let (ox, oy) = self
            .topology_state
            .canvas_origin
            .lock()
            .map(|g| *g)
            .unwrap_or((0.0, 0.0));
        let cx_local = screen_x - ox;
        let cy_local = screen_y - oy;
        let ratio = new_zoom / old_zoom;
        self.topology_state.pan_x = cx_local - (cx_local - self.topology_state.pan_x) * ratio;
        self.topology_state.pan_y = cy_local - (cy_local - self.topology_state.pan_y) * ratio;
        self.topology_state.zoom = new_zoom;
    }

    pub(crate) fn ensure_topology_modal_cached(&mut self, win_w: f32, win_h: f32) {
        if !self.topology_open || self.topology_state.active_tab != TopologyModalTab::Topology {
            return;
        }
        let scope = if self.topology_state.scope == TopologyScope::Trace
            && self.topology_trace_id.is_none()
        {
            TopologyScope::All
        } else {
            self.topology_state.scope
        };
        let trace_id = if scope == TopologyScope::Trace {
            self.topology_trace_id.clone()
        } else {
            None
        };
        let filter_sig = if scope == TopologyScope::Filtered {
            format!(
                "{}|{:?}|{:?}|{}|{}|{}",
                self.filter.search_text,
                self.filter.proto_filter,
                self.filter.only_errors,
                self.filter.only_nodes.len(),
                self.applied_filter_chips.len(),
                self.filter.only_hosts.len()
            )
        } else {
            String::new()
        };
        let selected_capture_nodes: Vec<String> = self
            .topology_state
            .selected_capture_nodes
            .iter()
            .cloned()
            .collect();
        let key = TopologyCacheKey {
            epoch: self.decrypt_cache_epoch,
            flow_count: self.flows.len(),
            pkt_count: self.flows.iter().map(|f| f.packet_count()).sum(),
            granularity: self.topology_state.granularity,
            scope,
            only_anomalies: self.topology_state.only_anomalies,
            include_dns: self.topology_state.include_dns,
            max_nodes: self.topology_state.max_nodes,
            trace_id: trace_id.clone(),
            filter_sig,
            selected_capture_nodes: selected_capture_nodes.clone(),
        };
        if self
            .topology_state
            .cached
            .as_ref()
            .is_some_and(|(k, _)| *k == key)
        {
            if self.topology_state.needs_fit
                && let Some((_, g)) = self.topology_state.cached.as_ref()
            {
                let g_clone = g.clone();
                self.topology_state.fit_viewport(&g_clone, win_w, win_h);
            }
            return;
        }

        let mut input_flows: Vec<wirefin_core::FlowChain> = match scope {
            TopologyScope::Filtered => self
                .compute_visible_flows()
                .0
                .into_iter()
                .cloned()
                .collect(),
            TopologyScope::All | TopologyScope::Trace => self.flows.clone(),
        };
        if !selected_capture_nodes.is_empty() {
            let allow: HashSet<&str> = selected_capture_nodes.iter().map(String::as_str).collect();
            input_flows.retain(|f| f.capture_node.as_deref().is_some_and(|n| allow.contains(n)));
        }
        let extra_txs = self.decrypted_txs_for_traces();
        let offsets = self.effective_node_clock_offsets();
        let opts = TopologyOptions {
            granularity: self.topology_state.granularity,
            include_dns_and_control: self.topology_state.include_dns,
            only_anomalies: self.topology_state.only_anomalies,
            trace_id,
            max_nodes: self.topology_state.max_nodes,
            node_clock_offsets: (!offsets.is_empty()).then_some(offsets),
            container_catalogs: (!self.container_catalogs.is_empty())
                .then(|| self.container_catalogs.clone()),
        };
        let graph = build_service_topology(&input_flows, &extra_txs, &opts);
        if self.topology_state.needs_fit {
            self.topology_state.fit_viewport(&graph, win_w, win_h);
        }
        self.topology_state.cached = Some((key, graph));
    }

    fn hit_test_topology_edge(&self, mx: f32, my: f32) -> Option<String> {
        let graph = self.topology_state.graph()?;
        let (ox, oy) = self
            .topology_state
            .canvas_origin
            .lock()
            .map(|g| *g)
            .unwrap_or((0.0, 0.0));
        let lx = mx - ox;
        let ly = my - oy;
        let routes = resolve_screen_routes(
            graph,
            &self.topology_state.node_offsets,
            self.topology_state.zoom,
            self.topology_state.pan_x,
            self.topology_state.pan_y,
        );
        let mut best: Option<(String, f32)> = None;
        for (eid, pts) in routes {
            let d = point_to_polyline_dist(lx, ly, &pts);
            if d <= 7.5 && best.as_ref().is_none_or(|(_, bd)| d < *bd) {
                best = Some((eid, d));
            }
        }
        best.map(|(eid, _)| eid)
    }

    fn apply_topology_filter_expr(
        &mut self,
        expr: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.filter_chips.clear();
        self.applied_filter_chips.clear();
        self.search_draft = expr.clone();
        self.filter.search_text = expr.clone();
        self.df_sug_dismissed = true;
        self.df_sug_navigated = false;
        self.search_input.update(cx, |inp, cx| {
            inp.set_value(expr, window, cx);
        });
        self.topology_open = false;
        self.reconcile_selection();
        cx.notify();
    }

    fn matching_capture_node_for_host(&self, node: &TopologyNode) -> Option<String> {
        let distinct = self.distinct_capture_nodes();
        if distinct.is_empty() {
            return None;
        }
        for (cn, _) in &distinct {
            let clean = clean_host_display(cn);
            if clean == node.id || clean == node.label || node.ips.iter().any(|ip| ip == clean) {
                return Some(cn.clone());
            }
        }
        None
    }

    fn drill_into_host_services(&mut self, capture_node: String, cx: &mut Context<Self>) {
        self.topology_state.selected_capture_nodes.clear();
        self.topology_state
            .selected_capture_nodes
            .insert(capture_node);
        self.topology_state.granularity = TopologyGranularity::Service;
        self.topology_state.scope = TopologyScope::All;
        self.topology_state.selected_node = None;
        self.topology_state.selected_edge = None;
        self.topology_state.scope_menu_open = false;
        self.topology_state.reset_viewport();
        cx.notify();
    }

    fn related_traces_for_flows(&self, flow_ids: &[FlowId], limit: usize) -> Vec<&TraceSummary> {
        if flow_ids.is_empty() {
            return Vec::new();
        }
        let Some((_, _, _, _, list)) = self.cached_trace_list.as_ref() else {
            return Vec::new();
        };
        let fid_set: HashSet<FlowId> = flow_ids.iter().copied().collect();
        let mut matched: Vec<&TraceSummary> = list
            .iter()
            .filter(|t| t.flow_ids.iter().any(|f| fid_set.contains(f)))
            .collect();
        matched.sort_by(|a, b| {
            (b.error_spans > 0).cmp(&(a.error_spans > 0)).then_with(|| {
                b.total_duration_ms
                    .partial_cmp(&a.total_duration_ms)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        matched.truncate(limit);
        matched
    }

    fn trace_display_name(&self, tid: &str) -> String {
        if let Some((_, _, _, _, list)) = self.cached_trace_list.as_ref()
            && let Some(sum) = list.iter().find(|t| t.trace_id == tid)
        {
            let clean_tgt = sum
                .root_target
                .split('?')
                .next()
                .unwrap_or(&sum.root_target)
                .trim();
            let ep = format!("{} {}", sum.root_operation, clean_tgt);
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                return if trimmed.chars().count() > 42 {
                    let mut s: String = trimmed.chars().take(41).collect();
                    s.push('…');
                    s
                } else {
                    trimmed.to_string()
                };
            }
        }
        tid.chars().take(18).collect()
    }

    fn build_edge_filter_expr(&self, edge: &TopologyEdge) -> String {
        if let Some(first_fid) = edge.flow_ids.first()
            && let Some(flow) = self.flows.iter().find(|f| f.id == *first_fid)
        {
            let c_ip = flow.key.client.ip;
            let s_ip = flow.key.server.ip;
            if c_ip != s_ip {
                return format!("ip.addr == {c_ip} && ip.addr == {s_ip}");
            }
            return format!("ip.addr == {s_ip}");
        }
        format!("host contains \"{}\"", edge.target)
    }

    fn build_node_filter_expr(&self, node: &TopologyNode) -> String {
        if let Some(first_ip) = node.ips.first()
            && first_ip.parse::<std::net::IpAddr>().is_ok()
        {
            return format!("ip.addr == {first_ip}");
        }
        format!("host contains \"{}\"", node.label)
    }

    fn diagnose_topology_edge_with_ai(
        &mut self,
        edge: &TopologyEdge,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(&fid) = edge.flow_ids.first() {
            self.select_flow(fid, cx);
        }
        let err_detail = if edge.error_reasons.is_empty() {
            String::new()
        } else {
            let joined = edge
                .error_reasons
                .iter()
                .take(3)
                .map(|r| format!("{} (×{})", r.reason, r.count))
                .collect::<Vec<_>>()
                .join("、");
            format!("，主要报错：{joined}")
        };
        let prompt = format!(
            "请分析服务调用拓扑中的链路 `{}` → `{}`（协议 {}，共 {} 次请求 / {} 条流，错误率 {:.1}%{}，P95 {}，TCP 重传 {}，RST {}），定位性能瓶颈或异常根因并给出优化建议。",
            edge.source,
            edge.target,
            edge.primary_protocol,
            edge.request_count,
            edge.flow_count,
            edge.error_rate_pct,
            err_detail,
            format_ms_opt(edge.p95_ms),
            edge.tcp_retransmissions,
            edge.tcp_resets,
        );
        self.topology_open = false;
        self.ai_open = true;
        self.ai_prompt_input.update(cx, |inp, cx| {
            inp.set_value(prompt, window, cx);
        });
        cx.notify();
    }

    fn begin_topology_modal_resize(
        &mut self,
        edge: TopoResizeEdge,
        ev: &MouseDownEvent,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let vp = window.viewport_size();
        let (cur_w, cur_h) = self
            .topology_state
            .effective_modal_size(f32::from(vp.width), f32::from(vp.height));
        self.topology_state.maximized = false;
        self.topology_state.modal_w = cur_w;
        self.topology_state.modal_h = cur_h;
        self.topology_state.resizing_modal = Some(TopoModalResizeDrag {
            edge,
            start_mx: f32::from(ev.position.x),
            start_my: f32::from(ev.position.y),
            start_w: cur_w,
            start_h: cur_h,
        });
        cx.stop_propagation();
        cx.notify();
    }

    pub(crate) fn render_topology_modal(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let mono = cx.theme().mono_font_family.clone();
        let is_zh = self.lang() == crate::i18n::UiLang::ZhCn;
        let vp = window.viewport_size();
        let win_w = f32::from(vp.width);
        let win_h = f32::from(vp.height);
        let (modal_w, modal_h) = self.topology_state.effective_modal_size(win_w, win_h);
        let is_maximized = self.topology_state.maximized;
        let active_resize = self.topology_state.resizing_modal;

        let graph = self.topology_state.graph();
        let gran = self.topology_state.granularity;
        let metric_mode = self.topology_state.metric_mode;
        let scope = self.topology_state.scope;
        let only_anom = self.topology_state.only_anomalies;
        let include_dns = self.topology_state.include_dns;
        let zoom = self.topology_state.zoom;
        let pan_x = self.topology_state.pan_x;
        let pan_y = self.topology_state.pan_y;

        // Resolve optional full-topology Trace path overlay (`#1`, `#2`, ...)
        let mut overlay_edge_steps: HashMap<String, usize> = HashMap::new();
        let active_overlay_tid = (scope != TopologyScope::Trace)
            .then(|| self.topology_state.overlay_trace_id.as_deref())
            .flatten();
        if let (Some(g), Some(otid)) = (graph, active_overlay_tid) {
            let mut ordered_fids: Vec<wirefin_core::FlowId> = Vec::new();
            if let Some((_, _, _, ctid, _, _, Some(wf))) = self.cached_trace_waterfall.as_ref()
                && ctid == otid
            {
                for sp in &wf.spans {
                    if !ordered_fids.contains(&sp.flow_id) {
                        ordered_fids.push(sp.flow_id);
                    }
                }
                for &fid in &wf.flow_ids {
                    if !ordered_fids.contains(&fid) {
                        ordered_fids.push(fid);
                    }
                }
            }
            if ordered_fids.is_empty()
                && let Some((_, _, _, _, list)) = self.cached_trace_list.as_ref()
                && let Some(sum) = list.iter().find(|t| t.trace_id == otid)
            {
                ordered_fids.extend(sum.flow_ids.iter().copied());
            }

            if !ordered_fids.is_empty() {
                let mut matched_edges: Vec<(usize, &TopologyEdge)> = Vec::new();
                for e in &g.edges {
                    let earliest = e
                        .flow_ids
                        .iter()
                        .filter_map(|fid| ordered_fids.iter().position(|of| of == fid))
                        .min()
                        .or_else(|| {
                            e.trace_ids
                                .iter()
                                .any(|t| t.eq_ignore_ascii_case(otid))
                                .then_some(ordered_fids.len())
                        });
                    if let Some(pos) = earliest {
                        matched_edges.push((pos, e));
                    }
                }
                matched_edges.sort_by_key(|(pos, e)| (*pos, e.id.clone()));
                for (step_idx, (_, e)) in matched_edges.into_iter().enumerate() {
                    overlay_edge_steps.insert(e.id.clone(), step_idx + 1);
                }
            }
        }
        let has_overlay = !overlay_edge_steps.is_empty();

        // Compute 1-hop neighborhood highlight set from hovered or selected element (or trace overlay).
        let mut active_nodes: HashSet<String> = HashSet::new();
        let mut active_edges: HashSet<String> = HashSet::new();
        let has_focus = has_overlay
            || self.topology_state.hovered_node.is_some()
            || self.topology_state.hovered_edge.is_some()
            || self.topology_state.selected_node.is_some()
            || self.topology_state.selected_edge.is_some();

        if let Some(g) = graph {
            let focus_node = self
                .topology_state
                .hovered_node
                .as_deref()
                .or(self.topology_state.selected_node.as_deref());
            let focus_edge = self
                .topology_state
                .hovered_edge
                .as_deref()
                .or(self.topology_state.selected_edge.as_deref());

            if has_overlay {
                for e in &g.edges {
                    if overlay_edge_steps.contains_key(&e.id) {
                        active_edges.insert(e.id.clone());
                        active_nodes.insert(e.source.clone());
                        active_nodes.insert(e.target.clone());
                    }
                }
            } else if let Some(eid) = focus_edge {
                if let Some(e) = g.edges.iter().find(|e| e.id == eid) {
                    active_edges.insert(e.id.clone());
                    active_nodes.insert(e.source.clone());
                    active_nodes.insert(e.target.clone());
                }
            } else if let Some(nid) = focus_node {
                active_nodes.insert(nid.to_string());
                for e in &g.edges {
                    if e.source == nid || e.target == nid {
                        active_edges.insert(e.id.clone());
                        active_nodes.insert(e.source.clone());
                        active_nodes.insert(e.target.clone());
                    }
                }
            }
        }

        // Precompute transformed node positions and orthogonal polylines.
        let card_w = TOPO_NODE_W * zoom;
        let card_h = TOPO_NODE_H * zoom;
        let mut node_screen_pos: HashMap<String, (f32, f32)> = HashMap::new();
        let mut painted_edges: Vec<PaintedOrthogonalEdge> = Vec::new();
        let mut focused_edge_pills: Vec<(&TopologyEdge, Vec<(f32, f32)>, Hsla)> = Vec::new();

        if let Some(g) = graph {
            for node in &g.nodes {
                let (dx, dy) = self
                    .topology_state
                    .node_offsets
                    .get(&node.id)
                    .copied()
                    .unwrap_or((0.0, 0.0));
                let sx = (node.x + dx) * zoom + pan_x;
                let sy = (node.y + dy) * zoom + pan_y;
                node_screen_pos.insert(node.id.clone(), (sx, sy));
            }
            let screen_routes =
                resolve_screen_routes(g, &self.topology_state.node_offsets, zoom, pan_x, pan_y);

            // Paint dimmed background edges first, then bright focused/error edges on top!
            let mut fg_edges: Vec<PaintedOrthogonalEdge> = Vec::new();
            for edge in &g.edges {
                let Some(pts) = screen_routes.get(&edge.id) else {
                    continue;
                };
                if pts.len() < 2 {
                    continue;
                }
                let is_lit = !has_focus || active_edges.contains(&edge.id);
                let is_overlay_edge = overlay_edge_steps.contains_key(&edge.id);
                let is_err = edge.severity == Severity::Error || edge.error_count > 0;
                let base_col = if is_overlay_edge && !is_err {
                    pal.primary
                } else if has_focus && is_lit && !is_err && edge.severity == Severity::Ok {
                    pal.primary
                } else {
                    edge_color_for_mode(edge, metric_mode, pal)
                };
                let draw_col = if is_lit {
                    base_col
                } else {
                    base_col.opacity(0.14)
                };
                let base_w = if is_overlay_edge {
                    2.1
                } else if is_err {
                    1.8
                } else {
                    1.5
                };
                let draw_w = if is_lit && has_focus {
                    (base_w + 0.8) * zoom.clamp(0.75, 1.25)
                } else {
                    base_w * zoom.clamp(0.75, 1.25)
                };
                let item = PaintedOrthogonalEdge {
                    points: pts.clone(),
                    color: draw_col,
                    width: draw_w,
                };
                if is_lit && (has_focus || is_err) {
                    fg_edges.push(item);
                } else {
                    painted_edges.push(item);
                }
                if has_focus && is_lit {
                    focused_edge_pills.push((edge, pts.clone(), base_col));
                }
            }
            painted_edges.extend(fg_edges);
        }

        let painted_edges_for_canvas = painted_edges;
        let zoom_for_canvas = zoom;
        let origin_ref = Arc::clone(&self.topology_state.canvas_origin);

        // Build canvas viewport (`.h_full()` is required inside `h_flex()` because all
        // graph layers are `.absolute()` and contribute zero intrinsic height).
        let mut canvas_layer = div()
            .id("topo-canvas-viewport")
            .relative()
            .flex_1()
            .h_full()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .bg(pal.surface)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, _window, cx| {
                    cx.stop_propagation();
                    let mx = f32::from(ev.position.x);
                    let my = f32::from(ev.position.y);
                    // Direct click on any orthogonal wire selects that edge cleanly.
                    if let Some(hit_eid) = this.hit_test_topology_edge(mx, my) {
                        this.topology_state.selected_node = None;
                        this.topology_state.selected_edge = Some(hit_eid);
                        cx.notify();
                        return;
                    }
                    this.topology_state.selected_node = None;
                    this.topology_state.selected_edge = None;
                    this.topology_state.panning =
                        Some((mx, my, this.topology_state.pan_x, this.topology_state.pan_y));
                    cx.notify();
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _window, cx| {
                if this.topology_state.resizing_modal.is_some() {
                    return;
                }
                let mx = f32::from(ev.position.x);
                let my = f32::from(ev.position.y);
                if ev.pressed_button == Some(MouseButton::Left) {
                    if let Some((ref nid, sx, sy, odx, ody)) =
                        this.topology_state.dragging_node.clone()
                    {
                        let z = this.topology_state.zoom.max(0.2);
                        let nx = odx + (mx - sx) / z;
                        let ny = ody + (my - sy) / z;
                        this.topology_state
                            .node_offsets
                            .insert(nid.clone(), (nx, ny));
                        cx.notify();
                    } else if let Some((sx, sy, opx, opy)) = this.topology_state.panning {
                        this.topology_state.pan_x = opx + (mx - sx);
                        this.topology_state.pan_y = opy + (my - sy);
                        cx.notify();
                    }
                    return;
                }
                if this.topology_state.dragging_node.is_some()
                    || this.topology_state.panning.is_some()
                {
                    this.topology_state.dragging_node = None;
                    this.topology_state.panning = None;
                    cx.notify();
                }
                // Direct hover hit-testing against orthogonal wires when pointer isn't over a node.
                if this.topology_state.hovered_node.is_none() {
                    let hit = this.hit_test_topology_edge(mx, my);
                    if hit != this.topology_state.hovered_edge {
                        this.topology_state.hovered_edge = hit;
                        cx.notify();
                    }
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                    if this.topology_state.dragging_node.take().is_some()
                        || this.topology_state.panning.take().is_some()
                    {
                        cx.notify();
                    }
                }),
            )
            .on_pinch(cx.listener(|this, ev: &PinchEvent, _window, cx| {
                cx.stop_propagation();
                let factor = (1.0 + ev.delta).clamp(0.70, 1.40);
                let next_zoom = this.topology_state.zoom * factor;
                this.zoom_topology_at(
                    next_zoom,
                    f32::from(ev.position.x),
                    f32::from(ev.position.y),
                );
                cx.notify();
            }))
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _window, cx| {
                cx.stop_propagation();
                let delta = ev.delta.pixel_delta(px(20.));
                let dy = f32::from(delta.y);
                let dx = f32::from(delta.x);
                if ev.modifiers.platform || ev.modifiers.control {
                    if dy.abs() > 0.01 {
                        let factor = (1.0 + (dy * 0.006).clamp(-0.25, 0.25)).clamp(0.75, 1.35);
                        let next_zoom = this.topology_state.zoom * factor;
                        this.zoom_topology_at(
                            next_zoom,
                            f32::from(ev.position.x),
                            f32::from(ev.position.y),
                        );
                    }
                } else {
                    this.topology_state.pan_x += dx;
                    this.topology_state.pan_y += dy;
                }
                cx.notify();
            }));

        // Track occupied rects so focused 1-hop edge pills never overlap nodes or headers.
        let mut occupied_rects: Vec<(f32, f32, f32, f32)> = Vec::new();
        for &(sx, sy) in node_screen_pos.values() {
            occupied_rects.push((sx - 4.0, sy - 4.0, sx + card_w + 4.0, sy + card_h + 4.0));
        }

        // 1. Clean subtle container frames:
        //    - In Hybrid multi-node mode: one clean frame per capture host (computed in screen space)
        //    - In Service / Host mode: one subtle architectural outer frame enclosing the system
        if let Some(g) = graph
            && !g.nodes.is_empty()
        {
            if !g.groups.is_empty() {
                let grp_pad_x = (16.0 * zoom).clamp(12.0, 22.0);
                let grp_pad_b = (14.0 * zoom).clamp(10.0, 20.0);
                let grp_hdr_h = 26.0_f32;
                for (gi, grp) in g.groups.iter().enumerate() {
                    let mut g_min_x = f32::INFINITY;
                    let mut g_min_y = f32::INFINITY;
                    let mut g_max_x = f32::NEG_INFINITY;
                    let mut g_max_y = f32::NEG_INFINITY;
                    for nid in &grp.node_ids {
                        if let Some(&(sx, sy)) = node_screen_pos.get(nid) {
                            g_min_x = g_min_x.min(sx);
                            g_min_y = g_min_y.min(sy);
                            g_max_x = g_max_x.max(sx + card_w);
                            g_max_y = g_max_y.max(sy + card_h);
                        }
                    }
                    if !g_min_x.is_finite() {
                        continue;
                    }
                    let (nfg, _, nbd) =
                        node_badge_colors(node_color_index(&grp.capture_node), dark);
                    let gx = g_min_x - grp_pad_x;
                    let gy = g_min_y - grp_hdr_h;
                    let gw = (g_max_x - g_min_x) + grp_pad_x * 2.0;
                    let gh = (g_max_y - g_min_y) + grp_hdr_h + grp_pad_b;
                    occupied_rects.push((gx, gy, gx + gw.min(220.0), gy + 22.0));

                    let clean_grp_name = clean_host_display(&grp.capture_node).to_string();
                    let drill_grp_cn = grp.capture_node.clone();
                    let drill_grp_tip = if is_zh {
                        format!("点击进入 {clean_grp_name} 服务拓扑")
                    } else {
                        format!("Click to focus on {clean_grp_name} services")
                    };

                    canvas_layer = canvas_layer.child(
                        div()
                            .id(("topo-group", gi))
                            .absolute()
                            .left(px(gx))
                            .top(px(gy))
                            .w(px(gw))
                            .h(px(gh))
                            .overflow_hidden()
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(nbd.opacity(0.65))
                            .bg(pal.workspace.opacity(0.45))
                            .px(tokens::SPACE_2)
                            .pt(tokens::SPACE_1)
                            .child(
                                h_flex()
                                    .id(("topo-group-hdr", gi))
                                    .h(px(18.))
                                    .gap(tokens::SPACE_1)
                                    .items_center()
                                    .min_w_0()
                                    .cursor_pointer()
                                    .tooltip(move |window, cx| {
                                        wf_help_tooltip(drill_grp_tip.clone(), pal, window, cx)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _window, cx| {
                                            cx.stop_propagation();
                                            this.drill_into_host_services(drill_grp_cn.clone(), cx);
                                        }),
                                    )
                                    .child(status_dot(nfg))
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_MICRO)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(nfg)
                                            .child(SharedString::from(clean_grp_name)),
                                    ),
                            ),
                    );
                }
            } else {
                // Single subtle system frame enclosing all nodes & bypass buses
                let mut f_min_x = f32::INFINITY;
                let mut f_min_y = f32::INFINITY;
                let mut f_max_x = f32::NEG_INFINITY;
                let mut f_max_y = f32::NEG_INFINITY;
                for &(sx, sy) in node_screen_pos.values() {
                    f_min_x = f_min_x.min(sx);
                    f_min_y = f_min_y.min(sy);
                    f_max_x = f_max_x.max(sx + card_w);
                    f_max_y = f_max_y.max(sy + card_h);
                }
                for e in &painted_edges_for_canvas {
                    for &(rx, ry) in &e.points {
                        f_min_x = f_min_x.min(rx);
                        f_min_y = f_min_y.min(ry);
                        f_max_x = f_max_x.max(rx);
                        f_max_y = f_max_y.max(ry);
                    }
                }
                if f_min_x.is_finite() {
                    let pad = (18.0 * zoom).clamp(12.0, 24.0);
                    canvas_layer = canvas_layer.child(
                        div()
                            .id("topo-system-frame")
                            .absolute()
                            .left(px(f_min_x - pad))
                            .top(px(f_min_y - pad))
                            .w(px((f_max_x - f_min_x) + pad * 2.0))
                            .h(px((f_max_y - f_min_y) + pad * 2.0))
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(pal.border.opacity(0.75))
                            .bg(pal.workspace.opacity(0.28)),
                    );
                }
            }
        }

        // 2. Orthogonal rounded-corner wire painter (`gpui::canvas`)
        canvas_layer = canvas_layer.child(
            canvas(
                |_, _, _| {},
                move |bounds, _, window, _| {
                    let ox = f32::from(bounds.origin.x);
                    let oy = f32::from(bounds.origin.y);
                    if let Ok(mut guard) = origin_ref.lock() {
                        *guard = (ox, oy);
                    }
                    let corner_r = (6.0 * zoom_for_canvas).clamp(3.0, 8.0);
                    let arrow_len = (7.5 * zoom_for_canvas).clamp(5.0, 9.0);
                    let arrow_half_w = (3.4 * zoom_for_canvas).clamp(2.4, 4.2);

                    for edge in &painted_edges_for_canvas {
                        paint_orthogonal_wire(
                            window,
                            ox,
                            oy,
                            &edge.points,
                            edge.color,
                            edge.width,
                            corner_r,
                            arrow_len,
                            arrow_half_w,
                        );
                    }
                },
            )
            .absolute()
            .inset_0(),
        );

        // 3. Focused 1-hop edge pills ONLY when hovering/selecting a node or wire
        //    (keeps the default canvas 100% clean & clutter-free like the reference diagram!).
        if has_focus {
            let compact_pills = zoom < 0.78;
            for (ei, (edge, pts, base_col)) in focused_edge_pills.iter().enumerate() {
                let eid = edge.id.clone();
                let is_sel = self.topology_state.selected_edge.as_deref() == Some(eid.as_str());
                let is_hov = self.topology_state.hovered_edge.as_deref() == Some(eid.as_str());
                let is_pinned = is_sel || is_hov;
                let base_pill_txt =
                    edge_pill_summary(edge, metric_mode, compact_pills && !is_pinned);
                let pill_txt = match overlay_edge_steps.get(&eid) {
                    Some(step) => format!("#{step} {base_pill_txt}"),
                    None => base_pill_txt,
                };
                let pill_w = ((pill_txt.chars().count() as f32) * 6.5 + 16.0).clamp(52.0, 184.0);
                let pill_h = 20.0_f32;
                let pos =
                    find_pill_pos_on_polyline(pts, pill_w, pill_h, &occupied_rects).or_else(|| {
                        is_pinned.then(|| {
                            let (cx, cy) = sample_polyline_at(pts, 0.5).unwrap_or((0.0, 0.0));
                            (cx - pill_w * 0.5, cy - pill_h * 0.5)
                        })
                    });
                let Some((left_x, top_y)) = pos else {
                    continue;
                };
                occupied_rects.push((left_x, top_y, left_x + pill_w, top_y + pill_h));

                let eid_hover = eid.clone();
                let tip_txt = edge_tooltip_text(edge, graph, is_zh);
                let pill_fg = if is_sel { pal.primary } else { *base_col };
                canvas_layer = canvas_layer.child(
                    h_flex()
                        .id(("topo-edge-pill", ei))
                        .absolute()
                        .left(px(left_x))
                        .top(px(top_y))
                        .h(px(pill_h))
                        .px(tokens::SPACE_1_5)
                        .items_center()
                        .justify_center()
                        .rounded(tokens::RADIUS_SM)
                        .border_1()
                        .border_color(if is_sel {
                            pal.primary
                        } else {
                            base_col.opacity(0.65)
                        })
                        .bg(if is_sel { pal.primary_bg } else { pal.surface })
                        .shadow_sm()
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.surface_hover))
                        .tooltip(move |window, cx| {
                            wf_help_tooltip(tip_txt.clone(), pal, window, cx)
                        })
                        .on_hover(cx.listener(move |this, hovered: &bool, _window, cx| {
                            if *hovered {
                                this.topology_state.hovered_edge = Some(eid_hover.clone());
                            } else if this.topology_state.hovered_edge.as_deref()
                                == Some(eid_hover.as_str())
                            {
                                this.topology_state.hovered_edge = None;
                            }
                            cx.notify();
                        }))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _window, cx| {
                                cx.stop_propagation();
                                this.topology_state.selected_node = None;
                                this.topology_state.selected_edge = Some(eid.clone());
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(pill_fg)
                                .truncate()
                                .child(SharedString::from(pill_txt)),
                        ),
                );
            }
        }

        // 4. Minimalist architectural node cards (white surface + 3px left status accent bar +
        //    clean icon + 2-line name/type, with prominent top-right error chip when error_count > 0)
        if let Some(g) = graph {
            let show_icon = card_w >= 112.0;
            let show_err_chip = card_w >= 162.0;
            let compact_card = card_w < 165.0;
            let show_sub = card_h >= 34.0 && !compact_card;
            for (ni, node) in g.nodes.iter().enumerate() {
                let Some(&(sx, sy)) = node_screen_pos.get(&node.id) else {
                    continue;
                };
                let nid = node.id.clone();
                let nid_hover = nid.clone();
                let is_sel = self.topology_state.selected_node.as_deref() == Some(nid.as_str());
                let is_lit = !has_focus || active_nodes.contains(&nid);
                let (k_fg, _, _) = node_kind_accent(node.kind, pal);
                let bar_col = node_health_bar_color(node, pal);
                let border_col = if is_sel {
                    pal.primary
                } else if node.error_count > 0 || node.severity == Severity::Error {
                    pal.red_bd
                } else {
                    pal.border
                };
                let disp_label = localized_node_label(node, is_zh);
                let disp_sub = localized_node_subtitle(node, gran, is_zh);
                let host_drill_cn = (gran == TopologyGranularity::Host)
                    .then(|| self.matching_capture_node_for_host(node))
                    .flatten();
                let node_tip = node_tooltip_text(node, gran, host_drill_cn.is_some(), is_zh);
                let is_ip_label = disp_label
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '.' || c == ':');
                let svc_host_badge = (gran == TopologyGranularity::Service
                    && self.is_multi_node_session()
                    && !compact_card
                    && node.error_count == 0
                    && node.observed_on_nodes.len() == 1)
                    .then(|| {
                        let cn = &node.observed_on_nodes[0];
                        let (nfg, nbg, nbd) = node_badge_colors(node_color_index(cn), dark);
                        (short_host_suffix(cn), nfg, nbg, nbd)
                    });

                canvas_layer = canvas_layer.child(
                    h_flex()
                        .id(("topo-node", ni))
                        .absolute()
                        .left(px(sx))
                        .top(px(sy))
                        .w(px(card_w))
                        .h(px(card_h))
                        .overflow_hidden()
                        .items_stretch()
                        .rounded(tokens::RADIUS_MD)
                        .border_1()
                        .border_color(border_col)
                        .bg(if is_sel {
                            pal.surface_selected
                        } else {
                            pal.surface
                        })
                        .shadow_sm()
                        .opacity(if is_lit { 1.0 } else { 0.25 })
                        .cursor_grab()
                        .hover(|s| s.border_color(pal.primary))
                        .tooltip(move |window, cx| {
                            wf_help_tooltip(node_tip.clone(), pal, window, cx)
                        })
                        .on_hover(cx.listener(move |this, hovered: &bool, _window, cx| {
                            if *hovered {
                                this.topology_state.hovered_edge = None;
                                this.topology_state.hovered_node = Some(nid_hover.clone());
                            } else if this.topology_state.hovered_node.as_deref()
                                == Some(nid_hover.as_str())
                            {
                                this.topology_state.hovered_node = None;
                            }
                            cx.notify();
                        }))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, ev: &MouseDownEvent, _window, cx| {
                                cx.stop_propagation();
                                if ev.click_count >= 2
                                    && let Some(ref cn) = host_drill_cn
                                {
                                    this.drill_into_host_services(cn.clone(), cx);
                                    return;
                                }
                                this.topology_state.selected_edge = None;
                                this.topology_state.selected_node = Some(nid.clone());
                                let (odx, ody) = this
                                    .topology_state
                                    .node_offsets
                                    .get(&nid)
                                    .copied()
                                    .unwrap_or((0.0, 0.0));
                                this.topology_state.dragging_node = Some((
                                    nid.clone(),
                                    f32::from(ev.position.x),
                                    f32::from(ev.position.y),
                                    odx,
                                    ody,
                                ));
                                cx.notify();
                            }),
                        )
                        // Left 3px health status bar (green / gray / amber / red)
                        .child(
                            div()
                                .w(px(3.))
                                .h_full()
                                .flex_shrink_0()
                                .rounded_l(tokens::RADIUS_SM)
                                .bg(bar_col),
                        )
                        // Card body — prioritized so full IPv4 addresses stay readable across zooms
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .h_full()
                                .px(if compact_card {
                                    tokens::SPACE_1_5
                                } else {
                                    tokens::SPACE_2
                                })
                                .gap(if compact_card {
                                    tokens::SPACE_1
                                } else {
                                    tokens::SPACE_1_5
                                })
                                .items_center()
                                .when(show_icon, |row| {
                                    row.child(div().flex_shrink_0().child(wf_icon_colored(
                                        node_kind_icon(node.kind),
                                        if compact_card {
                                            tokens::ICON_XS
                                        } else {
                                            tokens::ICON_SM
                                        },
                                        if node.error_count > 0 { pal.red } else { k_fg },
                                    )))
                                })
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(1.))
                                        .child(
                                            h_flex()
                                                .gap(tokens::SPACE_1)
                                                .items_center()
                                                .min_w_0()
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .truncate()
                                                        .when(is_ip_label, |d| {
                                                            d.font_family(mono.clone())
                                                        })
                                                        .text_size(if compact_card {
                                                            tokens::FONT_MICRO
                                                        } else {
                                                            tokens::FONT_COMPACT
                                                        })
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(pal.fg)
                                                        .child(SharedString::from(disp_label)),
                                                )
                                                .when_some(
                                                    svc_host_badge,
                                                    |row, (tag, nfg, nbg, nbd)| {
                                                        row.child(pill_badge(tag, nfg, nbg, nbd))
                                                    },
                                                )
                                                .when(
                                                    node.error_count > 0 && show_err_chip,
                                                    |row| {
                                                        let err_lbl = if is_zh {
                                                            format!("{} 错", node.error_count)
                                                        } else {
                                                            format!("{} err", node.error_count)
                                                        };
                                                        row.child(
                                                            div()
                                                                .flex_shrink_0()
                                                                .px(tokens::SPACE_1)
                                                                .rounded(tokens::RADIUS_XS)
                                                                .bg(pal.red_bg)
                                                                .border_1()
                                                                .border_color(pal.red_bd)
                                                                .font_family(mono.clone())
                                                                .text_size(tokens::FONT_MICRO)
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(pal.red)
                                                                .child(SharedString::from(err_lbl)),
                                                        )
                                                    },
                                                )
                                                // Non-color-only state dual-encoding when compact zoom hides the text chip.
                                                .when(
                                                    node.error_count > 0
                                                        && !show_err_chip
                                                        && card_w >= 86.0,
                                                    |row| {
                                                        row.child(div().flex_shrink_0().child(
                                                            wf_icon_colored(
                                                                IconName::TriangleAlert,
                                                                px(10.),
                                                                pal.red,
                                                            ),
                                                        ))
                                                    },
                                                )
                                                .when(
                                                    node.error_count == 0
                                                        && node.warn_count > 0
                                                        && !show_err_chip
                                                        && card_w >= 112.0,
                                                    |row| {
                                                        row.child(div().flex_shrink_0().child(
                                                            wf_icon_colored(
                                                                IconName::TriangleAlert,
                                                                px(10.),
                                                                pal.amber,
                                                            ),
                                                        ))
                                                    },
                                                ),
                                        )
                                        .when(show_sub && !disp_sub.is_empty(), |col| {
                                            col.child(
                                                div()
                                                    .truncate()
                                                    .text_size(tokens::FONT_MICRO)
                                                    .text_color(pal.muted)
                                                    .child(SharedString::from(disp_sub)),
                                            )
                                        }),
                                ),
                        ),
                );
            }
        }

        // Empty state overlay inside canvas
        let is_graph_empty = graph.is_none_or(|g| g.nodes.is_empty());
        if is_graph_empty {
            canvas_layer = canvas_layer.child(
                v_flex()
                    .absolute()
                    .inset_0()
                    .items_center()
                    .justify_center()
                    .gap(tokens::SPACE_2)
                    .child(wf_icon_colored(IconName::Globe, tokens::ICON_LG, pal.faint))
                    .child(
                        div()
                            .text_size(tokens::FONT_BODY)
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.muted)
                            .child(self.t("topo.empty.title")),
                    )
                    .child(
                        div()
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.placeholder)
                            .child(self.t("topo.empty.hint")),
                    ),
            );
        }

        // Right-hand collapsible detail drawer (selected Edge or selected Node)
        let selected_edge = graph.and_then(|g| {
            self.topology_state
                .selected_edge
                .as_deref()
                .and_then(|eid| g.edges.iter().find(|e| e.id == eid))
        });
        let selected_node = graph.and_then(|g| {
            self.topology_state
                .selected_node
                .as_deref()
                .and_then(|nid| g.nodes.iter().find(|n| n.id == nid))
        });

        let detail_drawer: Option<gpui_kit::Div> = if let Some(edge) = selected_edge {
            Some(self.render_topology_edge_drawer(edge, graph, pal, mono.clone(), dark, cx))
        } else if let Some(node) = selected_node {
            Some(self.render_topology_node_drawer(
                node,
                graph,
                gran,
                pal,
                mono.clone(),
                dark,
                is_zh,
                cx,
            ))
        } else {
            None
        };

        // Clean minimal footer summary: `{n} 节点 · {m} 链路` (no noisy internal debug strings)
        let (footer_summary, collapsed_count) = if let Some(g) = graph {
            (
                format!(
                    "{} {} · {} {}",
                    g.nodes.len(),
                    self.t("topo.unit.nodes"),
                    g.edges.len(),
                    self.t("topo.unit.edges"),
                ),
                g.collapsed_node_count,
            )
        } else {
            (self.t("topo.empty.title").to_string(), 0)
        };

        let mermaid_text = graph.map(|g| g.to_mermaid()).unwrap_or_default();
        let zoom_pct = format!("{}%", (zoom * 100.0).round() as i32);
        let has_trace_scope = self.topology_trace_id.is_some();
        let max_btn_tip = if is_maximized {
            self.t("topo.btn.restore")
        } else {
            self.t("topo.btn.maximize")
        };

        let active_tab = self.topology_state.active_tab;
        let is_trace_tab = active_tab == TopologyModalTab::Trace;
        let scope_menu_open = self.topology_state.scope_menu_open && !is_trace_tab;
        let distinct_nodes = self.distinct_capture_nodes();
        let selected_node_count = self.topology_state.selected_capture_nodes.len();
        let scope_btn_label: SharedString = if selected_node_count > 0 {
            if selected_node_count == 1
                && let Some(only) = self.topology_state.selected_capture_nodes.iter().next()
            {
                let short = only.rsplit('@').next().unwrap_or(only.as_str());
                SharedString::from(format!("{short} ▾"))
            } else {
                SharedString::from(
                    self.t("topo.scope.nodes_count")
                        .replace("{n}", &selected_node_count.to_string())
                        + " ▾",
                )
            }
        } else {
            let lbl = match scope {
                TopologyScope::All => self.t("topo.scope.all"),
                TopologyScope::Filtered => self.t("topo.scope.filtered"),
                TopologyScope::Trace => self.t("topo.scope.trace"),
            };
            SharedString::from(format!("{lbl} ▾"))
        };

        let trace_parts = if is_trace_tab {
            Some(self.render_trace_tab_parts(pal, mono.clone(), dark, cx))
        } else {
            None
        };
        let trace_active_tid = trace_parts
            .as_ref()
            .and_then(|p| p.wf_header_controls.as_ref().map(|(tid, _, _)| tid.clone()));
        let trace_inferred_avail = trace_parts
            .as_ref()
            .and_then(|p| p.wf_header_controls.as_ref().map(|(_, n, _)| *n))
            .unwrap_or(0);
        let trace_inferred_root = trace_parts
            .as_ref()
            .and_then(|p| {
                p.wf_header_controls
                    .as_ref()
                    .map(|(_, _, inf_root)| *inf_root)
            })
            .unwrap_or(false);
        let trace_total_count = trace_parts
            .as_ref()
            .map(|p| p.trace_total_count)
            .unwrap_or(0);
        let is_multi_node = self.is_multi_node_session();
        let back_tip = self.t("trace.back_list");
        let inferred_tip = self.t("trace.inferred_tip");
        let inferred_toggle_lbl = self.t("trace.inferred_toggle");
        let show_inferred = self.trace_waterfall_show_inferred;
        let cal_clocks = self.trace_waterfall_calibrate_clocks;
        let cal_clocks_lbl = self.t("trace.clock_calibrate");
        let cal_clocks_tip = self.t("trace.clock_calibrate_tip");

        let mut overlay = modal_overlay("topology-modal-backdrop", dark)
            .pt(px(TOPO_TOP_SAFE_INSET))
            .pb(tokens::SPACE_4)
            .px(tokens::SPACE_4)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    cx.stop_propagation();
                    if this.topology_state.resizing_modal.is_none() {
                        this.topology_state.scope_menu_open = false;
                        this.trace_ctx_menu = None;
                        this.topology_open = false;
                        cx.notify();
                    }
                }),
            );

        let mut card =
            modal_card("topology-modal-card", ModalTier::Canvas, pal)
                .relative()
                .w(px(modal_w))
                .h(px(modal_h))
                .child(
                    modal_header_bar(pal)
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .min_w_0()
                                .when(is_trace_tab && trace_active_tid.is_some(), |row| {
                                    row.child(
                                        div()
                                            .id("topo-trace-back")
                                            .w(tokens::CLOSE_BTN_SIZE)
                                            .h(tokens::CLOSE_BTN_SIZE)
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .rounded(tokens::RADIUS_MD)
                                            .cursor_pointer()
                                            .text_color(pal.muted)
                                            .hover(move |s| {
                                                s.bg(pal.surface_hover).text_color(pal.fg)
                                            })
                                            .tooltip(move |window, cx| {
                                                wf_help_tooltip(back_tip, pal, window, cx)
                                            })
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _window, cx| {
                                                    cx.stop_propagation();
                                                    this.trace_ctx_menu = None;
                                                    this.trace_dag_selected_node = None;
                                                    this.trace_dag_selected_edge = None;
                                                    this.trace_waterfall_id = None;
                                                    cx.notify();
                                                }),
                                            )
                                            .child(wf_icon(IconName::MoveLeft, tokens::ICON_SM)),
                                    )
                                })
                                .child(wf_icon_colored(
                                    if is_trace_tab {
                                        IconName::Activity
                                    } else {
                                        IconName::Globe
                                    },
                                    tokens::ICON_SM,
                                    pal.primary,
                                ))
                                .child(modal_title(
                                    if is_trace_tab {
                                        if trace_active_tid.is_some() {
                                            self.t("trace.title")
                                        } else {
                                            self.t("trace.list_title")
                                        }
                                    } else {
                                        self.t("topo.title")
                                    },
                                    pal,
                                ))
                                .child(
                                    segmented_track(pal)
                                        .flex_shrink_0()
                                        .child(
                                            segmented_item(
                                                "topo-tab-graph",
                                                self.t("topo.tab.graph"),
                                                !is_trace_tab,
                                                pal,
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _, cx| {
                                                    this.trace_ctx_menu = None;
                                                    this.topology_state.active_tab =
                                                        TopologyModalTab::Topology;
                                                    this.topology_state.needs_fit = true;
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                        .child(
                                            segmented_item(
                                                "topo-tab-trace",
                                                self.t("topo.tab.trace"),
                                                is_trace_tab,
                                                pal,
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _, cx| {
                                                    this.topology_state.scope_menu_open = false;
                                                    this.topology_state.active_tab =
                                                        TopologyModalTab::Trace;
                                                    cx.notify();
                                                }),
                                            ),
                                        ),
                                )
                                .when(is_trace_tab && trace_active_tid.is_none(), |row| {
                                    row.child(pill_badge(
                                        trace_total_count.to_string(),
                                        pal.muted,
                                        pal.surface,
                                        pal.border,
                                    ))
                                }),
                        )
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .flex_shrink_0()
                                .when(!is_trace_tab, |hdr| {
                                    hdr.child(
                                        segmented_track(pal)
                                            .child(
                                                segmented_item(
                                                    "topo-gran-host",
                                                    self.t("topo.gran.host"),
                                                    gran == TopologyGranularity::Host,
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.topology_state.granularity =
                                                        TopologyGranularity::Host;
                                                    this.topology_state
                                                        .selected_capture_nodes
                                                        .clear();
                                                    this.topology_state.selected_node = None;
                                                    this.topology_state.selected_edge = None;
                                                    this.topology_state.reset_viewport();
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                segmented_item(
                                                    "topo-gran-svc",
                                                    self.t("topo.gran.service"),
                                                    gran == TopologyGranularity::Service,
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.topology_state.granularity =
                                                        TopologyGranularity::Service;
                                                    this.topology_state.selected_node = None;
                                                    this.topology_state.selected_edge = None;
                                                    this.topology_state.reset_viewport();
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                segmented_item(
                                                    "topo-gran-hybrid",
                                                    self.t("topo.gran.hybrid"),
                                                    gran == TopologyGranularity::Hybrid,
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.topology_state.granularity =
                                                        TopologyGranularity::Hybrid;
                                                    this.topology_state.selected_node = None;
                                                    this.topology_state.selected_edge = None;
                                                    this.topology_state.reset_viewport();
                                                    cx.notify();
                                                })),
                                            ),
                                    )
                                    .child(
                                        segmented_track(pal)
                                            .child(
                                                segmented_item(
                                                    "topo-metric-health",
                                                    self.t("topo.metric.health"),
                                                    metric_mode == TopologyMetricMode::Health,
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.topology_state.metric_mode =
                                                        TopologyMetricMode::Health;
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                segmented_item(
                                                    "topo-metric-latency",
                                                    self.t("topo.metric.latency"),
                                                    metric_mode == TopologyMetricMode::Latency,
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.topology_state.metric_mode =
                                                        TopologyMetricMode::Latency;
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                segmented_item(
                                                    "topo-metric-traffic",
                                                    self.t("topo.metric.traffic"),
                                                    metric_mode == TopologyMetricMode::Traffic,
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.topology_state.metric_mode =
                                                        TopologyMetricMode::Traffic;
                                                    cx.notify();
                                                })),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .id("topo-only-anom")
                                            .h(tokens::CONTROL_H_XS)
                                            .px(tokens::SPACE_2)
                                            .gap(tokens::SPACE_1)
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .items_center()
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(if only_anom {
                                                pal.red_bd
                                            } else {
                                                pal.border
                                            })
                                            .bg(if only_anom { pal.red_bg } else { pal.surface })
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.topology_state.only_anomalies =
                                                    !this.topology_state.only_anomalies;
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(if only_anom {
                                                        pal.red
                                                    } else {
                                                        pal.muted
                                                    })
                                                    .child(self.t("topo.only_anomalies")),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .id("topo-inc-dns")
                                            .h(tokens::CONTROL_H_XS)
                                            .px(tokens::SPACE_2)
                                            .gap(tokens::SPACE_1)
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .items_center()
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(if include_dns {
                                                pal.primary_bd
                                            } else {
                                                pal.border
                                            })
                                            .bg(if include_dns {
                                                pal.primary_bg
                                            } else {
                                                pal.surface
                                            })
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.topology_state.include_dns =
                                                    !this.topology_state.include_dns;
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(if include_dns {
                                                        pal.primary
                                                    } else {
                                                        pal.muted
                                                    })
                                                    .child(self.t("topo.include_dns")),
                                            ),
                                    )
                                })
                                .when(is_trace_tab && trace_active_tid.is_none(), |hdr| {
                                    hdr.child(
                                        segmented_track(pal)
                                            .flex_shrink_0()
                                            .child(
                                                segmented_item(
                                                    "topo-trace-list-grouped",
                                                    self.t("trace.view.grouped"),
                                                    self.trace_list_grouped,
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.trace_list_grouped = true;
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                segmented_item(
                                                    "topo-trace-list-instances",
                                                    self.t("trace.view.instances"),
                                                    !self.trace_list_grouped,
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.trace_list_grouped = false;
                                                    cx.notify();
                                                })),
                                            ),
                                    )
                                })
                                .when(is_trace_tab && trace_active_tid.is_some(), |hdr| {
                                    let label_text = if trace_inferred_avail > 0 {
                                        format!("{inferred_toggle_lbl} ({trace_inferred_avail})")
                                    } else {
                                        inferred_toggle_lbl.to_string()
                                    };
                                    hdr.when(is_multi_node, |b| {
                                        b.child(
                                            h_flex()
                                                .id("topo-trace-clock-cal")
                                                .flex_shrink_0()
                                                .h(tokens::CONTROL_H_SM)
                                                .px(tokens::SPACE_2)
                                                .gap(tokens::SPACE_1_5)
                                                .items_center()
                                                .rounded(tokens::RADIUS_MD)
                                                .cursor_pointer()
                                                .hover(move |s| s.bg(pal.surface_hover))
                                                .tooltip(move |window, cx| {
                                                    wf_help_tooltip(cal_clocks_tip, pal, window, cx)
                                                })
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _window, cx| {
                                                        cx.stop_propagation();
                                                        this.trace_waterfall_calibrate_clocks =
                                                            !this.trace_waterfall_calibrate_clocks;
                                                        cx.notify();
                                                    }),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(tokens::FONT_CAPTION)
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(if cal_clocks {
                                                            pal.fg
                                                        } else {
                                                            pal.muted
                                                        })
                                                        .child(cal_clocks_lbl),
                                                )
                                                .child(mac_switch(
                                                    "topo-trace-clock-cal-sw",
                                                    cal_clocks,
                                                    pal,
                                                )),
                                        )
                                    })
                                    .when(
                                        !trace_inferred_root,
                                        |b| {
                                            b.child(
                                                h_flex()
                                                    .id("topo-trace-inferred")
                                                    .flex_shrink_0()
                                                    .h(tokens::CONTROL_H_SM)
                                                    .px(tokens::SPACE_2)
                                                    .gap(tokens::SPACE_1_5)
                                                    .items_center()
                                                    .rounded(tokens::RADIUS_MD)
                                                    .cursor_pointer()
                                                    .hover(move |s| s.bg(pal.surface_hover))
                                                    .tooltip(move |window, cx| {
                                                        wf_help_tooltip(
                                                            inferred_tip,
                                                            pal,
                                                            window,
                                                            cx,
                                                        )
                                                    })
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _window, cx| {
                                                            cx.stop_propagation();
                                                            this.trace_waterfall_show_inferred =
                                                                !this.trace_waterfall_show_inferred;
                                                            cx.notify();
                                                        }),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_CAPTION)
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(if show_inferred {
                                                                pal.fg
                                                            } else {
                                                                pal.muted
                                                            })
                                                            .child(SharedString::from(label_text)),
                                                    )
                                                    .child(mac_switch(
                                                        "topo-trace-inferred-sw",
                                                        show_inferred,
                                                        pal,
                                                    )),
                                            )
                                        },
                                    )
                                })
                                .child(
                                    div()
                                        .id("topo-modal-maximize")
                                        .w(tokens::CLOSE_BTN_SIZE)
                                        .h(tokens::CLOSE_BTN_SIZE)
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .rounded(tokens::RADIUS_MD)
                                        .cursor_pointer()
                                        .text_color(if is_maximized {
                                            pal.primary
                                        } else {
                                            pal.muted
                                        })
                                        .hover(|s| s.bg(pal.surface_hover).text_color(pal.fg))
                                        .tooltip(move |window, cx| {
                                            wf_help_tooltip(max_btn_tip, pal, window, cx)
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _window, cx| {
                                                cx.stop_propagation();
                                                this.topology_state.maximized =
                                                    !this.topology_state.maximized;
                                                this.topology_state.needs_fit = true;
                                                cx.notify();
                                            }),
                                        )
                                        .child(wf_icon(
                                            if is_maximized {
                                                IconName::PictureInPicture2
                                            } else {
                                                IconName::MoveDiagonal2
                                            },
                                            tokens::ICON_SM,
                                        )),
                                )
                                .child(modal_close_btn("topo-modal-close", pal).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _window, cx| {
                                        cx.stop_propagation();
                                        this.topology_state.scope_menu_open = false;
                                        this.trace_ctx_menu = None;
                                        this.topology_open = false;
                                        cx.notify();
                                    }),
                                )),
                        ),
                );

        if let Some(TraceTabParts {
            wf_summary_bar,
            dag_strip,
            col_header,
            body: trace_body,
            footer_summary: trace_footer_summary,
            ..
        }) = trace_parts
        {
            let tid_for_overlay = trace_active_tid.clone();
            card = card
                .when_some(wf_summary_bar, |c, bar| c.child(bar))
                .when_some(dag_strip, |c, strip| c.child(strip))
                .when_some(col_header, |c, hdr| c.child(hdr))
                .child(trace_body)
                .child(
                    modal_footer_bar(pal)
                        .child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_CAPTION)
                                .text_color(pal.muted)
                                .truncate()
                                .child(trace_footer_summary),
                        )
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .flex_shrink_0()
                                .when_some(tid_for_overlay, |row, tid| {
                                    row.child(
                                        action_btn_secondary(
                                            "topo-trace-overlay-graph",
                                            self.t("topo.trace.overlay_graph"),
                                            false,
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _window, cx| {
                                                this.topology_state.overlay_trace_id =
                                                    Some(tid.clone());
                                                this.topology_state.scope = TopologyScope::All;
                                                this.topology_state.granularity =
                                                    TopologyGranularity::Service;
                                                this.topology_state.selected_capture_nodes.clear();
                                                this.topology_state.selected_node = None;
                                                this.topology_state.selected_edge = None;
                                                this.topology_state.active_tab =
                                                    TopologyModalTab::Topology;
                                                this.topology_state.needs_fit = true;
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                })
                                .child(
                                    action_btn_secondary(
                                        "topo-trace-close-btn",
                                        self.t("common.close"),
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _window, cx| {
                                            this.trace_ctx_menu = None;
                                            this.topology_open = false;
                                            cx.notify();
                                        },
                                    )),
                                ),
                        ),
                );
        } else {
            // Optional contextual L1->L2->L3 drill-down breadcrumb bar (zero height at top level).
            let breadcrumb_bar: Option<gpui_kit::Div> = if gran == TopologyGranularity::Service
                && !self.topology_state.selected_capture_nodes.is_empty()
            {
                let host_names: String = self
                    .topology_state
                    .selected_capture_nodes
                    .iter()
                    .map(|n| clean_host_display(n))
                    .collect::<Vec<_>>()
                    .join(", ");
                Some(
                    h_flex()
                        .px_4()
                        .py(tokens::SPACE_1)
                        .gap(tokens::SPACE_2)
                        .flex_shrink_0()
                        .items_center()
                        .justify_between()
                        .border_b_1()
                        .border_color(pal.border)
                        .bg(pal.workspace)
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_1_5)
                                .items_center()
                                .min_w_0()
                                .child(
                                    div()
                                        .id("topo-bc-back-hosts")
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(pal.primary)
                                        .hover(|s| s.text_color(pal.fg))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.topology_state.selected_capture_nodes.clear();
                                            this.topology_state.granularity =
                                                TopologyGranularity::Host;
                                            this.topology_state.selected_node = None;
                                            this.topology_state.selected_edge = None;
                                            this.topology_state.reset_viewport();
                                            cx.notify();
                                        }))
                                        .child(self.t("topo.bc.hosts")),
                                )
                                .child(
                                    div()
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.placeholder)
                                        .child("›"),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(host_names)),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .flex_shrink_0()
                                .child(
                                    div()
                                        .id("topo-bc-all-svcs")
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.primary)
                                        .hover(|s| s.text_color(pal.fg))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.topology_state.selected_capture_nodes.clear();
                                            this.topology_state.reset_viewport();
                                            cx.notify();
                                        }))
                                        .child(self.t("topo.bc.all_services")),
                                ),
                        ),
                )
            } else if let Some(otid) = active_overlay_tid {
                let otid_back = otid.to_string();
                let label = self.trace_display_name(otid);
                Some(
                    h_flex()
                        .px_4()
                        .py(tokens::SPACE_1)
                        .gap(tokens::SPACE_2)
                        .flex_shrink_0()
                        .items_center()
                        .justify_between()
                        .border_b_1()
                        .border_color(pal.border)
                        .bg(pal.primary_bg)
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_1_5)
                                .items_center()
                                .min_w_0()
                                .child(wf_icon_colored(
                                    IconName::Activity,
                                    tokens::ICON_XS,
                                    pal.primary,
                                ))
                                .child(
                                    div()
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.primary)
                                        .child(self.t("topo.trace.overlay_badge")),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(label)),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .flex_shrink_0()
                                .child(
                                    div()
                                        .id("topo-bc-open-trace")
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(pal.primary)
                                        .hover(|s| s.text_color(pal.fg))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.trace_waterfall_id = Some(otid_back.clone());
                                            this.topology_state.active_tab =
                                                TopologyModalTab::Trace;
                                            cx.notify();
                                        }))
                                        .child(self.t("topo.bc.back_trace")),
                                )
                                .child(
                                    div()
                                        .id("topo-bc-clear-overlay")
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.muted)
                                        .hover(|s| s.text_color(pal.fg))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.topology_state.overlay_trace_id = None;
                                            cx.notify();
                                        }))
                                        .child(self.t("topo.scope.clear_nodes")),
                                ),
                        ),
                )
            } else if scope == TopologyScope::Trace
                && let Some(ref tid) = self.topology_trace_id
            {
                let tid_back = tid.clone();
                let label = self.trace_display_name(tid);
                Some(
                    h_flex()
                        .px_4()
                        .py(tokens::SPACE_1)
                        .gap(tokens::SPACE_2)
                        .flex_shrink_0()
                        .items_center()
                        .justify_between()
                        .border_b_1()
                        .border_color(pal.border)
                        .bg(pal.workspace)
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_1_5)
                                .items_center()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.violet)
                                        .child(self.t("topo.scope.trace")),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(label)),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .flex_shrink_0()
                                .child(
                                    div()
                                        .id("topo-bc-trace-wf")
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(pal.primary)
                                        .hover(|s| s.text_color(pal.fg))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.trace_waterfall_id = Some(tid_back.clone());
                                            this.topology_state.active_tab =
                                                TopologyModalTab::Trace;
                                            cx.notify();
                                        }))
                                        .child(self.t("topo.bc.back_trace")),
                                )
                                .child(
                                    div()
                                        .id("topo-bc-trace-all")
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.muted)
                                        .hover(|s| s.text_color(pal.fg))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.topology_state.scope = TopologyScope::All;
                                            this.topology_state.reset_viewport();
                                            cx.notify();
                                        }))
                                        .child(self.t("topo.scope.all")),
                                ),
                        ),
                )
            } else {
                None
            };

            card = card
                .when_some(breadcrumb_bar, |c, bar| c.child(bar))
                .child(
                    h_flex()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .items_stretch()
                        .overflow_hidden()
                        .child(canvas_layer)
                        .when_some(detail_drawer, |row, drawer| row.child(drawer)),
                )
                .child(
                    modal_footer_bar(pal)
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .min_w_0()
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.muted)
                                        .truncate()
                                        .child(SharedString::from(footer_summary)),
                                )
                                .when(collapsed_count > 0, |row| {
                                    let expand_lbl = self
                                        .t("topo.btn.expand_folded")
                                        .replace("{n}", &collapsed_count.to_string());
                                    let hidden_tip = graph.and_then(|g| {
                                        if g.collapsed_members.is_empty() {
                                            return None;
                                        }
                                        let preview: Vec<String> = g
                                            .collapsed_members
                                            .iter()
                                            .take(10)
                                            .map(|m| {
                                                format!(
                                                    "• {} ({} req · {})",
                                                    m.label,
                                                    m.requests,
                                                    format_bytes(m.total_bytes)
                                                )
                                            })
                                            .collect();
                                        Some(preview.join("\n"))
                                    });
                                    row.child(
                                        h_flex()
                                            .id("topo-expand-folded")
                                            .h(px(22.))
                                            .px(tokens::SPACE_2)
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .items_center()
                                            .rounded(tokens::RADIUS_SM)
                                            .border_1()
                                            .border_color(pal.border)
                                            .bg(pal.surface)
                                            .cursor_pointer()
                                            .text_size(tokens::FONT_MICRO)
                                            .text_color(pal.primary)
                                            .hover(|s| {
                                                s.bg(pal.primary_bg).border_color(pal.primary_bd)
                                            })
                                            .when_some(hidden_tip, |el, tip| {
                                                el.tooltip(move |window, cx| {
                                                    wf_help_tooltip(tip.clone(), pal, window, cx)
                                                })
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.topology_state.max_nodes =
                                                    if this.topology_state.max_nodes < 48 {
                                                        48
                                                    } else {
                                                        200
                                                    };
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }))
                                            .child(SharedString::from(expand_lbl)),
                                    )
                                }),
                        )
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .flex_shrink_0()
                                // Multi-select scope & capture-node dropdown (`拉选框`)
                                .child(
                                    action_btn_secondary(
                                        "topo-scope-dropdown-btn",
                                        scope_btn_label,
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.topology_state.scope_menu_open =
                                                !this.topology_state.scope_menu_open;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    h_flex()
                                        .gap(tokens::SPACE_0_5)
                                        .items_center()
                                        .child(
                                            action_btn_ghost("topo-zoom-out", "−", pal).on_click(
                                                cx.listener(|this, _, _, cx| {
                                                    this.topology_state.zoom =
                                                        (this.topology_state.zoom - 0.15)
                                                            .clamp(ZOOM_MIN, ZOOM_MAX);
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                        .child(
                                            div()
                                                .w(px(40.))
                                                .text_center()
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_MICRO)
                                                .text_color(pal.muted)
                                                .child(SharedString::from(zoom_pct)),
                                        )
                                        .child(
                                            action_btn_ghost("topo-zoom-in", "+", pal).on_click(
                                                cx.listener(|this, _, _, cx| {
                                                    this.topology_state.zoom =
                                                        (this.topology_state.zoom + 0.15)
                                                            .clamp(ZOOM_MIN, ZOOM_MAX);
                                                    cx.notify();
                                                }),
                                            ),
                                        ),
                                )
                                // Adaptive bordered Reset button hugging its text cleanly
                                .child(
                                    action_btn_secondary(
                                        "topo-reset-view",
                                        self.t("topo.btn.reset"),
                                        false,
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.topology_state.max_nodes = 24;
                                            this.topology_state.reset_viewport();
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    action_btn_secondary(
                                        "topo-copy-mermaid",
                                        self.t("topo.btn.copy_mermaid"),
                                        mermaid_text.is_empty(),
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _window, cx| {
                                            if !mermaid_text.is_empty() {
                                                copy_text_to_clipboard(&mermaid_text, cx);
                                                this.update_status = crate::i18n::tr(
                                                    "已复制拓扑 Mermaid 源码到剪贴板",
                                                )
                                                .to_string();
                                                cx.notify();
                                            }
                                        },
                                    )),
                                ),
                        ),
                );
        }

        // 8-direction invisible resize handles (corner grip icon removed per UX request)
        card = card
            .child(
                div()
                    .id("topo-resize-e")
                    .absolute()
                    .top(px(14.))
                    .bottom(px(14.))
                    .right_0()
                    .w(px(6.))
                    .cursor_ew_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::E, ev, window, cx);
                        }),
                    ),
            )
            .child(
                div()
                    .id("topo-resize-w")
                    .absolute()
                    .top(px(14.))
                    .bottom(px(14.))
                    .left_0()
                    .w(px(6.))
                    .cursor_ew_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::W, ev, window, cx);
                        }),
                    ),
            )
            .child(
                div()
                    .id("topo-resize-n")
                    .absolute()
                    .left(px(14.))
                    .right(px(14.))
                    .top_0()
                    .h(px(6.))
                    .cursor_ns_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::N, ev, window, cx);
                        }),
                    ),
            )
            .child(
                div()
                    .id("topo-resize-s")
                    .absolute()
                    .left(px(14.))
                    .right(px(14.))
                    .bottom_0()
                    .h(px(6.))
                    .cursor_ns_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::S, ev, window, cx);
                        }),
                    ),
            )
            .child(
                div()
                    .id("topo-resize-nw")
                    .absolute()
                    .left_0()
                    .top_0()
                    .w(px(14.))
                    .h(px(14.))
                    .cursor_nwse_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::Nw, ev, window, cx);
                        }),
                    ),
            )
            .child(
                div()
                    .id("topo-resize-ne")
                    .absolute()
                    .right_0()
                    .top_0()
                    .w(px(14.))
                    .h(px(14.))
                    .cursor_nesw_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::Ne, ev, window, cx);
                        }),
                    ),
            )
            .child(
                div()
                    .id("topo-resize-sw")
                    .absolute()
                    .left_0()
                    .bottom_0()
                    .w(px(14.))
                    .h(px(14.))
                    .cursor_nesw_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::Sw, ev, window, cx);
                        }),
                    ),
            )
            .child(
                div()
                    .id("topo-resize-se")
                    .absolute()
                    .right_0()
                    .bottom_0()
                    .w(px(16.))
                    .h(px(16.))
                    .cursor_nwse_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::Se, ev, window, cx);
                        }),
                    ),
            );

        if scope_menu_open {
            let mut menu_items = v_flex()
                .w_full()
                .gap(px(2.))
                .child(
                    h_flex()
                        .id("topo-scope-opt-all")
                        .h(px(26.))
                        .px(tokens::SPACE_2)
                        .gap(tokens::SPACE_2)
                        .items_center()
                        .rounded(tokens::RADIUS_MD)
                        .cursor_pointer()
                        .text_size(tokens::FONT_CAPTION)
                        .text_color(if scope == TopologyScope::All {
                            pal.primary
                        } else {
                            pal.fg
                        })
                        .hover(|s| s.bg(pal.surface_hover))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.topology_state.scope = TopologyScope::All;
                            this.topology_state.scope_menu_open = false;
                            this.topology_state.reset_viewport();
                            cx.notify();
                        }))
                        .child(div().w(px(12.)).when(scope == TopologyScope::All, |el| {
                            el.child(wf_icon_colored(
                                IconName::Check,
                                tokens::ICON_XS,
                                pal.primary,
                            ))
                        }))
                        .child(self.t("topo.scope.all")),
                )
                .child(
                    h_flex()
                        .id("topo-scope-opt-filtered")
                        .h(px(26.))
                        .px(tokens::SPACE_2)
                        .gap(tokens::SPACE_2)
                        .items_center()
                        .rounded(tokens::RADIUS_MD)
                        .cursor_pointer()
                        .text_size(tokens::FONT_CAPTION)
                        .text_color(if scope == TopologyScope::Filtered {
                            pal.primary
                        } else {
                            pal.fg
                        })
                        .hover(|s| s.bg(pal.surface_hover))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.topology_state.scope = TopologyScope::Filtered;
                            this.topology_state.scope_menu_open = false;
                            this.topology_state.reset_viewport();
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w(px(12.))
                                .when(scope == TopologyScope::Filtered, |el| {
                                    el.child(wf_icon_colored(
                                        IconName::Check,
                                        tokens::ICON_XS,
                                        pal.primary,
                                    ))
                                }),
                        )
                        .child(self.t("topo.scope.filtered")),
                );

            if has_trace_scope {
                menu_items = menu_items.child(
                    h_flex()
                        .id("topo-scope-opt-trace")
                        .h(px(26.))
                        .px(tokens::SPACE_2)
                        .gap(tokens::SPACE_2)
                        .items_center()
                        .rounded(tokens::RADIUS_MD)
                        .cursor_pointer()
                        .text_size(tokens::FONT_CAPTION)
                        .text_color(if scope == TopologyScope::Trace {
                            pal.primary
                        } else {
                            pal.fg
                        })
                        .hover(|s| s.bg(pal.surface_hover))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.topology_state.scope = TopologyScope::Trace;
                            this.topology_state.scope_menu_open = false;
                            this.topology_state.reset_viewport();
                            cx.notify();
                        }))
                        .child(div().w(px(12.)).when(scope == TopologyScope::Trace, |el| {
                            el.child(wf_icon_colored(
                                IconName::Check,
                                tokens::ICON_XS,
                                pal.primary,
                            ))
                        }))
                        .child(self.t("topo.scope.trace")),
                );
            }

            if !distinct_nodes.is_empty() {
                menu_items = menu_items
                    .child(div().h(px(1.)).my(px(4.)).bg(pal.border))
                    .child(
                        h_flex()
                            .px(tokens::SPACE_2)
                            .pb(px(2.))
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .text_size(tokens::FONT_MICRO)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.muted)
                                    .child(self.t("topo.scope.nodes_header")),
                            )
                            .when(selected_node_count > 0, |row| {
                                row.child(
                                    div()
                                        .id("topo-scope-clear-nodes")
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.primary)
                                        .hover(|s| s.text_color(pal.fg))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.topology_state.selected_capture_nodes.clear();
                                            this.topology_state.reset_viewport();
                                            cx.notify();
                                        }))
                                        .child(self.t("topo.scope.clear_nodes")),
                                )
                            }),
                    );
                for (ni, (node_name, flow_cnt)) in distinct_nodes.iter().enumerate() {
                    let is_chk = self
                        .topology_state
                        .selected_capture_nodes
                        .contains(node_name);
                    let (nfg, _, _) = node_badge_colors(node_color_index(node_name), dark);
                    let toggle_name = node_name.clone();
                    menu_items = menu_items.child(
                        h_flex()
                            .id(("topo-scope-node-item", ni))
                            .h(px(26.))
                            .px(tokens::SPACE_2)
                            .gap(tokens::SPACE_1_5)
                            .items_center()
                            .rounded(tokens::RADIUS_MD)
                            .cursor_pointer()
                            .hover(|s| s.bg(pal.surface_hover))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if !this
                                    .topology_state
                                    .selected_capture_nodes
                                    .remove(&toggle_name)
                                {
                                    this.topology_state
                                        .selected_capture_nodes
                                        .insert(toggle_name.clone());
                                }
                                this.topology_state.reset_viewport();
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .w(px(14.))
                                    .h(px(14.))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .rounded(tokens::RADIUS_XS)
                                    .border_1()
                                    .border_color(if is_chk {
                                        pal.primary
                                    } else {
                                        pal.border_strong
                                    })
                                    .bg(if is_chk { pal.primary } else { pal.surface })
                                    .when(is_chk, |el| {
                                        el.child(wf_icon_colored(
                                            IconName::Check,
                                            px(9.),
                                            pal.primary_fg,
                                        ))
                                    }),
                            )
                            .child(status_dot(nfg))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_MICRO)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(
                                        clean_host_display(node_name).to_string(),
                                    )),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_MICRO)
                                    .text_color(pal.muted)
                                    .child(SharedString::from(flow_cnt.to_string())),
                            ),
                    );
                }
            }

            let popover_menu = div()
                .id("topo-scope-popover-backdrop")
                .absolute()
                .inset_0()
                .occlude()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        this.topology_state.scope_menu_open = false;
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .id("topo-scope-popover-card")
                        .occlude()
                        .absolute()
                        .right(px(220.))
                        .bottom(px(58.))
                        .w(px(256.))
                        .max_h(px(300.))
                        .overflow_y_scroll()
                        .p(tokens::MENU_PADDING)
                        .rounded(tokens::RADIUS_POPOVER)
                        .border_1()
                        .border_color(pal.border_strong)
                        .bg(pal.surface)
                        .shadow_lg()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .child(menu_items),
                );
            card = card.child(popover_menu);
        }

        overlay = overlay.child(card);

        // Deferred occluding resize drag shield on top of `modal_card` so `modal_card.occlude()`
        // NEVER swallows mouse-move events while dragging any edge or corner.
        if let Some(drag) = active_resize {
            let shield = div()
                .id("topo-resize-shield")
                .occlude()
                .absolute()
                .inset_0()
                .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, window, cx| {
                    let Some(active) = this.topology_state.resizing_modal else {
                        return;
                    };
                    if ev.pressed_button != Some(MouseButton::Left) {
                        this.topology_state.resizing_modal = None;
                        cx.notify();
                        return;
                    }
                    let vp = window.viewport_size();
                    let max_w = (f32::from(vp.width) - 32.0).max(TOPO_MODAL_MIN_W);
                    let max_h =
                        (f32::from(vp.height) - TOPO_TOP_SAFE_INSET - 16.0).max(TOPO_MODAL_MIN_H);
                    let dx = f32::from(ev.position.x) - active.start_mx;
                    let dy = f32::from(ev.position.y) - active.start_my;
                    // Modal card is centered inside the overlay, so 2x delta keeps the dragged edge under cursor.
                    let new_w = match active.edge {
                        TopoResizeEdge::E | TopoResizeEdge::Se | TopoResizeEdge::Ne => {
                            (active.start_w + dx * 2.0).clamp(TOPO_MODAL_MIN_W, max_w)
                        }
                        TopoResizeEdge::W | TopoResizeEdge::Sw | TopoResizeEdge::Nw => {
                            (active.start_w - dx * 2.0).clamp(TOPO_MODAL_MIN_W, max_w)
                        }
                        TopoResizeEdge::N | TopoResizeEdge::S => active.start_w,
                    };
                    let new_h = match active.edge {
                        TopoResizeEdge::S | TopoResizeEdge::Se | TopoResizeEdge::Sw => {
                            (active.start_h + dy * 2.0).clamp(TOPO_MODAL_MIN_H, max_h)
                        }
                        TopoResizeEdge::N | TopoResizeEdge::Ne | TopoResizeEdge::Nw => {
                            (active.start_h - dy * 2.0).clamp(TOPO_MODAL_MIN_H, max_h)
                        }
                        TopoResizeEdge::E | TopoResizeEdge::W => active.start_h,
                    };
                    this.topology_state.modal_w = new_w;
                    this.topology_state.modal_h = new_h;
                    cx.notify();
                }))
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _, _window, cx| {
                        if this.topology_state.resizing_modal.take().is_some() {
                            cx.notify();
                        }
                    }),
                );
            let shield = match drag.edge {
                TopoResizeEdge::E | TopoResizeEdge::W => shield.cursor_ew_resize(),
                TopoResizeEdge::N | TopoResizeEdge::S => shield.cursor_ns_resize(),
                TopoResizeEdge::Se | TopoResizeEdge::Nw => shield.cursor_nwse_resize(),
                TopoResizeEdge::Ne | TopoResizeEdge::Sw => shield.cursor_nesw_resize(),
            };
            overlay = overlay.child(deferred(shield).with_priority(60));
        }

        overlay
    }

    fn render_anomaly_reasons_card(
        &self,
        reasons: &[TopologyAnomalyItem],
        pal: UiPalette,
        mono: SharedString,
        cx: &mut Context<Self>,
    ) -> gpui_kit::Div {
        let has_err = reasons.iter().any(|r| r.severity == Severity::Error);
        let (bd, bg, hdr_fg) = if has_err {
            (pal.red_bd, pal.red_bg, pal.red)
        } else {
            (pal.amber_bd, pal.amber_bg, pal.amber)
        };
        let mut card = v_flex()
            .p(tokens::SPACE_2)
            .gap(tokens::SPACE_1_5)
            .rounded(tokens::RADIUS_MD)
            .border_1()
            .border_color(bd)
            .bg(bg)
            .child(
                h_flex()
                    .gap(tokens::SPACE_1_5)
                    .items_center()
                    .child(wf_icon_colored(
                        IconName::TriangleAlert,
                        tokens::ICON_XS,
                        hdr_fg,
                    ))
                    .child(
                        div()
                            .text_size(tokens::FONT_CAPTION)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(hdr_fg)
                            .child(self.t("topo.drawer.error_reasons")),
                    ),
            );

        for (ri, item) in reasons.iter().take(6).enumerate() {
            let col = if item.severity == Severity::Error {
                pal.red
            } else {
                pal.amber
            };
            let sample_fid = item.sample_flow_id;
            card = card.child(
                h_flex()
                    .id(("topo-err-reason", ri))
                    .w_full()
                    .px(tokens::SPACE_1_5)
                    .py(tokens::SPACE_1)
                    .gap(tokens::SPACE_1_5)
                    .items_center()
                    .justify_between()
                    .rounded(tokens::RADIUS_SM)
                    .bg(pal.surface)
                    .when(sample_fid.is_some(), |el| {
                        el.cursor_pointer()
                            .hover(|s| s.bg(pal.surface_hover))
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                if let Some(fid) = sample_fid {
                                    this.topology_open = false;
                                    this.select_flow(fid, cx);
                                    cx.notify();
                                }
                            }))
                    })
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(tokens::SPACE_1_5)
                            .items_center()
                            .child(status_dot(col))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .whitespace_normal()
                                    .text_size(tokens::FONT_MICRO)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(item.reason.clone())),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_MICRO)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(col)
                            .child(SharedString::from(format!("×{}", item.count))),
                    ),
            );
        }
        card
    }

    fn render_topology_edge_drawer(
        &self,
        edge: &TopologyEdge,
        graph: Option<&TopologyGraph>,
        pal: UiPalette,
        mono: SharedString,
        dark: bool,
        cx: &mut Context<Self>,
    ) -> gpui_kit::Div {
        let edge_for_filter = edge.clone();
        let edge_for_ai = edge.clone();
        let src_disp = resolve_node_label(graph, &edge.source).to_string();
        let dst_disp = resolve_node_label(graph, &edge.target).to_string();
        let related_traces = self.related_traces_for_flows(&edge.flow_ids, 4);
        let (sev_fg, sev_bg, sev_bd) = match edge.severity {
            Severity::Error => (pal.red, pal.red_bg, pal.red_bd),
            Severity::Warn => (pal.amber, pal.amber_bg, pal.amber_bd),
            Severity::Ok => (pal.green, pal.green_bg, pal.green_bd),
        };

        let kpi_box = |label: &'static str, val: String, val_col: Hsla| {
            v_flex()
                .flex_1()
                .min_w_0()
                .p(tokens::SPACE_2)
                .gap(tokens::SPACE_0_5)
                .rounded(tokens::RADIUS_MD)
                .bg(pal.surface)
                .child(
                    div()
                        .text_size(tokens::FONT_MICRO)
                        .text_color(pal.muted)
                        .child(label),
                )
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::FONT_COMPACT)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(val_col)
                        .truncate()
                        .child(SharedString::from(val)),
                )
        };

        let mut drawer_body = v_flex()
            .id("topo-drawer-edge-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(tokens::SPACE_3)
            .gap(tokens::SPACE_3)
            .child(
                v_flex()
                    .gap(tokens::SPACE_1)
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.fg)
                            .child(SharedString::from(format!("{src_disp} → {dst_disp}"))),
                    )
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_1)
                            .flex_wrap()
                            .child(pill_badge(
                                edge.primary_protocol.clone(),
                                pal.blue,
                                pal.blue_bg,
                                pal.blue_bd,
                            ))
                            .when(edge.error_count > 0, |row| {
                                row.child(pill_badge(
                                    format!("{:.1}% err", edge.error_rate_pct),
                                    sev_fg,
                                    sev_bg,
                                    sev_bd,
                                ))
                            })
                            .children(edge.observed_on_nodes.iter().map(|n| {
                                let (nfg, nbg, nbd) = node_badge_colors(node_color_index(n), dark);
                                pill_badge(clean_host_display(n).to_string(), nfg, nbg, nbd)
                            })),
                    ),
            );

        if !edge.error_reasons.is_empty() {
            drawer_body = drawer_body.child(self.render_anomaly_reasons_card(
                &edge.error_reasons,
                pal,
                mono.clone(),
                cx,
            ));
        }

        drawer_body = drawer_body.child(
            v_flex()
                .gap(tokens::SPACE_1_5)
                .child(
                    h_flex()
                        .gap(tokens::SPACE_1_5)
                        .child(kpi_box(
                            self.t("topo.drawer.requests"),
                            format!("{} req / {} flows", edge.request_count, edge.flow_count),
                            pal.fg,
                        ))
                        .child(kpi_box(
                            self.t("topo.drawer.latency"),
                            format!(
                                "P50 {} · P95 {}",
                                format_ms_opt(edge.p50_ms),
                                format_ms_opt(edge.p95_ms)
                            ),
                            if edge.p95_ms.is_some_and(|p| p >= 500.0) {
                                pal.red
                            } else if edge.p95_ms.is_some_and(|p| p >= 100.0) {
                                pal.amber
                            } else {
                                pal.fg
                            },
                        )),
                )
                .child(
                    h_flex()
                        .gap(tokens::SPACE_1_5)
                        .child(kpi_box(
                            self.t("topo.drawer.traffic"),
                            format!(
                                "{} · {} pkts",
                                format_bytes(edge.total_bytes),
                                edge.packet_count
                            ),
                            pal.fg,
                        ))
                        .child(kpi_box(
                            self.t("topo.drawer.net_diag"),
                            format!(
                                "{} retrans · {} RST",
                                edge.tcp_retransmissions, edge.tcp_resets
                            ),
                            if edge.tcp_resets > 0 {
                                pal.red
                            } else if edge.tcp_retransmissions > 0 {
                                pal.amber
                            } else {
                                pal.green
                            },
                        )),
                ),
        );

        if edge.net_transit_ms.is_some()
            || edge.packet_drop_suspected
            || edge.tls_handshake_avg_ms.is_some()
        {
            drawer_body = drawer_body.child(
                v_flex()
                    .p(tokens::SPACE_2)
                    .gap(tokens::SPACE_1)
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(if edge.packet_drop_suspected {
                        pal.red_bd
                    } else {
                        pal.border
                    })
                    .bg(if edge.packet_drop_suspected {
                        pal.red_bg
                    } else {
                        pal.surface
                    })
                    .when_some(edge.tls_handshake_avg_ms, |el, tls_ms| {
                        el.child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.muted)
                                .child(SharedString::from(format!(
                                    "TLS Handshake Avg: {tls_ms:.1}ms"
                                ))),
                        )
                    })
                    .when_some(edge.net_transit_ms, |el, transit| {
                        el.child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.blue)
                                .child(SharedString::from(format!(
                                    "{}: {transit:.2}ms",
                                    self.t("topo.drawer.transit_ms")
                                ))),
                        )
                    })
                    .when(edge.packet_drop_suspected, |el| {
                        el.child(
                            h_flex()
                                .gap(tokens::SPACE_1)
                                .items_center()
                                .child(wf_icon_colored(
                                    IconName::TriangleAlert,
                                    tokens::ICON_XS,
                                    pal.red,
                                ))
                                .child(
                                    div()
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(pal.red)
                                        .child(self.t("topo.drawer.drop_suspected")),
                                ),
                        )
                    }),
            );
        }

        if !edge.top_endpoints.is_empty() {
            let mut ep_list = v_flex().gap(tokens::SPACE_1);
            for ep in edge.top_endpoints.iter().take(6) {
                ep_list = ep_list.child(
                    h_flex()
                        .px(tokens::SPACE_2)
                        .py(tokens::SPACE_1)
                        .gap(tokens::SPACE_1_5)
                        .items_center()
                        .justify_between()
                        .rounded(tokens::RADIUS_SM)
                        .bg(pal.surface)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.fg)
                                .child(SharedString::from(format!(
                                    "{} {}",
                                    ep.method_or_op, ep.target
                                ))),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(if ep.error_count > 0 {
                                    pal.red
                                } else {
                                    pal.muted
                                })
                                .child(SharedString::from(format!(
                                    "{} · {}",
                                    ep.count,
                                    format_ms_opt(ep.p95_ms)
                                ))),
                        ),
                );
            }
            drawer_body = drawer_body.child(
                v_flex()
                    .gap(tokens::SPACE_1)
                    .child(
                        div()
                            .text_size(tokens::FONT_MICRO)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(self.t("topo.drawer.top_endpoints")),
                    )
                    .child(ep_list),
            );
        }

        if !related_traces.is_empty() {
            let mut tlist = v_flex().gap(tokens::SPACE_1);
            for (ti, tr) in related_traces.iter().enumerate() {
                let tid = tr.trace_id.clone();
                let has_err = tr.error_spans > 0;
                let clean_tgt = tr.root_target.split('?').next().unwrap_or(&tr.root_target);
                let entry_lbl = format!("{} {clean_tgt}", tr.root_operation);
                tlist = tlist.child(
                    h_flex()
                        .id(("topo-edge-trace-item", ti))
                        .px(tokens::SPACE_2)
                        .py(tokens::SPACE_1_5)
                        .gap(tokens::SPACE_1_5)
                        .items_center()
                        .justify_between()
                        .rounded(tokens::RADIUS_SM)
                        .border_1()
                        .border_color(if has_err { pal.red_bd } else { pal.border })
                        .bg(pal.surface)
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.surface_hover))
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.trace_dag_selected_node = None;
                            this.trace_dag_selected_edge = None;
                            this.trace_waterfall_id = Some(tid.clone());
                            this.topology_trace_id = Some(tid.clone());
                            this.topology_state.active_tab = TopologyModalTab::Trace;
                            this.topology_state.scope_menu_open = false;
                            cx.notify();
                        }))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(tokens::SPACE_1_5)
                                .items_center()
                                .child(status_dot(if has_err { pal.red } else { pal.primary }))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(entry_lbl)),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(if has_err { pal.red } else { pal.muted })
                                .child(SharedString::from(format!(
                                    "{:.1}ms",
                                    tr.total_duration_ms
                                ))),
                        ),
                );
            }
            drawer_body = drawer_body.child(
                v_flex()
                    .gap(tokens::SPACE_1)
                    .child(
                        div()
                            .text_size(tokens::FONT_MICRO)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(self.t("topo.drawer.related_traces")),
                    )
                    .child(tlist),
            );
        }

        drawer_body = drawer_body.child(
            v_flex()
                .gap(tokens::SPACE_1_5)
                .pt(tokens::SPACE_1)
                .child(
                    action_btn_primary(
                        "topo-edge-filter-btn",
                        self.t("topo.drawer.filter_edge"),
                        false,
                        pal,
                    )
                    .w_full()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let expr = this.build_edge_filter_expr(&edge_for_filter);
                        this.apply_topology_filter_expr(expr, window, cx);
                    })),
                )
                .child(
                    action_btn_secondary(
                        "topo-edge-ai-btn",
                        self.t("topo.drawer.ask_ai"),
                        false,
                        pal,
                    )
                    .w_full()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.diagnose_topology_edge_with_ai(&edge_for_ai, window, cx);
                    })),
                ),
        );

        v_flex()
            .w(px(320.))
            .h_full()
            .flex_shrink_0()
            .border_l_1()
            .border_color(pal.border)
            .bg(pal.shell)
            .child(
                h_flex()
                    .h(px(36.))
                    .px(tokens::SPACE_3)
                    .justify_between()
                    .items_center()
                    .border_b_1()
                    .border_color(pal.border)
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.fg)
                            .child(self.t("topo.drawer.edge_title")),
                    )
                    .child(modal_close_btn("topo-drawer-close", pal).on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _window, cx| {
                            cx.stop_propagation();
                            this.topology_state.selected_edge = None;
                            this.topology_state.selected_node = None;
                            cx.notify();
                        }),
                    )),
            )
            .child(drawer_body)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_topology_node_drawer(
        &self,
        node: &TopologyNode,
        graph: Option<&TopologyGraph>,
        gran: TopologyGranularity,
        pal: UiPalette,
        mono: SharedString,
        dark: bool,
        is_zh: bool,
        cx: &mut Context<Self>,
    ) -> gpui_kit::Div {
        let node_for_filter = node.clone();
        let is_collapsed = node.id == COLLAPSED_ID;
        let (k_fg, k_bg, k_bd) = node_kind_accent(node.kind, pal);
        let disp_label = localized_node_label(node, is_zh);
        let disp_sub = localized_node_subtitle(node, gran, is_zh);
        let host_drill_cn = (gran == TopologyGranularity::Host && !is_collapsed)
            .then(|| self.matching_capture_node_for_host(node))
            .flatten();

        let connected_edges: Vec<&TopologyEdge> = graph
            .map(|g| {
                g.edges
                    .iter()
                    .filter(|e| e.source == node.id || e.target == node.id)
                    .collect()
            })
            .unwrap_or_default();

        // Collect flows touching this node (from connected edges, or matching capture host in Host mode)
        // to surface direct L3 Call Chains in the right drawer.
        let mut node_flow_ids: Vec<FlowId> = connected_edges
            .iter()
            .flat_map(|e| e.flow_ids.iter().copied())
            .collect();
        if let Some(ref cn) = host_drill_cn {
            for f in &self.flows {
                if f.capture_node.as_deref() == Some(cn.as_str()) {
                    node_flow_ids.push(f.id);
                }
            }
        }
        let related_traces = if is_collapsed {
            Vec::new()
        } else {
            self.related_traces_for_flows(&node_flow_ids, 5)
        };

        let mut drawer_body = v_flex()
            .id("topo-drawer-node-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(tokens::SPACE_3)
            .gap(tokens::SPACE_3)
            .child(
                v_flex()
                    .gap(tokens::SPACE_1)
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_1_5)
                            .items_center()
                            .child(pill_badge(
                                if is_collapsed {
                                    self.t("topo.drawer.folded_badge").to_string()
                                } else if gran == TopologyGranularity::Host {
                                    self.t("topo.gran.host").to_string()
                                } else {
                                    node.kind.as_str().to_string()
                                },
                                k_fg,
                                k_bg,
                                k_bd,
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(tokens::FONT_BODY)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(disp_label)),
                            ),
                    )
                    .when(!disp_sub.is_empty(), |col| {
                        col.child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.muted)
                                .child(SharedString::from(disp_sub)),
                        )
                    })
                    .when(
                        gran != TopologyGranularity::Host && !node.observed_on_nodes.is_empty(),
                        |col| {
                            col.child(h_flex().gap(tokens::SPACE_1).flex_wrap().children(
                                node.observed_on_nodes.iter().map(|n| {
                                    let (nfg, nbg, nbd) =
                                        node_badge_colors(node_color_index(n), dark);
                                    pill_badge(clean_host_display(n).to_string(), nfg, nbg, nbd)
                                }),
                            ))
                        },
                    ),
            );

        if let Some(drill_cn) = host_drill_cn {
            drawer_body = drawer_body.child(
                action_btn_primary(
                    "topo-host-drill-services",
                    self.t("topo.drawer.drill_host_services"),
                    false,
                    pal,
                )
                .w_full()
                .on_click(cx.listener(move |this, _, _window, cx| {
                    this.drill_into_host_services(drill_cn.clone(), cx);
                })),
            );
        }

        if gran == TopologyGranularity::Host && !node.hosted_services.is_empty() {
            drawer_body =
                drawer_body.child(
                    v_flex()
                        .gap(tokens::SPACE_1)
                        .child(
                            div()
                                .text_size(tokens::FONT_MICRO)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.muted)
                                .child(SharedString::from(format!(
                                    "{} ({})",
                                    self.t("topo.drawer.hosted_services"),
                                    node.hosted_services.len()
                                ))),
                        )
                        .child(h_flex().gap(tokens::SPACE_1).flex_wrap().children(
                            node.hosted_services.iter().take(12).map(|svc| {
                                pill_badge(svc.clone(), pal.fg, pal.surface, pal.border)
                            }),
                        )),
                );
        }

        if !node.error_reasons.is_empty() {
            drawer_body = drawer_body.child(self.render_anomaly_reasons_card(
                &node.error_reasons,
                pal,
                mono.clone(),
                cx,
            ));
        }

        drawer_body = drawer_body.child(
            h_flex()
                .gap(tokens::SPACE_1_5)
                .child(
                    v_flex()
                        .flex_1()
                        .p(tokens::SPACE_2)
                        .rounded(tokens::RADIUS_MD)
                        .bg(pal.surface)
                        .child(
                            div()
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.muted)
                                .child(self.t("topo.drawer.in_out")),
                        )
                        .child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.fg)
                                .child(SharedString::from(format!(
                                    "{} in / {} out",
                                    node.inbound_requests, node.outbound_requests
                                ))),
                        ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .p(tokens::SPACE_2)
                        .rounded(tokens::RADIUS_MD)
                        .bg(pal.surface)
                        .child(
                            div()
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.muted)
                                .child(self.t("topo.drawer.traffic")),
                        )
                        .child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.fg)
                                .child(SharedString::from(format_bytes(node.total_bytes))),
                        ),
                ),
        );

        // If this is the folded node, show the actual folded member nodes + 1-click expand!
        if is_collapsed && !node.collapsed_members.is_empty() {
            let mut mlist = v_flex().gap(tokens::SPACE_1);
            for (mi, member) in node.collapsed_members.iter().take(24).enumerate() {
                let mlabel = member.label.clone();
                mlist = mlist.child(
                    h_flex()
                        .id(("topo-folded-member", mi))
                        .px(tokens::SPACE_2)
                        .py(tokens::SPACE_1)
                        .gap(tokens::SPACE_1_5)
                        .items_center()
                        .justify_between()
                        .rounded(tokens::RADIUS_SM)
                        .bg(pal.surface)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.fg)
                                .child(SharedString::from(mlabel)),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(if member.error_count > 0 {
                                    pal.red
                                } else {
                                    pal.muted
                                })
                                .child(SharedString::from(format!(
                                    "{} · {}",
                                    member.requests,
                                    format_bytes(member.total_bytes)
                                ))),
                        ),
                );
            }
            drawer_body = drawer_body.child(
                v_flex()
                    .gap(tokens::SPACE_1_5)
                    .child(
                        div()
                            .text_size(tokens::FONT_MICRO)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(self.t("topo.drawer.folded_members")),
                    )
                    .child(mlist)
                    .child(
                        action_btn_primary(
                            "topo-drawer-expand-folded",
                            self.t("topo.drawer.expand_more"),
                            false,
                            pal,
                        )
                        .w_full()
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.topology_state.max_nodes = if this.topology_state.max_nodes < 48 {
                                48
                            } else {
                                200
                            };
                            this.topology_state.selected_node = None;
                            this.topology_state.reset_viewport();
                            cx.notify();
                        })),
                    ),
            );
        }

        if !related_traces.is_empty() {
            let mut tlist = v_flex().gap(tokens::SPACE_1);
            for (ti, tr) in related_traces.iter().enumerate() {
                let tid = tr.trace_id.clone();
                let has_err = tr.error_spans > 0;
                let clean_tgt = tr.root_target.split('?').next().unwrap_or(&tr.root_target);
                let entry_lbl = format!("{} {clean_tgt}", tr.root_operation);
                tlist = tlist.child(
                    h_flex()
                        .id(("topo-node-trace-item", ti))
                        .px(tokens::SPACE_2)
                        .py(tokens::SPACE_1_5)
                        .gap(tokens::SPACE_1_5)
                        .items_center()
                        .justify_between()
                        .rounded(tokens::RADIUS_SM)
                        .border_1()
                        .border_color(if has_err { pal.red_bd } else { pal.border })
                        .bg(pal.surface)
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.surface_hover))
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.trace_dag_selected_node = None;
                            this.trace_dag_selected_edge = None;
                            this.trace_waterfall_id = Some(tid.clone());
                            this.topology_trace_id = Some(tid.clone());
                            this.topology_state.active_tab = TopologyModalTab::Trace;
                            this.topology_state.scope_menu_open = false;
                            cx.notify();
                        }))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(tokens::SPACE_1_5)
                                .items_center()
                                .child(status_dot(if has_err { pal.red } else { pal.primary }))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_MICRO)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(entry_lbl)),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(if has_err { pal.red } else { pal.muted })
                                .child(SharedString::from(format!(
                                    "{:.1}ms",
                                    tr.total_duration_ms
                                ))),
                        ),
                );
            }
            drawer_body = drawer_body.child(
                v_flex()
                    .gap(tokens::SPACE_1)
                    .child(
                        div()
                            .text_size(tokens::FONT_MICRO)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(self.t("topo.drawer.related_traces")),
                    )
                    .child(tlist),
            );
        }

        if !connected_edges.is_empty() {
            let mut list = v_flex().gap(tokens::SPACE_1);
            for (ci, edge) in connected_edges.iter().take(10).enumerate() {
                let eid = edge.id.clone();
                let is_out = edge.source == node.id;
                let peer_label = if is_out {
                    format!("→ {}", resolve_node_label(graph, &edge.target))
                } else {
                    format!("← {}", resolve_node_label(graph, &edge.source))
                };
                list = list.child(
                    h_flex()
                        .id(("topo-node-link", ci))
                        .px(tokens::SPACE_2)
                        .py(tokens::SPACE_1_5)
                        .gap(tokens::SPACE_1_5)
                        .items_center()
                        .justify_between()
                        .rounded(tokens::RADIUS_SM)
                        .border_1()
                        .border_color(if edge.error_count > 0 {
                            pal.red_bd
                        } else {
                            pal.border
                        })
                        .bg(pal.surface)
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.surface_hover))
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.topology_state.selected_node = None;
                            this.topology_state.selected_edge = Some(eid.clone());
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.fg)
                                .child(SharedString::from(peer_label)),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(if edge.error_count > 0 {
                                    pal.red
                                } else {
                                    pal.muted
                                })
                                .child(SharedString::from(format!(
                                    "{} · {}",
                                    edge.request_count,
                                    format_ms_opt(edge.p95_ms)
                                ))),
                        ),
                );
            }
            drawer_body = drawer_body.child(
                v_flex()
                    .gap(tokens::SPACE_1)
                    .child(
                        div()
                            .text_size(tokens::FONT_MICRO)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(self.t("topo.drawer.connected_edges")),
                    )
                    .child(list),
            );
        }

        if !is_collapsed {
            drawer_body = drawer_body.child(
                action_btn_primary(
                    "topo-node-filter-btn",
                    self.t("topo.drawer.filter_node"),
                    false,
                    pal,
                )
                .w_full()
                .on_click(cx.listener(move |this, _, window, cx| {
                    let expr = this.build_node_filter_expr(&node_for_filter);
                    this.apply_topology_filter_expr(expr, window, cx);
                })),
            );
        }

        v_flex()
            .w(px(320.))
            .h_full()
            .flex_shrink_0()
            .border_l_1()
            .border_color(pal.border)
            .bg(pal.shell)
            .child(
                h_flex()
                    .h(px(36.))
                    .px(tokens::SPACE_3)
                    .justify_between()
                    .items_center()
                    .border_b_1()
                    .border_color(pal.border)
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.fg)
                            .child(self.t("topo.drawer.node_title")),
                    )
                    .child(
                        modal_close_btn("topo-node-drawer-close", pal).on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _window, cx| {
                                cx.stop_propagation();
                                this.topology_state.selected_edge = None;
                                this.topology_state.selected_node = None;
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .child(drawer_body)
    }
}
