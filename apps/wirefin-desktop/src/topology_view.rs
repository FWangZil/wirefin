//! Interactive Service & Node Call Topology Modal (`⌘⇧N` / `Ctrl+Shift+N`).
//!
//! Renders a dual-layer vector + native UI call graph:
//! - Bottom layer: GPUI `canvas` + `PathBuilder` cubic Bézier directed edges & arrowheads
//! - Top layer: crisp GPUI `div` node cards, multi-node `Hybrid` group containers,
//!   edge midpoint metric pills, 1-hop neighborhood highlight, node dragging, pan/zoom,
//!   and a collapsible right-hand detail drawer with 1-click Filter / Trace / AI actions.

use std::collections::{HashMap, HashSet};

use gpui_kit::assets::IconName;
use gpui_kit::component::{ActiveTheme as _, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{
    Context, FontWeight, Hsla, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    PathBuilder, ScrollEvent, SharedString, Window, canvas, div, point, px,
};
use wirefin_analyzer::{
    TopologyEdge, TopologyGranularity, TopologyGraph, TopologyNode, TopologyNodeKind,
    TopologyOptions, build_service_topology,
};
use wirefin_core::Severity;

use crate::app::{WirefinApp, copy_text_to_clipboard};
use crate::stats::format_bytes;
use crate::ui_kit::badge::{pill_badge, status_dot, wf_help_tooltip};
use crate::ui_kit::button::{
    action_btn_ghost, action_btn_primary, action_btn_secondary, segmented_item, segmented_track,
};
use crate::ui_kit::icon::{wf_icon, wf_icon_colored};
use crate::ui_kit::modal::{
    ModalTier, modal_card, modal_close_btn, modal_footer_bar, modal_header_bar, modal_overlay,
    modal_title,
};
use crate::ui_tokens::{UiPalette, node_badge_colors, node_color_index, tokens, ui_palette};

const TOPO_NODE_W: f32 = 216.0;
const TOPO_NODE_H: f32 = 68.0;
const TOPO_MODAL_MIN_W: f32 = 760.0;
const TOPO_MODAL_MIN_H: f32 = 500.0;
const ZOOM_MIN: f32 = 0.30;
const ZOOM_MAX: f32 = 1.85;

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
    trace_id: Option<String>,
    filter_sig: String,
}

pub(crate) struct TopologyViewState {
    pub granularity: TopologyGranularity,
    pub metric_mode: TopologyMetricMode,
    pub scope: TopologyScope,
    pub only_anomalies: bool,
    pub include_dns: bool,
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
    pub node_offsets: HashMap<String, (f32, f32)>,
    pub dragging_node: Option<(String, f32, f32, f32, f32)>,
    pub panning: Option<(f32, f32, f32, f32)>,
    cached: Option<(TopologyCacheKey, TopologyGraph)>,
}

impl Default for TopologyViewState {
    fn default() -> Self {
        Self {
            granularity: TopologyGranularity::Service,
            metric_mode: TopologyMetricMode::Health,
            scope: TopologyScope::All,
            only_anomalies: false,
            include_dns: false,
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
            node_offsets: HashMap::new(),
            dragging_node: None,
            panning: None,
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
        let max_h = (win_h - 32.0).max(TOPO_MODAL_MIN_H);
        if self.maximized {
            (max_w, max_h)
        } else {
            (
                self.modal_w.clamp(TOPO_MODAL_MIN_W, max_w),
                self.modal_h.clamp(TOPO_MODAL_MIN_H, max_h),
            )
        }
    }

    /// Computes an automatic zoom & pan so the entire graph (or its top-left entry
    /// region when very large) sits cleanly inside the current topology canvas viewport.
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
        let content_w = (max_x - min_x).max(TOPO_NODE_W);
        let content_h = (max_y - min_y).max(TOPO_NODE_H);

        let (card_w, card_h) = self.effective_modal_size(win_w, win_h);
        let drawer_w = if self.selected_node.is_some() || self.selected_edge.is_some() {
            308.0
        } else {
            0.0
        };
        let vp_w = (card_w - drawer_w - 2.0).max(400.0);
        let vp_h =
            (card_h - f32::from(tokens::MODAL_HEADER_H) - f32::from(tokens::MODAL_FOOTER_H) - 2.0)
                .max(300.0);

        let fit_z = ((vp_w - 48.0) / content_w)
            .min((vp_h - 56.0) / content_h)
            .clamp(0.48, 1.0);
        self.zoom = fit_z;

        let scaled_w = content_w * fit_z;
        let scaled_h = content_h * fit_z;
        self.pan_x = if scaled_w <= vp_w - 24.0 {
            (vp_w - scaled_w) * 0.5 - min_x * fit_z
        } else {
            24.0 - min_x * fit_z
        };
        self.pan_y = if scaled_h <= vp_h - 32.0 {
            (vp_h - scaled_h) * 0.5 - min_y * fit_z
        } else {
            30.0 - min_y * fit_z
        };
    }

    pub fn graph(&self) -> Option<&TopologyGraph> {
        self.cached.as_ref().map(|(_, g)| g)
    }
}

#[derive(Clone)]
struct PaintedEdge {
    p0: (f32, f32),
    c1: (f32, f32),
    c2: (f32, f32),
    p3: (f32, f32),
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
                pal.green
            }
        }
        TopologyMetricMode::Latency => {
            let p95 = edge.p95_ms.or(edge.avg_ms).unwrap_or(0.0);
            if p95 >= 500.0 {
                pal.red
            } else if p95 >= 100.0 {
                pal.amber
            } else {
                pal.blue
            }
        }
        TopologyMetricMode::Traffic => {
            if edge.total_bytes >= 1_000_000 || edge.request_count >= 50 {
                pal.violet
            } else if edge.total_bytes >= 64_000 || edge.request_count >= 10 {
                pal.primary
            } else {
                pal.blue
            }
        }
    }
}

fn compute_edge_bezier(
    src_pos: (f32, f32),
    dst_pos: (f32, f32),
    bidirectional: bool,
    zoom: f32,
) -> ((f32, f32), (f32, f32), (f32, f32), (f32, f32), (f32, f32)) {
    let w = TOPO_NODE_W * zoom;
    let h = TOPO_NODE_H * zoom;
    let src_cx = src_pos.0 + w * 0.5;
    let dst_cx = dst_pos.0 + w * 0.5;

    // Self-loop edge
    if (src_pos.0 - dst_pos.0).abs() < 1.0 && (src_pos.1 - dst_pos.1).abs() < 1.0 {
        let p0 = (src_pos.0 + w * 0.72, src_pos.1);
        let p3 = (src_pos.0 + w * 0.28, src_pos.1);
        let lift = 52.0 * zoom;
        let c1 = (p0.0 + 18.0 * zoom, p0.1 - lift);
        let c2 = (p3.0 - 18.0 * zoom, p3.1 - lift);
        let mid = eval_cubic_bezier(p0, c1, c2, p3, 0.5);
        return (p0, c1, c2, p3, mid);
    }

    let bidir_shift = if bidirectional { 14.0 * zoom } else { 0.0 };

    if dst_cx >= src_cx + w * 0.35 {
        // Standard left-to-right forward edge
        let p0 = (src_pos.0 + w, src_pos.1 + h * 0.5 - bidir_shift * 0.5);
        let p3 = (dst_pos.0, dst_pos.1 + h * 0.5 - bidir_shift * 0.5);
        let dx = ((p3.0 - p0.0).abs() * 0.46).max(36.0 * zoom);
        let c1 = (p0.0 + dx, p0.1 - bidir_shift);
        let c2 = (p3.0 - dx, p3.1 - bidir_shift);
        let mid = eval_cubic_bezier(p0, c1, c2, p3, 0.5);
        (p0, c1, c2, p3, mid)
    } else if src_cx >= dst_cx + w * 0.35 {
        // Right-to-left back-edge (curve underneath or offset nicely)
        let p0 = (src_pos.0, src_pos.1 + h * 0.5 + bidir_shift * 0.5);
        let p3 = (dst_pos.0 + w, dst_pos.1 + h * 0.5 + bidir_shift * 0.5);
        let dx = ((p0.0 - p3.0).abs() * 0.46).max(36.0 * zoom);
        let arch = if bidirectional {
            24.0 * zoom
        } else {
            34.0 * zoom
        };
        let c1 = (p0.0 - dx, p0.1 + arch);
        let c2 = (p3.0 + dx, p3.1 + arch);
        let mid = eval_cubic_bezier(p0, c1, c2, p3, 0.5);
        (p0, c1, c2, p3, mid)
    } else {
        // Same-column vertical edge
        let going_down = dst_pos.1 >= src_pos.1;
        let side_x = if going_down { src_pos.0 + w } else { src_pos.0 };
        let bow = if going_down {
            48.0 * zoom
        } else {
            -48.0 * zoom
        };
        let p0 = (side_x, src_pos.1 + h * 0.5);
        let p3 = (
            if going_down { dst_pos.0 + w } else { dst_pos.0 },
            dst_pos.1 + h * 0.5,
        );
        let c1 = (p0.0 + bow, p0.1);
        let c2 = (p3.0 + bow, p3.1);
        let mid = eval_cubic_bezier(p0, c1, c2, p3, 0.5);
        (p0, c1, c2, p3, mid)
    }
}

fn eval_cubic_bezier(
    p0: (f32, f32),
    c1: (f32, f32),
    c2: (f32, f32),
    p3: (f32, f32),
    t: f32,
) -> (f32, f32) {
    let u = 1.0 - t;
    let tt = t * t;
    let uu = u * u;
    let uuu = uu * u;
    let ttt = tt * t;
    let x = uuu * p0.0 + 3.0 * uu * t * c1.0 + 3.0 * u * tt * c2.0 + ttt * p3.0;
    let y = uuu * p0.1 + 3.0 * uu * t * c1.1 + 3.0 * u * tt * c2.1 + ttt * p3.1;
    (x, y)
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
                format!("{proto} · {req_txt} · {:.0}% err", edge.error_rate_pct)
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

fn edge_tooltip_text(edge: &TopologyEdge) -> String {
    let mut lines = vec![
        format!("{} → {}", edge.source, edge.target),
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

fn node_tooltip_text(node: &TopologyNode) -> String {
    let mut lines = vec![format!("{} ({})", node.label, node.kind.as_str())];
    if !node.subtitle.is_empty() && node.subtitle != node.label {
        lines.push(node.subtitle.clone());
    }
    if !node.protocols.is_empty() {
        lines.push(format!("Protocols: {}", node.protocols.join(", ")));
    }
    lines.push(format!(
        "In: {} req · Out: {} req · {}",
        node.inbound_requests,
        node.outbound_requests,
        format_bytes(node.total_bytes)
    ));
    if node.error_count > 0 {
        lines.push(format!("Errors: {}", node.error_count));
    }
    if let Some(ref cn) = node.capture_node {
        lines.push(format!("Node: {cn}"));
    }
    lines.join("\n")
}

fn rects_overlap(a: (f32, f32, f32, f32), b: (f32, f32, f32, f32), margin: f32) -> bool {
    a.0 < b.2 + margin && a.2 + margin > b.0 && a.1 < b.3 + margin && a.3 + margin > b.1
}

/// Finds a collision-free `(left, top)` screen coordinate for an edge pill along its
/// cubic Bézier curve, avoiding all node cards, group headers, and already-placed pills.
fn find_collision_free_pill_pos(
    p0: (f32, f32),
    c1: (f32, f32),
    c2: (f32, f32),
    p3: (f32, f32),
    pill_w: f32,
    pill_h: f32,
    occupied: &[(f32, f32, f32, f32)],
) -> Option<(f32, f32)> {
    const T_CANDIDATES: &[f32] = &[0.50, 0.36, 0.64, 0.28, 0.72, 0.43, 0.57, 0.22, 0.78];
    const DY_CANDIDATES: &[f32] = &[0.0, -14.0, 14.0];

    for &dy in DY_CANDIDATES {
        for &t in T_CANDIDATES {
            let (cx, cy) = eval_cubic_bezier(p0, c1, c2, p3, t);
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

fn format_ms_opt(ms: Option<f64>) -> String {
    match ms {
        Some(v) if v >= 1000.0 => format!("{:.2}s", v / 1000.0),
        Some(v) => format!("{v:.1}ms"),
        None => "—".to_string(),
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
        } else {
            self.topology_trace_id = None;
            if self.topology_state.scope == TopologyScope::Trace {
                self.topology_state.scope = TopologyScope::All;
            }
        }
        if self.is_multi_node_session()
            && self.topology_state.granularity == TopologyGranularity::Service
            && self.topology_state.cached.is_none()
        {
            self.topology_state.granularity = TopologyGranularity::Hybrid;
        }
        self.topology_state.selected_node = None;
        self.topology_state.selected_edge = None;
        self.topology_state.needs_fit = true;
        self.topology_open = true;
        cx.notify();
    }

    pub(crate) fn ensure_topology_modal_cached(&mut self, win_w: f32, win_h: f32) {
        if !self.topology_open {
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
        let key = TopologyCacheKey {
            epoch: self.decrypt_cache_epoch,
            flow_count: self.flows.len(),
            pkt_count: self.flows.iter().map(|f| f.packet_count()).sum(),
            granularity: self.topology_state.granularity,
            scope,
            only_anomalies: self.topology_state.only_anomalies,
            include_dns: self.topology_state.include_dns,
            trace_id: trace_id.clone(),
            filter_sig,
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

        let input_flows: Vec<wirefin_core::FlowChain> = match scope {
            TopologyScope::Filtered => self
                .compute_visible_flows()
                .0
                .into_iter()
                .cloned()
                .collect(),
            TopologyScope::All | TopologyScope::Trace => self.flows.clone(),
        };
        let extra_txs = self.decrypted_txs_for_traces();
        let offsets = self.effective_node_clock_offsets();
        let opts = TopologyOptions {
            granularity: self.topology_state.granularity,
            include_dns_and_control: self.topology_state.include_dns,
            only_anomalies: self.topology_state.only_anomalies,
            trace_id,
            max_nodes: 24,
            node_clock_offsets: (!offsets.is_empty()).then_some(offsets),
        };
        let graph = build_service_topology(&input_flows, &extra_txs, &opts);
        if self.topology_state.needs_fit {
            self.topology_state.fit_viewport(&graph, win_w, win_h);
        }
        self.topology_state.cached = Some((key, graph));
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
        let prompt = format!(
            "请分析服务调用拓扑中的链路 `{}` → `{}`（协议 {}，共 {} 次请求 / {} 条流，错误率 {:.1}%，P95 {}，TCP 重传 {}，RST {}），定位性能瓶颈或异常根因并给出优化建议。",
            edge.source,
            edge.target,
            edge.primary_protocol,
            edge.request_count,
            edge.flow_count,
            edge.error_rate_pct,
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

        // Compute 1-hop neighborhood highlight set from hovered or selected element.
        let mut active_nodes: HashSet<String> = HashSet::new();
        let mut active_edges: HashSet<String> = HashSet::new();
        let has_focus = self.topology_state.hovered_node.is_some()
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

            if let Some(eid) = focus_edge {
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

        // Precompute transformed node positions `(x, y)` in viewport coordinates.
        let card_w = TOPO_NODE_W * zoom;
        let card_h = TOPO_NODE_H * zoom;
        let mut node_screen_pos: HashMap<String, (f32, f32)> = HashMap::new();
        let mut painted_edges: Vec<PaintedEdge> = Vec::new();
        struct EdgeCurveCandidate<'a> {
            edge: &'a TopologyEdge,
            p0: (f32, f32),
            c1: (f32, f32),
            c2: (f32, f32),
            p3: (f32, f32),
            mid: (f32, f32),
            base_col: Hsla,
            is_lit: bool,
        }
        let mut edge_candidates: Vec<EdgeCurveCandidate<'_>> = Vec::new();

        if let Some(g) = graph {
            let max_bytes = g
                .edges
                .iter()
                .map(|e| e.total_bytes)
                .max()
                .unwrap_or(1)
                .max(1) as f32;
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
            for edge in &g.edges {
                let (Some(&sp), Some(&dp)) = (
                    node_screen_pos.get(&edge.source),
                    node_screen_pos.get(&edge.target),
                ) else {
                    continue;
                };
                let (p0, c1, c2, p3, mid) = compute_edge_bezier(sp, dp, edge.bidirectional, zoom);
                let is_lit = !has_focus || active_edges.contains(&edge.id);
                let base_col = edge_color_for_mode(edge, metric_mode, pal);
                let draw_col = if is_lit {
                    base_col
                } else {
                    base_col.opacity(0.18)
                };
                let weight_ratio =
                    ((edge.total_bytes as f32).ln_1p() / max_bytes.ln_1p()).clamp(0.0, 1.0);
                let base_w = 1.6 + weight_ratio * 2.6;
                let draw_w = if is_lit && has_focus {
                    (base_w + 1.0) * zoom.clamp(0.7, 1.3)
                } else {
                    base_w * zoom.clamp(0.7, 1.3)
                };
                painted_edges.push(PaintedEdge {
                    p0,
                    c1,
                    c2,
                    p3,
                    color: draw_col,
                    width: draw_w,
                });
                edge_candidates.push(EdgeCurveCandidate {
                    edge,
                    p0,
                    c1,
                    c2,
                    p3,
                    mid,
                    base_col,
                    is_lit,
                });
            }
        }

        let painted_edges_for_canvas = painted_edges;
        let zoom_for_canvas = zoom;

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
            .bg(pal.workspace)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, _window, cx| {
                    cx.stop_propagation();
                    this.topology_state.selected_node = None;
                    this.topology_state.selected_edge = None;
                    this.topology_state.panning = Some((
                        f32::from(ev.position.x),
                        f32::from(ev.position.y),
                        this.topology_state.pan_x,
                        this.topology_state.pan_y,
                    ));
                    cx.notify();
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _window, cx| {
                if this.topology_state.resizing_modal.is_some() {
                    return;
                }
                if ev.pressed_button != Some(MouseButton::Left) {
                    if this.topology_state.dragging_node.is_some()
                        || this.topology_state.panning.is_some()
                    {
                        this.topology_state.dragging_node = None;
                        this.topology_state.panning = None;
                        cx.notify();
                    }
                    return;
                }
                let mx = f32::from(ev.position.x);
                let my = f32::from(ev.position.y);
                if let Some((ref nid, sx, sy, odx, ody)) = this.topology_state.dragging_node.clone()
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
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _window, cx| {
                cx.stop_propagation();
                let delta = ev.delta.pixel_delta(px(20.));
                let dy = f32::from(delta.y);
                let dx = f32::from(delta.x);
                if ev.modifiers.platform || ev.modifiers.control {
                    let factor = if dy < 0.0 { 0.92 } else { 1.08 };
                    this.topology_state.zoom =
                        (this.topology_state.zoom * factor).clamp(ZOOM_MIN, ZOOM_MAX);
                } else {
                    this.topology_state.pan_x += dx;
                    this.topology_state.pan_y += dy;
                }
                cx.notify();
            }));

        // Track occupied screen-space rectangles (all node cards + group headers + placed
        // edge pills) so edge pills NEVER collide with each other or cover cards/headers.
        let mut occupied_rects: Vec<(f32, f32, f32, f32)> = Vec::new();
        for &(sx, sy) in node_screen_pos.values() {
            occupied_rects.push((sx - 4.0, sy - 4.0, sx + card_w + 4.0, sy + card_h + 4.0));
        }

        // 1. Multi-node Hybrid group containers behind edges & cards.
        // Computed directly in screen space from member nodes' live coordinates so the
        // 26px header bar NEVER collides with node cards at any zoom level and stretches
        // live when dragging nodes.
        if let Some(g) = graph {
            let grp_pad_x = (14.0 * zoom).clamp(10.0, 20.0);
            let grp_pad_b = (12.0 * zoom).clamp(8.0, 18.0);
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
                let (nfg, nbg, nbd) = node_badge_colors(node_color_index(&grp.capture_node), dark);
                let gx = g_min_x - grp_pad_x;
                let gy = g_min_y - grp_hdr_h;
                let gw = (g_max_x - g_min_x) + grp_pad_x * 2.0;
                let gh = (g_max_y - g_min_y) + grp_hdr_h + grp_pad_b;
                occupied_rects.push((gx, gy, gx + gw.min(220.0), gy + 22.0));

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
                        .border_color(nbd)
                        .bg(nbg.opacity(0.42))
                        .px(tokens::SPACE_2)
                        .pt(tokens::SPACE_1)
                        .child(
                            h_flex()
                                .h(px(18.))
                                .gap(tokens::SPACE_1)
                                .items_center()
                                .min_w_0()
                                .child(status_dot(nfg))
                                .child(
                                    div()
                                        .min_w_0()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(nfg)
                                        .child(SharedString::from(grp.capture_node.clone())),
                                ),
                        ),
                );
            }
        }

        // 2. Vector Bezier directed edge painter (`gpui::canvas`)
        canvas_layer = canvas_layer.child(
            canvas(
                |_, _, _| {},
                move |bounds, _, window, _| {
                    let ox = f32::from(bounds.origin.x);
                    let oy = f32::from(bounds.origin.y);
                    let arrow_len = 9.0 * zoom_for_canvas.clamp(0.7, 1.25);
                    let arrow_half_w = 4.2 * zoom_for_canvas.clamp(0.7, 1.25);

                    for edge in &painted_edges_for_canvas {
                        let mut pb = PathBuilder::stroke(px(edge.width));
                        pb.move_to(point(px(ox + edge.p0.0), px(oy + edge.p0.1)));
                        pb.cubic_bezier_to(
                            point(px(ox + edge.p3.0), px(oy + edge.p3.1)),
                            point(px(ox + edge.c1.0), px(oy + edge.c1.1)),
                            point(px(ox + edge.c2.0), px(oy + edge.c2.1)),
                        );
                        if let Ok(path) = pb.build() {
                            window.paint_path(path, edge.color);
                        }

                        // Tangent direction at endpoint `t = 1` is `p3 - c2`
                        let tx = edge.p3.0 - edge.c2.0;
                        let ty = edge.p3.1 - edge.c2.1;
                        let len = (tx * tx + ty * ty).sqrt();
                        if len > 0.001 {
                            let ux = tx / len;
                            let uy = ty / len;
                            let px_perp = -uy;
                            let py_perp = ux;
                            let tip = (ox + edge.p3.0, oy + edge.p3.1);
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
                                window.paint_path(arrow, edge.color);
                            }
                        }
                    }
                },
            )
            .absolute()
            .inset_0(),
        );

        // 3. Collision-free edge metric pills (prioritized: active/selected > error > traffic).
        // Each pill probes multiple positions along its own Bézier curve and is suppressed in
        // dense idle views when no non-overlapping slot exists; hovering/selecting any node
        // immediately isolates its 1-hop neighborhood so all connected pills fit cleanly.
        let compact_pills = zoom < 0.75;
        let max_idle_pills = if zoom < 0.45 {
            8usize
        } else if zoom < 0.65 {
            12usize
        } else {
            18usize
        };
        let mut pill_order: Vec<usize> = (0..edge_candidates.len()).collect();
        pill_order.sort_by(|&a, &b| {
            let ea = edge_candidates[a].edge;
            let eb = edge_candidates[b].edge;
            let a_pinned = self.topology_state.selected_edge.as_deref() == Some(ea.id.as_str())
                || self.topology_state.hovered_edge.as_deref() == Some(ea.id.as_str());
            let b_pinned = self.topology_state.selected_edge.as_deref() == Some(eb.id.as_str())
                || self.topology_state.hovered_edge.as_deref() == Some(eb.id.as_str());
            let a_err = ea.severity == Severity::Error || ea.error_count > 0;
            let b_err = eb.severity == Severity::Error || eb.error_count > 0;
            let a_score = ea
                .total_bytes
                .saturating_add((ea.request_count as u64) * 2048);
            let b_score = eb
                .total_bytes
                .saturating_add((eb.request_count as u64) * 2048);
            b_pinned
                .cmp(&a_pinned)
                .then_with(|| b_err.cmp(&a_err))
                .then_with(|| b_score.cmp(&a_score))
        });

        let mut placed_pills = 0usize;
        for ei in pill_order {
            let cand = &edge_candidates[ei];
            if has_focus && !cand.is_lit {
                continue;
            }
            let edge = cand.edge;
            let eid = edge.id.clone();
            let is_sel = self.topology_state.selected_edge.as_deref() == Some(eid.as_str());
            let is_hov = self.topology_state.hovered_edge.as_deref() == Some(eid.as_str());
            let is_pinned = is_sel || is_hov;
            if !has_focus && placed_pills >= max_idle_pills && !is_pinned {
                continue;
            }

            let pill_txt = edge_pill_summary(edge, metric_mode, compact_pills && !is_pinned);
            let pill_w = ((pill_txt.chars().count() as f32) * 6.6 + 16.0).clamp(54.0, 176.0);
            let pill_h = 20.0_f32;
            let pos = find_collision_free_pill_pos(
                cand.p0,
                cand.c1,
                cand.c2,
                cand.p3,
                pill_w,
                pill_h,
                &occupied_rects,
            )
            .or_else(|| {
                // Always display the actively hovered/selected edge pill even in tight spots.
                is_pinned.then_some((cand.mid.0 - pill_w * 0.5, cand.mid.1 - pill_h * 0.5))
            });
            let Some((left_x, top_y)) = pos else {
                continue;
            };
            occupied_rects.push((left_x, top_y, left_x + pill_w, top_y + pill_h));
            placed_pills += 1;

            let eid_hover = eid.clone();
            let base_col = cand.base_col;
            let is_lit = cand.is_lit;
            let tip_txt = edge_tooltip_text(edge);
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
                    } else if is_lit {
                        base_col.opacity(0.6)
                    } else {
                        pal.border
                    })
                    .bg(if is_sel { pal.primary_bg } else { pal.surface })
                    .opacity(if is_lit { 1.0 } else { 0.25 })
                    .cursor_pointer()
                    .hover(|s| s.bg(pal.surface_hover))
                    .tooltip(move |window, cx| wf_help_tooltip(tip_txt.clone(), pal, window, cx))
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
                            .font_weight(if is_sel {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::MEDIUM
                            })
                            .text_color(if is_sel { pal.primary } else { base_col })
                            .truncate()
                            .child(SharedString::from(pill_txt)),
                    ),
            );
        }

        // 4. Crisp native GPUI node cards (3 zoom tiers so labels stay legible at every zoom)
        if let Some(g) = graph {
            // In Hybrid mode each capture_node already renders its own labeled swimlane box.
            let show_node_tags =
                g.distinct_capture_nodes.len() >= 2 && gran != TopologyGranularity::Hybrid;
            let micro_card = zoom < 0.46;
            let compact_card = zoom < 0.72;
            for (ni, node) in g.nodes.iter().enumerate() {
                let Some(&(sx, sy)) = node_screen_pos.get(&node.id) else {
                    continue;
                };
                let nid = node.id.clone();
                let nid_hover = nid.clone();
                let is_sel = self.topology_state.selected_node.as_deref() == Some(nid.as_str());
                let is_lit = !has_focus || active_nodes.contains(&nid);
                let (k_fg, k_bg, k_bd) = node_kind_accent(node.kind, pal);
                let sev_col = match node.severity {
                    Severity::Error => pal.red,
                    Severity::Warn => pal.amber,
                    Severity::Ok => pal.green,
                };
                let border_col = if is_sel {
                    pal.primary
                } else if node.severity == Severity::Error {
                    pal.red_bd
                } else if node.severity == Severity::Warn {
                    pal.amber_bd
                } else {
                    pal.border_strong
                };
                let total_reqs = node.inbound_requests + node.outbound_requests;
                let cap_tag = (show_node_tags && !compact_card)
                    .then(|| node.capture_node.clone())
                    .flatten();
                let primary_proto = node.protocols.first().cloned().unwrap_or_default();
                let node_tip = node_tooltip_text(node);

                let card_base = v_flex()
                    .id(("topo-node", ni))
                    .absolute()
                    .left(px(sx))
                    .top(px(sy))
                    .w(px(card_w))
                    .h(px(card_h))
                    .px(if micro_card {
                        tokens::SPACE_1
                    } else if compact_card {
                        tokens::SPACE_1_5
                    } else {
                        tokens::SPACE_2
                    })
                    .py(if micro_card {
                        tokens::SPACE_0_5
                    } else if compact_card {
                        tokens::SPACE_1
                    } else {
                        tokens::SPACE_1_5
                    })
                    .overflow_hidden()
                    .justify_center()
                    .when(!micro_card, |el| el.justify_between())
                    .rounded(if micro_card {
                        tokens::RADIUS_MD
                    } else {
                        tokens::RADIUS_LG
                    })
                    .border_1()
                    .border_color(border_col)
                    .bg(if is_sel {
                        pal.surface_selected
                    } else {
                        pal.surface
                    })
                    .shadow_sm()
                    .opacity(if is_lit { 1.0 } else { 0.28 })
                    .cursor_grab()
                    .hover(|s| s.border_color(pal.primary))
                    .tooltip(move |window, cx| wf_help_tooltip(node_tip.clone(), pal, window, cx))
                    .on_hover(cx.listener(move |this, hovered: &bool, _window, cx| {
                        if *hovered {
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
                    );

                let card = if micro_card {
                    // Ultra-compact overview card: zero box chrome so the service/IP label stays readable.
                    card_base.child(
                        h_flex()
                            .gap(tokens::SPACE_1)
                            .items_center()
                            .min_w_0()
                            .child(status_dot(sev_col))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_MICRO)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(node.label.clone())),
                            ),
                    )
                } else if compact_card {
                    // Mid-zoom card: inline colored icon (no 22x22 box) + readable mono label + optional meta line.
                    card_base
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_1)
                                .items_center()
                                .min_w_0()
                                .child(wf_icon_colored(
                                    node_kind_icon(node.kind),
                                    tokens::ICON_XS,
                                    k_fg,
                                ))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(tokens::FONT_MICRO)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(node.label.clone())),
                                )
                                .child(status_dot(sev_col)),
                        )
                        .when(card_h >= 38.0, |el| {
                            let proto_short = short_proto_label(&primary_proto);
                            let meta_txt = if !proto_short.is_empty() {
                                format!("{proto_short} · {}", format_compact_count(total_reqs))
                            } else {
                                format!("{} req", format_compact_count(total_reqs))
                            };
                            el.child(
                                h_flex()
                                    .gap(tokens::SPACE_1)
                                    .items_center()
                                    .justify_between()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_MICRO)
                                            .text_color(pal.muted)
                                            .child(SharedString::from(meta_txt)),
                                    )
                                    .when(node.error_count > 0, |row| {
                                        row.child(
                                            div()
                                                .flex_shrink_0()
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_MICRO)
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(pal.red)
                                                .child(SharedString::from(format!(
                                                    "{}!",
                                                    node.error_count
                                                ))),
                                        )
                                    }),
                            )
                        })
                } else {
                    // Full-detail card (`zoom >= 0.72`)
                    card_base
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_1_5)
                                .items_center()
                                .min_w_0()
                                .child(
                                    div()
                                        .w(px(22.))
                                        .h(px(22.))
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .rounded(tokens::RADIUS_SM)
                                        .border_1()
                                        .border_color(k_bd)
                                        .bg(k_bg)
                                        .child(wf_icon_colored(
                                            node_kind_icon(node.kind),
                                            tokens::ICON_XS,
                                            k_fg,
                                        )),
                                )
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(tokens::FONT_COMPACT)
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(pal.fg)
                                                .child(SharedString::from(node.label.clone())),
                                        )
                                        .when(!node.subtitle.is_empty(), |col| {
                                            col.child(
                                                div()
                                                    .truncate()
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_MICRO)
                                                    .text_color(pal.muted)
                                                    .child(SharedString::from(
                                                        node.subtitle.clone(),
                                                    )),
                                            )
                                        }),
                                )
                                .child(status_dot(sev_col)),
                        )
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_1)
                                .items_center()
                                .justify_between()
                                .min_w_0()
                                .child(
                                    h_flex()
                                        .gap(tokens::SPACE_1)
                                        .items_center()
                                        .min_w_0()
                                        .when(!primary_proto.is_empty(), |row| {
                                            row.child(pill_badge(
                                                primary_proto,
                                                pal.muted,
                                                pal.shell,
                                                pal.border,
                                            ))
                                        })
                                        .when_some(cap_tag, |row, tag| {
                                            let (nfg, nbg, nbd) =
                                                node_badge_colors(node_color_index(&tag), dark);
                                            row.child(pill_badge(tag, nfg, nbg, nbd))
                                        }),
                                )
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .gap(tokens::SPACE_1)
                                        .items_center()
                                        .when(node.error_count > 0, |row| {
                                            row.child(
                                                div()
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_MICRO)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.red)
                                                    .child(SharedString::from(format!(
                                                        "{} err",
                                                        node.error_count
                                                    ))),
                                            )
                                        })
                                        .child(
                                            div()
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_MICRO)
                                                .text_color(pal.muted)
                                                .child(SharedString::from(format!(
                                                    "{total_reqs} req"
                                                ))),
                                        ),
                                ),
                        )
                };

                canvas_layer = canvas_layer.child(card);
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
            Some(self.render_topology_edge_drawer(edge, pal, mono.clone(), dark, cx))
        } else if let Some(node) = selected_node {
            Some(self.render_topology_node_drawer(node, graph, pal, mono.clone(), dark, cx))
        } else {
            None
        };

        let footer_summary = if let Some(g) = graph {
            let mut txt = format!(
                "{} {} · {} {} · {} flows",
                g.nodes.len(),
                self.t("topo.unit.nodes"),
                g.edges.len(),
                self.t("topo.unit.edges"),
                g.total_flows_considered
            );
            if g.filtered_noise_flows > 0 {
                txt.push_str(&format!(
                    " · -{} {}",
                    g.filtered_noise_flows,
                    self.t("topo.unit.noise_hidden")
                ));
            }
            if g.collapsed_node_count > 0 {
                txt.push_str(&format!(
                    " · +{} {}",
                    g.collapsed_node_count,
                    self.t("topo.unit.collapsed")
                ));
            }
            txt
        } else {
            self.t("topo.empty.title").to_string()
        };

        let mermaid_text = graph.map(|g| g.to_mermaid()).unwrap_or_default();
        let zoom_pct = format!("{}%", (zoom * 100.0).round() as i32);
        let has_trace_scope = self.topology_trace_id.is_some();
        let max_btn_tip = if is_maximized {
            self.t("topo.btn.restore")
        } else {
            self.t("topo.btn.maximize")
        };

        let mut overlay = modal_overlay("topology-modal-backdrop", dark)
            .p(tokens::SPACE_4)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    cx.stop_propagation();
                    if this.topology_state.resizing_modal.is_none() {
                        this.topology_open = false;
                        cx.notify();
                    }
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, window, cx| {
                let Some(drag) = this.topology_state.resizing_modal else {
                    return;
                };
                if ev.pressed_button != Some(MouseButton::Left) {
                    this.topology_state.resizing_modal = None;
                    cx.notify();
                    return;
                }
                let vp = window.viewport_size();
                let max_w = (f32::from(vp.width) - 32.0).max(TOPO_MODAL_MIN_W);
                let max_h = (f32::from(vp.height) - 32.0).max(TOPO_MODAL_MIN_H);
                let dx = f32::from(ev.position.x) - drag.start_mx;
                let dy = f32::from(ev.position.y) - drag.start_my;
                // Because the modal card is flex-centered, 2x delta tracks the dragged edge 1:1.
                let new_w = match drag.edge {
                    TopoResizeEdge::E | TopoResizeEdge::Se | TopoResizeEdge::Ne => {
                        (drag.start_w + dx * 2.0).clamp(TOPO_MODAL_MIN_W, max_w)
                    }
                    TopoResizeEdge::W | TopoResizeEdge::Sw | TopoResizeEdge::Nw => {
                        (drag.start_w - dx * 2.0).clamp(TOPO_MODAL_MIN_W, max_w)
                    }
                    TopoResizeEdge::N | TopoResizeEdge::S => drag.start_w,
                };
                let new_h = match drag.edge {
                    TopoResizeEdge::S | TopoResizeEdge::Se | TopoResizeEdge::Sw => {
                        (drag.start_h + dy * 2.0).clamp(TOPO_MODAL_MIN_H, max_h)
                    }
                    TopoResizeEdge::N | TopoResizeEdge::Ne | TopoResizeEdge::Nw => {
                        (drag.start_h - dy * 2.0).clamp(TOPO_MODAL_MIN_H, max_h)
                    }
                    TopoResizeEdge::E | TopoResizeEdge::W => drag.start_h,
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

        let card = modal_card("topology-modal-card", ModalTier::Canvas, pal)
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
                            .child(wf_icon_colored(
                                IconName::Globe,
                                tokens::ICON_SM,
                                pal.primary,
                            ))
                            .child(modal_title(self.t("topo.title"), pal))
                            .when_some(
                                (scope == TopologyScope::Trace)
                                    .then(|| self.topology_trace_id.clone())
                                    .flatten(),
                                |row, tid| {
                                    let short: String = tid.chars().take(12).collect();
                                    row.child(pill_badge(
                                        format!("Trace {short}"),
                                        pal.violet,
                                        pal.violet_bg,
                                        pal.violet_bd,
                                    ))
                                },
                            ),
                    )
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .flex_shrink_0()
                            .child(
                                segmented_track(pal)
                                    .child(
                                        segmented_item(
                                            "topo-gran-svc",
                                            self.t("topo.gran.service"),
                                            gran == TopologyGranularity::Service,
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.granularity =
                                                    TopologyGranularity::Service;
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(
                                        segmented_item(
                                            "topo-gran-host",
                                            self.t("topo.gran.host"),
                                            gran == TopologyGranularity::Host,
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.granularity =
                                                    TopologyGranularity::Host;
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(
                                        segmented_item(
                                            "topo-gran-hybrid",
                                            self.t("topo.gran.hybrid"),
                                            gran == TopologyGranularity::Hybrid,
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.granularity =
                                                    TopologyGranularity::Hybrid;
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }),
                                        ),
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
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.metric_mode =
                                                    TopologyMetricMode::Health;
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(
                                        segmented_item(
                                            "topo-metric-latency",
                                            self.t("topo.metric.latency"),
                                            metric_mode == TopologyMetricMode::Latency,
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.metric_mode =
                                                    TopologyMetricMode::Latency;
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(
                                        segmented_item(
                                            "topo-metric-traffic",
                                            self.t("topo.metric.traffic"),
                                            metric_mode == TopologyMetricMode::Traffic,
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.metric_mode =
                                                    TopologyMetricMode::Traffic;
                                                cx.notify();
                                            }),
                                        ),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .id("topo-only-anom")
                                    .h(tokens::CONTROL_H_XS)
                                    .px(tokens::SPACE_2)
                                    .gap(tokens::SPACE_1)
                                    .items_center()
                                    .rounded(tokens::RADIUS_MD)
                                    .border_1()
                                    .border_color(if only_anom { pal.red_bd } else { pal.border })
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
                                            .text_color(if only_anom { pal.red } else { pal.muted })
                                            .child(self.t("topo.only_anomalies")),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .id("topo-inc-dns")
                                    .h(tokens::CONTROL_H_XS)
                                    .px(tokens::SPACE_2)
                                    .gap(tokens::SPACE_1)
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
                                    .text_color(if is_maximized { pal.primary } else { pal.muted })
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
                                    this.topology_open = false;
                                    cx.notify();
                                }),
                            )),
                    ),
            )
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
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.muted)
                            .truncate()
                            .child(SharedString::from(footer_summary)),
                    )
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .flex_shrink_0()
                            .child(
                                segmented_track(pal)
                                    .child(
                                        segmented_item(
                                            "topo-scope-all",
                                            self.t("topo.scope.all"),
                                            scope == TopologyScope::All,
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.scope = TopologyScope::All;
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(
                                        segmented_item(
                                            "topo-scope-filtered",
                                            self.t("topo.scope.filtered"),
                                            scope == TopologyScope::Filtered,
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.scope = TopologyScope::Filtered;
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .when(has_trace_scope, |tr| {
                                        tr.child(
                                            segmented_item(
                                                "topo-scope-trace",
                                                self.t("topo.scope.trace"),
                                                scope == TopologyScope::Trace,
                                                pal,
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _, cx| {
                                                    this.topology_state.scope =
                                                        TopologyScope::Trace;
                                                    this.topology_state.reset_viewport();
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                    }),
                            )
                            .child(
                                h_flex()
                                    .gap(tokens::SPACE_0_5)
                                    .items_center()
                                    .child(action_btn_ghost("topo-zoom-out", "−", pal).on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.topology_state.zoom = (this.topology_state.zoom
                                                - 0.15)
                                                .clamp(ZOOM_MIN, ZOOM_MAX);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(
                                        div()
                                            .w(px(40.))
                                            .text_center()
                                            .font_family(mono)
                                            .text_size(tokens::FONT_MICRO)
                                            .text_color(pal.muted)
                                            .child(SharedString::from(zoom_pct)),
                                    )
                                    .child(action_btn_ghost("topo-zoom-in", "+", pal).on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.topology_state.zoom = (this.topology_state.zoom
                                                + 0.15)
                                                .clamp(ZOOM_MIN, ZOOM_MAX);
                                            cx.notify();
                                        }),
                                    ))
                                    .child(
                                        action_btn_ghost(
                                            "topo-reset-view",
                                            self.t("topo.btn.reset"),
                                            pal,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, _, cx| {
                                                this.topology_state.reset_viewport();
                                                cx.notify();
                                            }),
                                        ),
                                    ),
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
                                            this.update_status =
                                                crate::i18n::tr("已复制拓扑 Mermaid 源码到剪贴板")
                                                    .to_string();
                                            cx.notify();
                                        }
                                    },
                                )),
                            ),
                    ),
            )
            // Edge & corner resize handles (8 directions)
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
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_nwse_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_topology_modal_resize(TopoResizeEdge::Se, ev, window, cx);
                        }),
                    )
                    .child(wf_icon_colored(
                        IconName::MoveDiagonal2,
                        tokens::ICON_XS,
                        pal.faint,
                    )),
            );

        overlay = overlay.child(card);

        if let Some(drag) = active_resize {
            let shield = div().id("topo-resize-shield").absolute().inset_0();
            let shield = match drag.edge {
                TopoResizeEdge::E | TopoResizeEdge::W => shield.cursor_ew_resize(),
                TopoResizeEdge::N | TopoResizeEdge::S => shield.cursor_ns_resize(),
                TopoResizeEdge::Se | TopoResizeEdge::Nw => shield.cursor_nwse_resize(),
                TopoResizeEdge::Ne | TopoResizeEdge::Sw => shield.cursor_nesw_resize(),
            };
            overlay = overlay.child(shield);
        }

        overlay
    }

    fn render_topology_edge_drawer(
        &self,
        edge: &TopologyEdge,
        pal: UiPalette,
        mono: SharedString,
        dark: bool,
        cx: &mut Context<Self>,
    ) -> gpui_kit::Div {
        let edge_for_filter = edge.clone();
        let edge_for_ai = edge.clone();
        let first_trace = edge.trace_ids.first().cloned();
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
                .border_1()
                .border_color(pal.border)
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
                            .child(SharedString::from(format!(
                                "{} → {}",
                                edge.source, edge.target
                            ))),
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
                            .child(pill_badge(
                                format!("{:.1}% err", edge.error_rate_pct),
                                sev_fg,
                                sev_bg,
                                sev_bd,
                            ))
                            .children(edge.observed_on_nodes.iter().map(|n| {
                                let (nfg, nbg, nbd) = node_badge_colors(node_color_index(n), dark);
                                pill_badge(n.clone(), nfg, nbg, nbd)
                            })),
                    ),
            )
            .child(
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
                        .border_1()
                        .border_color(pal.border)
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

        // Actions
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
                .when_some(first_trace, |col, tid| {
                    col.child(
                        action_btn_secondary(
                            "topo-edge-trace-btn",
                            self.t("topo.drawer.open_trace"),
                            false,
                            pal,
                        )
                        .w_full()
                        .on_click(cx.listener(
                            move |this, _, _window, cx| {
                                this.topology_open = false;
                                this.open_trace_waterfall(Some(tid.clone()), cx);
                            },
                        )),
                    )
                })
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
            .w(px(308.))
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

    fn render_topology_node_drawer(
        &self,
        node: &TopologyNode,
        graph: Option<&TopologyGraph>,
        pal: UiPalette,
        mono: SharedString,
        dark: bool,
        cx: &mut Context<Self>,
    ) -> gpui_kit::Div {
        let node_for_filter = node.clone();
        let (k_fg, k_bg, k_bd) = node_kind_accent(node.kind, pal);

        let connected_edges: Vec<&TopologyEdge> = graph
            .map(|g| {
                g.edges
                    .iter()
                    .filter(|e| e.source == node.id || e.target == node.id)
                    .collect()
            })
            .unwrap_or_default();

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
                            .child(pill_badge(node.kind.as_str(), k_fg, k_bg, k_bd))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(tokens::FONT_BODY)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(node.label.clone())),
                            ),
                    )
                    .when(!node.subtitle.is_empty(), |col| {
                        col.child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_MICRO)
                                .text_color(pal.muted)
                                .child(SharedString::from(node.subtitle.clone())),
                        )
                    })
                    .when(!node.observed_on_nodes.is_empty(), |col| {
                        col.child(h_flex().gap(tokens::SPACE_1).flex_wrap().children(
                            node.observed_on_nodes.iter().map(|n| {
                                let (nfg, nbg, nbd) = node_badge_colors(node_color_index(n), dark);
                                pill_badge(n.clone(), nfg, nbg, nbd)
                            }),
                        ))
                    }),
            )
            .child(
                h_flex()
                    .gap(tokens::SPACE_1_5)
                    .child(
                        v_flex()
                            .flex_1()
                            .p(tokens::SPACE_2)
                            .rounded(tokens::RADIUS_MD)
                            .border_1()
                            .border_color(pal.border)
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
                            .border_1()
                            .border_color(pal.border)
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

        if !connected_edges.is_empty() {
            let mut list = v_flex().gap(tokens::SPACE_1);
            for (ci, edge) in connected_edges.iter().take(10).enumerate() {
                let eid = edge.id.clone();
                let is_out = edge.source == node.id;
                let peer_label = if is_out {
                    format!("→ {}", edge.target)
                } else {
                    format!("← {}", edge.source)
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
                        .border_color(pal.border)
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

        v_flex()
            .w(px(308.))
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
