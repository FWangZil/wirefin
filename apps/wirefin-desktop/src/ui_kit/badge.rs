use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{AnyView, App, Div, FontWeight, Hsla, SharedString, Window, div, px, relative};

use crate::ui_tokens::{UiPalette, tokens};

/// Standard 6×6px circular status dot.
pub fn status_dot(color: Hsla) -> Div {
    div().size(px(6.)).flex_shrink_0().rounded_full().bg(color)
}

/// Compact semantic badge (`FONT_MICRO` 10px, `RADIUS_SM` 4px).
#[allow(dead_code)]
pub fn pill_badge(label: impl Into<SharedString>, fg: Hsla, bg: Hsla, border: Hsla) -> Div {
    div()
        .flex_shrink_0()
        .whitespace_nowrap()
        .px(tokens::SPACE_1_5)
        .py(tokens::SPACE_0_5)
        .rounded(tokens::RADIUS_SM)
        .border_1()
        .border_color(border)
        .bg(bg)
        .text_size(tokens::FONT_MICRO)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(fg)
        .child(label.into())
}

/// Compact macOS HIG-aligned help tooltip (`TOOLTIP_HELP_W` wrapped, `FONT_CAPTION` 11px).
///
/// Splits multi-line tip text on `\n`, bolding short `Key：` / `Key: ` prefixes (or the
/// first line when plain prose) so help popovers stay tight, proportional, and legible
/// without spilling across the modal.
pub fn wf_help_tooltip(
    text: impl Into<SharedString>,
    pal: UiPalette,
    window: &mut Window,
    cx: &mut App,
) -> AnyView {
    let raw: SharedString = text.into();
    let lines: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    let has_kv_prefix = lines.iter().any(|l| split_tip_prefix(l).is_some());

    Tooltip::element(move |_, _| {
        let mut col = v_flex().w(tokens::TOOLTIP_HELP_W).gap(tokens::SPACE_1);
        for (idx, line) in lines.iter().enumerate() {
            if let Some((prefix, rest)) = split_tip_prefix(line) {
                col = col.child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .items_start()
                        .gap(tokens::SPACE_1)
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(tokens::FONT_CAPTION)
                                .font_weight(FontWeight::SEMIBOLD)
                                .line_height(relative(1.4))
                                .text_color(pal.fg)
                                .child(SharedString::from(prefix.to_string())),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .whitespace_normal()
                                .text_size(tokens::FONT_CAPTION)
                                .line_height(relative(1.4))
                                .text_color(pal.muted)
                                .child(SharedString::from(rest.to_string())),
                        ),
                );
            } else {
                let is_lead = !has_kv_prefix && idx == 0 && lines.len() > 1;
                col = col.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .whitespace_normal()
                        .text_size(tokens::FONT_CAPTION)
                        .font_weight(if is_lead {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        })
                        .line_height(relative(1.4))
                        .text_color(if is_lead { pal.fg } else { pal.muted })
                        .child(SharedString::from(line.clone())),
                );
            }
        }
        col
    })
    .m(tokens::SPACE_1_5)
    .px(tokens::SPACE_2)
    .py(tokens::SPACE_1_5)
    .rounded(tokens::RADIUS_MD)
    .bg(pal.elevated)
    .border_color(pal.border_strong)
    .text_color(pal.fg)
    .text_size(tokens::FONT_CAPTION)
    .build(window, cx)
}

fn split_tip_prefix(line: &str) -> Option<(&str, &str)> {
    if let Some((head, tail)) = line.split_once('：')
        && head.chars().count() <= 8
        && !tail.trim().is_empty()
    {
        return Some((head.trim(), tail.trim()));
    }
    if let Some((head, tail)) = line.split_once(": ")
        && head.chars().count() <= 8
        && !tail.trim().is_empty()
    {
        return Some((head.trim(), tail.trim()));
    }
    None
}

/// Keyboard shortcut cap (`FONT_MICRO` 10px Mono, `RADIUS_XS` 3px).
pub fn kbd_cap(key: impl Into<SharedString>, mono: SharedString, pal: UiPalette) -> Div {
    h_flex()
        .px(tokens::SPACE_1_5)
        .py(px(1.))
        .rounded(tokens::RADIUS_XS)
        .border_1()
        .border_color(pal.border)
        .bg(pal.workspace)
        .font_family(mono)
        .text_size(tokens::FONT_MICRO)
        .text_color(pal.muted)
        .child(key.into())
}
