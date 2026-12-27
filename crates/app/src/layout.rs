//! Shared egui layout helpers that prevent multi-frame resizing feedback loops.
//!
//! Several egui widgets measure `ui.available_size_before_wrap()` and feed that back into
//! the enclosing container's size on the next frame:
//! - `ui.separator()` inside a horizontal layout allocates `available_height()`, which
//!   inside an auto-sized `egui::Modal` includes any footer rendered below the row,
//!   growing the modal by the footer's height on every single repaint forever.
//! - `ScrollArea::vertical().max_height(h)` above a footer inside an auto-sized
//!   `egui::Modal` shrinks to `available_height()` on the first frame, then creeps taller
//!   by the footer's height each frame until reaching `h`.
//! - Hardcoded pixel subtractions like `available_width() - 70.0` or
//!   `available_height() - 36.0` overflow whenever the sibling control or footer is wider
//!   or taller than guessed, widening/heightening resizable panels and windows on every
//!   repaint.

use eframe::egui;
use std::hash::Hash;

/// Lays out side-by-side top-aligned columns separated by vertical divider lines without
/// calling `ui.separator()` (which claims `available_height()` and causes endless vertical
/// growth in auto-sized `egui::Modal`s).
///
/// Each call to [`ColumnDividers::divider`] reserves only horizontal space (zero height);
/// once the columns finish laying out, vertical divider lines are painted using the row's
/// actual content height.
pub struct ColumnDividers {
    xs: Vec<f32>,
}

impl ColumnDividers {
    /// Renders a `horizontal_top` row of columns and paints vertical divider lines for
    /// every [`Self::divider`] slot recorded inside `add_contents`.
    pub fn show(
        ui: &mut egui::Ui,
        add_contents: impl FnOnce(&mut egui::Ui, &mut Self),
    ) -> egui::Response {
        let mut dividers = Self { xs: Vec::new() };
        let resp = ui.horizontal_top(|ui| {
            add_contents(ui, &mut dividers);
        });
        let y_range = resp.response.rect.y_range();
        let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
        let painter = ui.painter();
        for x in dividers.xs {
            painter.vline(x, y_range, stroke);
        }
        resp.response
    }

    /// Reserves horizontal space for a vertical divider without claiming vertical height.
    pub fn divider(&mut self, ui: &mut egui::Ui) {
        let width = ui.spacing().item_spacing.x.max(6.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 0.0), egui::Sense::hover());
        self.xs.push(rect.center().x);
    }
}

/// Builds a vertical `ScrollArea` safe to place above a footer inside an auto-sized
/// `egui::Modal`.
///
/// Clamps `max_height` to the viewport and sets `min_scrolled_height` to the same cap so
/// tall content settles on the first frame instead of creeping upward against the footer,
/// while `auto_shrink([false, true])` still lets short content stay compact.
pub fn modal_scroll_area(
    ui: &egui::Ui,
    id_salt: impl Hash + std::fmt::Debug,
    max_height: f32,
) -> egui::ScrollArea {
    let viewport_h = ui.ctx().content_rect().height();
    let viewport_cap = if viewport_h.is_finite() && viewport_h > 0.0 {
        (viewport_h - 180.0).max(160.0)
    } else {
        max_height
    };
    let capped = max_height.min(viewport_cap);
    egui::ScrollArea::vertical()
        .id_salt(id_salt)
        .max_height(capped)
        .min_scrolled_height(capped)
        .auto_shrink([false, true])
}

/// Lays out a scrollable body above a footer inside a resizable `egui::Window` or panel
/// without hardcoded pixel reservations.
///
/// Draws into a child `Ui` pinned and clipped to `ui.available_rect_before_wrap()`,
/// placing `footer` at the bottom first (in a `bottom_up` layout) and giving the exact
/// remaining height to `body`. Because the parent allocation never exceeds the allotted
/// rect, the enclosing resizable container cannot creep taller on repaints even if the
/// footer wraps or UI scaling changes.
pub fn body_with_footer(
    ui: &mut egui::Ui,
    footer: impl FnOnce(&mut egui::Ui),
    body: impl FnOnce(&mut egui::Ui, f32),
) {
    let allotted = ui.available_rect_before_wrap();
    ui.allocate_rect(allotted, egui::Sense::hover());
    let mut pinned = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(allotted)
            .layout(egui::Layout::bottom_up(egui::Align::Min)),
    );
    pinned.set_clip_rect(allotted.intersect(ui.clip_rect()));
    footer(&mut pinned);
    let body_rect = pinned.available_rect_before_wrap();
    let body_height = body_rect.height().max(40.0);
    let mut body_ui = pinned.new_child(
        egui::UiBuilder::new()
            .max_rect(body_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    body_ui.set_clip_rect(body_rect.intersect(pinned.clip_rect()));
    body(&mut body_ui, body_height);
}

/// Lays out a single row with a trailing control (for example a Send/Connect button) on
/// the right and a flexible primary control (for example a `TextEdit`) filling the exact
/// remaining width on the left, without guessed pixel subtractions.
pub fn trailing_control_row<R>(
    ui: &mut egui::Ui,
    trailing: impl FnOnce(&mut egui::Ui),
    leading: impl FnOnce(&mut egui::Ui, f32) -> R,
) -> R {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            trailing(ui);
            let remaining = ui.available_width().max(40.0);
            leading(ui, remaining)
        })
        .inner
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: egui::Vec2 = egui::Vec2::new(1000.0, 700.0);

    fn run_frames(id: egui::Id, mut draw: impl FnMut(&egui::Context)) -> Vec<egui::Vec2> {
        let ctx = egui::Context::default();
        let mut time = 0.0;
        let mut sizes = Vec::new();
        for _ in 0..15 {
            time += 0.05;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, SCREEN)),
                time: Some(time),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |_| {
                draw(&ctx);
            });
            out.textures_delta.clear();
            let rect = ctx
                .memory(|m| m.area_rect(id))
                .expect("modal/window area rect should exist");
            sizes.push(rect.size());
        }
        sizes
    }

    #[test]
    fn column_dividers_in_modal_with_footer_never_grows() {
        let id = egui::Id::NULL.with("test_col_dividers_modal");
        let sizes = run_frames(id, |ctx| {
            egui::Modal::new(id).show(ctx, |ui| {
                ui.set_width(500.0);
                ui.heading("Header");
                ui.separator();
                ColumnDividers::show(ui, |ui, cols| {
                    ui.vertical(|ui| {
                        ui.set_width(200.0);
                        ui.label("Left column");
                    });
                    cols.divider(ui);
                    ui.vertical(|ui| {
                        ui.set_width(250.0);
                        ui.label("Right column");
                    });
                });
                ui.separator();
                ui.horizontal(|ui| {
                    let _ = ui.button("Save");
                    let _ = ui.button("Cancel");
                });
            });
        });
        let baseline = sizes[2];
        for (i, s) in sizes.iter().enumerate().skip(3) {
            assert!(
                (s.x - baseline.x).abs() <= 0.5 && (s.y - baseline.y).abs() <= 0.5,
                "frame {i} grew from {baseline:?} to {s:?}"
            );
        }
    }

    #[test]
    fn modal_scroll_area_above_footer_settles_without_creep() {
        let id = egui::Id::NULL.with("test_modal_scroll");
        let sizes = run_frames(id, |ctx| {
            egui::Modal::new(id).show(ctx, |ui| {
                ui.set_width(420.0);
                ui.heading("Scrollable Modal");
                modal_scroll_area(ui, "test_scroll_body", 400.0).show(ui, |ui| {
                    for i in 0..40 {
                        ui.label(format!("Row {i}"));
                    }
                });
                ui.horizontal(|ui| {
                    let _ = ui.button("OK");
                    let _ = ui.button("Cancel");
                });
            });
        });
        let baseline = sizes[1];
        for (i, s) in sizes.iter().enumerate().skip(2) {
            assert!(
                (s.x - baseline.x).abs() <= 0.5 && (s.y - baseline.y).abs() <= 0.5,
                "frame {i} crept from {baseline:?} to {s:?}"
            );
        }
    }

    #[test]
    fn body_with_footer_in_resizable_window_handles_wrapping_footer() {
        let id = egui::Id::NULL.with("test_body_footer_win");
        let sizes = run_frames(id, |ctx| {
            egui::Window::new("BodyFooterTest")
                .id(id)
                .resizable(true)
                .default_width(360.0)
                .default_height(260.0)
                .show(ctx, |ui| {
                    body_with_footer(
                        ui,
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                let _ = ui.button("Save");
                                let _ = ui.button("Cancel");
                                ui.label("A deliberately long notice that wraps across multiple lines inside the footer to verify the window never creeps taller.");
                            });
                            ui.separator();
                        },
                        |ui, height| {
                            egui::ScrollArea::vertical()
                                .id_salt("bf_body")
                                .max_height(height)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    for i in 0..30 {
                                        ui.label(format!("Item {i}"));
                                    }
                                });
                        },
                    );
                });
        });
        let baseline = sizes[2];
        for (i, s) in sizes.iter().enumerate().skip(3) {
            assert!(
                (s.x - baseline.x).abs() <= 0.5 && (s.y - baseline.y).abs() <= 0.5,
                "frame {i} grew from {baseline:?} to {s:?}"
            );
        }
    }
}
