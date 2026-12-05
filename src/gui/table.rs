//! Shared column layout and header gestures for the live tables.

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};

use super::{autofilter, locale::Language, paint_sort_arrow};

pub(super) const MAX_COLUMN_WIDTH: f32 = 1200.0;
pub(super) const FIT_PADDING: f32 = 6.0;

pub(super) type Columns<C, const N: usize> = [(C, &'static str, f32, f32); N];

pub(super) struct ColumnLayout<const N: usize> {
    // Both widths and filters are indexed by column identity, not display position.
    pub widths: [f32; N],
    pub order: [usize; N],
    reset_widths: bool,
}

impl<const N: usize> ColumnLayout<N> {
    pub fn new(widths: [f32; N]) -> Self {
        Self {
            widths,
            order: std::array::from_fn(|i| i),
            reset_widths: false,
        }
    }

    fn move_column(&mut self, from: usize, to: usize) {
        if from < to {
            self.order[from..=to].rotate_left(1);
        } else if from > to {
            self.order[to..=from].rotate_right(1);
        } else {
            return;
        }
        // egui_extras stores widths by display position. Reapply them in the new order.
        self.reset_widths = true;
    }

    pub fn set_width(&mut self, index: usize, width: f32) {
        self.widths[index] = width;
        self.reset_widths = true;
    }

    pub fn builder<'a, C>(
        &mut self,
        ui: &'a mut egui::Ui,
        id: &str,
        columns: &Columns<C, N>,
    ) -> TableBuilder<'a> {
        let mut table = TableBuilder::new(ui)
            .id_salt(id)
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .auto_shrink(false);
        for i in self.order {
            table = table.column(
                Column::initial(self.widths[i])
                    .at_least(columns[i].3)
                    .at_most(MAX_COLUMN_WIDTH)
                    .clip(true),
            );
        }
        if std::mem::take(&mut self.reset_widths) {
            table.reset();
        }
        table
    }
}

pub(super) fn horizontal(
    ui: &mut egui::Ui,
    id: &str,
    widths: &[f32],
    show: impl FnOnce(&mut egui::Ui),
) {
    ui.scope(|ui| {
        // Solid bars give a visible hint that columns lie off-screen.
        ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
        let spacing = ui.spacing();
        let width = widths.iter().sum::<f32>()
            + widths.len() as f32 * spacing.item_spacing.x
            + spacing.scroll.allocated_width();
        let width = ui.available_width().max(width);
        egui::ScrollArea::horizontal()
            .id_salt(id)
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.set_width(width);
                show(ui);
            });
    });
}

pub(super) struct Headers<const N: usize> {
    pub filters: [Option<egui::Response>; N],
    pub sort: Option<usize>,
    pub fit: Option<usize>,
    rects: [egui::Rect; N],
    drag: Option<(usize, f32, bool)>,
    id: egui::Id,
}

impl<const N: usize> Headers<N> {
    pub fn new(ui: &egui::Ui, id: &str) -> Self {
        Self {
            filters: std::array::from_fn(|_| None),
            sort: None,
            fit: None,
            rects: [egui::Rect::NOTHING; N],
            drag: None,
            id: ui.scope_id().with(egui::IdSalt::new(id)),
        }
    }

    pub fn cell(
        &mut self,
        ui: &mut egui::Ui,
        position: usize,
        index: usize,
        title: &str,
        sorted: Option<bool>,
        filtered: bool,
        lang: Language,
    ) -> egui::Response {
        let s = ui.spacing().icon_width_inner;
        let cell = ui.max_rect();
        self.rects[position] = cell;
        let button_room = s + 2.0;
        let arrow_room = if sorted.is_some() { s + 2.0 } else { 0.0 };
        let heading = egui::Rect::from_min_max(
            cell.min,
            egui::pos2(cell.right() - button_room, cell.bottom()),
        );
        // Keep the label/arrow gesture separate from both the funnel and the resize handle.
        let resp = ui.interact(
            heading,
            self.id.with(("heading", index)),
            Sense::click_and_drag(),
        );
        if resp.hovered() {
            ui.painter()
                .rect_filled(heading, 2.0, ui.visuals().widgets.hovered.weak_bg_fill);
        }
        if resp.double_clicked() {
            self.fit = Some(index);
        } else if resp.clicked() {
            self.sort = Some(index);
        }
        let released = resp.drag_stopped();
        if resp.dragged() || released {
            if let Some(pointer) = ui.ctx().pointer_latest_pos() {
                ui.set_cursor_icon(egui::CursorIcon::Grabbing);
                self.drag = Some((position, pointer.x, released));
            }
        }
        ui.allocate_ui_with_layout(
            egui::vec2((heading.width() - arrow_room).max(0.0), cell.height()),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.add(
                    egui::Label::new(RichText::new(title).strong())
                        .selectable(false)
                        .truncate(),
                );
            },
        );
        if let Some(descending) = sorted {
            let at = egui::pos2(heading.right() - s * 0.6, cell.center().y);
            paint_sort_arrow(ui, at, s, descending);
        }
        let button = egui::Rect::from_center_size(
            egui::pos2(cell.right() - s * 0.5 - 1.0, cell.center().y),
            egui::vec2(s, s),
        );
        self.filters[index] = Some(autofilter::button(
            ui,
            button,
            self.id.with(("autofilter", index)),
            filtered,
            lang,
        ));
        resp
    }

    pub fn finish(&mut self, ui: &egui::Ui, layout: &mut ColumnLayout<N>) {
        for (position, index) in layout.order.into_iter().enumerate() {
            layout.widths[index] = self.rects[position].width();
            if ui
                .ctx()
                .read_response(self.id.with("resize_column").with(position))
                .is_some_and(|r| r.double_clicked())
            {
                self.fit = Some(index);
            }
        }
        if let Some((from, x, released)) = self.drag {
            // Cross a neighboring column's midpoint to insert on its far side.
            let to = self.rects.partition_point(|rect| rect.center().x < x);
            let to = if to > from { to - 1 } else { to };
            if to != from {
                let target = self.rects[to];
                let x = if to < from {
                    target.left()
                } else {
                    target.right()
                };
                ui.painter().vline(
                    x,
                    target.y_range(),
                    egui::Stroke::new(2.0, autofilter::accent(ui.visuals())),
                );
                if released {
                    layout.move_column(from, to);
                    ui.ctx().request_repaint();
                }
            }
        }
    }
}

pub(super) fn fit(content: f32, min: f32) -> f32 {
    (content + FIT_PADDING).ceil().clamp(min, MAX_COLUMN_WIDTH)
}

pub(super) fn header_width(ui: &egui::Ui, title: &str) -> f32 {
    text_width(ui, title.to_string(), egui::TextStyle::Body)
        + 2.0 * (ui.spacing().icon_width_inner + 2.0)
}

pub(super) fn text_width(ui: &egui::Ui, text: String, style: egui::TextStyle) -> f32 {
    ui.painter()
        .layout_no_wrap(text, style.resolve(ui.style()), egui::Color32::WHITE)
        .size()
        .x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_columns_shifts_neighbors_without_reassigning_widths() {
        let mut layout = ColumnLayout::new([50., 70., 120., 60.]);
        layout.move_column(0, 2);
        assert_eq!(layout.order, [1, 2, 0, 3]);
        assert!(std::mem::take(&mut layout.reset_widths));
        layout.move_column(3, 0);
        assert_eq!(layout.order, [3, 1, 2, 0]);
        assert!(std::mem::take(&mut layout.reset_widths));
        layout.move_column(1, 1);
        assert!(!layout.reset_widths);
        assert_eq!(
            layout.order.map(|i| layout.widths[i]),
            [60., 70., 120., 50.]
        );
    }
}
