//! Process-instance evidence from the current snapshot.

use eframe::egui::{self, Align, Layout, RichText};

use crate::model::{fmt_endpoint, Attribution, Source};

use super::locale::{tr, Language};
use super::ports::{bind_state, protocol};
use super::snapshot::{ident, Conn, Snapshot};
use super::{accent_color, lifecycle_color};

mod deep;
pub(super) use deep::Inspector;

const CHAIN_CONNECTOR: &str = "->";

pub(super) enum DetailAction {
    None,
    Close,
    Flows,
}

pub(super) fn details(
    ui: &mut egui::Ui,
    snap: &Snapshot,
    index: usize,
    flow: Option<&Conn>,
    lang: Language,
    inspector: &mut Inspector,
    hash_enabled: bool,
) -> DetailAction {
    let t = |en, ru| lang.text(en, ru);
    let mut action = DetailAction::None;
    ui.horizontal_wrapped(|ui| {
        ui.strong(t("Process details", "Сведения о процессе"));
        if ui
            .button(t("Process flows", "Соединения процесса"))
            .clicked()
        {
            action = DetailAction::Flows;
        }
        if ui
            .small_button("×")
            .on_hover_text(t("Close details", "Закрыть сведения"))
            .clicked()
        {
            action = DetailAction::Close;
        }
    });
    let node = &snap.procs[index];
    let p = &node.proc;
    ui.separator();
    inspector.select(Some(ident(p)));
    inspector.tabs(ui, lang);
    if matches!(action, DetailAction::Close) {
        return action;
    }
    inspector.update(ui.ctx(), p, &node.services);
    let alive = inspector.is_live(p);
    ui.heading(&p.name);
    if inspector.show_secondary(ui, p, lang) {
        return action;
    }
    egui::ScrollArea::vertical().id_salt(("details-overview", ident(p))).show(ui, |ui| {
        field(ui, "PID", &p.pid.to_string(), Some((t("Copy", "Копия"), t("Copy PID", "Копировать PID"))));
        field(ui, t("Executable", "Файл"), if p.path.is_empty() {
            t("Path unavailable", "Путь недоступен")
        } else { &p.path }, (!p.path.is_empty()).then_some((t("Copy", "Копия"), t("Copy executable path", "Копировать путь к файлу"))));
        detail_row(ui, t("Status", "Состояние"), None, |ui| {
            lifecycle(ui, alive, lang);
        });
        inspector.launch_fields(ui, p, lang, hash_enabled);
        if let Some(flow) = flow {
            section(ui, if flow.closed.is_some() {
                t("Closed connection", "Закрытое соединение")
            } else { t("Live connection", "Активное соединение") });
            field(ui, t("Protocol", "Протокол"), flow.key.proto_label(), None);
            field(ui, t("Local", "Локальный"), &flow.local, None);
            field(ui, t("Remote", "Удалённый"), &flow.remote, None);
            field(ui, t("Source", "Источник"), source_label(flow.source, lang), None);
            field(ui, t("Attribution", "Атрибуция"), attribution(flow.attribution, lang), None);
        }
        section(ui, t("Observed launch chain", "Наблюдаемая цепочка запуска"));
        let chain = launch_chain(snap, index);
        let root = &snap.procs[chain[0]].proc;
        if root.ppid != 0 {
            ui.weak(tr!(lang, "Parent PID {}: instance unavailable", "Родительский PID {}: экземпляр недоступен", root.ppid))
                .on_hover_text(t("The parent may have exited before it was observed or could not be inspected.",
                    "Родительский процесс мог завершиться до наблюдения или быть недоступен для проверки."));
        }
        for (pos, &i) in chain.iter().enumerate() {
            let ancestor = &snap.procs[i].proc;
            ui.horizontal_wrapped(|ui| {
                if pos != 0 {
                    ui.colored_label(accent_color(ui.visuals()), CHAIN_CONNECTOR);
                }
                let label = RichText::new(format!("{}  ({})", ancestor.name, ancestor.pid)).monospace();
                ui.label(if i == index { label.strong() } else { label });
                if !ancestor.is_alive() { lifecycle(ui, false, lang); }
            });
        }
        section(ui, t("Windows service evidence", "Данные о службах Windows"));
        inspector.services(ui, p, node.services.as_deref(), lang);

        let owner = ident(p);
        let mut binds = snap.binds.iter().filter(|b| b.proc.as_deref().is_some_and(|p| ident(p) == owner)).peekable();
        if binds.peek().is_some() {
            section(ui, t("Observed binds", "Наблюдаемые привязки"));
            ui.weak(tr!(lang, "Socket table · Attribution: {}", "Таблица сокетов · Атрибуция: {}", attribution(p.attribution, lang)));
            for b in binds {
                detail_row(ui, protocol(b.proto), None, |ui| {
                    ui.add(egui::Label::new(RichText::new(fmt_endpoint(&b.local)).monospace()).wrap());
                    ui.colored_label(ui.visuals().warn_fg_color, bind_state(b.proto, lang));
                });
            }
        }
    });
    action
}

pub(super) fn lifecycle(ui: &mut egui::Ui, alive: bool, lang: Language) {
    let text = if alive {
        lang.text("Live", "Активен")
    } else {
        lang.text("Exited", "Завершён")
    };
    ui.colored_label(lifecycle_color(ui.visuals(), alive), text);
}

pub(super) fn launch_chain(snap: &Snapshot, target: usize) -> Vec<usize> {
    let mut chain = vec![target];
    let mut parent = snap.procs[target].parent;
    while let Some(i) = parent {
        chain.push(i);
        parent = snap.procs[i].parent;
    }
    chain.reverse();
    chain
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(6.0);
    ui.separator();
    ui.strong(title);
}

fn detail_row<R>(
    ui: &mut egui::Ui,
    label: &str,
    copy: Option<(&str, &str, &str)>,
    value: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let key_width = (ui.available_width() * 0.42).min(112.0).floor();
    let column = Layout::top_down(Align::Min);
    // Measure both columns in this pass. A wrapped value must take up its full height
    // before the parent positions the next row, including when the panel is resized.
    ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
        ui.allocate_ui_with_layout(egui::vec2(key_width, 0.0), column, |ui| {
            ui.set_width(key_width);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("{label}:")).color(accent_color(ui.visuals())),
                )
                .wrap(),
            );
            if let Some((button, tip, text)) = copy {
                if ui.small_button(button).on_hover_text(tip).clicked() {
                    ui.ctx().copy_text(text.to_owned());
                }
            }
        });
        ui.vertical(value).inner
    })
}

fn field(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    copy: Option<(&str, &str)>,
) -> egui::InnerResponse<egui::Response> {
    detail_row(
        ui,
        label,
        copy.map(|(button, tip)| (button, tip, value)),
        |ui| ui.add(egui::Label::new(RichText::new(value).monospace()).wrap()),
    )
}

fn source_label(source: Source, lang: Language) -> &'static str {
    match source {
        Source::Etw => "ETW",
        Source::Poll => lang.text("Socket table", "Таблица сокетов"),
        Source::Snapshot => lang.text("Initial socket table", "Начальная таблица сокетов"),
    }
}

fn attribution(attribution: Attribution, lang: Language) -> &'static str {
    match attribution {
        Attribution::Exact => lang.text("Exact", "Точная"),
        Attribution::Inferred => lang.text("Inferred", "Косвенная"),
        Attribution::Exited => lang.text("Process exited", "Процесс завершился"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_value_fits_and_moves_the_next_row_down_after_resize() {
        let ctx = egui::Context::default();
        let path = format!(r"C:\Программы\{}\netattrib.exe", "LongDirectory".repeat(12));
        for width in [540.0, 220.0, 280.0] {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 600.0),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                let right = ui.available_rect_before_wrap().right();
                let single_line = ui.text_style_height(&egui::TextStyle::Monospace);
                let executable = field(ui, "Файл", &path, Some(("Копия", "Копировать путь")));
                let status = detail_row(ui, "Состояние", None, |ui| {
                    lifecycle(ui, true, Language::Russian)
                });
                assert!(executable.inner.rect.height() > single_line);
                assert!(executable.inner.rect.right() <= right + 1.0);
                assert!(status.response.rect.top() >= executable.inner.rect.bottom());
            });
            output.textures_delta.clear();
        }
    }

    #[test]
    fn launch_chain_connector_is_available_in_the_ui_font() {
        let mut output = egui::Context::default().run_ui(egui::RawInput::default(), |ui| {
            let font = egui::TextStyle::Body.resolve(ui.style());
            assert!(ui.fonts_mut(|fonts| fonts.has_glyphs(&font, CHAIN_CONNECTOR)));
        });
        output.textures_delta.clear();
    }
}
