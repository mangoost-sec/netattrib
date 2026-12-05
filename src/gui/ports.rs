//! Search and sort the snapshot's observed socket endpoints.

use std::{cmp::Ordering, net::SocketAddr};

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};

use super::locale::Language;
use super::snapshot::{ident, Conn, Ident, Snapshot};
use super::{accent_color, flow_color, investigation_menu, search_box, Investigate, RowRef};
use crate::model::{fmt_endpoint, Proto};
use crate::process::Process as Owner;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sort {
    Port,
    Protocol,
    Address,
    State,
    Pid,
    Process,
}

const COLUMNS: [(Sort, &str, f32); 6] = [
    (Sort::Port, "Port", 55.),
    (Sort::Protocol, "Protocol", 65.),
    (Sort::Address, "Address", 195.),
    (Sort::State, "State", 120.),
    (Sort::Pid, "PID", 65.),
    (Sort::Process, "Process", 130.),
];

pub(super) struct Ports {
    query: String,
    sort: Sort,
    descending: bool,
    menu_target: Option<(Ident, Option<RowRef>)>,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            query: String::new(),
            sort: Sort::Port,
            descending: false,
            menu_target: None,
        }
    }
}

struct Row<'a> {
    endpoint: SocketAddr,
    protocol: &'static str,
    state: &'static str,
    pid: u32,
    process: Option<&'a Owner>,
    flow: Option<&'a Conn>,
}

impl Row<'_> {
    fn name(&self) -> &str {
        self.process.map_or("", |p| &p.name)
    }

    fn target(&self) -> Option<(Ident, Option<RowRef>)> {
        Some((ident(self.process?), self.flow.map(RowRef::of)))
    }
}

impl Ports {
    fn select_sort(&mut self, column: Sort) {
        self.descending = self.sort == column && !self.descending;
        self.sort = column;
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        snap: &Snapshot,
        lang: Language,
    ) -> Option<Investigate> {
        let t = |en, ru| lang.text(en, ru);
        search_box(
            ui,
            &mut self.query,
            t("Filter by port digits…", "Фильтр по цифрам порта…"),
            220.0,
            lang,
        );
        ui.weak(t(
            "TCP listeners and UDP binds. Enter digits to also find matching local and remote connection endpoints.",
            "Прослушиваемые TCP-порты и привязки UDP. Введите цифры, чтобы также найти локальные и удалённые порты соединений.",
        ));
        let query = self.query.trim();
        if !query.bytes().all(|b| b.is_ascii_digit()) {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                t("Use digits only.", "Введите только цифры."),
            );
            return None;
        }
        let mut rows: Vec<_> = snap
            .binds
            .iter()
            .filter(|b| matches_port(b.local.port(), query))
            .map(|b| Row {
                endpoint: b.local,
                protocol: protocol(b.proto),
                state: bind_state(b.proto, lang),
                pid: b.pid,
                process: b.proc.as_deref(),
                flow: None,
            })
            .collect();
        if !query.is_empty() {
            for c in &snap.conns {
                // Show one row per matching endpoint, but never duplicate the same address.
                for (i, endpoint) in [c.key.local, c.key.remote].into_iter().enumerate() {
                    if (i == 0 || endpoint != c.key.local) && matches_port(endpoint.port(), query) {
                        rows.push(Row {
                            endpoint,
                            protocol: protocol(c.key.proto),
                            state: c.state,
                            pid: c.proc.pid,
                            process: Some(&c.proc),
                            flow: Some(c),
                        });
                    }
                }
            }
        }
        if rows.is_empty() {
            ui.weak(t(
                "No observed endpoints match.",
                "Подходящих конечных точек не найдено.",
            ));
        }
        rows.sort_unstable_by(|a, b| compare_rows(a, b, self.sort, self.descending));

        let row_h = ui.spacing().interact_size.y;
        let mut action = None;
        let mut sort_by = None;
        egui::ScrollArea::horizontal()
            .id_salt("port-results")
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.style_mut().interaction.selectable_labels = false;
                let width = COLUMNS.iter().map(|(_, _, w)| w).sum::<f32>()
                    + COLUMNS.len() as f32 * ui.spacing().item_spacing.x
                    + ui.spacing().scroll.allocated_width();
                ui.set_width(ui.available_width().max(width));
                let mut table = TableBuilder::new(ui)
                    .striped(true)
                    .sense(Sense::click())
                    .cell_layout(Layout::left_to_right(Align::Center));
                for (_, _, width) in COLUMNS {
                    table = table.column(Column::exact(width).clip(true));
                }
                table
                    .header(row_h, |mut header| {
                        for (col, title, _) in COLUMNS {
                            header.col(|ui| {
                                // Own the full hit area with a widget ID local to this cell.
                                // The table's enclosing cell response can lose the click.
                                let cell = ui.max_rect();
                                let response = ui
                                    .interact(cell, ui.scope_id().with("sort"), Sense::click())
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                if response.hovered() {
                                    ui.painter().rect_filled(
                                        cell,
                                        2.0,
                                        ui.visuals().widgets.hovered.weak_bg_fill,
                                    );
                                }
                                ui.strong(title);
                                if col == self.sort {
                                    let at = egui::pos2(cell.right() - 6.0, cell.center().y);
                                    super::paint_sort_arrow(ui, at, 8.0, self.descending);
                                }
                                if response.clicked() {
                                    sort_by = Some(col);
                                }
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(row_h, rows.len(), |mut row| {
                            let data = &rows[row.index()];
                            let numbered = |ui: &mut egui::Ui, value: u32| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.monospace(if value == 0 {
                                        "—".into()
                                    } else {
                                        value.to_string()
                                    });
                                });
                            };
                            row.col(|ui| numbered(ui, u32::from(data.endpoint.port())));
                            row.col(|ui| {
                                ui.label(data.protocol);
                            });
                            row.col(|ui| {
                                let text = address_text(data.endpoint);
                                let endpoint = fmt_endpoint(&data.endpoint);
                                let side = data.flow.map(|c| {
                                    if data.endpoint == c.key.local {
                                        t("Local endpoint", "Локальная точка")
                                    } else {
                                        t("Remote endpoint", "Удалённая точка")
                                    }
                                });
                                ui.add(
                                    egui::Label::new(RichText::new(&text).monospace())
                                        .selectable(false)
                                        .truncate(),
                                )
                                .on_hover_text(side.map_or_else(
                                    || endpoint.clone(),
                                    |side| format!("{side}: {endpoint}"),
                                ));
                            });
                            row.col(|ui| {
                                let v = ui.visuals();
                                let color = data.flow.map_or(v.warn_fg_color, |c| {
                                    flow_color(v, c).unwrap_or_else(|| v.text_color())
                                });
                                ui.colored_label(color, data.state);
                            });
                            row.col(|ui| numbered(ui, data.pid));
                            row.col(|ui| {
                                let text = data.process.map_or_else(
                                    || RichText::new(t("Unavailable", "Недоступен")).weak(),
                                    |p| RichText::new(&p.name).color(accent_color(ui.visuals())),
                                );
                                ui.add(egui::Label::new(text).selectable(false).truncate());
                            });
                            let response = row.response();
                            if response.clicked() {
                                action = data
                                    .target()
                                    .map(|(id, flow)| Investigate::Details(id, flow));
                            }
                            if response.secondary_clicked() {
                                self.menu_target = data.target();
                            }
                            response.context_menu(|ui| {
                                // The row at this index can move while the menu is open.
                                let Some((id, flow)) = &self.menu_target else {
                                    ui.weak(t("Owner unavailable", "Владелец неизвестен"));
                                    return;
                                };
                                if let Some(&i) = snap.index.get(id) {
                                    action = investigation_menu(
                                        ui,
                                        &snap.procs[i].proc,
                                        flow.clone(),
                                        lang,
                                    );
                                } else {
                                    ui.weak(t(
                                        "Process instance no longer available",
                                        "Экземпляр процесса больше недоступен",
                                    ));
                                }
                            });
                        });
                    });
            });
        if let Some(col) = sort_by {
            self.select_sort(col);
            ui.ctx().request_repaint();
        }
        action
    }
}

fn compare_rows(a: &Row<'_>, b: &Row<'_>, sort: Sort, descending: bool) -> Ordering {
    let address_key = |row: &Row<'_>| {
        let scope = match row.endpoint {
            SocketAddr::V4(_) => 0,
            SocketAddr::V6(v6) => v6.scope_id(),
        };
        (row.endpoint.ip(), scope)
    };
    let order = match sort {
        Sort::Port => a.endpoint.port().cmp(&b.endpoint.port()),
        Sort::Protocol => a.protocol.cmp(b.protocol),
        Sort::Address => address_key(a).cmp(&address_key(b)),
        Sort::State => a.state.cmp(b.state),
        Sort::Pid => a.pid.cmp(&b.pid),
        Sort::Process => a.name().cmp(b.name()),
    };
    // Keep ties in the same order in either direction, independent of snapshot order.
    let identity = |row: &Row<'_>| {
        (
            row.endpoint,
            row.pid,
            row.process.map(|p| p.create_time),
            row.flow
                .map(|c| (c.key.local, c.key.remote, c.first_seen, c.closed)),
        )
    };
    (if descending { order.reverse() } else { order })
        .then_with(|| a.protocol.cmp(b.protocol))
        .then_with(|| identity(a).cmp(&identity(b)))
        .then_with(|| a.state.cmp(b.state))
        .then_with(|| a.name().cmp(b.name()))
}

fn matches_port(port: u16, query: &str) -> bool {
    query.is_empty() || port.to_string().contains(query)
}

fn address_text(endpoint: SocketAddr) -> String {
    match endpoint {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => format!("{}%{}", v6.ip(), v6.scope_id()),
        _ => endpoint.ip().to_string(),
    }
}

pub(super) fn protocol(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "TCP",
        Proto::Udp => "UDP",
    }
}

pub(super) fn bind_state(proto: Proto, lang: Language) -> &'static str {
    match proto {
        Proto::Tcp => lang.text("Listening", "Прослушивание"),
        Proto::Udp => lang.text("Bound", "Привязан"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(endpoint: &str, pid: u32, protocol: &'static str, state: &'static str) -> Row<'static> {
        Row {
            endpoint: endpoint.parse().unwrap(),
            pid,
            protocol,
            state,
            process: None,
            flow: None,
        }
    }

    #[test]
    fn port_and_pid_use_numeric_order() {
        let a = row("127.0.0.1:80", 4124, "TCP", "Listening");
        let b = row("127.0.0.1:443", 4, "TCP", "Listening");
        assert_eq!(compare_rows(&a, &b, Sort::Port, false), Ordering::Less);
        assert_eq!(compare_rows(&a, &b, Sort::Port, true), Ordering::Greater);
        assert_eq!(compare_rows(&a, &b, Sort::Pid, false), Ordering::Greater);
        assert_eq!(compare_rows(&a, &b, Sort::Pid, true), Ordering::Less);
    }

    #[test]
    fn text_and_address_columns_use_their_own_keys() {
        let a = row("10.0.0.2:443", 1, "UDP", "Bound");
        let b = row("10.0.0.10:80", 2, "TCP", "Listening");
        assert_eq!(
            compare_rows(&a, &b, Sort::Protocol, false),
            Ordering::Greater
        );
        assert_eq!(compare_rows(&a, &b, Sort::State, false), Ordering::Less);
        assert_eq!(compare_rows(&a, &b, Sort::Address, false), Ordering::Less);

        let a = row("[fe80::1%2]:443", 1, "TCP", "Listening");
        let b = row("[fe80::1%10]:80", 2, "TCP", "Listening");
        assert_eq!(compare_rows(&a, &b, Sort::Address, false), Ordering::Less);
    }

    #[test]
    fn ties_keep_the_same_order_across_refreshes_and_directions() {
        let sorted = |input: [usize; 3], descending| {
            let rows = [
                row("10.0.0.2:443", 8, "TCP", "Listening"),
                row("10.0.0.2:443", 4, "TCP", "Listening"),
                row("10.0.0.1:443", 8, "TCP", "Listening"),
            ];
            let mut input = input;
            input.sort_unstable_by(|&a, &b| {
                compare_rows(&rows[a], &rows[b], Sort::Port, descending)
            });
            input
        };
        assert_eq!(sorted([0, 1, 2], false), [2, 1, 0]);
        assert_eq!(sorted([1, 2, 0], true), [2, 1, 0]);
    }

    #[test]
    fn all_headers_sort_on_click_including_whitespace_and_toggle_direction() {
        use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect};

        let ctx = egui::Context::default();
        let mut ports = Ports::default();
        let snap = Snapshot::default();
        let header_cells = |output: &egui::FullOutput, title| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == title => Some(shape.clip_rect),
                    _ => None,
                })
                .expect("header rendered")
        };
        let mut frame = |events| {
            let mut output = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(900.0, 420.0))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    ports.show(ui, &snap, Language::English);
                },
            );
            output.textures_delta.clear();
            (output, ports.sort, ports.descending)
        };
        let (output, _, _) = frame(vec![]);
        for (col, title, _) in COLUMNS {
            let cell = header_cells(&output, title);
            for (pos, descending) in [
                (
                    egui::pos2(cell.right() - 3.0, cell.center().y),
                    col == Sort::Port,
                ),
                (
                    egui::pos2(cell.left() + 4.0, cell.center().y),
                    col != Sort::Port,
                ),
            ] {
                let button = |pressed| Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                };
                frame(vec![Event::PointerMoved(pos), button(true)]);
                let (_, active, direction) = frame(vec![button(false)]);
                assert_eq!((active, direction), (col, descending));
            }
        }
    }

    #[test]
    fn address_column_omits_port_but_keeps_ipv6_scope() {
        for (endpoint, address) in [
            ("0.0.0.0:135", "0.0.0.0"),
            ("[::]:443", "::"),
            ("[fe80::1%12]:5010", "fe80::1%12"),
        ] {
            assert_eq!(address_text(endpoint.parse().unwrap()), address);
        }
    }

    #[test]
    fn port_queries_match_digits_anywhere() {
        for port in [135, 1080, 5010] {
            assert!(matches_port(port, "1"));
        }
        assert!(matches_port(5010, "010"));
        assert!(matches_port(443, ""));
        assert!(!matches_port(443, "1"));
    }
}
