//! Filter and sort the snapshot's observed socket endpoints.

use std::{cmp::Ordering, net::SocketAddr};

use eframe::egui::{self, Align, Layout, RichText};

use super::autofilter::{self, ColumnFilter};
use super::locale::Language;
use super::snapshot::{ident, Conn, Ident, Snapshot};
use super::table::{self, ColumnLayout, Columns, Headers};
use super::{accent_color, flow_color, investigation_menu, Investigate, RowRef};
use crate::model::{fmt_endpoint, Proto};
use crate::process::Process as Owner;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Col {
    Port,
    Protocol,
    Address,
    State,
    Pid,
    Process,
}

const COLUMNS: Columns<Col, 6> = [
    (Col::Port, "Port", 65., 45.),
    (Col::Protocol, "Protocol", 85., 55.),
    (Col::Address, "Address", 195., 65.),
    (Col::State, "State", 120., 60.),
    (Col::Pid, "PID", 65., 45.),
    (Col::Process, "Process", 145., 65.),
];
const TABLE_ID: &str = "ports-table";
type Filters = [ColumnFilter; COLUMNS.len()];

impl Col {
    fn numeric(self) -> bool {
        matches!(self, Self::Port | Self::Pid)
    }
}

pub(super) struct Ports {
    columns: ColumnLayout<{ COLUMNS.len() }>,
    filters: Filters,
    sort: Col,
    descending: bool,
    sort_undo: Option<(Col, Col, bool)>,
    menu_target: Option<(Ident, Option<RowRef>)>,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            columns: ColumnLayout::new(COLUMNS.map(|(_, _, initial, _)| initial)),
            filters: Filters::default(),
            sort: Col::Port,
            descending: false,
            sort_undo: None,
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
        self.process.map_or(autofilter::MISSING_OWNER, |p| &p.name)
    }

    fn target(&self) -> Option<(Ident, Option<RowRef>)> {
        Some((ident(self.process?), self.flow.map(RowRef::of)))
    }

    fn text(&self, col: Col) -> String {
        match col {
            Col::Port => number_text(self.endpoint.port().into()),
            Col::Protocol => self.protocol.into(),
            Col::Address => address_text(self.endpoint),
            Col::State => self.state.into(),
            Col::Pid => number_text(self.pid),
            Col::Process => self.name().into(),
        }
    }
}

impl Ports {
    fn select_sort(&mut self, column: Col) {
        self.sort_undo = Some((column, self.sort, self.descending));
        self.descending = self.sort == column && !self.descending;
        self.sort = column;
    }

    pub fn clear_state_filter(&mut self) {
        let i = COLUMNS
            .iter()
            .position(|&(col, ..)| col == Col::State)
            .unwrap();
        self.filters[i] = ColumnFilter::default();
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        snap: &Snapshot,
        lang: Language,
    ) -> Option<Investigate> {
        let t = |en, ru| lang.text(en, ru);
        ui.weak(lang.port_lookup_hint());
        if self.filters.iter().any(ColumnFilter::is_active)
            && ui.button(t("Clear filters", "Сбросить фильтры")).clicked()
        {
            self.filters = Filters::default();
        }
        let endpoints = observed_endpoints(snap, lang);
        let mut rows: Vec<_> = matching_rows(&endpoints, &self.filters, None, lang).collect();
        if rows.is_empty() {
            ui.weak(t(
                "No observed endpoints match.",
                "Подходящих конечных точек не найдено.",
            ));
        }
        rows.sort_unstable_by(|a, b| compare_rows(a, b, self.sort, self.descending));

        let row_h = ui.spacing().interact_size.y;
        let mut action = None;
        let order = self.columns.order;
        let widths = self.columns.widths;
        table::horizontal(ui, "port-results", &widths, |ui| {
            let mut headers = Headers::new(ui, TABLE_ID);
            self.columns
                .builder(ui, TABLE_ID, &COLUMNS)
                .header(row_h, |mut header| {
                    for (position, i) in order.into_iter().enumerate() {
                        let (col, title, ..) = COLUMNS[i];
                        header.col(|ui| {
                            headers.cell(
                                ui,
                                position,
                                i,
                                title,
                                (col == self.sort).then_some(self.descending),
                                self.filters[i].is_active(),
                                lang,
                            );
                        });
                    }
                })
                .body(|body| {
                    body.rows(row_h, rows.len(), |mut row| {
                        let data = &rows[row.index()];
                        for i in order {
                            row.col(|ui| match COLUMNS[i].0 {
                                col @ (Col::Port | Col::Pid) => {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(data.text(col)).monospace(),
                                            )
                                            .selectable(false),
                                        );
                                    });
                                }
                                Col::Protocol => {
                                    ui.add(egui::Label::new(data.protocol).selectable(false));
                                }
                                Col::Address => {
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
                                    .on_hover_text(
                                        side.map_or_else(
                                            || endpoint.clone(),
                                            |side| format!("{side}: {endpoint}"),
                                        ),
                                    );
                                }
                                Col::State => {
                                    let v = ui.visuals();
                                    let color = data.flow.map_or(v.warn_fg_color, |c| {
                                        flow_color(v, c).unwrap_or_else(|| v.text_color())
                                    });
                                    ui.add(
                                        egui::Label::new(RichText::new(data.state).color(color))
                                            .selectable(false)
                                            .truncate(),
                                    );
                                }
                                Col::Process => {
                                    let text = data.process.map_or_else(
                                        || {
                                            RichText::new(autofilter::value_label(
                                                data.name(),
                                                lang,
                                            ))
                                            .weak()
                                        },
                                        |p| {
                                            RichText::new(&p.name).color(accent_color(ui.visuals()))
                                        },
                                    );
                                    ui.add(egui::Label::new(text).selectable(false).truncate());
                                }
                            });
                        }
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
                                action =
                                    investigation_menu(ui, &snap.procs[i].proc, flow.clone(), lang);
                            } else {
                                ui.weak(t(
                                    "Process instance no longer available",
                                    "Экземпляр процесса больше недоступен",
                                ));
                            }
                        });
                    });
                });
            headers.finish(ui, &mut self.columns);
            if let Some(i) = headers.fit {
                let (col, title, _, min) = COLUMNS[i];
                if let Some((clicked, sort, descending)) = self.sort_undo.take() {
                    if clicked == col {
                        (self.sort, self.descending) = (sort, descending);
                    }
                }
                let style = if col.numeric() || col == Col::Address {
                    egui::TextStyle::Monospace
                } else {
                    egui::TextStyle::Body
                };
                let width = rows
                    .iter()
                    .map(|row| {
                        table::text_width(
                            ui,
                            autofilter::value_label(&row.text(col), lang).to_owned(),
                            style.clone(),
                        )
                    })
                    .fold(table::header_width(ui, title), f32::max);
                self.columns.set_width(i, table::fit(width, min));
                ui.ctx().request_repaint();
            }
            if let Some(i) = headers.sort {
                self.select_sort(COLUMNS[i].0);
                ui.ctx().request_repaint();
            }
            for (i, button) in headers.filters.into_iter().enumerate() {
                if let Some(button) = button {
                    autofilter::show(&button, |ui, just_opened| {
                        let (_, title, ..) = COLUMNS[i];
                        let values = column_values(&endpoints, &self.filters, i, lang);
                        if autofilter::popup(
                            ui,
                            title,
                            &mut self.filters[i],
                            Some(&values),
                            just_opened,
                            lang,
                        ) {
                            ui.ctx().request_repaint();
                        }
                    });
                }
            }
        });
        action
    }
}

fn compare_rows(a: &Row<'_>, b: &Row<'_>, sort: Col, descending: bool) -> Ordering {
    let order = match sort {
        Col::Port => a.endpoint.port().cmp(&b.endpoint.port()),
        Col::Protocol => a.protocol.cmp(b.protocol),
        Col::Address => address_key(a.endpoint).cmp(&address_key(b.endpoint)),
        Col::State => a.state.cmp(b.state),
        Col::Pid => a.pid.cmp(&b.pid),
        Col::Process => a.name().cmp(b.name()),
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

fn observed_endpoints(snap: &Snapshot, lang: Language) -> Vec<Row<'_>> {
    let mut rows: Vec<_> = snap
        .binds
        .iter()
        .map(|b| Row {
            endpoint: b.local,
            protocol: protocol(b.proto),
            state: bind_state(b.proto, lang),
            pid: b.pid,
            process: b.proc.as_deref(),
            flow: None,
        })
        .collect();
    for c in &snap.conns {
        let local = c.key.local;
        let remote = c.key.remote;
        // A missing remote is not an observed socket, and identical ends need only one row.
        for endpoint in [
            Some(local),
            (remote != local && !remote.ip().is_unspecified()).then_some(remote),
        ]
        .into_iter()
        .flatten()
        {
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
    rows
}

fn matching_rows<'a, 'f>(
    rows: &'a [Row<'a>],
    filters: &'f Filters,
    skip: Option<usize>,
    lang: Language,
) -> impl Iterator<Item = &'a Row<'a>> + use<'a, 'f> {
    let active: Vec<_> = filters
        .iter()
        .enumerate()
        .filter(|(i, f)| Some(*i) != skip && f.is_active())
        .map(|(i, f)| (COLUMNS[i].0, f))
        .collect();
    rows.iter().filter(move |r| {
        active.iter().all(|(col, f)| {
            let key = r.text(*col);
            f.admits_label(&key, autofilter::value_label(&key, lang))
        })
    })
}

fn column_values(
    rows: &[Row<'_>],
    filters: &Filters,
    i: usize,
    lang: Language,
) -> Vec<(String, usize)> {
    let col = COLUMNS[i].0;
    autofilter::tally(
        matching_rows(rows, filters, Some(i), lang).map(|r| r.text(col)),
        col.numeric(),
    )
}

pub(super) fn number_text(value: u32) -> String {
    if value == 0 {
        String::new()
    } else {
        value.to_string()
    }
}

pub(super) fn address_key(endpoint: SocketAddr) -> (std::net::IpAddr, u32) {
    let scope = match endpoint {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(v6) => v6.scope_id(),
    };
    (endpoint.ip(), scope)
}

pub(super) fn address_text(endpoint: SocketAddr) -> String {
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
        assert_eq!(compare_rows(&a, &b, Col::Port, false), Ordering::Less);
        assert_eq!(compare_rows(&a, &b, Col::Port, true), Ordering::Greater);
        assert_eq!(compare_rows(&a, &b, Col::Pid, false), Ordering::Greater);
        assert_eq!(compare_rows(&a, &b, Col::Pid, true), Ordering::Less);
    }

    #[test]
    fn text_and_address_columns_use_their_own_keys() {
        let a = row("10.0.0.2:443", 1, "UDP", "Bound");
        let b = row("10.0.0.10:80", 2, "TCP", "Listening");
        assert_eq!(
            compare_rows(&a, &b, Col::Protocol, false),
            Ordering::Greater
        );
        assert_eq!(compare_rows(&a, &b, Col::State, false), Ordering::Less);
        assert_eq!(compare_rows(&a, &b, Col::Address, false), Ordering::Less);

        let a = row("[fe80::1%2]:443", 1, "TCP", "Listening");
        let b = row("[fe80::1%10]:80", 2, "TCP", "Listening");
        assert_eq!(compare_rows(&a, &b, Col::Address, false), Ordering::Less);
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
            input
                .sort_unstable_by(|&a, &b| compare_rows(&rows[a], &rows[b], Col::Port, descending));
            input
        };
        assert_eq!(sorted([0, 1, 2], false), [2, 1, 0]);
        assert_eq!(sorted([1, 2, 0], true), [2, 1, 0]);
    }

    #[test]
    fn headers_sort_filter_resize_and_reorder_independently() {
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
            (
                output,
                ports.sort,
                ports.descending,
                ports.columns.order,
                ports.columns.widths,
            )
        };
        let press = |pos, pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        let (output, ..) = frame(vec![]);
        for (col, title, ..) in COLUMNS {
            let cell = header_cells(&output, title);
            for (pos, descending) in [
                (
                    egui::pos2(cell.left() + 26.0, cell.center().y),
                    col == Col::Port,
                ),
                (
                    egui::pos2(cell.left() + 4.0, cell.center().y),
                    col != Col::Port,
                ),
            ] {
                frame(vec![Event::PointerMoved(pos), press(pos, true)]);
                let (_, active, direction, ..) = frame(vec![press(pos, false)]);
                assert_eq!((active, direction), (col, descending));
            }
        }

        let port = header_cells(&output, "Port");
        let filter = egui::pos2(port.right() - 7.0, port.center().y);
        frame(vec![Event::PointerMoved(filter), press(filter, true)]);
        let (_, active, descending, ..) = frame(vec![press(filter, false)]);
        assert_eq!((active, descending), (Col::Process, true));
        let (popup, ..) = frame(vec![]);
        assert!(popup.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "Clear Filter")
        }));
        frame(vec![Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }]);

        let edge = egui::pos2(port.right() + 4.0, port.center().y);
        let wider = edge + egui::vec2(40.0, 0.0);
        frame(vec![Event::PointerMoved(edge), press(edge, true)]);
        frame(vec![Event::PointerMoved(wider)]);
        frame(vec![press(wider, false)]);
        let (resized, _, _, order, widths) = frame(vec![]);
        assert_eq!(order, [0, 1, 2, 3, 4, 5]);
        assert!(widths[0] > port.width() + 30.0);

        let from = header_cells(&resized, "Port").center();
        let to = header_cells(&resized, "State").right_center() - egui::vec2(6.0, 0.0);
        frame(vec![Event::PointerMoved(from), press(from, true)]);
        frame(vec![Event::PointerMoved(to)]);
        frame(vec![press(to, false)]);
        let (reordered, active, descending, order, after) = frame(vec![]);
        assert_eq!((active, descending), (Col::Process, true));
        assert_eq!(order, [1, 2, 3, 0, 4, 5]);
        assert_eq!(after, widths);
        assert!(
            header_cells(&reordered, "Port").left() > header_cells(&reordered, "State").right()
        );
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
    fn filters_combine_and_numeric_checklists_follow_other_filters() {
        let rows = [
            row("127.0.0.1:80", 10, "TCP", "Listening"),
            row("127.0.0.2:443", 2, "TCP", "Listening"),
            row("127.0.0.3:443", 2, "TCP", "Listening"),
            row("127.0.0.4:443", 10, "UDP", "Bound"),
            row("127.0.0.5:0", 0, "TCP", "Listening"),
        ];
        let index = |col| COLUMNS.iter().position(|&(c, ..)| c == col).unwrap();
        let (port, protocol, pid) = (index(Col::Port), index(Col::Protocol), index(Col::Pid));
        let mut filters = Filters::default();
        filters[protocol].text = "tcp".into();
        filters[port].text = "43".into();
        assert_eq!(
            matching_rows(&rows, &filters, None, Language::English).count(),
            2
        );
        assert_eq!(
            column_values(&rows, &filters, port, Language::English),
            [("80".into(), 1), ("443".into(), 2), ("".into(), 1)]
        );
        filters[port] = ColumnFilter::default();
        assert_eq!(
            column_values(&rows, &filters, pid, Language::English),
            [("2".into(), 2), ("10".into(), 1), ("".into(), 1)]
        );
        filters[pid].pick.set("2", false);
        filters[port].pick = autofilter::Pick::Only(["".into()].into());
        assert_eq!(
            matching_rows(&rows, &filters, None, Language::English)
                .map(|r| r.endpoint)
                .collect::<Vec<_>>(),
            [rows[4].endpoint]
        );
    }
}

#[test]
fn pr5_missing_label() {
    let row = Row {
        endpoint: "0.0.0.0:80".parse().unwrap(),
        protocol: "TCP",
        state: "Listen",
        pid: 1,
        process: None,
        flow: None,
    };
    let key = row.text(Col::Process);
    assert_ne!(key, "");
    assert_eq!(
        autofilter::value_label(&key, Language::Russian),
        "Недоступен"
    );
    assert_eq!(
        autofilter::value_label(&key, Language::English),
        "Unavailable"
    );
    let rows = [row];
    let mut filters = Filters::default();
    let i = COLUMNS.len() - 1;
    filters[i].text = "Недоступен".into();
    assert_eq!(
        matching_rows(&rows, &filters, None, Language::Russian).count(),
        1
    );
    filters[i].text.clear();
    filters[i].pick.set(&key, false);
    assert_eq!(
        matching_rows(&rows, &filters, None, Language::English).count(),
        0
    );
}
