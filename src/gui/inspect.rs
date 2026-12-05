//! Port lookup and process-instance details over the current GUI snapshot.

use eframe::egui::{self, RichText};

use crate::model::{fmt_endpoint, Proto, Source};
use crate::process::Process;

use super::snapshot::{ident, Conn, Ident, Snapshot};
use super::RowRef;

pub(super) fn ports(
    ui: &mut egui::Ui,
    snap: &Snapshot,
    query: &mut String,
) -> Option<(Ident, Option<RowRef>)> {
    ui.add(
        egui::TextEdit::singleline(query)
            .font(egui::TextStyle::Monospace)
            .hint_text("Port"),
    );
    let port = if query.trim().is_empty() {
        None
    } else {
        let Some(port) = query.trim().parse::<u16>().ok().filter(|&p| p != 0) else {
            ui.label("Enter a port from 1 to 65535.");
            return None;
        };
        Some(port)
    };
    // The snapshot sorts binds by port. Keep every observed owner and endpoint.
    let binds = if let Some(port) = port {
        &snap.binds[snap.binds.partition_point(|b| b.local.port() < port)
            ..snap.binds.partition_point(|b| b.local.port() <= port)]
    } else {
        &snap.binds
    };
    let flows: Vec<_> = port.map_or_else(Vec::new, |port| {
        snap.conns
            .iter()
            .filter(|c| matches_port(c, port))
            .collect()
    });

    let mut selected = None;
    let row_height = ui
        .text_style_height(&egui::TextStyle::Body)
        .max(ui.spacing().interact_size.y);
    let first_section = 1 + binds.len().max(1);
    let total = first_section + port.map_or(0, |_| 1 + flows.len().max(1));
    egui::ScrollArea::vertical()
        .id_salt("port-results")
        .show_rows(ui, row_height, total, |ui, rows| {
            for i in rows {
                if i == 0 {
                    ui.strong("TCP listeners and UDP binds");
                } else if i < first_section {
                    if let Some(b) = binds.get(i - 1) {
                        let label = RichText::new(format!(
                            "{}  {}  {}",
                            bind_kind(b.proto),
                            fmt_endpoint(&b.local),
                            b.proc.as_deref().map_or_else(
                                || if b.pid == 0 {
                                    "Owner unavailable".into()
                                } else {
                                    format!("PID {} · Instance unavailable", b.pid)
                                },
                                process_label,
                            )
                        ))
                        .monospace();
                        if let Some(p) = &b.proc {
                            if ui
                                .add(egui::Button::selectable(false, label).truncate())
                                .clicked()
                            {
                                selected = Some((ident(p), None));
                            }
                        } else {
                            ui.add(egui::Label::new(label.weak()).truncate());
                        }
                    } else {
                        ui.label("No observed binds");
                    }
                } else if i == first_section {
                    ui.strong("Connection matches");
                } else if let (Some(port), Some(c)) = (port, flows.get(i - first_section - 1)) {
                    let side = match (c.key.local.port() == port, c.key.remote.port() == port) {
                        (true, true) => "local and remote",
                        (true, false) => "local",
                        _ => "remote",
                    };
                    let label = format!(
                        "{}  {}  →  {}  {}  ·  {} match  ·  {}",
                        c.key.proto_label(),
                        c.local,
                        c.remote,
                        process_label(&c.proc),
                        side,
                        if c.closed.is_some() { "closed" } else { "live" }
                    );
                    if ui
                        .add(
                            egui::Button::selectable(false, RichText::new(label).monospace())
                                .truncate(),
                        )
                        .clicked()
                    {
                        selected = Some((ident(&c.proc), Some(RowRef::of(c))));
                    }
                } else {
                    ui.label("No observed connections match this port");
                }
            }
        });
    selected
}

fn matches_port(conn: &Conn, port: u16) -> bool {
    conn.key.local.port() == port || conn.key.remote.port() == port
}

fn bind_kind(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "TCP listen",
        Proto::Udp => "UDP bound",
    }
}

fn process_label(p: &Process) -> String {
    format!("{}  PID {}", p.name, p.pid)
}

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
) -> DetailAction {
    let mut action = DetailAction::None;
    ui.horizontal_wrapped(|ui| {
        if ui.button("Process flows").clicked() {
            action = DetailAction::Flows;
        }
        if ui.button("Close details").clicked() {
            action = DetailAction::Close;
        }
    });
    egui::ScrollArea::vertical().id_salt("details-scroll").show(ui, |ui| {
        let node = &snap.procs[index];
        let p = &node.proc;
        ui.monospace(process_label(p));
        if !p.is_alive() {
            ui.label("Exited or no longer inspectable");
        }
        if p.path.is_empty() {
            ui.weak("Executable path unavailable");
        } else {
            ui.label(&p.path);
        }
        if let Some(flow) = flow {
            ui.separator();
            ui.strong(if flow.closed.is_some() { "Closed connection" } else { "Live connection" });
            ui.monospace(format!("{}  {} → {}", flow.key.proto_label(), flow.local, flow.remote));
            ui.label(format!("{} · Attribution: {}", source_label(flow.source), flow.attribution.label()));
        }
        ui.separator();
        ui.strong("Launch context");
        ui.label("Observed parent chain");
        let mut current = index;
        loop {
            let ancestor = &snap.procs[current];
            if current != index {
                let suffix = if !ancestor.proc.is_alive() {
                    " · exited"
                } else if ancestor.proc.path.is_empty() {
                    " · executable path unavailable"
                } else {
                    ""
                };
                ui.monospace(format!("↳ {}{}", process_label(&ancestor.proc), suffix));
            }
            if let Some(parent) = ancestor.parent {
                current = parent;
            } else {
                if ancestor.proc.ppid != 0 {
                    ui.monospace(format!(
                        "Parent PID {}: instance unavailable",
                        ancestor.proc.ppid
                    ))
                    .on_hover_text("The parent may have exited before it was observed or could not be inspected.");
                } else if current == index {
                    ui.weak("No parent reported");
                }
                break;
            }
        }
        ui.separator();
        ui.strong("Windows service evidence");
        match node.services.as_deref() {
            Some(names) => {
                if names.contains(',') {
                    ui.label("Shared service host; no individual service identified as the launcher");
                } else {
                    ui.label("Service reported for this process instance");
                }
                for name in names.split(',') {
                    ui.monospace(name);
                }
            }
            None => {
                ui.weak("No service mapping available for this instance");
            }
        }

        let owner = ident(p);
        let mut binds = snap.binds.iter().filter(|b| b.proc.as_deref().is_some_and(|p| ident(p) == owner)).peekable();
        if binds.peek().is_some() {
            ui.separator();
            ui.strong("Observed binds");
            ui.label(format!("Socket table · Attribution: {}", p.attribution.label()));
            for b in binds {
                ui.monospace(format!("{}  {}", bind_kind(b.proto), fmt_endpoint(&b.local)));
            }
        }
    });
    action
}

fn source_label(source: Source) -> &'static str {
    match source {
        Source::Etw => "ETW",
        Source::Poll => "Socket table",
        Source::Snapshot => "Initial socket table",
    }
}
