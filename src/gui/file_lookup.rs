//! On-demand Restart Manager lookup and navigation into the live snapshot.

use std::sync::mpsc::{self, Receiver, TryRecvError};

use eframe::egui;

use crate::process::restart_manager::{self, Holder};

use super::snapshot::{Ident, Snapshot};

type LookupResult = Result<Vec<Holder>, String>;

#[derive(Default)]
enum Lookup {
    #[default]
    NotCollected,
    Pending {
        path: String,
        rx: Receiver<LookupResult>,
    },
    Complete {
        path: String,
        result: LookupResult,
    },
}

#[derive(Default)]
pub(super) struct FileLookup {
    input: String,
    input_error: Option<&'static str>,
    lookup: Lookup,
}

pub(super) enum Action {
    Details(Ident),
    Flows(Ident),
}

impl FileLookup {
    fn start(&mut self, ctx: &egui::Context) {
        let path = match restart_manager::file_path(&self.input) {
            Ok(path) => path.to_owned(),
            Err(error) => {
                self.input_error = Some(error);
                return;
            }
        };
        let (tx, rx) = mpsc::channel();
        let (target, ctx) = (path.clone(), ctx.clone());
        self.lookup = match std::thread::Builder::new()
            .name("file-holders".into())
            .spawn(move || {
                let _ = tx.send(restart_manager::holders(&target));
                ctx.request_repaint();
            }) {
            Ok(_) => Lookup::Pending { path, rx },
            Err(e) => Lookup::Complete {
                path,
                result: Err(format!("Could not start file lookup: {e}")),
            },
        };
    }

    pub(super) fn show(&mut self, ui: &mut egui::Ui, snap: &Snapshot) -> Option<Action> {
        if let Lookup::Pending { path, rx } = &self.lookup {
            let result = match rx.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Disconnected) => Some(Err("File lookup worker stopped.".into())),
                Err(TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                self.lookup = Lookup::Complete {
                    path: path.clone(),
                    result,
                };
            }
        }

        let pending = matches!(self.lookup, Lookup::Pending { .. });
        ui.horizontal_wrapped(|ui| {
            ui.label("File path");
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.input)
                    .desired_width(300.0)
                    .font(egui::TextStyle::Monospace),
            );
            if field.changed() {
                self.input_error = None;
            }
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui
                .add_enabled(!pending, egui::Button::new("Find holders"))
                .clicked()
                || (!pending && enter)
            {
                self.start(ui.ctx());
            }
        });
        if let Some(error) = self.input_error {
            ui.label(error);
        }
        ui.label("Windows Restart Manager reports holders at lookup time, not file history or all open handles.");

        let mut action = None;
        match &self.lookup {
            Lookup::NotCollected => {
                ui.weak("Not collected");
            }
            Lookup::Pending { path, .. } => {
                ui.label("Looking up holders");
                ui.monospace(path);
            }
            Lookup::Complete { path, result } => {
                ui.monospace(path);
                match result {
                    Err(error) => {
                        ui.label(error);
                    }
                    Ok(holders) if holders.is_empty() => {
                        ui.label("No holders reported by Restart Manager.");
                    }
                    Ok(holders) => {
                        let row_height = ui.spacing().interact_size.y;
                        egui::ScrollArea::vertical()
                            .id_salt("file-holders")
                            .show_rows(ui, row_height, holders.len(), |ui, rows| {
                                for holder in &holders[rows] {
                                    ui.horizontal(|ui| {
                                        ui.label("PID");
                                        ui.monospace(holder.pid.to_string());
                                        if let Some(id) = live_instance(snap, holder) {
                                            if ui.button("Process details").clicked() {
                                                action = Some(Action::Details(id));
                                            }
                                            if ui.button("Process flows").clicked() {
                                                action = Some(Action::Flows(id));
                                            }
                                        } else {
                                            ui.label("No match in live processes");
                                        }
                                        ui.add(egui::Label::new(&holder.name).truncate());
                                    });
                                }
                            });
                    }
                }
            }
        }
        action
    }
}

pub(super) fn live_instance(snap: &Snapshot, holder: &Holder) -> Option<Ident> {
    // A PID alone could navigate to a different process after reuse.
    if holder.create_time == 0 {
        return None;
    }
    let id = (holder.pid, holder.create_time);
    let node = &snap.procs[*snap.index.get(&id)?];
    node.proc.is_alive().then_some(id)
}
