//! On-demand Restart Manager lookup and navigation into the live snapshot.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};

use eframe::egui::{self, Align, Layout};
use egui_extras::{Column, TableBuilder};

use crate::process::restart_manager::{self, Holder, LookupError, Operation};

use super::locale::{tr, Language};
use super::snapshot::{Ident, Snapshot};
use super::{native, Investigate};

type LookupResult = Result<Vec<Holder>, Failure>;

enum Failure {
    Lookup(LookupError),
    Spawn(std::io::Error),
    Disconnected,
}

#[derive(Default)]
enum Lookup {
    #[default]
    NotCollected,
    Pending {
        path: PathBuf,
        rx: Receiver<LookupResult>,
    },
    Complete {
        path: PathBuf,
        result: LookupResult,
    },
}

#[derive(Default)]
pub(super) struct FileLookup {
    input: String,
    invalid_path: bool,
    dialog_error: Option<u32>,
    queued: Option<PathBuf>,
    lookup: Lookup,
}

impl FileLookup {
    pub fn submit(&mut self, path: PathBuf, ctx: &egui::Context) {
        // Do not put an approximate value in the editable path box.
        self.input = path.to_str().unwrap_or_default().into();
        self.enqueue(path, ctx);
    }

    fn start(&mut self, ctx: &egui::Context) {
        self.dialog_error = None;
        let Some(path) = restart_manager::file_path(&self.input).map(str::to_owned) else {
            self.invalid_path = true;
            return;
        };
        self.enqueue(path.into(), ctx);
    }
    fn enqueue(&mut self, path: PathBuf, ctx: &egui::Context) {
        self.dialog_error = None;
        self.invalid_path = false;
        if matches!(self.lookup, Lookup::Pending { .. }) {
            // Replace the queued request, not the running OS call (which cannot be cancelled).
            self.queued = Some(path);
            return;
        }
        self.collect(path, ctx);
    }

    fn collect(&mut self, path: PathBuf, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        let (target, ctx) = (path.clone(), ctx.clone());
        self.lookup = match std::thread::Builder::new()
            .name("file-holders".into())
            .spawn(move || {
                let _ = tx.send(restart_manager::holders(&target).map_err(Failure::Lookup));
                ctx.request_repaint();
            }) {
            Ok(_) => Lookup::Pending { path, rx },
            Err(error) => Lookup::Complete {
                path,
                result: Err(Failure::Spawn(error)),
            },
        };
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        snap: &Snapshot,
        lang: Language,
    ) -> Option<Investigate> {
        let t = |en, ru| lang.text(en, ru);
        if let Lookup::Pending { path, rx } = &self.lookup {
            let result = match rx.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Disconnected) => Some(Err(Failure::Disconnected)),
                Err(TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                if let Some(path) = self.queued.take() {
                    self.collect(path, ui.ctx());
                } else {
                    self.lookup = Lookup::Complete {
                        path: path.clone(),
                        result,
                    };
                }
            }
        }

        ui.weak(t(
            "Find running processes holding a file, such as an .exe, .dll, .log, or configuration file. Windows Restart Manager reports current holders, not file history or every open handle.",
            "Найдите запущенные процессы, удерживающие файл, например .exe, .dll, .log или файл конфигурации. Диспетчер перезапуска Windows показывает текущих владельцев, а не историю файла или все открытые дескрипторы.",
        ));
        ui.horizontal_wrapped(|ui| {
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.input)
                    .hint_text(t("Full Windows file path", "Полный путь к файлу Windows"))
                    .desired_width(ui.available_width().clamp(120.0, 340.0))
                    .font(egui::TextStyle::Monospace),
            );
            if field.changed() {
                self.invalid_path = false;
                self.dialog_error = None;
            }
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button(t("Browse…", "Обзор…")).clicked() {
                match native::open_dialog(
                    t("Select a file", "Выберите файл"),
                    t("All files", "Все файлы"),
                ) {
                    Ok(Some(path)) => self.submit(path, ui.ctx()),
                    Ok(None) => {}
                    Err(code) => self.dialog_error = Some(code),
                }
            }
            if ui.button(t("Find holders", "Найти владельцев")).clicked() || enter {
                self.start(ui.ctx());
            }
        });
        if self.invalid_path {
            ui.colored_label(ui.visuals().warn_fg_color, invalid_path(lang));
        }
        if let Some(code) = self.dialog_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr!(
                    lang,
                    "Could not open file picker (error {code:#x}).",
                    "Не удалось открыть окно выбора файла (ошибка {code:#x})."
                ),
            );
        }
        let mut action = None;
        let (path, result) = match &self.lookup {
            Lookup::NotCollected => {
                ui.weak(t(
                    "Choose a file or enter its full path to start.",
                    "Выберите файл или введите полный путь.",
                ));
                return None;
            }
            Lookup::Pending { path, .. } => (path, None),
            Lookup::Complete { path, result } => (path, Some(result)),
        };
        ui.add_space(6.0);
        ui.separator();
        ui.strong(if result.is_some() {
            t("Results for", "Результаты для")
        } else {
            t("Looking up holders for…", "Поиск владельцев файла…")
        });
        ui.monospace(path.display().to_string());
        if let Some(queued) = &self.queued {
            ui.weak(t("Next lookup", "Следующий поиск"));
            ui.monospace(queued.display().to_string());
        }
        if path.to_str().is_none() {
            ui.weak(t(
                "Native filename cannot be edited as Unicode",
                "Имя файла нельзя редактировать как Unicode",
            ));
        } else if restart_manager::file_path(&self.input).map(Path::new)
            != Some(self.queued.as_deref().unwrap_or(path))
        {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                t(
                    "The edited path has not been submitted.",
                    "По изменённому пути поиск ещё не запущен.",
                ),
            );
        }
        match result {
            None => {}
            Some(Err(error)) => {
                ui.colored_label(ui.visuals().error_fg_color, failure_text(error, lang));
            }
            Some(Ok(holders)) if holders.is_empty() => {
                ui.weak(t(
                    "Restart Manager reported no holders.",
                    "Диспетчер перезапуска не обнаружил владельцев.",
                ));
            }
            Some(Ok(holders)) => {
                let row_height = ui.spacing().interact_size.y;
                egui::ScrollArea::horizontal()
                    .id_salt("file-results")
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        ui.set_min_width(420.0);
                        TableBuilder::new(ui)
                            .id_salt("holders")
                            .striped(true)
                            .cell_layout(Layout::left_to_right(Align::Center))
                            .column(Column::exact(62.0))
                            .column(Column::remainder().at_least(105.0).clip(true))
                            .column(Column::initial(230.0).at_least(230.0).clip(true))
                            .header(row_height, |mut header| {
                                for title in ["PID", "Process", "Actions"] {
                                    header.col(|ui| {
                                        ui.strong(title);
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(row_height, holders.len(), |mut row| {
                                    let holder = &holders[row.index()];
                                    row.col(|ui| {
                                        ui.monospace(holder.pid.to_string());
                                    });
                                    row.col(|ui| {
                                        let name = if holder.name.is_empty() {
                                            "—"
                                        } else {
                                            &holder.name
                                        };
                                        ui.add(egui::Label::new(name).truncate())
                                            .on_hover_text(name);
                                    });
                                    row.col(|ui| {
                                        if let Some(id) = live_instance(snap, holder) {
                                            for (label, target) in [
                                                (
                                                    t("Details", "Сведения"),
                                                    Investigate::Details(id, None),
                                                ),
                                                (
                                                    t("Process flows", "Соединения процесса"),
                                                    Investigate::Flows(id),
                                                ),
                                            ] {
                                                if ui.link(label).clicked() {
                                                    action = Some(target);
                                                }
                                            }
                                        } else {
                                            ui.weak(t(
                                                "No live instance match",
                                                "Нет живого экземпляра",
                                            ));
                                        }
                                    });
                                })
                            });
                    });
            }
        }
        action
    }
}

fn invalid_path(lang: Language) -> &'static str {
    lang.text(
        "Enter a full Windows file path.",
        "Введите полный путь к файлу Windows.",
    )
}

fn failure_text(error: &Failure, lang: Language) -> String {
    let t = |en, ru| lang.text(en, ru);
    match error {
        Failure::Disconnected => t(
            "File lookup worker stopped.",
            "Поиск владельцев файла прерван.",
        )
        .into(),
        Failure::Spawn(error) => tr!(
            lang,
            "Could not start file lookup: {error}",
            "Не удалось запустить поиск владельцев файла: {error}"
        ),
        Failure::Lookup(error) => match error {
            LookupError::InvalidPath => invalid_path(lang).into(),
            LookupError::NotAFile => t(
                "The path is not a file.",
                "Указанный путь не является файлом.",
            )
            .into(),
            LookupError::NotFound => t("File not found.", "Файл не найден.").into(),
            LookupError::AccessDenied => t("Access denied.", "Доступ запрещён.").into(),
            LookupError::ListChanged => t(
                "The holder list kept changing. Try again.",
                "Список владельцев продолжал меняться. Повторите попытку.",
            )
            .into(),
            LookupError::Os(operation, error) => {
                let stage = match operation {
                    Operation::CheckPath => t("Checking file path", "Проверка пути к файлу"),
                    Operation::StartSession => {
                        t("Starting Restart Manager", "Запуск диспетчера перезапуска")
                    }
                    Operation::RegisterFile => t("Registering file", "Регистрация файла"),
                    Operation::ListHolders => t("Listing holders", "Получение списка владельцев"),
                };
                format!("{stage}: {error}")
            }
        },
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
