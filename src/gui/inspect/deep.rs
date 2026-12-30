//! Selected-process worker scheduling and the deep details views.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::System::Time::{
    FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTimeEx,
};

use crate::model::Attribution;
use crate::process::details::{Cpu, Failure, Launch, Request, Resources, Sample, Value};
use crate::process::signature::{Signature, Verification, Via};
use crate::process::Process;
use crate::util::{filetime_to_u64, human_bytes, now, FileTime, TICKS_PER_MS, TICKS_PER_SEC};

use super::super::locale::{tr, Language};
use super::super::snapshot::Ident;
use super::{detail_row, field};

const RESOURCE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Overview,
    Resources,
    Environment,
}

struct Pending {
    selection: u64,
    tab: Tab,
    names: Option<Arc<[String]>>,
    rx: Receiver<Sample>,
}

#[derive(Default)]
pub(in crate::gui) struct Inspector {
    selected: Option<Ident>,
    selection: u64,
    tab: Tab,
    pending: Option<Pending>,
    launch: Option<Value<Launch>>,
    names: Option<Arc<[String]>>,
    resources: Option<Value<Resources>>,
    next_sample: Option<Instant>,
    cpu_baseline: Option<Cpu>,
    cpu_percent: Option<f64>,
    environment: Option<Value<Vec<String>>>,
    filter: String,
    matching: Vec<usize>,
    observed_exit: bool,
}

impl Inspector {
    pub fn select(&mut self, selected: Option<Ident>) {
        if self.selected != selected {
            // Keep at most one worker in flight, even during rapid selection changes.
            *self = Self {
                selected,
                selection: self.selection.wrapping_add(1),
                pending: self.pending.take(),
                ..Self::default()
            };
        }
        if selected.is_none()
            && self
                .pending
                .as_ref()
                .is_some_and(|p| !matches!(p.rx.try_recv(), Err(TryRecvError::Empty)))
        {
            self.pending = None;
        }
    }

    pub fn tabs(&mut self, ui: &mut egui::Ui, lang: Language) {
        let t = |en, ru| lang.text(en, ru);
        let previous = self.tab;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Overview, t("Overview", "Обзор"));
            ui.selectable_value(&mut self.tab, Tab::Resources, t("Resources", "Ресурсы"));
            ui.selectable_value(&mut self.tab, Tab::Environment, t("Environment", "Среда"));
        });
        self.changed_tab(previous);
    }
    fn changed_tab(&mut self, previous: Tab) {
        if previous != self.tab {
            self.selection = self.selection.wrapping_add(1);
            self.cpu_baseline = None;
            self.cpu_percent = None;
            self.next_sample = None;
            if previous == Tab::Environment {
                self.environment = None;
                self.filter.clear();
                self.matching.clear();
            }
        }
    }

    pub fn is_live(&self, p: &Process) -> bool {
        p.is_alive() && !self.observed_exit
    }

    pub fn update(&mut self, ctx: &egui::Context, p: &Arc<Process>, names: &Option<Arc<[String]>>) {
        if let Some(pending) = &self.pending {
            let result = match pending.rx.try_recv() {
                Ok(sample) => Some(Ok(sample)),
                Err(TryRecvError::Disconnected) => Some(Err(Failure::Unavailable)),
                Err(TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                let pending = self.pending.take().unwrap();
                if pending.selection == self.selection {
                    self.complete(pending.tab, pending.names, result);
                }
            }
        }
        if self.pending.is_some() {
            return;
        }
        let live = self.is_live(p);
        let request = match self.tab {
            Tab::Overview
                if (live || names.is_some()) && (self.launch.is_none() || &self.names != names) =>
            {
                Request::Launch(names.clone())
            }
            Tab::Resources if live => {
                if let Some(remaining) = self
                    .next_sample
                    .and_then(|due| due.checked_duration_since(Instant::now()))
                {
                    ctx.request_repaint_after(remaining);
                    return;
                }
                Request::Resources
            }
            Tab::Environment if live && self.environment.is_none() => Request::Environment,
            _ => return,
        };
        let (tx, rx) = mpsc::channel();
        let (proc, repaint) = (p.clone(), ctx.clone());
        match std::thread::Builder::new()
            .name("process-details".into())
            .spawn(move || {
                let _ = tx.send(request.collect(&proc));
                repaint.request_repaint();
            }) {
            Ok(_) => {
                self.pending = Some(Pending {
                    selection: self.selection,
                    tab: self.tab,
                    names: names.clone(),
                    rx,
                })
            }
            Err(_) => {
                self.complete(self.tab, names.clone(), Err(Failure::Unavailable));
                if self.tab == Tab::Resources {
                    ctx.request_repaint_after(RESOURCE_INTERVAL);
                }
            }
        }
    }

    fn complete(&mut self, tab: Tab, names: Option<Arc<[String]>>, result: Value<Sample>) {
        match result {
            Ok(Sample::Launch(mut sample)) => {
                self.observed_exit |= sample.command == Err(Failure::Exited)
                    || sample.directory == Err(Failure::Exited);
                if self.observed_exit {
                    if let Some(Ok(previous)) = self.launch.take() {
                        if let Ok(command) = previous.command {
                            sample.command = Ok(command);
                        }
                        if let Ok(directory) = previous.directory {
                            sample.directory = Ok(directory);
                        }
                    }
                }
                self.launch = Some(Ok(sample));
                self.names = names;
            }
            Ok(Sample::Resources(Err(Failure::Exited))) => self.observed_exit = true,
            Ok(Sample::Resources(sample)) => self.save_resources(sample),
            Ok(Sample::Environment(Err(Failure::Exited))) => self.observed_exit = true,
            Ok(Sample::Environment(sample)) if self.tab == Tab::Environment => {
                self.environment = Some(sample);
                self.apply_filter();
            }
            Err(e) => match tab {
                Tab::Overview => {
                    self.launch = Some(Err(e));
                    self.names = names;
                }
                Tab::Resources => self.save_resources(Err(e)),
                Tab::Environment if self.tab == Tab::Environment => self.environment = Some(Err(e)),
                Tab::Environment => {}
            },
            Ok(Sample::Environment(_)) => {}
        }
    }

    fn save_resources(&mut self, sample: Value<Resources>) {
        self.next_sample = Some(Instant::now() + RESOURCE_INTERVAL);
        let current = sample
            .as_ref()
            .ok()
            .and_then(|res| res.cpu.as_ref().ok())
            .copied();
        self.cpu_percent = self
            .cpu_baseline
            .zip(current)
            .and_then(|(previous, current)| cpu_usage(previous, current));
        self.cpu_baseline = (self.tab == Tab::Resources).then_some(current).flatten();
        self.resources = Some(sample);
    }

    pub fn launch_fields(
        &self,
        ui: &mut egui::Ui,
        p: &Process,
        lang: Language,
        hash_enabled: bool,
    ) {
        let t = |en, ru| lang.text(en, ru);
        let command = t("Command line", "Командная строка");
        let directory = t("Working directory", "Рабочая папка");
        let live = self.is_live(p);
        match &self.launch {
            Some(Ok(launch)) => {
                text_field(
                    ui,
                    command,
                    &launch.command,
                    Some(t("Copy command line", "Копировать командную строку")),
                    lang,
                );
                text_field(ui, directory, &launch.directory, None, lang).on_hover_text(t(
                    "Directory at inspection time, not necessarily at launch.",
                    "Папка на момент проверки, не обязательно на момент запуска.",
                ));
                if !live && (launch.command.is_ok() || launch.directory.is_ok()) {
                    ui.weak(t(
                        "Showing cached process details.",
                        "Показаны сохранённые сведения о процессе.",
                    ));
                }
            }
            result => {
                let text = missing(
                    live,
                    result.as_ref().and_then(|r| r.as_ref().err().copied()),
                    lang,
                );
                status_row(ui, command, text);
                status_row(ui, directory, text);
            }
        }

        let started = t("Started", "Запущен");
        if p.attribution != Attribution::Exited && p.create_time != 0 {
            if let Some(timestamp) = local_timestamp(p.create_time) {
                let seconds = now().saturating_sub(p.create_time) / TICKS_PER_SEC;
                field(
                    ui,
                    started,
                    &format_started(seconds, &timestamp, lang),
                    None,
                );
                ui.ctx()
                    .request_repaint_after(Duration::from_secs(if seconds < 60 { 1 } else { 60 }));
            } else {
                status_row(ui, started, lang.detail_failure(Failure::Unavailable));
            }
        } else {
            status_row(ui, started, lang.detail_failure(Failure::Unavailable));
        }
        let user = t("User / account", "Пользователь");
        if let Some(info) = p.user_info() {
            field(ui, user, info.account.as_deref().unwrap_or(&info.sid), None)
                .inner
                .on_hover_text(&info.sid);
        } else {
            status_row(
                ui,
                user,
                if !p.included() {
                    t("Not collected", "Не собирались")
                } else if live && p.user.get().is_none() {
                    lang.detail_loading()
                } else {
                    lang.detail_failure(Failure::Unavailable)
                },
            );
        }
        detail_row(
            ui,
            t("Image signature", "Подпись файла"),
            None,
            |ui| match p.signature() {
                Some(Verification(Ok(Signature::Signed { via, .. }))) => ui.label(match via {
                    Via::File => t("Valid", "Действительна"),
                    Via::Catalog => t("Valid (catalog)", "Действительна (каталог)"),
                }),
                Some(sig @ Verification(Ok(Signature::Unsigned) | Err(_))) => ui.colored_label(
                    super::super::signature_color(ui.visuals(), sig),
                    match sig.0 {
                        Ok(Signature::Unsigned) => t("Not signed", "Нет подписи"),
                        _ => t("Invalid", "Недействительна"),
                    },
                ),
                Some(Verification(Ok(Signature::Unavailable))) => {
                    ui.weak(lang.detail_failure(Failure::Unavailable))
                }
                None if !p.included() => ui.weak(t("Not collected", "Не собирались")),
                None if p.signature.get().is_none() && live => ui.weak(lang.detail_loading()),
                None => ui.weak(lang.detail_failure(Failure::Unavailable)),
            },
        );
        if let Some(signer) = p
            .signature()
            .and_then(Verification::signer)
            .filter(|s| !s.is_empty())
        {
            field(ui, t("Publisher", "Издатель"), signer, None);
        }
        if let Some(hash) = p.sha256() {
            field(
                ui,
                "SHA-256",
                hash,
                Some((t("Copy", "Копия"), t("Copy SHA-256", "Копировать SHA-256"))),
            );
        } else if hash_enabled {
            // The existing worker may leave this unset if the hash provider cannot open.
            status_row(ui, "SHA-256", lang.detail_failure(Failure::Unavailable));
        }
    }

    pub fn services(
        &self,
        ui: &mut egui::Ui,
        p: &Process,
        names: Option<&[String]>,
        lang: Language,
    ) {
        let t = |en, ru| lang.text(en, ru);
        let Some(names) = names.or_else(|| {
            (!self.is_live(p))
                .then_some(self.names.as_deref())
                .flatten()
        }) else {
            ui.weak(t(
                "No service mapping for this instance.",
                "Для этого экземпляра нет данных о службах.",
            ));
            return;
        };
        ui.weak(t(
            "Observed service association, not proof of which service launched the process.",
            "Наблюдаемая связь со службой не указывает, какая служба запустила процесс.",
        ));
        ui.weak(t(
            "Display names and descriptions reflect the current service configuration.",
            "Отображаемые имена и описания взяты из текущей конфигурации служб.",
        ));
        for name in names {
            ui.add_space(4.0);
            ui.label(RichText::new(name).monospace().strong());
            field(
                ui,
                t("Registry path", "Путь в реестре"),
                &format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{name}"),
                None,
            );
            let display = t("Display name", "Отображаемое имя");
            let description = t("Description", "Описание");
            let service = self
                .launch
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .and_then(|launch| launch.services.iter().find(|s| &s.name == name));
            if let Some(service) = service {
                text_field(ui, display, &service.display, None, lang);
                text_field(ui, description, &service.description, None, lang);
            } else {
                let text = self
                    .launch
                    .as_ref()
                    .and_then(|r| r.as_ref().err())
                    .map_or_else(|| lang.detail_loading(), |&e| lang.detail_failure(e));
                status_row(ui, display, text);
                status_row(ui, description, text);
            }
        }
    }

    pub fn show_secondary(&mut self, ui: &mut egui::Ui, p: &Process, lang: Language) -> bool {
        match self.tab {
            Tab::Overview => return false,
            Tab::Resources => {
                egui::ScrollArea::vertical()
                    .id_salt(("details-resources", self.selected))
                    .show(ui, |ui| self.show_resources(ui, p, lang));
            }
            Tab::Environment => self.show_environment(ui, p, lang),
        }
        true
    }

    fn show_resources(&self, ui: &mut egui::Ui, p: &Process, lang: Language) {
        let t = |en, ru| lang.text(en, ru);
        let live = self.is_live(p);
        let resource = match &self.resources {
            Some(Ok(resource)) => resource,
            sample => {
                ui.weak(missing(
                    live,
                    sample.as_ref().and_then(|r| r.as_ref().err().copied()),
                    lang,
                ));
                return;
            }
        };
        if !live {
            ui.weak(t(
                "Process exited · last live sample",
                "Процесс завершился · последний замер",
            ));
        }
        let cpu = t("CPU usage (sampled)", "Загрузка ЦП (замер)");
        match &resource.cpu {
            Ok(times) => {
                if let Some(percent) = self.cpu_percent {
                    field(ui, cpu, &format!("{percent:.1}%"), None).inner.on_hover_text(t(
                        "Between samples. 100% is one logical CPU; multithreaded processes can exceed it.",
                        "Между замерами. 100% — один логический процессор; многопоточный процесс может превысить это значение.",
                    ));
                } else {
                    status_row(
                        ui,
                        cpu,
                        if live {
                            t("Waiting for another sample", "Ожидание следующего замера")
                        } else {
                            lang.detail_failure(Failure::Unavailable)
                        },
                    );
                }
                field(
                    ui,
                    t("User CPU time", "Время ЦП: пользователь"),
                    &cpu_time(times.user),
                    None,
                );
                field(
                    ui,
                    t("Kernel CPU time", "Время ЦП: ядро"),
                    &cpu_time(times.kernel),
                    None,
                );
            }
            Err(error) => {
                for label in [
                    cpu,
                    t("User CPU time", "Время ЦП: пользователь"),
                    t("Kernel CPU time", "Время ЦП: ядро"),
                ] {
                    status_row(ui, label, lang.detail_failure(*error));
                }
            }
        }
        let memory = [
            (
                t("Working set (resident)", "Рабочий набор (резидентный)"),
                resource.memory.as_ref().map(|m| m.resident),
            ),
            (
                t("Private bytes", "Частная память"),
                resource.memory.as_ref().map(|m| m.private),
            ),
            (
                t("Virtual size", "Виртуальный размер"),
                resource.memory.as_ref().map(|m| m.virtual_size),
            ),
        ];
        for (label, bytes) in memory {
            match bytes {
                Ok(bytes) => byte_field(ui, label, bytes as u64),
                Err(e) => status_row(ui, label, lang.detail_failure(*e)),
            }
        }
        let io = [
            (
                t("Bytes read", "Прочитано байт"),
                true,
                resource.io.as_ref().map(|v| v.ReadTransferCount),
            ),
            (
                t("Read operations", "Операций чтения"),
                false,
                resource.io.as_ref().map(|v| v.ReadOperationCount),
            ),
            (
                t("Bytes written", "Записано байт"),
                true,
                resource.io.as_ref().map(|v| v.WriteTransferCount),
            ),
            (
                t("Write operations", "Операций записи"),
                false,
                resource.io.as_ref().map(|v| v.WriteOperationCount),
            ),
        ];
        for (label, bytes, value) in io {
            match value {
                Ok(value) if bytes => byte_field(ui, label, value),
                Ok(value) => {
                    field(ui, label, &value.to_string(), None);
                }
                Err(e) => status_row(ui, label, lang.detail_failure(*e)),
            }
        }
        for (label, value) in [
            (t("Open handles", "Открытые дескрипторы"), resource.handles),
            (t("Threads", "Потоки"), resource.threads),
        ] {
            match value {
                Ok(value) => {
                    field(ui, label, &value.to_string(), None);
                }
                Err(e) => status_row(ui, label, lang.detail_failure(e)),
            }
        }
    }

    fn apply_filter(&mut self) {
        self.matching.clear();
        if let Some(Ok(entries)) = &self.environment {
            let query = self.filter.trim().to_lowercase();
            self.matching
                .extend(entries.iter().enumerate().filter_map(|(i, entry)| {
                    (query.is_empty() || entry.to_lowercase().contains(&query)).then_some(i)
                }));
        }
    }

    fn show_environment(&mut self, ui: &mut egui::Ui, p: &Process, lang: Language) {
        let t = |en, ru| lang.text(en, ru);
        let live = self.is_live(p);
        let entries = match &self.environment {
            Some(Ok(entries)) => entries,
            sample => {
                ui.weak(missing(
                    live,
                    sample.as_ref().and_then(|r| r.as_ref().err().copied()),
                    lang,
                ));
                return;
            }
        };
        if !live {
            ui.weak(t(
                "Process exited · cached environment",
                "Процесс завершился · сохранённые переменные среды",
            ));
        }
        ui.weak(t("Environment values may contain secrets. Copy with care.",
            "Переменные среды могут содержать секретные данные. Соблюдайте осторожность при копировании."));
        let changed = ui
            .add(egui::TextEdit::singleline(&mut self.filter).hint_text(t(
                "Filter names or values…",
                "Фильтр по именам или значениям…",
            )))
            .changed();
        if entries.is_empty() {
            ui.weak(t("Empty environment", "Блок среды пуст"));
            return;
        }
        if changed {
            self.apply_filter();
        }
        if self.matching.is_empty() {
            ui.weak(t("No matching variables", "Нет подходящих переменных"));
            return;
        }
        let Some(Ok(entries)) = &self.environment else {
            return;
        };
        let height = ui.spacing().interact_size.y;
        egui::ScrollArea::vertical()
            .id_salt(("details-environment", self.selected))
            .show_rows(ui, height, self.matching.len(), |ui, range| {
                for row in range {
                    let entry = &entries[self.matching[row]];
                    ui.horizontal(|ui| {
                        if ui
                            .small_button(t("Copy", "Копия"))
                            .on_hover_text(t(
                                "Copy this environment entry",
                                "Копировать эту переменную среды",
                            ))
                            .clicked()
                        {
                            ui.ctx().copy_text(entry.clone());
                        }
                        // Keep virtual rows one line and bound the text sent to egui's layout.
                        // Copy always uses the original, even for multiline or long values.
                        let end = entry
                            .char_indices()
                            .nth(512)
                            .map_or(entry.len(), |(i, _)| i);
                        let mut preview: String = entry[..end]
                            .chars()
                            .map(|c| if c.is_control() { ' ' } else { c })
                            .collect();
                        if end < entry.len() {
                            preview.push('…');
                        }
                        ui.add(egui::Label::new(RichText::new(preview).monospace()).truncate());
                    });
                }
            });
    }
}

fn missing(live: bool, error: Option<Failure>, lang: Language) -> &'static str {
    if !live {
        lang.detail_failure(Failure::Exited)
    } else {
        error.map_or_else(|| lang.detail_loading(), |e| lang.detail_failure(e))
    }
}

fn status_row(ui: &mut egui::Ui, label: &str, value: &str) {
    detail_row(ui, label, None, |ui| ui.weak(value));
}

fn text_field(
    ui: &mut egui::Ui,
    label: &str,
    value: &Value<String>,
    copy: Option<&str>,
    lang: Language,
) -> egui::Response {
    match value {
        Ok(text) if !text.is_empty() => {
            field(
                ui,
                label,
                text,
                copy.map(|tip| (lang.text("Copy", "Копия"), tip)),
            )
            .inner
        }
        _ => {
            detail_row(ui, label, None, |ui| {
                ui.weak(match value {
                    Ok(_) => lang.text("Empty", "Пусто"),
                    Err(e) => lang.detail_failure(*e),
                })
            })
            .inner
        }
    }
}

fn byte_field(ui: &mut egui::Ui, label: &str, bytes: u64) {
    let value = if bytes < 1024 {
        format!("{bytes} B")
    } else {
        let compact = human_bytes(bytes);
        let (number, unit) = compact.split_at(compact.len() - 1);
        format!("{number} {unit}iB")
    };
    field(ui, label, &value, None)
        .inner
        .on_hover_text(format!("{bytes} B"));
}

fn cpu_usage(previous: Cpu, current: Cpu) -> Option<f64> {
    let interval = current
        .sampled
        .checked_duration_since(previous.sampled)?
        .as_secs_f64();
    let ticks = current
        .user
        .checked_sub(previous.user)?
        .checked_add(current.kernel.checked_sub(previous.kernel)?)?;
    (interval > 0.0).then(|| (ticks as f64 / TICKS_PER_SEC as f64) / interval * 100.0)
}

fn cpu_time(ticks: FileTime) -> String {
    format!("{:.3} s", ticks as f64 / TICKS_PER_SEC as f64)
}

fn local_timestamp(ticks: FileTime) -> Option<String> {
    let file_time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let (mut utc, mut local) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    // Applying the local time zone to this instant uses the historical DST rule.
    let mut local_as_utc = FILETIME::default();
    if unsafe { FileTimeToSystemTime(&file_time, &mut utc) } == 0
        || unsafe { SystemTimeToTzSpecificLocalTimeEx(std::ptr::null(), &utc, &mut local) } == 0
        || unsafe { SystemTimeToFileTime(&local, &mut local_as_utc) } == 0
    {
        return None;
    }
    let utc_ms = ticks / TICKS_PER_MS;
    let local_ms = filetime_to_u64(&local_as_utc) / TICKS_PER_MS;
    Some(format_timestamp(
        &local,
        (local_ms as i64 - utc_ms as i64) / 60_000,
    ))
}

fn format_timestamp(local: &SYSTEMTIME, offset_minutes: i64) -> String {
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let offset = offset_minutes.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {sign}{:02}:{:02}",
        local.wYear,
        local.wMonth,
        local.wDay,
        local.wHour,
        local.wMinute,
        local.wSecond,
        offset / 60,
        offset % 60
    )
}

fn format_started(seconds: u64, timestamp: &str, lang: Language) -> String {
    let (number, unit) = if seconds >= 86_400 {
        (seconds / 86_400, lang.text("d", "д"))
    } else if seconds >= 3_600 {
        (seconds / 3_600, lang.text("h", "ч"))
    } else if seconds >= 60 {
        (seconds / 60, lang.text("m", "м"))
    } else {
        (seconds, lang.text("s", "с"))
    };
    tr!(
        lang,
        "{number}{unit} ago ({timestamp})",
        "{number} {unit} назад ({timestamp})"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_time_includes_local_offset_and_localized_age() {
        let local = SYSTEMTIME {
            wYear: 2026,
            wMonth: 12,
            wDay: 5,
            wHour: 12,
            wMinute: 40,
            wSecond: 31,
            ..Default::default()
        };
        let timestamp = format_timestamp(&local, 180);
        assert_eq!(
            format_started(900, &timestamp, Language::English),
            "15m ago (2026-12-05 12:40:31 +03:00)"
        );
        assert_eq!(
            format_started(900, &timestamp, Language::Russian),
            "15 м назад (2026-12-05 12:40:31 +03:00)"
        );
        assert!(format_timestamp(&local, -330).ends_with("-05:30"));
    }

    #[test]
    fn interval_cpu_counts_one_logical_cpu_as_one_hundred_percent() {
        let sampled = Instant::now();
        let previous = Cpu {
            user: 12,
            kernel: 7,
            sampled,
        };
        let next = Cpu {
            user: 12 + TICKS_PER_SEC * 2,
            kernel: 7 + TICKS_PER_SEC,
            sampled: sampled + Duration::from_secs(2),
        };
        assert_eq!(cpu_usage(previous, next), Some(150.0));
        assert_eq!(cpu_usage(previous, previous), None);
        assert_eq!(cpu_usage(next, previous), None);
    }
}

#[test]
fn pr4_environment_visit() {
    let mut i = Inspector::default();
    let previous = i.selection;
    i.changed_tab(Tab::Environment);
    assert_ne!(previous, i.selection);
}
