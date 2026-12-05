//! GUI language only. Exported values and CLI diagnostics keep their original spelling.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Language {
    #[default]
    English,
    Russian,
}

impl Language {
    pub fn text(self, english: &'static str, russian: &'static str) -> &'static str {
        match self {
            Self::English => english,
            Self::Russian => russian,
        }
    }

    pub fn code(self) -> &'static str {
        self.text("en", "ru")
    }

    pub fn from_code(code: &str) -> Self {
        if code == "ru" {
            Self::Russian
        } else {
            Self::English
        }
    }
}

/// Check both format strings at compile time, including implicit captures.
macro_rules! tr {
    ($lang:expr, $en:literal, $ru:literal $(, $arg:expr)* $(,)?) => {
        match $lang {
            $crate::gui::locale::Language::English => format!($en $(, $arg)*),
            $crate::gui::locale::Language::Russian => format!($ru $(, $arg)*),
        }
    };
}
pub(super) use tr;

use crate::process::details::Failure;

impl Language {
    pub fn detail_failure(self, failure: Failure) -> &'static str {
        match failure {
            Failure::Denied => self.text("Access denied", "Доступ запрещён"),
            Failure::Exited => self.text("Process exited", "Процесс завершился"),
            Failure::Unavailable => self.text("Unavailable", "Недоступно"),
            Failure::UnsupportedPeb => self.text(
                "PEB inspection is unsupported for this architecture or Windows version",
                "Чтение PEB не поддерживается для этой архитектуры или версии Windows",
            ),
            Failure::EnvironmentTooLarge => self.text(
                "Environment exceeds the 1 MiB inspection limit",
                "Размер блока среды превышает предел проверки 1 МиБ",
            ),
        }
    }

    pub fn detail_loading(self) -> &'static str {
        self.text("Collecting…", "Сбор данных…")
    }

    pub fn port_lookup_hint(self) -> &'static str {
        self.text(
            "TCP listeners, UDP binds, and connection endpoints. Use the header filters to narrow the results.",
            "Прослушиваемые TCP-порты, привязки UDP и конечные точки соединений. Используйте фильтры в заголовках.",
        )
    }
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Context, FontId, RawInput};

    #[test]
    fn default_fonts_cover_russian_chrome_and_monospace_paths() {
        let ctx = Context::default();
        let alphabet = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдеёжзийклмнопрстуфхцчшщъыьэюя";
        let mut output = ctx.run_ui(RawInput::default(), |ui| {
            ui.fonts_mut(|fonts| {
                for id in [FontId::proportional(14.0), FontId::monospace(14.0)] {
                    for ch in alphabet.chars() {
                        assert!(fonts.has_glyph(&id, ch), "missing {ch} in {id:?}");
                    }
                }
            });
        });
        output.textures_delta.clear();
    }
}
