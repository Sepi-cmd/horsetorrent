//! Colour themes.
//!
//! Two built-ins are derived from the attached CaucasusSlopes palettes
//! (`caucasus-dark` and `caucasus-light`). Custom themes are TOML files in
//! `<config>/horsetorrent/themes/<name>.toml` with role names such as
//! `bg = "#2B3026"`; missing roles inherit from `caucasus-dark`.

use std::fs;
use std::path::Path;

use ratatui::style::{Color, Modifier, Style};

use crate::toml_lite::TomlTable;

pub const DARK_THEME: &str = "caucasus-dark";
pub const LIGHT_THEME: &str = "caucasus-light";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    pub name: String,
    pub bg: Color,
    pub text: Color,
    pub list_bg: Color,
    pub list_text: Color,
    pub alt_row: Color,
    pub button_bg: Color,
    pub button_text: Color,
    pub selection_bg: Color,
    pub selection_text: Color,
    pub link: Color,
    pub visited: Color,
    pub active_title: Color,
    pub active_title_text: Color,
    pub inactive_title: Color,
    pub inactive_title_text: Color,
    pub frame: Color,
    pub ok: Color,
    pub warning: Color,
    pub error: Color,
    pub muted: Color,
    pub faint: Color,
    pub accent: Color,
}

const fn rgb(hex: u32) -> Color {
    Color::Rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

impl Theme {
    pub fn caucasus_dark() -> Self {
        Self {
            name: DARK_THEME.to_string(),
            bg: rgb(0x2B3026),
            text: rgb(0xD9DDD0),
            list_bg: rgb(0x1E221A),
            list_text: rgb(0xE6E9DF),
            alt_row: rgb(0x262B22),
            button_bg: rgb(0x373D31),
            button_text: rgb(0xD9DDD0),
            selection_bg: rgb(0x5F6F3E),
            selection_text: rgb(0xF4F6EE),
            link: rgb(0x829CD2),
            visited: rgb(0xA096BE),
            active_title: rgb(0x54623A),
            active_title_text: rgb(0xF4F6EE),
            inactive_title: rgb(0x3A3F36),
            inactive_title_text: rgb(0x8C9284),
            frame: rgb(0x4A5143),
            ok: rgb(0x8FA06A),
            warning: rgb(0xD4B04A),
            error: rgb(0xD9705F),
            muted: rgb(0x9AA08F),
            faint: rgb(0x7A8070),
            accent: rgb(0x6FB0AA),
        }
    }

    pub fn caucasus_light() -> Self {
        Self {
            name: LIGHT_THEME.to_string(),
            bg: rgb(0xC4C4C8),
            text: rgb(0x24281E),
            list_bg: rgb(0xE6E6E8),
            list_text: rgb(0x1C2018),
            alt_row: rgb(0xD6D6D9),
            button_bg: rgb(0xB8B9BC),
            button_text: rgb(0x24281E),
            selection_bg: rgb(0x54603C),
            selection_text: rgb(0xF8FAF4),
            link: rgb(0x3E4E70),
            visited: rgb(0x646070),
            active_title: rgb(0x2E3425),
            active_title_text: rgb(0xF4F6EE),
            inactive_title: rgb(0x8C8E94),
            inactive_title_text: rgb(0x46484C),
            frame: rgb(0x989A9E),
            ok: rgb(0x54603C),
            warning: rgb(0xA8892F),
            error: rgb(0xA33A2E),
            muted: rgb(0x5F6458),
            faint: rgb(0x7A7F72),
            accent: rgb(0x3F6E6E),
        }
    }

    pub fn builtin(name: &str) -> Option<Self> {
        match name {
            DARK_THEME => Some(Self::caucasus_dark()),
            LIGHT_THEME => Some(Self::caucasus_light()),
            _ => None,
        }
    }

    pub fn builtins() -> [Self; 2] {
        [Self::caucasus_dark(), Self::caucasus_light()]
    }

    pub fn is_builtin(name: &str) -> bool {
        matches!(name, DARK_THEME | LIGHT_THEME)
    }

    /// Resolves a built-in or custom theme by name; unknown names fall back
    /// to the dark theme so a stale config can never break rendering.
    pub fn resolve(name: &str, custom: &[Theme]) -> Self {
        if let Some(theme) = Self::builtin(name) {
            return theme;
        }
        if let Some(theme) = custom.iter().find(|theme| theme.name == name) {
            return theme.clone();
        }
        Self::caucasus_dark()
    }

    /// Parses a custom theme. Unknown role names are ignored so files remain
    /// forward compatible; malformed colour values are rejected.
    pub fn from_toml(name: &str, text: &str) -> Result<Self, String> {
        let clean_name = name.trim();
        if clean_name.is_empty()
            || clean_name.len() > 64
            || clean_name.chars().any(|c| c.is_control())
        {
            return Err("некорректное имя темы".into());
        }
        let table = TomlTable::parse(text)?;
        let mut theme = Self::caucasus_dark();
        theme.name = clean_name.to_string();

        for (key, value) in table.iter() {
            let role = key.strip_prefix("colors.").unwrap_or(key);
            let role = role.strip_prefix("theme.").unwrap_or(role);
            let Some(color_text) = value.as_str() else {
                continue;
            };
            let Some(slot) = theme.role_mut(role) else {
                continue;
            };
            *slot = parse_hex_color(color_text)
                .map_err(|e| format!("тема {clean_name}: роль {role}: {e}"))?;
        }
        Ok(theme)
    }

    fn role_mut(&mut self, role: &str) -> Option<&mut Color> {
        Some(match role {
            "bg" | "background" => &mut self.bg,
            "text" | "foreground" => &mut self.text,
            "list_bg" => &mut self.list_bg,
            "list_text" => &mut self.list_text,
            "alt_row" => &mut self.alt_row,
            "button_bg" => &mut self.button_bg,
            "button_text" => &mut self.button_text,
            "selection_bg" => &mut self.selection_bg,
            "selection_text" => &mut self.selection_text,
            "link" => &mut self.link,
            "visited" => &mut self.visited,
            "active_title" => &mut self.active_title,
            "active_title_text" => &mut self.active_title_text,
            "inactive_title" => &mut self.inactive_title,
            "inactive_title_text" => &mut self.inactive_title_text,
            "frame" | "border" => &mut self.frame,
            "ok" | "success" => &mut self.ok,
            "warning" | "warn" => &mut self.warning,
            "error" | "err" => &mut self.error,
            "muted" => &mut self.muted,
            "faint" => &mut self.faint,
            "accent" | "teal" | "cyan" => &mut self.accent,
            _ => return None,
        })
    }

    pub fn root_style(&self) -> Style {
        Style::default().fg(self.text).bg(self.bg)
    }

    pub fn list_style(&self) -> Style {
        Style::default().fg(self.list_text).bg(self.list_bg)
    }

    pub fn selection_style(&self) -> Style {
        Style::default()
            .fg(self.selection_text)
            .bg(self.selection_bg)
            .add_modifier(Modifier::BOLD)
    }

    pub fn title_style(&self) -> Style {
        Style::default()
            .fg(self.active_title_text)
            .bg(self.active_title)
            .add_modifier(Modifier::BOLD)
    }

    pub fn border_style(&self) -> Style {
        Style::default().fg(self.frame).bg(self.list_bg)
    }

    pub fn muted_style(&self) -> Style {
        Style::default().fg(self.muted).bg(self.list_bg)
    }

    pub fn error_style(&self) -> Style {
        Style::default().fg(self.error).add_modifier(Modifier::BOLD)
    }

    pub fn ok_style(&self) -> Style {
        Style::default().fg(self.ok).add_modifier(Modifier::BOLD)
    }

    pub fn warning_style(&self) -> Style {
        Style::default().fg(self.warning)
    }
}

impl Default for Theme {
    fn default() -> Self {
        Self::caucasus_dark()
    }
}

pub fn parse_hex_color(text: &str) -> Result<Color, String> {
    let raw = text.trim().strip_prefix('#').unwrap_or(text.trim());
    if raw.len() != 6 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("ожидался цвет #RRGGBB, получено «{text}»"));
    }
    let value = u32::from_str_radix(raw, 16).map_err(|_| format!("некорректный цвет «{text}»"))?;
    Ok(rgb(value))
}

/// Loads `*.toml` custom themes from `dir`. Missing directory is fine.
pub fn load_custom_themes(dir: &Path) -> (Vec<Theme>, Vec<String>) {
    let mut themes = Vec::new();
    let mut errors = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (themes, errors),
        Err(e) => {
            errors.push(format!(
                "не удалось прочитать каталог тем {}: {e}",
                dir.display()
            ));
            return (themes, errors);
        }
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        })
        .collect();
    files.sort();
    for path in files {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if Theme::is_builtin(stem) {
            errors.push(format!(
                "тема {} пропущена: имя совпадает со встроенной темой",
                path.display()
            ));
            continue;
        }
        match fs::read_to_string(&path)
            .map_err(|e| format!("не удалось прочитать {}: {e}", path.display()))
            .and_then(|text| Theme::from_toml(stem, &text))
        {
            Ok(theme) => themes.push(theme),
            Err(e) => errors.push(format!("тема {}: {e}", path.display())),
        }
    }
    (themes, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_use_attached_palettes() {
        let dark = Theme::builtin(DARK_THEME).unwrap();
        assert_eq!(dark.bg, Color::Rgb(0x2B, 0x30, 0x26));
        assert_eq!(dark.text, Color::Rgb(0xD9, 0xDD, 0xD0));
        assert_eq!(dark.list_bg, Color::Rgb(0x1E, 0x22, 0x1A));
        assert_eq!(dark.selection_bg, Color::Rgb(0x5F, 0x6F, 0x3E));
        assert_eq!(dark.selection_text, Color::Rgb(0xF4, 0xF6, 0xEE));
        assert_eq!(dark.ok, Color::Rgb(0x8F, 0xA0, 0x6A));
        assert_eq!(dark.warning, Color::Rgb(0xD4, 0xB0, 0x4A));
        assert_eq!(dark.error, Color::Rgb(0xD9, 0x70, 0x5F));
        assert_eq!(dark.active_title, Color::Rgb(0x54, 0x62, 0x3A));
        assert_eq!(dark.link, Color::Rgb(0x82, 0x9C, 0xD2));

        let light = Theme::builtin(LIGHT_THEME).unwrap();
        assert_eq!(light.bg, Color::Rgb(0xC4, 0xC4, 0xC8));
        assert_eq!(light.text, Color::Rgb(0x24, 0x28, 0x1E));
        assert_eq!(light.list_bg, Color::Rgb(0xE6, 0xE6, 0xE8));
        assert_eq!(light.selection_bg, Color::Rgb(0x54, 0x60, 0x3C));
        assert_eq!(light.selection_text, Color::Rgb(0xF8, 0xFA, 0xF4));
        assert_eq!(light.ok, Color::Rgb(0x54, 0x60, 0x3C));
        assert_eq!(light.warning, Color::Rgb(0xA8, 0x89, 0x2F));
        assert_eq!(light.error, Color::Rgb(0xA3, 0x3A, 0x2E));
        assert_eq!(light.active_title, Color::Rgb(0x2E, 0x34, 0x25));
        assert_eq!(light.link, Color::Rgb(0x3E, 0x4E, 0x70));
        assert_eq!(dark.name, DARK_THEME);
        assert_eq!(light.name, LIGHT_THEME);
    }

    #[test]
    fn resolves_unknown_to_dark_and_parses_custom_toml() {
        assert_eq!(Theme::resolve("missing", &[]).name, DARK_THEME);
        let custom = Theme::from_toml(
            "neon",
            "bg = \"#010203\"\ntext = \"#aabbcc\"\n[colors]\nok = \"#00ff00\"\nerror = \"#ff0000\"\n",
        )
        .unwrap();
        assert_eq!(custom.name, "neon");
        assert_eq!(custom.bg, Color::Rgb(1, 2, 3));
        assert_eq!(custom.text, Color::Rgb(0xAA, 0xBB, 0xCC));
        assert_eq!(custom.ok, Color::Rgb(0, 255, 0));
        assert_eq!(custom.error, Color::Rgb(255, 0, 0));
        // Unspecified roles inherit the dark palette.
        assert_eq!(custom.frame, Theme::caucasus_dark().frame);
        assert_eq!(Theme::resolve("neon", &[custom]).name, "neon");

        assert!(Theme::from_toml("bad", "bg = \"#zzzzzz\"\n").is_err());
        assert!(Theme::from_toml("bad", "bg = 123\n").is_ok()); // non-string ignored
    }

    #[test]
    fn loads_custom_theme_directory() {
        let base = std::env::temp_dir().join(format!(
            "horsetorrent-themes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("moss.toml"), "bg = \"#102030\"\n").unwrap();
        fs::write(base.join("broken.toml"), "bg = \"nope\"\n").unwrap();
        fs::write(base.join("caucasus-dark.toml"), "bg = \"#000000\"\n").unwrap();
        let (themes, errors) = load_custom_themes(&base);
        assert_eq!(themes.len(), 1);
        assert_eq!(themes[0].name, "moss");
        assert_eq!(themes[0].bg, Color::Rgb(0x10, 0x20, 0x30));
        assert_eq!(errors.len(), 2);
        fs::remove_dir_all(base).unwrap();
    }
}
