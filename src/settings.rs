//! Persistent TOML settings and XDG-style application paths.

use std::fs;
use std::path::{Path, PathBuf};

use crate::toml_lite::{quote, TomlTable, TomlValue};

pub const DEFAULT_THEME: &str = "caucasus-dark";
pub const DEFAULT_DHT_BOOTSTRAP: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
];
pub const MAX_LIMIT_KIB: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionMode {
    /// Plaintext BitTorrent connections only.
    Disable,
    /// Opportunistic encryption: accepts both MSE/PE and plaintext; outgoing
    /// connections can fall back between plaintext and MSE.
    Prefer,
    /// MSE/PE with RC4 only. Plaintext peers are rejected.
    Require,
}

impl EncryptionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            EncryptionMode::Disable => "disable",
            EncryptionMode::Prefer => "prefer",
            EncryptionMode::Require => "require",
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "disable" | "disabled" | "off" | "none" => Ok(EncryptionMode::Disable),
            "prefer" | "preferred" | "auto" => Ok(EncryptionMode::Prefer),
            "require" | "required" | "on" => Ok(EncryptionMode::Require),
            other => Err(format!(
                "неизвестный режим шифрования «{other}» (disable/prefer/require)"
            )),
        }
    }

    pub fn next(self) -> Self {
        match self {
            EncryptionMode::Disable => EncryptionMode::Prefer,
            EncryptionMode::Prefer => EncryptionMode::Require,
            EncryptionMode::Require => EncryptionMode::Disable,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            EncryptionMode::Disable => EncryptionMode::Require,
            EncryptionMode::Prefer => EncryptionMode::Disable,
            EncryptionMode::Require => EncryptionMode::Prefer,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            EncryptionMode::Disable => "выключено",
            EncryptionMode::Prefer => "предпочтительно (fallback)",
            EncryptionMode::Require => "требуется (MSE/RC4)",
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            EncryptionMode::Disable => 0,
            EncryptionMode::Prefer => 1,
            EncryptionMode::Require => 2,
        }
    }

    pub fn from_u8(value: u8) -> Self {
        match value {
            0 => EncryptionMode::Disable,
            2 => EncryptionMode::Require,
            _ => EncryptionMode::Prefer,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub download_dir: PathBuf,
    pub theme: String,
    pub listen_port: u16,
    pub encryption: EncryptionMode,
    pub enable_dht: bool,
    pub enable_pex: bool,
    pub enable_udp_trackers: bool,
    pub download_limit_kib: u64,
    pub upload_limit_kib: u64,
    pub dht_bootstrap: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            download_dir: PathBuf::from("downloads"),
            theme: DEFAULT_THEME.to_string(),
            listen_port: 6881,
            encryption: EncryptionMode::Prefer,
            enable_dht: true,
            enable_pex: true,
            enable_udp_trackers: true,
            download_limit_kib: 0,
            upload_limit_kib: 0,
            dht_bootstrap: DEFAULT_DHT_BOOTSTRAP
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

impl Settings {
    pub fn download_limit_bps(&self) -> u64 {
        self.download_limit_kib.saturating_mul(1024)
    }

    pub fn upload_limit_bps(&self) -> u64 {
        self.upload_limit_kib.saturating_mul(1024)
    }

    pub fn sanitize(&mut self) {
        if self.theme.trim().is_empty()
            || self.theme.len() > 64
            || self.theme.chars().any(|c| c.is_control())
        {
            self.theme = DEFAULT_THEME.to_string();
        }
        // 0 means "pick a free port automatically".
        self.download_limit_kib = self.download_limit_kib.min(MAX_LIMIT_KIB);
        self.upload_limit_kib = self.upload_limit_kib.min(MAX_LIMIT_KIB);
        if self.download_dir.as_os_str().is_empty()
            || self
                .download_dir
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control())
        {
            self.download_dir = PathBuf::from("downloads");
        }
        if self.dht_bootstrap.is_empty() {
            self.dht_bootstrap = DEFAULT_DHT_BOOTSTRAP
                .iter()
                .map(|s| (*s).to_string())
                .collect();
        }
        self.dht_bootstrap.retain(|entry| {
            let trimmed = entry.trim();
            !trimmed.is_empty()
                && trimmed.len() <= 255
                && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
                && trimmed.contains(':')
        });
        if self.dht_bootstrap.len() > 16 {
            self.dht_bootstrap.truncate(16);
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("не удалось прочитать {}: {e}", path.display())),
        };
        Self::from_toml(&text)
    }

    pub fn from_toml(text: &str) -> Result<Self, String> {
        let table = TomlTable::parse(text)?;
        let mut settings = Self::default();

        if let Some(value) = table.get("general.download_dir") {
            let text = value
                .as_str()
                .ok_or_else(|| "TOML: general.download_dir должен быть строкой".to_string())?;
            if text.trim().is_empty() || text.len() > 4096 || text.chars().any(|c| c.is_control()) {
                return Err("TOML: некорректный general.download_dir".into());
            }
            settings.download_dir = PathBuf::from(text);
        }
        if let Some(theme) = table.get_str("ui.theme")? {
            if theme.trim().is_empty() || theme.len() > 64 || theme.chars().any(|c| c.is_control())
            {
                return Err("TOML: некорректное имя ui.theme".into());
            }
            settings.theme = theme.to_string();
        }
        if let Some(port) = table.get_i64("network.listen_port")? {
            if !(0..=u16::MAX as i64).contains(&port) {
                return Err(format!(
                    "TOML: network.listen_port должен быть в диапазоне 0..={} (0 = авто)",
                    u16::MAX
                ));
            }
            settings.listen_port = port as u16;
        }
        if let Some(mode) = table.get_str("network.encryption")? {
            settings.encryption = EncryptionMode::parse(mode).map_err(|e| format!("TOML: {e}"))?;
        }
        for (key, slot) in [
            ("network.enable_dht", &mut settings.enable_dht),
            ("network.enable_pex", &mut settings.enable_pex),
            (
                "network.enable_udp_trackers",
                &mut settings.enable_udp_trackers,
            ),
        ] {
            if let Some(value) = table.get_bool(key)? {
                *slot = value;
            }
        }
        if let Some(value) = table.get("network.dht_bootstrap") {
            let items = value
                .as_array()
                .ok_or_else(|| "TOML: network.dht_bootstrap должен быть массивом".to_string())?;
            settings.dht_bootstrap.clear();
            for item in items {
                let text = item.as_str().ok_or_else(|| {
                    "TOML: элементы network.dht_bootstrap должны быть строками".to_string()
                })?;
                settings.dht_bootstrap.push(text.to_string());
            }
            if settings.dht_bootstrap.len() > 16 {
                return Err(
                    "TOML: слишком много адресов network.dht_bootstrap (максимум 16)".into(),
                );
            }
        }
        for (key, slot) in [
            ("limits.download_kib", &mut settings.download_limit_kib),
            ("limits.upload_kib", &mut settings.upload_limit_kib),
        ] {
            if let Some(value) = table.get_i64(key)? {
                if value < 0 || value as u64 > MAX_LIMIT_KIB {
                    return Err(format!(
                        "TOML: {key} должен быть в диапазоне 0..={MAX_LIMIT_KIB}"
                    ));
                }
                *slot = value as u64;
            }
        }
        settings.sanitize();
        Ok(settings)
    }

    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str("# HorseTorrent configuration (TOML)\n");
        out.push_str("[general]\n");
        out.push_str(&format!(
            "download_dir = {}\n\n",
            quote(&self.download_dir.to_string_lossy())
        ));
        out.push_str("[ui]\n");
        out.push_str(&format!("theme = {}\n\n", quote(&self.theme)));
        out.push_str("[network]\n");
        out.push_str(&format!("listen_port = {}\n", self.listen_port));
        out.push_str(&format!(
            "encryption = {}\n",
            quote(self.encryption.as_str())
        ));
        out.push_str(&format!("enable_dht = {}\n", self.enable_dht));
        out.push_str(&format!("enable_pex = {}\n", self.enable_pex));
        out.push_str(&format!(
            "enable_udp_trackers = {}\n",
            self.enable_udp_trackers
        ));
        let bootstrap: Vec<String> = self
            .dht_bootstrap
            .iter()
            .map(|entry| quote(entry))
            .collect();
        out.push_str(&format!("dht_bootstrap = [{}]\n\n", bootstrap.join(", ")));
        out.push_str("[limits]\n");
        out.push_str(&format!("download_kib = {}\n", self.download_limit_kib));
        out.push_str(&format!("upload_kib = {}\n", self.upload_limit_kib));
        out
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("не удалось создать {}: {e}", parent.display()))?;
        }
        let mut clean = self.clone();
        clean.sanitize();
        let text = clean.to_toml();
        let tmp = path.with_extension(format!("toml.tmp.{}", std::process::id()));
        fs::write(&tmp, text).map_err(|e| format!("не удалось записать {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("не удалось сохранить {}: {e}", path.display()))
    }
}

/// XDG-like config/data locations. Tests and embedders can use `AppPaths::at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub config_file: PathBuf,
    pub themes_dir: PathBuf,
    pub data_dir: PathBuf,
    pub torrents_dir: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Self {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let config_root = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".config")))
            .unwrap_or_else(|| PathBuf::from(".config"));
        let data_root = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".local").join("share")))
            .unwrap_or_else(|| PathBuf::from(".local").join("share"));
        Self::from_roots(&config_root, &data_root)
    }

    pub fn from_roots(config_root: &Path, data_root: &Path) -> Self {
        let config_dir = config_root.join("horsetorrent");
        let data_dir = data_root.join("horsetorrent");
        Self {
            config_file: config_dir.join("config.toml"),
            themes_dir: config_dir.join("themes"),
            torrents_dir: data_dir.join("torrents"),
            config_dir,
            data_dir,
        }
    }

    /// Isolated paths for tests: `<base>/config/...` and `<base>/data/...`.
    pub fn at(base: &Path) -> Self {
        Self::from_roots(&base.join("config"), &base.join("data"))
    }

    /// Uses an explicit config file (`--config`); custom themes are looked up
    /// in a `themes/` directory next to it when it has a parent directory.
    pub fn override_config(&mut self, config_file: PathBuf) {
        if let Some(parent) = config_file.parent() {
            if !parent.as_os_str().is_empty() {
                self.config_dir = parent.to_path_buf();
                self.themes_dir = parent.join("themes");
            }
        }
        self.config_file = config_file;
    }
}

/// Reads a TOML array only when it is a string array (used by tests/embedders).
pub fn string_array_value(items: &[&str]) -> TomlValue {
    TomlValue::Array(
        items
            .iter()
            .map(|item| TomlValue::String((*item).to_string()))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "horsetorrent-settings-{tag}-{}-{unique}",
            std::process::id()
        ))
    }

    #[test]
    fn defaults_and_toml_roundtrip() {
        let mut settings = Settings::default();
        assert_eq!(settings.listen_port, 6881);
        assert_eq!(settings.encryption, EncryptionMode::Prefer);
        assert_eq!(settings.download_limit_kib, 0);
        settings.download_dir = PathBuf::from("/data/Мои загрузки");
        settings.theme = "caucasus-light".into();
        settings.listen_port = 7000;
        settings.encryption = EncryptionMode::Require;
        settings.enable_dht = false;
        settings.enable_pex = false;
        settings.enable_udp_trackers = false;
        settings.download_limit_kib = 512;
        settings.upload_limit_kib = 128;
        settings.dht_bootstrap = vec!["127.0.0.1:6881".into()];

        let text = settings.to_toml();
        let parsed = Settings::from_toml(&text).unwrap();
        assert_eq!(parsed, settings);
        assert!(!Settings::from_toml("").is_err());
        assert_eq!(Settings::from_toml("").unwrap(), Settings::default());
    }

    #[test]
    fn rejects_invalid_values_and_parses_aliases() {
        assert_eq!(
            EncryptionMode::parse(" disabled ").unwrap(),
            EncryptionMode::Disable
        );
        assert_eq!(
            EncryptionMode::parse("AUTO").unwrap(),
            EncryptionMode::Prefer
        );
        assert!(EncryptionMode::parse("rot13").is_err());
        assert!(Settings::from_toml("[network]\nlisten_port = 70000\n").is_err());
        assert!(Settings::from_toml("[limits]\ndownload_kib = -1\n").is_err());
        assert!(Settings::from_toml("[network]\nencryption = \"wat\"\n").is_err());
        assert!(Settings::from_toml("[network]\nenable_dht = 1\n").is_err());
        // Unknown keys are ignored for forward compatibility.
        assert!(Settings::from_toml("[future]\nthing = 1\n").is_ok());
    }

    #[test]
    fn saves_and_loads_file_atomically() {
        let base = temp_path("file");
        let path = base.join("nested").join("config.toml");
        let settings = Settings {
            theme: "caucasus-light".into(),
            upload_limit_kib: 64,
            ..Settings::default()
        };
        settings.save(&path).unwrap();
        let loaded = Settings::load(&path).unwrap();
        assert_eq!(loaded, settings);
        assert_eq!(
            Settings::load(&base.join("missing.toml")).unwrap(),
            Settings::default()
        );

        let paths = AppPaths::at(&base);
        assert_eq!(paths.torrents_dir, base.join("data/horsetorrent/torrents"));
        assert_eq!(
            paths.config_file,
            base.join("config/horsetorrent/config.toml")
        );
        fs::remove_dir_all(&base).unwrap();
    }
}
