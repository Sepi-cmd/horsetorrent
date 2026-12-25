//! TUI application state and input handling (ratatui/crossterm independent of networking).
//!
//! `App::new` keeps the original in-memory behaviour used by embedders and
//! tests: no config files, no listener/DHT and the legacy download-only
//! worker. `App::persistent` is the full TUI mode used by `main`: it loads
//! custom themes, starts the shared peer listener and DHT, restores the saved
//! `.torrent` list and seeds completed torrents until shutdown.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::dht::{self, Dht};
use crate::killswitch::Killswitch;
use crate::model::{AppEvent, StatsUpdate, TorrentStatus};
use crate::server::Server;
use crate::settings::{AppPaths, Settings, MAX_LIMIT_KIB};
use crate::shared::NetRuntime;
use crate::state;
use crate::theme::{self, Theme};
use crate::torrent::TorrentMeta;
use crate::util::{expand_tilde, sanitize_text};
use crate::worker;

const MAX_LOGS: usize = 500;
const MAX_PATH_INPUT_CHARS: usize = 512;

#[derive(Debug, Clone)]
pub struct TorrentRow {
    pub id: usize,
    pub name: String,
    pub info_hash: String,
    pub total: u64,
    pub downloaded: u64,
    pub uploaded: u64,
    pub verified_pieces: usize,
    pub piece_count: usize,
    pub speed_bps: f64,
    pub peers_known: usize,
    pub peers_connected: usize,
    pub status: TorrentStatus,
    /// Expected path of the payload (download root + torrent name).
    pub path: PathBuf,
}

impl TorrentRow {
    pub fn percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.downloaded as f64 / self.total as f64 * 100.0).clamp(0.0, 100.0)
        }
    }
}

#[derive(Debug, Clone)]
pub struct PickerEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct FilePicker {
    pub cwd: PathBuf,
    pub entries: Vec<PickerEntry>,
    pub selected: usize,
    pub error: Option<String>,
}

impl FilePicker {
    /// Opens a picker in `dir`. Only directories and `*.torrent` files are listed.
    pub fn open(dir: &Path) -> Result<Self, String> {
        let cwd = dir
            .canonicalize()
            .map_err(|e| format!("не удалось открыть каталог {}: {e}", dir.display()))?;
        if !cwd.is_dir() {
            return Err(format!("{} не является каталогом", cwd.display()));
        }
        let mut picker = Self {
            cwd,
            entries: Vec::new(),
            selected: 0,
            error: None,
        };
        picker.reload();
        Ok(picker)
    }

    fn reload(&mut self) {
        self.entries.clear();
        self.selected = 0;
        self.error = None;

        if let Some(parent) = self.cwd.parent() {
            self.entries.push(PickerEntry {
                name: "..".into(),
                path: parent.to_path_buf(),
                is_dir: true,
            });
        }

        let read_dir = match fs::read_dir(&self.cwd) {
            Ok(rd) => rd,
            Err(e) => {
                self.error = Some(format!("не удалось прочитать каталог: {e}"));
                return;
            }
        };

        let mut listed = Vec::new();
        for entry in read_dir.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.is_empty() || name.chars().any(|c| c.is_control()) {
                continue;
            }
            let is_dir = path.is_dir();
            if is_dir {
                listed.push(PickerEntry {
                    name,
                    path,
                    is_dir: true,
                });
                continue;
            }
            let is_torrent = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("torrent"));
            if is_torrent && path.is_file() {
                listed.push(PickerEntry {
                    name,
                    path,
                    is_dir: false,
                });
            }
        }

        listed.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.entries.extend(listed);
    }

    pub fn navigate(&mut self, path: &Path) {
        if !path.is_dir() {
            self.error = Some(format!("{} не является каталогом", path.display()));
            return;
        }
        match path.canonicalize() {
            Ok(cwd) => {
                self.cwd = cwd;
                self.reload();
            }
            Err(e) => self.error = Some(format!("не удалось открыть {}: {e}", path.display())),
        }
    }

    pub fn go_up(&mut self) {
        match self.cwd.parent() {
            Some(parent) => {
                let parent = parent.to_path_buf();
                self.navigate(&parent);
            }
            None => self.error = Some("выше корня подняться нельзя".into()),
        }
    }

    pub fn move_selection(&mut self, delta: isize) {
        if self.entries.is_empty() {
            return;
        }
        let len = self.entries.len() as isize;
        self.selected = (self.selected as isize + delta).rem_euclid(len) as usize;
    }

    pub fn selected_entry(&self) -> Option<&PickerEntry> {
        self.entries.get(self.selected)
    }
}

/// Number of rows in the built-in settings screen.
pub const SETTINGS_ROWS: usize = 9;

/// Rows of the built-in settings screen, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingField {
    Theme,
    ListenPort,
    Encryption,
    Dht,
    Pex,
    UdpTrackers,
    DownloadLimit,
    UploadLimit,
    DownloadDir,
}

impl SettingField {
    pub const ALL: [SettingField; SETTINGS_ROWS] = [
        SettingField::Theme,
        SettingField::ListenPort,
        SettingField::Encryption,
        SettingField::Dht,
        SettingField::Pex,
        SettingField::UdpTrackers,
        SettingField::DownloadLimit,
        SettingField::UploadLimit,
        SettingField::DownloadDir,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SettingField::Theme => "Тема",
            SettingField::ListenPort => "Порт прослушивания",
            SettingField::Encryption => "Шифрование",
            SettingField::Dht => "DHT",
            SettingField::Pex => "PEX",
            SettingField::UdpTrackers => "UDP-трекеры",
            SettingField::DownloadLimit => "Лимит загрузки",
            SettingField::UploadLimit => "Лимит отдачи",
            SettingField::DownloadDir => "Каталог загрузки",
        }
    }

    pub fn value(self, settings: &Settings) -> String {
        match self {
            SettingField::Theme => settings.theme.clone(),
            SettingField::ListenPort => {
                if settings.listen_port == 0 {
                    "0 (авто)".to_string()
                } else {
                    settings.listen_port.to_string()
                }
            }
            SettingField::Encryption => format!(
                "{} · {}",
                settings.encryption.as_str(),
                settings.encryption.label()
            ),
            SettingField::Dht => enabled_label(settings.enable_dht),
            SettingField::Pex => enabled_label(settings.enable_pex),
            SettingField::UdpTrackers => enabled_label(settings.enable_udp_trackers),
            SettingField::DownloadLimit => limit_label(settings.download_limit_kib),
            SettingField::UploadLimit => limit_label(settings.upload_limit_kib),
            SettingField::DownloadDir => settings.download_dir.display().to_string(),
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            SettingField::Theme => {
                "Enter/→ — следующая тема, ← — предыдущая; t на главном экране тоже переключает"
            }
            SettingField::ListenPort => {
                "Enter — ввести порт 0..=65535 (0 = автоматически выбрать свободный)"
            }
            SettingField::Encryption => {
                "disable — plaintext, prefer — MSE с откатом, require — только MSE/PE (RC4)"
            }
            SettingField::Dht => "Mainline DHT (BEP 5): поиск пиров и анонс без трекера",
            SettingField::Pex => "Peer Exchange (BEP 10/12) через расширенный протокол",
            SettingField::UdpTrackers => "UDP-трекеры (BEP 15) в дополнение к HTTP/HTTPS",
            SettingField::DownloadLimit => {
                "Enter — ввести лимит в КиБ/с (0 = без ограничения), применяется сразу"
            }
            SettingField::UploadLimit => {
                "Enter — ввести лимит в КиБ/с (0 = без ограничения), применяется сразу"
            }
            SettingField::DownloadDir => "Enter — изменить каталог для новых загрузок",
        }
    }

    fn is_text_edit(self) -> bool {
        matches!(
            self,
            SettingField::ListenPort
                | SettingField::DownloadLimit
                | SettingField::UploadLimit
                | SettingField::DownloadDir
        )
    }
}

fn enabled_label(enabled: bool) -> String {
    if enabled {
        "включено".to_string()
    } else {
        "выключено".to_string()
    }
}

fn limit_label(kib: u64) -> String {
    if kib == 0 {
        "без лимита".to_string()
    } else {
        format!("{kib} КиБ/с")
    }
}

pub enum InputMode {
    Normal,
    PathInput {
        buffer: String,
    },
    FilePicker(FilePicker),
    Settings {
        selected: usize,
        editing: Option<String>,
    },
}

pub struct App {
    pub torrents: Vec<TorrentRow>,
    pub selected: usize,
    pub logs: VecDeque<String>,
    pub mode: InputMode,
    pub kill: Arc<Killswitch>,
    pub stop: Arc<AtomicBool>,
    tx: Sender<AppEvent>,
    rx: Receiver<AppEvent>,
    next_id: usize,
    pub download_dir: PathBuf,
    pub should_quit: bool,
    last_picker_dir: PathBuf,

    pub settings: Settings,
    pub paths: Option<AppPaths>,
    pub net: Arc<NetRuntime>,
    pub themes: Vec<Theme>,
    pub theme_index: usize,
    pub listener: Option<Arc<Server>>,
    pub dht: Option<Dht>,
    hash_by_id: HashMap<usize, [u8; 20]>,
    worker_stops: HashMap<usize, Arc<AtomicBool>>,
    bound_requested_port: Option<u16>,
}

impl App {
    /// In-memory application used by tests/embedders: no config persistence,
    /// no listener/DHT, legacy download-only workers.
    pub fn new(download_dir: PathBuf) -> Self {
        let (tx, rx) = mpsc::channel();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let kill = Arc::new(Killswitch::new());
        let stop = Arc::new(AtomicBool::new(false));
        let settings = Settings {
            download_dir: download_dir.clone(),
            ..Settings::default()
        };
        let net = NetRuntime::new(&settings, Arc::clone(&kill), Arc::clone(&stop));
        let themes = Theme::builtins().to_vec();
        let mut app = Self {
            torrents: Vec::new(),
            selected: 0,
            logs: VecDeque::new(),
            mode: InputMode::Normal,
            kill,
            stop,
            tx,
            rx,
            next_id: 1,
            download_dir,
            should_quit: false,
            last_picker_dir: cwd,
            settings,
            paths: None,
            net,
            themes,
            theme_index: 0,
            listener: None,
            dht: None,
            hash_by_id: HashMap::new(),
            worker_stops: HashMap::new(),
            bound_requested_port: None,
        };
        let dir = sanitize_text(&app.download_dir.display().to_string(), 300);
        app.push_log(format!("HorseTorrent запущен. Каталог загрузки: {dir}"));
        app
    }

    /// Persistent TUI application: config-backed settings, custom themes,
    /// listener/DHT startup and restoration of saved `.torrent` files.
    pub fn persistent(paths: AppPaths, mut settings: Settings) -> Self {
        settings.sanitize();
        let (tx, rx) = mpsc::channel();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let kill = Arc::new(Killswitch::new());
        let stop = Arc::new(AtomicBool::new(false));

        let (custom_themes, theme_errors) = theme::load_custom_themes(&paths.themes_dir);
        let mut themes = Theme::builtins().to_vec();
        themes.extend(custom_themes);
        let requested_theme = settings.theme.clone();
        let resolved = Theme::resolve(&requested_theme, &themes);
        let theme_index = themes
            .iter()
            .position(|theme| theme.name == resolved.name)
            .unwrap_or(0);
        settings.theme = themes[theme_index].name.clone();
        let unknown_theme = requested_theme != settings.theme;

        settings.download_dir = expand_setting_path(&settings.download_dir);
        let download_dir = settings.download_dir.clone();
        let net = NetRuntime::new(&settings, Arc::clone(&kill), Arc::clone(&stop));

        let mut app = Self {
            torrents: Vec::new(),
            selected: 0,
            logs: VecDeque::new(),
            mode: InputMode::Normal,
            kill,
            stop,
            tx,
            rx,
            next_id: 1,
            download_dir,
            should_quit: false,
            last_picker_dir: cwd,
            settings,
            paths: Some(paths),
            net,
            themes,
            theme_index,
            listener: None,
            dht: None,
            hash_by_id: HashMap::new(),
            worker_stops: HashMap::new(),
            bound_requested_port: None,
        };
        let dir = sanitize_text(&app.download_dir.display().to_string(), 300);
        app.push_log(format!("HorseTorrent запущен. Каталог загрузки: {dir}"));
        for error in theme_errors {
            app.push_log(format!("Темы: {error}"));
        }
        if unknown_theme {
            app.push_log(format!(
                "Тема «{requested_theme}» не найдена — используется {}",
                app.settings.theme
            ));
        }
        app.push_log(format!(
            "Настройки: {} · тема: {} · шифрование: {}",
            app.paths
                .as_ref()
                .map(|p| p.config_file.display().to_string())
                .unwrap_or_default(),
            app.settings.theme,
            app.settings.encryption.as_str()
        ));

        app.start_listener_and_log();
        if app.settings.enable_dht {
            app.start_dht_and_log();
        }
        app.restore_saved_torrents();
        app
    }

    pub fn theme(&self) -> &Theme {
        &self.themes[self.theme_index.min(self.themes.len().saturating_sub(1))]
    }

    fn sync_theme_index(&mut self) {
        let resolved = Theme::resolve(&self.settings.theme, &self.themes);
        let name = resolved.name;
        self.theme_index = self
            .themes
            .iter()
            .position(|theme| theme.name == name)
            .unwrap_or(0);
        if let Some(theme) = self.themes.get(self.theme_index) {
            self.settings.theme = theme.name.clone();
        }
    }

    fn persist_settings(&mut self) {
        let Some(paths) = self.paths.clone() else {
            return;
        };
        if let Err(e) = self.settings.save(&paths.config_file) {
            self.push_log(format!("Не удалось сохранить настройки: {e}"));
        }
    }

    /// Cycles through built-in themes and then loaded custom themes.
    pub fn cycle_theme(&mut self, delta: isize) {
        if self.themes.is_empty() {
            return;
        }
        let len = self.themes.len() as isize;
        self.theme_index = (self.theme_index as isize + delta).rem_euclid(len) as usize;
        let name = self.themes[self.theme_index].name.clone();
        if self.settings.theme != name {
            self.settings.theme = name;
            self.persist_settings();
            self.push_log(format!("Тема интерфейса: {}", self.settings.theme));
        }
    }

    fn start_listener_and_log(&mut self) {
        let requested = self.settings.listen_port;
        match Server::start(Arc::clone(&self.net), requested, self.tx.clone()) {
            Ok(server) => {
                let actual = server.port();
                self.bound_requested_port = Some(requested);
                self.listener = Some(server);
                self.push_log(format!(
                    "Слушатель пиров запущен на TCP-порту {actual} (запрошено {requested})"
                ));
            }
            Err(e) => {
                self.push_log(format!(
                    "Не удалось занять TCP-порт {requested} для слушателя: {e}"
                ));
                if requested != 0 {
                    match Server::start(Arc::clone(&self.net), 0, self.tx.clone()) {
                        Ok(server) => {
                            let actual = server.port();
                            self.bound_requested_port = Some(requested);
                            self.listener = Some(server);
                            self.push_log(format!(
                                "Слушатель пиров запущен на свободном TCP-порту {actual} (порт {requested} занят)"
                            ));
                        }
                        Err(e2) => self.push_log(format!("Слушатель пиров не запущен: {e2}")),
                    }
                }
            }
        }
    }

    fn start_dht_and_log(&mut self) {
        let bootstrap = dht::resolve_bootstrap(&self.settings.dht_bootstrap);
        let udp_port = self.net.listen_port();
        match Dht::start(Arc::clone(&self.net), udp_port, bootstrap.clone()) {
            Ok(dht) => {
                self.dht = Some(dht);
                self.push_log(format!(
                    "DHT запущен на UDP-порту {udp_port}; bootstrap-адресов: {}",
                    bootstrap.len()
                ));
            }
            Err(e) => {
                self.push_log(format!("DHT не запущен на UDP-порту {udp_port}: {e}"));
                if udp_port != 0 {
                    match Dht::start(Arc::clone(&self.net), 0, bootstrap) {
                        Ok(dht) => {
                            self.dht = Some(dht);
                            self.push_log("DHT запущен на свободном UDP-порту");
                        }
                        Err(e2) => self.push_log(format!("DHT не запущен: {e2}")),
                    }
                }
            }
        }
    }

    fn stop_dht(&mut self, message: &str) {
        if let Some(dht) = self.dht.take() {
            dht.shutdown();
            self.push_log(message);
        }
    }

    fn restore_saved_torrents(&mut self) {
        let Some(paths) = self.paths.clone() else {
            return;
        };
        let files = state::list_saved_torrents(&paths);
        let mut restored = 0usize;
        for file in files {
            match self.add_torrent(&file) {
                Ok(()) => restored += 1,
                Err(e) => {
                    let shown = sanitize_text(&file.display().to_string(), 160);
                    self.push_log(format!("Не удалось восстановить {shown}: {e}"));
                }
            }
        }
        if restored > 0 {
            self.push_log(format!("Восстановлено торрентов из хранилища: {restored}"));
        }
    }

    pub fn push_log(&mut self, message: impl AsRef<str>) {
        let line = sanitize_text(message.as_ref(), 800);
        self.logs.push_back(line);
        while self.logs.len() > MAX_LOGS {
            self.logs.pop_front();
        }
    }

    /// Drains events sent by worker threads and updates the torrent table.
    pub fn drain_events(&mut self) {
        while let Ok(event) = self.rx.try_recv() {
            match event {
                AppEvent::Log(line) => self.push_log(line),
                AppEvent::Stats(update) => self.apply_stats(update),
            }
        }
    }

    fn apply_stats(&mut self, update: StatsUpdate) {
        let Some(row) = self.torrents.iter_mut().find(|t| t.id == update.id) else {
            return;
        };
        row.total = update.total;
        row.downloaded = update.downloaded.min(update.total);
        row.uploaded = update.uploaded;
        row.piece_count = update.piece_count;
        row.verified_pieces = update.verified_pieces.min(update.piece_count);
        row.peers_known = update.peers_known;
        row.status = if self.kill.is_active() && !update.status.is_terminal() {
            TorrentStatus::Paused
        } else {
            update.status
        };
        if row.status == TorrentStatus::Downloading {
            row.speed_bps = update.speed_bps;
            row.peers_connected = update.peers_connected;
        } else {
            row.speed_bps = 0.0;
            row.peers_connected = 0;
        }
    }

    pub fn activate_killswitch(&mut self) {
        let newly_active = self.kill.activate();
        for row in &mut self.torrents {
            if !row.status.is_terminal() {
                row.status = TorrentStatus::Paused;
                row.speed_bps = 0.0;
                row.peers_connected = 0;
            }
        }
        if newly_active {
            self.push_log(
                "KILLSWITCH АКТИВЕН: все TCP-соединения принудительно закрыты, новые соединения и анонсы заблокированы. Для снятия нажмите U.",
            );
        } else {
            self.push_log("Killswitch уже активен. Для снятия нажмите U.");
        }
    }

    pub fn clear_killswitch(&mut self) {
        if self.kill.clear() {
            for row in &mut self.torrents {
                if row.status == TorrentStatus::Paused {
                    row.status = TorrentStatus::Announcing;
                }
            }
            self.push_log(
                "Killswitch снят. Сетевые сессии возобновляются, трекер будет опрошен заново.",
            );
        } else {
            self.push_log("Killswitch не активен.");
        }
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        for stop in self.worker_stops.values() {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(dht) = &self.dht {
            dht.shutdown();
        }
        if let Some(listener) = &self.listener {
            listener.shutdown();
        }
        for hash in self.hash_by_id.values() {
            if let Some(shared) = self.net.registry.get(hash) {
                shared.cancel();
            }
        }
        // Closes every registered socket so detached worker threads exit promptly.
        self.kill.activate();
    }

    pub fn select_next(&mut self) {
        if !self.torrents.is_empty() {
            self.selected = (self.selected + 1) % self.torrents.len();
        }
    }

    pub fn select_prev(&mut self) {
        if !self.torrents.is_empty() {
            self.selected = (self.selected + self.torrents.len() - 1) % self.torrents.len();
        }
    }

    pub fn add_torrent(&mut self, path: &Path) -> Result<(), String> {
        let data =
            fs::read(path).map_err(|e| format!("не удалось прочитать {}: {e}", path.display()))?;
        let meta =
            TorrentMeta::from_bytes(&data).map_err(|e| format!("{}: {e}", path.display()))?;
        let hash_hex = meta.info_hash_hex();
        let info_hash = meta.info_hash;

        if let Some(existing) = self
            .torrents
            .iter()
            .find(|t| t.info_hash.eq_ignore_ascii_case(&hash_hex))
        {
            return Err(format!(
                "торрент «{}» уже добавлен (info_hash {}…)",
                existing.name,
                &hash_hex[..12]
            ));
        }

        let persistent = self.paths.is_some();
        if let Some(paths) = &self.paths {
            state::store_torrent(paths, &meta, &data)?;
        }

        let id = self.next_id;
        let name = meta.name.clone();
        let total = meta.total_length;
        let piece_count = meta.piece_count();
        let tracker_count = meta.trackers.len();
        let download_dir = self.download_dir.clone();
        let worker_stop = Arc::new(AtomicBool::new(false));
        let spawn_result = if persistent {
            worker::spawn_torrent_worker(
                id,
                meta.clone(),
                download_dir.clone(),
                Arc::clone(&self.net),
                Arc::clone(&worker_stop),
                self.tx.clone(),
            )
        } else {
            worker::spawn_worker(
                id,
                meta.clone(),
                download_dir.clone(),
                Arc::clone(&self.kill),
                Arc::clone(&worker_stop),
                self.tx.clone(),
            )
        };
        if let Err(e) = spawn_result {
            if let Some(paths) = &self.paths {
                let _ = state::remove_saved_torrent(paths, &info_hash);
            }
            return Err(format!("не удалось запустить поток торрента: {e}"));
        }
        if let Some(dht) = &self.dht {
            dht.request_peers(info_hash);
        }

        let row = TorrentRow {
            id,
            name: name.clone(),
            info_hash: hash_hex,
            total,
            downloaded: 0,
            uploaded: 0,
            verified_pieces: 0,
            piece_count,
            speed_bps: 0.0,
            peers_known: 0,
            peers_connected: 0,
            status: TorrentStatus::Announcing,
            path: download_dir.join(&name),
        };

        self.next_id += 1;
        self.worker_stops.insert(id, worker_stop);
        self.hash_by_id.insert(id, info_hash);
        self.torrents.push(row);
        self.selected = self.torrents.len() - 1;
        self.push_log(format!(
            "Добавлен торрент «{name}»: {total} байт, кусков {piece_count}, трекеров {tracker_count}"
        ));
        Ok(())
    }

    /// Removes a torrent from the list, stops its worker and deletes the saved
    /// `.torrent` copy. Downloaded payload files are left untouched.
    pub fn remove_torrent(&mut self, id: usize) -> bool {
        let Some(position) = self.torrents.iter().position(|row| row.id == id) else {
            return false;
        };
        let row = self.torrents.remove(position);
        if let Some(stop) = self.worker_stops.remove(&id) {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(hash) = self.hash_by_id.remove(&id) {
            if let Some(shared) = self.net.registry.get(&hash) {
                shared.cancel();
            }
            if let Some(paths) = &self.paths {
                if let Err(e) = state::remove_saved_torrent(paths, &hash) {
                    self.push_log(format!("Не удалось удалить копию .torrent: {e}"));
                }
            }
        }
        if self.selected >= self.torrents.len() {
            self.selected = self.torrents.len().saturating_sub(1);
        }
        let shown = sanitize_text(&row.name, 80);
        self.push_log(format!(
            "Торрент «{shown}» удалён из списка (файлы на диске сохранены)"
        ));
        true
    }

    fn remove_selected_torrent(&mut self) {
        let Some(row) = self.torrents.get(self.selected) else {
            self.push_log("Нет торрента для удаления.");
            return;
        };
        let id = row.id;
        self.remove_torrent(id);
    }

    pub fn add_torrent_from_cli(&mut self, path: &Path) {
        if let Err(e) = self.add_torrent(path) {
            self.push_log(format!("Не удалось добавить торрент: {e}"));
        }
    }

    /// Applies changed settings live: pacing limits/encryption/toggles in the
    /// runtime, listener rebind when the port changed, DHT start/stop and
    /// persistence to `config.toml`.
    fn after_settings_change(&mut self, old_port: u16) {
        self.settings.sanitize();
        self.sync_theme_index();
        self.download_dir = self.settings.download_dir.clone();
        self.net.apply_settings(&self.settings);

        let mut port_changed = self.settings.listen_port != old_port;
        if self.paths.is_some() {
            if port_changed {
                let requested = self.settings.listen_port;
                if let Some(listener) = self.listener.clone() {
                    match listener.rebind(requested) {
                        Ok(actual) => {
                            self.bound_requested_port = Some(requested);
                            self.push_log(format!(
                                "Слушающий порт изменён: {actual} (запрошено {requested})"
                            ));
                        }
                        Err(e) => {
                            // Keep the old port in settings when the new one cannot be bound.
                            let previous = self.bound_requested_port.unwrap_or(old_port);
                            self.settings.listen_port = previous;
                            port_changed = false;
                            self.push_log(format!(
                                "Не удалось сменить слушающий порт на {requested}: {e}; остаётся {previous}"
                            ));
                        }
                    }
                } else {
                    port_changed = false;
                }
            }
            if port_changed && self.dht.is_some() {
                self.stop_dht("DHT перезапускается на новом порту…");
            }
            if self.settings.enable_dht {
                if self.dht.is_none() {
                    self.start_dht_and_log();
                }
            } else if self.dht.is_some() {
                self.stop_dht("DHT остановлен (выключен в настройках).");
            }
        }
        self.persist_settings();
    }

    fn commit_setting_edit(&mut self, selected: usize, buffer: &str) -> Result<(), String> {
        let field = SettingField::ALL[selected.min(SETTINGS_ROWS - 1)];
        let old_port = self.settings.listen_port;
        match field {
            SettingField::ListenPort => {
                let port: u16 = buffer
                    .trim()
                    .parse()
                    .map_err(|_| "ожидался порт 0..=65535 (0 — автоматически)".to_string())?;
                self.settings.listen_port = port;
            }
            SettingField::DownloadLimit => {
                let value: u64 = buffer
                    .trim()
                    .parse()
                    .map_err(|_| "ожидалось целое число КиБ/с (0 — без лимита)".to_string())?;
                if value > MAX_LIMIT_KIB {
                    return Err(format!("лимит не может превышать {MAX_LIMIT_KIB} КиБ/с"));
                }
                self.settings.download_limit_kib = value;
            }
            SettingField::UploadLimit => {
                let value: u64 = buffer
                    .trim()
                    .parse()
                    .map_err(|_| "ожидалось целое число КиБ/с (0 — без лимита)".to_string())?;
                if value > MAX_LIMIT_KIB {
                    return Err(format!("лимит не может превышать {MAX_LIMIT_KIB} КиБ/с"));
                }
                self.settings.upload_limit_kib = value;
            }
            SettingField::DownloadDir => {
                let cleaned = clean_input_path(buffer);
                if cleaned.is_empty() {
                    return Err("путь к каталогу загрузки не может быть пустым".into());
                }
                if cleaned.chars().any(|c| c.is_control()) {
                    return Err("путь содержит управляющие символы".into());
                }
                self.settings.download_dir = expand_tilde(&cleaned);
            }
            _ => return Err("эта настройка не редактируется текстом".into()),
        }
        self.after_settings_change(old_port);
        Ok(())
    }

    fn handle_settings_key(&mut self, key: KeyEvent, selected: usize, editing: Option<String>) {
        let selected = selected.min(SETTINGS_ROWS - 1);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);

        if let Some(mut buffer) = editing {
            match key.code {
                KeyCode::Esc => {
                    self.mode = InputMode::Settings {
                        selected,
                        editing: None,
                    };
                    self.push_log("Редактирование настройки отменено.");
                }
                KeyCode::Enter => match self.commit_setting_edit(selected, &buffer) {
                    Ok(()) => {
                        self.mode = InputMode::Settings {
                            selected,
                            editing: None,
                        };
                        let field = SettingField::ALL[selected];
                        self.push_log(format!(
                            "Настройка «{}»: {}",
                            field.label(),
                            field.value(&self.settings)
                        ));
                    }
                    Err(e) => {
                        self.push_log(format!("Настройка не изменена: {e}"));
                        self.mode = InputMode::Settings {
                            selected,
                            editing: Some(buffer),
                        };
                    }
                },
                KeyCode::Backspace => {
                    buffer.pop();
                    self.mode = InputMode::Settings {
                        selected,
                        editing: Some(buffer),
                    };
                }
                KeyCode::Char('u') | KeyCode::Char('U') if ctrl => {
                    buffer.clear();
                    self.mode = InputMode::Settings {
                        selected,
                        editing: Some(buffer),
                    };
                }
                KeyCode::Char(c) if !ctrl && !alt => {
                    if buffer.chars().count() < MAX_PATH_INPUT_CHARS {
                        buffer.push(c);
                    }
                    self.mode = InputMode::Settings {
                        selected,
                        editing: Some(buffer),
                    };
                }
                _ => {
                    self.mode = InputMode::Settings {
                        selected,
                        editing: Some(buffer),
                    };
                }
            }
            return;
        }

        let field = SettingField::ALL[selected];
        let old_port = self.settings.listen_port;
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('Q') => {
                self.persist_settings();
                self.mode = InputMode::Normal;
                self.push_log(format!(
                    "Настройки закрыты (тема: {}, шифрование: {})",
                    self.settings.theme,
                    self.settings.encryption.as_str()
                ));
                return;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let next = if selected == 0 {
                    SETTINGS_ROWS - 1
                } else {
                    selected - 1
                };
                self.mode = InputMode::Settings {
                    selected: next,
                    editing: None,
                };
                return;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.mode = InputMode::Settings {
                    selected: (selected + 1) % SETTINGS_ROWS,
                    editing: None,
                };
                return;
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => match field {
                SettingField::Theme => {
                    self.cycle_theme(1);
                    self.mode = InputMode::Settings {
                        selected,
                        editing: None,
                    };
                    return;
                }
                SettingField::Encryption => {
                    self.settings.encryption = self.settings.encryption.next();
                    self.after_settings_change(old_port);
                    self.mode = InputMode::Settings {
                        selected,
                        editing: None,
                    };
                    return;
                }
                SettingField::Dht | SettingField::Pex | SettingField::UdpTrackers => {
                    self.toggle_setting(field, old_port);
                    self.mode = InputMode::Settings {
                        selected,
                        editing: None,
                    };
                    return;
                }
                _ if field.is_text_edit() => {
                    let buffer = match field {
                        SettingField::ListenPort => self.settings.listen_port.to_string(),
                        SettingField::DownloadLimit => self.settings.download_limit_kib.to_string(),
                        SettingField::UploadLimit => self.settings.upload_limit_kib.to_string(),
                        SettingField::DownloadDir => {
                            self.settings.download_dir.display().to_string()
                        }
                        _ => String::new(),
                    };
                    self.mode = InputMode::Settings {
                        selected,
                        editing: Some(buffer),
                    };
                    return;
                }
                _ => {}
            },
            KeyCode::Left | KeyCode::Char('h') => match field {
                SettingField::Theme => {
                    self.cycle_theme(-1);
                    self.mode = InputMode::Settings {
                        selected,
                        editing: None,
                    };
                    return;
                }
                SettingField::Encryption => {
                    self.settings.encryption = self.settings.encryption.prev();
                    self.after_settings_change(old_port);
                    self.mode = InputMode::Settings {
                        selected,
                        editing: None,
                    };
                    return;
                }
                SettingField::Dht | SettingField::Pex | SettingField::UdpTrackers => {
                    self.toggle_setting(field, old_port);
                    self.mode = InputMode::Settings {
                        selected,
                        editing: None,
                    };
                    return;
                }
                _ => {}
            },
            KeyCode::Char('s') | KeyCode::Char('S') => {
                self.persist_settings();
                self.push_log("Настройки сохранены в конфиг.");
            }
            _ => {}
        }
        self.mode = InputMode::Settings {
            selected,
            editing: None,
        };
    }

    fn toggle_setting(&mut self, field: SettingField, old_port: u16) {
        match field {
            SettingField::Dht => self.settings.enable_dht = !self.settings.enable_dht,
            SettingField::Pex => self.settings.enable_pex = !self.settings.enable_pex,
            SettingField::UdpTrackers => {
                self.settings.enable_udp_trackers = !self.settings.enable_udp_trackers
            }
            _ => return,
        }
        self.after_settings_change(old_port);
    }

    /// Handles one key press. Global emergency shortcuts work in every mode.
    pub fn on_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('x') | KeyCode::Char('X')) {
            self.activate_killswitch();
            return;
        }
        if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C')) {
            self.should_quit = true;
            return;
        }

        let mode = std::mem::replace(&mut self.mode, InputMode::Normal);
        match mode {
            InputMode::Normal => self.handle_normal_key(key),
            InputMode::PathInput { mut buffer } => {
                if ctrl && matches!(key.code, KeyCode::Char('u') | KeyCode::Char('U')) {
                    buffer.clear();
                    self.mode = InputMode::PathInput { buffer };
                    return;
                }
                match key.code {
                    KeyCode::Esc => {
                        self.push_log("Ввод пути отменён.");
                    }
                    KeyCode::Enter => {
                        let cleaned = clean_input_path(&buffer);
                        if cleaned.is_empty() {
                            self.push_log("Путь пуст: введите путь к .torrent-файлу.");
                            self.mode = InputMode::PathInput { buffer };
                            return;
                        }
                        let path = expand_tilde(&cleaned);
                        match self.add_torrent(&path) {
                            Ok(()) => {}
                            Err(e) => {
                                self.push_log(format!("Не удалось добавить торрент: {e}"));
                                self.mode = InputMode::PathInput { buffer };
                            }
                        }
                    }
                    KeyCode::Backspace => {
                        buffer.pop();
                        self.mode = InputMode::PathInput { buffer };
                    }
                    KeyCode::Char(c) if !ctrl && !key.modifiers.contains(KeyModifiers::ALT) => {
                        if buffer.chars().count() < MAX_PATH_INPUT_CHARS {
                            buffer.push(c);
                        }
                        self.mode = InputMode::PathInput { buffer };
                    }
                    _ => {
                        self.mode = InputMode::PathInput { buffer };
                    }
                }
            }
            InputMode::FilePicker(mut picker) => match key.code {
                KeyCode::Esc => {
                    self.last_picker_dir = picker.cwd.clone();
                    self.push_log("Файловый пикер закрыт.");
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    picker.move_selection(-1);
                    self.mode = InputMode::FilePicker(picker);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    picker.move_selection(1);
                    self.mode = InputMode::FilePicker(picker);
                }
                KeyCode::Backspace => {
                    picker.go_up();
                    self.mode = InputMode::FilePicker(picker);
                }
                KeyCode::Enter => match picker.selected_entry().cloned() {
                    Some(entry) if entry.is_dir => {
                        picker.navigate(&entry.path);
                        self.mode = InputMode::FilePicker(picker);
                    }
                    Some(entry) => {
                        self.last_picker_dir = picker.cwd.clone();
                        match self.add_torrent(&entry.path) {
                            Ok(()) => {}
                            Err(e) => {
                                self.push_log(format!("Не удалось добавить торрент: {e}"));
                                picker.error = Some(e);
                                self.mode = InputMode::FilePicker(picker);
                            }
                        }
                    }
                    None => {
                        picker.error = Some("В каталоге нет .torrent-файлов".into());
                        self.mode = InputMode::FilePicker(picker);
                    }
                },
                _ => {
                    self.mode = InputMode::FilePicker(picker);
                }
            },
            InputMode::Settings { selected, editing } => {
                self.handle_settings_key(key, selected, editing);
            }
        }
    }

    fn handle_normal_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') => self.should_quit = true,
            KeyCode::Char('K') => self.activate_killswitch(),
            KeyCode::Char('U') => self.clear_killswitch(),
            KeyCode::Char('a') | KeyCode::Char('o') => {
                self.mode = InputMode::PathInput {
                    buffer: String::new(),
                };
            }
            KeyCode::Char('f') => match FilePicker::open(&self.last_picker_dir) {
                Ok(picker) => self.mode = InputMode::FilePicker(picker),
                Err(e) => self.push_log(format!("Файловый пикер: {e}")),
            },
            KeyCode::Char('s') | KeyCode::Char('S') => {
                self.mode = InputMode::Settings {
                    selected: 0,
                    editing: None,
                };
                self.push_log(
                    "Настройки: ↑↓ выбор · Enter/→ изменить · Esc закрыть (изменения сохраняются сразу).",
                );
            }
            KeyCode::Char('t') | KeyCode::Char('T') => self.cycle_theme(1),
            KeyCode::Char('d') | KeyCode::Char('D') | KeyCode::Delete => {
                self.remove_selected_torrent()
            }
            KeyCode::Up | KeyCode::Char('k') => self.select_prev(),
            KeyCode::Down | KeyCode::Char('j') => self.select_next(),
            _ => {}
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn expand_setting_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" || text.starts_with("~/") {
        expand_tilde(&text)
    } else {
        path.to_path_buf()
    }
}

fn clean_input_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return trimmed[1..trimmed.len() - 1].trim().to_string();
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "horsetorrent-app-{tag}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn picker_lists_only_dirs_and_torrent_files() {
        let root = temp_dir("picker");
        fs::create_dir(root.join("zdir")).unwrap();
        fs::create_dir(root.join("adir")).unwrap();
        fs::write(root.join("b.TORRENT"), b"x").unwrap();
        fs::write(root.join("a.torrent"), b"x").unwrap();
        fs::write(root.join("notes.txt"), b"x").unwrap();

        let mut picker = FilePicker::open(&root).unwrap();
        let names: Vec<&str> = picker.entries.iter().map(|e| e.name.as_str()).collect();
        // `..` first, then directories, then torrent files.
        assert_eq!(names[0], "..");
        assert_eq!(names[1], "adir");
        assert_eq!(names[2], "zdir");
        assert_eq!(&names[3..], &["a.torrent", "b.TORRENT"]);

        picker.move_selection(1);
        let target = picker.selected_entry().unwrap().clone();
        assert!(target.is_dir);
        picker.navigate(&target.path);
        assert_eq!(picker.cwd, root.join("adir").canonicalize().unwrap());
        picker.go_up();
        assert_eq!(picker.cwd, root.canonicalize().unwrap());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn killswitch_shortcuts_work_in_every_mode() {
        let mut app = App::new(PathBuf::from("downloads"));
        app.mode = InputMode::PathInput {
            buffer: "abc".into(),
        };
        app.on_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL));
        assert!(app.kill.is_active());
        assert!(matches!(app.mode, InputMode::PathInput { .. }));
        app.mode = InputMode::Normal;
        app.on_key(KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT));
        assert!(app.kill.is_active());
        app.on_key(KeyEvent::new(KeyCode::Char('U'), KeyModifiers::SHIFT));
        assert!(!app.kill.is_active());
        app.on_key(KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT));
        assert!(app.kill.is_active());
        app.on_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE));
        assert!(app.should_quit);
    }

    #[test]
    fn path_input_cancel_and_cleanup() {
        let mut app = App::new(PathBuf::from("downloads"));
        app.on_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        for c in "\"x.torrent\"".chars() {
            app.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        if let InputMode::PathInput { buffer } = &app.mode {
            assert_eq!(clean_input_path(buffer), "x.torrent");
        } else {
            panic!("ожидался режим ввода пути");
        }
        app.on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(matches!(app.mode, InputMode::Normal));
    }

    #[test]
    fn theme_hotkey_cycles_builtins_and_updates_settings() {
        let mut app = App::new(PathBuf::from("downloads"));
        assert_eq!(app.theme().name, crate::theme::DARK_THEME);
        assert_eq!(app.settings.theme, crate::theme::DARK_THEME);
        app.on_key(key(KeyCode::Char('t')));
        assert_eq!(app.theme().name, crate::theme::LIGHT_THEME);
        assert_eq!(app.settings.theme, crate::theme::LIGHT_THEME);
        app.on_key(key(KeyCode::Char('t')));
        assert_eq!(app.theme().name, crate::theme::DARK_THEME);
    }

    #[test]
    fn settings_screen_edits_theme_encryption_limits_and_navigation() {
        let mut app = App::new(PathBuf::from("downloads"));
        app.on_key(key(KeyCode::Char('s')));
        assert!(matches!(
            app.mode,
            InputMode::Settings {
                selected: 0,
                editing: None
            }
        ));

        // Theme row: Enter cycles to light.
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.theme().name, crate::theme::LIGHT_THEME);
        assert_eq!(app.settings.theme, crate::theme::LIGHT_THEME);

        // Encryption row (index 2): Enter cycles prefer -> require.
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Enter));
        assert_eq!(
            app.settings.encryption,
            crate::settings::EncryptionMode::Require
        );
        assert_eq!(
            app.net.encryption_mode(),
            crate::settings::EncryptionMode::Require
        );

        // Toggle DHT (index 3), PEX (4), UDP (5) off and on.
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Enter));
        assert!(!app.settings.enable_dht);
        assert!(!app.net.dht_enabled());
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Enter));
        assert!(!app.settings.enable_pex);
        assert!(!app.net.pex_enabled());
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Enter));
        assert!(!app.settings.enable_udp_trackers);
        assert!(!app.net.udp_trackers_enabled());

        // Download limit row (index 6): Enter edits, Ctrl+U clears, type 512, Enter.
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Enter));
        assert!(matches!(
            app.mode,
            InputMode::Settings {
                selected: 6,
                editing: Some(_)
            }
        ));
        app.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for c in "512".chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.settings.download_limit_kib, 512);
        assert_eq!(app.net.limits.download_bps(), 512 * 1024);
        assert!(app.logs.iter().any(|line| line.contains("512 КиБ/с")));

        // Invalid port is rejected and stays in edit mode.
        for _ in 0..5 {
            app.on_key(key(KeyCode::Up)); // 6 -> 5 -> 4 -> 3 -> 2 -> 1 (port)
        }
        app.on_key(key(KeyCode::Enter));
        app.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for c in "70000".chars() {
            app.on_key(key(KeyCode::Char(c)));
        }
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.settings.listen_port, 6881);
        assert!(matches!(
            app.mode,
            InputMode::Settings {
                selected: 1,
                editing: Some(_)
            }
        ));
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Esc));
        assert!(matches!(app.mode, InputMode::Normal));
    }

    #[test]
    fn persistent_restores_saved_torrents_without_network() {
        let base = temp_dir("persist");
        let paths = AppPaths::at(&base);
        let settings = Settings {
            enable_dht: false,
            listen_port: 0,
            download_dir: base.join("out"),
            ..Settings::default()
        };
        let torrent_bytes = minimal_torrent();
        let input = base.join("input.torrent");
        fs::write(&input, &torrent_bytes).unwrap();

        {
            let mut app = App::persistent(paths.clone(), settings.clone());
            assert!(app.torrents.is_empty());
            assert!(app.listener.is_some());
            app.add_torrent(&input).unwrap();
            assert_eq!(app.torrents.len(), 1);
            assert!(state::list_saved_torrents(&paths).len() == 1);
            // Drop stops the worker via shutdown.
        }

        // Keep the isolated download dir so the restored worker never writes
        // into the current working directory.
        let mut app2 = App::persistent(paths.clone(), settings);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while app2.torrents.is_empty() && std::time::Instant::now() < deadline {
            app2.drain_events();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(app2.torrents.len(), 1);
        let hash_hex = TorrentMeta::from_bytes(&torrent_bytes)
            .unwrap()
            .info_hash_hex();
        assert_eq!(app2.torrents[0].info_hash, hash_hex);
        assert!(app2
            .logs
            .iter()
            .any(|line| line.contains("Восстановлено торрентов")));
        app2.remove_torrent(app2.torrents[0].id);
        assert!(app2.torrents.is_empty());
        assert!(state::list_saved_torrents(&paths).is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    fn minimal_torrent() -> Vec<u8> {
        let content = b"hello horse";
        let piece = crate::sha1::sha1(content);
        let mut info = Vec::new();
        info.extend_from_slice(b"d6:lengthi");
        info.extend_from_slice(content.len().to_string().as_bytes());
        info.extend_from_slice(b"e4:name9:horse.bin12:piece lengthi16384e6:pieces20:");
        info.extend_from_slice(&piece);
        info.push(b'e');
        let mut torrent = Vec::new();
        torrent.extend_from_slice(b"d8:announce27:http://127.0.0.1:1/announce4:info");
        torrent.extend_from_slice(&info);
        torrent.push(b'e');
        torrent
    }
}
