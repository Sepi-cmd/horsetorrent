//! TUI application state and input handling (ratatui/crossterm independent of networking).

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::killswitch::Killswitch;
use crate::model::{AppEvent, StatsUpdate, TorrentStatus};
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

pub enum InputMode {
    Normal,
    PathInput { buffer: String },
    FilePicker(FilePicker),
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
}

impl App {
    pub fn new(download_dir: PathBuf) -> Self {
        let (tx, rx) = mpsc::channel();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut app = Self {
            torrents: Vec::new(),
            selected: 0,
            logs: VecDeque::new(),
            mode: InputMode::Normal,
            kill: Arc::new(Killswitch::new()),
            stop: Arc::new(AtomicBool::new(false)),
            tx,
            rx,
            next_id: 1,
            download_dir,
            should_quit: false,
            last_picker_dir: cwd,
        };
        let dir = sanitize_text(&app.download_dir.display().to_string(), 300);
        app.push_log(format!("HorseTorrent запущен. Каталог загрузки: {dir}"));
        app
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

        let id = self.next_id;
        let name = meta.name.clone();
        let total = meta.total_length;
        let piece_count = meta.piece_count();
        let tracker_count = meta.trackers.len();
        let download_dir = self.download_dir.clone();
        let row = TorrentRow {
            id,
            name: name.clone(),
            info_hash: hash_hex,
            total,
            downloaded: 0,
            verified_pieces: 0,
            piece_count,
            speed_bps: 0.0,
            peers_known: 0,
            peers_connected: 0,
            status: TorrentStatus::Announcing,
            path: download_dir.join(&name),
        };

        worker::spawn_worker(
            id,
            meta,
            download_dir,
            Arc::clone(&self.kill),
            Arc::clone(&self.stop),
            self.tx.clone(),
        )
        .map_err(|e| format!("не удалось запустить поток торрента: {e}"))?;

        self.next_id += 1;
        self.torrents.push(row);
        self.selected = self.torrents.len() - 1;
        self.push_log(format!(
            "Добавлен торрент «{name}»: {total} байт, кусков {piece_count}, трекеров {tracker_count}"
        ));
        Ok(())
    }

    pub fn add_torrent_from_cli(&mut self, path: &Path) {
        if let Err(e) = self.add_torrent(path) {
            self.push_log(format!("Не удалось добавить торрент: {e}"));
        }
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
            KeyCode::Up | KeyCode::Char('k') => self.select_prev(),
            KeyCode::Down | KeyCode::Char('j') => self.select_next(),
            _ => {}
        }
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
}
