//! Shared plain-data types passed from torrent worker threads to the TUI.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorrentStatus {
    Announcing,
    Connecting,
    Downloading,
    Paused,
    Completed,
    Error,
}

impl TorrentStatus {
    pub fn label(self) -> &'static str {
        match self {
            TorrentStatus::Announcing => "Анонс",
            TorrentStatus::Connecting => "Подключение",
            TorrentStatus::Downloading => "Загрузка",
            TorrentStatus::Paused => "Пауза (K)",
            TorrentStatus::Completed => "Готово",
            TorrentStatus::Error => "Ошибка",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, TorrentStatus::Completed | TorrentStatus::Error)
    }
}

#[derive(Debug, Clone)]
pub struct StatsUpdate {
    pub id: usize,
    pub downloaded: u64,
    pub uploaded: u64,
    pub total: u64,
    pub verified_pieces: usize,
    pub piece_count: usize,
    pub speed_bps: f64,
    pub peers_known: usize,
    pub peers_connected: usize,
    pub status: TorrentStatus,
}

#[derive(Debug, Clone)]
pub enum AppEvent {
    Log(String),
    Stats(StatsUpdate),
}
