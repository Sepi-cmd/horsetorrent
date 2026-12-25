//! One worker thread per torrent: resume check, tracker announces, peer rounds,
//! statistics and killswitch-aware pausing.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::killswitch::Killswitch;
use crate::model::{AppEvent, StatsUpdate, TorrentStatus};
use crate::peer::{self, PeerContext, PeerUpdate};
use crate::sha1::sha1;
use crate::storage::Storage;
use crate::torrent::TorrentMeta;
use crate::tracker;
use crate::util::{make_peer_id, sanitize_text, Rng};

const ANNOUNCE_PORT: u16 = 6881;

pub fn spawn_worker(
    id: usize,
    meta: TorrentMeta,
    download_dir: PathBuf,
    kill: Arc<Killswitch>,
    stop: Arc<AtomicBool>,
    tx: Sender<AppEvent>,
) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name(format!("torrent-{id}"))
        .spawn(move || run_worker(id, meta, download_dir, kill, stop, tx))
}

pub fn run_worker(
    id: usize,
    meta: TorrentMeta,
    download_dir: PathBuf,
    kill: Arc<Killswitch>,
    stop: Arc<AtomicBool>,
    tx: Sender<AppEvent>,
) {
    let name = meta.name.clone();
    let piece_count = meta.piece_count();
    let piece_length = u64::from(meta.piece_length);

    let mut storage = match Storage::open(&meta, &download_dir) {
        Ok(storage) => storage,
        Err(e) => {
            log(
                &tx,
                &name,
                format!("не удалось открыть файлы в {}: {e}", download_dir.display()),
            );
            emit(&tx, id, &meta, 0, 0, 0.0, 0, 0, TorrentStatus::Error);
            return;
        }
    };

    // Resume support: verify whatever already exists on disk.
    let mut have = vec![false; piece_count];
    let mut verified = 0usize;
    let mut downloaded = 0u64;
    log(
        &tx,
        &name,
        format!("проверка существующих данных ({piece_count} кусков)…"),
    );
    for i in 0..piece_count {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let size = meta.piece_size(i);
        match storage.read_piece(i, size, piece_length) {
            Ok(data) => {
                if sha1(&data) == meta.pieces[i] {
                    have[i] = true;
                    verified += 1;
                    downloaded += size as u64;
                }
            }
            Err(e) => {
                log(&tx, &name, format!("ошибка чтения куска {i}: {e}"));
                emit(
                    &tx,
                    id,
                    &meta,
                    downloaded,
                    verified,
                    0.0,
                    0,
                    0,
                    TorrentStatus::Error,
                );
                return;
            }
        }
    }
    if verified > 0 {
        log(
            &tx,
            &name,
            format!("готовые куски на диске: {verified}/{piece_count} ({downloaded} байт)"),
        );
    }
    if verified == piece_count {
        log(
            &tx,
            &name,
            "все куски уже на диске и прошли SHA-1 — загрузка не требуется",
        );
        emit(
            &tx,
            id,
            &meta,
            downloaded,
            verified,
            0.0,
            0,
            0,
            TorrentStatus::Completed,
        );
        return;
    }

    let peer_id = make_peer_id();
    let mut rng = Rng::from_entropy();
    let mut speed = SpeedMeter::new();
    let mut next_announce = Instant::now();
    let mut event: Option<&'static str> = Some("started");
    let mut announced_once = false;
    let mut known_peers: Vec<SocketAddr> = Vec::new();

    emit(
        &tx,
        id,
        &meta,
        downloaded,
        verified,
        0.0,
        0,
        0,
        TorrentStatus::Announcing,
    );
    log(
        &tx,
        &name,
        format!("запуск: трекеров: {}", meta.trackers.len()),
    );

    'outer: while !stop.load(Ordering::Relaxed) {
        if verified == piece_count {
            break;
        }

        // ---- Killswitch pause gate: no outgoing traffic while active. ----
        if kill.is_active() {
            speed.reset();
            log(
                &tx,
                &name,
                "KILLSWITCH активен — обмен остановлен, новые соединения запрещены",
            );
            emit(
                &tx,
                id,
                &meta,
                downloaded,
                verified,
                0.0,
                known_peers.len(),
                0,
                TorrentStatus::Paused,
            );
            while kill.is_active() && !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(50));
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            known_peers.clear();
            next_announce = Instant::now();
            event = if announced_once {
                None
            } else {
                Some("started")
            };
            log(&tx, &name, "killswitch снят — возобновление работы");
            emit(
                &tx,
                id,
                &meta,
                downloaded,
                verified,
                0.0,
                0,
                0,
                TorrentStatus::Announcing,
            );
            continue 'outer;
        }

        let now = Instant::now();
        if now >= next_announce {
            emit(
                &tx,
                id,
                &meta,
                downloaded,
                verified,
                0.0,
                known_peers.len(),
                0,
                TorrentStatus::Announcing,
            );
            let mut response = None;
            let mut last_error = String::new();

            for tracker_url in &meta.trackers {
                if kill.is_active() || stop.load(Ordering::Relaxed) {
                    continue 'outer;
                }
                match tracker::announce(
                    tracker_url,
                    &meta,
                    &peer_id,
                    ANNOUNCE_PORT,
                    downloaded,
                    event,
                    &kill,
                ) {
                    Ok(resp) => {
                        response = Some(resp);
                        break;
                    }
                    Err(e) => {
                        if kill.is_active() || stop.load(Ordering::Relaxed) {
                            continue 'outer;
                        }
                        last_error = format!("{tracker_url}: {e}");
                        log(&tx, &name, format!("трекер: {last_error}"));
                    }
                }
            }
            if kill.is_active() || stop.load(Ordering::Relaxed) {
                continue 'outer;
            }

            match response {
                Some(resp) => {
                    announced_once = true;
                    event = None;
                    known_peers = resp.peers;
                    let interval = resp.interval.clamp(30, 3600);
                    next_announce = Instant::now() + Duration::from_secs(interval);
                    log(
                        &tx,
                        &name,
                        format!(
                            "анонс успешен: пиров {}, сидов {}, личеров {}; следующий через {interval} с",
                            known_peers.len(),
                            resp.complete,
                            resp.incomplete
                        ),
                    );
                    emit(
                        &tx,
                        id,
                        &meta,
                        downloaded,
                        verified,
                        0.0,
                        known_peers.len(),
                        0,
                        TorrentStatus::Announcing,
                    );
                    if known_peers.is_empty() {
                        log(
                            &tx,
                            &name,
                            "трекер не вернул пиров — ждём следующего анонса",
                        );
                    }
                }
                None => {
                    let wait = Duration::from_secs(10);
                    next_announce = Instant::now() + wait;
                    if last_error.is_empty() {
                        log(&tx, &name, "не удалось анонсироваться ни на одном трекере");
                    } else {
                        log(
                            &tx,
                            &name,
                            format!("анонс не удался; повтор через 10 с (последняя ошибка: {last_error})"),
                        );
                    }
                    emit(
                        &tx,
                        id,
                        &meta,
                        downloaded,
                        verified,
                        0.0,
                        0,
                        0,
                        TorrentStatus::Announcing,
                    );
                    sleep_interruptible(wait, &kill, &stop);
                    continue 'outer;
                }
            }
        }

        if known_peers.is_empty() {
            let wait = next_announce.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                sleep_interruptible(wait, &kill, &stop);
            }
            continue 'outer;
        }

        // Give every known peer a chance in random order.
        rng.shuffle(&mut known_peers);
        let round_peers = known_peers.clone();
        let known_count = known_peers.len();
        let downloaded_before_round = downloaded;

        for addr in round_peers {
            if stop.load(Ordering::Relaxed) || kill.is_active() || verified == piece_count {
                break;
            }
            emit(
                &tx,
                id,
                &meta,
                downloaded,
                verified,
                speed.bps(),
                known_count,
                0,
                TorrentStatus::Connecting,
            );
            log(&tx, &name, format!("подключение к {addr}"));

            let mut connected_now = 0usize;
            let outcome = {
                let mut update = |ev: PeerUpdate| match ev {
                    PeerUpdate::Connected => {
                        connected_now = 1;
                        log(&tx, &name, format!("handshake с {addr} успешен"));
                        emit(
                            &tx,
                            id,
                            &meta,
                            downloaded,
                            verified,
                            speed.bps(),
                            known_count,
                            connected_now,
                            TorrentStatus::Downloading,
                        );
                    }
                    PeerUpdate::Piece {
                        delta,
                        verified_pieces,
                    } => {
                        downloaded += delta;
                        verified = verified_pieces;
                        let bps = speed.add(delta);
                        let status = if kill.is_active() {
                            TorrentStatus::Paused
                        } else {
                            TorrentStatus::Downloading
                        };
                        emit(
                            &tx,
                            id,
                            &meta,
                            downloaded,
                            verified,
                            bps,
                            known_count,
                            if kill.is_active() { 0 } else { connected_now },
                            status,
                        );
                    }
                };
                let mut ctx = PeerContext {
                    meta: &meta,
                    storage: &mut storage,
                    have: &mut have,
                    kill: &kill,
                    stop: &stop,
                };
                peer::download_from_peer(addr, &mut ctx, &peer_id, &mut update)
            };
            speed.reset();

            if stop.load(Ordering::Relaxed) {
                break;
            }
            if kill.is_active() {
                // Don't log shutdown-induced socket errors; outer loop pauses.
                continue 'outer;
            }
            match outcome {
                Ok(reason) => log(&tx, &name, format!("{addr}: {reason}")),
                Err(e) => log(&tx, &name, format!("{addr}: ошибка — {e}")),
            }
            emit(
                &tx,
                id,
                &meta,
                downloaded,
                verified,
                0.0,
                known_count,
                0,
                if verified == piece_count {
                    TorrentStatus::Completed
                } else {
                    TorrentStatus::Announcing
                },
            );
        }

        if verified == piece_count {
            break;
        }

        if downloaded == downloaded_before_round {
            log(
                &tx,
                &name,
                "нет прогресса за раунд — ожидание следующего анонса",
            );
            let wait = next_announce.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                sleep_interruptible(wait, &kill, &stop);
            }
        }
    }

    if verified == piece_count && !stop.load(Ordering::Relaxed) {
        log(
            &tx,
            &name,
            "загрузка завершена: все куски проверены SHA-1 и сохранены на диск",
        );
        emit(
            &tx,
            id,
            &meta,
            downloaded,
            verified,
            0.0,
            0,
            0,
            TorrentStatus::Completed,
        );
    }
}

struct SpeedMeter {
    window_start: Instant,
    window_bytes: u64,
    bps: f64,
}

impl SpeedMeter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            window_bytes: 0,
            bps: 0.0,
        }
    }

    fn add(&mut self, bytes: u64) -> f64 {
        self.window_bytes += bytes;
        let elapsed = self.window_start.elapsed().as_secs_f64();
        if elapsed >= 0.5 {
            self.bps = self.window_bytes as f64 / elapsed;
            self.window_bytes = 0;
            self.window_start = Instant::now();
        } else if self.bps == 0.0 && elapsed > 0.0001 {
            // Quick first reading so the UI reacts immediately.
            self.bps = self.window_bytes as f64 / elapsed;
        }
        self.bps
    }

    fn bps(&self) -> f64 {
        self.bps
    }

    fn reset(&mut self) {
        self.window_start = Instant::now();
        self.window_bytes = 0;
        self.bps = 0.0;
    }
}

fn sleep_interruptible(duration: Duration, kill: &Killswitch, stop: &AtomicBool) {
    let deadline = Instant::now() + duration;
    loop {
        if kill.is_active() || stop.load(Ordering::Relaxed) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(100)));
    }
}

fn log(tx: &Sender<AppEvent>, name: &str, message: impl AsRef<str>) {
    let message = sanitize_text(message.as_ref(), 600);
    let _ = tx.send(AppEvent::Log(format!("[{name}] {message}")));
}

#[allow(clippy::too_many_arguments)]
fn emit(
    tx: &Sender<AppEvent>,
    id: usize,
    meta: &TorrentMeta,
    downloaded: u64,
    verified_pieces: usize,
    speed_bps: f64,
    peers_known: usize,
    peers_connected: usize,
    status: TorrentStatus,
) {
    let _ = tx.send(AppEvent::Stats(StatsUpdate {
        id,
        downloaded,
        total: meta.total_length,
        verified_pieces,
        piece_count: meta.piece_count(),
        speed_bps,
        peers_known,
        peers_connected,
        status,
    }));
}
