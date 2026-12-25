//! One worker thread per torrent: resume verification, tracker announces
//! (HTTP/HTTPS/UDP), peer rounds from tracker/DHT/PEX peer books, shared
//! storage for download and seeding, limits, killswitch-aware pausing and
//! statistics.
//!
//! `run_worker` keeps the original leecher-only contract (returns right after
//! `Completed`) for embedders and legacy tests. The TUI uses
//! `spawn_torrent_worker`, which keeps serving verified pieces to incoming
//! peers through `server.rs` after completion and until stopped/removed.

use std::collections::HashMap;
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
use crate::settings::{EncryptionMode, Settings};
use crate::sha1::sha1;
use crate::shared::{NetRuntime, TorrentShared};
use crate::storage::Storage;
use crate::torrent::TorrentMeta;
use crate::tracker::{self, TrackerResponse};
use crate::util::{sanitize_text, Rng};

const PEER_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
const ANNOUNCE_FAILURE_WAIT: Duration = Duration::from_secs(10);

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

/// Legacy worker: plaintext only, no DHT/listener, returns as soon as all
/// pieces are verified (does not seed after completion).
pub fn run_worker(
    id: usize,
    meta: TorrentMeta,
    download_dir: PathBuf,
    kill: Arc<Killswitch>,
    stop: Arc<AtomicBool>,
    tx: Sender<AppEvent>,
) {
    let settings = Settings {
        encryption: EncryptionMode::Disable,
        enable_dht: false,
        enable_pex: false,
        enable_udp_trackers: true,
        listen_port: 6881,
        dht_bootstrap: Vec::new(),
        ..Settings::default()
    };
    let net = NetRuntime::new(&settings, kill, Arc::clone(&stop));
    let peer_id = net.peer_id;
    run_engine(id, meta, download_dir, net, stop, tx, false, peer_id);
}

/// Spawns the TUI worker: uses the shared `NetRuntime`, seeds after completion
/// and exits only on `stop`/global stop/removal.
pub fn spawn_torrent_worker(
    id: usize,
    meta: TorrentMeta,
    download_dir: PathBuf,
    net: Arc<NetRuntime>,
    stop: Arc<AtomicBool>,
    tx: Sender<AppEvent>,
) -> std::io::Result<JoinHandle<()>> {
    let peer_id = net.peer_id;
    thread::Builder::new()
        .name(format!("torrent-{id}"))
        .spawn(move || run_engine(id, meta, download_dir, net, stop, tx, true, peer_id))
}

#[allow(clippy::too_many_arguments)]
fn run_engine(
    id: usize,
    meta: TorrentMeta,
    download_dir: PathBuf,
    net: Arc<NetRuntime>,
    stop: Arc<AtomicBool>,
    tx: Sender<AppEvent>,
    seed_when_complete: bool,
    peer_id: [u8; 20],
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
            emit_raw(&tx, id, &meta, 0, 0, 0, 0.0, 0, 0, TorrentStatus::Error);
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
        if stop.load(Ordering::Relaxed) || net.stop.load(Ordering::Relaxed) {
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
                emit_raw(
                    &tx,
                    id,
                    &meta,
                    downloaded,
                    0,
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
    let already_complete = verified == piece_count;
    if already_complete {
        log(
            &tx,
            &name,
            "все куски уже на диске и прошли SHA-1 — загрузка не требуется",
        );
    }

    let shared = TorrentShared::new(meta.clone(), storage, have, Arc::clone(&net));
    net.registry.register(&shared);

    if already_complete && !seed_when_complete {
        emit(&tx, id, &shared, TorrentStatus::Completed, 0.0, 0, 0);
        return;
    }

    let mut rng = Rng::from_entropy();
    let mut speed = SpeedMeter::new();
    let mut next_announce = Instant::now();
    let mut event: Option<&'static str> = Some("started");
    let mut announced_once = false;
    let mut seeding = already_complete;
    let mut peer_last_tried: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut last_seed_emit = Instant::now();

    if seeding {
        emit(&tx, id, &shared, TorrentStatus::Completed, 0.0, 0, 0);
        log(
            &tx,
            &name,
            format!("сидирование включено: слушающий порт {}", net.listen_port()),
        );
    } else {
        emit(&tx, id, &shared, TorrentStatus::Announcing, 0.0, 0, 0);
        log(
            &tx,
            &name,
            format!(
                "запуск: трекеров: {}, слушающий порт: {}, шифрование: {}",
                shared.meta.trackers.len(),
                net.listen_port(),
                net.encryption_mode().as_str()
            ),
        );
    }

    loop {
        if stop_requested(&stop, &net, &shared) {
            break;
        }

        // ---- Killswitch pause gate: no outgoing traffic while active. ----
        if net.kill.is_active() {
            speed.reset();
            log(
                &tx,
                &name,
                "KILLSWITCH активен — обмен остановлен, новые соединения запрещены",
            );
            if seeding {
                emit(&tx, id, &shared, TorrentStatus::Completed, 0.0, 0, 0);
            } else {
                emit(&tx, id, &shared, TorrentStatus::Paused, 0.0, 0, 0);
            }
            while net.kill.is_active() && !stop_requested(&stop, &net, &shared) {
                thread::sleep(Duration::from_millis(50));
            }
            if stop_requested(&stop, &net, &shared) {
                break;
            }
            peer_last_tried.clear();
            next_announce = Instant::now();
            event = if announced_once {
                None
            } else {
                Some("started")
            };
            log(&tx, &name, "killswitch снят — возобновление работы");
            if !seeding {
                emit(&tx, id, &shared, TorrentStatus::Announcing, 0.0, 0, 0);
            }
            continue;
        }

        let now = Instant::now();

        if seeding {
            if now >= next_announce && !shared.meta.trackers.is_empty() {
                let downloaded_now = shared.downloaded();
                let uploaded_now = shared.uploaded();
                match announce_trackers(
                    &tx,
                    &name,
                    &shared,
                    &peer_id,
                    downloaded_now,
                    uploaded_now,
                    event,
                    &stop,
                ) {
                    AnnounceOutcome::Response(resp) => {
                        announced_once = true;
                        event = None;
                        shared.add_peers(resp.peers.iter().copied());
                        let interval = resp.interval.clamp(30, 3600);
                        next_announce = Instant::now() + Duration::from_secs(interval);
                        log(
                            &tx,
                            &name,
                            format!(
                                "сидирование: анонс успешен (сидов {}, личеров {}); следующий через {interval} с",
                                resp.complete, resp.incomplete
                            ),
                        );
                    }
                    AnnounceOutcome::Failed(last_error) => {
                        next_announce = Instant::now() + ANNOUNCE_FAILURE_WAIT;
                        if !last_error.is_empty() {
                            log(
                                &tx,
                                &name,
                                format!(
                                    "сидирование: анонс не удался; повтор через 10 с ({last_error})"
                                ),
                            );
                        }
                    }
                    AnnounceOutcome::Interrupted => continue,
                }
            }
            if now.duration_since(last_seed_emit) >= Duration::from_secs(1) {
                emit(&tx, id, &shared, TorrentStatus::Completed, 0.0, 0, 0);
                last_seed_emit = now;
            }
            sleep_interruptible(Duration::from_millis(200), &net, &stop);
            continue;
        }

        if now >= next_announce {
            emit(&tx, id, &shared, TorrentStatus::Announcing, 0.0, 0, 0);
            let downloaded_now = shared.downloaded();
            let uploaded_now = shared.uploaded();
            match announce_trackers(
                &tx,
                &name,
                &shared,
                &peer_id,
                downloaded_now,
                uploaded_now,
                event,
                &stop,
            ) {
                AnnounceOutcome::Response(resp) => {
                    announced_once = true;
                    event = None;
                    shared.add_peers(resp.peers.iter().copied());
                    let interval = resp.interval.clamp(30, 3600);
                    next_announce = Instant::now() + Duration::from_secs(interval);
                    log(
                        &tx,
                        &name,
                        format!(
                            "анонс успешен: пиров {}, сидов {}, личеров {}; следующий через {interval} с",
                            resp.peers.len(),
                            resp.complete,
                            resp.incomplete
                        ),
                    );
                    emit(&tx, id, &shared, TorrentStatus::Announcing, 0.0, 0, 0);
                    if resp.peers.is_empty() {
                        log(
                            &tx,
                            &name,
                            "трекер не вернул пиров — ждём следующего анонса (или DHT/PEX)",
                        );
                    }
                }
                AnnounceOutcome::Failed(last_error) => {
                    next_announce = Instant::now() + ANNOUNCE_FAILURE_WAIT;
                    if last_error.is_empty() {
                        log(&tx, &name, "не удалось анонсироваться ни на одном трекере");
                    } else {
                        log(
                            &tx,
                            &name,
                            format!(
                                "анонс не удался; повтор через 10 с (последняя ошибка: {last_error})"
                            ),
                        );
                    }
                    emit(&tx, id, &shared, TorrentStatus::Announcing, 0.0, 0, 0);
                    sleep_interruptible(ANNOUNCE_FAILURE_WAIT, &net, &stop);
                    continue;
                }
                AnnounceOutcome::Interrupted => continue,
            }
        }

        // Pick a peer to try from the shared peer book (tracker/DHT/PEX).
        let candidate = {
            let peers = shared.peers_snapshot();
            let mut fresh: Vec<SocketAddr> = peers
                .into_iter()
                .filter(|addr| {
                    addr.port() != 0
                        && peer_last_tried
                            .get(addr)
                            .is_none_or(|tried| now.duration_since(*tried) >= PEER_RETRY_COOLDOWN)
                })
                .collect();
            if fresh.is_empty() {
                None
            } else {
                rng.shuffle(&mut fresh);
                let addr = fresh[0];
                peer_last_tried.insert(addr, now);
                Some(addr)
            }
        };

        if let Some(addr) = candidate {
            let peers_known = shared.peer_count();
            emit(
                &tx,
                id,
                &shared,
                TorrentStatus::Connecting,
                0.0,
                peers_known,
                1,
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
                            &shared,
                            TorrentStatus::Downloading,
                            speed.bps(),
                            shared.peer_count(),
                            connected_now,
                        );
                    }
                    PeerUpdate::Piece { delta, .. } => {
                        let bps = speed.add(delta);
                        let status = if net.kill.is_active() {
                            TorrentStatus::Paused
                        } else {
                            TorrentStatus::Downloading
                        };
                        emit(
                            &tx,
                            id,
                            &shared,
                            status,
                            bps,
                            shared.peer_count(),
                            connected_now,
                        );
                    }
                };
                let mut ctx = PeerContext { shared: &shared };
                peer::download_from_peer(addr, &mut ctx, &peer_id, &mut update)
            };
            speed.reset();

            if stop_requested(&stop, &net, &shared) {
                break;
            }
            if net.kill.is_active() {
                continue;
            }
            match outcome {
                Ok(reason) => log(&tx, &name, format!("{addr}: {reason}")),
                Err(e) => log(&tx, &name, format!("{addr}: ошибка — {e}")),
            }

            if shared.is_complete() {
                log(
                    &tx,
                    &name,
                    "загрузка завершена: все куски проверены SHA-1 и сохранены на диск",
                );
                emit(&tx, id, &shared, TorrentStatus::Completed, 0.0, 0, 0);
                if !seed_when_complete {
                    return;
                }
                seeding = true;
                if let Some(interval) = announce_completed(&shared, &peer_id, &stop) {
                    next_announce = Instant::now() + Duration::from_secs(interval.clamp(30, 3600));
                    announced_once = true;
                    event = None;
                } else {
                    next_announce = Instant::now();
                    event = if announced_once {
                        None
                    } else {
                        Some("started")
                    };
                }
                log(
                    &tx,
                    &name,
                    format!(
                        "сидирование включено: слушающий порт {} (отдано {} байт)",
                        net.listen_port(),
                        shared.uploaded()
                    ),
                );
                continue;
            }

            emit(&tx, id, &shared, TorrentStatus::Announcing, 0.0, 0, 0);
            continue;
        }

        // No eligible peer right now: wait for peers/timers, staying responsive.
        let until_announce = next_announce.saturating_duration_since(Instant::now());
        let wait = until_announce.min(Duration::from_millis(200));
        sleep_interruptible(wait, &net, &stop);
        if peer_last_tried.len() > 1024 {
            let cutoff = Instant::now()
                .checked_sub(PEER_RETRY_COOLDOWN)
                .unwrap_or_else(Instant::now);
            peer_last_tried.retain(|_, tried| *tried >= cutoff);
        }
    }

    // Graceful seeding shutdown: best-effort `stopped` announce.
    if seeding && !net.kill.is_active() && !shared.is_cancelled() {
        let no_stop = AtomicBool::new(false);
        for tracker_url in &shared.meta.trackers {
            if net.kill.is_active() {
                break;
            }
            let _ = tracker::announce(
                tracker_url,
                &shared.meta,
                &peer_id,
                net.listen_port(),
                shared.downloaded(),
                shared.uploaded(),
                Some("stopped"),
                &net.kill,
                &no_stop,
            );
        }
        log(&tx, &name, "сидирование остановлено");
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

fn stop_requested(stop: &AtomicBool, net: &NetRuntime, shared: &TorrentShared) -> bool {
    stop.load(Ordering::Relaxed) || net.stop.load(Ordering::Relaxed) || shared.is_cancelled()
}

fn sleep_interruptible(duration: Duration, net: &NetRuntime, local_stop: &AtomicBool) {
    let deadline = Instant::now() + duration;
    loop {
        if local_stop.load(Ordering::Relaxed)
            || net.stop.load(Ordering::Relaxed)
            || net.kill.is_active()
        {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(50)));
    }
}

enum AnnounceOutcome {
    Response(TrackerResponse),
    Failed(String),
    Interrupted,
}

#[allow(clippy::too_many_arguments)]
fn announce_trackers(
    tx: &Sender<AppEvent>,
    name: &str,
    shared: &Arc<TorrentShared>,
    peer_id: &[u8; 20],
    downloaded: u64,
    uploaded: u64,
    event: Option<&str>,
    stop: &AtomicBool,
) -> AnnounceOutcome {
    let net = &shared.net;
    let mut last_error = String::new();
    for tracker_url in &shared.meta.trackers {
        if stop.load(Ordering::Relaxed)
            || net.stop.load(Ordering::Relaxed)
            || shared.is_cancelled()
            || net.kill.is_active()
        {
            return AnnounceOutcome::Interrupted;
        }
        if tracker_url.trim().starts_with("udp://") && !net.udp_trackers_enabled() {
            last_error = format!("{tracker_url}: UDP-трекеры отключены в настройках");
            log(tx, name, format!("трекер: {last_error}"));
            continue;
        }
        match tracker::announce(
            tracker_url,
            &shared.meta,
            peer_id,
            net.listen_port(),
            downloaded,
            uploaded,
            event,
            &net.kill,
            stop,
        ) {
            Ok(resp) => return AnnounceOutcome::Response(resp),
            Err(e) => {
                if stop.load(Ordering::Relaxed)
                    || net.stop.load(Ordering::Relaxed)
                    || shared.is_cancelled()
                    || net.kill.is_active()
                    || e.contains("killswitch")
                    || e.contains("остановка")
                {
                    return AnnounceOutcome::Interrupted;
                }
                last_error = format!("{tracker_url}: {e}");
                log(tx, name, format!("трекер: {last_error}"));
            }
        }
    }
    AnnounceOutcome::Failed(last_error)
}

/// One-shot best-effort `event=completed` announce; returns the first
/// successful interval so the seeding loop can schedule its next announce.
fn announce_completed(
    shared: &Arc<TorrentShared>,
    peer_id: &[u8; 20],
    stop: &AtomicBool,
) -> Option<u64> {
    let net = &shared.net;
    for tracker_url in &shared.meta.trackers {
        if stop.load(Ordering::Relaxed)
            || net.stop.load(Ordering::Relaxed)
            || shared.is_cancelled()
            || net.kill.is_active()
        {
            return None;
        }
        if tracker_url.trim().starts_with("udp://") && !net.udp_trackers_enabled() {
            continue;
        }
        if let Ok(resp) = tracker::announce(
            tracker_url,
            &shared.meta,
            peer_id,
            net.listen_port(),
            shared.downloaded(),
            shared.uploaded(),
            Some("completed"),
            &net.kill,
            stop,
        ) {
            return Some(resp.interval);
        }
    }
    None
}

fn log(tx: &Sender<AppEvent>, name: &str, message: impl AsRef<str>) {
    let message = sanitize_text(message.as_ref(), 600);
    let _ = tx.send(AppEvent::Log(format!("[{name}] {message}")));
}

fn emit(
    tx: &Sender<AppEvent>,
    id: usize,
    shared: &Arc<TorrentShared>,
    status: TorrentStatus,
    speed_bps: f64,
    peers_known: usize,
    peers_connected: usize,
) {
    emit_raw(
        tx,
        id,
        &shared.meta,
        shared.downloaded(),
        shared.uploaded(),
        shared.have_count(),
        speed_bps,
        peers_known,
        peers_connected,
        status,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_raw(
    tx: &Sender<AppEvent>,
    id: usize,
    meta: &TorrentMeta,
    downloaded: u64,
    uploaded: u64,
    verified_pieces: usize,
    speed_bps: f64,
    peers_known: usize,
    peers_connected: usize,
    status: TorrentStatus,
) {
    let _ = tx.send(AppEvent::Stats(StatsUpdate {
        id,
        downloaded,
        uploaded,
        total: meta.total_length,
        verified_pieces,
        piece_count: meta.piece_count(),
        speed_bps,
        peers_known,
        peers_connected,
        status,
    }));
}
