//! Shared runtime state used by worker threads, the incoming-peer server,
//! DHT and the UI: network settings, per-torrent storage/have bitfield,
//! transfer counters, known-peer book and the info_hash registry.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use crate::killswitch::Killswitch;
use crate::rate::{Limits, Pacer};
use crate::settings::{EncryptionMode, Settings};
use crate::sha1::sha1;
use crate::storage::Storage;
use crate::torrent::TorrentMeta;
use crate::util::make_peer_id;

const MAX_PEER_BOOK: usize = 512;
const PEER_TTL: Duration = Duration::from_secs(30 * 60);

/// Global network configuration shared across workers and listeners. Live
/// changes from the settings screen update atomics and pacing limits.
pub struct NetRuntime {
    pub kill: Arc<Killswitch>,
    pub stop: Arc<AtomicBool>,
    pub limits: Arc<Limits>,
    pub peer_id: [u8; 20],
    pub registry: Registry,
    pub download_pacer: Pacer,
    pub upload_pacer: Pacer,
    encryption: AtomicU8,
    enable_pex: AtomicBool,
    enable_dht: AtomicBool,
    enable_udp_trackers: AtomicBool,
    listen_port: AtomicU16,
}

impl NetRuntime {
    pub fn new(settings: &Settings, kill: Arc<Killswitch>, stop: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            kill,
            stop,
            limits: Arc::new(Limits::new(
                settings.download_limit_bps(),
                settings.upload_limit_bps(),
            )),
            peer_id: make_peer_id(),
            registry: Registry::new(),
            download_pacer: Pacer::new(),
            upload_pacer: Pacer::new(),
            encryption: AtomicU8::new(settings.encryption.as_u8()),
            enable_pex: AtomicBool::new(settings.enable_pex),
            enable_dht: AtomicBool::new(settings.enable_dht),
            enable_udp_trackers: AtomicBool::new(settings.enable_udp_trackers),
            listen_port: AtomicU16::new(settings.listen_port),
        })
    }

    /// Applies everything except `listen_port` (that requires a listener
    /// rebind and is handled by the application).
    pub fn apply_settings(&self, settings: &Settings) {
        self.limits
            .set(settings.download_limit_bps(), settings.upload_limit_bps());
        self.encryption
            .store(settings.encryption.as_u8(), Ordering::Relaxed);
        self.enable_pex
            .store(settings.enable_pex, Ordering::Relaxed);
        self.enable_dht
            .store(settings.enable_dht, Ordering::Relaxed);
        self.enable_udp_trackers
            .store(settings.enable_udp_trackers, Ordering::Relaxed);
    }

    pub fn encryption_mode(&self) -> EncryptionMode {
        EncryptionMode::from_u8(self.encryption.load(Ordering::Relaxed))
    }

    pub fn set_encryption_mode(&self, mode: EncryptionMode) {
        self.encryption.store(mode.as_u8(), Ordering::Relaxed);
    }

    pub fn pex_enabled(&self) -> bool {
        self.enable_pex.load(Ordering::Relaxed)
    }

    pub fn dht_enabled(&self) -> bool {
        self.enable_dht.load(Ordering::Relaxed)
    }

    pub fn udp_trackers_enabled(&self) -> bool {
        self.enable_udp_trackers.load(Ordering::Relaxed)
    }

    pub fn listen_port(&self) -> u16 {
        self.listen_port.load(Ordering::Relaxed)
    }

    pub fn set_listen_port(&self, port: u16) {
        self.listen_port.store(port, Ordering::Relaxed);
    }
}

/// Registry of live torrents by info_hash. Only weak references are stored so
/// finished/dropped workers are collected automatically.
pub struct Registry {
    inner: Mutex<HashMap<[u8; 20], Weak<TorrentShared>>>,
}

impl Registry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn register(&self, shared: &Arc<TorrentShared>) {
        let mut map = lock(&self.inner);
        map.retain(|_, weak| weak.strong_count() > 0);
        map.insert(shared.meta.info_hash, Arc::downgrade(shared));
    }

    pub fn get(&self, info_hash: &[u8; 20]) -> Option<Arc<TorrentShared>> {
        let map = lock(&self.inner);
        map.get(info_hash).and_then(Weak::upgrade)
    }

    pub fn hashes(&self) -> Vec<[u8; 20]> {
        let mut map = lock(&self.inner);
        map.retain(|_, weak| weak.strong_count() > 0);
        map.keys().copied().collect()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

struct TorrentData {
    storage: Storage,
    have: Vec<bool>,
}

struct PeerBook {
    peers: BTreeMap<SocketAddr, Instant>,
}

/// State shared between the torrent worker (download side) and the TCP
/// listener / PEX / DHT (upload and peer discovery side).
pub struct TorrentShared {
    pub meta: TorrentMeta,
    pub net: Arc<NetRuntime>,
    data: Mutex<TorrentData>,
    downloaded: AtomicU64,
    uploaded: AtomicU64,
    peers: Mutex<PeerBook>,
    peer_epoch: AtomicU64,
    connected: AtomicUsize,
    cancelled: AtomicBool,
}

/// RAII marker for a live peer connection (incoming or outgoing).
pub struct ConnectedGuard {
    shared: Arc<TorrentShared>,
}

impl Drop for ConnectedGuard {
    fn drop(&mut self) {
        self.shared.connected.fetch_sub(1, Ordering::Relaxed);
    }
}

impl TorrentShared {
    pub fn new(
        meta: TorrentMeta,
        storage: Storage,
        have: Vec<bool>,
        net: Arc<NetRuntime>,
    ) -> Arc<Self> {
        debug_assert_eq!(have.len(), meta.piece_count());
        let mut downloaded = 0u64;
        for (index, &present) in have.iter().enumerate() {
            if present {
                downloaded += meta.piece_size(index) as u64;
            }
        }
        Arc::new(Self {
            meta,
            net,
            data: Mutex::new(TorrentData { storage, have }),
            downloaded: AtomicU64::new(downloaded),
            uploaded: AtomicU64::new(0),
            peers: Mutex::new(PeerBook {
                peers: BTreeMap::new(),
            }),
            peer_epoch: AtomicU64::new(0),
            connected: AtomicUsize::new(0),
            cancelled: AtomicBool::new(false),
        })
    }

    pub fn piece_count(&self) -> usize {
        self.meta.piece_count()
    }

    /// Stops the worker and any listener session serving this torrent.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn downloaded(&self) -> u64 {
        self.downloaded.load(Ordering::Relaxed)
    }

    pub fn uploaded(&self) -> u64 {
        self.uploaded.load(Ordering::Relaxed)
    }

    pub fn add_uploaded(&self, bytes: u64) {
        self.uploaded.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn have_count(&self) -> usize {
        lock(&self.data).have.iter().filter(|&&v| v).count()
    }

    pub fn have_snapshot(&self) -> Vec<bool> {
        lock(&self.data).have.clone()
    }

    pub fn has_piece(&self, index: usize) -> bool {
        lock(&self.data).have.get(index).copied().unwrap_or(false)
    }

    pub fn is_complete(&self) -> bool {
        lock(&self.data).have.iter().all(|&v| v)
    }

    /// Verifies and stores a complete piece. Returns `Ok(false)` if the piece
    /// was already present (e.g. another peer won the race).
    pub fn store_piece(&self, index: usize, data: &[u8]) -> Result<bool, String> {
        let Some(expected) = self.meta.pieces.get(index) else {
            return Err(format!("недопустимый индекс куска {index}"));
        };
        if data.len() != self.meta.piece_size(index) {
            return Err(format!(
                "некорректная длина куска {index}: {} вместо {}",
                data.len(),
                self.meta.piece_size(index)
            ));
        }
        if &sha1(data) != expected {
            return Err(format!(
                "кусок {index} не прошёл проверку SHA-1 (повреждённые данные от пира)"
            ));
        }
        let mut guard = lock(&self.data);
        if guard.have[index] {
            return Ok(false);
        }
        guard
            .storage
            .write_piece(index, data, u64::from(self.meta.piece_length))
            .map_err(|e| format!("ошибка записи куска {index}: {e}"))?;
        guard.have[index] = true;
        self.downloaded
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(true)
    }

    pub fn read_piece(&self, index: usize) -> Result<Vec<u8>, String> {
        if index >= self.meta.piece_count() {
            return Err(format!("недопустимый индекс куска {index}"));
        }
        let mut guard = lock(&self.data);
        if !guard.have[index] {
            return Err(format!("кусок {index} ещё не получен"));
        }
        guard
            .storage
            .read_piece(
                index,
                self.meta.piece_size(index),
                u64::from(self.meta.piece_length),
            )
            .map_err(|e| format!("ошибка чтения куска {index}: {e}"))
    }

    /// Reads a block (request) from a piece we have.
    pub fn read_block(&self, index: usize, begin: usize, len: usize) -> Result<Vec<u8>, String> {
        if index >= self.meta.piece_count() {
            return Err(format!("недопустимый индекс куска {index}"));
        }
        let piece_size = self.meta.piece_size(index);
        if len == 0 || begin.saturating_add(len) > piece_size {
            return Err(format!(
                "недопустимый запрос блока: index={index} begin={begin} len={len}"
            ));
        }
        let mut guard = lock(&self.data);
        if !guard.have[index] {
            return Err(format!("кусок {index} ещё не получен"));
        }
        let piece = guard
            .storage
            .read_piece(index, piece_size, u64::from(self.meta.piece_length))
            .map_err(|e| format!("ошибка чтения куска {index}: {e}"))?;
        Ok(piece[begin..begin + len].to_vec())
    }

    /// Adds a peer to the per-torrent peer book. Returns true if it is new.
    pub fn add_peer(&self, addr: SocketAddr) -> bool {
        let now = Instant::now();
        let mut book = lock(&self.peers);
        if let Some(seen) = book.peers.get_mut(&addr) {
            *seen = now;
            return false;
        }
        book.peers.insert(addr, now);
        if book.peers.len() > MAX_PEER_BOOK {
            let cutoff = now.checked_sub(PEER_TTL);
            book.peers
                .retain(|_, seen| cutoff.is_none_or(|c| *seen >= c));
            while book.peers.len() > MAX_PEER_BOOK {
                if let Some(oldest) = book
                    .peers
                    .iter()
                    .min_by_key(|(_, seen)| **seen)
                    .map(|(addr, _)| *addr)
                {
                    book.peers.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        drop(book);
        self.peer_epoch.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn add_peers<I: IntoIterator<Item = SocketAddr>>(&self, addrs: I) -> usize {
        let mut added = 0usize;
        for addr in addrs {
            if addr.port() != 0 && self.add_peer(addr) {
                added += 1;
            }
        }
        added
    }

    pub fn peers_snapshot(&self) -> Vec<SocketAddr> {
        lock(&self.peers).peers.keys().copied().collect()
    }

    pub fn peer_count(&self) -> usize {
        lock(&self.peers).peers.len()
    }

    /// Monotonic counter bumped whenever a new peer is learned.
    pub fn peer_epoch(&self) -> u64 {
        self.peer_epoch.load(Ordering::Relaxed)
    }

    pub fn connected(&self) -> usize {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn connect_guard(self: &Arc<Self>) -> ConnectedGuard {
        self.connected.fetch_add(1, Ordering::Relaxed);
        ConnectedGuard {
            shared: Arc::clone(self),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::Killswitch;
    use crate::torrent::TorrentFile;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "horsetorrent-shared-{tag}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn meta_and_content() -> (TorrentMeta, Vec<u8>) {
        let content = b"0123456789abcdefXYZ".to_vec();
        let meta = TorrentMeta {
            trackers: vec!["http://127.0.0.1:1/a".into()],
            info_hash: [0x42; 20],
            name: "demo.bin".into(),
            piece_length: 8,
            pieces: vec![
                sha1(&content[..8]),
                sha1(&content[8..16]),
                sha1(&content[16..]),
            ],
            files: vec![TorrentFile {
                path: PathBuf::from("demo.bin"),
                length: content.len() as u64,
                offset: 0,
            }],
            total_length: content.len() as u64,
            multi_file: false,
        };
        (meta, content)
    }

    #[test]
    fn stores_verifies_serves_and_counts_pieces() {
        let root = temp_dir("pieces");
        let (meta, content) = meta_and_content();
        let storage = Storage::open(&meta, &root).unwrap();
        let kill = Arc::new(Killswitch::new());
        let stop = Arc::new(AtomicBool::new(false));
        let net = NetRuntime::new(&Settings::default(), kill, stop);
        let shared = TorrentShared::new(meta, storage, vec![false; 3], net);
        assert_eq!(shared.downloaded(), 0);
        assert!(!shared.is_complete());

        // Corrupted piece is rejected and not marked present.
        let mut bad = content[..8].to_vec();
        bad[0] ^= 0xFF;
        assert!(shared.store_piece(0, &bad).is_err());
        assert!(!shared.has_piece(0));

        assert!(shared.store_piece(0, &content[..8]).unwrap());
        assert!(!shared.store_piece(0, &content[..8]).unwrap());
        assert!(shared.store_piece(2, &content[16..]).unwrap());
        assert_eq!(shared.downloaded(), 11);
        assert_eq!(shared.have_count(), 2);
        assert_eq!(shared.have_snapshot(), vec![true, false, true]);
        assert_eq!(shared.read_piece(2).unwrap(), &content[16..]);
        assert_eq!(shared.read_block(0, 2, 4).unwrap(), b"2345");
        assert!(shared.read_block(9, 0, 1).is_err());
        assert!(shared.read_piece(1).is_err());
        assert!(shared.store_piece(3, &content[..8]).is_err());

        assert!(shared.store_piece(1, &content[8..16]).unwrap());
        assert!(shared.is_complete());
        assert_eq!(shared.downloaded(), content.len() as u64);
        shared.add_uploaded(7);
        assert_eq!(shared.uploaded(), 7);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn registry_peer_book_and_connection_guard() {
        let root = temp_dir("registry");
        let (meta, _content) = meta_and_content();
        let hash = meta.info_hash;
        let storage = Storage::open(&meta, &root).unwrap();
        let net = NetRuntime::new(
            &Settings::default(),
            Arc::new(Killswitch::new()),
            Arc::new(AtomicBool::new(false)),
        );
        let shared = TorrentShared::new(meta, storage, vec![false; 3], Arc::clone(&net));
        net.registry.register(&shared);
        assert!(net.registry.get(&hash).is_some());
        assert_eq!(net.registry.hashes(), vec![hash]);

        let a: SocketAddr = "127.0.0.1:6881".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:6882".parse().unwrap();
        assert!(shared.add_peer(a));
        assert!(!shared.add_peer(a));
        assert_eq!(shared.add_peers([a, b, "127.0.0.1:0".parse().unwrap()]), 1);
        assert_eq!(shared.peer_count(), 2);
        assert_eq!(shared.peer_epoch(), 2);
        assert_eq!(shared.peers_snapshot(), vec![a, b]);

        let guard = shared.connect_guard();
        assert_eq!(shared.connected(), 1);
        drop(guard);
        assert_eq!(shared.connected(), 0);

        drop(shared);
        assert!(net.registry.get(&hash).is_none());
        assert!(net.registry.hashes().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
