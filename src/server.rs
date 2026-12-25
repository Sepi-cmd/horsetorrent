//! Incoming peer listener (TCP) serving pieces from shared torrent storage.
//!
//! One listener is shared by all torrents: a connection is routed to a
//! torrent by the info_hash in the BitTorrent handshake (or by the MSE
//! obfuscated hash). Both plaintext and MSE/PE connections are supported,
//! with BEP 10 extended handshake and PEX updates.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::model::AppEvent;
use crate::mse::{self, PeerStream};
use crate::peer::{self, RecvEvent};
use crate::pex;
use crate::settings::EncryptionMode;
use crate::shared::{NetRuntime, TorrentShared};
use crate::util::sanitize_text;

const ACCEPT_POLL: Duration = Duration::from_millis(25);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const READ_POLL: Duration = Duration::from_millis(250);
const WRITE_TIMEOUT: Duration = Duration::from_secs(4);

struct ServerState {
    stop: Option<Arc<AtomicBool>>,
    join: Option<JoinHandle<()>>,
}

pub struct Server {
    net: Arc<NetRuntime>,
    tx: Sender<AppEvent>,
    state: Mutex<ServerState>,
    port: AtomicU16,
}

impl Server {
    /// Binds the shared listener and starts accepting connections.
    pub fn start(
        net: Arc<NetRuntime>,
        requested_port: u16,
        tx: Sender<AppEvent>,
    ) -> Result<Arc<Self>, String> {
        let server = Arc::new(Self {
            net,
            tx,
            state: Mutex::new(ServerState {
                stop: None,
                join: None,
            }),
            port: AtomicU16::new(0),
        });
        server.rebind(requested_port)?;
        Ok(server)
    }

    /// Bound TCP port (useful when settings requested port 0).
    pub fn port(&self) -> u16 {
        self.port.load(Ordering::Relaxed)
    }

    /// Rebinds the listener to `requested_port` (0 = ephemeral) and publishes
    /// the actual port to the runtime used by tracker announces. The new
    /// socket is bound before the previous listener is stopped, so a failed
    /// rebind leaves the old listener running.
    pub fn rebind(&self, requested_port: u16) -> Result<u16, String> {
        if requested_port != 0 && requested_port == self.port() {
            self.net.set_listen_port(requested_port);
            return Ok(requested_port);
        }
        let listener = TcpListener::bind(("0.0.0.0", requested_port))
            .map_err(|e| format!("не удалось занять TCP-порт {requested_port}: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("не удалось настроить listener: {e}"))?;
        let actual = listener
            .local_addr()
            .map_err(|e| format!("не удалось определить порт listener: {e}"))?
            .port();
        let stop = Arc::new(AtomicBool::new(false));
        let net = Arc::clone(&self.net);
        let tx = self.tx.clone();
        let thread_stop = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("peer-listener".into())
            .spawn(move || accept_loop(net, tx, listener, thread_stop))
            .map_err(|e| format!("не удалось запустить поток listener: {e}"))?;
        let (old_stop, old_join) = {
            let mut state = lock(&self.state);
            let old = (state.stop.take(), state.join.take());
            state.stop = Some(stop);
            state.join = Some(join);
            old
        };
        if let Some(old_stop) = old_stop {
            old_stop.store(true, Ordering::SeqCst);
        }
        if let Some(old_join) = old_join {
            let _ = old_join.join();
        }
        self.port.store(actual, Ordering::Relaxed);
        self.net.set_listen_port(actual);
        Ok(actual)
    }

    /// Stops accepting new connections and waits for the listener thread.
    pub fn shutdown(&self) {
        self.stop_listener();
    }

    fn stop_listener(&self) {
        let (stop, join) = {
            let mut state = lock(&self.state);
            (state.stop.take(), state.join.take())
        };
        if let Some(stop) = stop {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(join) = join {
            let _ = join.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop_listener();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn accept_loop(
    net: Arc<NetRuntime>,
    tx: Sender<AppEvent>,
    listener: TcpListener,
    server_stop: Arc<AtomicBool>,
) {
    loop {
        if server_stop.load(Ordering::Relaxed) || net.stop.load(Ordering::Relaxed) {
            break;
        }
        if net.kill.is_active() {
            thread::sleep(ACCEPT_POLL);
            continue;
        }
        match listener.accept() {
            Ok((stream, addr)) => {
                if server_stop.load(Ordering::Relaxed) || net.stop.load(Ordering::Relaxed) {
                    break;
                }
                let net = Arc::clone(&net);
                let tx = tx.clone();
                let _ = thread::Builder::new()
                    .name(format!("peer-in-{}", addr.port()))
                    .spawn(move || {
                        if let Err(e) = handle_incoming(stream, addr, &net, &tx) {
                            if !net.kill.is_active()
                                && !net.stop.load(Ordering::Relaxed)
                                && !e.contains("killswitch")
                                && !e.contains("остановка")
                            {
                                let _ = tx.send(AppEvent::Log(format!(
                                    "[входящие] {}: {}",
                                    addr,
                                    sanitize_text(&e, 300)
                                )));
                            }
                        }
                    });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL);
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn handle_incoming(
    tcp: TcpStream,
    addr: SocketAddr,
    net: &Arc<NetRuntime>,
    tx: &Sender<AppEvent>,
) -> Result<(), String> {
    let kill = &net.kill;
    let stop = &net.stop;
    peer::check_io(kill, stop)?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(READ_POLL));
    let _ = tcp.set_write_timeout(Some(WRITE_TIMEOUT));
    let (registered, _guard) = net.kill.register(tcp).map_err(|e| {
        if net.kill.is_active() || crate::killswitch::is_killed_error(&e) {
            "killswitch активен".to_string()
        } else {
            format!("регистрация входящего соединения: {e}")
        }
    })?;

    let plaintext_magic = wait_plaintext_magic(&registered, kill, stop, HANDSHAKE_TIMEOUT)?;
    let mode = net.encryption_mode();

    let (mut stream, info_hash, remote_hs) = if plaintext_magic {
        if mode == EncryptionMode::Require {
            return Err("MSE обязателен: plaintext-соединение отклонено".into());
        }
        let mut stream = PeerStream::plain(registered);
        let _ = stream.set_read_timeout(Some(READ_POLL));
        let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
        let remote = mse::read_bt_handshake(&mut stream, kill, stop, HANDSHAKE_TIMEOUT)?;
        if remote[0] != 19 || &remote[1..20] != b"BitTorrent protocol" {
            return Err("некорректный BitTorrent handshake".into());
        }
        let mut info_hash = [0u8; 20];
        info_hash.copy_from_slice(&remote[28..48]);
        let ours = mse::build_bt_handshake(&info_hash, &net.peer_id, true, net.dht_enabled());
        mse::write_bt_handshake(&mut stream, &ours, kill, stop, HANDSHAKE_TIMEOUT)?;
        (stream, info_hash, remote)
    } else {
        if mode == EncryptionMode::Disable {
            return Err("MSE отключён: ожидался plaintext handshake".into());
        }
        let candidates = net.registry.hashes();
        if candidates.is_empty() {
            return Err("MSE: нет активных торрентов".into());
        }
        let accepted =
            mse::accept_mse(PeerStream::plain(registered), &candidates, mode, kill, stop)?;
        let info_hash = accepted.info_hash;
        let mut stream = accepted.stream;
        let _ = stream.set_read_timeout(Some(READ_POLL));
        let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
        let mut remote = [0u8; 68];
        let ia_len = accepted.initial_handshake.len().min(68);
        remote[..ia_len].copy_from_slice(&accepted.initial_handshake[..ia_len]);
        if ia_len < 68 {
            mse::read_exact_stream(
                &mut stream,
                &mut remote[ia_len..],
                kill,
                stop,
                HANDSHAKE_TIMEOUT,
            )?;
        }
        let remote_peer_id = mse::validate_bt_handshake(&remote, &info_hash)?;
        if remote_peer_id == net.peer_id {
            return Err("MSE: соединение с самим собой".into());
        }
        let ours = mse::build_bt_handshake(&info_hash, &net.peer_id, true, net.dht_enabled());
        mse::write_bt_handshake(&mut stream, &ours, kill, stop, HANDSHAKE_TIMEOUT)?;
        (stream, info_hash, remote)
    };

    let Some(shared) = net.registry.get(&info_hash) else {
        return Err("info_hash не зарегистрирован ни в одном торренте".into());
    };
    let remote_peer_id = mse::validate_bt_handshake(&remote_hs, &info_hash)?;
    if remote_peer_id == net.peer_id {
        return Err("соединение с самим собой".into());
    }
    let name = shared.meta.name.clone();
    let _ = tx.send(AppEvent::Log(format!(
        "[{name}] входящее подключение от {addr} ({} )",
        if stream.is_encrypted() {
            "MSE/RC4"
        } else {
            "plaintext"
        }
    )));

    serve_session(&mut stream, &shared, addr, &remote_hs)
}

/// Peeks without consuming until at least 20 bytes are queued (or the timeout
/// expires), then reports whether they start a plaintext BitTorrent
/// handshake. Anything else is treated as an MSE handshake (first byte 0x13
/// is deliberately not trusted alone because an MSE DH key can start with it).
fn wait_plaintext_magic(
    stream: &TcpStream,
    kill: &Arc<crate::killswitch::Killswitch>,
    stop: &AtomicBool,
    timeout: Duration,
) -> Result<bool, String> {
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 20];
    loop {
        peer::check_io(kill, stop)?;
        if Instant::now() >= deadline {
            return Err("таймаут ожидания handshake входящего пира".into());
        }
        match stream.peek(&mut buf) {
            Ok(0) => return Err("пир закрыл соединение до handshake".into()),
            Ok(n) => {
                if n >= 20 || (n > 0 && buf[0] != 19) {
                    return Ok(buf[0] == 19 && &buf[1..20] == b"BitTorrent protocol");
                }
                // Fewer than 20 bytes available so far: poll again shortly.
                thread::sleep(Duration::from_millis(5));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(format!("ожидание handshake: {e}")),
        }
    }
}

fn serve_session(
    stream: &mut PeerStream,
    shared: &Arc<TorrentShared>,
    remote_addr: SocketAddr,
    remote_hs: &[u8; 68],
) -> Result<(), String> {
    let net = &shared.net;
    let kill = &net.kill;
    let stop = &net.stop;
    let _conn_guard = shared.connect_guard();

    let remote_supports_ext = remote_hs[25] & 0x10 != 0;
    let mut remote_ext = pex::ExtHandshake::default();
    if remote_supports_ext {
        let payload = pex::encode_extended_handshake(net.listen_port(), net.pex_enabled());
        peer::send_extended(stream, pex::EXT_HANDSHAKE_ID, &payload, kill, stop)?;
    }
    let mut known_have = shared.have_snapshot();
    peer::send_bitfield(stream, &known_have, kill, stop)?;

    let mut choking = true;
    let mut pex_sent_epoch = 0u64;

    loop {
        peer::check_io(kill, stop)?;
        if shared.is_cancelled() {
            return Err("торрент удалён".into());
        }

        // Notify the remote peer about pieces that became available since the
        // last tick (the download worker adds them concurrently).
        let current = shared.have_snapshot();
        for (index, &present) in current.iter().enumerate() {
            if present && !known_have.get(index).copied().unwrap_or(false) {
                peer::send_message(
                    stream,
                    peer::MSG_HAVE,
                    &(index as u32).to_be_bytes(),
                    kill,
                    stop,
                )?;
                if let Some(slot) = known_have.get_mut(index) {
                    *slot = true;
                }
            }
        }
        peer::maybe_send_pex(
            stream,
            shared,
            remote_addr,
            remote_ext.listen_port,
            &remote_ext,
            &mut pex_sent_epoch,
        )?;

        match peer::recv_event(stream, kill, stop, SESSION_IDLE_TIMEOUT)? {
            RecvEvent::Idle | RecvEvent::KeepAlive => {}
            RecvEvent::Message(raw) => {
                let id = raw[0];
                let payload = &raw[1..];
                match id {
                    peer::MSG_INTERESTED => {
                        if choking {
                            choking = false;
                            peer::send_message(stream, peer::MSG_UNCHOKE, &[], kill, stop)?;
                        }
                    }
                    peer::MSG_NOT_INTERESTED => {
                        if !choking {
                            choking = true;
                            peer::send_message(stream, peer::MSG_CHOKE, &[], kill, stop)?;
                        }
                    }
                    peer::MSG_REQUEST => {
                        if !choking {
                            peer::serve_request(stream, shared, payload, kill, stop)?;
                        }
                    }
                    peer::MSG_EXTENDED => {
                        peer::handle_extended(payload, remote_addr, shared, &mut remote_ext)?;
                        peer::maybe_send_pex(
                            stream,
                            shared,
                            remote_addr,
                            remote_ext.listen_port,
                            &remote_ext,
                            &mut pex_sent_epoch,
                        )?;
                    }
                    // We only upload here; download is driven by the worker.
                    peer::MSG_CANCEL
                    | peer::MSG_HAVE
                    | peer::MSG_BITFIELD
                    | peer::MSG_CHOKE
                    | peer::MSG_UNCHOKE
                    | peer::MSG_PIECE
                    | peer::MSG_PORT => {}
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::Killswitch;
    use crate::settings::Settings;
    use crate::sha1::sha1;
    use crate::storage::Storage;
    use crate::torrent::{TorrentFile, TorrentMeta};
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "horsetorrent-server-{tag}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn start_serving_torrent(port: u16) -> (Arc<NetRuntime>, Arc<TorrentShared>, PathBuf, Vec<u8>) {
        let content = b"hello seeding world".to_vec();
        let root = temp_dir("seed");
        let meta = TorrentMeta {
            trackers: vec!["http://127.0.0.1:1/a".into()],
            info_hash: [0x33; 20],
            name: "seed.bin".into(),
            piece_length: 8,
            pieces: vec![
                sha1(&content[..8]),
                sha1(&content[8..16]),
                sha1(&content[16..]),
            ],
            files: vec![TorrentFile {
                path: PathBuf::from("seed.bin"),
                length: content.len() as u64,
                offset: 0,
            }],
            total_length: content.len() as u64,
            multi_file: false,
        };
        let settings = Settings {
            listen_port: port,
            enable_dht: false,
            enable_pex: true,
            encryption: EncryptionMode::Prefer,
            ..Settings::default()
        };
        let kill = Arc::new(Killswitch::new());
        let stop = Arc::new(AtomicBool::new(false));
        let net = NetRuntime::new(&settings, kill, stop);
        let mut storage = Storage::open(&meta, &root).unwrap();
        for i in 0..meta.piece_count() {
            let size = meta.piece_size(i);
            let piece = &content[i * 8..i * 8 + size];
            storage.write_piece(i, piece, 8).unwrap();
        }
        let shared = TorrentShared::new(meta, storage, vec![true; 3], Arc::clone(&net));
        net.registry.register(&shared);
        (net, shared, root, content)
    }

    #[test]
    fn listener_serves_plaintext_request_with_limits_off() {
        let port = free_port();
        let (net, shared, root, content) = start_serving_torrent(port);
        let (tx, _rx) = std::sync::mpsc::channel();
        let server = Server::start(Arc::clone(&net), port, tx).unwrap();
        assert_eq!(server.port(), port);
        assert_eq!(net.listen_port(), port);

        let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut hs = [0u8; 68];
        hs[0] = 19;
        hs[1..20].copy_from_slice(b"BitTorrent protocol");
        hs[25] = 0x10;
        hs[28..48].copy_from_slice(&shared.meta.info_hash);
        hs[48..68].copy_from_slice(b"-TEST01-123456789012");
        tcp.write_all(&hs).unwrap();
        let mut remote = [0u8; 68];
        tcp.read_exact(&mut remote).unwrap();
        assert_eq!(&remote[28..48], &shared.meta.info_hash);
        assert_eq!(remote[25] & 0x10, 0x10);

        // Read bitfield + extended handshake messages in any order.
        let mut saw_bitfield = false;
        let mut saw_ext = false;
        let mut got_unchoke = false;
        let mut piece_data = Vec::new();
        let mut requested = false;
        for _ in 0..20 {
            if saw_bitfield && saw_ext && piece_data.len() == content.len() && requested {
                break;
            }
            let mut len_buf = [0u8; 4];
            tcp.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut msg = vec![0u8; len];
            tcp.read_exact(&mut msg).unwrap();
            let id = msg[0];
            match id {
                peer::MSG_BITFIELD => {
                    assert_eq!(msg[1], 0b1110_0000);
                    saw_bitfield = true;
                    // Ask to be unchoked, then request every block.
                    let mut m = Vec::new();
                    m.extend_from_slice(&(1u32).to_be_bytes());
                    m.push(peer::MSG_INTERESTED);
                    tcp.write_all(&m).unwrap();
                }
                peer::MSG_UNCHOKE => got_unchoke = true,
                pex::MSG_EXTENDED => {
                    assert_eq!(msg[1], pex::EXT_HANDSHAKE_ID);
                    let ext = pex::parse_extended_handshake(&msg[2..]).unwrap();
                    assert_eq!(ext.listen_port, Some(port));
                    saw_ext = true;
                }
                peer::MSG_PIECE => {
                    let index = u32::from_be_bytes(msg[1..5].try_into().unwrap()) as usize;
                    let begin = u32::from_be_bytes(msg[5..9].try_into().unwrap()) as usize;
                    let block = &msg[9..];
                    let needed = content.len() - piece_data.len();
                    if piece_data.len() < content.len() {
                        let len = block.len().min(needed);
                        piece_data.extend_from_slice(&block[..len]);
                    }
                    let _ = (index, begin);
                }
                _ => {}
            }
            if got_unchoke && !requested {
                requested = true;
                for (index, chunk) in content.chunks(8).enumerate() {
                    let mut body = Vec::new();
                    body.extend_from_slice(&(index as u32).to_be_bytes());
                    body.extend_from_slice(&0u32.to_be_bytes());
                    body.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
                    let mut m = Vec::new();
                    m.extend_from_slice(&((body.len() + 1) as u32).to_be_bytes());
                    m.push(peer::MSG_REQUEST);
                    m.extend_from_slice(&body);
                    tcp.write_all(&m).unwrap();
                }
            }
        }
        assert!(saw_bitfield && saw_ext && got_unchoke);
        assert_eq!(piece_data, content);
        assert_eq!(shared.uploaded(), content.len() as u64);
        drop(tcp);
        thread::sleep(Duration::from_millis(80));
        assert_eq!(shared.connected(), 0); // session ended when client closed
        server.shutdown();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn listener_require_rejects_plaintext_and_accepts_mse() {
        let port = free_port();
        let (net, shared, root, content) = start_serving_torrent(port);
        net.set_encryption_mode(EncryptionMode::Require);
        let (tx, _rx) = std::sync::mpsc::channel();
        let server = Server::start(Arc::clone(&net), port, tx).unwrap();

        // Plaintext handshake is closed without a reply.
        {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut hs = [0u8; 68];
            hs[0] = 19;
            hs[1..20].copy_from_slice(b"BitTorrent protocol");
            hs[28..48].copy_from_slice(&shared.meta.info_hash);
            let _ = tcp.write_all(&hs);
            let mut b = [0u8; 1];
            assert!(matches!(tcp.read(&mut b), Ok(0) | Err(_)));
        }

        // MSE handshake as initiator, then an interested/request cycle.
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        let peer_id = *b"-TEST02-123456789012";
        let hs = mse::build_bt_handshake(&shared.meta.info_hash, &peer_id, true, false);
        let kill = Arc::new(Killswitch::new());
        let stop = AtomicBool::new(false);
        let out = mse::connect_mse(
            PeerStream::plain(tcp),
            &shared.meta.info_hash,
            &hs,
            EncryptionMode::Require,
            &kill,
            &stop,
        )
        .unwrap();
        assert!(out.encrypted);
        let mut stream = out.stream;
        let mut remote = [0u8; 68];
        mse::read_exact_stream(
            &mut stream,
            &mut remote,
            &kill,
            &stop,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(&remote[48..68], &net.peer_id);

        // Send interested and read messages until bitfield/ext/unchoke arrive.
        let mut interested = Vec::new();
        interested.extend_from_slice(&1u32.to_be_bytes());
        interested.push(peer::MSG_INTERESTED);
        stream.write_all(&interested).unwrap();
        let mut got_unchoke = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !got_unchoke {
            match peer::recv_event(&mut stream, &kill, &stop, Duration::from_secs(2)) {
                Ok(RecvEvent::Message(raw)) if raw[0] == peer::MSG_UNCHOKE => got_unchoke = true,
                Ok(_) => {}
                Err(e) => panic!("recv error: {e}"),
            }
        }
        assert!(got_unchoke);
        // Request first 8 bytes of piece 0.
        let mut req = vec![0u8; 4 + 13];
        req[0..4].copy_from_slice(&13u32.to_be_bytes());
        req[4] = peer::MSG_REQUEST;
        req[5..9].copy_from_slice(&0u32.to_be_bytes());
        req[9..13].copy_from_slice(&0u32.to_be_bytes());
        req[13..17].copy_from_slice(&(content.len().min(8) as u32).to_be_bytes());
        stream.write_all(&req).unwrap();
        let mut piece = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && piece.is_none() {
            match peer::recv_event(&mut stream, &kill, &stop, Duration::from_secs(2)) {
                Ok(RecvEvent::Message(raw)) if raw[0] == peer::MSG_PIECE => {
                    piece = Some(raw[9..].to_vec())
                }
                Ok(_) => {}
                Err(e) => panic!("recv error: {e}"),
            }
        }
        assert_eq!(piece.unwrap(), &content[..8]);
        drop(stream);
        server.shutdown();
        std::fs::remove_dir_all(root).unwrap();
    }
}
