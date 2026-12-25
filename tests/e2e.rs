//! End-to-end test: synthetic .torrent -> local HTTP tracker -> local peer ->
//! real worker thread -> verified payload on disk (single-file, 3 pieces).

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use horsetorrent::app::App;
use horsetorrent::killswitch::Killswitch;
use horsetorrent::model::{AppEvent, TorrentStatus};
use horsetorrent::mse::{self, PeerStream};
use horsetorrent::settings::{AppPaths, EncryptionMode, Settings};
use horsetorrent::sha1::sha1;
use horsetorrent::shared::NetRuntime;
use horsetorrent::theme;
use horsetorrent::torrent::TorrentMeta;
use horsetorrent::worker;
use ratatui::style::Color;

const PIECE_LEN: usize = 32 * 1024;

fn temp_dir(tag: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "horsetorrent-e2e-{tag}-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bstr(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("{}:", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out
}

fn build_torrent(content: &[u8], announce: &str) -> Vec<u8> {
    let mut pieces = Vec::new();
    for chunk in content.chunks(PIECE_LEN) {
        pieces.extend_from_slice(&sha1(chunk));
    }
    let mut info = Vec::new();
    info.extend_from_slice(b"d6:lengthi");
    info.extend_from_slice(content.len().to_string().as_bytes());
    info.extend_from_slice(b"e4:name");
    info.extend_from_slice(&bstr(b"payload.bin"));
    info.extend_from_slice(b"12:piece lengthi");
    info.extend_from_slice(PIECE_LEN.to_string().as_bytes());
    info.extend_from_slice(b"e6:pieces");
    info.extend_from_slice(&bstr(&pieces));
    info.push(b'e');

    let mut torrent = Vec::new();
    torrent.extend_from_slice(b"d8:announce");
    torrent.extend_from_slice(&bstr(announce.as_bytes()));
    torrent.extend_from_slice(b"4:info");
    torrent.extend_from_slice(&info);
    torrent.push(b'e');
    torrent
}

fn send_msg<W: Write>(stream: &mut W, id: u8, payload: &[u8]) {
    let len = (payload.len() + 1) as u32;
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&[id]).unwrap();
    stream.write_all(payload).unwrap();
}

/// Minimal leecher-facing peer: full bitfield, unchokes on interested and
/// serves any requested blocks from `content`.
fn serve_peer(mut socket: TcpStream, info_hash: [u8; 20], content: &[u8]) -> usize {
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let mut hs = [0u8; 68];
    socket.read_exact(&mut hs).unwrap();
    assert_eq!(hs[0], 19);
    assert_eq!(&hs[1..20], b"BitTorrent protocol");
    assert_eq!(&hs[28..48], &info_hash);

    let mut reply = [0u8; 68];
    reply[0] = 19;
    reply[1..20].copy_from_slice(b"BitTorrent protocol");
    reply[28..48].copy_from_slice(&info_hash);
    reply[48..68].copy_from_slice(b"-TEST01-123456789012");
    socket.write_all(&reply).unwrap();

    serve_peer_wire(&mut socket, content)
}

fn serve_peer_wire<S: Read + Write>(socket: &mut S, content: &[u8]) -> usize {
    let piece_count = content.len().div_ceil(PIECE_LEN);
    let mut bitfield = vec![0u8; piece_count.div_ceil(8)];
    for i in 0..piece_count {
        bitfield[i / 8] |= 0x80 >> (i % 8);
    }
    send_msg(socket, 5, &bitfield);

    let mut unchoked = false;
    let mut uploaded = 0usize;
    loop {
        let mut len_buf = [0u8; 4];
        match socket.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(_) => break, // client closed the socket after finishing or on killswitch
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            continue;
        }
        let mut payload = vec![0u8; len];
        if socket.read_exact(&mut payload).is_err() {
            break;
        }
        let id = payload[0];
        match id {
            2 if !unchoked => {
                unchoked = true;
                send_msg(socket, 1, &[]); // unchoke
            }
            6 => {
                assert!(payload.len() == 13, "request payload must be 12 bytes");
                let index = u32::from_be_bytes(payload[1..5].try_into().unwrap()) as usize;
                let begin = u32::from_be_bytes(payload[5..9].try_into().unwrap()) as usize;
                let len = u32::from_be_bytes(payload[9..13].try_into().unwrap()) as usize;
                let start = index * PIECE_LEN + begin;
                let block = &content[start..start + len];
                let mut out = Vec::with_capacity(8 + block.len());
                out.extend_from_slice(&(index as u32).to_be_bytes());
                out.extend_from_slice(&(begin as u32).to_be_bytes());
                out.extend_from_slice(block);
                send_msg(socket, 7, &out);
                uploaded += len;
            }
            _ => {}
        }
    }
    uploaded
}

/// Peer side of an MSE/PE session: performs the responder handshake and then
/// serves the payload over the RC4-encrypted stream.
fn serve_mse_peer(tcp: TcpStream, info_hash: [u8; 20], content: &[u8]) -> usize {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let kill = Arc::new(Killswitch::new());
    let stop = AtomicBool::new(false);
    let accepted = mse::accept_mse(
        PeerStream::plain(tcp),
        &[info_hash],
        EncryptionMode::Prefer,
        &kill,
        &stop,
    )
    .expect("MSE handshake");
    assert!(accepted.encrypted, "MSE-соединение должно использовать RC4");
    assert_eq!(accepted.info_hash, info_hash);

    let mut stream = accepted.stream;
    let mut remote = [0u8; 68];
    let known = accepted.initial_handshake.len().min(68);
    remote[..known].copy_from_slice(&accepted.initial_handshake[..known]);
    if known < 68 {
        mse::read_exact_stream(
            &mut stream,
            &mut remote[known..],
            &kill,
            &stop,
            Duration::from_secs(5),
        )
        .unwrap();
    }
    mse::validate_bt_handshake(&remote, &info_hash).unwrap();
    let reply = mse::build_bt_handshake(&info_hash, b"-TEST01-123456789012", true, true);
    mse::write_bt_handshake(&mut stream, &reply, &kill, &stop, Duration::from_secs(5)).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    serve_peer_wire(&mut stream, content)
}

fn spawn_tracker(
    listener: TcpListener,
    peer_addr: std::net::SocketAddr,
) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = socket.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
        }
        let request_text = String::from_utf8_lossy(&req).into_owned();

        let mut body = Vec::new();
        body.extend_from_slice(b"d8:intervali60e5:peers6:");
        match peer_addr.ip() {
            IpAddr::V4(v4) => body.extend_from_slice(&v4.octets()),
            IpAddr::V6(_) => panic!("test uses IPv4 loopback"),
        }
        body.extend_from_slice(&peer_addr.port().to_be_bytes());
        body.push(b'e');

        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(head.as_bytes()).unwrap();
        socket.write_all(&body).unwrap();
        request_text
    })
}

#[test]
fn downloads_verifies_resumes_via_real_worker_tracker_and_peer() {
    let content: Vec<u8> = (0..70_000usize)
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let root = temp_dir("download");

    let tracker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tracker_url = format!("http://{}/announce", tracker_listener.local_addr().unwrap());
    let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();

    let torrent_bytes = build_torrent(&content, &tracker_url);
    let meta = TorrentMeta::from_bytes(&torrent_bytes).unwrap();
    assert_eq!(meta.piece_count(), 3);
    let info_hash = meta.info_hash;

    let tracker = spawn_tracker(tracker_listener, peer_addr);
    let content_for_peer = content.clone();
    let peer = thread::spawn(move || {
        serve_peer(
            peer_listener.accept().unwrap().0,
            info_hash,
            &content_for_peer,
        )
    });

    let kill = Arc::new(Killswitch::new());
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let worker_root = root.clone();
    let worker_handle = thread::spawn(move || {
        worker::run_worker(7, meta, worker_root, kill, stop, tx);
    });

    let mut logs = Vec::new();
    let mut completed = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(AppEvent::Log(line)) => logs.push(line),
            Ok(AppEvent::Stats(stats)) => {
                assert_eq!(stats.id, 7);
                if stats.status == TorrentStatus::Completed
                    && stats.downloaded == content.len() as u64
                {
                    completed = true;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    worker_handle.join().unwrap();
    assert!(
        completed,
        "загрузка не завершилась; логи:\n{}",
        logs.join("\n")
    );

    let tracker_request = tracker.join().unwrap();
    let uploaded = peer.join().unwrap();
    assert_eq!(uploaded, content.len());
    assert_eq!(
        fs::read(root.join("payload.bin")).unwrap(),
        content,
        "скачанный файл должен побайтно совпадать с исходником"
    );

    let decoded_request = tracker_request.replace("%AB", "");
    assert!(tracker_request.starts_with("GET /announce?info_hash="));
    assert!(tracker_request.contains("compact=1"));
    assert!(tracker_request.contains("event=started"));
    assert!(tracker_request.contains("left=70000"));
    let _ = decoded_request;

    // Second run: everything is already on disk, so the worker must finish
    // without any tracker/peer (both listeners are gone) and keep the file intact.
    let meta2 = TorrentMeta::from_bytes(&torrent_bytes).unwrap();
    let kill2 = Arc::new(Killswitch::new());
    let stop2 = Arc::new(AtomicBool::new(false));
    let (tx2, rx2) = mpsc::channel();
    let root2 = root.clone();
    let second = thread::spawn(move || worker::run_worker(8, meta2, root2, kill2, stop2, tx2));
    let mut resume_logs = Vec::new();
    let mut resumed = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match rx2.recv_timeout(Duration::from_millis(100)) {
            Ok(AppEvent::Log(line)) => resume_logs.push(line),
            Ok(AppEvent::Stats(stats)) if stats.status == TorrentStatus::Completed => {
                resumed = true;
                break;
            }
            _ => {}
        }
    }
    second.join().unwrap();
    assert!(
        resumed,
        "повторный запуск должен сразу завершиться; логи:\n{}",
        resume_logs.join("\n")
    );
    assert!(resume_logs.iter().any(|l| l.contains("уже на диске")));
    assert_eq!(fs::read(root.join("payload.bin")).unwrap(), content);

    fs::remove_dir_all(&root).unwrap();
}

// ---------------------------------------------------------------------------
// Killswitch end-to-end: stall an active peer session, activate the killswitch,
// verify the socket is shut down, verify no tracker reconnects happen while
// active, then clear it and verify the download resumes and completes.
// ---------------------------------------------------------------------------

fn spawn_repeating_tracker(
    listener: TcpListener,
    peer_addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    announces: Arc<AtomicUsize>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    announces.fetch_add(1, Ordering::SeqCst);

                    let mut body = Vec::new();
                    body.extend_from_slice(b"d8:intervali60e5:peers6:");
                    match peer_addr.ip() {
                        IpAddr::V4(v4) => body.extend_from_slice(&v4.octets()),
                        IpAddr::V6(_) => panic!("test uses IPv4 loopback"),
                    }
                    body.extend_from_slice(&peer_addr.port().to_be_bytes());
                    body.push(b'e');
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes());
                    let _ = socket.write_all(&body);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    })
}

fn read_peer_message(socket: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    socket.read_exact(&mut len_buf).ok()?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Some((255, Vec::new())); // keep-alive
    }
    let mut payload = vec![0u8; len];
    socket.read_exact(&mut payload).ok()?;
    Some((payload[0], payload[1..].to_vec()))
}

#[test]
fn killswitch_closes_active_peer_blocks_reconnect_and_resumes() {
    let content: Vec<u8> = (0..40_000usize)
        .map(|i| ((i * 17 + 3) % 253) as u8)
        .collect();
    let root = temp_dir("killswitch");

    let tracker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tracker_url = format!("http://{}/announce", tracker_listener.local_addr().unwrap());
    let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();

    let torrent_bytes = build_torrent(&content, &tracker_url);
    let meta = TorrentMeta::from_bytes(&torrent_bytes).unwrap();
    assert_eq!(meta.piece_count(), 2);
    let info_hash = meta.info_hash;

    let tracker_stop = Arc::new(AtomicBool::new(false));
    let announces = Arc::new(AtomicUsize::new(0));
    let tracker = spawn_repeating_tracker(
        tracker_listener,
        peer_addr,
        Arc::clone(&tracker_stop),
        Arc::clone(&announces),
    );

    // Peer server: first connection stalls forever (never unchokes); once the
    // killswitch tears it down, a second connection serves the full payload.
    let (first_connected_tx, first_connected_rx) = mpsc::channel::<()>();
    let (first_closed_tx, first_closed_rx) = mpsc::channel::<()>();
    let content_for_peer = content.clone();
    let peer = thread::spawn(move || {
        let (mut stalled, _) = peer_listener.accept().unwrap();
        stalled
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        stalled
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut hs = [0u8; 68];
        stalled.read_exact(&mut hs).unwrap();
        assert_eq!(&hs[28..48], &info_hash);

        let mut reply = [0u8; 68];
        reply[0] = 19;
        reply[1..20].copy_from_slice(b"BitTorrent protocol");
        reply[28..48].copy_from_slice(&info_hash);
        reply[48..68].copy_from_slice(b"-TEST02-123456789012");
        stalled.write_all(&reply).unwrap();

        let mut bitfield = vec![0u8; 2usize.div_ceil(8)];
        bitfield[0] = 0xC0;
        send_msg(&mut stalled, 5, &bitfield);

        // Wait for the client's interested message, but intentionally do not unchoke.
        loop {
            match read_peer_message(&mut stalled) {
                Some((2, _)) => break,
                Some(_) => continue,
                None => panic!("клиент закрыл соединение до interested"),
            }
        }
        first_connected_tx.send(()).unwrap();

        // Wait until the client side is shut down by the killswitch.
        let mut scratch = [0u8; 128];
        loop {
            match stalled.read(&mut scratch) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue
                }
                Err(_) => break,
            }
        }
        first_closed_tx.send(()).unwrap();
        drop(stalled);

        let (resumed, _) = peer_listener.accept().unwrap();
        serve_peer(resumed, info_hash, &content_for_peer)
    });

    let kill = Arc::new(Killswitch::new());
    let worker_kill = Arc::clone(&kill);
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let worker_root = root.clone();
    let worker = thread::spawn(move || {
        worker::run_worker(11, meta, worker_root, worker_kill, stop, tx);
    });

    first_connected_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("клиент должен подключиться к пиру и пройти handshake");
    assert_eq!(announces.load(Ordering::SeqCst), 1);
    thread::sleep(Duration::from_millis(50));

    // Trigger the emergency stop while the peer session is active and stalled.
    let mut logs = Vec::new();
    kill.activate();
    first_closed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("killswitch должен принудительно закрыть активное TCP-соединение");

    // The worker must report Paused and must not announce/reconnect while active.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut paused = false;
    while Instant::now() < deadline && !paused {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(AppEvent::Log(line)) => logs.push(line),
            Ok(AppEvent::Stats(stats)) if stats.status == TorrentStatus::Paused => paused = true,
            _ => {}
        }
    }
    assert!(
        paused,
        "worker должен перейти в Paused после killswitch; логи:\n{}",
        logs.join("\n")
    );
    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        announces.load(Ordering::SeqCst),
        1,
        "анонсы и реконнекты должны быть заблокированы, пока killswitch активен"
    );

    // Release the killswitch: the worker must re-announce, reconnect and finish.
    kill.clear();
    let mut completed = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(AppEvent::Log(line)) => logs.push(line),
            Ok(AppEvent::Stats(stats))
                if stats.status == TorrentStatus::Completed
                    && stats.downloaded == content.len() as u64 =>
            {
                completed = true;
                break;
            }
            _ => {}
        }
    }
    worker.join().unwrap();
    assert!(
        completed,
        "загрузка не возобновилась после снятия killswitch; логи:\n{}",
        logs.join("\n")
    );
    let uploaded = peer.join().unwrap();
    assert_eq!(uploaded, content.len());
    assert!(announces.load(Ordering::SeqCst) >= 2);
    assert_eq!(fs::read(root.join("payload.bin")).unwrap(), content);

    tracker_stop.store(true, Ordering::SeqCst);
    tracker.join().unwrap();
    fs::remove_dir_all(&root).unwrap();
}

// ---------------------------------------------------------------------------
// App-level integration: add_torrent() spawns the real worker, drain_events()
// updates the TUI row, and duplicate info_hash values are rejected.
// ---------------------------------------------------------------------------

#[test]
fn app_add_torrent_updates_row_from_worker_events() {
    use horsetorrent::app::App;

    let content: Vec<u8> = (0..20_000usize)
        .map(|i| ((i * 13 + 5) % 247) as u8)
        .collect();
    let root = temp_dir("app");
    let tracker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tracker_url = format!("http://{}/announce", tracker_listener.local_addr().unwrap());
    let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();

    let torrent_bytes = build_torrent(&content, &tracker_url);
    let info_hash = TorrentMeta::from_bytes(&torrent_bytes).unwrap().info_hash;
    let torrent_file = root.join("sample.torrent");
    fs::write(&torrent_file, &torrent_bytes).unwrap();

    let tracker = spawn_tracker(tracker_listener, peer_addr);
    let content_for_peer = content.clone();
    let peer = thread::spawn(move || {
        serve_peer(
            peer_listener.accept().unwrap().0,
            info_hash,
            &content_for_peer,
        )
    });

    let download_dir = root.join("out");
    let mut app = App::new(download_dir.clone());
    app.add_torrent(&torrent_file).unwrap();
    assert_eq!(app.torrents.len(), 1);
    assert_eq!(app.torrents[0].status, TorrentStatus::Announcing);

    // Same info_hash again: must be rejected without spawning a second worker.
    let duplicate_error = app.add_torrent(&torrent_file).unwrap_err();
    assert!(duplicate_error.contains("уже добавлен"));

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && app.torrents[0].status != TorrentStatus::Completed {
        app.drain_events();
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        app.torrents[0].status,
        TorrentStatus::Completed,
        "логи: {}",
        app.logs.iter().cloned().collect::<Vec<_>>().join("\n")
    );
    assert_eq!(app.torrents[0].downloaded, content.len() as u64);
    assert_eq!(app.torrents[0].total, content.len() as u64);
    assert_eq!(app.torrents[0].verified_pieces, app.torrents[0].piece_count);
    assert!((app.torrents[0].percent() - 100.0).abs() < f64::EPSILON);
    assert!(app
        .logs
        .iter()
        .any(|line| line.contains("Добавлен торрент")));
    assert!(app
        .logs
        .iter()
        .any(|line| line.contains("загрузка завершена")));

    app.shutdown();
    tracker.join().unwrap();
    let uploaded = peer.join().unwrap();
    assert_eq!(uploaded, content.len());
    assert_eq!(fs::read(download_dir.join("payload.bin")).unwrap(), content);
    fs::remove_dir_all(&root).unwrap();
}

// ---------------------------------------------------------------------------
// MSE/PE: real worker with encryption=require downloads from an MSE-only peer
// ---------------------------------------------------------------------------

#[test]
fn mse_encrypted_worker_downloads_from_mse_peer() {
    let content: Vec<u8> = (0..70_000usize)
        .map(|i| ((i * 13 + 5) % 251) as u8)
        .collect();
    let root = temp_dir("mse");

    let tracker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tracker_url = format!("http://{}/announce", tracker_listener.local_addr().unwrap());
    let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();

    let torrent_bytes = build_torrent(&content, &tracker_url);
    let meta = TorrentMeta::from_bytes(&torrent_bytes).unwrap();
    let info_hash = meta.info_hash;
    assert_eq!(meta.piece_count(), 3);

    let tracker = spawn_tracker(tracker_listener, peer_addr);
    let content_for_peer = content.clone();
    let peer = thread::spawn(move || {
        let (tcp, _) = peer_listener.accept().unwrap();
        serve_mse_peer(tcp, info_hash, &content_for_peer)
    });

    let kill = Arc::new(Killswitch::new());
    let stop = Arc::new(AtomicBool::new(false));
    let settings = Settings {
        encryption: EncryptionMode::Require,
        enable_dht: false,
        enable_pex: false,
        enable_udp_trackers: false,
        listen_port: 0,
        ..Settings::default()
    };
    let net = NetRuntime::new(&settings, Arc::clone(&kill), Arc::clone(&stop));

    let (tx, rx) = mpsc::channel();
    let worker_root = root.clone();
    let handle = worker::spawn_torrent_worker(
        21,
        meta,
        worker_root,
        Arc::clone(&net),
        Arc::clone(&stop),
        tx,
    )
    .unwrap();

    let mut logs = Vec::new();
    let mut completed = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(AppEvent::Log(line)) => logs.push(line),
            Ok(AppEvent::Stats(stats))
                if stats.status == TorrentStatus::Completed
                    && stats.downloaded == content.len() as u64 =>
            {
                completed = true;
                break;
            }
            _ => {}
        }
    }

    // Stop the seeding worker through the same emergency path used by the TUI.
    kill.activate();
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    let uploaded = peer.join().unwrap();
    tracker.join().unwrap();

    assert!(
        completed,
        "MSE-загрузка не завершилась; логи:\n{}",
        logs.join("\n")
    );
    assert_eq!(fs::read(root.join("payload.bin")).unwrap(), content);
    assert_eq!(uploaded, content.len());
    assert!(logs.iter().any(|line| line.contains("handshake с")));
    assert!(logs.iter().any(|line| line.contains("загрузка завершена")));
    fs::remove_dir_all(&root).unwrap();
}

// ---------------------------------------------------------------------------
// Seeding + persistent restore: App seeds a completed payload through its
// TCP listener, a second MSE/require client downloads it, and a fresh
// persistent App restores the saved .torrent list from disk.
// ---------------------------------------------------------------------------

#[test]
fn seeds_to_second_client_and_restores_list_on_restart() {
    let content: Vec<u8> = (0..70_000usize)
        .map(|i| ((i * 29 + 11) % 251) as u8)
        .collect();
    let base = temp_dir("seed");
    let seed_root = base.join("seed-out");
    fs::create_dir_all(&seed_root).unwrap();
    fs::write(seed_root.join("payload.bin"), &content).unwrap();
    let paths = AppPaths::at(&base.join("profile"));

    let tracker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tracker_url = format!("http://{}/announce", tracker_listener.local_addr().unwrap());
    let tracker_stop = Arc::new(AtomicBool::new(false));
    let announces = Arc::new(AtomicUsize::new(0));

    let seed_settings = Settings {
        enable_dht: false,
        listen_port: 0,
        download_dir: seed_root.clone(),
        encryption: EncryptionMode::Prefer,
        enable_pex: true,
        ..Settings::default()
    };

    {
        let mut seed = App::persistent(paths.clone(), seed_settings.clone());
        let seed_port = seed
            .listener
            .as_ref()
            .expect("слушатель сида должен быть запущен")
            .port();
        assert_ne!(seed_port, 0);

        let tracker = spawn_repeating_tracker(
            tracker_listener,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), seed_port),
            Arc::clone(&tracker_stop),
            Arc::clone(&announces),
        );

        let torrent_bytes = build_torrent(&content, &tracker_url);
        let meta = TorrentMeta::from_bytes(&torrent_bytes).unwrap();
        let info_hash = meta.info_hash;
        let torrent_file = base.join("seed.torrent");
        fs::write(&torrent_file, &torrent_bytes).unwrap();

        seed.add_torrent(&torrent_file).unwrap();
        assert_eq!(seed.torrents.len(), 1);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seeding = false;
        while Instant::now() < deadline && !seeding {
            seed.drain_events();
            seeding = seed
                .torrents
                .first()
                .is_some_and(|row| row.status == TorrentStatus::Completed)
                && seed.net.registry.get(&info_hash).is_some();
            if !seeding {
                thread::sleep(Duration::from_millis(20));
            }
        }
        assert!(
            seeding,
            "сид не перешёл в Completed; логи:\n{}",
            seed.logs.iter().cloned().collect::<Vec<_>>().join("\n")
        );
        assert!(seed
            .logs
            .iter()
            .any(|line| line.contains("сидирование включено")));

        // Second client: encryption=require, so it reaches our listener via MSE.
        let leech_root = base.join("leech-out");
        let kill = Arc::new(Killswitch::new());
        let stop = Arc::new(AtomicBool::new(false));
        let leech_settings = Settings {
            encryption: EncryptionMode::Require,
            enable_dht: false,
            enable_pex: true,
            listen_port: 0,
            ..Settings::default()
        };
        let net = NetRuntime::new(&leech_settings, Arc::clone(&kill), Arc::clone(&stop));
        let (tx, rx) = mpsc::channel();
        let handle = worker::spawn_torrent_worker(
            31,
            meta,
            leech_root.clone(),
            Arc::clone(&net),
            Arc::clone(&stop),
            tx,
        )
        .unwrap();
        let mut leech_logs = Vec::new();
        let mut completed = false;
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(AppEvent::Log(line)) => leech_logs.push(line),
                Ok(AppEvent::Stats(stats))
                    if stats.status == TorrentStatus::Completed
                        && stats.downloaded == content.len() as u64 =>
                {
                    completed = true;
                    break;
                }
                _ => {}
            }
        }
        kill.activate();
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();
        assert!(
            completed,
            "второй клиент не скачал данные с сида; логи:\n{}",
            leech_logs.join("\n")
        );
        assert_eq!(fs::read(leech_root.join("payload.bin")).unwrap(), content);
        let uploaded = seed
            .net
            .registry
            .get(&info_hash)
            .map(|shared| shared.uploaded())
            .unwrap_or(0);
        assert_eq!(uploaded, content.len() as u64);
        assert!(announces.load(Ordering::SeqCst) >= 2);

        // App drop stops the seeding worker, listener and closes sockets.
        drop(seed);
        tracker_stop.store(true, Ordering::SeqCst);
        tracker.join().unwrap();
    }

    // Restart: the .torrent copy in the XDG data dir is restored automatically.
    let saved_meta =
        TorrentMeta::from_bytes(&fs::read(base.join("seed.torrent")).unwrap()).unwrap();
    let mut restored = App::persistent(paths.clone(), seed_settings.clone());
    assert_eq!(restored.torrents.len(), 1);
    assert_eq!(restored.torrents[0].info_hash, saved_meta.info_hash_hex());
    assert_eq!(restored.torrents[0].name, "payload.bin");
    assert!(restored
        .logs
        .iter()
        .any(|line| line.contains("Восстановлено торрентов")));
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && restored.torrents[0].status != TorrentStatus::Completed {
        restored.drain_events();
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(restored.torrents[0].status, TorrentStatus::Completed);
    assert!(restored
        .logs
        .iter()
        .any(|line| line.contains("уже на диске")));
    assert_eq!(restored.torrents[0].info_hash, saved_meta.info_hash_hex());
    drop(restored);
    // Removing the torrent from the list also removes the saved .torrent copy.
    let mut cleanup = App::persistent(paths.clone(), seed_settings);
    assert_eq!(cleanup.torrents.len(), 1);
    let id = cleanup.torrents[0].id;
    assert!(cleanup.remove_torrent(id));
    assert!(cleanup.torrents.is_empty());
    assert!(horsetorrent::state::list_saved_torrents(&paths).is_empty());
    drop(cleanup);
    fs::remove_dir_all(&base).unwrap();
}

// ---------------------------------------------------------------------------
// Custom TOML theme + persistent settings through the real App
// ---------------------------------------------------------------------------

#[test]
fn persistent_app_loads_custom_theme_and_saves_settings() {
    let base = temp_dir("theme");
    let paths = AppPaths::at(&base);
    fs::create_dir_all(&paths.themes_dir).unwrap();
    fs::write(
        paths.themes_dir.join("moss.toml"),
        "bg = \"#102030\"\ntext = \"#f0f0f0\"\n[colors]\nok = \"#00ff00\"\naccent = \"#123456\"\n",
    )
    .unwrap();

    let settings = Settings {
        theme: "moss".into(),
        enable_dht: false,
        enable_pex: false,
        enable_udp_trackers: false,
        listen_port: 0,
        download_dir: base.join("out"),
        encryption: EncryptionMode::Require,
        download_limit_kib: 256,
        ..Settings::default()
    };

    let mut app = App::persistent(paths.clone(), settings.clone());
    assert_eq!(app.theme().name, "moss");
    assert_eq!(app.theme().bg, Color::Rgb(0x10, 0x20, 0x30));
    assert_eq!(app.theme().text, Color::Rgb(0xf0, 0xf0, 0xf0));
    assert_eq!(app.theme().ok, Color::Rgb(0, 255, 0));
    assert_eq!(app.theme().accent, Color::Rgb(0x12, 0x34, 0x56));
    // Two built-ins plus the custom theme.
    assert_eq!(app.themes.len(), 3);
    assert_eq!(
        app.theme().selection_bg,
        theme::Theme::caucasus_dark().selection_bg
    );
    assert!(!paths.config_file.exists());

    // Live settings screen: edit the listening port and apply it to the listener.
    let probe = TcpListener::bind("0.0.0.0:0").unwrap();
    let new_port = probe.local_addr().unwrap().port();
    drop(probe);
    assert!(new_port != 0);
    app.on_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    app.on_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)); // -> listen port
    app.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    app.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for ch in new_port.to_string().chars() {
        app.on_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    app.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.settings.listen_port, new_port);
    assert_eq!(app.listener.as_ref().unwrap().port(), new_port);
    assert_eq!(app.net.listen_port(), new_port);
    assert!(app
        .logs
        .iter()
        .any(|line| line.contains("Слушающий порт изменён")));
    let saved_after_port = Settings::load(&paths.config_file).unwrap();
    assert_eq!(saved_after_port.listen_port, new_port);
    assert_eq!(saved_after_port.theme, "moss");
    app.on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(app.mode, horsetorrent::app::InputMode::Normal));

    // Cycling the theme saves the whole settings file (config.toml).
    app.cycle_theme(1);
    assert_eq!(app.theme().name, theme::DARK_THEME);
    assert_eq!(app.settings.theme, theme::DARK_THEME);
    let saved = Settings::load(&paths.config_file).unwrap();
    assert_eq!(saved.theme, theme::DARK_THEME);
    assert_eq!(saved.listen_port, new_port);
    assert_eq!(saved.encryption, EncryptionMode::Require);
    assert_eq!(saved.download_limit_kib, 256);
    assert_eq!(saved.download_dir, base.join("out"));
    assert!(!saved.enable_pex);
    assert!(!saved.enable_dht);
    assert!(!saved.enable_udp_trackers);
    drop(app);

    // A fresh App loads the persisted settings and restores custom themes.
    let reloaded = App::persistent(paths.clone(), Settings::load(&paths.config_file).unwrap());
    assert_eq!(reloaded.theme().name, theme::DARK_THEME);
    assert_eq!(reloaded.themes.len(), 3);
    assert_eq!(reloaded.settings.listen_port, new_port);
    // The old listener was released when the first App was dropped.
    assert_eq!(reloaded.listener.as_ref().unwrap().port(), new_port);
    drop(reloaded);
    fs::remove_dir_all(&base).unwrap();
}
