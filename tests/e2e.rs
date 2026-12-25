//! End-to-end test: synthetic .torrent -> local HTTP tracker -> local peer ->
//! real worker thread -> verified payload on disk (single-file, 3 pieces).

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use horsetorrent::killswitch::Killswitch;
use horsetorrent::model::{AppEvent, TorrentStatus};
use horsetorrent::sha1::sha1;
use horsetorrent::torrent::TorrentMeta;
use horsetorrent::worker;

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

fn send_msg(stream: &mut TcpStream, id: u8, payload: &[u8]) {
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

    let piece_count = content.len().div_ceil(PIECE_LEN);
    let mut bitfield = vec![0u8; piece_count.div_ceil(8)];
    for i in 0..piece_count {
        bitfield[i / 8] |= 0x80 >> (i % 8);
    }
    send_msg(&mut socket, 5, &bitfield);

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
                send_msg(&mut socket, 1, &[]); // unchoke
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
                send_msg(&mut socket, 7, &out);
                uploaded += len;
            }
            _ => {}
        }
    }
    uploaded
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

use std::sync::atomic::{AtomicUsize, Ordering};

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
