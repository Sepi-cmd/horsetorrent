//! BitTorrent peer wire protocol (BEP 3 / BEP 10) over MSE-aware streams.
//!
//! The outgoing session downloads pieces for the shared torrent state while
//! also uploading blocks requested by the remote peer and exchanging PEX
//! peers. Wire helpers are reused by the incoming server.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::killswitch::{is_killed_error, ConnectionGuard, Killswitch};
use crate::mse::{self, PeerStream};
use crate::pex;
use crate::settings::EncryptionMode;
use crate::shared::TorrentShared;

pub const BLOCK_SIZE: usize = 16 * 1024;
const PIPELINE: usize = 8;
const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

pub const MSG_CHOKE: u8 = 0;
pub const MSG_UNCHOKE: u8 = 1;
pub const MSG_INTERESTED: u8 = 2;
pub const MSG_NOT_INTERESTED: u8 = 3;
pub const MSG_HAVE: u8 = 4;
pub const MSG_BITFIELD: u8 = 5;
pub const MSG_REQUEST: u8 = 6;
pub const MSG_PIECE: u8 = 7;
pub const MSG_CANCEL: u8 = 8;
pub const MSG_PORT: u8 = 9;
pub const MSG_EXTENDED: u8 = pex::MSG_EXTENDED;

pub const POLL_TIMEOUT: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(4);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy)]
pub enum PeerUpdate {
    Connected,
    Piece { delta: u64, verified_pieces: usize },
}

pub struct PeerContext<'a> {
    pub shared: &'a Arc<TorrentShared>,
}

struct ActivePiece {
    index: usize,
    size: usize,
    buf: Vec<u8>,
    block_lens: Vec<usize>,
    next_request: usize,
    outstanding: usize,
    requested: Vec<bool>,
    received_flags: Vec<bool>,
    received_blocks: usize,
}

impl ActivePiece {
    fn new(index: usize, size: usize) -> Self {
        let block_count = size.div_ceil(BLOCK_SIZE);
        let block_lens: Vec<usize> = (0..block_count)
            .map(|i| (size - i * BLOCK_SIZE).min(BLOCK_SIZE))
            .collect();
        Self {
            index,
            size,
            buf: vec![0u8; size],
            block_lens,
            next_request: 0,
            outstanding: 0,
            requested: vec![false; block_count],
            received_flags: vec![false; block_count],
            received_blocks: 0,
        }
    }

    fn is_complete(&self) -> bool {
        self.received_blocks == self.block_lens.len()
    }

    /// Requests more blocks while the pipeline has free slots.
    fn pump(
        &mut self,
        stream: &mut PeerStream,
        kill: &Arc<Killswitch>,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<(), String> {
        while self.outstanding < PIPELINE && self.next_request < self.block_lens.len() {
            let bi = self.next_request;
            let begin = bi * BLOCK_SIZE;
            let len = self.block_lens[bi];
            let mut payload = [0u8; 12];
            payload[0..4].copy_from_slice(&(self.index as u32).to_be_bytes());
            payload[4..8].copy_from_slice(&(begin as u32).to_be_bytes());
            payload[8..12].copy_from_slice(&(len as u32).to_be_bytes());
            send_message(stream, MSG_REQUEST, &payload, kill, stop)?;
            self.requested[bi] = true;
            self.outstanding += 1;
            self.next_request += 1;
        }
        Ok(())
    }

    /// Consumes a `piece` message payload (index, begin, block). Returns an
    /// error only for a malformed block that belongs to this active piece.
    fn offer(&mut self, payload: &[u8]) -> Result<bool, String> {
        if payload.len() < 8 {
            return Err("некорректное сообщение piece".into());
        }
        let index = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let begin = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
        let block = &payload[8..];
        if index != self.index || !begin.is_multiple_of(BLOCK_SIZE) {
            return Ok(false);
        }
        let bi = begin / BLOCK_SIZE;
        if bi >= self.block_lens.len() || !self.requested[bi] || self.received_flags[bi] {
            return Ok(false);
        }
        if block.len() != self.block_lens[bi] {
            return Err(format!(
                "некорректная длина блока piece {index}: {} вместо {}",
                block.len(),
                self.block_lens[bi]
            ));
        }
        self.buf[begin..begin + block.len()].copy_from_slice(block);
        self.requested[bi] = false;
        self.received_flags[bi] = true;
        self.received_blocks += 1;
        self.outstanding = self.outstanding.saturating_sub(1);
        Ok(true)
    }
}

struct PeerState {
    choked: bool,
    got_bitfield: bool,
    peer_have: Vec<bool>,
    active: Option<ActivePiece>,
    remote_ext: pex::ExtHandshake,
    pex_sent_epoch: u64,
}

/// Connects to one peer and downloads as many needed pieces from it as it is
/// willing to serve. Returns a short human-readable reason on normal exit.
pub fn download_from_peer(
    addr: SocketAddr,
    ctx: &mut PeerContext<'_>,
    peer_id: &[u8; 20],
    update: &mut dyn FnMut(PeerUpdate),
) -> Result<&'static str, String> {
    let shared = ctx.shared;
    let net = &shared.net;
    let kill = &net.kill;
    let stop = &net.stop;
    check_io(kill, stop)?;

    let info_hash = shared.meta.info_hash;
    let bt_handshake = mse::build_bt_handshake(&info_hash, peer_id, true, net.dht_enabled());
    let (mut stream, remote_hs, _guard) = connect_and_handshake(addr, &bt_handshake, shared)?;
    let remote_peer_id = mse::validate_bt_handshake(&remote_hs, &info_hash)?;
    if &remote_peer_id == peer_id {
        return Ok("соединение с самим собой пропущено");
    }
    let _ = stream.set_read_timeout(Some(POLL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT));

    let _conn_guard = shared.connect_guard();
    update(PeerUpdate::Connected);

    // We support the extension protocol (PEX / port) unconditionally.
    let remote_supports_ext = remote_hs[25] & 0x10 != 0;
    if remote_supports_ext {
        let payload = pex::encode_extended_handshake(net.listen_port(), net.pex_enabled());
        send_extended(&mut stream, pex::EXT_HANDSHAKE_ID, &payload, kill, stop)?;
    }
    let have_now = shared.have_snapshot();
    send_bitfield(&mut stream, &have_now, kill, stop)?;
    send_message(&mut stream, MSG_INTERESTED, &[], kill, stop)?;

    let mut state = PeerState {
        choked: true,
        got_bitfield: false,
        peer_have: vec![false; shared.piece_count()],
        active: None,
        remote_ext: pex::ExtHandshake::default(),
        pex_sent_epoch: 0,
    };
    let mut we_choke = true;

    loop {
        check_io(kill, stop)?;

        if !state.choked && state.active.is_none() {
            let have = shared.have_snapshot();
            if shared.is_complete() {
                return Ok("все куски получены");
            }
            if let Some(index) = choose_piece(&state.peer_have, &have) {
                state.active = Some(ActivePiece::new(index, shared.meta.piece_size(index)));
            } else if state.got_bitfield {
                return Ok("у пира нет нужных кусков");
            }
        }
        if !state.choked {
            if let Some(active) = state.active.as_mut() {
                active.pump(&mut stream, kill, stop)?;
            }
        }

        maybe_send_pex(
            &mut stream,
            shared,
            addr,
            state.remote_ext.listen_port,
            &state.remote_ext,
            &mut state.pex_sent_epoch,
        )?;

        match recv_event(&mut stream, kill, stop, IDLE_TIMEOUT)? {
            RecvEvent::Idle | RecvEvent::KeepAlive => continue,
            RecvEvent::Message(raw) => {
                let id = raw[0];
                let payload = &raw[1..];
                let mut completed: Option<ActivePiece> = None;

                match id {
                    MSG_CHOKE => {
                        state.choked = true;
                        state.active = None;
                    }
                    MSG_UNCHOKE => {
                        state.choked = false;
                    }
                    MSG_INTERESTED => {
                        if we_choke {
                            we_choke = false;
                            send_message(&mut stream, MSG_UNCHOKE, &[], kill, stop)?;
                        }
                    }
                    MSG_NOT_INTERESTED | MSG_CANCEL => {}
                    MSG_HAVE => {
                        if payload.len() != 4 {
                            return Err("некорректное сообщение have".into());
                        }
                        let index =
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                                as usize;
                        if index >= state.peer_have.len() {
                            return Err(format!("have с недопустимым индексом {index}"));
                        }
                        state.peer_have[index] = true;
                    }
                    MSG_BITFIELD => {
                        let needed_bytes = state.peer_have.len().div_ceil(8);
                        if payload.len() < needed_bytes {
                            return Err(format!(
                                "слишком короткий bitfield: {} байт вместо минимум {needed_bytes}",
                                payload.len()
                            ));
                        }
                        for (i, slot) in state.peer_have.iter_mut().enumerate() {
                            let byte = payload[i / 8];
                            *slot = (byte >> (7 - (i % 8))) & 1 == 1;
                        }
                        state.got_bitfield = true;
                    }
                    MSG_REQUEST => {
                        if !we_choke {
                            serve_request(&mut stream, shared, payload, kill, stop)?;
                        }
                    }
                    MSG_PIECE => {
                        if let Some(active) = state.active.as_mut() {
                            let accepted = active.offer(payload)?;
                            if accepted {
                                let block_len = payload.len().saturating_sub(8) as u64;
                                shared.net.download_pacer.wait(
                                    block_len,
                                    shared.net.limits.download_bps(),
                                    kill,
                                    stop,
                                )?;
                            }
                            if active.is_complete() {
                                completed = state.active.take();
                            }
                        }
                    }
                    MSG_EXTENDED => {
                        handle_extended(payload, addr, shared, &mut state.remote_ext)?;
                    }
                    MSG_PORT => {}
                    _ => {
                        // Unknown or irrelevant messages are safely ignored.
                    }
                }

                if let Some(piece) = completed {
                    let newly = match shared.store_piece(piece.index, &piece.buf) {
                        Ok(newly) => newly,
                        Err(e) => {
                            if e.contains("SHA-1") || e.contains("ошибка записи") {
                                return Err(e);
                            }
                            return Err(e);
                        }
                    };
                    if newly {
                        let verified_pieces = shared.have_count();
                        update(PeerUpdate::Piece {
                            delta: piece.size as u64,
                            verified_pieces,
                        });
                        if !kill.is_active() && !stop.load(Ordering::Relaxed) {
                            // Best-effort Have broadcast; failure must not lose the verified piece.
                            let _ = send_message(
                                &mut stream,
                                MSG_HAVE,
                                &(piece.index as u32).to_be_bytes(),
                                kill,
                                stop,
                            );
                        }
                    }
                    if shared.is_complete() {
                        return Ok("все куски получены");
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Handshake and stream establishment (plaintext + MSE)
// ---------------------------------------------------------------------------

fn establish_tcp(
    addr: SocketAddr,
    kill: &Arc<Killswitch>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<(TcpStream, ConnectionGuard), String> {
    check_io(kill, stop)?;
    match kill.connect(addr, CONNECT_TIMEOUT) {
        Ok(pair) => Ok(pair),
        Err(e) => Err(connect_error(kill, e)),
    }
}

fn plain_handshake(
    tcp: TcpStream,
    guard: ConnectionGuard,
    ours: &[u8; 68],
    shared: &Arc<TorrentShared>,
) -> Result<(PeerStream, [u8; 68], ConnectionGuard), String> {
    let net = &shared.net;
    let mut stream = PeerStream::plain(tcp);
    let _ = stream.set_read_timeout(Some(POLL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT));
    mse::write_bt_handshake(&mut stream, ours, &net.kill, &net.stop, HANDSHAKE_TIMEOUT)?;
    let remote = mse::read_bt_handshake(&mut stream, &net.kill, &net.stop, HANDSHAKE_TIMEOUT)?;
    mse::validate_bt_handshake(&remote, &shared.meta.info_hash)?;
    Ok((stream, remote, guard))
}

fn mse_handshake(
    tcp: TcpStream,
    guard: ConnectionGuard,
    ours: &[u8; 68],
    shared: &Arc<TorrentShared>,
    mode: EncryptionMode,
) -> Result<(PeerStream, [u8; 68], ConnectionGuard), String> {
    let net = &shared.net;
    let stream = PeerStream::plain(tcp);
    let mut stream = mse::connect_mse(
        stream,
        &shared.meta.info_hash,
        ours,
        mode,
        &net.kill,
        &net.stop,
    )?
    .stream;
    let _ = stream.set_read_timeout(Some(POLL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT));
    let remote = mse::read_bt_handshake(&mut stream, &net.kill, &net.stop, HANDSHAKE_TIMEOUT)?;
    mse::validate_bt_handshake(&remote, &shared.meta.info_hash)?;
    Ok((stream, remote, guard))
}

fn connect_and_handshake(
    addr: SocketAddr,
    ours: &[u8; 68],
    shared: &Arc<TorrentShared>,
) -> Result<(PeerStream, [u8; 68], ConnectionGuard), String> {
    let net = &shared.net;
    let kill = &net.kill;
    let stop = &net.stop;
    let mode = net.encryption_mode();

    if mode == EncryptionMode::Disable {
        let (tcp, guard) = establish_tcp(addr, kill, stop)?;
        return plain_handshake(tcp, guard, ours, shared);
    }

    // Prefer/Require: try MSE first. In Prefer mode fall back to plaintext
    // when the peer turns out to be a plaintext-only client.
    let first = establish_tcp(addr, kill, stop)
        .and_then(|(tcp, guard)| mse_handshake(tcp, guard, ours, shared, mode));
    match first {
        Ok(result) => Ok(result),
        Err(err) => {
            check_io(kill, stop)?;
            if mode == EncryptionMode::Require {
                return Err(err);
            }
            let (tcp, guard) = establish_tcp(addr, kill, stop)?;
            plain_handshake(tcp, guard, ours, shared)
                .map_err(|e| format!("MSE не удался ({err}); plaintext fallback: {e}"))
        }
    }
}

// ---------------------------------------------------------------------------
// Wire helpers shared with server.rs
// ---------------------------------------------------------------------------

/// Outcome of one receive attempt.
pub enum RecvEvent {
    Message(Vec<u8>),
    KeepAlive,
    /// Nothing arrived during the socket poll interval; caller may tick.
    Idle,
}

pub fn check_io(
    kill: &Arc<Killswitch>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    if stop.load(Ordering::Relaxed) {
        return Err("остановка приложения".into());
    }
    if kill.is_active() {
        return Err("killswitch активен".into());
    }
    Ok(())
}

fn connect_error(kill: &Arc<Killswitch>, error: std::io::Error) -> String {
    if kill.is_active() || is_killed_error(&error) {
        "killswitch активен".into()
    } else {
        format!("TCP подключение: {error}")
    }
}

fn is_retryable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

/// Reads one length-prefixed message or reports `Idle` after the socket poll
/// timeout. Returns an error if the peer stays silent past `idle`.
pub fn recv_event(
    stream: &mut PeerStream,
    kill: &Arc<Killswitch>,
    stop: &std::sync::atomic::AtomicBool,
    idle: Duration,
) -> Result<RecvEvent, String> {
    let deadline = Instant::now() + idle;
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        check_io(kill, stop)?;
        if Instant::now() >= deadline {
            return Err("таймаут пира".into());
        }
        match stream.read(&mut len_buf[got..]) {
            Ok(0) => return Err("пир закрыл соединение".into()),
            Ok(n) => got += n,
            Err(e) if is_retryable(&e) => {
                if got == 0 {
                    return Ok(RecvEvent::Idle);
                }
            }
            Err(e) => return Err(format!("чтение из сокета: {e}")),
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(RecvEvent::KeepAlive);
    }
    if len > MAX_MESSAGE_SIZE {
        return Err(format!("слишком большое сообщение пира: {len} байт"));
    }
    let mut payload = vec![0u8; len];
    let mut got = 0usize;
    while got < len {
        check_io(kill, stop)?;
        if Instant::now() >= deadline {
            return Err("таймаут пира".into());
        }
        match stream.read(&mut payload[got..]) {
            Ok(0) => return Err("пир закрыл соединение".into()),
            Ok(n) => got += n,
            Err(e) if is_retryable(&e) => continue,
            Err(e) => return Err(format!("чтение из сокета: {e}")),
        }
    }
    Ok(RecvEvent::Message(payload))
}

pub fn send_message(
    stream: &mut PeerStream,
    id: u8,
    payload: &[u8],
    kill: &Arc<Killswitch>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    let len = 1 + payload.len();
    let mut msg = Vec::with_capacity(4 + len);
    msg.extend_from_slice(&(len as u32).to_be_bytes());
    msg.push(id);
    msg.extend_from_slice(payload);
    write_all_until(stream, &msg, kill, stop, Instant::now() + WRITE_TIMEOUT)
}

pub fn send_extended(
    stream: &mut PeerStream,
    ext_id: u8,
    payload: &[u8],
    kill: &Arc<Killswitch>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    let mut full = Vec::with_capacity(1 + payload.len());
    full.push(ext_id);
    full.extend_from_slice(payload);
    send_message(stream, MSG_EXTENDED, &full, kill, stop)
}

fn write_all_until(
    stream: &mut PeerStream,
    mut data: &[u8],
    kill: &Arc<Killswitch>,
    stop: &std::sync::atomic::AtomicBool,
    deadline: Instant,
) -> Result<(), String> {
    while !data.is_empty() {
        check_io(kill, stop)?;
        if Instant::now() >= deadline {
            return Err("таймаут записи пиру".into());
        }
        match stream.write(data) {
            Ok(0) => return Err("пир закрыл соединение при записи".into()),
            Ok(n) => data = &data[n..],
            Err(e) if is_retryable(&e) => continue,
            Err(e) => return Err(format!("запись в сокет: {e}")),
        }
    }
    Ok(())
}

pub fn bitfield_bytes(have: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; have.len().div_ceil(8)];
    for (i, &present) in have.iter().enumerate() {
        if present {
            out[i / 8] |= 0x80 >> (i % 8);
        }
    }
    out
}

/// Sends a bitfield if we have at least one piece.
pub fn send_bitfield(
    stream: &mut PeerStream,
    have: &[bool],
    kill: &Arc<Killswitch>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    if !have.iter().any(|&v| v) {
        return Ok(());
    }
    send_message(stream, MSG_BITFIELD, &bitfield_bytes(have), kill, stop)
}

/// Serves one `request` payload (12 bytes: index, begin, length) from shared
/// storage, applying the global upload limit and counting uploaded bytes.
pub fn serve_request(
    stream: &mut PeerStream,
    shared: &Arc<TorrentShared>,
    payload: &[u8],
    kill: &Arc<Killswitch>,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<bool, String> {
    if payload.len() < 12 {
        return Err("некорректное сообщение request".into());
    }
    let index = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let begin = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let len = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]) as usize;
    if len == 0 || len > BLOCK_SIZE {
        return Err(format!("некорректная длина блока в request: {len}"));
    }
    if index >= shared.piece_count() || begin.saturating_add(len) > shared.meta.piece_size(index) {
        return Err(format!(
            "request вне границ торрента: index={index} begin={begin} len={len}"
        ));
    }
    if !shared.has_piece(index) {
        return Ok(false);
    }
    let block = match shared.read_block(index, begin, len) {
        Ok(block) => block,
        Err(_) if !shared.has_piece(index) => return Ok(false),
        Err(e) => return Err(e),
    };
    let net = &shared.net;
    net.upload_pacer
        .wait(len as u64, net.limits.upload_bps(), kill, stop)?;
    let mut out = Vec::with_capacity(8 + block.len());
    out.extend_from_slice(&(index as u32).to_be_bytes());
    out.extend_from_slice(&(begin as u32).to_be_bytes());
    out.extend_from_slice(&block);
    send_message(stream, MSG_PIECE, &out, kill, stop)?;
    shared.add_uploaded(block.len() as u64);
    Ok(true)
}

/// Handles an incoming extended (BEP 10) payload: handshake, PEX, ignoring
/// unknown extension messages.
pub fn handle_extended(
    payload: &[u8],
    remote_addr: SocketAddr,
    shared: &Arc<TorrentShared>,
    remote_ext: &mut pex::ExtHandshake,
) -> Result<(), String> {
    if payload.is_empty() {
        return Err("пустое extended-сообщение".into());
    }
    let ext_id = payload[0];
    let rest = &payload[1..];
    if ext_id == pex::EXT_HANDSHAKE_ID {
        let parsed = pex::parse_extended_handshake(rest)?;
        if let Some(port) = parsed.listen_port {
            let listen = SocketAddr::new(remote_addr.ip(), port);
            if port != 0 && listen != SocketAddr::new(remote_addr.ip(), 0) {
                shared.add_peer(listen);
            }
        }
        *remote_ext = parsed;
        return Ok(());
    }
    // We advertise `ut_pex = 1`, so peers send PEX updates with that id.
    if ext_id == pex::UT_PEX_ID {
        let update = pex::parse_pex(rest)?;
        shared.add_peers(update.added);
    }
    Ok(())
}

/// Sends a PEX update when our known peer set changed and the remote peer
/// advertised `ut_pex`.
pub fn maybe_send_pex(
    stream: &mut PeerStream,
    shared: &Arc<TorrentShared>,
    remote_addr: SocketAddr,
    remote_listen_port: Option<u16>,
    remote_ext: &pex::ExtHandshake,
    sent_epoch: &mut u64,
) -> Result<(), String> {
    let net = &shared.net;
    if !net.pex_enabled() {
        return Ok(());
    }
    let Some(remote_pex_id) = remote_ext.ut_pex else {
        return Ok(());
    };
    let epoch = shared.peer_epoch();
    if epoch <= *sent_epoch {
        return Ok(());
    }
    let remote_listen = remote_listen_port
        .filter(|p| *p != 0)
        .map(|p| SocketAddr::new(remote_addr.ip(), p));
    let peers = shared.peers_snapshot();
    let mut list = Vec::new();
    for addr in peers {
        if addr == remote_addr || Some(addr) == remote_listen || addr.port() == 0 {
            continue;
        }
        if addr.is_ipv4() {
            list.push(addr);
            if list.len() >= 50 {
                break;
            }
        }
    }
    if !list.is_empty() {
        let payload = pex::encode_pex(&list, &[]);
        send_extended(stream, remote_pex_id, &payload, &net.kill, &net.stop)?;
    }
    *sent_epoch = epoch;
    Ok(())
}

fn choose_piece(peer_have: &[bool], have: &[bool]) -> Option<usize> {
    peer_have
        .iter()
        .zip(have.iter())
        .position(|(&peer, &mine)| peer && !mine)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_piece_pipelines_and_assembles_out_of_order_blocks() {
        let mut piece = ActivePiece::new(3, BLOCK_SIZE + 100);
        assert_eq!(piece.block_lens, vec![BLOCK_SIZE, 100]);

        // Build payloads for second and first block in reverse order.
        let make = |begin: usize, data: &[u8]| {
            let mut p = Vec::new();
            p.extend_from_slice(&3u32.to_be_bytes());
            p.extend_from_slice(&(begin as u32).to_be_bytes());
            p.extend_from_slice(data);
            p
        };
        let first = vec![0xAAu8; BLOCK_SIZE];
        let second = vec![0xBBu8; 100];
        piece.requested = vec![true, true];
        piece.next_request = 2;
        piece.outstanding = 2;
        piece.offer(&make(BLOCK_SIZE, &second)).unwrap();
        assert_eq!(piece.received_blocks, 1);
        assert!(!piece.is_complete());
        piece.offer(&make(0, &first)).unwrap();
        assert!(piece.is_complete());
        assert_eq!(&piece.buf[..BLOCK_SIZE], &first[..]);
        assert_eq!(&piece.buf[BLOCK_SIZE..], &second[..]);

        // Duplicate/unrequested blocks are ignored; wrong length is rejected.
        piece.offer(&make(0, &first)).unwrap();
        let mut bad = make(BLOCK_SIZE, &[0u8; 99]);
        bad[0..4].copy_from_slice(&3u32.to_be_bytes());
        let mut fresh = ActivePiece::new(3, BLOCK_SIZE + 100);
        fresh.requested[1] = true;
        fresh.outstanding = 1;
        fresh.next_request = 2;
        assert!(fresh.offer(&bad).is_err());
    }

    #[test]
    fn choose_piece_skips_have_and_missing_on_peer() {
        let peer = [true, true, false, true];
        let have = [true, false, false, true];
        assert_eq!(choose_piece(&peer, &have), Some(1));
        let have_all = [true, true, false, true];
        assert_eq!(choose_piece(&peer, &have_all), None);
    }

    #[test]
    fn bitfield_packs_pieces_msb_first() {
        assert_eq!(
            bitfield_bytes(&[true, false, true, true]),
            vec![0b1011_0000]
        );
        assert_eq!(bitfield_bytes(&[true; 9]), vec![0xFF, 0b1000_0000]);
        assert_eq!(bitfield_bytes(&[]), Vec::<u8>::new());
    }
}
