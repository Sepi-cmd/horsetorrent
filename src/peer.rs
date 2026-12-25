//! BitTorrent peer wire protocol (BEP 3) over `std::net::TcpStream`.
//!
//! The session is intentionally a leecher-only implementation: handshake,
//! bitfield/have tracking, interested/choke handling, a pipelined request
//! window, incoming piece blocks, SHA-1 verification and safe disk writes.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::killswitch::{is_killed_error, Killswitch};
use crate::sha1::sha1;
use crate::storage::Storage;
use crate::torrent::TorrentMeta;

pub const BLOCK_SIZE: usize = 16 * 1024;
const PIPELINE: usize = 8;
const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
const PSTR: &[u8; 19] = b"BitTorrent protocol";

const POLL_TIMEOUT: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(4);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

const MSG_CHOKE: u8 = 0;
const MSG_UNCHOKE: u8 = 1;
const MSG_INTERESTED: u8 = 2;
const MSG_HAVE: u8 = 4;
const MSG_BITFIELD: u8 = 5;
const MSG_REQUEST: u8 = 6;
const MSG_PIECE: u8 = 7;

#[derive(Debug, Clone, Copy)]
pub enum PeerUpdate {
    Connected,
    Piece { delta: u64, verified_pieces: usize },
}

pub struct PeerContext<'a> {
    pub meta: &'a TorrentMeta,
    pub storage: &'a mut Storage,
    pub have: &'a mut [bool],
    pub kill: &'a Arc<Killswitch>,
    pub stop: &'a AtomicBool,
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
        stream: &mut TcpStream,
        kill: &Arc<Killswitch>,
        stop: &AtomicBool,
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
    fn offer(&mut self, payload: &[u8]) -> Result<(), String> {
        if payload.len() < 8 {
            return Err("некорректное сообщение piece".into());
        }
        let index = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let begin = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
        let block = &payload[8..];
        if index != self.index || !begin.is_multiple_of(BLOCK_SIZE) {
            return Ok(());
        }
        let bi = begin / BLOCK_SIZE;
        if bi >= self.block_lens.len() || !self.requested[bi] || self.received_flags[bi] {
            return Ok(());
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
        Ok(())
    }
}

struct PeerState {
    choked: bool,
    got_bitfield: bool,
    peer_have: Vec<bool>,
    active: Option<ActivePiece>,
}

/// Connects to one peer and downloads as many needed pieces from it as it is
/// willing to serve. Returns a short human-readable reason on normal exit.
pub fn download_from_peer(
    addr: SocketAddr,
    ctx: &mut PeerContext<'_>,
    peer_id: &[u8; 20],
    update: &mut dyn FnMut(PeerUpdate),
) -> Result<&'static str, String> {
    check_io(ctx.kill, ctx.stop)?;

    let (mut stream, _guard) = ctx
        .kill
        .connect(addr, CONNECT_TIMEOUT)
        .map_err(|e| connect_error(ctx.kill, e))?;
    stream
        .set_read_timeout(Some(POLL_TIMEOUT))
        .map_err(|e| format!("настройка сокета: {e}"))?;
    stream
        .set_write_timeout(Some(SOCKET_WRITE_TIMEOUT))
        .map_err(|e| format!("настройка сокета: {e}"))?;

    // Handshake: pstrlen, pstr, 8 reserved bytes, info_hash, peer_id.
    let mut handshake = [0u8; 68];
    handshake[0] = 19;
    handshake[1..20].copy_from_slice(PSTR);
    handshake[28..48].copy_from_slice(&ctx.meta.info_hash);
    handshake[48..68].copy_from_slice(peer_id);
    write_all_until(
        &mut stream,
        &handshake,
        ctx.kill,
        ctx.stop,
        Instant::now() + WRITE_TIMEOUT,
    )?;

    let mut remote = [0u8; 68];
    read_exact_until(
        &mut stream,
        &mut remote,
        ctx.kill,
        ctx.stop,
        Instant::now() + HANDSHAKE_TIMEOUT,
    )?;
    if remote[0] != 19 || &remote[1..20] != PSTR {
        return Err("некорректный handshake пира".into());
    }
    if remote[28..48] != ctx.meta.info_hash {
        return Err("info_hash в handshake пира не совпадает".into());
    }

    update(PeerUpdate::Connected);
    send_message(&mut stream, MSG_INTERESTED, &[], ctx.kill, ctx.stop)?;

    let mut state = PeerState {
        choked: true,
        got_bitfield: false,
        peer_have: vec![false; ctx.meta.piece_count()],
        active: None,
    };

    loop {
        check_io(ctx.kill, ctx.stop)?;

        if !state.choked && state.active.is_none() {
            if let Some(index) = choose_piece(&state.peer_have, ctx.have) {
                state.active = Some(ActivePiece::new(index, ctx.meta.piece_size(index)));
            } else if state.got_bitfield {
                return Ok("у пира нет нужных кусков");
            }
        }
        if !state.choked {
            if let Some(active) = state.active.as_mut() {
                active.pump(&mut stream, ctx.kill, ctx.stop)?;
            }
        }

        let Some(raw) = recv_message(&mut stream, ctx.kill, ctx.stop, IDLE_TIMEOUT)? else {
            continue; // keep-alive
        };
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
            MSG_HAVE => {
                if payload.len() != 4 {
                    return Err("некорректное сообщение have".into());
                }
                let index =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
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
            MSG_PIECE => {
                if let Some(active) = state.active.as_mut() {
                    active.offer(payload)?;
                    if active.is_complete() {
                        completed = state.active.take();
                    }
                }
            }
            MSG_REQUEST | 3 | 8 | 9 | 20 => {
                // not interested / cancel / port / extended: not needed by a leecher
            }
            _ => {
                // Unknown extension message: safely ignore.
            }
        }

        if let Some(piece) = completed {
            if sha1(&piece.buf)[..] != ctx.meta.pieces[piece.index][..] {
                return Err(format!(
                    "кусок {} не прошёл проверку SHA-1 (повреждённые данные от пира)",
                    piece.index
                ));
            }
            ctx.storage
                .write_piece(piece.index, &piece.buf, u64::from(ctx.meta.piece_length))
                .map_err(|e| format!("ошибка записи куска {}: {e}", piece.index))?;
            ctx.have[piece.index] = true;
            let verified_pieces = ctx.have.iter().filter(|&&v| v).count();
            update(PeerUpdate::Piece {
                delta: piece.size as u64,
                verified_pieces,
            });
            if verified_pieces == ctx.meta.piece_count() {
                return Ok("все куски получены");
            }
            if !ctx.kill.is_active() && !ctx.stop.load(Ordering::Relaxed) {
                // Best-effort Have broadcast; failure must not lose the verified piece.
                let _ = send_message(
                    &mut stream,
                    MSG_HAVE,
                    &(piece.index as u32).to_be_bytes(),
                    ctx.kill,
                    ctx.stop,
                );
            }
        }
    }
}

fn choose_piece(peer_have: &[bool], have: &[bool]) -> Option<usize> {
    peer_have
        .iter()
        .zip(have.iter())
        .position(|(&peer, &mine)| peer && !mine)
}

fn send_message(
    stream: &mut TcpStream,
    id: u8,
    payload: &[u8],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<(), String> {
    let len = 1 + payload.len();
    let mut msg = Vec::with_capacity(4 + len);
    msg.extend_from_slice(&(len as u32).to_be_bytes());
    msg.push(id);
    msg.extend_from_slice(payload);
    write_all_until(stream, &msg, kill, stop, Instant::now() + WRITE_TIMEOUT)
}

/// Returns `Ok(None)` for a zero-length keep-alive, or the raw payload
/// including the message id byte.
fn recv_message(
    stream: &mut TcpStream,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    idle: Duration,
) -> Result<Option<Vec<u8>>, String> {
    let deadline = Instant::now() + idle;
    let mut len_buf = [0u8; 4];
    read_exact_until(stream, &mut len_buf, kill, stop, deadline)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_MESSAGE_SIZE {
        return Err(format!("слишком большое сообщение пира: {len} байт"));
    }
    let mut payload = vec![0u8; len];
    read_exact_until(stream, &mut payload, kill, stop, deadline)?;
    Ok(Some(payload))
}

fn check_io(kill: &Arc<Killswitch>, stop: &AtomicBool) -> Result<(), String> {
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

fn read_exact_until(
    stream: &mut TcpStream,
    buf: &mut [u8],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<(), String> {
    let mut got = 0usize;
    while got < buf.len() {
        check_io(kill, stop)?;
        if Instant::now() >= deadline {
            return Err("таймаут чтения от пира".into());
        }
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err("пир закрыл соединение".into()),
            Ok(n) => got += n,
            Err(e) if is_retryable(&e) => continue,
            Err(e) => return Err(format!("чтение из сокета: {e}")),
        }
    }
    Ok(())
}

fn write_all_until(
    stream: &mut TcpStream,
    mut data: &[u8],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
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
}
