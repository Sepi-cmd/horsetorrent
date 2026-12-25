//! Tracker clients for HTTP/HTTPS (BEP 3 / BEP 23) and UDP (BEP 15).
//!
//! HTTP is implemented directly on `std::net::TcpStream`; HTTPS wraps the
//! socket in `rustls` (ring crypto provider, `webpki-roots` trust anchors).
//! UDP trackers use the BEP 15 connect/announce protocol over a UDP socket
//! registered with the killswitch.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::bencode::{self, Value};
use crate::killswitch::{is_killed_error, Killswitch};
use crate::torrent::TorrentMeta;
use crate::util::{percent_encode, random_bytes, sanitize_text};

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const UDP_ATTEMPTS: usize = 2;
const UDP_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
const UDP_PROTOCOL_ID: u64 = 0x0000_0417_2710_1980;

#[derive(Debug, Clone)]
pub struct TrackerResponse {
    pub peers: Vec<SocketAddr>,
    pub interval: u64,
    pub complete: u64,
    pub incomplete: u64,
}

#[derive(Debug)]
struct HttpUrl {
    tls: bool,
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

#[derive(Debug)]
struct UdpUrl {
    host: String,
    port: u16,
}

#[derive(Debug)]
struct HttpHead {
    content_length: Option<usize>,
    chunked: bool,
}

/// Performs one tracker `announce` to an `http://`, `https://` or `udp://`
/// URL. `event` is `Some("started")`, `Some("completed")`, `Some("stopped")`
/// or `None` for regular re-announces.
#[allow(clippy::too_many_arguments)]
pub fn announce(
    tracker_url: &str,
    meta: &TorrentMeta,
    peer_id: &[u8; 20],
    port: u16,
    downloaded: u64,
    uploaded: u64,
    event: Option<&str>,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<TrackerResponse, String> {
    let url = tracker_url.trim();
    if url.is_empty() {
        return Err("пустой URL трекера".into());
    }
    abort_check(kill, stop)?;
    if url.starts_with("udp://") {
        announce_udp(
            url, meta, peer_id, port, downloaded, uploaded, event, kill, stop,
        )
    } else if url.starts_with("http://") || url.starts_with("https://") {
        announce_http(
            url, meta, peer_id, port, downloaded, uploaded, event, kill, stop,
        )
    } else {
        Err("поддерживаются http://, https:// и udp:// трекеры".into())
    }
}

fn abort_check(kill: &Killswitch, stop: &AtomicBool) -> Result<(), String> {
    if stop.load(Ordering::Relaxed) {
        return Err("остановка приложения".into());
    }
    if kill.is_active() {
        return Err("killswitch активен".into());
    }
    Ok(())
}

fn abort_or(kill: &Killswitch, stop: &AtomicBool, message: String) -> String {
    if kill.is_active() {
        "killswitch активен".into()
    } else if stop.load(Ordering::Relaxed) {
        "остановка приложения".into()
    } else {
        message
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

fn build_target(
    path: &str,
    meta: &TorrentMeta,
    peer_id: &[u8; 20],
    port: u16,
    downloaded: u64,
    uploaded: u64,
    event: Option<&str>,
) -> String {
    let sep = if path.contains('?') { '&' } else { '?' };
    let left = meta.total_length.saturating_sub(downloaded);
    let mut target = format!(
        "{path}{sep}info_hash={}&peer_id={}&port={port}&uploaded={uploaded}&downloaded={downloaded}&left={left}&compact=1&numwant=50",
        percent_encode(&meta.info_hash),
        percent_encode(peer_id),
    );
    if let Some(ev) = event {
        if !ev.is_empty() {
            target.push_str("&event=");
            target.push_str(&percent_encode(ev.as_bytes()));
        }
    }
    target
}

// ---------------------------------------------------------------------------
// HTTP / HTTPS
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn announce_http(
    tracker_url: &str,
    meta: &TorrentMeta,
    peer_id: &[u8; 20],
    port: u16,
    downloaded: u64,
    uploaded: u64,
    event: Option<&str>,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<TrackerResponse, String> {
    let url = parse_http_url(tracker_url)?;
    abort_check(kill, stop)?;

    let target = build_target(&url.path, meta, peer_id, port, downloaded, uploaded, event);
    let addrs = resolve(&url.host, url.port)?;
    if addrs.is_empty() {
        return Err(format!("не удалось разрешить хост {}", url.host));
    }
    abort_check(kill, stop)?;

    let mut connected = None;
    let mut last_error = String::new();
    for addr in addrs {
        abort_check(kill, stop)?;
        match kill.connect(addr, CONNECT_TIMEOUT) {
            Ok(pair) => {
                connected = Some((addr, pair));
                break;
            }
            Err(e) if kill.is_active() || is_killed_error(&e) => {
                return Err("killswitch активен".into());
            }
            Err(_e) if stop.load(Ordering::Relaxed) => {
                return Err("остановка приложения".into());
            }
            Err(e) => last_error = format!("{addr}: {e}"),
        }
    }
    let (addr, (stream, _guard)) =
        connected.ok_or_else(|| format!("не удалось подключиться к трекеру ({last_error})"))?;

    stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| format!("таймаут сокета: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(4)))
        .map_err(|e| format!("таймаут сокета: {e}"))?;

    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: HorseTorrent/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.host_header
    );

    let raw = if url.tls {
        let config = tls_client_config()?;
        let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|e| format!("некорректное имя TLS-сервера {}: {e}", url.host))?;
        let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("TLS трекера {addr}: {e}"))?;
        let mut tls = rustls::StreamOwned::new(conn, stream);
        exchange(&mut tls, request.as_bytes(), kill, stop)
            .map_err(|e| format!("TLS {addr}: {e}"))?
    } else {
        exchange_stream(stream, request.as_bytes(), kill, stop)?
    };

    decode_http_response(&raw)
}

fn tls_client_config() -> Result<rustls::ClientConfig, String> {
    let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: не удалось инициализировать протоколы: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

fn exchange_stream(
    mut stream: TcpStream,
    request: &[u8],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<Vec<u8>, String> {
    exchange(&mut stream, request, kill, stop)
}

fn exchange<S: Read + Write>(
    stream: &mut S,
    request: &[u8],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<Vec<u8>, String> {
    abort_check(kill, stop)?;
    let write_deadline = Instant::now() + Duration::from_secs(10);
    let mut written = 0usize;
    while written < request.len() {
        abort_check(kill, stop)?;
        if Instant::now() >= write_deadline {
            return Err("таймаут отправки запроса трекеру".into());
        }
        match stream.write(&request[written..]) {
            Ok(0) => return Err("трекер закрыл соединение при отправке запроса".into()),
            Ok(n) => written += n,
            Err(e) if is_retryable(&e) => continue,
            Err(e) => {
                return Err(abort_or(
                    kill,
                    stop,
                    format!("отправка запроса трекеру: {e}"),
                ))
            }
        }
    }
    if let Err(e) = stream.flush() {
        if !is_retryable(&e) {
            return Err(abort_or(
                kill,
                stop,
                format!("отправка запроса трекеру: {e}"),
            ));
        }
    }

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let started = Instant::now();
    let mut header_end: Option<usize> = None;
    let mut head: Option<HttpHead> = None;

    loop {
        abort_check(kill, stop)?;
        if started.elapsed() > HTTP_TIMEOUT {
            return Err("таймаут ответа трекера (20 с)".into());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_RESPONSE_BYTES + 65536 {
                    return Err("ответ трекера слишком большой".into());
                }
                if header_end.is_none() {
                    if let Some(pos) = find_bytes(&raw, b"\r\n\r\n") {
                        let parsed = parse_head(&raw[..pos])?;
                        header_end = Some(pos + 4);
                        head = Some(parsed);
                    }
                }
                if let (Some(he), Some(info)) = (header_end, head.as_ref()) {
                    let body = &raw[he..];
                    if info.chunked {
                        if decode_chunked(body).is_some() {
                            break;
                        }
                    } else if let Some(length) = info.content_length {
                        if body.len() >= length {
                            break;
                        }
                    }
                }
            }
            Err(e) if is_retryable(&e) && e.kind() != std::io::ErrorKind::UnexpectedEof => {
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(abort_or(kill, stop, format!("чтение ответа трекера: {e}"))),
        }
    }
    abort_check(kill, stop)?;
    Ok(raw)
}

fn decode_http_response(raw: &[u8]) -> Result<TrackerResponse, String> {
    let pos = find_bytes(raw, b"\r\n\r\n")
        .ok_or_else(|| "трекер закрыл соединение без HTTP-заголовков".to_string())?;
    let info = parse_head(&raw[..pos])?;
    let raw_body = &raw[pos + 4..];

    let body: Vec<u8> = if info.chunked {
        decode_chunked(raw_body).ok_or_else(|| "некорректный chunked-ответ трекера".to_string())?
    } else if let Some(length) = info.content_length {
        if raw_body.len() < length {
            return Err(format!(
                "неполный ответ трекера: получено {} из {length} байт",
                raw_body.len()
            ));
        }
        raw_body[..length].to_vec()
    } else {
        raw_body.to_vec()
    };

    parse_response(&body)
}

fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    (host, port)
        .to_socket_addrs()
        .map(|iter| iter.collect())
        .map_err(|e| format!("DNS {host}: {e}"))
}

fn parse_http_url(url: &str) -> Result<HttpUrl, String> {
    if url.is_empty()
        || url.len() > 2048
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("некорректный URL трекера".into());
    }
    let (tls, rest, default_port) = if let Some(rest) = url.strip_prefix("http://") {
        (false, rest, 80)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (true, rest, 443)
    } else if url.starts_with("udp://") {
        return Err("для udp:// используется UDP-клиент трекера".into());
    } else {
        return Err("поддерживаются http://, https:// и udp:// трекеры".into());
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path_part) = match rest.find(['/', '?']) {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("некорректный адрес трекера".into());
    }

    let (host, port, host_header) = parse_authority(authority, default_port)?;
    let path = if path_part.is_empty() {
        "/".to_string()
    } else if path_part.starts_with('?') {
        format!("/{path_part}")
    } else {
        path_part.to_string()
    };

    Ok(HttpUrl {
        tls,
        host,
        port,
        host_header,
        path,
    })
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16, String), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "незакрытая скобка IPv6 в URL трекера".to_string())?;
        let host = &rest[..end];
        if host.is_empty() {
            return Err("пустой IPv6-адрес трекера".into());
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err("некорректный порт трекера".into());
        };
        let host_header = if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        };
        Ok((host.to_string(), port, host_header))
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, parse_port(p)?),
            None => (authority, default_port),
        };
        if host.is_empty() || host.contains(':') {
            return Err("некорректный хост трекера".into());
        }
        let host_header = if port == default_port {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        Ok((host.to_string(), port, host_header))
    }
}

fn parse_port(text: &str) -> Result<u16, String> {
    match text.parse::<u16>() {
        Ok(port) if port > 0 => Ok(port),
        _ => Err(format!("некорректный порт трекера «{text}»")),
    }
}

fn parse_head(headers: &[u8]) -> Result<HttpHead, String> {
    let text = std::str::from_utf8(headers)
        .map_err(|_| "HTTP-заголовки трекера не в UTF-8".to_string())?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    let status = status_parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err("некорректный HTTP-ответ трекера".into());
    }
    if status != "200" {
        return Err(format!("трекер ответил HTTP {status}"));
    }

    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "content-length" {
                content_length = value.parse::<usize>().ok();
            } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    if content_length.is_some_and(|len| len > MAX_RESPONSE_BYTES) {
        return Err("трекер заявил слишком большой Content-Length".into());
    }
    Ok(HttpHead {
        content_length,
        chunked,
    })
}

fn parse_response(body: &[u8]) -> Result<TrackerResponse, String> {
    let trimmed = trim_ascii_whitespace(body);
    if trimmed.is_empty() {
        return Err("пустой ответ трекера".into());
    }
    let root = bencode::parse(trimmed).map_err(|e| format!("ответ трекера: {e}"))?;
    if root.as_dict().is_none() {
        return Err("ответ трекера не является словарём".into());
    }
    if let Some(reason) = root.get(b"failure reason") {
        let text = match reason {
            Value::Bytes(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            other => format!("{other:?}"),
        };
        return Err(format!(
            "трекер отклонил запрос: {}",
            sanitize_text(&text, 300)
        ));
    }

    let interval = root
        .get(b"interval")
        .and_then(Value::as_int)
        .filter(|v| *v > 0)
        .unwrap_or(1800) as u64;
    let complete = root
        .get(b"complete")
        .and_then(Value::as_int)
        .unwrap_or(0)
        .max(0) as u64;
    let incomplete = root
        .get(b"incomplete")
        .and_then(Value::as_int)
        .unwrap_or(0)
        .max(0) as u64;

    let mut peers = Vec::new();
    if let Some(peers_value) = root.get(b"peers") {
        match peers_value {
            Value::Bytes(compact) => {
                if compact.len() % 6 != 0 {
                    return Err("поле peers (compact) имеет длину не кратную 6".into());
                }
                for entry in compact.as_chunks::<6>().0 {
                    let ip = Ipv4Addr::new(entry[0], entry[1], entry[2], entry[3]);
                    let port = u16::from_be_bytes([entry[4], entry[5]]);
                    if port != 0 {
                        peers.push(SocketAddr::new(IpAddr::V4(ip), port));
                    }
                }
            }
            Value::List(list) => {
                for item in list {
                    let Some(ip_text) = item.get(b"ip").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(port) = item.get(b"port").and_then(Value::as_int) else {
                        continue;
                    };
                    let Ok(ip) = ip_text.parse::<IpAddr>() else {
                        continue;
                    };
                    if (1..=65535).contains(&port) {
                        peers.push(SocketAddr::new(ip, port as u16));
                    }
                }
            }
            _ => return Err("поле peers имеет неизвестный формат".into()),
        }
    }

    // BEP 7 IPv6 compact peers (optional).
    if let Some(v6) = root.get(b"peers6").and_then(Value::as_bytes) {
        if v6.len() % 18 == 0 {
            for entry in v6.as_chunks::<18>().0 {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&entry[..16]);
                let ip = Ipv6Addr::from(raw);
                let port = u16::from_be_bytes([entry[16], entry[17]]);
                if port != 0 {
                    peers.push(SocketAddr::new(IpAddr::V6(ip), port));
                }
            }
        }
    }

    peers.sort_unstable();
    peers.dedup();
    Ok(TrackerResponse {
        peers,
        interval,
        complete,
        incomplete,
    })
}

fn decode_chunked(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = find_bytes(data, b"\r\n")?;
        let line = std::str::from_utf8(&data[..line_end]).ok()?;
        let size_text = line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            // A terminating CRLF (or trailers) must be present for a complete body.
            return if data.len() >= 2 { Some(out) } else { None };
        }
        if data.len() < size.checked_add(2)? {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        if &data[size..size + 2] != b"\r\n" {
            return None;
        }
        data = &data[size + 2..];
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn trim_ascii_whitespace(mut data: &[u8]) -> &[u8] {
    while let Some((first, rest)) = data.split_first() {
        if first.is_ascii_whitespace() {
            data = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = data.split_last() {
        if last.is_ascii_whitespace() {
            data = rest;
        } else {
            break;
        }
    }
    data
}

// ---------------------------------------------------------------------------
// UDP (BEP 15)
// ---------------------------------------------------------------------------

fn parse_udp_url(url: &str) -> Result<UdpUrl, String> {
    if url.is_empty()
        || url.len() > 2048
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("некорректный URL трекера".into());
    }
    let Some(rest) = url.strip_prefix("udp://") else {
        return Err("некорректный udp:// URL трекера".into());
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let authority = match rest.find('/') {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("некорректный адрес udp-трекера".into());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "незакрытая скобка IPv6 в udp:// URL".to_string())?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port_text = after
            .strip_prefix(':')
            .ok_or_else(|| "udp:// трекер должен содержать порт".to_string())?;
        if host.is_empty() {
            return Err("пустой IPv6-адрес udp-трекера".into());
        }
        Ok(UdpUrl {
            host: host.to_string(),
            port: parse_port(port_text)?,
        })
    } else {
        let (host, port_text) = authority
            .rsplit_once(':')
            .ok_or_else(|| "udp:// трекер должен содержать порт".to_string())?;
        if host.is_empty() || host.contains(':') {
            return Err("некорректный хост udp-трекера".into());
        }
        Ok(UdpUrl {
            host: host.to_string(),
            port: parse_port(port_text)?,
        })
    }
}

fn event_code(event: Option<&str>) -> u32 {
    match event {
        Some("completed") => 1,
        Some("started") => 2,
        Some("stopped") => 3,
        _ => 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn announce_udp(
    tracker_url: &str,
    meta: &TorrentMeta,
    peer_id: &[u8; 20],
    port: u16,
    downloaded: u64,
    uploaded: u64,
    event: Option<&str>,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<TrackerResponse, String> {
    let url = parse_udp_url(tracker_url)?;
    abort_check(kill, stop)?;
    let addrs = resolve(&url.host, url.port)?;
    let Some(&addr) = addrs.first() else {
        return Err(format!("не удалось разрешить хост {}", url.host));
    };
    let (socket, _guard) = kill
        .bind_udp(SocketAddr::from(([0, 0, 0, 0], 0)))
        .map_err(|e| {
            if kill.is_active() || is_killed_error(&e) {
                "killswitch активен".into()
            } else {
                format!("UDP-трекер: не удалось открыть сокет: {e}")
            }
        })?;
    let _ = socket.set_read_timeout(Some(Duration::from_millis(100)));

    let mut random = [0u8; 8];
    random_bytes(&mut random);
    let key = u32::from_be_bytes([random[0], random[1], random[2], random[3]]);
    let base_tx = u32::from_be_bytes([random[4], random[5], random[6], random[7]]);

    let mut connect_req = Vec::with_capacity(16);
    connect_req.extend_from_slice(&UDP_PROTOCOL_ID.to_be_bytes());
    connect_req.extend_from_slice(&0u32.to_be_bytes());
    connect_req.extend_from_slice(&base_tx.to_be_bytes());
    let connect_resp = udp_exchange(&socket, addr, &connect_req, base_tx, kill, stop)?;
    if connect_resp.len() < 16 {
        return Err("UDP-трекер: короткий ответ на connect".into());
    }
    let action = u32::from_be_bytes(connect_resp[0..4].try_into().unwrap());
    if action != 0 {
        return Err(format!(
            "UDP-трекер: неожиданный action {action} на connect"
        ));
    }
    let mut connection_id = [0u8; 8];
    connection_id.copy_from_slice(&connect_resp[8..16]);

    let txid = base_tx.wrapping_add(1);
    let left = meta.total_length.saturating_sub(downloaded);
    let mut req = Vec::with_capacity(98);
    req.extend_from_slice(&connection_id);
    req.extend_from_slice(&1u32.to_be_bytes());
    req.extend_from_slice(&txid.to_be_bytes());
    req.extend_from_slice(&meta.info_hash);
    req.extend_from_slice(peer_id);
    req.extend_from_slice(&downloaded.to_be_bytes());
    req.extend_from_slice(&left.to_be_bytes());
    req.extend_from_slice(&uploaded.to_be_bytes());
    req.extend_from_slice(&event_code(event).to_be_bytes());
    req.extend_from_slice(&0u32.to_be_bytes());
    req.extend_from_slice(&key.to_be_bytes());
    req.extend_from_slice(&(-1i32).to_be_bytes());
    req.extend_from_slice(&port.to_be_bytes());

    let resp = udp_exchange(&socket, addr, &req, txid, kill, stop)?;
    if resp.len() < 20 {
        return Err("UDP-трекер: короткий announce-ответ".into());
    }
    let interval = u64::from(u32::from_be_bytes(resp[8..12].try_into().unwrap()));
    let leechers = u64::from(u32::from_be_bytes(resp[12..16].try_into().unwrap()));
    let seeders = u64::from(u32::from_be_bytes(resp[16..20].try_into().unwrap()));
    let raw_peers = &resp[20..];
    let mut peers = Vec::new();
    if raw_peers.len().is_multiple_of(6) {
        for entry in raw_peers.as_chunks::<6>().0 {
            let port = u16::from_be_bytes([entry[4], entry[5]]);
            if port != 0 {
                peers.push(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(entry[0], entry[1], entry[2], entry[3])),
                    port,
                ));
            }
        }
    } else if raw_peers.len().is_multiple_of(18) {
        for entry in raw_peers.as_chunks::<18>().0 {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&entry[..16]);
            let port = u16::from_be_bytes([entry[16], entry[17]]);
            if port != 0 {
                peers.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(raw)), port));
            }
        }
    } else if !raw_peers.is_empty() {
        return Err("UDP-трекер: некорректная длина списка пиров".into());
    }
    peers.sort_unstable();
    peers.dedup();
    Ok(TrackerResponse {
        peers,
        interval: if interval == 0 { 1800 } else { interval },
        complete: seeders,
        incomplete: leechers,
    })
}

fn udp_exchange(
    socket: &UdpSocket,
    addr: SocketAddr,
    request: &[u8],
    txid: u32,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 4096];
    for attempt in 0..UDP_ATTEMPTS {
        abort_check(kill, stop)?;
        socket
            .send_to(request, addr)
            .map_err(|e| abort_or(kill, stop, format!("UDP-трекер {addr}: отправка: {e}")))?;
        let deadline = Instant::now() + UDP_ATTEMPT_TIMEOUT;
        loop {
            abort_check(kill, stop)?;
            if Instant::now() >= deadline {
                break;
            }
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if from.ip() != addr.ip() {
                        continue;
                    }
                    if n < 4 {
                        continue;
                    }
                    let action = u32::from_be_bytes(buf[0..4].try_into().unwrap());
                    if action == 3 {
                        let reason =
                            sanitize_text(String::from_utf8_lossy(&buf[4..n]).as_ref(), 300);
                        return Err(format!("трекер отклонил запрос: {reason}"));
                    }
                    if n < 8 {
                        continue;
                    }
                    let got_tx = u32::from_be_bytes(buf[4..8].try_into().unwrap());
                    if got_tx != txid {
                        continue;
                    }
                    return Ok(buf[..n].to_vec());
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(abort_or(
                        kill,
                        stop,
                        format!("UDP-трекер {addr}: приём: {e}"),
                    ))
                }
            }
        }
        if attempt + 1 < UDP_ATTEMPTS {
            abort_check(kill, stop)?;
        }
    }
    Err("UDP-трекер: таймаут ответа".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::torrent::TorrentMeta;
    use std::net::TcpListener;
    use std::thread;

    fn demo_meta(total: u64) -> TorrentMeta {
        TorrentMeta {
            trackers: vec!["http://127.0.0.1:1/announce".into()],
            info_hash: [0xAB; 20],
            name: "demo".into(),
            piece_length: 16384,
            pieces: vec![[0u8; 20]],
            files: Vec::new(),
            total_length: total,
            multi_file: false,
        }
    }

    #[test]
    fn parses_http_urls() {
        let url = parse_http_url("http://tracker.example:8080/announce?x=1").unwrap();
        assert!(!url.tls);
        assert_eq!(url.host, "tracker.example");
        assert_eq!(url.port, 8080);
        assert_eq!(url.host_header, "tracker.example:8080");
        assert_eq!(url.path, "/announce?x=1");

        let url = parse_http_url("http://[::1]/announce").unwrap();
        assert_eq!(url.host, "::1");
        assert_eq!(url.port, 80);
        assert_eq!(url.path, "/announce");

        let url = parse_http_url("https://tracker.example/announce").unwrap();
        assert!(url.tls);
        assert_eq!(url.port, 443);
        assert_eq!(url.host_header, "tracker.example");

        let url = parse_http_url("https://tracker.example:8443/announce").unwrap();
        assert!(url.tls);
        assert_eq!(url.port, 8443);
        assert_eq!(url.host_header, "tracker.example:8443");

        let url = parse_http_url("http://tracker.example?passkey=abc").unwrap();
        assert_eq!(url.path, "/?passkey=abc");

        assert!(parse_http_url("http://user@host/a").is_err());
        assert!(parse_http_url("ftp://host/a").is_err());
        assert!(parse_http_url("udp://host:80/a").is_err());
    }

    #[test]
    fn parses_udp_urls() {
        let url = parse_udp_url("udp://tracker.example:6969/announce").unwrap();
        assert_eq!(url.host, "tracker.example");
        assert_eq!(url.port, 6969);
        let url = parse_udp_url("udp://[2001:db8::1]:80").unwrap();
        assert_eq!(url.host, "2001:db8::1");
        assert_eq!(url.port, 80);
        assert!(parse_udp_url("udp://tracker.example/announce").is_err());
        assert!(parse_udp_url("udp://user@host:80/a").is_err());
        assert!(parse_udp_url("udp://host:0/a").is_err());
        assert!(parse_udp_url("http://host:80/a").is_err());
    }

    #[test]
    fn parses_compact_and_dict_peer_lists_and_failure() {
        let mut body = Vec::new();
        body.extend_from_slice(b"d8:intervali120e5:peers6:");
        body.extend_from_slice(&[127, 0, 0, 1, 0x1a, 0xe1]);
        body.extend_from_slice(b"8:completei3e10:incompletei4ee");
        let resp = parse_response(&body).unwrap();
        assert_eq!(resp.interval, 120);
        assert_eq!(resp.complete, 3);
        assert_eq!(resp.incomplete, 4);
        assert_eq!(resp.peers, vec!["127.0.0.1:6881".parse().unwrap()]);

        let dict_body = b"d8:intervali60e5:peersld2:ip9:127.0.0.14:porti6882eeee";
        let resp = parse_response(dict_body).unwrap();
        assert_eq!(resp.peers, vec!["127.0.0.1:6882".parse().unwrap()]);

        let failure = b"d14:failure reason11:bad passkeye";
        let err = parse_response(failure).unwrap_err();
        assert!(err.contains("bad passkey"));
    }

    #[test]
    fn decodes_chunked_bodies() {
        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(chunked).unwrap(), b"hello world");
        assert!(decode_chunked(b"5\r\nhello\r\n").is_none());
    }

    #[test]
    fn announces_to_local_http_tracker() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (request_tx, request_rx) = std::sync::mpsc::channel();

        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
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
            request_tx
                .send(String::from_utf8_lossy(&req).into_owned())
                .unwrap();

            let mut body = Vec::new();
            body.extend_from_slice(b"d8:intervali90e5:peers6:");
            body.extend_from_slice(&[127, 0, 0, 1, 0x1a, 0xe1]);
            body.push(b'e');
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(head.as_bytes()).unwrap();
            socket.write_all(&body).unwrap();
        });

        let kill = Arc::new(Killswitch::new());
        let stop = AtomicBool::new(false);
        let peer_id = *b"-HT0100-0123456789ab";
        let meta = demo_meta(1_000_000);
        let url = format!("http://{addr}/announce?passkey=secret");
        let resp = announce(
            &url,
            &meta,
            &peer_id,
            6881,
            250_000,
            12_345,
            Some("started"),
            &kill,
            &stop,
        )
        .unwrap();
        server.join().unwrap();

        let request = request_rx.recv().unwrap();
        let first_line = request.lines().next().unwrap();
        assert!(first_line.starts_with("GET /announce?passkey=secret&info_hash=%AB"));
        assert!(first_line.contains("peer_id=-HT0100-0123456789ab"));
        assert!(first_line.contains("port=6881"));
        assert!(first_line.contains("uploaded=12345"));
        assert!(first_line.contains("downloaded=250000"));
        assert!(first_line.contains("left=750000"));
        assert!(first_line.contains("compact=1"));
        assert!(first_line.contains("event=started"));
        assert!(request.contains("Host: 127.0.0.1:"));

        assert_eq!(resp.interval, 90);
        assert_eq!(resp.peers, vec!["127.0.0.1:6881".parse().unwrap()]);
    }

    #[test]
    fn announces_to_local_udp_tracker() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            // connect request
            let (n, peer) = socket.recv_from(&mut buf).unwrap();
            assert_eq!(n, 16);
            assert_eq!(
                u64::from_be_bytes(buf[0..8].try_into().unwrap()),
                UDP_PROTOCOL_ID
            );
            assert_eq!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
            let connect_tx = u32::from_be_bytes(buf[12..16].try_into().unwrap());
            let mut resp = Vec::new();
            resp.extend_from_slice(&0u32.to_be_bytes());
            resp.extend_from_slice(&connect_tx.to_be_bytes());
            resp.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
            socket.send_to(&resp, peer).unwrap();

            // announce request
            let (n, peer) = socket.recv_from(&mut buf).unwrap();
            assert_eq!(n, 98);
            assert_eq!(
                u64::from_be_bytes(buf[0..8].try_into().unwrap()),
                0x1122_3344_5566_7788
            );
            assert_eq!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 1);
            let tx = u32::from_be_bytes(buf[12..16].try_into().unwrap());
            assert_eq!(&buf[16..36], &[0xAB; 20]);
            assert_eq!(&buf[36..56], b"-HT0100-0123456789ab");
            assert_eq!(u64::from_be_bytes(buf[56..64].try_into().unwrap()), 5000);
            assert_eq!(u64::from_be_bytes(buf[64..72].try_into().unwrap()), 995_000);
            assert_eq!(u64::from_be_bytes(buf[72..80].try_into().unwrap()), 111);
            assert_eq!(u32::from_be_bytes(buf[80..84].try_into().unwrap()), 1);
            assert_eq!(u16::from_be_bytes(buf[96..98].try_into().unwrap()), 6881);

            let mut resp = Vec::new();
            resp.extend_from_slice(&1u32.to_be_bytes());
            resp.extend_from_slice(&tx.to_be_bytes());
            resp.extend_from_slice(&120u32.to_be_bytes());
            resp.extend_from_slice(&7u32.to_be_bytes());
            resp.extend_from_slice(&3u32.to_be_bytes());
            resp.extend_from_slice(&[127, 0, 0, 1, 0x1a, 0xe1]);
            resp.extend_from_slice(&[10, 0, 0, 5, 0x1a, 0xe2]);
            socket.send_to(&resp, peer).unwrap();
        });

        let kill = Arc::new(Killswitch::new());
        let stop = AtomicBool::new(false);
        let peer_id = *b"-HT0100-0123456789ab";
        let meta = demo_meta(1_000_000);
        let url = format!("udp://{addr}/announce");
        let resp = announce(
            &url,
            &meta,
            &peer_id,
            6881,
            5000,
            111,
            Some("completed"),
            &kill,
            &stop,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(resp.interval, 120);
        assert_eq!(resp.complete, 3);
        assert_eq!(resp.incomplete, 7);
        assert_eq!(
            resp.peers,
            vec![
                "10.0.0.5:6882".parse().unwrap(),
                "127.0.0.1:6881".parse().unwrap()
            ]
        );
    }

    #[test]
    fn udp_tracker_error_and_timeout_are_reported() {
        // Error response.
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let server = thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (n, peer) = socket.recv_from(&mut buf).unwrap();
            let tx = u32::from_be_bytes(buf[n - 4..n].try_into().unwrap());
            let mut resp = Vec::new();
            resp.extend_from_slice(&3u32.to_be_bytes());
            resp.extend_from_slice(&tx.to_be_bytes());
            resp.extend_from_slice(b"tracker says no");
            socket.send_to(&resp, peer).unwrap();
        });
        let kill = Arc::new(Killswitch::new());
        let stop = AtomicBool::new(false);
        let peer_id = *b"-HT0100-0123456789ab";
        let meta = demo_meta(1000);
        let err = announce(
            &format!("udp://{addr}/announce"),
            &meta,
            &peer_id,
            6881,
            0,
            0,
            Some("started"),
            &kill,
            &stop,
        )
        .unwrap_err();
        server.join().unwrap();
        assert!(err.contains("tracker says no"));

        // Silence leads to a timeout (and respects the killswitch).
        let (guard_tx, guard_rx) = std::sync::mpsc::channel();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let silent = thread::spawn(move || {
            guard_rx.recv().unwrap();
            drop(socket);
        });
        let kill2 = Arc::new(Killswitch::new());
        let killer = {
            let kill2 = Arc::clone(&kill2);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(120));
                kill2.activate();
            })
        };
        let start = Instant::now();
        let err = announce(
            &format!("udp://{addr}/announce"),
            &meta,
            &peer_id,
            6881,
            0,
            0,
            Some("started"),
            &kill2,
            &stop,
        )
        .unwrap_err();
        killer.join().unwrap();
        guard_tx.send(()).unwrap();
        silent.join().unwrap();
        assert!(err.contains("killswitch"), "err={err}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn announce_honours_stop_and_kill_flags() {
        let kill = Arc::new(Killswitch::new());
        let stop = AtomicBool::new(true);
        let meta = demo_meta(10);
        let peer_id = [0u8; 20];
        let err = announce(
            "http://127.0.0.1:1/announce",
            &meta,
            &peer_id,
            1,
            0,
            0,
            None,
            &kill,
            &stop,
        )
        .unwrap_err();
        assert!(err.contains("остановка"));
        stop.store(false, Ordering::Relaxed);
        kill.activate();
        let err = announce(
            "http://127.0.0.1:1/announce",
            &meta,
            &peer_id,
            1,
            0,
            0,
            None,
            &kill,
            &stop,
        )
        .unwrap_err();
        assert!(err.contains("killswitch"));
        let err = announce(
            "udp://127.0.0.1:1/announce",
            &meta,
            &peer_id,
            1,
            0,
            0,
            None,
            &kill,
            &stop,
        )
        .unwrap_err();
        assert!(err.contains("killswitch"));
    }
}
