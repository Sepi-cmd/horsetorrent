//! Minimal HTTP tracker client (BEP 3 / BEP 23 compact peers) on `std::net`.
//!
//! HTTPS is intentionally not supported: adding TLS would pull in a heavy
//! dependency stack, which this project avoids. The limitation is reported
//! clearly in the log panel.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::bencode::{self, Value};
use crate::killswitch::{is_killed_error, Killswitch};
use crate::torrent::TorrentMeta;
use crate::util::{percent_encode, sanitize_text};

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TrackerResponse {
    pub peers: Vec<SocketAddr>,
    pub interval: u64,
    pub complete: u64,
    pub incomplete: u64,
}

#[derive(Debug)]
struct HttpUrl {
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

#[derive(Debug)]
struct HttpHead {
    content_length: Option<usize>,
    chunked: bool,
}

/// Performs one HTTP `announce` request. `event` is `Some("started")` for the
/// first successful announce; regular re-announces pass `None`.
pub fn announce(
    tracker_url: &str,
    meta: &TorrentMeta,
    peer_id: &[u8; 20],
    port: u16,
    downloaded: u64,
    event: Option<&str>,
    kill: &Arc<Killswitch>,
) -> Result<TrackerResponse, String> {
    let url = parse_http_url(tracker_url)?;
    if kill.is_active() {
        return Err("killswitch активен".into());
    }

    let sep = if url.path.contains('?') { '&' } else { '?' };
    let mut target = format!(
        "{}{sep}info_hash={}&peer_id={}&port={port}&uploaded=0&downloaded={downloaded}&left={}&compact=1&numwant=50",
        url.path,
        percent_encode(&meta.info_hash),
        percent_encode(peer_id),
        meta.total_length.saturating_sub(downloaded),
    );
    if let Some(ev) = event {
        if !ev.is_empty() {
            target.push_str("&event=");
            target.push_str(&percent_encode(ev.as_bytes()));
        }
    }

    let addrs = resolve(&url.host, url.port)?;
    if addrs.is_empty() {
        return Err(format!("не удалось разрешить хост {}", url.host));
    }
    if kill.is_active() {
        return Err("killswitch активен".into());
    }

    let mut connected = None;
    let mut last_error = String::new();
    for addr in addrs {
        if kill.is_active() {
            return Err("killswitch активен".into());
        }
        match kill.connect(addr, Duration::from_secs(4)) {
            Ok(pair) => {
                connected = Some(pair);
                break;
            }
            Err(e) if kill.is_active() || is_killed_error(&e) => {
                return Err("killswitch активен".into());
            }
            Err(e) => last_error = format!("{addr}: {e}"),
        }
    }
    let (mut stream, _guard) =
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
    if let Err(e) = stream.write_all(request.as_bytes()) {
        return Err(if kill.is_active() {
            "killswitch активен".into()
        } else {
            format!("отправка запроса трекеру: {e}")
        });
    }

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let started = Instant::now();
    let mut header_end: Option<usize> = None;
    let mut head: Option<HttpHead> = None;

    loop {
        if kill.is_active() {
            return Err("killswitch активен".into());
        }
        if started.elapsed() > Duration::from_secs(20) {
            return Err("таймаут ответа трекера (20 с)".into());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_RESPONSE_BYTES {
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
            Err(e) => {
                return Err(if kill.is_active() {
                    "killswitch активен".into()
                } else {
                    format!("чтение ответа трекера: {e}")
                });
            }
        }
    }

    if kill.is_active() {
        return Err("killswitch активен".into());
    }
    let he =
        header_end.ok_or_else(|| "трекер закрыл соединение без HTTP-заголовков".to_string())?;
    let info = head.ok_or_else(|| "не удалось разобрать HTTP-заголовки".to_string())?;
    let raw_body = &raw[he..];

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
    let Some(rest) = url.strip_prefix("http://") else {
        if url.starts_with("https://") {
            return Err("https:// трекеры не поддерживаются (в std нет TLS); нужен http://".into());
        }
        return Err("поддерживаются только http:// трекеры".into());
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path_part) = match rest.find(['/', '?']) {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("некорректный адрес трекера".into());
    }

    let (host, port, host_header) = parse_authority(authority)?;
    let path = if path_part.is_empty() {
        "/".to_string()
    } else if path_part.starts_with('?') {
        format!("/{path_part}")
    } else {
        path_part.to_string()
    };

    Ok(HttpUrl {
        host,
        port,
        host_header,
        path,
    })
}

fn parse_authority(authority: &str) -> Result<(String, u16, String), String> {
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
            80
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err("некорректный порт трекера".into());
        };
        let host_header = if port == 80 {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        };
        Ok((host.to_string(), port, host_header))
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, parse_port(p)?),
            None => (authority, 80),
        };
        if host.is_empty() || host.contains(':') {
            return Err("некорректный хост трекера".into());
        }
        let host_header = if port == 80 {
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
        assert_eq!(url.host, "tracker.example");
        assert_eq!(url.port, 8080);
        assert_eq!(url.host_header, "tracker.example:8080");
        assert_eq!(url.path, "/announce?x=1");

        let url = parse_http_url("http://[::1]/announce").unwrap();
        assert_eq!(url.host, "::1");
        assert_eq!(url.port, 80);
        assert_eq!(url.path, "/announce");

        let url = parse_http_url("http://tracker.example?passkey=abc").unwrap();
        assert_eq!(url.path, "/?passkey=abc");

        assert!(parse_http_url("https://tracker.example/announce").is_err());
        assert!(parse_http_url("http://user@host/a").is_err());
        assert!(parse_http_url("ftp://host/a").is_err());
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
        let peer_id = *b"-HT0100-0123456789ab";
        let meta = demo_meta(1_000_000);
        let url = format!("http://{addr}/announce?passkey=secret");
        let resp = announce(&url, &meta, &peer_id, 6881, 250_000, Some("started"), &kill).unwrap();
        server.join().unwrap();

        let request = request_rx.recv().unwrap();
        let first_line = request.lines().next().unwrap();
        assert!(first_line.starts_with("GET /announce?passkey=secret&info_hash=%AB"));
        assert!(first_line.contains("peer_id=-HT0100-0123456789ab"));
        assert!(first_line.contains("port=6881"));
        assert!(first_line.contains("downloaded=250000"));
        assert!(first_line.contains("left=750000"));
        assert!(first_line.contains("compact=1"));
        assert!(first_line.contains("event=started"));
        assert!(request.contains("Host: 127.0.0.1:"));

        assert_eq!(resp.interval, 90);
        assert_eq!(resp.peers, vec!["127.0.0.1:6881".parse().unwrap()]);
    }
}
