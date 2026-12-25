//! BEP 10 extension handshake and BEP 12 `ut_pex` peer exchange helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::bencode::{self, Value};

pub const MSG_EXTENDED: u8 = 20;
pub const EXT_HANDSHAKE_ID: u8 = 0;
pub const UT_PEX_ID: u8 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtHandshake {
    pub ut_pex: Option<u8>,
    pub listen_port: Option<u16>,
    pub client: Option<String>,
    pub encrypted: Option<bool>,
}

/// Encodes the payload of an extended handshake (without the leading
/// extended-message id byte).
pub fn encode_extended_handshake(listen_port: u16, pex: bool) -> Vec<u8> {
    let mut mapping = Vec::new();
    if pex {
        mapping.push((b"ut_pex".to_vec(), Value::Int(i64::from(UT_PEX_ID))));
    }
    let mut entries: Vec<(Vec<u8>, Value)> = vec![
        (b"m".to_vec(), Value::Dict(mapping)),
        (b"p".to_vec(), Value::Int(i64::from(listen_port))),
        (b"v".to_vec(), Value::Bytes(b"HorseTorrent 0.1".to_vec())),
    ];
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    bencode::encode(&Value::Dict(entries))
}

pub fn parse_extended_handshake(payload: &[u8]) -> Result<ExtHandshake, String> {
    let root = bencode::parse(payload).map_err(|e| format!("extended handshake: {e}"))?;
    if root.as_dict().is_none() {
        return Err("extended handshake не является словарём".into());
    }
    let mut out = ExtHandshake::default();
    if let Some(mapping) = root.get(b"m") {
        let list = mapping
            .as_dict()
            .ok_or_else(|| "extended handshake: m должен быть словарём".to_string())?;
        for (key, value) in list {
            if key == b"ut_pex" {
                if let Some(id) = value.as_int() {
                    if (1..=255).contains(&id) {
                        out.ut_pex = Some(id as u8);
                    }
                }
            }
        }
    }
    if let Some(port) = root.get(b"p").and_then(Value::as_int) {
        if (1..=65535).contains(&port) {
            out.listen_port = Some(port as u16);
        }
    }
    if let Some(client) = root.get(b"v").and_then(Value::as_str) {
        out.client = Some(client.chars().take(64).collect());
    }
    if let Some(encrypted) = root.get(b"e").and_then(Value::as_int) {
        out.encrypted = Some(encrypted != 0);
    }
    Ok(out)
}

fn compact_v4(addr: &SocketAddr) -> Option<Vec<u8>> {
    match addr.ip() {
        IpAddr::V4(ip) => {
            let mut out = Vec::with_capacity(6);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
            Some(out)
        }
        IpAddr::V6(_) => None,
    }
}

fn compact_v6(addr: &SocketAddr) -> Option<Vec<u8>> {
    match addr.ip() {
        IpAddr::V6(ip) => {
            let mut out = Vec::with_capacity(18);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
            Some(out)
        }
        IpAddr::V4(_) => None,
    }
}

/// Builds a `ut_pex` payload (without leading extended-message id byte).
pub fn encode_pex(added: &[SocketAddr], dropped: &[SocketAddr]) -> Vec<u8> {
    let mut added4 = Vec::new();
    let mut flags4 = Vec::new();
    let mut added6 = Vec::new();
    let mut flags6 = Vec::new();
    for addr in added {
        if let Some(compact) = compact_v4(addr) {
            added4.extend_from_slice(&compact);
            flags4.push(0u8);
        } else if let Some(compact) = compact_v6(addr) {
            added6.extend_from_slice(&compact);
            flags6.push(0u8);
        }
    }
    let mut dropped4 = Vec::new();
    let mut dropped6 = Vec::new();
    for addr in dropped {
        if let Some(compact) = compact_v4(addr) {
            dropped4.extend_from_slice(&compact);
        } else if let Some(compact) = compact_v6(addr) {
            dropped6.extend_from_slice(&compact);
        }
    }
    let mut entries: Vec<(Vec<u8>, Value)> = vec![
        (b"added".to_vec(), Value::Bytes(added4)),
        (b"added.f".to_vec(), Value::Bytes(flags4)),
        (b"dropped".to_vec(), Value::Bytes(dropped4)),
    ];
    if !added6.is_empty() {
        entries.push((b"added6".to_vec(), Value::Bytes(added6)));
        entries.push((b"added6.f".to_vec(), Value::Bytes(flags6)));
    }
    if !dropped6.is_empty() {
        entries.push((b"dropped6".to_vec(), Value::Bytes(dropped6)));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    bencode::encode(&Value::Dict(entries))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PexUpdate {
    pub added: Vec<SocketAddr>,
    pub dropped: Vec<SocketAddr>,
}

impl PexUpdate {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.dropped.is_empty()
    }
}

fn parse_compact(data: &[u8], v6: bool, out: &mut Vec<SocketAddr>) -> Result<(), String> {
    let width = if v6 { 18 } else { 6 };
    if !data.len().is_multiple_of(width) {
        return Err(format!(
            "PEX: длина компактного списка {} не кратна {width}",
            data.len()
        ));
    }
    for entry in data.chunks_exact(width) {
        let port = u16::from_be_bytes([entry[width - 2], entry[width - 1]]);
        if port == 0 || out.len() >= 500 {
            continue;
        }
        let ip = if v6 {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&entry[..16]);
            IpAddr::V6(Ipv6Addr::from(raw))
        } else {
            IpAddr::V4(Ipv4Addr::new(entry[0], entry[1], entry[2], entry[3]))
        };
        out.push(SocketAddr::new(ip, port));
    }
    Ok(())
}

fn parse_peer_field(
    root: &Value,
    key: &[u8],
    v6: bool,
    out: &mut Vec<SocketAddr>,
) -> Result<(), String> {
    let Some(value) = root.get(key) else {
        return Ok(());
    };
    match value {
        Value::Bytes(data) => parse_compact(data, v6, out),
        Value::List(items) => {
            for item in items {
                let Some(data) = item.as_bytes() else {
                    continue;
                };
                parse_compact(data, v6, out)?;
            }
            Ok(())
        }
        _ => Err(format!(
            "PEX: поле {} имеет неожиданный тип",
            String::from_utf8_lossy(key)
        )),
    }
}

pub fn parse_pex(payload: &[u8]) -> Result<PexUpdate, String> {
    let root = bencode::parse(payload).map_err(|e| format!("PEX: {e}"))?;
    if root.as_dict().is_none() {
        return Err("PEX-сообщение не является словарём".into());
    }
    let mut update = PexUpdate::default();
    parse_peer_field(&root, b"added", false, &mut update.added)?;
    parse_peer_field(&root, b"added6", true, &mut update.added)?;
    parse_peer_field(&root, b"dropped", false, &mut update.dropped)?;
    parse_peer_field(&root, b"dropped6", true, &mut update.dropped)?;
    update.added.sort_unstable();
    update.added.dedup();
    update.dropped.sort_unstable();
    update.dropped.dedup();
    Ok(update)
}

/// Picks up to `max` IPv4 peers to advertise, excluding `exclude`.
pub fn select_pex_addrs(peers: &[SocketAddr], exclude: SocketAddr, max: usize) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for &addr in peers {
        if addr == exclude || addr.port() == 0 {
            continue;
        }
        if addr.is_ipv4() {
            out.push(addr);
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_handshake_roundtrip() {
        let payload = encode_extended_handshake(6881, true);
        let parsed = parse_extended_handshake(&payload).unwrap();
        assert_eq!(parsed.ut_pex, Some(UT_PEX_ID));
        assert_eq!(parsed.listen_port, Some(6881));
        assert_eq!(parsed.client.as_deref(), Some("HorseTorrent 0.1"));
        assert_eq!(parsed.encrypted, None);

        let no_pex = parse_extended_handshake(&encode_extended_handshake(1234, false)).unwrap();
        assert_eq!(no_pex.ut_pex, None);
        assert_eq!(no_pex.listen_port, Some(1234));

        assert!(parse_extended_handshake(b"not-bencode").is_err());
        assert!(parse_extended_handshake(b"i5e").is_err());
    }

    #[test]
    fn pex_roundtrip_and_leniency() {
        let added: Vec<SocketAddr> = vec![
            "127.0.0.1:6881".parse().unwrap(),
            "[::1]:7000".parse().unwrap(),
        ];
        let dropped: Vec<SocketAddr> = vec!["10.0.0.5:51413".parse().unwrap()];
        let payload = encode_pex(&added, &dropped);
        let update = parse_pex(&payload).unwrap();
        assert_eq!(update.added, added);
        assert_eq!(update.dropped, dropped);

        let empty = parse_pex(&encode_pex(&[], &[])).unwrap();
        assert!(empty.is_empty());

        // Bad compact length is rejected; wrong top-level type too.
        let bad = bencode::encode(&bencode::dict(&[(b"added", bencode::bytes([1u8; 5]))]));
        assert!(parse_pex(&bad).is_err());
        assert!(parse_pex(b"l1:ae").is_err());

        let chosen = select_pex_addrs(&added, "[::1]:7000".parse().unwrap(), 10);
        assert_eq!(chosen, vec!["127.0.0.1:6881".parse().unwrap()]);
    }
}
