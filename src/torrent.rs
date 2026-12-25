//! `.torrent` metainfo parsing (BEP 3): trackers, files, pieces and `info_hash`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::bencode::{self, Value};
use crate::sha1::sha1;
use crate::util::hex;

const MAX_PIECE_LENGTH: i64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TorrentFile {
    /// Path relative to the download root. It always begins with the torrent name.
    pub path: PathBuf,
    pub length: u64,
    /// Byte offset of this file in the concatenated torrent payload.
    pub offset: u64,
}

#[derive(Debug, Clone)]
pub struct TorrentMeta {
    /// Trackers in announcement order (announce first, then announce-list).
    pub trackers: Vec<String>,
    pub info_hash: [u8; 20],
    /// Sanitized torrent name, safe to use as a single path component.
    pub name: String,
    pub piece_length: u32,
    pub pieces: Vec<[u8; 20]>,
    pub files: Vec<TorrentFile>,
    pub total_length: u64,
    pub multi_file: bool,
}

impl TorrentMeta {
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let root = bencode::parse(data)?;
        if root.as_dict().is_none() {
            return Err("torrent: корневое значение должно быть словарём".into());
        }

        let (info_start, info_end) = bencode::dict_value_span(data, b"info")?
            .ok_or_else(|| "torrent: отсутствует ключ info".to_string())?;
        let info_hash = sha1(&data[info_start..info_end]);

        let mut trackers = Vec::new();
        if let Some(v) = root.get(b"announce") {
            let url = v
                .as_str()
                .ok_or_else(|| "torrent: announce должен быть строкой".to_string())?;
            push_tracker(&mut trackers, url)?;
        }
        if let Some(list) = root.get(b"announce-list") {
            let tiers = list
                .as_list()
                .ok_or_else(|| "torrent: announce-list должен быть списком".to_string())?;
            for tier in tiers {
                match tier {
                    Value::List(urls) => {
                        for url in urls {
                            if let Some(s) = url.as_str() {
                                push_tracker(&mut trackers, s)?;
                            }
                        }
                    }
                    Value::Bytes(url) => {
                        if let Ok(s) = std::str::from_utf8(url) {
                            push_tracker(&mut trackers, s)?;
                        }
                    }
                    _ => {}
                }
            }
        }
        if trackers.is_empty() {
            return Err("torrent: не указан ни один tracker (announce)".into());
        }

        let info = root
            .get(b"info")
            .ok_or_else(|| "torrent: отсутствует словарь info".to_string())?;
        if info.as_dict().is_none() {
            return Err("torrent: info должен быть словарём".into());
        }

        let name_bytes = info
            .get(b"name")
            .and_then(Value::as_bytes)
            .ok_or_else(|| "torrent: info.name отсутствует".to_string())?;
        let name = sanitize_component(name_bytes)?;

        let piece_length_i = info
            .get(b"piece length")
            .and_then(Value::as_int)
            .ok_or_else(|| "torrent: info.piece length отсутствует".to_string())?;
        if piece_length_i <= 0 || piece_length_i > MAX_PIECE_LENGTH {
            return Err(format!(
                "torrent: недопустимый piece length {piece_length_i} (ожидается 1..={MAX_PIECE_LENGTH})"
            ));
        }
        let piece_length = piece_length_i as u32;

        let pieces_bytes = info
            .get(b"pieces")
            .and_then(Value::as_bytes)
            .ok_or_else(|| "torrent: info.pieces отсутствует".to_string())?;
        if pieces_bytes.is_empty() || pieces_bytes.len() % 20 != 0 {
            return Err(
                "torrent: info.pieces должен быть непустым набором SHA-1 по 20 байт".into(),
            );
        }
        let pieces: Vec<[u8; 20]> = pieces_bytes.as_chunks::<20>().0.to_vec();

        let mut files = Vec::new();
        let mut total: u64 = 0;
        let mut seen_paths = BTreeSet::new();
        let multi_file;
        let mut add_file = |path: PathBuf, length: u64, offset: u64| -> Result<(), String> {
            if !seen_paths.insert(path.clone()) {
                return Err(format!(
                    "torrent: повторяющийся путь файла «{}»",
                    path.display()
                ));
            }
            files.push(TorrentFile {
                path,
                length,
                offset,
            });
            Ok(())
        };

        if let Some(files_value) = info.get(b"files") {
            multi_file = true;
            let list = files_value
                .as_list()
                .ok_or_else(|| "torrent: info.files должен быть списком".to_string())?;
            if list.is_empty() {
                return Err("torrent: info.files пуст".into());
            }
            for entry in list {
                let length_i = entry
                    .get(b"length")
                    .and_then(Value::as_int)
                    .ok_or_else(|| "torrent: у файла отсутствует length".to_string())?;
                if length_i < 0 {
                    return Err("torrent: отрицательная длина файла".into());
                }
                let path_list = entry
                    .get(b"path")
                    .and_then(Value::as_list)
                    .ok_or_else(|| "torrent: у файла отсутствует path".to_string())?;
                if path_list.is_empty() {
                    return Err("torrent: пустой path файла".into());
                }
                let mut path = PathBuf::from(&name);
                for part in path_list {
                    let raw = part
                        .as_bytes()
                        .ok_or_else(|| "torrent: компонент path должен быть строкой".to_string())?;
                    path.push(sanitize_component(raw)?);
                }
                add_file(path, length_i as u64, total)?;
                total = total
                    .checked_add(length_i as u64)
                    .ok_or_else(|| "torrent: переполнение суммарного размера".to_string())?;
            }
        } else if let Some(length_i) = info.get(b"length").and_then(Value::as_int) {
            multi_file = false;
            if length_i < 0 {
                return Err("torrent: отрицательная длина файла".into());
            }
            total = length_i as u64;
            add_file(PathBuf::from(&name), total, 0)?;
        } else {
            return Err("torrent: info должен содержать length или files".into());
        }

        if total == 0 {
            return Err("torrent: пустое содержимое (длина 0)".into());
        }
        let expected_pieces = (total - 1) / u64::from(piece_length) + 1;
        if expected_pieces != pieces.len() as u64 {
            return Err(format!(
                "torrent: несоответствие числа кусков: по размеру ожидается {expected_pieces}, в pieces {}",
                pieces.len()
            ));
        }

        Ok(Self {
            trackers,
            info_hash,
            name,
            piece_length,
            pieces,
            files,
            total_length: total,
            multi_file,
        })
    }

    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }

    /// Size in bytes of piece `index` (the final piece may be shorter).
    pub fn piece_size(&self, index: usize) -> usize {
        let start = index as u64 * u64::from(self.piece_length);
        let remaining = self.total_length.saturating_sub(start);
        remaining.min(u64::from(self.piece_length)) as usize
    }

    pub fn info_hash_hex(&self) -> String {
        hex(&self.info_hash)
    }
}

fn push_tracker(trackers: &mut Vec<String>, url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("torrent: некорректная длина URL трекера".into());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("torrent: URL трекера содержит пробелы или управляющие символы".into());
    }
    if !trackers.iter().any(|existing| existing == trimmed) {
        trackers.push(trimmed.to_string());
    }
    Ok(())
}

/// Decodes a path component and rejects anything that could escape the
/// download directory or corrupt terminal output.
fn sanitize_component(raw: &[u8]) -> Result<String, String> {
    let text = String::from_utf8_lossy(raw);
    if text.is_empty() || text == "." || text == ".." {
        return Err(format!("torrent: недопустимый компонент пути «{text}»"));
    }
    if text.contains('/') || text.contains('\\') || text.chars().any(|c| c.is_control()) {
        return Err(format!("torrent: недопустимый компонент пути «{text}»"));
    }
    if text.len() > 255 {
        return Err("torrent: слишком длинный компонент пути".into());
    }
    Ok(text.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha1::sha1;

    fn piece_hashes(content: &[u8], piece_len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in content.chunks(piece_len) {
            out.extend_from_slice(&sha1(chunk));
        }
        out
    }

    fn single_torrent(content: &[u8], piece_len: usize, announce: &str) -> Vec<u8> {
        let pieces = piece_hashes(content, piece_len);
        let mut info = Vec::new();
        info.extend_from_slice(format!("d6:lengthi{}e4:name4:test", content.len()).as_bytes());
        info.extend_from_slice(
            format!("12:piece lengthi{piece_len}e6:pieces{}:", pieces.len()).as_bytes(),
        );
        info.extend_from_slice(&pieces);
        info.push(b'e');

        let mut torrent = Vec::new();
        torrent.extend_from_slice(
            format!("d8:announce{}:{}4:info", announce.len(), announce).as_bytes(),
        );
        torrent.extend_from_slice(&info);
        torrent.push(b'e');
        torrent
    }

    #[test]
    fn parses_single_file_torrent_and_hashes_exact_info() {
        let content = vec![7u8; 1000];
        let raw = single_torrent(&content, 256, "http://tracker.test/announce");
        let meta = TorrentMeta::from_bytes(&raw).unwrap();
        assert_eq!(meta.name, "test");
        assert_eq!(meta.total_length, 1000);
        assert_eq!(meta.piece_length, 256);
        assert_eq!(meta.piece_count(), 4);
        assert_eq!(meta.piece_size(0), 256);
        assert_eq!(meta.piece_size(3), 232);
        assert!(!meta.multi_file);
        assert_eq!(meta.files.len(), 1);
        assert_eq!(meta.files[0].path, PathBuf::from("test"));
        assert_eq!(meta.trackers, vec!["http://tracker.test/announce"]);

        let (s, e) = bencode::dict_value_span(&raw, b"info").unwrap().unwrap();
        assert_eq!(meta.info_hash, sha1(&raw[s..e]));
        for (i, hash) in meta.pieces.iter().enumerate() {
            let start = i * 256;
            let end = (start + 256).min(content.len());
            assert_eq!(hash, &sha1(&content[start..end]));
        }
    }

    #[test]
    fn parses_multi_file_torrent() {
        let content = b"hello world";
        let pieces = piece_hashes(content, 16);
        let mut info = Vec::new();
        info.extend_from_slice(b"d5:filesl");
        info.extend_from_slice(b"d6:lengthi5e4:pathl3:dir1:aee");
        info.extend_from_slice(b"d6:lengthi6e4:pathl1:bee");
        info.extend_from_slice(b"e4:name3:box12:piece lengthi16e6:pieces20:");
        info.extend_from_slice(&pieces);
        info.push(b'e');
        let announce = b"http://t/announce";
        let mut raw = Vec::new();
        raw.extend_from_slice(b"d8:announce17:http://t/announce4:info");
        raw.extend_from_slice(&info);
        raw.push(b'e');
        let _ = announce;

        let meta = TorrentMeta::from_bytes(&raw).unwrap();
        assert!(meta.multi_file);
        assert_eq!(meta.files.len(), 2);
        assert_eq!(meta.files[0].path, PathBuf::from("box/dir/a"));
        assert_eq!(meta.files[0].offset, 0);
        assert_eq!(meta.files[1].path, PathBuf::from("box/b"));
        assert_eq!(meta.files[1].offset, 5);
        assert_eq!(meta.total_length, 11);
    }

    #[test]
    fn rejects_traversal_bad_piece_count_and_bad_hashes() {
        let content = b"abc";
        let good = single_torrent(content, 2, "http://t/a");
        assert!(TorrentMeta::from_bytes(&good).is_ok());

        // Same torrent, but the name is `..` (path traversal attempt).
        let traversal =
            b"d8:announce10:http://t/a4:infod6:lengthi3e4:name2:..12:piece lengthi2e6:pieces40:";
        let mut raw = traversal.to_vec();
        raw.extend_from_slice(&[b'x'; 40]);
        raw.extend_from_slice(b"ee");
        assert!(TorrentMeta::from_bytes(&raw).is_err());

        // piece length 4 means ceil(3/4) = 1 piece, but 2 hashes are provided.
        let mut mismatch = Vec::new();
        mismatch.extend_from_slice(
            b"d8:announce10:http://t/a4:infod6:lengthi3e4:name1:x12:piece lengthi4e6:pieces40:",
        );
        mismatch.extend_from_slice(&[b'x'; 40]);
        mismatch.extend_from_slice(b"ee");
        assert!(TorrentMeta::from_bytes(&mismatch).is_err());
    }
}
