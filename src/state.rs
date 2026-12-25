//! Persistence of the torrent list: copies of added `.torrent` files live in
//! the XDG data directory and are restored in sorted order at startup.

use std::fs;
use std::path::{Path, PathBuf};

use crate::settings::AppPaths;
use crate::torrent::TorrentMeta;
use crate::util::hex;

pub fn store_torrent(paths: &AppPaths, meta: &TorrentMeta, raw: &[u8]) -> Result<PathBuf, String> {
    fs::create_dir_all(&paths.torrents_dir)
        .map_err(|e| format!("не удалось создать {}: {e}", paths.torrents_dir.display()))?;
    let target = paths
        .torrents_dir
        .join(format!("{}.torrent", hex(&meta.info_hash)));
    let tmp = paths.torrents_dir.join(format!(
        "{}.torrent.tmp.{}",
        hex(&meta.info_hash),
        std::process::id()
    ));
    fs::write(&tmp, raw).map_err(|e| format!("не удалось записать {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &target)
        .map_err(|e| format!("не удалось сохранить {}: {e}", target.display()))?;
    Ok(target)
}

pub fn list_saved_torrents(paths: &AppPaths) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(&paths.torrents_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("torrent"))
        })
        .collect();
    files.sort();
    files.truncate(1000);
    files
}

pub fn remove_saved_torrent(paths: &AppPaths, info_hash: &[u8; 20]) -> Result<(), String> {
    let target = paths
        .torrents_dir
        .join(format!("{}.torrent", hex(info_hash)));
    match fs::remove_file(&target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("не удалось удалить {}: {e}", target.display())),
    }
}

/// Counts `.torrent` copies, useful for diagnostics.
pub fn saved_count(paths: &AppPaths) -> usize {
    list_saved_torrents(paths).len()
}

pub fn torrents_dir(paths: &AppPaths) -> &Path {
    &paths.torrents_dir
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::torrent::TorrentFile;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_base(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "horsetorrent-state-{tag}-{}-{unique}",
            std::process::id()
        ))
    }

    fn demo_meta(hash_byte: u8) -> TorrentMeta {
        TorrentMeta {
            trackers: vec!["http://127.0.0.1:1/a".into()],
            info_hash: [hash_byte; 20],
            name: "demo".into(),
            piece_length: 16,
            pieces: vec![[0u8; 20]],
            files: vec![TorrentFile {
                path: PathBuf::from("demo"),
                length: 4,
                offset: 0,
            }],
            total_length: 4,
            multi_file: false,
        }
    }

    #[test]
    fn stores_lists_sorts_and_removes_copies() {
        let base = temp_base("store");
        let paths = AppPaths::at(&base);
        assert!(list_saved_torrents(&paths).is_empty());
        let meta_b = demo_meta(0xBB);
        let meta_a = demo_meta(0xAA);
        let stored_b = store_torrent(&paths, &meta_b, b"raw-b").unwrap();
        let stored_a = store_torrent(&paths, &meta_a, b"raw-a").unwrap();
        assert!(stored_a.exists() && stored_b.exists());
        let saved = list_saved_torrents(&paths);
        assert_eq!(saved, vec![stored_a.clone(), stored_b.clone()]);
        assert_eq!(fs::read(&stored_a).unwrap(), b"raw-a");
        assert_eq!(saved_count(&paths), 2);

        // Overwriting the same hash is atomic and leaves one file.
        store_torrent(&paths, &meta_a, b"raw-a2").unwrap();
        assert_eq!(fs::read(&stored_a).unwrap(), b"raw-a2");
        assert_eq!(list_saved_torrents(&paths).len(), 2);

        remove_saved_torrent(&paths, &meta_a.info_hash).unwrap();
        remove_saved_torrent(&paths, &meta_a.info_hash).unwrap();
        assert_eq!(list_saved_torrents(&paths), vec![stored_b]);

        // Non-torrent files in the directory are ignored.
        fs::write(paths.torrents_dir.join("notes.txt"), b"x").unwrap();
        assert_eq!(list_saved_torrents(&paths).len(), 1);
        assert_eq!(torrents_dir(&paths), paths.torrents_dir);
        fs::remove_dir_all(&base).unwrap();
    }
}
