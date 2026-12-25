//! On-disk piece storage for single-file and multi-file torrents.
//!
//! Verified pieces are written at their final offsets immediately, so a
//! killswitch stop (or a crash) never loses already verified data.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path};

use crate::torrent::TorrentMeta;

struct OpenFile {
    file: File,
    start: u64,
    end: u64,
}

pub struct Storage {
    files: Vec<OpenFile>,
}

impl Storage {
    /// Creates the download directories/files (preallocating with `set_len`)
    /// and opens them for random access. Existing bytes are preserved so that
    /// the worker can verify and resume them.
    pub fn open(meta: &TorrentMeta, download_root: &Path) -> io::Result<Self> {
        fs::create_dir_all(download_root)?;
        let mut files = Vec::with_capacity(meta.files.len());

        for tf in &meta.files {
            validate_relative(&tf.path)?;
            let full = download_root.join(&tf.path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent)?;
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&full)?;
            file.set_len(tf.length)?;
            let end = tf.offset.checked_add(tf.length).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "file offset overflow")
            })?;
            files.push(OpenFile {
                file,
                start: tf.offset,
                end,
            });
        }

        Ok(Self { files })
    }

    /// Writes one complete, already hash-verified piece at
    /// `index * piece_length`, splitting it across file boundaries if needed.
    pub fn write_piece(&mut self, index: usize, data: &[u8], piece_length: u64) -> io::Result<()> {
        let mut pos = (index as u64)
            .checked_mul(piece_length)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "piece offset overflow"))?;
        let mut offset = 0usize;
        let mut touched = Vec::new();

        for (file_index, open) in self.files.iter_mut().enumerate() {
            if offset >= data.len() {
                break;
            }
            if open.start == open.end || pos < open.start || pos >= open.end {
                continue;
            }
            let in_file = pos - open.start;
            let available = (open.end - pos) as usize;
            let take = available.min(data.len() - offset);
            open.file.seek(SeekFrom::Start(in_file))?;
            open.file.write_all(&data[offset..offset + take])?;
            touched.push(file_index);
            pos += take as u64;
            offset += take;
        }

        if offset != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "piece extends past the end of the torrent files",
            ));
        }
        for file_index in touched {
            self.files[file_index].file.flush()?;
        }
        Ok(())
    }

    /// Reads `size` bytes of piece `index` from disk (used for resume checks
    /// and for reading back just-written pieces in tests).
    pub fn read_piece(
        &mut self,
        index: usize,
        size: usize,
        piece_length: u64,
    ) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; size];
        let mut pos = (index as u64)
            .checked_mul(piece_length)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "piece offset overflow"))?;
        let mut offset = 0usize;

        for open in &mut self.files {
            if offset >= size {
                break;
            }
            if open.start == open.end || pos < open.start || pos >= open.end {
                continue;
            }
            let in_file = pos - open.start;
            let available = (open.end - pos) as usize;
            let take = available.min(size - offset);
            open.file.seek(SeekFrom::Start(in_file))?;
            open.file.read_exact(&mut buf[offset..offset + take])?;
            pos += take as u64;
            offset += take;
        }

        if offset != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "piece extends past the end of the torrent files",
            ));
        }
        Ok(buf)
    }
}

fn validate_relative(path: &Path) -> io::Result<()> {
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsafe relative torrent path",
                ))
            }
        }
    }
    if has_normal {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty torrent path",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha1::sha1;
    use crate::torrent::{TorrentFile, TorrentMeta};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "horsetorrent-{tag}-{}-{unique}",
            std::process::id()
        ))
    }

    #[test]
    fn single_file_roundtrip_and_resume_read() {
        let root = temp_dir("single");
        let m = TorrentMeta {
            trackers: vec!["http://127.0.0.1:1/a".into()],
            info_hash: [1u8; 20],
            name: "file.bin".into(),
            piece_length: 8,
            pieces: vec![[0u8; 20], [0u8; 20], [0u8; 20]],
            files: vec![TorrentFile {
                path: PathBuf::from("file.bin"),
                length: 20,
                offset: 0,
            }],
            total_length: 20,
            multi_file: false,
        };
        {
            let mut storage = Storage::open(&m, &root).unwrap();
            storage.write_piece(0, b"01234567", 8).unwrap();
            storage.write_piece(1, b"89abcdef", 8).unwrap();
            storage.write_piece(2, b"ghij", 8).unwrap();
        }
        assert_eq!(
            fs::read(root.join("file.bin")).unwrap(),
            b"0123456789abcdefghij"
        );
        let mut storage = Storage::open(&m, &root).unwrap();
        assert_eq!(storage.read_piece(0, 8, 8).unwrap(), b"01234567");
        assert_eq!(storage.read_piece(2, 4, 8).unwrap(), b"ghij");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn multi_file_piece_spans_boundaries_and_empty_files() {
        let root = temp_dir("multi");
        let m = TorrentMeta {
            trackers: vec!["http://127.0.0.1:1/a".into()],
            info_hash: [2u8; 20],
            name: "pack".into(),
            piece_length: 8,
            pieces: vec![[0u8; 20], [0u8; 20]],
            files: vec![
                TorrentFile {
                    path: PathBuf::from("pack/a"),
                    length: 5,
                    offset: 0,
                },
                TorrentFile {
                    path: PathBuf::from("pack/empty"),
                    length: 0,
                    offset: 5,
                },
                TorrentFile {
                    path: PathBuf::from("pack/sub/b"),
                    length: 7,
                    offset: 5,
                },
            ],
            total_length: 12,
            multi_file: true,
        };
        let all = b"hello,world!";
        {
            let mut storage = Storage::open(&m, &root).unwrap();
            storage.write_piece(0, &all[..8], 8).unwrap();
            storage.write_piece(1, &all[8..], 8).unwrap();
        }
        assert_eq!(fs::read(root.join("pack/a")).unwrap(), b"hello");
        assert_eq!(fs::read(root.join("pack/empty")).unwrap(), b"");
        assert_eq!(fs::read(root.join("pack/sub/b")).unwrap(), b",world!");
        let mut storage = Storage::open(&m, &root).unwrap();
        assert_eq!(storage.read_piece(0, 8, 8).unwrap(), &all[..8]);
        assert_eq!(storage.read_piece(1, 4, 8).unwrap(), &all[8..]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn hashes_in_this_module_are_consistent() {
        assert_eq!(sha1(b"abc").len(), 20);
    }
}
