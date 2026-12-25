//! Small std-only helpers: hex, percent-encoding, tilde expansion and a tiny PRNG.

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Percent-encodes raw bytes for an `application/x-www-form-urlencoded` value.
/// RFC 3986 unreserved characters are left as-is; everything else becomes `%XX`.
pub fn percent_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(DIGITS[(b >> 4) as usize] as char);
            out.push(DIGITS[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Makes untrusted text (tracker responses, logs) safe for a terminal UI:
/// control characters are replaced and the length is capped.
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(max_chars)
        .collect()
}

pub fn expand_tilde(input: &str) -> PathBuf {
    if input == "~" {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = input.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(input)
}

pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn from_entropy() -> Self {
        let mut buf = [0u8; 8];
        if let Ok(mut file) = File::open("/dev/urandom") {
            if file.read_exact(&mut buf).is_ok() {
                let state = u64::from_ne_bytes(buf);
                if state != 0 {
                    return Self { state };
                }
            }
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        let mut state = nanos ^ ((std::process::id() as u64) << 32) ^ 0xA076_1D64_78BD_642F;
        if state == 0 {
            state = 0x2545_F491_4F6C_DD1D;
        }
        Self { state }
    }

    pub fn next_u64(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }
}

/// Fills `buf` with cryptographically useful random bytes from `/dev/urandom`
/// and falls back to a time/process seeded generator if unavailable.
pub fn random_bytes(buf: &mut [u8]) {
    if let Ok(mut file) = File::open("/dev/urandom") {
        if file.read_exact(buf).is_ok() {
            return;
        }
    }
    let mut rng = Rng::from_entropy();
    for chunk in buf.chunks_mut(8) {
        let bytes = rng.next_u64().to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

/// Azureus-style peer_id: `-HT0100-` + 12 random alphanumerics (20 bytes total).
pub fn make_peer_id() -> [u8; 20] {
    const PREFIX: &[u8; 8] = b"-HT0100-";
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = Rng::from_entropy();
    let mut id = [0u8; 20];
    id[..8].copy_from_slice(PREFIX);
    for slot in &mut id[8..] {
        *slot = ALPHABET[rng.below(ALPHABET.len())];
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encoding_matches_bittorrent_rules() {
        assert_eq!(percent_encode(b"-HT0100-"), "-HT0100-");
        assert_eq!(percent_encode(&[0x00, 0x20, 0xff, b'a']), "%00%20%FFa");
    }

    #[test]
    fn peer_id_shape_and_shuffle() {
        let id = make_peer_id();
        assert_eq!(&id[..8], b"-HT0100-");
        assert!(id[8..].iter().all(|b| b.is_ascii_alphanumeric()));

        let mut rng = Rng::from_entropy();
        let mut values: Vec<usize> = (0..50).collect();
        rng.shuffle(&mut values);
        values.sort_unstable();
        assert_eq!(values, (0..50).collect::<Vec<_>>());
    }
}
