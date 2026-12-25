//! MSE/PE encrypted peer connections (BEP 8 style protocol) implemented on
//! `std` only: 768-bit Diffie-Hellman, RC4 and SHA-1 from `crate::sha1`.
//!
//! Wire layout follows Transmission 3.00 / libtorrent:
//! `Ya (+PadA)`, `HASH('req1',S)`, `HASH('req2',info_hash)^HASH('req3',S)`,
//! then RC4-obfuscated `VC=0^8, crypto_provide, len(PadC), PadC, len(IA), IA`.
//! `crypto_provide` bits are `1` = plaintext and `2` = RC4.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::killswitch::Killswitch;
use crate::settings::EncryptionMode;
use crate::sha1::Sha1;
use crate::util::random_bytes;

pub const DH_KEY_LEN: usize = 96;
pub const BT_HANDSHAKE_LEN: usize = 68;
pub const CRYPTO_PLAINTEXT: u32 = 0x01;
pub const CRYPTO_RC4: u32 = 0x02;

const DH_PRIME_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563";
const MAX_PAD: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_TIMEOUT: Duration = Duration::from_millis(250);

// ---------------------------------------------------------------------------
// RC4
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (index, slot) in s.iter_mut().enumerate() {
            *slot = index as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j
                .wrapping_add(s[i])
                .wrapping_add(key.get(i % key.len().max(1)).copied().unwrap_or(0));
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    /// Creates a key stream and discards the first `discard` bytes, matching
    /// RC4-drop1024 used by MSE.
    pub fn new_drop(key: &[u8], discard: usize) -> Self {
        let mut rc4 = Self::new(key);
        if discard > 0 {
            let mut scratch = vec![0u8; discard];
            rc4.apply(&mut scratch);
        }
        rc4
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k =
                self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            *byte ^= k;
        }
    }
}

// ---------------------------------------------------------------------------
// 768-bit modular arithmetic (fixed limbs, little-endian)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Big768([u64; 12]);

impl Big768 {
    fn from_bytes(bytes: &[u8; DH_KEY_LEN]) -> Self {
        let mut limbs = [0u64; 12];
        for (limb_index, limb) in limbs.iter_mut().enumerate() {
            let start = DH_KEY_LEN - (limb_index + 1) * 8;
            *limb = u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    fn to_bytes(self) -> [u8; DH_KEY_LEN] {
        let mut out = [0u8; DH_KEY_LEN];
        for (limb_index, limb) in self.0.iter().enumerate() {
            let start = DH_KEY_LEN - (limb_index + 1) * 8;
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn from_u64(value: u64) -> Self {
        let mut limbs = [0u64; 12];
        limbs[0] = value;
        Self(limbs)
    }

    fn cmp_big(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..12).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    fn sub_assign(&mut self, other: &Self) {
        let mut borrow = 0u128;
        for i in 0..12 {
            let lhs = self.0[i] as u128;
            let rhs = other.0[i] as u128 + borrow;
            if lhs >= rhs {
                self.0[i] = (lhs - rhs) as u64;
                borrow = 0;
            } else {
                self.0[i] = ((1u128 << 64) + lhs - rhs) as u64;
                borrow = 1;
            }
        }
    }
}

fn dh_prime() -> Big768 {
    let mut bytes = [0u8; 96];
    for (index, chunk) in DH_PRIME_HEX.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(chunk).expect("static hex");
        bytes[index] = u8::from_str_radix(hex, 16).expect("static hex");
    }
    Big768::from_bytes(&bytes)
}

fn mod_mul(a: &Big768, b: &Big768, p: &Big768) -> Big768 {
    let mut product = [0u64; 24];
    for i in 0..12 {
        let mut carry: u128 = 0;
        for j in 0..12 {
            let value = a.0[i] as u128 * b.0[j] as u128 + product[i + j] as u128 + carry;
            product[i + j] = value as u64;
            carry = value >> 64;
        }
        product[i + 12] = carry as u64;
    }

    let mut rem = [0u64; 12];
    for bit_index in (0..24 * 64).rev() {
        let bit = (product[bit_index / 64] >> (bit_index % 64)) & 1;
        let carry = rem[11] >> 63;
        for limb in (1..12).rev() {
            rem[limb] = (rem[limb] << 1) | (rem[limb - 1] >> 63);
        }
        rem[0] = (rem[0] << 1) | bit;
        let mut candidate = Big768(rem);
        if carry != 0 || candidate.cmp_big(p) != std::cmp::Ordering::Less {
            candidate.sub_assign(p);
        }
        rem = candidate.0;
    }
    Big768(rem)
}

fn mod_pow(mut base: Big768, exponent: &[u8; 20], p: &Big768) -> Big768 {
    let mut result = Big768::from_u64(1);
    base = mod_mul(&base, &Big768::from_u64(1), p);
    let mut started = false;
    for byte in exponent {
        for shift in (0..8).rev() {
            if started {
                result = mod_mul(&result, &result, p);
            }
            if (byte >> shift) & 1 == 1 {
                if !started {
                    started = true;
                    result = base;
                } else {
                    result = mod_mul(&result, &base, p);
                }
            }
        }
    }
    result
}

fn random_private_key() -> [u8; 20] {
    let mut key = [0u8; 20];
    loop {
        random_bytes(&mut key);
        key[0] &= 0x7f; // keep exponent well below p; still > 150 random bits
        if key.iter().any(|&b| b != 0) {
            return key;
        }
    }
}

fn dh_public(private: &[u8; 20]) -> [u8; DH_KEY_LEN] {
    let p = dh_prime();
    mod_pow(Big768::from_u64(2), private, &p).to_bytes()
}

fn dh_shared(remote: &[u8; DH_KEY_LEN], private: &[u8; 20]) -> Result<[u8; DH_KEY_LEN], String> {
    let p = dh_prime();
    let remote_value = Big768::from_bytes(remote);
    let two = Big768::from_u64(2);
    let mut p_minus_one = p;
    p_minus_one.sub_assign(&Big768::from_u64(1));
    if remote_value.cmp_big(&two) == std::cmp::Ordering::Less
        || remote_value.cmp_big(&p_minus_one) != std::cmp::Ordering::Less
    {
        return Err("MSE: некорректный открытый ключ DH".into());
    }
    Ok(mod_pow(remote_value, private, &p).to_bytes())
}

// ---------------------------------------------------------------------------
// Key derivation and crypto field helpers
// ---------------------------------------------------------------------------

fn sha1_parts(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = Sha1::new();
    for part in parts {
        h.update(part);
    }
    h.finalize()
}

fn xor20(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = a[i] ^ b[i];
    }
    out
}

pub fn sync_hash(secret: &[u8; 96]) -> [u8; 20] {
    sha1_parts(&[b"req1", secret])
}

pub fn obfuscated_hash(secret: &[u8; 96], info_hash: &[u8; 20]) -> [u8; 20] {
    xor20(
        &sha1_parts(&[b"req2", info_hash]),
        &sha1_parts(&[b"req3", secret]),
    )
}

fn rc4_keys(secret: &[u8; 96], info_hash: &[u8; 20], outgoing: bool) -> (Rc4, Rc4) {
    let (enc_label, dec_label): (&[u8], &[u8]) = if outgoing {
        (b"keyA", b"keyB")
    } else {
        (b"keyB", b"keyA")
    };
    let enc_key = sha1_parts(&[enc_label, secret, info_hash]);
    let dec_key = sha1_parts(&[dec_label, secret, info_hash]);
    (Rc4::new_drop(&enc_key, 1024), Rc4::new_drop(&dec_key, 1024))
}

fn random_pad_len() -> usize {
    let mut bytes = [0u8; 2];
    random_bytes(&mut bytes);
    (u16::from_le_bytes(bytes) as usize) % (MAX_PAD + 1)
}

fn random_vec(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    random_bytes(&mut out);
    out
}

// ---------------------------------------------------------------------------
// Encryption-aware TCP stream
// ---------------------------------------------------------------------------

/// TCP stream with optional MSE RC4 encryption/decryption states and a small
/// stash of raw bytes already read ahead during the MSE handshake.
pub struct PeerStream {
    tcp: TcpStream,
    enc: Option<Rc4>,
    dec: Option<Rc4>,
}

impl PeerStream {
    pub fn plain(tcp: TcpStream) -> Self {
        Self {
            tcp,
            enc: None,
            dec: None,
        }
    }

    pub fn tcp(&self) -> &TcpStream {
        &self.tcp
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp.set_read_timeout(timeout)
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp.set_write_timeout(timeout)
    }

    pub fn set_nodelay(&self, value: bool) -> io::Result<()> {
        self.tcp.set_nodelay(value)
    }

    pub fn is_encrypted(&self) -> bool {
        self.enc.is_some() && self.dec.is_some()
    }

    pub(crate) fn set_rc4_states(&mut self, enc: Rc4, dec: Rc4) {
        self.enc = Some(enc);
        self.dec = Some(dec);
    }
}

impl Read for PeerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = loop {
            match self.tcp.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => break other?,
            }
        };
        if let Some(dec) = self.dec.as_mut() {
            dec.apply(&mut buf[..n]);
        }
        Ok(n)
    }
}

impl Write for PeerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut data = buf.to_vec();
        if let Some(enc) = self.enc.as_mut() {
            enc.apply(&mut data);
        }
        let mut written = 0usize;
        while written < data.len() {
            match self.tcp.write(&data[written..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "peer closed during write",
                    ))
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

// ---------------------------------------------------------------------------
// Timeout-aware handshake I/O
// ---------------------------------------------------------------------------

fn check_abort(kill: &Arc<Killswitch>, stop: &AtomicBool) -> Result<(), String> {
    if stop.load(Ordering::Relaxed) {
        return Err("остановка приложения".into());
    }
    if kill.is_active() {
        return Err("killswitch активен".into());
    }
    Ok(())
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn write_all_deadline(
    stream: &mut PeerStream,
    mut data: &[u8],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<(), String> {
    while !data.is_empty() {
        check_abort(kill, stop)?;
        if Instant::now() >= deadline {
            return Err("MSE: таймаут записи".into());
        }
        match stream.write(data) {
            Ok(0) => return Err("MSE: соединение закрыто при записи".into()),
            Ok(n) => data = &data[n..],
            Err(e) if retryable(&e) => continue,
            Err(e) => return Err(format!("MSE: ошибка записи: {e}")),
        }
    }
    Ok(())
}

fn read_exact_deadline(
    stream: &mut PeerStream,
    buf: &mut [u8],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<(), String> {
    let mut got = 0usize;
    while got < buf.len() {
        check_abort(kill, stop)?;
        if Instant::now() >= deadline {
            return Err("MSE: таймаут чтения".into());
        }
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err("MSE: соединение закрыто".into()),
            Ok(n) => got += n,
            Err(e) if retryable(&e) => continue,
            Err(e) => return Err(format!("MSE: ошибка чтения: {e}")),
        }
    }
    Ok(())
}

fn read_one_deadline(
    stream: &mut PeerStream,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<u8, String> {
    let mut byte = [0u8; 1];
    read_exact_deadline(stream, &mut byte, kill, stop, deadline)?;
    Ok(byte[0])
}

/// Reads raw bytes (bypassing any PeerStream crypto state; MSE leaves it off
/// until negotiation finishes) and returns them decrypted with `rc4`.
fn read_decrypted_deadline(
    stream: &mut PeerStream,
    rc4: &mut Rc4,
    len: usize,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; len];
    read_exact_deadline(stream, &mut out, kill, stop, deadline)?;
    rc4.apply(&mut out);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Public handshake entry points
// ---------------------------------------------------------------------------

pub struct OutgoingMse {
    pub stream: PeerStream,
    pub encrypted: bool,
}

/// Initiator side of MSE/PE. The caller supplies its 68-byte BitTorrent
/// handshake (IA), which is sent encrypted as part of the negotiation.
pub fn connect_mse(
    mut stream: PeerStream,
    info_hash: &[u8; 20],
    bt_handshake: &[u8; BT_HANDSHAKE_LEN],
    mode: EncryptionMode,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<OutgoingMse, String> {
    if mode == EncryptionMode::Disable {
        return Err("MSE отключён настройками".into());
    }
    let _ = stream.set_read_timeout(Some(POLL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let provide: u32 = match mode {
        EncryptionMode::Require => CRYPTO_RC4,
        EncryptionMode::Prefer => CRYPTO_PLAINTEXT | CRYPTO_RC4,
        EncryptionMode::Disable => unreachable!(),
    };

    let private = random_private_key();
    let public = dh_public(&private);

    // A -> B: Ya + PadA
    let pad_a = random_vec(random_pad_len());
    write_all_deadline(&mut stream, &public, kill, stop, deadline)?;
    write_all_deadline(&mut stream, &pad_a, kill, stop, deadline)?;

    // B -> A: Yb (followed by PadB, skipped later by trying VC offsets).
    let mut remote_public = [0u8; DH_KEY_LEN];
    read_exact_deadline(&mut stream, &mut remote_public, kill, stop, deadline)?;
    let secret = dh_shared(&remote_public, &private)?;

    // A -> B: sync hash + obfuscated torrent hash.
    let sync = sync_hash(&secret);
    let obf = obfuscated_hash(&secret, info_hash);
    write_all_deadline(&mut stream, &sync, kill, stop, deadline)?;
    write_all_deadline(&mut stream, &obf, kill, stop, deadline)?;

    let (mut enc, dec) = rc4_keys(&secret, info_hash, true);

    // A -> B: ENCRYPT(VC, crypto_provide, len(PadC), PadC, len(IA), IA)
    let pad_c = random_vec(random_pad_len());
    let mut field = Vec::with_capacity(8 + 4 + 2 + pad_c.len() + 2 + BT_HANDSHAKE_LEN);
    field.extend_from_slice(&[0u8; 8]);
    field.extend_from_slice(&provide.to_be_bytes());
    field.extend_from_slice(&(pad_c.len() as u16).to_be_bytes());
    field.extend_from_slice(&pad_c);
    field.extend_from_slice(&(BT_HANDSHAKE_LEN as u16).to_be_bytes());
    field.extend_from_slice(bt_handshake);
    enc.apply(&mut field);
    write_all_deadline(&mut stream, &field, kill, stop, deadline)?;

    // B -> A: PadB (plaintext random), then ENCRYPT(VC, crypto_select,
    // len(PadD), PadD). Find PadB length by trying to decrypt the VC at each
    // offset 0..=512; discard the preceding bytes (they are not fed to RC4).
    let mut raw = Vec::with_capacity(MAX_PAD + 8);
    let mut pad_b_len = None;
    for offset in 0..=MAX_PAD {
        while raw.len() < offset + 8 {
            let byte = read_one_deadline(&mut stream, kill, stop, deadline)?;
            raw.push(byte);
            if raw.len() > MAX_PAD + 8 {
                break;
            }
        }
        if raw.len() < offset + 8 {
            break;
        }
        let mut trial = dec.clone();
        let mut vc = raw[offset..offset + 8].to_vec();
        trial.apply(&mut vc);
        if vc.iter().all(|&b| b == 0) {
            pad_b_len = Some((offset, trial));
            break;
        }
    }
    let (offset, mut dec) = pad_b_len.ok_or_else(|| "MSE: не найден VC от пира".to_string())?;
    let _ = offset; // raw[..offset] was PadB and is discarded

    let select_bytes = read_decrypted_deadline(&mut stream, &mut dec, 4, kill, stop, deadline)?;
    let select = u32::from_be_bytes(select_bytes.try_into().unwrap());
    if select == 0
        || (select & provide) == 0
        || (select != CRYPTO_PLAINTEXT && select != CRYPTO_RC4)
    {
        return Err(format!(
            "MSE: пир выбрал неподдерживаемый режим 0x{select:x}"
        ));
    }
    if mode == EncryptionMode::Require && select != CRYPTO_RC4 {
        return Err("MSE: требуется RC4, но пир выбрал plaintext".into());
    }
    let len_pad_d = read_decrypted_deadline(&mut stream, &mut dec, 2, kill, stop, deadline)?;
    let len_pad_d = u16::from_be_bytes([len_pad_d[0], len_pad_d[1]]) as usize;
    if len_pad_d > MAX_PAD {
        return Err(format!("MSE: недопустимая длина PadD {len_pad_d}"));
    }
    if len_pad_d > 0 {
        let _ = read_decrypted_deadline(&mut stream, &mut dec, len_pad_d, kill, stop, deadline)?;
    }

    if select == CRYPTO_RC4 {
        stream.set_rc4_states(enc, dec);
        Ok(OutgoingMse {
            stream,
            encrypted: true,
        })
    } else {
        // Everything after PadD is plaintext; drop RC4 states.
        Ok(OutgoingMse {
            stream,
            encrypted: false,
        })
    }
}

pub struct IncomingMse {
    pub stream: PeerStream,
    pub info_hash: [u8; 20],
    /// Decrypted initial BitTorrent handshake sent as IA (may be shorter than
    /// 68 bytes; the peer session reads the remainder from `stream`).
    pub initial_handshake: Vec<u8>,
    pub encrypted: bool,
}

/// Responder side of MSE/PE. `candidates` are info hashes of registered
/// torrents; the obfuscated hash identifies which one the initiator wants.
pub fn accept_mse(
    mut stream: PeerStream,
    candidates: &[[u8; 20]],
    mode: EncryptionMode,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
) -> Result<IncomingMse, String> {
    if mode == EncryptionMode::Disable {
        return Err("MSE отключён настройками".into());
    }
    if candidates.is_empty() {
        return Err("MSE: нет зарегистрированных торрентов".into());
    }
    let _ = stream.set_read_timeout(Some(POLL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;

    // A -> B: Ya + PadA; only Ya is fixed-length. PadA is found via sync hash.
    let mut remote_public = [0u8; DH_KEY_LEN];
    read_exact_deadline(&mut stream, &mut remote_public, kill, stop, deadline)?;
    let private = random_private_key();
    let public = dh_public(&private);
    let pad_b = random_vec(random_pad_len());
    write_all_deadline(&mut stream, &public, kill, stop, deadline)?;
    write_all_deadline(&mut stream, &pad_b, kill, stop, deadline)?;

    let secret = dh_shared(&remote_public, &private)?;
    let expected_sync = sync_hash(&secret);

    let mut raw = Vec::with_capacity(MAX_PAD + 20);
    let mut pad_a_len = None;
    for offset in 0..=MAX_PAD {
        while raw.len() < offset + 20 {
            let byte = read_one_deadline(&mut stream, kill, stop, deadline)?;
            raw.push(byte);
            if raw.len() > MAX_PAD + 20 {
                break;
            }
        }
        if raw.len() < offset + 20 {
            break;
        }
        if raw[offset..offset + 20] == expected_sync {
            pad_a_len = Some(offset);
            break;
        }
    }
    let _off = pad_a_len.ok_or_else(|| "MSE: не найден sync hash инициатора".to_string())?;

    let mut obf = [0u8; 20];
    read_exact_deadline(&mut stream, &mut obf, kill, stop, deadline)?;
    let mut found = None;
    for candidate in candidates {
        if obfuscated_hash(&secret, candidate) == obf {
            found = Some(*candidate);
            break;
        }
    }
    let info_hash = found.ok_or_else(|| "MSE: неизвестный info_hash".to_string())?;

    let (mut enc, mut dec) = rc4_keys(&secret, &info_hash, false);

    let vc = read_decrypted_deadline(&mut stream, &mut dec, 8, kill, stop, deadline)?;
    if vc.iter().any(|&b| b != 0) {
        return Err("MSE: неверный verification constant".into());
    }
    let provide_bytes = read_decrypted_deadline(&mut stream, &mut dec, 4, kill, stop, deadline)?;
    let provide = u32::from_be_bytes(provide_bytes.try_into().unwrap());
    let len_pad_c = read_decrypted_deadline(&mut stream, &mut dec, 2, kill, stop, deadline)?;
    let len_pad_c = u16::from_be_bytes([len_pad_c[0], len_pad_c[1]]) as usize;
    if len_pad_c > MAX_PAD {
        return Err(format!("MSE: недопустимая длина PadC {len_pad_c}"));
    }
    if len_pad_c > 0 {
        let _ = read_decrypted_deadline(&mut stream, &mut dec, len_pad_c, kill, stop, deadline)?;
    }
    let len_ia_bytes = read_decrypted_deadline(&mut stream, &mut dec, 2, kill, stop, deadline)?;
    let len_ia = u16::from_be_bytes([len_ia_bytes[0], len_ia_bytes[1]]) as usize;
    if len_ia > BT_HANDSHAKE_LEN {
        return Err(format!("MSE: недопустимая длина IA {len_ia}"));
    }
    let initial_handshake = if len_ia > 0 {
        read_decrypted_deadline(&mut stream, &mut dec, len_ia, kill, stop, deadline)?
    } else {
        Vec::new()
    };

    let select = match mode {
        EncryptionMode::Require => {
            if provide & CRYPTO_RC4 == 0 {
                return Err("MSE: пир не предложил RC4, а шифрование обязательно".into());
            }
            CRYPTO_RC4
        }
        EncryptionMode::Prefer => {
            if provide & CRYPTO_RC4 != 0 {
                CRYPTO_RC4
            } else if provide & CRYPTO_PLAINTEXT != 0 {
                CRYPTO_PLAINTEXT
            } else {
                return Err("MSE: пир не предложил поддерживаемый режим".into());
            }
        }
        EncryptionMode::Disable => unreachable!(),
    };

    let pad_d = random_vec(random_pad_len());
    let mut response = Vec::with_capacity(8 + 4 + 2 + pad_d.len());
    response.extend_from_slice(&[0u8; 8]);
    response.extend_from_slice(&select.to_be_bytes());
    response.extend_from_slice(&(pad_d.len() as u16).to_be_bytes());
    response.extend_from_slice(&pad_d);
    enc.apply(&mut response);
    write_all_deadline(&mut stream, &response, kill, stop, deadline)?;

    let encrypted = select == CRYPTO_RC4;
    if encrypted {
        stream.set_rc4_states(enc, dec);
    }

    Ok(IncomingMse {
        stream,
        info_hash,
        initial_handshake,
        encrypted,
    })
}

/// Reads exactly `buf.len()` bytes from a peer stream with a deadline.
pub fn read_exact_stream(
    stream: &mut PeerStream,
    buf: &mut [u8],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    read_exact_deadline(stream, buf, kill, stop, deadline)
}

/// Reads 68 bytes of BitTorrent handshake from a peer stream with a deadline.
pub fn read_bt_handshake(
    stream: &mut PeerStream,
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    timeout: Duration,
) -> Result<[u8; BT_HANDSHAKE_LEN], String> {
    let deadline = Instant::now() + timeout;
    let mut hs = [0u8; BT_HANDSHAKE_LEN];
    read_exact_deadline(stream, &mut hs, kill, stop, deadline)?;
    Ok(hs)
}

/// Writes a 68-byte BitTorrent handshake through a (possibly RC4) stream.
pub fn write_bt_handshake(
    stream: &mut PeerStream,
    hs: &[u8; BT_HANDSHAKE_LEN],
    kill: &Arc<Killswitch>,
    stop: &AtomicBool,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    write_all_deadline(stream, hs, kill, stop, deadline)
}

/// Builds the standard 68-byte BitTorrent handshake with our extension bits.
pub fn build_bt_handshake(
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    supports_extended: bool,
    supports_dht: bool,
) -> [u8; BT_HANDSHAKE_LEN] {
    let mut hs = [0u8; BT_HANDSHAKE_LEN];
    hs[0] = 19;
    hs[1..20].copy_from_slice(b"BitTorrent protocol");
    if supports_extended {
        hs[25] |= 0x10; // reserved[5]
    }
    if supports_dht {
        hs[27] |= 0x01; // reserved[7]
    }
    hs[28..48].copy_from_slice(info_hash);
    hs[48..68].copy_from_slice(peer_id);
    hs
}

pub fn validate_bt_handshake(
    hs: &[u8; BT_HANDSHAKE_LEN],
    expected_info_hash: &[u8; 20],
) -> Result<[u8; 20], String> {
    if hs[0] != 19 || &hs[1..20] != b"BitTorrent protocol" {
        return Err("некорректный handshake пира".into());
    }
    if &hs[28..48] != expected_info_hash {
        return Err("info_hash в handshake пира не совпадает".into());
    }
    let mut peer_id = [0u8; 20];
    peer_id.copy_from_slice(&hs[48..68]);
    Ok(peer_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn rc4_matches_rfc6229_keystream() {
        let mut rc4 = Rc4::new(b"Key");
        let mut data = [0u8; 16];
        rc4.apply(&mut data);
        assert_eq!(
            data,
            [
                0xeb, 0x9f, 0x77, 0x81, 0xb7, 0x34, 0xca, 0x72, 0xa7, 0x19, 0x4a, 0x28, 0x67, 0xb6,
                0x42, 0x95
            ]
        );
        // Drop 1024 must stay consistent for clone and apply in chunks.
        let mut a = Rc4::new_drop(b"secret", 1024);
        let mut b = Rc4::new_drop(b"secret", 1024);
        let mut x = vec![0x42u8; 300];
        let mut y = x.clone();
        a.apply(&mut x);
        for chunk in y.chunks_mut(7) {
            b.apply(chunk);
        }
        assert_eq!(x, y);
    }

    #[test]
    fn dh_public_keys_agree_and_reject_bad_values() {
        let priv_a = [0x11u8; 20];
        let priv_b = [0x22u8; 20];
        let pub_a = dh_public(&priv_a);
        let pub_b = dh_public(&priv_b);
        assert_ne!(pub_a, [0u8; 96]);
        assert_eq!(
            dh_shared(&pub_b, &priv_a).unwrap(),
            dh_shared(&pub_a, &priv_b).unwrap()
        );
        assert!(dh_shared(&[0u8; 96], &priv_a).is_err());
        let mut one = [0u8; 96];
        one[95] = 1;
        assert!(dh_shared(&one, &priv_a).is_err());
        let mut p_minus_one = dh_prime().to_bytes();
        p_minus_one[95] ^= 1; // p is odd, so this is p-1
        assert!(dh_shared(&p_minus_one, &priv_a).is_err());
    }

    #[test]
    fn hashes_and_key_derivation_follow_labels() {
        let secret = [7u8; 96];
        let info_hash = [9u8; 20];
        assert_eq!(sync_hash(&secret), sha1_parts(&[b"req1", &secret]));
        let obf = obfuscated_hash(&secret, &info_hash);
        let expected = xor20(
            &sha1_parts(&[b"req2", &info_hash]),
            &sha1_parts(&[b"req3", &secret]),
        );
        assert_eq!(obf, expected);
        // Symmetric peer keys: our enc equals peer's dec.
        let (enc_a, dec_a) = rc4_keys(&secret, &info_hash, true);
        let (enc_b, dec_b) = rc4_keys(&secret, &info_hash, false);
        let mut data = *b"hello encrypted world";
        let mut ca = enc_a.clone();
        let mut cb = dec_b.clone();
        let mut da = dec_a.clone();
        let mut eb = enc_b.clone();
        ca.apply(&mut data);
        cb.apply(&mut data);
        assert_eq!(&data[..], b"hello encrypted world");
        let mut reply = *b"reply";
        eb.apply(&mut reply);
        da.apply(&mut reply);
        assert_eq!(&reply[..], b"reply");
        let key_a = sha1_parts(&[b"keyA", &secret, &info_hash]);
        let key_b = sha1_parts(&[b"keyB", &secret, &info_hash]);
        let mut wire = *b"wire bytes";
        let mut peer_dec = Rc4::new_drop(&key_a, 1024);
        let mut local_enc = Rc4::new_drop(&key_a, 1024);
        local_enc.apply(&mut wire);
        peer_dec.apply(&mut wire);
        assert_eq!(&wire[..], b"wire bytes");
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn mse_handshake_and_encrypted_bidirectional_stream() {
        let info_hash = [0x5Au8; 20];
        let client_id = *b"-HT0100-0123456789ab";
        let server_id = *b"-HT0100-ba9876543210";
        let client_hs = build_bt_handshake(&info_hash, &client_id, true, true);
        let server_hs = build_bt_handshake(&info_hash, &server_id, true, true);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let kill_client = Arc::new(Killswitch::new());
        let kill_server = Arc::new(Killswitch::new());
        let stop = Arc::new(AtomicBool::new(false));

        let server = {
            let kill_server = Arc::clone(&kill_server);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                let result = accept_mse(
                    PeerStream::plain(tcp),
                    &[info_hash],
                    EncryptionMode::Prefer,
                    &kill_server,
                    &stop,
                )
                .unwrap();
                assert!(result.encrypted);
                assert_eq!(result.initial_handshake, client_hs);
                assert_eq!(result.info_hash, info_hash);
                let mut stream = result.stream;
                stream.write_all(&server_hs).unwrap();
                let mut msg = [0u8; 5];
                stream.read_exact(&mut msg).unwrap();
                assert_eq!(&msg, b"ping!");
                stream.write_all(b"pong!").unwrap();
            })
        };

        let kill = Arc::clone(&kill_client);
        let client = thread::spawn(move || {
            let tcp = TcpStream::connect(addr).unwrap();
            let result = connect_mse(
                PeerStream::plain(tcp),
                &info_hash,
                &client_hs,
                EncryptionMode::Prefer,
                &kill,
                &stop,
            )
            .unwrap();
            assert!(result.encrypted);
            let mut stream = result.stream;
            let mut hs = [0u8; BT_HANDSHAKE_LEN];
            stream.read_exact(&mut hs).unwrap();
            assert_eq!(hs, server_hs);
            stream.write_all(b"ping!").unwrap();
            let mut reply = [0u8; 5];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"pong!");
        });
        client.join().unwrap();
        server.join().unwrap();
        assert!(!kill_client.is_active());
        assert!(!kill_server.is_active());
    }

    #[test]
    fn handshake_rejects_wrong_info_hash_and_bad_rewrites() {
        let info_hash = [0x11u8; 20];
        let other = [0x22u8; 20];
        let hs = build_bt_handshake(&info_hash, b"-HT0100-0123456789ab", true, true);
        assert_eq!(
            validate_bt_handshake(&hs, &info_hash).unwrap(),
            *b"-HT0100-0123456789ab"
        );
        assert!(validate_bt_handshake(&hs, &other).is_err());
        let mut bad = hs;
        bad[0] = 18;
        assert!(validate_bt_handshake(&bad, &info_hash).is_err());

        // Require mode fails cleanly if a plaintext listener closes immediately.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let closer = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            drop(sock);
        });
        let kill = Arc::new(Killswitch::new());
        let stop = AtomicBool::new(false);
        let tcp = TcpStream::connect(addr).unwrap();
        let err = connect_mse(
            PeerStream::plain(tcp),
            &info_hash,
            &hs,
            EncryptionMode::Require,
            &kill,
            &stop,
        )
        .err()
        .unwrap();
        assert!(err.contains("MSE"));
        closer.join().unwrap();
    }
}
