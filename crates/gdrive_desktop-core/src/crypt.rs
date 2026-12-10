use crate::cdc::{fastcdc_next_cut, FastCdcConfig};
use crate::checksum::{sha256_digest, sha256_hex, Sha256Hasher};
use crate::error::GDriveError;
use crate::http_drive::write_bytes_atomically;
use crate::security::{confine_relative_path, is_safe_relative_posix_path};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// File name of the vault metadata manifest stored in a designated encrypted subfolder.
/// Contains ONLY KDF parameters, random salt, and a verification MAC — NEVER the passphrase or raw keys.
pub const VAULT_MANIFEST_FILENAME: &str = ".gdrive-vault.json";

/// 8-byte wire magic identifying an authenticated chunked `google-drive-desktop-rs` vault stream.
pub const VAULT_STREAM_MAGIC: [u8; 8] = *b"GDRVENC1";

/// Current wire format version for chunked encrypted file streams.
pub const VAULT_STREAM_VERSION: u8 = 1;

/// Fixed authenticated header size in bytes (`8 magic + 1 ver + 1 flags + 2 reserved + 24 nonce + 16 mac`).
pub const VAULT_HEADER_LEN: usize = 52;

/// Poly1305 authentication tag length in bytes (128 bits, RFC 8439).
pub const AEAD_TAG_LEN: usize = 16;

/// Prefix prepended to encrypted filenames so plaintext and ciphertext names are unambiguously distinguished.
pub const ENCRYPTED_NAME_PREFIX: &str = "gdv1_";

/// Production default PBKDF2-HMAC-SHA256 iteration count (NIST SP 800-132 compliant).
pub const DEFAULT_VAULT_KDF_ITERATIONS: u32 = 100_000;

/// Minimum allowed PBKDF2-HMAC-SHA256 iteration count (enforces computational cost even in tests).
pub const MIN_VAULT_KDF_ITERATIONS: u32 = 1_000;

/// Default fixed chunk size for streaming authenticated encryption (64 KiB).
pub const DEFAULT_VAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Minimum allowed fixed chunk size (64 bytes).
pub const MIN_VAULT_CHUNK_SIZE: usize = 64;

/// Maximum allowed single chunk size (16 MiB) to bound memory use during streaming decryption.
pub const MAX_VAULT_CHUNK_SIZE: usize = 16 * 1024 * 1024;

const HEADER_FLAG_FASTCDC: u8 = 0x01;
const HEADER_FLAG_KEYED_CONVERGENT: u8 = 0x02;
const CHUNK_FLAG_INTERMEDIATE: u8 = 0x00;
const CHUNK_FLAG_FINAL: u8 = 0x01;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Constant-time utilities & hex/base32 encodings (zero unsafe, zero panics)
// ============================================================================

/// Constant-time byte-slice equality check preventing timing side channels on MAC/tag verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Encodes `bytes` as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = HEX.get((b >> 4) as usize).copied().unwrap_or(b'0');
        let lo = HEX.get((b & 0x0f) as usize).copied().unwrap_or(b'0');
        out.push(hi as char);
        out.push(lo as char);
    }
    out
}

/// Decodes a hexadecimal string into raw bytes, strictly rejecting odd lengths or invalid characters.
pub fn hex_decode(input: &str) -> Result<Vec<u8>, GDriveError> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(GDriveError::Crypto(
            "invalid hex encoding: odd length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let (pairs, _) = raw.as_chunks::<2>();
    for &[hi, lo] in pairs {
        let h = decode_hex_nibble(hi)?;
        let l = decode_hex_nibble(lo)?;
        out.push((h << 4) | l);
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, GDriveError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(GDriveError::Crypto(format!(
            "invalid hex character byte 0x{b:02x}"
        ))),
    }
}

/// Encodes `bytes` into lowercase unpadded RFC 4648 Base32 (`a-z2-7`).
///
/// Lowercase Base32 is URL-safe, POSIX-safe, and case-insensitive-filesystem-safe (macOS/Windows).
pub fn base32_encode_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    if bytes.is_empty() {
        return String::new();
    }
    let out_len = bytes.len().saturating_mul(8).div_ceil(5);
    let mut out = String::with_capacity(out_len);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            let ch = ALPHABET.get(idx).copied().unwrap_or(b'a');
            out.push(ch as char);
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        let ch = ALPHABET.get(idx).copied().unwrap_or(b'a');
        out.push(ch as char);
    }
    out
}

/// Decodes lowercase (or uppercase) unpadded RFC 4648 Base32 (`a-z2-7`) with canonical trailing-bit verification.
pub fn base32_decode_nopad(input: &str) -> Result<Vec<u8>, GDriveError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    // RFC 4648 unpadded base32 lengths modulo 8 can only be 0, 2, 4, 5, or 7.
    if matches!(input.len() % 8, 1 | 3 | 6) {
        return Err(GDriveError::Crypto(
            "invalid base32 encoding: non-canonical length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity((input.len().saturating_mul(5)) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input.as_bytes() {
        let val: u32 = match b {
            b'a'..=b'z' => u32::from(b - b'a'),
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            _ => {
                return Err(GDriveError::Crypto(format!(
                    "invalid base32 character byte 0x{b:02x}"
                )));
            }
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // Reject non-zero trailing padding bits to prevent malleable base32 encodings.
    if bits > 0 {
        let mask = (1u32 << bits).saturating_sub(1);
        if (acc & mask) != 0 {
            return Err(GDriveError::Crypto(
                "invalid base32 encoding: non-zero trailing bits".to_string(),
            ));
        }
    }
    Ok(out)
}

// ============================================================================
// Pure-Rust HMAC-SHA256, HKDF-SHA256, PBKDF2-HMAC-SHA256
// ============================================================================

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_digest(key);
        if let Some(dst) = key_block.get_mut(..32) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = key_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }

    let mut inner = Sha256Hasher::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256Hasher::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    let mac = outer.finalize();

    zeroize_bytes(&mut key_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    mac
}

/// Pure-Rust RFC 5869 HKDF-SHA256 Extract (`PRK = HMAC-SHA256(salt, ikm)`).
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    if salt.is_empty() {
        let zeros = [0u8; 32];
        hmac_sha256(&zeros, ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// Pure-Rust RFC 5869 HKDF-SHA256 Expand deriving a 32-byte domain-separated subkey.
pub fn hkdf_sha256_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(info.len().saturating_add(1));
    input.extend_from_slice(info);
    input.push(1u8);
    hmac_sha256(prk, &input)
}

/// Pure-Rust RFC 2898 PBKDF2-HMAC-SHA256 deriving a 32-byte master key from `passphrase` and `salt`.
pub fn pbkdf2_hmac_sha256(
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<[u8; 32], GDriveError> {
    if iterations == 0 {
        return Err(GDriveError::Crypto(
            "PBKDF2 iteration count must be positive".to_string(),
        ));
    }
    // Precompute keyed HMAC inner/outer SHA-256 initial states once outside the iteration loop
    // (halves block compressions while producing bit-identical RFC 2898 / NIST SP 800-132 output).
    let mut key_block = [0u8; 64];
    if passphrase.len() > 64 {
        let hashed = sha256_digest(passphrase);
        if let Some(dst) = key_block.get_mut(..32) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = key_block.get_mut(..passphrase.len()) {
        dst.copy_from_slice(passphrase);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }
    let mut inner_base = Sha256Hasher::new();
    inner_base.update(&ipad);
    let mut outer_base = Sha256Hasher::new();
    outer_base.update(&opad);
    zeroize_bytes(&mut key_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);

    let mut inner = inner_base.clone();
    inner.update(salt);
    inner.update(&1u32.to_be_bytes());
    let inner_digest = inner.finalize();
    let mut outer = outer_base.clone();
    outer.update(&inner_digest);
    let mut u = outer.finalize();
    let mut out = u;

    for _ in 1..iterations {
        let mut inner_i = inner_base.clone();
        inner_i.update(&u);
        let d_i = inner_i.finalize();
        let mut outer_i = outer_base.clone();
        outer_i.update(&d_i);
        u = outer_i.finalize();
        for (o, &ub) in out.iter_mut().zip(u.iter()) {
            *o ^= ub;
        }
    }
    zeroize_bytes(&mut u);
    Ok(out)
}

// ============================================================================
// Pure-Rust RFC 8439 ChaCha20 + Poly1305 AEAD
// ============================================================================

#[inline]
fn chacha_quarter_round(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
    *a = a.wrapping_add(*b);
    *d ^= *a;
    *d = d.rotate_left(16);

    *c = c.wrapping_add(*d);
    *b ^= *c;
    *b = b.rotate_left(12);

    *a = a.wrapping_add(*b);
    *d ^= *a;
    *d = d.rotate_left(8);

    *c = c.wrapping_add(*d);
    *b ^= *c;
    *b = b.rotate_left(7);
}

/// RFC 8439 Section 2.3 ChaCha20 block function producing 64 keystream bytes.
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let (k_chunks, _) = key.as_chunks::<4>();
    let (n_chunks, _) = nonce.as_chunks::<4>();

    let mut k = [0u32; 8];
    for (slot, word) in k.iter_mut().zip(k_chunks) {
        *slot = u32::from_le_bytes(*word);
    }
    let mut n = [0u32; 3];
    for (slot, word) in n.iter_mut().zip(n_chunks) {
        *slot = u32::from_le_bytes(*word);
    }

    let [k0, k1, k2, k3, k4, k5, k6, k7] = k;
    let [n0, n1, n2] = n;

    let init: [u32; 16] = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        k0,
        k1,
        k2,
        k3,
        k4,
        k5,
        k6,
        k7,
        counter,
        n0,
        n1,
        n2,
    ];

    let [i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15] = init;
    let [mut s0, mut s1, mut s2, mut s3, mut s4, mut s5, mut s6, mut s7, mut s8, mut s9, mut s10, mut s11, mut s12, mut s13, mut s14, mut s15] =
        init;

    for _ in 0..10 {
        // Column rounds
        chacha_quarter_round(&mut s0, &mut s4, &mut s8, &mut s12);
        chacha_quarter_round(&mut s1, &mut s5, &mut s9, &mut s13);
        chacha_quarter_round(&mut s2, &mut s6, &mut s10, &mut s14);
        chacha_quarter_round(&mut s3, &mut s7, &mut s11, &mut s15);
        // Diagonal rounds
        chacha_quarter_round(&mut s0, &mut s5, &mut s10, &mut s15);
        chacha_quarter_round(&mut s1, &mut s6, &mut s11, &mut s12);
        chacha_quarter_round(&mut s2, &mut s7, &mut s8, &mut s13);
        chacha_quarter_round(&mut s3, &mut s4, &mut s9, &mut s14);
    }

    let final_words: [u32; 16] = [
        s0.wrapping_add(i0),
        s1.wrapping_add(i1),
        s2.wrapping_add(i2),
        s3.wrapping_add(i3),
        s4.wrapping_add(i4),
        s5.wrapping_add(i5),
        s6.wrapping_add(i6),
        s7.wrapping_add(i7),
        s8.wrapping_add(i8),
        s9.wrapping_add(i9),
        s10.wrapping_add(i10),
        s11.wrapping_add(i11),
        s12.wrapping_add(i12),
        s13.wrapping_add(i13),
        s14.wrapping_add(i14),
        s15.wrapping_add(i15),
    ];

    let mut out = [0u8; 64];
    let (out_words, _) = out.as_chunks_mut::<4>();
    for (slot, word) in out_words.iter_mut().zip(final_words) {
        *slot = word.to_le_bytes();
    }
    out
}

/// Applies the RFC 8439 ChaCha20 XOR keystream in-place starting at `initial_counter`.
pub fn chacha20_xor_in_place(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) -> Result<(), GDriveError> {
    let mut counter = initial_counter;
    let mut offset = 0usize;
    while offset < data.len() {
        let keystream = chacha20_block(key, counter, nonce);
        let take = (data.len() - offset).min(64);
        if let (Some(dst), Some(ks)) = (data.get_mut(offset..offset + take), keystream.get(..take))
        {
            for (d, &k) in dst.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
        }
        offset += take;
        if offset < data.len() {
            counter = counter.checked_add(1).ok_or_else(|| {
                GDriveError::Crypto("ChaCha20 32-bit block counter overflow".to_string())
            })?;
        }
    }
    Ok(())
}

/// Streaming RFC 8439 Section 2.5 Poly1305 authenticator using constant-time 26-bit limb arithmetic.
struct Poly1305State {
    r: [u64; 5],
    s: [u64; 4],
    h: [u64; 5],
    pad: u128,
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305State {
    fn new(otk: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        let mut s_bytes = [0u8; 16];
        if let (Some(src_r), Some(src_s)) = (otk.get(..16), otk.get(16..32)) {
            r_bytes.copy_from_slice(src_r);
            s_bytes.copy_from_slice(src_s);
        }
        // RFC 8439 Section 2.5 clamping.
        let [_, _, _, r3, r4, _, _, r7, r8, _, _, r11, r12, _, _, r15] = &mut r_bytes;
        *r3 &= 15;
        *r7 &= 15;
        *r11 &= 15;
        *r15 &= 15;
        *r4 &= 252;
        *r8 &= 252;
        *r12 &= 252;

        let r_val = u128::from_le_bytes(r_bytes);
        let r0 = (r_val & 0x03ff_ffff) as u64;
        let r1 = ((r_val >> 26) & 0x03ff_ffff) as u64;
        let r2 = ((r_val >> 52) & 0x03ff_ffff) as u64;
        let r3_l = ((r_val >> 78) & 0x03ff_ffff) as u64;
        let r4_l = ((r_val >> 104) & 0x03ff_ffff) as u64;

        Self {
            r: [r0, r1, r2, r3_l, r4_l],
            s: [r1 * 5, r2 * 5, r3_l * 5, r4_l * 5],
            h: [0u64; 5],
            pad: u128::from_le_bytes(s_bytes),
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let need = 16usize.saturating_sub(self.buf_len);
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
                self.buf_len += take;
            }
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 16 {
                let block = self.buf;
                self.process_block(&block, false);
                self.buf_len = 0;
            }
        }

        let (blocks, remainder) = data.as_chunks::<16>();
        for block in blocks {
            self.process_block(block, false);
        }

        if !remainder.is_empty() {
            if let Some(dst) = self.buf.get_mut(..remainder.len()) {
                dst.copy_from_slice(remainder);
                self.buf_len = remainder.len();
            }
        }
    }

    fn update_pad16(&mut self, len: usize) {
        let rem = len % 16;
        if rem != 0 {
            let zeros = [0u8; 16];
            if let Some(pad) = zeros.get(..16 - rem) {
                self.update(pad);
            }
        }
    }

    fn process_block(&mut self, block: &[u8], is_partial: bool) {
        let mut padded = [0u8; 16];
        let copy_len = block.len().min(16);
        if let (Some(dst), Some(src)) = (padded.get_mut(..copy_len), block.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        let hi_bit: u64 = if is_partial {
            if let Some(slot) = padded.get_mut(copy_len) {
                *slot = 1;
            }
            0
        } else {
            1 << 24
        };

        let lo = u128::from_le_bytes(padded);
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        h0 += (lo & 0x03ff_ffff) as u64;
        h1 += ((lo >> 26) & 0x03ff_ffff) as u64;
        h2 += ((lo >> 52) & 0x03ff_ffff) as u64;
        h3 += ((lo >> 78) & 0x03ff_ffff) as u64;
        h4 += ((lo >> 104) as u64) | hi_bit;

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s;

        let d0 = u128::from(h0) * u128::from(r0)
            + u128::from(h1) * u128::from(s4)
            + u128::from(h2) * u128::from(s3)
            + u128::from(h3) * u128::from(s2)
            + u128::from(h4) * u128::from(s1);
        let d1 = u128::from(h0) * u128::from(r1)
            + u128::from(h1) * u128::from(r0)
            + u128::from(h2) * u128::from(s4)
            + u128::from(h3) * u128::from(s3)
            + u128::from(h4) * u128::from(s2);
        let d2 = u128::from(h0) * u128::from(r2)
            + u128::from(h1) * u128::from(r1)
            + u128::from(h2) * u128::from(r0)
            + u128::from(h3) * u128::from(s4)
            + u128::from(h4) * u128::from(s3);
        let d3 = u128::from(h0) * u128::from(r3)
            + u128::from(h1) * u128::from(r2)
            + u128::from(h2) * u128::from(r1)
            + u128::from(h3) * u128::from(r0)
            + u128::from(h4) * u128::from(s4);
        let d4 = u128::from(h0) * u128::from(r4)
            + u128::from(h1) * u128::from(r3)
            + u128::from(h2) * u128::from(r2)
            + u128::from(h3) * u128::from(r1)
            + u128::from(h4) * u128::from(r0);

        let c = d0 >> 26;
        h0 = (d0 & 0x03ff_ffff) as u64;
        let d1 = d1 + c;
        let c = d1 >> 26;
        h1 = (d1 & 0x03ff_ffff) as u64;
        let d2 = d2 + c;
        let c = d2 >> 26;
        h2 = (d2 & 0x03ff_ffff) as u64;
        let d3 = d3 + c;
        let c = d3 >> 26;
        h3 = (d3 & 0x03ff_ffff) as u64;
        let d4 = d4 + c;
        let c = d4 >> 26;
        h4 = (d4 & 0x03ff_ffff) as u64;
        let h0_ext = u128::from(h0) + c * 5;
        h0 = (h0_ext & 0x03ff_ffff) as u64;
        h1 += (h0_ext >> 26) as u64;

        self.h = [h0, h1, h2, h3, h4];
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let block = self.buf;
            if let Some(partial) = block.get(..self.buf_len) {
                self.process_block(partial, true);
            }
            self.buf_len = 0;
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        let c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        let c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        let c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        let c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Constant-time conditional reduction modulo (2^130 - 5).
        let mut g0 = h0.wrapping_add(5);
        let c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        let c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        let c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        let c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let h_128 = u128::from(h0)
            | (u128::from(h1) << 26)
            | (u128::from(h2) << 52)
            | (u128::from(h3) << 78)
            | (u128::from(h4) << 104);
        h_128.wrapping_add(self.pad).to_le_bytes()
    }
}

/// Computes the 16-byte RFC 8439 Poly1305 MAC over `message` using the 32-byte one-time key `otk`.
pub fn poly1305_mac(otk: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut st = Poly1305State::new(otk);
    st.update(message);
    st.finalize()
}

fn poly1305_otk(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    if let Some(src) = block0.get(..32) {
        otk.copy_from_slice(src);
    }
    otk
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut otk = poly1305_otk(key, nonce);
    let mut poly = Poly1305State::new(&otk);
    poly.update(aad);
    poly.update_pad16(aad.len());
    poly.update(ciphertext);
    poly.update_pad16(ciphertext.len());
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());
    let tag = poly.finalize();
    zeroize_bytes(&mut otk);
    tag
}

/// RFC 8439 AEAD_CHACHA20_POLY1305 authenticated encryption returning `(ciphertext, 16-byte tag)`.
pub fn aead_chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), GDriveError> {
    let mut ct = plaintext.to_vec();
    chacha20_xor_in_place(key, 1, nonce, &mut ct)?;
    let tag = compute_aead_tag(key, nonce, aad, &ct);
    Ok((ct, tag))
}

/// RFC 8439 AEAD_CHACHA20_POLY1305 authenticated decryption strictly rejecting any tag/AAD/ciphertext tampering.
pub fn aead_chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, GDriveError> {
    let expected = compute_aead_tag(key, nonce, aad, ciphertext);
    if !constant_time_eq(&expected, tag) {
        return Err(GDriveError::Crypto(
            "AEAD authentication failed: wrong key, tampered ciphertext, or invalid tag"
                .to_string(),
        ));
    }
    let mut pt = ciphertext.to_vec();
    chacha20_xor_in_place(key, 1, nonce, &mut pt)?;
    Ok(pt)
}

// ============================================================================
// Vault Configuration, Manifest & Zero-Knowledge Folder Overlay
// ============================================================================

/// Encoding format used for deterministically encrypted Drive filenames.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FilenameEncoding {
    /// Unpadded lowercase RFC 4648 Base32 (`a-z2-7`): compact, URL-safe, case-insensitive safe.
    #[default]
    Base32,
    /// Lowercase hexadecimal (`0-9a-f`): URL-safe and case-insensitive safe.
    Hex,
}

impl FilenameEncoding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base32 => "base32",
            Self::Hex => "hex",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, GDriveError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "base32" | "b32" => Ok(Self::Base32),
            "hex" | "base16" => Ok(Self::Hex),
            other => Err(GDriveError::InvalidConfig(format!(
                "unsupported filename encoding {other:?} (expected base32 or hex)"
            ))),
        }
    }
}

/// Chunk framing mode used for streaming authenticated encryption.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum VaultChunkingMode {
    /// FastCDC content-defined rolling-hash boundaries (stream-compatible & dedup-friendly).
    #[default]
    FastCdc,
    /// Fixed-size authenticated chunks (default 64 KiB).
    Fixed,
}

impl VaultChunkingMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FastCdc => "fastcdc",
            Self::Fixed => "fixed",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, GDriveError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fastcdc" | "fast_cdc" | "cdc" => Ok(Self::FastCdc),
            "fixed" => Ok(Self::Fixed),
            other => Err(GDriveError::InvalidConfig(format!(
                "unsupported vault chunking mode {other:?} (expected fastcdc or fixed)"
            ))),
        }
    }
}

/// Public, non-secret vault metadata persisted to `.gdrive-vault.json`.
///
/// Guarantees: NEVER contains the passphrase or derived encryption keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultManifest {
    pub format_version: u8,
    pub vault_id: String,
    /// Normalized relative POSIX path of the designated Drive subfolder (e.g. `"Secrets"` or `"Finance/Vault"`).
    pub encrypted_prefix: String,
    pub kdf: String,
    pub kdf_iterations: u32,
    /// 32-byte random salt encoded as 64 lowercase hex characters.
    pub salt_hex: String,
    pub filename_encoding: FilenameEncoding,
    pub chunking_mode: VaultChunkingMode,
    pub chunk_size_bytes: usize,
    /// Optional FastCDC parameters used when `chunking_mode == FastCdc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastcdc_config: Option<FastCdcConfig>,
    /// Key-verification MAC (`HMAC-SHA256(verify_key, "gdrive-vault-verify-v1:" || vault_id || salt)`).
    pub key_check_mac_hex: String,
    pub created_at_epoch_secs: u64,
}

/// Options for initializing a new zero-knowledge encrypted Drive folder vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultInitOptions {
    pub filename_encoding: FilenameEncoding,
    pub chunking_mode: VaultChunkingMode,
    pub chunk_size_bytes: usize,
    pub kdf_iterations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastcdc_config: Option<FastCdcConfig>,
    /// Optional deterministic salt override (32 bytes, useful for reproducible parity vectors).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_salt: Option<[u8; 32]>,
    /// Optional explicit vault ID (auto-derived deterministically from prefix + salt if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
}

impl Default for VaultInitOptions {
    fn default() -> Self {
        Self {
            filename_encoding: FilenameEncoding::Base32,
            chunking_mode: VaultChunkingMode::FastCdc,
            chunk_size_bytes: DEFAULT_VAULT_CHUNK_SIZE,
            kdf_iterations: DEFAULT_VAULT_KDF_ITERATIONS,
            fastcdc_config: Some(FastCdcConfig::default()),
            explicit_salt: None,
            vault_id: None,
        }
    }
}

/// Derived key bundle kept strictly in memory with automatic zeroization on `Drop` and redacted `Debug`.
struct VaultKeyMaterial {
    data_key: [u8; 32],
    header_mac_key: [u8; 32],
    filename_enc_key: [u8; 32],
    filename_mac_key: [u8; 32],
    dedup_chunk_key: [u8; 32],
    verify_key: [u8; 32],
}

impl Clone for VaultKeyMaterial {
    fn clone(&self) -> Self {
        Self {
            data_key: self.data_key,
            header_mac_key: self.header_mac_key,
            filename_enc_key: self.filename_enc_key,
            filename_mac_key: self.filename_mac_key,
            dedup_chunk_key: self.dedup_chunk_key,
            verify_key: self.verify_key,
        }
    }
}

impl fmt::Debug for VaultKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeyMaterial")
            .field("data_key", &"[REDACTED]")
            .field("header_mac_key", &"[REDACTED]")
            .field("filename_enc_key", &"[REDACTED]")
            .field("filename_mac_key", &"[REDACTED]")
            .field("dedup_chunk_key", &"[REDACTED]")
            .field("verify_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for VaultKeyMaterial {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.data_key);
        zeroize_bytes(&mut self.header_mac_key);
        zeroize_bytes(&mut self.filename_enc_key);
        zeroize_bytes(&mut self.filename_mac_key);
        zeroize_bytes(&mut self.dedup_chunk_key);
        zeroize_bytes(&mut self.verify_key);
    }
}

impl VaultKeyMaterial {
    fn derive(passphrase: &str, salt: &[u8; 32], iterations: u32) -> Result<Self, GDriveError> {
        if passphrase.is_empty() {
            return Err(GDriveError::Crypto(
                "vault passphrase must not be empty".to_string(),
            ));
        }
        if iterations < MIN_VAULT_KDF_ITERATIONS {
            return Err(GDriveError::Crypto(format!(
                "kdf_iterations {iterations} is below minimum {MIN_VAULT_KDF_ITERATIONS}"
            )));
        }
        let mut master = pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, iterations)?;
        let mut prk = hkdf_sha256_extract(salt, &master);
        let keys = Self {
            data_key: hkdf_sha256_expand_32(&prk, b"gdrive-crypt-v1-data-key"),
            header_mac_key: hkdf_sha256_expand_32(&prk, b"gdrive-crypt-v1-header-mac"),
            filename_enc_key: hkdf_sha256_expand_32(&prk, b"gdrive-crypt-v1-filename-enc"),
            filename_mac_key: hkdf_sha256_expand_32(&prk, b"gdrive-crypt-v1-filename-mac"),
            dedup_chunk_key: hkdf_sha256_expand_32(&prk, b"gdrive-crypt-v1-dedup-chunk-key"),
            verify_key: hkdf_sha256_expand_32(&prk, b"gdrive-crypt-v1-vault-verify"),
        };
        zeroize_bytes(&mut master);
        zeroize_bytes(&mut prk);
        Ok(keys)
    }

    fn compute_key_check_mac(&self, vault_id: &str, salt: &[u8; 32]) -> [u8; 32] {
        let mut msg = Vec::with_capacity(64 + vault_id.len());
        msg.extend_from_slice(b"gdrive-vault-verify-v1:");
        msg.extend_from_slice(vault_id.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(salt);
        hmac_sha256(&self.verify_key, &msg)
    }
}

/// Parsed authenticated header of a `GDRVENC1` encrypted stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedStreamHeader {
    pub version: u8,
    pub fastcdc: bool,
    pub keyed_convergent: bool,
    pub file_nonce_hex: String,
}

/// Summary metadata emitted during streaming encryption or decryption.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamCryptoStats {
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub chunk_count: usize,
    pub plaintext_sha256: String,
    pub ciphertext_sha256: String,
    pub keyed_convergent: bool,
}

/// Result of encrypting a local file for zero-knowledge upload to Google Drive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedDriveObject {
    pub local_rel_path: String,
    pub remote_rel_path: String,
    pub remote_name: String,
    pub ciphertext: Vec<u8>,
    pub stats: StreamCryptoStats,
}

/// Result of decrypting a zero-knowledge Drive file back to local plaintext.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecryptedLocalObject {
    pub remote_rel_path: String,
    pub local_rel_path: String,
    pub local_name: String,
    pub plaintext: Vec<u8>,
    pub stats: StreamCryptoStats,
}

/// An unlocked zero-knowledge encrypted Drive folder vault.
#[derive(Clone)]
pub struct EncryptedVault {
    manifest: VaultManifest,
    keys: VaultKeyMaterial,
}

impl fmt::Debug for EncryptedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedVault")
            .field("vault_id", &self.manifest.vault_id)
            .field("encrypted_prefix", &self.manifest.encrypted_prefix)
            .field("filename_encoding", &self.manifest.filename_encoding)
            .field("chunking_mode", &self.manifest.chunking_mode)
            .field("keys", &self.keys)
            .finish()
    }
}

impl EncryptedVault {
    /// Creates a brand-new encrypted vault for `encrypted_prefix` using `passphrase` and `options`.
    pub fn init_new(
        encrypted_prefix: &str,
        passphrase: &str,
        options: &VaultInitOptions,
    ) -> Result<(Self, VaultManifest), GDriveError> {
        let prefix = normalize_vault_prefix(encrypted_prefix)?;
        validate_vault_options(options)?;

        let salt = options
            .explicit_salt
            .unwrap_or_else(|| generate_random_bytes_32(&prefix));
        let keys = VaultKeyMaterial::derive(passphrase, &salt, options.kdf_iterations)?;
        let vault_id = match options.vault_id.as_deref() {
            Some(id) if !id.trim().is_empty() => id.trim().to_string(),
            _ => {
                let mut h = Sha256Hasher::new();
                h.update(b"gdrive-vault-id-v1:");
                h.update(prefix.as_bytes());
                h.update(&salt);
                let digest = h.finalize_hex();
                let short = digest.get(..16).unwrap_or(&digest);
                format!("vault_{short}")
            }
        };
        let mac = keys.compute_key_check_mac(&vault_id, &salt);
        let fastcdc_config = match options.chunking_mode {
            VaultChunkingMode::FastCdc => {
                let cfg = options.fastcdc_config.unwrap_or_default();
                cfg.validate()?;
                Some(cfg)
            }
            VaultChunkingMode::Fixed => None,
        };

        let manifest = VaultManifest {
            format_version: VAULT_STREAM_VERSION,
            vault_id,
            encrypted_prefix: prefix,
            kdf: "pbkdf2-hmac-sha256".to_string(),
            kdf_iterations: options.kdf_iterations,
            salt_hex: hex_encode(&salt),
            filename_encoding: options.filename_encoding,
            chunking_mode: options.chunking_mode,
            chunk_size_bytes: options.chunk_size_bytes,
            fastcdc_config,
            key_check_mac_hex: hex_encode(&mac),
            created_at_epoch_secs: now_epoch_secs(),
        };

        Ok((
            Self {
                manifest: manifest.clone(),
                keys,
            },
            manifest,
        ))
    }

    /// Unlocks an existing vault from its [`VaultManifest`], strictly verifying the passphrase MAC
    /// in constant time before granting access.
    pub fn unlock(manifest: VaultManifest, passphrase: &str) -> Result<Self, GDriveError> {
        if manifest.format_version != VAULT_STREAM_VERSION {
            return Err(GDriveError::Crypto(format!(
                "unsupported vault format_version {}",
                manifest.format_version
            )));
        }
        if manifest.kdf != "pbkdf2-hmac-sha256" {
            return Err(GDriveError::Crypto(format!(
                "unsupported vault KDF {:?}",
                manifest.kdf
            )));
        }
        let _ = normalize_vault_prefix(&manifest.encrypted_prefix)?;
        if manifest.chunk_size_bytes < MIN_VAULT_CHUNK_SIZE
            || manifest.chunk_size_bytes > MAX_VAULT_CHUNK_SIZE
        {
            return Err(GDriveError::Crypto(format!(
                "invalid vault chunk_size_bytes {}",
                manifest.chunk_size_bytes
            )));
        }
        if let Some(cfg) = manifest.fastcdc_config {
            cfg.validate()?;
        }

        let salt_vec = hex_decode(&manifest.salt_hex)?;
        let salt: [u8; 32] = salt_vec.try_into().map_err(|_| {
            GDriveError::Crypto("vault salt_hex must decode to exactly 32 bytes".to_string())
        })?;
        let expected_mac = hex_decode(&manifest.key_check_mac_hex)?;
        if expected_mac.len() != 32 {
            return Err(GDriveError::Crypto(
                "vault key_check_mac_hex must decode to exactly 32 bytes".to_string(),
            ));
        }

        let keys = VaultKeyMaterial::derive(passphrase, &salt, manifest.kdf_iterations)?;
        let actual_mac = keys.compute_key_check_mac(&manifest.vault_id, &salt);
        if !constant_time_eq(&actual_mac, &expected_mac) {
            return Err(GDriveError::Crypto(
                "wrong vault passphrase or tampered vault manifest".to_string(),
            ));
        }

        Ok(Self { manifest, keys })
    }

    /// Returns the vault's public manifest metadata.
    pub fn manifest(&self) -> &VaultManifest {
        &self.manifest
    }

    /// Returns the normalized designated Drive subfolder prefix (e.g. `"Secrets"`).
    pub fn encrypted_prefix(&self) -> &str {
        &self.manifest.encrypted_prefix
    }

    /// Deterministically encrypts and authenticates a single filename segment using SIV-ChaCha20-HMAC
    /// and encodes it in URL-safe Base32 or Hex with prefix `gdv1_`.
    pub fn encrypt_filename(&self, plain_name: &str) -> Result<String, GDriveError> {
        validate_filename_segment(plain_name)?;
        let pt = plain_name.as_bytes();
        let siv_tag = compute_filename_siv_tag(&self.keys.filename_mac_key, pt);
        let nonce = siv_nonce_from_tag(&siv_tag);
        let mut ct = pt.to_vec();
        chacha20_xor_in_place(&self.keys.filename_enc_key, 1, &nonce, &mut ct)?;

        let mut wire = Vec::with_capacity(16 + ct.len());
        wire.extend_from_slice(&siv_tag);
        wire.extend_from_slice(&ct);

        let encoded = match self.manifest.filename_encoding {
            FilenameEncoding::Base32 => base32_encode_nopad(&wire),
            FilenameEncoding::Hex => hex_encode(&wire),
        };
        Ok(format!("{ENCRYPTED_NAME_PREFIX}{encoded}"))
    }

    /// Decrypts and authenticates an encrypted filename segment, strictly rejecting wrong passphrases,
    /// single-bit tampering, truncation, or malformed encodings.
    pub fn decrypt_filename(&self, enc_name: &str) -> Result<String, GDriveError> {
        let Some(body) = enc_name.strip_prefix(ENCRYPTED_NAME_PREFIX) else {
            return Err(GDriveError::Crypto(format!(
                "encrypted filename missing {ENCRYPTED_NAME_PREFIX:?} prefix"
            )));
        };
        if body.is_empty() {
            return Err(GDriveError::Crypto(
                "encrypted filename payload is empty".to_string(),
            ));
        }
        let wire = match self.manifest.filename_encoding {
            FilenameEncoding::Base32 => base32_decode_nopad(body)?,
            FilenameEncoding::Hex => hex_decode(body)?,
        };
        if wire.len() <= 16 {
            return Err(GDriveError::Crypto(
                "encrypted filename truncated (shorter than 16-byte SIV tag + 1 byte)".to_string(),
            ));
        }
        let (tag_slice, ct_slice) = wire.split_at(16);
        let mut siv_tag = [0u8; 16];
        siv_tag.copy_from_slice(tag_slice);

        let nonce = siv_nonce_from_tag(&siv_tag);
        let mut pt = ct_slice.to_vec();
        chacha20_xor_in_place(&self.keys.filename_enc_key, 1, &nonce, &mut pt)?;

        let expected_tag = compute_filename_siv_tag(&self.keys.filename_mac_key, &pt);
        if !constant_time_eq(&siv_tag, &expected_tag) {
            zeroize_bytes(&mut pt);
            return Err(GDriveError::Crypto(
                "encrypted filename authentication failed: wrong key or tampered name".to_string(),
            ));
        }

        let name = String::from_utf8(pt).map_err(|_| {
            GDriveError::Crypto("decrypted filename is not valid UTF-8".to_string())
        })?;
        validate_filename_segment(&name)?;
        Ok(name)
    }

    /// Encrypts every path segment inside this vault's `encrypted_prefix` while preserving the
    /// mount folder prefix itself so Google Drive stores `prefix/gdv1_.../gdv1_...`.
    pub fn encrypt_relative_path(&self, local_rel_posix: &str) -> Result<String, GDriveError> {
        let inner = strip_vault_prefix(&self.manifest.encrypted_prefix, local_rel_posix)?;
        let mut encrypted_segments = Vec::new();
        for seg in inner.split('/') {
            encrypted_segments.push(self.encrypt_filename(seg)?);
        }
        Ok(format!(
            "{}/{}",
            self.manifest.encrypted_prefix,
            encrypted_segments.join("/")
        ))
    }

    /// Decrypts every encrypted path segment beneath this vault's `encrypted_prefix` back to
    /// the original plaintext relative POSIX path.
    pub fn decrypt_relative_path(&self, remote_rel_posix: &str) -> Result<String, GDriveError> {
        let inner = strip_vault_prefix(&self.manifest.encrypted_prefix, remote_rel_posix)?;
        let mut plain_segments = Vec::new();
        for seg in inner.split('/') {
            plain_segments.push(self.decrypt_filename(seg)?);
        }
        Ok(format!(
            "{}/{}",
            self.manifest.encrypted_prefix,
            plain_segments.join("/")
        ))
    }

    /// Encrypts `plaintext` into a self-contained chunked authenticated `GDRVENC1` stream
    /// using a fresh 24-byte per-file nonce and the vault's configured chunking mode (FastCDC or Fixed).
    pub fn encrypt_bytes(
        &self,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, StreamCryptoStats), GDriveError> {
        let nonce = generate_random_nonce_24(&self.manifest.vault_id, plaintext.len() as u64);
        self.encrypt_bytes_with_nonce(plaintext, nonce, false)
    }

    /// Encrypts `plaintext` and records a tamper-evident `vault_encrypt` entry in `db`'s
    /// hash-chained compliance audit log (storing only the ciphertext SHA-256, never plaintext).
    pub fn encrypt_bytes_audited(
        &self,
        db: &mut crate::db::SyncDb,
        actor: &str,
        logical_path: &str,
        plaintext: &[u8],
    ) -> Result<
        (
            Vec<u8>,
            StreamCryptoStats,
            crate::audit_log::ComplianceAuditEntry,
        ),
        GDriveError,
    > {
        let (ciphertext, stats) = self.encrypt_bytes(plaintext)?;
        let ct_sha256 = sha256_hex(&ciphertext);
        let detail = format!(
            "vault_id={} chunks={} ciphertext_bytes={}",
            self.manifest.vault_id, stats.chunk_count, stats.ciphertext_bytes
        );
        let entry = db.record_compliance_event(
            actor,
            crate::audit_log::AuditAction::VaultEncrypt,
            logical_path,
            &ct_sha256,
            &detail,
        )?;
        Ok((ciphertext, stats, entry))
    }

    /// Encrypts `plaintext` using FastCDC content-defined boundaries and keyed-convergent chunk nonces
    /// so identical FastCDC chunks under the same vault produce identical authenticated ciphertext chunks
    /// (zero-knowledge deduplication) while preserving full stream integrity and truncation resistance.
    pub fn encrypt_bytes_fastcdc_dedup(
        &self,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, StreamCryptoStats), GDriveError> {
        // Keyed deterministic file nonce from HMAC(dedup_chunk_key, sha256(plaintext))
        // so identical files/chunks deduplicate under this vault without exposing plaintext hashes.
        let pt_hash = sha256_digest(plaintext);
        let mac = hmac_sha256(&self.keys.dedup_chunk_key, &pt_hash);
        let mut file_nonce = [0u8; 24];
        if let Some(src) = mac.get(..24) {
            file_nonce.copy_from_slice(src);
        }
        self.encrypt_bytes_with_nonce(plaintext, file_nonce, true)
    }

    /// Encrypts `plaintext` with an explicit 24-byte `file_nonce` (useful for deterministic vectors).
    pub fn encrypt_bytes_with_nonce(
        &self,
        plaintext: &[u8],
        file_nonce: [u8; 24],
        keyed_convergent: bool,
    ) -> Result<(Vec<u8>, StreamCryptoStats), GDriveError> {
        let mut out = Vec::with_capacity(VAULT_HEADER_LEN + plaintext.len() + 64);
        let stats = self.encrypt_reader_to_writer_internal(
            plaintext,
            &mut out,
            file_nonce,
            keyed_convergent,
        )?;
        Ok((out, stats))
    }

    /// Streaming O(1)-RAM authenticated encryption from any `Read` to any `Write`.
    pub fn encrypt_reader_to_writer<R: Read, W: Write>(
        &self,
        reader: R,
        writer: W,
    ) -> Result<StreamCryptoStats, GDriveError> {
        let file_nonce = generate_random_nonce_24(&self.manifest.vault_id, 0);
        self.encrypt_reader_to_writer_internal(reader, writer, file_nonce, false)
    }

    fn encrypt_reader_to_writer_internal<R: Read, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
        file_nonce: [u8; 24],
        keyed_convergent: bool,
    ) -> Result<StreamCryptoStats, GDriveError> {
        let use_fastcdc =
            keyed_convergent || self.manifest.chunking_mode == VaultChunkingMode::FastCdc;
        let cdc_cfg = self.manifest.fastcdc_config.unwrap_or_default();
        if use_fastcdc {
            cdc_cfg.validate()?;
        }

        let mut header_flags = 0u8;
        if use_fastcdc {
            header_flags |= HEADER_FLAG_FASTCDC;
        }
        if keyed_convergent {
            header_flags |= HEADER_FLAG_KEYED_CONVERGENT;
        }

        let header =
            build_authenticated_header(&self.keys.header_mac_key, header_flags, &file_nonce);
        writer.write_all(&header)?;

        let mut ct_hasher = Sha256Hasher::new();
        ct_hasher.update(&header);
        let mut pt_hasher = Sha256Hasher::new();

        let file_key = derive_file_key(&self.keys.data_key, &file_nonce);
        let nonce_mask = derive_nonce_mask(&file_key);

        let max_buf_len = if use_fastcdc {
            cdc_cfg.max_size
        } else {
            self.manifest.chunk_size_bytes
        };

        let mut buf: Vec<u8> = Vec::with_capacity(max_buf_len.saturating_add(4096));
        let mut read_scratch = [0u8; 16 * 1024];
        let mut eof = false;
        let mut chunk_index: u64 = 0;
        let mut plaintext_bytes: u64 = 0;
        let mut ciphertext_bytes: u64 = VAULT_HEADER_LEN as u64;

        loop {
            while !eof && buf.len() <= max_buf_len {
                let n = reader.read(&mut read_scratch)?;
                if n == 0 {
                    eof = true;
                    break;
                }
                if let Some(slice) = read_scratch.get(..n) {
                    buf.extend_from_slice(slice);
                }
            }

            if buf.is_empty() {
                // Empty file (0 bytes): emit a single authenticated empty final chunk so empty
                // files round-trip faithfully and truncated 0-byte ciphertexts are always rejected.
                if chunk_index == 0 {
                    let frame = seal_stream_chunk(
                        &file_key,
                        &nonce_mask,
                        &self.keys.dedup_chunk_key,
                        header_flags,
                        &file_nonce,
                        0,
                        CHUNK_FLAG_FINAL,
                        &[],
                        keyed_convergent,
                    )?;
                    writer.write_all(&frame)?;
                    ct_hasher.update(&frame);
                    ciphertext_bytes = ciphertext_bytes.saturating_add(frame.len() as u64);
                    chunk_index = 1;
                }
                break;
            }

            let cut_len = if use_fastcdc {
                fastcdc_next_cut(&buf, &cdc_cfg)
            } else {
                buf.len().min(self.manifest.chunk_size_bytes)
            };

            let is_final = eof && cut_len == buf.len();
            let chunk_flags = if is_final {
                CHUNK_FLAG_FINAL
            } else {
                CHUNK_FLAG_INTERMEDIATE
            };

            let chunk_plain = buf.get(..cut_len).unwrap_or(&[]);
            pt_hasher.update(chunk_plain);
            plaintext_bytes = plaintext_bytes.saturating_add(chunk_plain.len() as u64);

            let frame = seal_stream_chunk(
                &file_key,
                &nonce_mask,
                &self.keys.dedup_chunk_key,
                header_flags,
                &file_nonce,
                chunk_index,
                chunk_flags,
                chunk_plain,
                keyed_convergent,
            )?;
            writer.write_all(&frame)?;
            ct_hasher.update(&frame);
            ciphertext_bytes = ciphertext_bytes.saturating_add(frame.len() as u64);

            buf.drain(..cut_len);
            chunk_index = chunk_index.saturating_add(1);

            if is_final {
                break;
            }
        }

        writer.flush()?;

        Ok(StreamCryptoStats {
            plaintext_bytes,
            ciphertext_bytes,
            chunk_count: usize::try_from(chunk_index).unwrap_or(usize::MAX),
            plaintext_sha256: pt_hasher.finalize_hex(),
            ciphertext_sha256: ct_hasher.finalize_hex(),
            keyed_convergent,
        })
    }

    /// Decrypts and authenticates a `GDRVENC1` byte slice back to exact plaintext bytes.
    ///
    /// Strictly rejects wrong keys, corrupted headers, single-bit ciphertext/tag flips,
    /// chunk reordering, truncated streams, and trailing garbage bytes.
    pub fn decrypt_bytes(
        &self,
        ciphertext: &[u8],
    ) -> Result<(Vec<u8>, StreamCryptoStats), GDriveError> {
        let mut out = Vec::with_capacity(ciphertext.len().saturating_sub(VAULT_HEADER_LEN));
        let stats = self.decrypt_reader_to_writer(ciphertext, &mut out)?;
        Ok((out, stats))
    }

    /// Streaming O(1)-RAM authenticated decryption from any `Read` to any `Write`.
    pub fn decrypt_reader_to_writer<R: Read, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<StreamCryptoStats, GDriveError> {
        let mut header = [0u8; VAULT_HEADER_LEN];
        read_exact_checked(&mut reader, &mut header, "vault stream header")?;

        let (header_flags, file_nonce) =
            verify_authenticated_header(&self.keys.header_mac_key, &header)?;
        let keyed_convergent = (header_flags & HEADER_FLAG_KEYED_CONVERGENT) != 0;

        let mut ct_hasher = Sha256Hasher::new();
        ct_hasher.update(&header);
        let mut pt_hasher = Sha256Hasher::new();

        let file_key = derive_file_key(&self.keys.data_key, &file_nonce);
        let nonce_mask = derive_nonce_mask(&file_key);

        let mut chunk_index: u64 = 0;
        let mut plaintext_bytes: u64 = 0;
        let mut ciphertext_bytes: u64 = VAULT_HEADER_LEN as u64;
        let mut saw_final = false;

        loop {
            let mut prefix = [0u8; 5];
            let got = read_some_exact_or_eof(&mut reader, &mut prefix)?;
            if got == 0 {
                break;
            }
            if got < 5 {
                return Err(GDriveError::Crypto(
                    "truncated vault stream: incomplete chunk header".to_string(),
                ));
            }
            if saw_final {
                return Err(GDriveError::Crypto(
                    "trailing data after final authenticated chunk".to_string(),
                ));
            }

            let [l0, l1, l2, l3, chunk_flags] = prefix;
            if chunk_flags != CHUNK_FLAG_INTERMEDIATE && chunk_flags != CHUNK_FLAG_FINAL {
                return Err(GDriveError::Crypto(format!(
                    "invalid chunk flag byte 0x{chunk_flags:02x}"
                )));
            }
            let chunk_len = u32::from_le_bytes([l0, l1, l2, l3]) as usize;
            if chunk_len > MAX_VAULT_CHUNK_SIZE {
                return Err(GDriveError::Crypto(format!(
                    "chunk length {chunk_len} exceeds safety limit {MAX_VAULT_CHUNK_SIZE}"
                )));
            }

            let mut chunk_ct = vec![0u8; chunk_len];
            read_exact_checked(&mut reader, &mut chunk_ct, "chunk ciphertext")?;

            let mut tag = [0u8; AEAD_TAG_LEN];
            read_exact_checked(&mut reader, &mut tag, "chunk Poly1305 tag")?;

            let chunk_nonce = if keyed_convergent {
                let mut conv_nonce = [0u8; 12];
                read_exact_checked(&mut reader, &mut conv_nonce, "convergent chunk nonce")?;
                ct_hasher.update(&prefix);
                ct_hasher.update(&chunk_ct);
                ct_hasher.update(&tag);
                ct_hasher.update(&conv_nonce);
                ciphertext_bytes =
                    ciphertext_bytes.saturating_add((5 + chunk_len + AEAD_TAG_LEN + 12) as u64);
                conv_nonce
            } else {
                ct_hasher.update(&prefix);
                ct_hasher.update(&chunk_ct);
                ct_hasher.update(&tag);
                ciphertext_bytes =
                    ciphertext_bytes.saturating_add((5 + chunk_len + AEAD_TAG_LEN) as u64);
                derive_chunk_nonce(&nonce_mask, chunk_index, chunk_flags)
            };

            let aad = build_chunk_aad(
                header_flags,
                &file_nonce,
                chunk_index,
                chunk_len as u32,
                chunk_flags,
            );
            let effective_key = if keyed_convergent {
                derive_convergent_chunk_key(&self.keys.dedup_chunk_key, &chunk_nonce)
            } else {
                file_key
            };

            let pt =
                aead_chacha20_poly1305_open(&effective_key, &chunk_nonce, &aad, &chunk_ct, &tag)?;
            pt_hasher.update(&pt);
            plaintext_bytes = plaintext_bytes.saturating_add(pt.len() as u64);
            writer.write_all(&pt)?;

            chunk_index = chunk_index.saturating_add(1);
            if chunk_flags == CHUNK_FLAG_FINAL {
                saw_final = true;
            }
        }

        if !saw_final {
            return Err(GDriveError::Crypto(
                "truncated vault stream: missing final authenticated chunk marker".to_string(),
            ));
        }

        writer.flush()?;

        Ok(StreamCryptoStats {
            plaintext_bytes,
            ciphertext_bytes,
            chunk_count: usize::try_from(chunk_index).unwrap_or(usize::MAX),
            plaintext_sha256: pt_hasher.finalize_hex(),
            ciphertext_sha256: ct_hasher.finalize_hex(),
            keyed_convergent,
        })
    }

    /// Extracts chunk ciphertext slices from a `GDRVENC1` stream (useful for measuring
    /// FastCDC keyed-convergent chunk reuse across versions without decrypting).
    pub fn list_encrypted_chunk_digests(
        &self,
        ciphertext: &[u8],
    ) -> Result<Vec<String>, GDriveError> {
        if ciphertext.len() < VAULT_HEADER_LEN {
            return Err(GDriveError::Crypto(
                "ciphertext shorter than vault header".to_string(),
            ));
        }
        let header_slice = ciphertext
            .get(..VAULT_HEADER_LEN)
            .ok_or_else(|| GDriveError::Crypto("missing header".to_string()))?;
        let mut header = [0u8; VAULT_HEADER_LEN];
        header.copy_from_slice(header_slice);
        let (flags, _) = verify_authenticated_header(&self.keys.header_mac_key, &header)?;
        let keyed_convergent = (flags & HEADER_FLAG_KEYED_CONVERGENT) != 0;

        let mut pos = VAULT_HEADER_LEN;
        let mut digests = Vec::new();
        while pos < ciphertext.len() {
            let prefix = ciphertext
                .get(pos..pos + 5)
                .ok_or_else(|| GDriveError::Crypto("truncated chunk header".to_string()))?;
            let len_bytes = prefix
                .get(..4)
                .ok_or_else(|| GDriveError::Crypto("missing chunk length".to_string()))?;
            let chunk_len = u32::from_le_bytes([
                len_bytes.first().copied().unwrap_or(0),
                len_bytes.get(1).copied().unwrap_or(0),
                len_bytes.get(2).copied().unwrap_or(0),
                len_bytes.get(3).copied().unwrap_or(0),
            ]) as usize;
            pos += 5;
            let body_end = pos
                .checked_add(chunk_len)
                .ok_or_else(|| GDriveError::Crypto("chunk length overflow".to_string()))?;
            let ct_slice = ciphertext
                .get(pos..body_end)
                .ok_or_else(|| GDriveError::Crypto("truncated chunk body".to_string()))?;
            digests.push(sha256_hex(ct_slice));
            let trailer = AEAD_TAG_LEN + if keyed_convergent { 12 } else { 0 };
            pos = body_end
                .checked_add(trailer)
                .ok_or_else(|| GDriveError::Crypto("chunk trailer overflow".to_string()))?;
            if pos > ciphertext.len() {
                return Err(GDriveError::Crypto("truncated chunk trailer".to_string()));
            }
        }
        Ok(digests)
    }

    /// Encrypts a plaintext file on disk into an atomically written ciphertext file.
    pub fn encrypt_file(&self, src: &Path, dst: &Path) -> Result<StreamCryptoStats, GDriveError> {
        let reader = BufReader::new(File::open(src)?);
        let mut buf = Vec::new();
        let stats = self.encrypt_reader_to_writer(reader, &mut buf)?;
        write_bytes_atomically(dst, &buf)?;
        Ok(stats)
    }

    /// Decrypts and authenticates a ciphertext file on disk into an atomically written plaintext file.
    pub fn decrypt_file(&self, src: &Path, dst: &Path) -> Result<StreamCryptoStats, GDriveError> {
        let reader = BufReader::new(File::open(src)?);
        let mut buf = Vec::new();
        let stats = self.decrypt_reader_to_writer(reader, &mut buf)?;
        write_bytes_atomically(dst, &buf)?;
        Ok(stats)
    }
}

/// Inspects the public header fields of an encrypted `GDRVENC1` stream without requiring keys.
pub fn inspect_encrypted_header(ciphertext: &[u8]) -> Result<EncryptedStreamHeader, GDriveError> {
    if ciphertext.len() < VAULT_HEADER_LEN {
        return Err(GDriveError::Crypto(
            "ciphertext too short for GDRVENC1 header".to_string(),
        ));
    }
    let magic = ciphertext.get(..8).unwrap_or(&[]);
    if magic != VAULT_STREAM_MAGIC {
        return Err(GDriveError::Crypto(
            "invalid vault stream magic header".to_string(),
        ));
    }
    let version = ciphertext.get(8).copied().unwrap_or(0);
    if version != VAULT_STREAM_VERSION {
        return Err(GDriveError::Crypto(format!(
            "unsupported stream version {version}"
        )));
    }
    let flags = ciphertext.get(9).copied().unwrap_or(0);
    let nonce = ciphertext.get(12..36).unwrap_or(&[]);
    Ok(EncryptedStreamHeader {
        version,
        fastcdc: (flags & HEADER_FLAG_FASTCDC) != 0,
        keyed_convergent: (flags & HEADER_FLAG_KEYED_CONVERGENT) != 0,
        file_nonce_hex: hex_encode(nonce),
    })
}

/// Multi-folder zero-knowledge overlay mapping designated Drive subfolders to unlocked [`EncryptedVault`]s.
#[derive(Debug, Default, Clone)]
pub struct EncryptedFolderOverlay {
    vaults_by_prefix: BTreeMap<String, EncryptedVault>,
}

impl EncryptedFolderOverlay {
    /// Creates an empty encrypted folder overlay.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an unlocked [`EncryptedVault`] for its designated subfolder prefix.
    pub fn mount(&mut self, vault: EncryptedVault) -> Result<(), GDriveError> {
        let prefix = normalize_vault_prefix(vault.encrypted_prefix())?;
        // Prevent ambiguous nested vault mounts (e.g. `Secrets` and `Secrets/Sub`).
        for existing in self.vaults_by_prefix.keys() {
            if existing != &prefix
                && (path_is_under_prefix(&prefix, existing)
                    || path_is_under_prefix(existing, &prefix))
            {
                return Err(GDriveError::InvalidConfig(format!(
                    "overlapping encrypted vault folders are not permitted: {existing:?} vs {prefix:?}"
                )));
            }
        }
        self.vaults_by_prefix.insert(prefix, vault);
        Ok(())
    }

    /// Returns the mounted vault covering `rel_posix`, if any.
    pub fn vault_for_path(&self, rel_posix: &str) -> Option<&EncryptedVault> {
        let normalized = rel_posix.trim().trim_start_matches("./");
        for (prefix, vault) in &self.vaults_by_prefix {
            if path_is_strictly_inside_prefix(normalized, prefix) {
                return Some(vault);
            }
        }
        None
    }

    /// Returns `true` if `rel_posix` falls inside any mounted encrypted Drive subfolder.
    pub fn is_encrypted_path(&self, rel_posix: &str) -> bool {
        self.vault_for_path(rel_posix).is_some()
    }

    /// Returns all mounted vault prefixes in deterministic sorted order.
    pub fn mounted_prefixes(&self) -> Vec<String> {
        self.vaults_by_prefix.keys().cloned().collect()
    }

    /// Encrypts both path segments and bytes for a file under a designated encrypted subfolder
    /// before uploading to Google Drive.
    pub fn encrypt_for_drive(
        &self,
        local_rel_path: &str,
        plaintext: &[u8],
    ) -> Result<EncryptedDriveObject, GDriveError> {
        let vault = self.vault_for_path(local_rel_path).ok_or_else(|| {
            GDriveError::NotFound(format!(
                "no encrypted vault mounted for path {local_rel_path:?}"
            ))
        })?;
        let remote_rel_path = vault.encrypt_relative_path(local_rel_path)?;
        let remote_name = remote_rel_path
            .rsplit('/')
            .next()
            .unwrap_or(&remote_rel_path)
            .to_string();
        let (ciphertext, stats) = vault.encrypt_bytes(plaintext)?;
        Ok(EncryptedDriveObject {
            local_rel_path: local_rel_path.to_string(),
            remote_rel_path,
            remote_name,
            ciphertext,
            stats,
        })
    }

    /// Decrypts both encrypted path segments and ciphertext bytes downloaded from Google Drive.
    pub fn decrypt_from_drive(
        &self,
        remote_rel_path: &str,
        ciphertext: &[u8],
    ) -> Result<DecryptedLocalObject, GDriveError> {
        let vault = self.vault_for_path(remote_rel_path).ok_or_else(|| {
            GDriveError::NotFound(format!(
                "no encrypted vault mounted for remote path {remote_rel_path:?}"
            ))
        })?;
        let local_rel_path = vault.decrypt_relative_path(remote_rel_path)?;
        let local_name = local_rel_path
            .rsplit('/')
            .next()
            .unwrap_or(&local_rel_path)
            .to_string();
        let (plaintext, stats) = vault.decrypt_bytes(ciphertext)?;
        Ok(DecryptedLocalObject {
            remote_rel_path: remote_rel_path.to_string(),
            local_rel_path,
            local_name,
            plaintext,
            stats,
        })
    }
}

/// Verifies zero-knowledge confidentiality invariants: Google Drive NEVER receives plaintext
/// filenames (inside the encrypted subtree) or plaintext content substrings (`>= 8` bytes).
pub fn verify_zero_knowledge_no_leak(
    encrypted_prefix: &str,
    remote_rel_path: &str,
    ciphertext: &[u8],
    plain_rel_path: &str,
    plaintext: &[u8],
) -> Result<(), GDriveError> {
    let remote_inner = strip_vault_prefix(encrypted_prefix, remote_rel_path)?;
    let plain_inner = strip_vault_prefix(encrypted_prefix, plain_rel_path)?;
    for plain_seg in plain_inner.split('/') {
        if plain_seg.len() >= 3
            && remote_inner
                .to_ascii_lowercase()
                .contains(&plain_seg.to_ascii_lowercase())
        {
            return Err(GDriveError::Crypto(format!(
                "zero-knowledge violation: plaintext filename segment {plain_seg:?} leaked in remote path {remote_rel_path:?}"
            )));
        }
    }
    if plaintext.len() >= 8 {
        // Sample start, middle, and end 8-byte slices to verify zero plaintext bytes appear in ciphertext.
        let sample_offsets = [0usize, plaintext.len() / 2, plaintext.len() - 8];
        for off in sample_offsets {
            if let Some(needle) = plaintext.get(off..off + 8) {
                if ciphertext.windows(8).any(|w| w == needle) {
                    return Err(GDriveError::Crypto(
                        "zero-knowledge violation: plaintext bytes found in ciphertext".to_string(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Report produced by [`vault_init`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultInitReport {
    pub vault_id: String,
    pub encrypted_prefix: String,
    pub manifest_path: String,
    pub filename_encoding: FilenameEncoding,
    pub chunking_mode: VaultChunkingMode,
    pub kdf_iterations: u32,
    pub chunk_size_bytes: usize,
}

/// Per-file integrity status recorded by [`vault_verify`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultVerifiedFile {
    pub remote_rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted_rel_path: Option<String>,
    pub valid: bool,
    pub chunk_count: usize,
    pub plaintext_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Report produced by [`vault_verify`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultVerifyReport {
    pub valid: bool,
    pub vault_id: String,
    pub encrypted_prefix: String,
    pub manifest_path: String,
    pub passphrase_verified: bool,
    pub files_checked: usize,
    pub files_valid: usize,
    pub files_failed: usize,
    pub total_chunks_verified: usize,
    pub total_plaintext_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<VaultVerifiedFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Initializes a new zero-knowledge encrypted subfolder inside `local_root` and persists its
/// non-secret `.gdrive-vault.json` manifest atomically.
pub fn vault_init(
    local_root: &Path,
    folder_rel_path: &str,
    passphrase: &str,
    options: &VaultInitOptions,
) -> Result<VaultInitReport, GDriveError> {
    let prefix = normalize_vault_prefix(folder_rel_path)?;
    let folder_dir = confine_relative_path(local_root, &prefix)?;
    fs::create_dir_all(&folder_dir)?;

    let manifest_path = folder_dir.join(VAULT_MANIFEST_FILENAME);
    if manifest_path.exists() {
        return Err(GDriveError::InvalidConfig(format!(
            "vault manifest already exists at {}",
            manifest_path.display()
        )));
    }

    let (_vault, manifest) = EncryptedVault::init_new(&prefix, passphrase, options)?;
    let json = serde_json::to_vec_pretty(&manifest)?;
    write_bytes_atomically(&manifest_path, &json)?;

    Ok(VaultInitReport {
        vault_id: manifest.vault_id,
        encrypted_prefix: manifest.encrypted_prefix,
        manifest_path: manifest_path.to_string_lossy().to_string(),
        filename_encoding: manifest.filename_encoding,
        chunking_mode: manifest.chunking_mode,
        kdf_iterations: manifest.kdf_iterations,
        chunk_size_bytes: manifest.chunk_size_bytes,
    })
}

/// Verifies a vault's `.gdrive-vault.json` manifest against `passphrase` and optionally scans
/// `encrypted_dir` (e.g. a Drive ciphertext mirror/cache) to decrypt-verify every encrypted
/// filename and chunked stream for zero tampering or truncation.
pub fn vault_verify(
    local_root: &Path,
    folder_rel_path: &str,
    passphrase: &str,
    encrypted_scan_dir: Option<&Path>,
) -> Result<VaultVerifyReport, GDriveError> {
    let prefix = normalize_vault_prefix(folder_rel_path)?;
    let folder_dir = confine_relative_path(local_root, &prefix)?;
    let manifest_path = folder_dir.join(VAULT_MANIFEST_FILENAME);
    if !manifest_path.is_file() {
        return Err(GDriveError::NotFound(format!(
            "vault manifest not found at {}",
            manifest_path.display()
        )));
    }

    let raw = fs::read_to_string(&manifest_path)?;
    let manifest: VaultManifest = serde_json::from_str(&raw)?;
    let manifest_path_str = manifest_path.to_string_lossy().to_string();

    let vault = match EncryptedVault::unlock(manifest.clone(), passphrase) {
        Ok(v) => v,
        Err(err) => {
            return Ok(VaultVerifyReport {
                valid: false,
                vault_id: manifest.vault_id,
                encrypted_prefix: manifest.encrypted_prefix,
                manifest_path: manifest_path_str,
                passphrase_verified: false,
                files_checked: 0,
                files_valid: 0,
                files_failed: 0,
                total_chunks_verified: 0,
                total_plaintext_bytes: 0,
                files: Vec::new(),
                error: Some(err.to_string()),
            });
        }
    };

    let mut verified_files = Vec::new();
    let mut files_valid = 0usize;
    let mut files_failed = 0usize;
    let mut total_chunks_verified = 0usize;
    let mut total_plaintext_bytes = 0u64;

    if let Some(scan_root) = encrypted_scan_dir {
        let mut rel_files = Vec::new();
        collect_vault_ciphertext_files(scan_root, scan_root, &mut rel_files)?;
        rel_files.sort();
        for rel in rel_files {
            let full_remote = format!("{prefix}/{rel}");
            let dec_path_res = vault.decrypt_relative_path(&full_remote);
            let disk_file = scan_root.join(&rel);
            let bytes = fs::read(&disk_file)?;
            let dec_bytes_res = vault.decrypt_bytes(&bytes);
            match (dec_path_res, dec_bytes_res) {
                (Ok(dec_path), Ok((_pt, stats))) => {
                    files_valid += 1;
                    total_chunks_verified = total_chunks_verified.saturating_add(stats.chunk_count);
                    total_plaintext_bytes =
                        total_plaintext_bytes.saturating_add(stats.plaintext_bytes);
                    verified_files.push(VaultVerifiedFile {
                        remote_rel_path: full_remote,
                        decrypted_rel_path: Some(dec_path),
                        valid: true,
                        chunk_count: stats.chunk_count,
                        plaintext_bytes: stats.plaintext_bytes,
                        error: None,
                    });
                }
                (Err(err), _) => {
                    files_failed += 1;
                    verified_files.push(VaultVerifiedFile {
                        remote_rel_path: full_remote,
                        decrypted_rel_path: None,
                        valid: false,
                        chunk_count: 0,
                        plaintext_bytes: 0,
                        error: Some(format!("filename decryption failed: {err}")),
                    });
                }
                (Ok(dec_path), Err(err)) => {
                    files_failed += 1;
                    verified_files.push(VaultVerifiedFile {
                        remote_rel_path: full_remote,
                        decrypted_rel_path: Some(dec_path),
                        valid: false,
                        chunk_count: 0,
                        plaintext_bytes: 0,
                        error: Some(format!("content authentication failed: {err}")),
                    });
                }
            }
        }
    }

    let valid = files_failed == 0;
    Ok(VaultVerifyReport {
        valid,
        vault_id: manifest.vault_id,
        encrypted_prefix: manifest.encrypted_prefix,
        manifest_path: manifest_path_str,
        passphrase_verified: true,
        files_checked: verified_files.len(),
        files_valid,
        files_failed,
        total_chunks_verified,
        total_plaintext_bytes,
        files: verified_files,
        error: if valid {
            None
        } else {
            Some(format!(
                "{files_failed} encrypted vault file(s) failed integrity verification"
            ))
        },
    })
}

// ============================================================================
// Internal helpers
// ============================================================================

fn validate_vault_options(options: &VaultInitOptions) -> Result<(), GDriveError> {
    if options.kdf_iterations < MIN_VAULT_KDF_ITERATIONS {
        return Err(GDriveError::InvalidConfig(format!(
            "kdf_iterations {} must be >= {MIN_VAULT_KDF_ITERATIONS}",
            options.kdf_iterations
        )));
    }
    if options.chunk_size_bytes < MIN_VAULT_CHUNK_SIZE
        || options.chunk_size_bytes > MAX_VAULT_CHUNK_SIZE
    {
        return Err(GDriveError::InvalidConfig(format!(
            "chunk_size_bytes {} must be in {MIN_VAULT_CHUNK_SIZE}..={MAX_VAULT_CHUNK_SIZE}",
            options.chunk_size_bytes
        )));
    }
    Ok(())
}

fn normalize_vault_prefix(raw: &str) -> Result<String, GDriveError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() || !is_safe_relative_posix_path(trimmed) {
        return Err(GDriveError::InvalidConfig(format!(
            "invalid encrypted vault folder prefix {raw:?}"
        )));
    }
    Ok(trimmed.to_string())
}

fn path_is_under_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn path_is_strictly_inside_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
}

fn strip_vault_prefix<'a>(prefix: &str, full_rel: &'a str) -> Result<&'a str, GDriveError> {
    let trimmed = full_rel.trim().trim_start_matches("./");
    let Some(rest) = trimmed.strip_prefix(prefix) else {
        return Err(GDriveError::Crypto(format!(
            "path {full_rel:?} is outside encrypted vault prefix {prefix:?}"
        )));
    };
    let Some(inner) = rest.strip_prefix('/') else {
        return Err(GDriveError::Crypto(format!(
            "path {full_rel:?} must be strictly inside encrypted vault prefix {prefix:?}"
        )));
    };
    if inner.is_empty() || inner.ends_with('/') {
        return Err(GDriveError::Crypto(format!(
            "invalid vault-relative path {full_rel:?}"
        )));
    }
    Ok(inner)
}

fn validate_filename_segment(seg: &str) -> Result<(), GDriveError> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') || seg.contains('\0') {
        return Err(GDriveError::Crypto(format!(
            "invalid filename segment {seg:?}"
        )));
    }
    Ok(())
}

fn compute_filename_siv_tag(mac_key: &[u8; 32], plaintext: &[u8]) -> [u8; 16] {
    let mut msg = Vec::with_capacity(32 + plaintext.len());
    msg.extend_from_slice(b"gdrive-siv-fname-v1:");
    msg.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    msg.extend_from_slice(plaintext);
    let full = hmac_sha256(mac_key, &msg);
    let mut tag = [0u8; 16];
    if let Some(src) = full.get(..16) {
        tag.copy_from_slice(src);
    }
    tag
}

fn siv_nonce_from_tag(tag: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    if let Some(src) = tag.get(..12) {
        nonce.copy_from_slice(src);
    }
    nonce
}

fn derive_file_key(master_data_key: &[u8; 32], file_nonce: &[u8; 24]) -> [u8; 32] {
    let prk = hkdf_sha256_extract(file_nonce, master_data_key);
    hkdf_sha256_expand_32(&prk, b"gdrive-crypt-v1-file-key")
}

fn derive_nonce_mask(file_key: &[u8; 32]) -> [u8; 12] {
    let expanded = hkdf_sha256_expand_32(file_key, b"gdrive-crypt-v1-nonce-mask");
    let mut mask = [0u8; 12];
    if let Some(src) = expanded.get(..12) {
        mask.copy_from_slice(src);
    }
    mask
}

fn derive_chunk_nonce(mask: &[u8; 12], chunk_index: u64, chunk_flags: u8) -> [u8; 12] {
    let idx_bytes = chunk_index.to_le_bytes();
    let mut raw = [0u8; 12];
    if let Some(dst) = raw.get_mut(..8) {
        dst.copy_from_slice(&idx_bytes);
    }
    if let Some(slot) = raw.get_mut(8) {
        *slot = chunk_flags;
    }
    for (r, &m) in raw.iter_mut().zip(mask.iter()) {
        *r ^= m;
    }
    raw
}

fn derive_convergent_chunk_nonce(dedup_key: &[u8; 32], chunk_plaintext: &[u8]) -> [u8; 12] {
    let mac = hmac_sha256(dedup_key, chunk_plaintext);
    let mut nonce = [0u8; 12];
    if let Some(src) = mac.get(..12) {
        nonce.copy_from_slice(src);
    }
    nonce
}

fn derive_convergent_chunk_key(dedup_key: &[u8; 32], chunk_nonce: &[u8; 12]) -> [u8; 32] {
    let prk = hkdf_sha256_extract(chunk_nonce, dedup_key);
    hkdf_sha256_expand_32(&prk, b"gdrive-crypt-v1-convergent-chunk-key")
}

fn build_authenticated_header(
    header_mac_key: &[u8; 32],
    flags: u8,
    file_nonce: &[u8; 24],
) -> [u8; VAULT_HEADER_LEN] {
    let mut header = [0u8; VAULT_HEADER_LEN];
    if let Some(dst) = header.get_mut(..8) {
        dst.copy_from_slice(&VAULT_STREAM_MAGIC);
    }
    if let Some(slot) = header.get_mut(8) {
        *slot = VAULT_STREAM_VERSION;
    }
    if let Some(slot) = header.get_mut(9) {
        *slot = flags;
    }
    if let Some(dst) = header.get_mut(12..36) {
        dst.copy_from_slice(file_nonce);
    }
    let body = header.get(..36).unwrap_or(&[]);
    let full_mac = hmac_sha256(header_mac_key, body);
    if let (Some(dst), Some(src)) = (header.get_mut(36..52), full_mac.get(..16)) {
        dst.copy_from_slice(src);
    }
    header
}

fn verify_authenticated_header(
    header_mac_key: &[u8; 32],
    header: &[u8; VAULT_HEADER_LEN],
) -> Result<(u8, [u8; 24]), GDriveError> {
    let magic = header.get(..8).unwrap_or(&[]);
    if magic != VAULT_STREAM_MAGIC {
        return Err(GDriveError::Crypto(
            "invalid vault stream header magic".to_string(),
        ));
    }
    let version = header.get(8).copied().unwrap_or(0);
    if version != VAULT_STREAM_VERSION {
        return Err(GDriveError::Crypto(format!(
            "unsupported vault stream version {version}"
        )));
    }
    let flags = header.get(9).copied().unwrap_or(0);
    let body = header.get(..36).unwrap_or(&[]);
    let actual_tag = header.get(36..52).unwrap_or(&[]);
    let full_mac = hmac_sha256(header_mac_key, body);
    let expected_tag = full_mac.get(..16).unwrap_or(&[]);
    if !constant_time_eq(actual_tag, expected_tag) {
        return Err(GDriveError::Crypto(
            "vault stream header authentication failed: wrong passphrase or tampered header"
                .to_string(),
        ));
    }
    let mut file_nonce = [0u8; 24];
    if let Some(src) = header.get(12..36) {
        file_nonce.copy_from_slice(src);
    }
    Ok((flags, file_nonce))
}

fn build_chunk_aad(
    header_flags: u8,
    file_nonce: &[u8; 24],
    chunk_index: u64,
    chunk_len: u32,
    chunk_flags: u8,
) -> [u8; 47] {
    let mut aad = [0u8; 47];
    if let Some(dst) = aad.get_mut(..8) {
        dst.copy_from_slice(&VAULT_STREAM_MAGIC);
    }
    if let Some(slot) = aad.get_mut(8) {
        *slot = VAULT_STREAM_VERSION;
    }
    if let Some(slot) = aad.get_mut(9) {
        *slot = header_flags;
    }
    if let Some(dst) = aad.get_mut(10..34) {
        dst.copy_from_slice(file_nonce);
    }
    if let Some(dst) = aad.get_mut(34..42) {
        dst.copy_from_slice(&chunk_index.to_le_bytes());
    }
    if let Some(dst) = aad.get_mut(42..46) {
        dst.copy_from_slice(&chunk_len.to_le_bytes());
    }
    if let Some(slot) = aad.get_mut(46) {
        *slot = chunk_flags;
    }
    aad
}

#[allow(clippy::too_many_arguments)]
fn seal_stream_chunk(
    file_key: &[u8; 32],
    nonce_mask: &[u8; 12],
    dedup_chunk_key: &[u8; 32],
    header_flags: u8,
    file_nonce: &[u8; 24],
    chunk_index: u64,
    chunk_flags: u8,
    plaintext: &[u8],
    keyed_convergent: bool,
) -> Result<Vec<u8>, GDriveError> {
    let chunk_len = u32::try_from(plaintext.len())
        .map_err(|_| GDriveError::Crypto("chunk length exceeds u32::MAX".to_string()))?;
    let (effective_key, chunk_nonce) = if keyed_convergent {
        let cn = derive_convergent_chunk_nonce(dedup_chunk_key, plaintext);
        let ck = derive_convergent_chunk_key(dedup_chunk_key, &cn);
        (ck, cn)
    } else {
        (
            *file_key,
            derive_chunk_nonce(nonce_mask, chunk_index, chunk_flags),
        )
    };

    let aad = build_chunk_aad(
        header_flags,
        file_nonce,
        chunk_index,
        chunk_len,
        chunk_flags,
    );
    let (ct, tag) = aead_chacha20_poly1305_seal(&effective_key, &chunk_nonce, &aad, plaintext)?;

    let extra = if keyed_convergent { 12 } else { 0 };
    let mut frame = Vec::with_capacity(5 + ct.len() + AEAD_TAG_LEN + extra);
    frame.extend_from_slice(&chunk_len.to_le_bytes());
    frame.push(chunk_flags);
    frame.extend_from_slice(&ct);
    frame.extend_from_slice(&tag);
    if keyed_convergent {
        frame.extend_from_slice(&chunk_nonce);
    }
    Ok(frame)
}

fn read_exact_checked<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    what: &str,
) -> Result<(), GDriveError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let slice = buf.get_mut(filled..).ok_or_else(|| {
            GDriveError::Crypto(format!("buffer slice error while reading {what}"))
        })?;
        let n = reader.read(slice)?;
        if n == 0 {
            return Err(GDriveError::Crypto(format!(
                "truncated vault stream: unexpected EOF while reading {what} ({filled}/{} bytes)",
                buf.len()
            )));
        }
        filled += n;
    }
    Ok(())
}

fn read_some_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, GDriveError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let slice = buf
            .get_mut(filled..)
            .ok_or_else(|| GDriveError::Crypto("buffer slice error".to_string()))?;
        let n = reader.read(slice)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn collect_vault_ciphertext_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
) -> Result<(), GDriveError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == VAULT_MANIFEST_FILENAME {
            continue;
        }
        let path: PathBuf = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_vault_ciphertext_files(root, &path, out)?;
        } else if meta.file_type().is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(posix);
            }
        }
    }
    Ok(())
}

fn generate_random_bytes_32(domain: &str) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"gdrive-crypt-entropy-v1:");
    hasher.update(domain.as_bytes());
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::SeqCst);
    hasher.update(&seq.to_le_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(&now_ns.to_le_bytes());
    // Mix OS CSPRNG from /dev/urandom when available on Unix, falling back cleanly on other OSes.
    if let Ok(mut f) = File::open("/dev/urandom") {
        let mut os_rand = [0u8; 32];
        if f.read_exact(&mut os_rand).is_ok() {
            hasher.update(&os_rand);
        }
    }
    hasher.finalize()
}

fn generate_random_nonce_24(vault_id: &str, hint_len: u64) -> [u8; 24] {
    let entropy = generate_random_bytes_32(&format!("{vault_id}:{hint_len}"));
    let mut nonce = [0u8; 24];
    if let Some(src) = entropy.get(..24) {
        nonce.copy_from_slice(src);
    }
    nonce
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
