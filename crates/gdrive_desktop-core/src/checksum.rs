/// Pure-Rust streaming RFC 1321 MD5 implementation (zero `unsafe`, zero panics).
///
/// Used to produce and verify Google Drive API v3 compatible `md5Checksum` lowercase hex digests
/// without buffering entire files in memory.
#[derive(Debug, Clone)]
pub struct Md5Hasher {
    state: [u32; 4],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Default for Md5Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5Hasher {
    /// Creates a new RFC 1321 MD5 streaming hasher.
    pub fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Feeds `data` into the incremental MD5 state.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buffer_len > 0 {
            let need = 64usize.saturating_sub(self.buffer_len);
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buffer.get_mut(self.buffer_len..self.buffer_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
                self.buffer_len += take;
            }
            data = data.get(take..).unwrap_or(&[]);
            if self.buffer_len == 64 {
                let block = self.buffer;
                compress_block(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        let (blocks, remainder) = data.as_chunks::<64>();
        for block in blocks {
            compress_block(&mut self.state, block);
        }

        if !remainder.is_empty() {
            if let Some(dst) = self.buffer.get_mut(..remainder.len()) {
                dst.copy_from_slice(remainder);
                self.buffer_len = remainder.len();
            }
        }
    }

    /// Finalizes the MD5 state and returns the raw 16-byte digest.
    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_len.wrapping_mul(8);

        let mut pad = [0u8; 128];
        let pad_len = if self.buffer_len < 56 {
            56 - self.buffer_len
        } else {
            120 - self.buffer_len
        };
        if let Some(first) = pad.first_mut() {
            *first = 0x80;
        }
        if let Some(pad_slice) = pad.get(..pad_len) {
            self.update(pad_slice);
        }
        self.update(&bit_len.to_le_bytes());

        let mut out = [0u8; 16];
        let (out_chunks, _) = out.as_chunks_mut::<4>();
        for (slot, word) in out_chunks.iter_mut().zip(self.state) {
            *slot = word.to_le_bytes();
        }
        out
    }

    /// Finalizes the MD5 state and returns a lowercase 32-character hex digest.
    pub fn finalize_hex(self) -> String {
        digest_to_hex(self.finalize())
    }
}

/// Computes the lowercase 32-character RFC 1321 MD5 hex digest for `data`.
pub fn md5_hex(data: &[u8]) -> String {
    digest_to_hex(md5_digest(data))
}

/// Computes the raw 16-byte MD5 digest for `data`.
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Formats a raw 16-byte digest as lowercase hex.
fn digest_to_hex(digest: [u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn compress_block(state: &mut [u32; 4], chunk: &[u8; 64]) {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let mut m = [0u32; 16];
    let (words_in, _) = chunk.as_chunks::<4>();
    for (slot, word_bytes) in m.iter_mut().zip(words_in) {
        *slot = u32::from_le_bytes(*word_bytes);
    }

    let [mut a, mut b, mut c, mut d] = *state;

    for i in 0..64usize {
        let (f, g) = match i {
            0..=15 => ((b & c) | ((!b) & d), i),
            16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
            32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | (!d)), (7 * i) % 16),
        };
        let k_val = K.get(i).copied().unwrap_or(0);
        let m_val = m.get(g).copied().unwrap_or(0);
        let shift = SHIFTS.get(i).copied().unwrap_or(0);

        let temp = d;
        d = c;
        c = b;
        let sum = a.wrapping_add(f).wrapping_add(k_val).wrapping_add(m_val);
        b = b.wrapping_add(sum.rotate_left(shift));
        a = temp;
    }

    let [s0, s1, s2, s3] = state;
    *s0 = s0.wrapping_add(a);
    *s1 = s1.wrapping_add(b);
    *s2 = s2.wrapping_add(c);
    *s3 = s3.wrapping_add(d);
}

/// Pure-Rust streaming FIPS 180-4 / RFC 6234 SHA-256 implementation (zero `unsafe`, zero panics).
///
/// Used alongside RFC 1321 MD5 to verify Google Drive API v3 `sha256Checksum` integrity
/// during streaming downloads, HTTP `Range` resume, and Stream Files hydration in O(1) memory.
#[derive(Debug, Clone)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    /// Creates a new SHA-256 streaming hasher.
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Feeds `data` into the incremental SHA-256 state.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buffer_len > 0 {
            let need = 64usize.saturating_sub(self.buffer_len);
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buffer.get_mut(self.buffer_len..self.buffer_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
                self.buffer_len += take;
            }
            data = data.get(take..).unwrap_or(&[]);
            if self.buffer_len == 64 {
                let block = self.buffer;
                sha256_compress_block(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        let (blocks, remainder) = data.as_chunks::<64>();
        for block in blocks {
            sha256_compress_block(&mut self.state, block);
        }

        if !remainder.is_empty() {
            if let Some(dst) = self.buffer.get_mut(..remainder.len()) {
                dst.copy_from_slice(remainder);
                self.buffer_len = remainder.len();
            }
        }
    }

    /// Finalizes the SHA-256 state and returns the raw 32-byte digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);

        let mut pad = [0u8; 128];
        let pad_len = if self.buffer_len < 56 {
            56 - self.buffer_len
        } else {
            120 - self.buffer_len
        };
        if let Some(first) = pad.first_mut() {
            *first = 0x80;
        }
        if let Some(pad_slice) = pad.get(..pad_len) {
            self.update(pad_slice);
        }
        self.update(&bit_len.to_be_bytes());

        let mut out = [0u8; 32];
        let (out_chunks, _) = out.as_chunks_mut::<4>();
        for (slot, word) in out_chunks.iter_mut().zip(self.state) {
            *slot = word.to_be_bytes();
        }
        out
    }

    /// Finalizes the SHA-256 state and returns a lowercase 64-character hex digest.
    pub fn finalize_hex(self) -> String {
        digest32_to_hex(self.finalize())
    }
}

/// Computes the lowercase 64-character SHA-256 hex digest for `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    digest32_to_hex(sha256_digest(data))
}

/// Computes the raw 32-byte SHA-256 digest for `data`.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

fn digest32_to_hex(digest: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sha256_compress_block(state: &mut [u32; 8], chunk: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut w = [0u32; 64];
    let (words_in, _) = chunk.as_chunks::<4>();
    for (slot, word_bytes) in w.iter_mut().take(16).zip(words_in) {
        *slot = u32::from_be_bytes(*word_bytes);
    }

    for i in 16..64usize {
        let w15 = w.get(i - 15).copied().unwrap_or(0);
        let w2 = w.get(i - 2).copied().unwrap_or(0);
        let w16 = w.get(i - 16).copied().unwrap_or(0);
        let w7 = w.get(i - 7).copied().unwrap_or(0);
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        if let Some(slot) = w.get_mut(i) {
            *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
        }
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64usize {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let k_val = K.get(i).copied().unwrap_or(0);
        let w_val = w.get(i).copied().unwrap_or(0);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k_val)
            .wrapping_add(w_val);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    let [s0, s1, s2, s3, s4, s5, s6, s7] = state;
    *s0 = s0.wrapping_add(a);
    *s1 = s1.wrapping_add(b);
    *s2 = s2.wrapping_add(c);
    *s3 = s3.wrapping_add(d);
    *s4 = s4.wrapping_add(e);
    *s5 = s5.wrapping_add(f);
    *s6 = s6.wrapping_add(g);
    *s7 = s7.wrapping_add(h);
}
