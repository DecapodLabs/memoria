//! Pure-Rust, zero-dependency codec primitives (`#![forbid(unsafe_code)]`):
//! SHA-1 & SHA-256 (FIPS 180-4), Git canonical object OIDs, IEEE CRC-32,
//! RFC 1951/1952 gzip (fixed-Huffman LZ77 + full inflate),
//! and POSIX ustar tar writer/reader for portable timestamped archives.

use std::collections::BTreeMap;

/// Compute raw 20-byte SHA-1 digest (FIPS 180-4 / RFC 3174) for Git object OID verification.
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute lowercase 40-char hex SHA-1 digest (FIPS 180-4 / RFC 3174).
pub fn sha1_hex(data: &[u8]) -> String {
    let bytes = sha1_bytes(data);
    let mut out = String::with_capacity(40);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Compute canonical Git SHA-1 object OID for `<kind> <body.len()>\0<body>`.
pub fn git_object_oid_sha1(kind: &str, body: &[u8]) -> String {
    let header = format!("{kind} {}\0", body.len());
    let mut framed = Vec::with_capacity(header.len() + body.len());
    framed.extend_from_slice(header.as_bytes());
    framed.extend_from_slice(body);
    sha1_hex(&framed)
}

/// Compute canonical Git SHA-256 object OID for `<kind> <body.len()>\0<body>`.
pub fn git_object_oid_sha256(kind: &str, body: &[u8]) -> String {
    let header = format!("{kind} {}\0", body.len());
    let mut framed = Vec::with_capacity(header.len() + body.len());
    framed.extend_from_slice(header.as_bytes());
    framed.extend_from_slice(body);
    sha256_hex(&framed)
}

/// Compute lowercase hex SHA-256 digest (FIPS 180-4).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

/// IEEE 802.3 CRC-32 (used by RFC 1952 gzip).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

// --- RFC 1951 DEFLATE (fixed-Huffman LZ77 encoder + full RFC 1951 decoder) + RFC 1952 gzip ---

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    bits: u8,
}
impl BitWriter {
    fn new(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            buf: 0,
            bits: 0,
        }
    }
    fn write_bits(&mut self, val: u32, count: u8) {
        self.buf |= u64::from(val) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.out.push((self.buf & 0xff) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
    }
    fn write_rev(&mut self, code: u16, count: u8) {
        let rev = (code.reverse_bits()) >> (16 - count);
        self.write_bits(u32::from(rev), count);
    }
    fn write_fixed_lit(&mut self, sym: u16) {
        match sym {
            0..=143 => self.write_rev(0x30 + sym, 8),
            144..=255 => self.write_rev(0x190 + (sym - 144), 9),
            256..=279 => self.write_rev(sym - 256, 7),
            280..=287 => self.write_rev(0xc0 + (sym - 280), 8),
            _ => unreachable!(),
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push((self.buf & 0xff) as u8);
        }
        self.out
    }
}

fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new(data.len() / 2 + 16);
    w.write_bits(1, 1); // BFINAL = 1
    w.write_bits(1, 2); // BTYPE = 01 (fixed Huffman)

    let mut head = vec![u32::MAX; 1 << 15];
    let mut prev = vec![u32::MAX; data.len().min(1 << 15)];
    let hash3 = |i: usize| -> usize {
        let v = (u32::from(data[i]) << 10) ^ (u32::from(data[i + 1]) << 5) ^ u32::from(data[i + 2]);
        (v as usize) & ((1 << 15) - 1)
    };

    let mut i = 0;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= data.len() {
            let h = hash3(i);
            let mut cur = head[h];
            prev[i & 0x7fff] = cur;
            head[h] = i as u32;
            let mut steps = 0;
            while cur != u32::MAX && steps < 32 {
                let pos = cur as usize;
                let dist = i - pos;
                if dist == 0 || dist > 32768 {
                    break;
                }
                let max_l = (data.len() - i).min(258);
                if data[pos] == data[i]
                    && data[pos + 1] == data[i + 1]
                    && data[pos + 2] == data[i + 2]
                {
                    let mut l = 3;
                    while l < max_l && data[pos + l] == data[i + l] {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_dist = dist;
                        if l == 258 {
                            break;
                        }
                    }
                }
                cur = prev[pos & 0x7fff];
                steps += 1;
            }
        }
        if best_len >= 3 {
            let l_idx = LEN_BASE
                .partition_point(|&b| usize::from(b) <= best_len)
                .saturating_sub(1);
            w.write_fixed_lit(257 + l_idx as u16);
            if LEN_EXTRA[l_idx] > 0 {
                w.write_bits(
                    (best_len - usize::from(LEN_BASE[l_idx])) as u32,
                    LEN_EXTRA[l_idx],
                );
            }
            let d_idx = DIST_BASE
                .partition_point(|&b| usize::from(b) <= best_dist)
                .saturating_sub(1);
            w.write_rev(d_idx as u16, 5);
            if DIST_EXTRA[d_idx] > 0 {
                w.write_bits(
                    (best_dist - usize::from(DIST_BASE[d_idx])) as u32,
                    DIST_EXTRA[d_idx],
                );
            }
            for k in 1..best_len {
                let j = i + k;
                if j + 3 <= data.len() {
                    let h = hash3(j);
                    prev[j & 0x7fff] = head[h];
                    head[h] = j as u32;
                }
            }
            i += best_len;
        } else {
            w.write_fixed_lit(u16::from(data[i]));
            i += 1;
        }
    }
    w.write_fixed_lit(256); // EOB
    w.finish()
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u8,
}
impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }
    fn ensure(&mut self, n: u8) -> Result<(), String> {
        while self.bits < n {
            if self.pos >= self.data.len() {
                return Err("unexpected EOF in deflate stream".into());
            }
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        Ok(())
    }
    fn read_bits(&mut self, n: u8) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(val)
    }
    fn align_byte(&mut self) {
        let drop = self.bits % 8;
        self.buf >>= drop;
        self.bits -= drop;
    }
    fn read_bytes_aligned(&mut self, len: usize) -> Result<Vec<u8>, String> {
        self.align_byte();
        let mut out = Vec::with_capacity(len);
        while out.len() < len && self.bits >= 8 {
            out.push((self.buf & 0xff) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
        let rem = len - out.len();
        if self.pos + rem > self.data.len() {
            return Err("truncated stored deflate block".into());
        }
        out.extend_from_slice(&self.data[self.pos..self.pos + rem]);
        self.pos += rem;
        Ok(out)
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}
impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize >= 16 {
                return Err("invalid Huffman code length".into());
            }
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total = total.checked_add(counts[bits]).ok_or("Huffman overflow")?;
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let idx = offsets[l as usize] as usize;
                symbols[idx] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }
    fn decode(&self, r: &mut BitReader<'_>) -> Result<u16, String> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= r.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid Huffman code".into())
    }
}

fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut r = BitReader::new(data);
    let mut out = Vec::new();
    loop {
        let bfinal = r.read_bits(1)?;
        let btype = r.read_bits(2)?;
        match btype {
            0 => {
                let hdr = r.read_bytes_aligned(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err("corrupt stored deflate header".into());
                }
                out.extend(r.read_bytes_aligned(usize::from(len))?);
            }
            1 | 2 => {
                let (lit_table, dist_table) = if btype == 1 {
                    let mut lit_lens = [0u8; 288];
                    lit_lens[..144].fill(8);
                    lit_lens[144..256].fill(9);
                    lit_lens[256..280].fill(7);
                    lit_lens[280..288].fill(8);
                    let dist_lens = [5u8; 32];
                    (
                        HuffTable::from_lengths(&lit_lens)?,
                        HuffTable::from_lengths(&dist_lens)?,
                    )
                } else {
                    const ORDER: [usize; 19] = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                    ];
                    let hlit = r.read_bits(5)? as usize + 257;
                    let hdist = r.read_bits(5)? as usize + 1;
                    let hclen = r.read_bits(4)? as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        cl_lens[ORDER[i]] = r.read_bits(3)? as u8;
                    }
                    let cl_table = HuffTable::from_lengths(&cl_lens)?;
                    let mut lens = Vec::with_capacity(hlit + hdist);
                    while lens.len() < hlit + hdist {
                        let sym = cl_table.decode(&mut r)?;
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let prev = *lens.last().ok_or("invalid repeat code")?;
                                let rep = r.read_bits(2)? as usize + 3;
                                lens.extend(std::iter::repeat_n(prev, rep));
                            }
                            17 => {
                                let rep = r.read_bits(3)? as usize + 3;
                                lens.extend(std::iter::repeat_n(0, rep));
                            }
                            18 => {
                                let rep = r.read_bits(7)? as usize + 11;
                                lens.extend(std::iter::repeat_n(0, rep));
                            }
                            _ => return Err("invalid code length symbol".into()),
                        }
                    }
                    if lens.len() != hlit + hdist {
                        return Err("code lengths overflow".into());
                    }
                    (
                        HuffTable::from_lengths(&lens[..hlit])?,
                        HuffTable::from_lengths(&lens[hlit..])?,
                    )
                };
                loop {
                    let sym = lit_table.decode(&mut r)?;
                    match sym {
                        0..=255 => out.push(sym as u8),
                        256 => break,
                        257..=285 => {
                            let l_idx = (sym - 257) as usize;
                            let length = usize::from(LEN_BASE[l_idx])
                                + r.read_bits(LEN_EXTRA[l_idx])? as usize;
                            let d_sym = dist_table.decode(&mut r)? as usize;
                            if d_sym >= 30 {
                                return Err("invalid distance code".into());
                            }
                            let dist = usize::from(DIST_BASE[d_sym])
                                + r.read_bits(DIST_EXTRA[d_sym])? as usize;
                            if dist == 0 || dist > out.len() {
                                return Err("invalid back-reference distance".into());
                            }
                            for _ in 0..length {
                                let b = out[out.len() - dist];
                                out.push(b);
                            }
                        }
                        _ => return Err("invalid literal/length symbol".into()),
                    }
                }
            }
            _ => return Err("reserved deflate block type".into()),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

/// Compress bytes into a deterministic RFC 1952 gzip stream (mtime = 0, OS = Unix).
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let deflated = deflate_fixed(data);
    let mut out = Vec::with_capacity(18 + deflated.len());
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// Decompress and verify an RFC 1952 gzip stream (CRC-32 + ISIZE checked).
pub fn gzip_decompress(gz: &[u8]) -> Result<Vec<u8>, String> {
    if gz.len() < 18 || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 0x08 {
        return Err("invalid gzip header".into());
    }
    let flg = gz[3];
    let mut idx = 10usize;
    if flg & 0x04 != 0 {
        if idx + 2 > gz.len() {
            return Err("truncated gzip extra".into());
        }
        let xlen = u16::from_le_bytes([gz[idx], gz[idx + 1]]) as usize;
        idx += 2 + xlen;
    }
    for flag in [0x08u8, 0x10u8] {
        if flg & flag != 0 {
            while idx < gz.len() && gz[idx] != 0 {
                idx += 1;
            }
            idx += 1;
        }
    }
    if flg & 0x02 != 0 {
        idx += 2;
    }
    if idx + 8 > gz.len() {
        return Err("truncated gzip stream".into());
    }
    let body = &gz[idx..gz.len() - 8];
    let expected_crc = u32::from_le_bytes(gz[gz.len() - 8..gz.len() - 4].try_into().unwrap());
    let expected_size = u32::from_le_bytes(gz[gz.len() - 4..].try_into().unwrap());
    let raw = inflate(body)?;
    if crc32(&raw) != expected_crc || (raw.len() as u32) != expected_size {
        return Err("gzip checksum or length mismatch".into());
    }
    Ok(raw)
}

// --- POSIX ustar tar writer & reader ---

pub struct TarBuilder {
    buf: Vec<u8>,
}
impl TarBuilder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn add_file(&mut self, name: &str, data: &[u8], mtime: u64) -> Result<(), String> {
        if name.is_empty() || name.len() > 100 || !name.is_ascii() {
            return Err("invalid tar entry path".into());
        }
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        let mtime_oct = format!("{:011o}\0", mtime);
        hdr[136..148].copy_from_slice(mtime_oct.as_bytes());
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());
        self.buf.extend_from_slice(&hdr);
        self.buf.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        self.buf.extend(std::iter::repeat_n(0u8, pad));
        Ok(())
    }
    pub fn finish(mut self) -> Vec<u8> {
        self.buf.extend(std::iter::repeat_n(0u8, 1024));
        self.buf
    }
}

pub fn tar_extract(tar: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if tar.len() % 512 != 0 {
        return Err("tar length is not a multiple of 512".into());
    }
    let mut files = BTreeMap::new();
    let mut pos = 0;
    while pos + 512 <= tar.len() {
        let hdr = &tar[pos..pos + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let stored_chk = std::str::from_utf8(&hdr[148..156])
            .map_err(|_| "invalid tar checksum")?
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let expected = u32::from_str_radix(stored_chk, 8).map_err(|_| "invalid tar checksum")?;
        let computed: u32 = hdr
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u32::from(b)
                }
            })
            .sum();
        if computed != expected {
            return Err("tar header checksum mismatch".into());
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&hdr[..name_end])
            .map_err(|_| "invalid tar filename")?
            .to_owned();
        let size_str = std::str::from_utf8(&hdr[124..136])
            .map_err(|_| "invalid tar size")?
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let size = usize::from_str_radix(size_str, 8).map_err(|_| "invalid tar size")?;
        pos += 512;
        if pos + size > tar.len() {
            return Err("truncated tar entry".into());
        }
        files.insert(name, tar[pos..pos + size].to_vec());
        let pad = (512 - (size % 512)) % 512;
        pos += size + pad;
    }
    Ok(files)
}

/// Strict RFC 4648 standard Base64 encoder (pure Rust, zero dependencies, zero unsafe).
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

/// Strict RFC 4648 standard Base64 decoder rejecting invalid alphabets, stray padding,
/// or non-canonical non-zero trailing bits.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let raw = input.as_bytes();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.len() % 4 != 0 {
        return Err(format!("invalid base64 length {}", raw.len()));
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 byte 0x{b:02x}")),
        }
    };
    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
    let total_chunks = raw.len() / 4;
    for (idx, chunk) in raw.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("invalid base64 padding".into());
            }
            if (b & 0x0f) != 0 {
                return Err("non-canonical base64 trailing bits".into());
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".into());
            }
            let c = val(chunk[2])?;
            if (c & 0x03) != 0 {
                return Err("non-canonical base64 trailing bits".into());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}
