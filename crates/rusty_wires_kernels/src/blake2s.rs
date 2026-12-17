//! BLAKE2s (RFC 7693), plain and keyed, for messages handed over in parts.

pub(crate) const IV: [u32; 8] = [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];

pub(crate) const ORDER: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Take one block in. `end` is all ones for the last.
pub(crate) fn compress(h: &mut [u32; 8], block: &[u8; 64], count: u64, end: u32) {
    let (words, _) = block.as_chunks::<4>();
    let mut v = [0; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= count as u32;
    v[13] ^= (count >> 32) as u32;
    v[14] ^= end;
    for order in &ORDER {
        for i in 0..8 {
            // four columns, then four diagonals
            let turn = i / 4;
            let [a, b, c, d] = [i % 4, (i + turn) % 4 + 4, (i + 2 * turn) % 4 + 8, (i + 3 * turn) % 4 + 12];
            for (m, by_d, by_b) in [(order[2 * i], 16, 12), (order[2 * i + 1], 8, 7)] {
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(u32::from_le_bytes(words[m]));
                v[d] = (v[d] ^ v[a]).rotate_right(by_d);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(by_b);
            }
        }
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// A hash being made.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Blake2s {
    h: [u32; 8],
    count: u64,
    block: [u8; 64],
    /// How much of `block` waits: it is taken in only once more follows, for the last is special.
    held: usize,
}

impl Blake2s {
    /// A hash of `len` bytes, 1 to 32.
    #[must_use]
    pub fn new(len: u8) -> Self {
        Self::start(len, 0)
    }

    /// A hash of `len` bytes only those with `key`, of at most 32 bytes, can make. A longer key
    /// counts for its first 32.
    #[must_use]
    pub fn keyed(len: u8, key: &[u8]) -> Self {
        let key = &key[..key.len().min(32)];
        let mut s = Self::start(len, key.len() as u8);
        if !key.is_empty() {
            s.block[..key.len()].copy_from_slice(key);
            s.held = 64;
        }
        s
    }

    fn start(len: u8, key: u8) -> Self {
        let mut h = IV;
        h[0] ^= 0x0101_0000 | u32::from(key) << 8 | u32::from(len);
        Self { h, count: 0, block: [0; 64], held: 0 }
    }

    fn take(&mut self, end: u32) {
        self.count += self.held as u64;
        #[cfg(target_arch = "x86_64")]
        if crate::x86::there() {
            // SAFETY: AVX2 and BMI2 are there, which is all this asks.
            unsafe { crate::x86::blake2s(&mut self.h, &self.block, self.count, end) };
            return;
        }
        compress(&mut self.h, &self.block, self.count, end);
    }

    /// Go on with `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.held == 64 {
                self.take(0);
                self.held = 0;
            }
            let n = data.len().min(64 - self.held);
            let (now, more) = data.split_at(n);
            self.block[self.held..self.held + n].copy_from_slice(now);
            self.held += n;
            data = more;
        }
    }

    /// The hash, whose first bytes are the ones asked for.
    #[must_use]
    pub fn finish(mut self) -> [u8; 32] {
        self.block[self.held..].fill(0);
        self.take(!0);
        let mut out = [0; 32];
        for (o, w) in out.chunks_exact_mut(4).zip(self.h) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blake2::digest::{Digest, KeyInit, Mac};
    use std::vec::Vec;

    #[test]
    fn it_is_rustcryptos_however_it_is_handed_over() {
        for len in 0..400usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 17 + len) as u8).collect();
            let parts = |mut h: Blake2s| {
                let (a, b) = data.split_at(len * (len % 7) / 7);
                h.update(a);
                h.update(b);
                h.finish()
            };
            assert_eq!(parts(Blake2s::new(32))[..], blake2::Blake2s256::digest(&data)[..], "{len}");
            let key: Vec<u8> = (0..=(len % 32)).map(|i| i as u8).collect();
            let mut theirs = <blake2::Blake2sMac<blake2::digest::consts::U16> as KeyInit>::new_from_slice(&key).unwrap();
            theirs.update(&data);
            assert_eq!(parts(Blake2s::keyed(16, &key))[..16], theirs.finalize().into_bytes()[..], "keyed {len}");
            // the portable twin, on a block and a count of any size
            let mut block = [len as u8; 64];
            block[..len.min(64)].copy_from_slice(&data[..len.min(64)]);
            let (mut a, count) = (IV, (len as u64).wrapping_mul(0x1234_5678_9abc));
            compress(&mut a, &block, count, if len % 2 == 0 { !0 } else { 0 });
            #[cfg(target_arch = "x86_64")]
            if crate::x86::there() {
                let mut b = IV;
                // SAFETY: AVX2 and BMI2 are there.
                unsafe { crate::x86::blake2s(&mut b, &block, count, if len % 2 == 0 { !0 } else { 0 }) };
                assert_eq!(a, b);
            }
        }
    }
}
