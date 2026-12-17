//! Poly1305 (RFC 8439, section 2.5) in 64-bit arithmetic. RustCrypto's has vector code for x86
//! alone and 32-bit arithmetic for everything else; a 64-bit CPU does a block here in six
//! multiplications instead of twenty-five. No branch and no table index depends on a secret.
//!
//! Tried in place of our own vector code and dropped, 2026-12-16 (i7-14650HX): poly1305 0.9.1's AVX2
//! code from 384 bytes up. A 1,420-byte seal went from 1.13 to 2.06 us.

/// RFC 8439, section 2.8: each part padded to whole blocks, then both lengths.
// inlined, as what follows is, so that x86 code compiled for newer processors gets their multiplication
#[cfg_attr(target_arch = "x86_64", inline(always))]
pub(crate) fn tag(key: &[u8; 32], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.padded(aad);
    mac.padded(data);
    mac.lengths(aad.len(), data.len());
    mac.finish()
}

/// The sum so far is `h[0] + h[1]·2^64 + h[2]·2^128`, below 2^131 between blocks.
pub(crate) struct Poly1305 {
    pub r: [u64; 2],
    pub h: [u64; 3],
    s: [u64; 2],
}

/// See [`Poly1305::running`].
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub(crate) struct Running {
    h: [u64; 3],
    r0: u64,
    r1: u64,
    s1: u64,
}

#[cfg(target_arch = "aarch64")]
impl Running {
    /// One whole block, as [`Poly1305::padded`] takes each.
    #[inline(always)]
    pub fn block(&mut self, b: &[u8; 16]) {
        let [h0, h1, h2] = self.h;
        let (sum, carry) = (u128::from(h0) | u128::from(h1) << 64).overflowing_add(u128::from_le_bytes(*b));
        let (h0, h1) = (sum as u64, (sum >> 64) as u64);
        let h2 = h2 + 1 + u64::from(carry);
        let d0 = wide(h0, self.r0) + wide(h1, self.s1);
        let d1 = wide(h0, self.r1) + wide(h1, self.r0) + u128::from(h2 * self.s1) + (d0 >> 64);
        let d2 = h2 * self.r0 + (d1 >> 64) as u64;
        let over = (d2 & !3) + (d2 >> 2);
        let (low, carry) = (u128::from(d0 as u64) | u128::from(d1 as u64) << 64).overflowing_add(u128::from(over));
        self.h = [low as u64, (low >> 64) as u64, (d2 & 3) + u64::from(carry)];
    }
}

fn word(b: &[u8]) -> u64 {
    let mut w = [0; 8];
    w.copy_from_slice(&b[..8]);
    u64::from_le_bytes(w)
}

const fn wide(a: u64, b: u64) -> u128 {
    a as u128 * b as u128
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            r: [word(&key[..8]) & 0x0fff_fffc_0fff_ffff, word(&key[8..16]) & 0x0fff_fffc_0fff_fffc],
            h: [0; 3],
            s: [word(&key[16..24]), word(&key[24..])],
        }
    }

    /// Add `data`, with zeros after it up to a whole block.
    #[cfg_attr(target_arch = "x86_64", inline(always))]
    pub fn padded(&mut self, data: &[u8]) {
        let (blocks, last) = data.as_chunks::<16>();
        self.blocks(blocks);
        if !last.is_empty() {
            let mut b = [0; 16];
            b[..last.len()].copy_from_slice(last);
            self.blocks(&[b]);
        }
    }

    /// The block that ends a message.
    #[cfg_attr(target_arch = "x86_64", inline(always))]
    pub fn lengths(&mut self, aad: usize, data: usize) {
        self.blocks(&[(aad as u128 | (data as u128) << 64).to_le_bytes()]);
    }

    /// `h = (h + block + 2^128) · r mod 2^130 - 5`, for each.
    #[cfg_attr(target_arch = "x86_64", inline(always))]
    fn blocks(&mut self, blocks: &[[u8; 16]]) {
        let [r0, r1] = self.r;
        let [mut h0, mut h1, mut h2] = self.h;
        // the clamp leaves r1 a multiple of four, so r1·2^128 is (r1/4)·2^130, which is (r1/4)·5
        let s1 = r1 + (r1 >> 2);
        for b in blocks {
            let m = u128::from_le_bytes(*b);
            let (sum, carry) = (u128::from(h0) | u128::from(h1) << 64).overflowing_add(m);
            (h0, h1) = (sum as u64, (sum >> 64) as u64);
            h2 += 1 + u64::from(carry);

            // h2 is at most 6, r0 and s1 below 2^61: nothing here overflows
            let d0 = wide(h0, r0) + wide(h1, s1);
            let d1 = wide(h0, r1) + wide(h1, r0) + u128::from(h2 * s1) + (d0 >> 64);
            let d2 = h2 * r0 + (d1 >> 64) as u64;

            // what is at 2^130 and above comes back five times
            let over = (d2 & !3) + (d2 >> 2);
            let (low, carry) = (u128::from(d0 as u64) | u128::from(d1 as u64) << 64).overflowing_add(u128::from(over));
            (h0, h1) = (low as u64, (low >> 64) as u64);
            h2 = (d2 & 3) + u64::from(carry);
        }
        self.h = [h0, h1, h2];
    }

    /// The sum by itself, for a caller that takes blocks one at a time among other work.
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    pub fn running(&self) -> Running {
        Running { h: self.h, r0: self.r[0], r1: self.r[1], s1: self.r[1] + (self.r[1] >> 2) }
    }

    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    pub fn resume(&mut self, r: &Running) {
        self.h = r.h;
    }

    /// `a * r`, reduced as far as between blocks.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[cfg_attr(target_arch = "x86_64", inline(always))]
    pub fn times_r(&self, a: [u64; 3]) -> [u64; 3] {
        let [r0, r1] = self.r;
        let s1 = r1 + (r1 >> 2);
        let d0 = wide(a[0], r0) + wide(a[1], s1);
        let d1 = wide(a[0], r1) + wide(a[1], r0) + u128::from(a[2] * s1) + (d0 >> 64);
        let d2 = a[2] * r0 + (d1 >> 64) as u64;
        let over = (d2 & !3) + (d2 >> 2);
        let (low, carry) = (u128::from(d0 as u64) | u128::from(d1 as u64) << 64).overflowing_add(u128::from(over));
        [low as u64, (low >> 64) as u64, (d2 & 3) + u64::from(carry)]
    }

    /// The sum, from five limbs of 26 bits that may each be some bits longer.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn set(&mut self, l: [u64; 5]) {
        let low = u128::from(l[0]) + (u128::from(l[1]) << 26) + (u128::from(l[2]) << 52) + (u128::from(l[3]) << 78);
        // the last limb starts at bit 104: 24 bits of it fit
        let (sum, carry) = low.overflowing_add(u128::from(l[4] & 0xff_ffff) << 104);
        let top = (l[4] >> 24) + u64::from(carry);
        let over = (top & !3) + (top >> 2);
        let (sum, carry) = sum.overflowing_add(u128::from(over));
        self.h = [sum as u64, (sum >> 64) as u64, (top & 3) + u64::from(carry)];
    }

    pub fn finish(self) -> [u8; 16] {
        let h = u128::from(self.h[0]) | u128::from(self.h[1]) << 64;
        // h is below twice the prime: take the prime off once if h + 5 reaches 2^130
        let (less, carry) = h.overflowing_add(5);
        let reached = (self.h[2] + u64::from(carry)) >> 2;
        let mask = u128::from(reached.min(1)).wrapping_neg();
        let h = (h & !mask) | (less & mask);
        h.wrapping_add(u128::from(self.s[0]) | u128::from(self.s[1]) << 64).to_le_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(key: [u8; 32], blocks: &[[u8; 16]]) -> [u8; 16] {
        let mut p = Poly1305::new(&key);
        p.padded(blocks.as_flattened());
        p.finish()
    }

    /// The edges of the reduction, from RFC 8439, appendix A.3 (vectors 7 to 11).
    #[test]
    fn the_carries_are_right_where_they_are_hard() {
        let r = |b: u8| core::array::from_fn(|i| if i == 0 { b } else { 0 });
        let first = |b: u8, rest: u8| core::array::from_fn(|i| if i == 0 { b } else { rest });
        let ones = [0xff; 16];
        assert_eq!(mac(r(2), &[ones]), first(3, 0), "7");
        let mut k = r(2);
        k[16..].fill(0xff);
        assert_eq!(mac(k, &[first(2, 0)]), first(3, 0), "8");
        assert_eq!(mac(r(1), &[ones, first(0xf0, 0xff), first(0x11, 0)]), first(5, 0), "9");
        assert_eq!(mac(r(1), &[ones, first(0xfb, 0xfe), [1; 16]]), [0; 16], "10");
        assert_eq!(mac(r(2), &[first(0xfd, 0xff)]), first(0xfa, 0xff), "11");
    }
}
