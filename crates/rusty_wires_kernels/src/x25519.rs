//! X25519 (RFC 7748) with numbers in four words of 64 bits, where the usual five of 51 bits need
//! half as many multiplications again. Every step is done for every key: no branch, no address and no
//! early end depends on a secret.
//!
//! A number stands for itself modulo 2^255 - 19 and may be anything below 2^256.

/// An element of the field.
#[derive(Clone, Copy)]
struct F([u64; 4]);

const ZERO: F = F([0; 4]);
const ONE: F = F([1, 0, 0, 0]);

/// `a + b + carry`, and what is carried on.
#[inline(always)]
const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let s = a as u128 + b as u128 + carry as u128;
    (s as u64, (s >> 64) as u64)
}

/// `a - b - borrow`, and what is borrowed on (0 or 1).
#[inline(always)]
const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let s = (a as u128).wrapping_sub(b as u128 + borrow as u128);
    (s as u64, (s >> 64) as u64 & 1)
}

/// `a * b + c + d`, which always fits, as its low and high word.
#[inline(always)]
const fn mac(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let s = a as u128 * b as u128 + c as u128 + d as u128;
    (s as u64, (s >> 64) as u64)
}

/// `r + over * 2^256`, for `over` below 2^58. 2^256 is 38.
#[inline(always)]
fn fold(r: [u64; 4], over: u64) -> F {
    let (r0, c) = adc(r[0], over * 38, 0);
    let (r1, c) = adc(r[1], 0, c);
    let (r2, c) = adc(r[2], 0, c);
    let (r3, c) = adc(r[3], 0, c);
    // if that went past 2^256, what is left is small: no carry comes of this
    F([r0.wrapping_add(38 * c), r1, r2, r3])
}

/// `low + high * 2^256`.
#[inline(always)]
fn reduce(r: [u64; 8]) -> F {
    let (r0, c) = mac(r[4], 38, r[0], 0);
    let (r1, c) = mac(r[5], 38, r[1], c);
    let (r2, c) = mac(r[6], 38, r[2], c);
    let (r3, c) = mac(r[7], 38, r[3], c);
    fold([r0, r1, r2, r3], c)
}

impl F {
    #[inline(always)]
    fn add(self, o: F) -> F {
        let (a, b) = (self.0, o.0);
        let (r0, c) = adc(a[0], b[0], 0);
        let (r1, c) = adc(a[1], b[1], c);
        let (r2, c) = adc(a[2], b[2], c);
        let (r3, c) = adc(a[3], b[3], c);
        fold([r0, r1, r2, r3], c)
    }

    #[inline(always)]
    fn sub(self, o: F) -> F {
        let (a, b) = (self.0, o.0);
        let (r0, c) = sbb(a[0], b[0], 0);
        let (r1, c) = sbb(a[1], b[1], c);
        let (r2, c) = sbb(a[2], b[2], c);
        let (r3, c) = sbb(a[3], b[3], c);
        // 2^256 too much was borrowed: that is 38
        let (r0, c) = sbb(r0, 38 * c, 0);
        let (r1, c) = sbb(r1, 0, c);
        let (r2, c) = sbb(r2, 0, c);
        let (r3, c) = sbb(r3, 0, c);
        F([r0.wrapping_sub(38 * c), r1, r2, r3])
    }

    #[inline(always)]
    fn mul(self, o: F) -> F {
        let (a, b) = (self.0, o.0);
        let (r0, c) = mac(a[0], b[0], 0, 0);
        let (r1, c) = mac(a[0], b[1], c, 0);
        let (r2, c) = mac(a[0], b[2], c, 0);
        let (r3, r4) = mac(a[0], b[3], c, 0);
        let (r1, c) = mac(a[1], b[0], r1, 0);
        let (r2, c) = mac(a[1], b[1], r2, c);
        let (r3, c) = mac(a[1], b[2], r3, c);
        let (r4, r5) = mac(a[1], b[3], r4, c);
        let (r2, c) = mac(a[2], b[0], r2, 0);
        let (r3, c) = mac(a[2], b[1], r3, c);
        let (r4, c) = mac(a[2], b[2], r4, c);
        let (r5, r6) = mac(a[2], b[3], r5, c);
        let (r3, c) = mac(a[3], b[0], r3, 0);
        let (r4, c) = mac(a[3], b[1], r4, c);
        let (r5, c) = mac(a[3], b[2], r5, c);
        let (r6, r7) = mac(a[3], b[3], r6, c);
        reduce([r0, r1, r2, r3, r4, r5, r6, r7])
    }

    #[inline(always)]
    fn square(self) -> F {
        let a = self.0;
        // each product of two different words once
        let (r1, c) = mac(a[0], a[1], 0, 0);
        let (r2, c) = mac(a[0], a[2], c, 0);
        let (r3, r4) = mac(a[0], a[3], c, 0);
        let (r3, c) = mac(a[1], a[2], r3, 0);
        let (r4, r5) = mac(a[1], a[3], r4, c);
        let (r5, r6) = mac(a[2], a[3], r5, 0);
        // twice, and the squares of the words
        let r7 = r6 >> 63;
        let r6 = r6 << 1 | r5 >> 63;
        let r5 = r5 << 1 | r4 >> 63;
        let r4 = r4 << 1 | r3 >> 63;
        let r3 = r3 << 1 | r2 >> 63;
        let r2 = r2 << 1 | r1 >> 63;
        let r1 = r1 << 1;
        let s: [u128; 4] = [0, 1, 2, 3].map(|i| a[i] as u128 * a[i] as u128);
        let r0 = s[0] as u64;
        let (r1, c) = adc(r1, (s[0] >> 64) as u64, 0);
        let (r2, c) = adc(r2, s[1] as u64, c);
        let (r3, c) = adc(r3, (s[1] >> 64) as u64, c);
        let (r4, c) = adc(r4, s[2] as u64, c);
        let (r5, c) = adc(r5, (s[2] >> 64) as u64, c);
        let (r6, c) = adc(r6, s[3] as u64, c);
        let (r7, _) = adc(r7, (s[3] >> 64) as u64, c);
        reduce([r0, r1, r2, r3, r4, r5, r6, r7])
    }

    /// Times a small number, plus another, in one go.
    #[inline(always)]
    fn times_plus(self, n: u32, o: F) -> F {
        let a = self.0;
        let (r0, c) = mac(a[0], n as u64, o.0[0], 0);
        let (r1, c) = mac(a[1], n as u64, o.0[1], c);
        let (r2, c) = mac(a[2], n as u64, o.0[2], c);
        let (r3, c) = mac(a[3], n as u64, o.0[3], c);
        fold([r0, r1, r2, r3], c)
    }

    /// Squared `n` times over.
    #[inline(always)]
    fn squares(mut self, n: usize) -> F {
        for _ in 0..n {
            self = self.square();
        }
        self
    }

    /// To the power p - 2: one over it, and zero for zero.
    #[inline(always)]
    fn invert(self) -> F {
        let z2 = self.square();
        let z9 = z2.squares(2).mul(self);
        let z11 = z9.mul(z2);
        // z_n is the power 2^n - 1
        let z5 = z11.square().mul(z9);
        let z10 = z5.squares(5).mul(z5);
        let z20 = z10.squares(10).mul(z10);
        let z40 = z20.squares(20).mul(z20);
        let z50 = z40.squares(10).mul(z10);
        let z100 = z50.squares(50).mul(z50);
        let z200 = z100.squares(100).mul(z100);
        let z250 = z200.squares(50).mul(z50);
        z250.squares(5).mul(z11)
    }

    /// Its one name below 2^255 - 19, as bytes.
    #[inline(always)]
    fn to_bytes(self) -> [u8; 32] {
        let mut r = self.0;
        // below 2^256, so the prime is in it at most twice
        for _ in 0..2 {
            let (r0, c) = adc(r[0], 19, 0);
            let (r1, c) = adc(r[1], 0, c);
            let (r2, c) = adc(r[2], 0, c);
            let (r3, c) = adc(r[3], 0, c);
            // at least the prime exactly if 19 more reaches 2^255
            let take = mask((r3 >> 63) | c);
            let less = [r0, r1, r2, r3 ^ 1 << 63];
            // r - p = r + 19 - 2^255: the top bit goes, unless the sum went past it
            for (r, l) in r.iter_mut().zip(less) {
                *r = (*r & !take) | (l & take);
            }
        }
        let mut out = [0; 32];
        for (o, w) in out.chunks_exact_mut(8).zip(r) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    #[inline(always)]
    fn from_bytes(b: &[u8; 32]) -> F {
        let (w, _) = b.as_chunks::<8>();
        F([u64::from_le_bytes(w[0]), u64::from_le_bytes(w[1]), u64::from_le_bytes(w[2]), u64::from_le_bytes(w[3]) & (u64::MAX >> 1)])
    }
}

/// All ones for a `bit` of 1, zero for 0. The compiler is not to know that it is one of the two: where it does,
/// it makes a branch of what is written with a mask, as it did in [`F::to_bytes`].
#[inline(always)]
fn mask(bit: u64) -> u64 {
    core::hint::black_box(bit).wrapping_neg()
}

/// Exchange the two if `bit` is 1.
#[inline(always)]
fn swap(bit: u64, a: &mut F, b: &mut F) {
    let mask = mask(bit);
    for (a, b) in a.0.iter_mut().zip(&mut b.0) {
        let t = mask & (*a ^ *b);
        *a ^= t;
        *b ^= t;
    }
}

/// The ladder: `key` times the point `u`, as a fraction.
#[inline(always)]
fn ladder(key: &[u8; 32], u: &[u8; 32]) -> (F, F) {
    let mut k = *key;
    k[0] &= 248;
    k[31] = k[31] & 127 | 64;
    let x1 = F::from_bytes(u);
    let (mut x2, mut z2, mut x3, mut z3) = (ONE, ZERO, x1, ONE);
    let mut before = 0;
    for i in (0..255).rev() {
        let bit = u64::from(k[i / 8] >> (i % 8) & 1);
        swap(before ^ bit, &mut x2, &mut x3);
        swap(before ^ bit, &mut z2, &mut z3);
        before = bit;
        let (a, b) = (x2.add(z2), x2.sub(z2));
        let (c, d) = (x3.add(z3), x3.sub(z3));
        let (da, cb) = (d.mul(a), c.mul(b));
        let (aa, bb) = (a.square(), b.square());
        let e = aa.sub(bb);
        x3 = da.add(cb).square();
        z3 = da.sub(cb).square().mul(x1);
        x2 = aa.mul(bb);
        z2 = e.mul(e.times_plus(121_665, aa));
    }
    // the lowest three bits of every key are zero, so nothing is left to exchange
    (x2, z2)
}

#[inline(always)]
pub(crate) fn x25519(key: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let (x, z) = ladder(key, u);
    x.mul(z.invert()).to_bytes()
}

/// Two at once: an inversion, a fifteenth of the work of one, serves both.
#[inline(always)]
pub(crate) fn x25519_two(a: (&[u8; 32], &[u8; 32]), b: (&[u8; 32], &[u8; 32])) -> [[u8; 32]; 2] {
    let ((xa, za), (xb, zb)) = (ladder(a.0, a.1), ladder(b.0, b.1));
    // a zero below the line (a point of small order) must not spoil the other
    let (zero_a, zero_b) = (is_zero(za), is_zero(zb));
    let (za, zb) = (choose(zero_a, ONE, za), choose(zero_b, ONE, zb));
    let both = za.mul(zb).invert();
    [choose(zero_a, ZERO, xa).mul(both.mul(zb)).to_bytes(), choose(zero_b, ZERO, xb).mul(both.mul(za)).to_bytes()]
}

/// All ones if it is zero.
#[inline(always)]
fn is_zero(a: F) -> u64 {
    let any = a.to_bytes().as_chunks::<8>().0.iter().fold(0, |all, w| all | u64::from_le_bytes(*w));
    mask(((any | any.wrapping_neg()) >> 63) ^ 1)
}

/// `a` if `mask` is all ones, `b` if it is zero.
#[inline(always)]
fn choose(mask: u64, a: F, b: F) -> F {
    F(core::array::from_fn(|i| (a.0[i] & mask) | (b.0[i] & !mask)))
}
