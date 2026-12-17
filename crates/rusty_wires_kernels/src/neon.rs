//! ChaCha20 and Poly1305 on 64-bit Arm. The cipher takes four blocks at a time, one word
//! of all four to a register; the MAC takes four of its own, in two lanes.
//!
//! A message's first batch gives the MAC's key and the keystream of its first 192 bytes, so that
//! nothing is made for the key alone. A full packet of 1,420 bytes is then exactly six batches.
//!
//! NEON is part of every 64-bit Arm target here, so there is nothing to detect. [`crate::chacha`] gives
//! the same bytes a block at a time, and is what this is tested against.

#[allow(clippy::wildcard_imports)]
use core::arch::aarch64::*;

use crate::poly1305::Poly1305;

const BLOCK: usize = 64;
const BLOCKS: usize = 4;
const BATCH: usize = BLOCKS * BLOCK;

#[target_feature(enable = "neon")]
fn load(b: &[u8; 16]) -> uint8x16_t {
    // SAFETY: the reference is to sixteen readable bytes, and the load asks no alignment.
    unsafe { vld1q_u8(b.as_ptr()) }
}

#[target_feature(enable = "neon")]
fn store(b: &mut [u8; 16], v: uint8x16_t) {
    // SAFETY: the reference is to sixteen writable bytes, and the store asks no alignment.
    unsafe { vst1q_u8(b.as_mut_ptr(), v) }
}

#[target_feature(enable = "neon")]
fn words(w: &[u32; 4]) -> uint32x4_t {
    // SAFETY: the reference is to four readable words.
    unsafe { vld1q_u32(w.as_ptr()) }
}

/// The keystream of four blocks, in order, from block `counter` on.
#[inline]
#[target_feature(enable = "neon")]
fn batch(state: &[u32; 16], counter: u32) -> [uint8x16_t; BATCH / 16] {
    let rotate8 = load(&[3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14]);
    let first = |i: usize| if i == 12 { vaddq_u32(vdupq_n_u32(counter), words(&[0, 1, 2, 3])) } else { vdupq_n_u32(state[i]) };
    let [mut a0, mut a1, mut a2, mut a3, mut b0, mut b1, mut b2, mut b3, mut c0, mut c1, mut c2, mut c3, mut d0, mut d1, mut d2, mut d3]: [uint32x4_t; 16] = core::array::from_fn(first);

    // four quarter rounds at once; a step of all four before the next keeps every unit fed
    macro_rules! quarters {
        ($(($a:ident, $b:ident, $c:ident, $d:ident)),*) => {
            $($a = vaddq_u32($a, $b);)*
            $($d = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(veorq_u32($d, $a))));)*
            $($c = vaddq_u32($c, $d);)*
            $($b = { let t = veorq_u32($b, $c); vsriq_n_u32::<20>(vshlq_n_u32::<12>(t), t) };)*
            $($a = vaddq_u32($a, $b);)*
            $($d = vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(veorq_u32($d, $a)), rotate8));)*
            $($c = vaddq_u32($c, $d);)*
            $($b = { let t = veorq_u32($b, $c); vsriq_n_u32::<25>(vshlq_n_u32::<7>(t), t) };)*
        };
    }
    for _ in 0..10 {
        quarters!((a0, b0, c0, d0), (a1, b1, c1, d1), (a2, b2, c2, d2), (a3, b3, c3, d3));
        quarters!((a0, b1, c2, d3), (a1, b2, c3, d0), (a2, b3, c0, d1), (a3, b0, c1, d2));
    }

    // a word of each block becomes four words of one
    let turn = |row: usize, x: [uint32x4_t; 4]| {
        let x: [uint32x4_t; 4] = core::array::from_fn(|i| vaddq_u32(x[i], first(4 * row + i)));
        let pair = |a, b| (vreinterpretq_u64_u32(vtrn1q_u32(a, b)), vreinterpretq_u64_u32(vtrn2q_u32(a, b)));
        let ((p, q), (r, s)) = (pair(x[0], x[1]), pair(x[2], x[3]));
        [vtrn1q_u64(p, r), vtrn1q_u64(q, s), vtrn2q_u64(p, r), vtrn2q_u64(q, s)].map(|v| vreinterpretq_u8_u32(vreinterpretq_u32_u64(v)))
    };
    let rows = [turn(0, [a0, a1, a2, a3]), turn(1, [b0, b1, b2, b3]), turn(2, [c0, c1, c2, c3]), turn(3, [d0, d1, d2, d3])];
    core::array::from_fn(|i| rows[i % 4][i / 4])
}

/// [`batch`], and the block after it in the integer registers.
///
/// A small Arm core takes one vector instruction a cycle and can take an integer one beside it, so the
/// fifth block costs little time though it costs instructions. The two are written step by step in one
/// loop body for the compiler to lay side by side: a build for such a core says so with
/// `-C target-cpu=cortex-a53`.
#[inline]
#[target_feature(enable = "neon")]
fn batch_and_one(state: &[u32; 16], counter: u32) -> ([uint8x16_t; BATCH / 16], [u32; 16]) {
    let rotate8 = load(&[3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14]);
    let first = |i: usize| if i == 12 { vaddq_u32(vdupq_n_u32(counter), words(&[0, 1, 2, 3])) } else { vdupq_n_u32(state[i]) };
    let [mut a0, mut a1, mut a2, mut a3, mut b0, mut b1, mut b2, mut b3, mut c0, mut c1, mut c2, mut c3, mut d0, mut d1, mut d2, mut d3]: [uint32x4_t; 16] = core::array::from_fn(first);
    let mut own = *state;
    own[12] = counter.wrapping_add(BLOCKS as u32);
    let [mut e0, mut e1, mut e2, mut e3, mut f0, mut f1, mut f2, mut f3, mut g0, mut g1, mut g2, mut g3, mut h0, mut h1, mut h2, mut h3] = own;

    macro_rules! quarters {
        ($(($a:ident, $b:ident, $c:ident, $d:ident | $e:ident, $f:ident, $g:ident, $h:ident)),*) => {
            $($a = vaddq_u32($a, $b); $e = $e.wrapping_add($f);)*
            $($d = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(veorq_u32($d, $a)))); $h = ($h ^ $e).rotate_left(16);)*
            $($c = vaddq_u32($c, $d); $g = $g.wrapping_add($h);)*
            $($b = { let t = veorq_u32($b, $c); vsriq_n_u32::<20>(vshlq_n_u32::<12>(t), t) }; $f = ($f ^ $g).rotate_left(12);)*
            $($a = vaddq_u32($a, $b); $e = $e.wrapping_add($f);)*
            $($d = vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(veorq_u32($d, $a)), rotate8)); $h = ($h ^ $e).rotate_left(8);)*
            $($c = vaddq_u32($c, $d); $g = $g.wrapping_add($h);)*
            $($b = { let t = veorq_u32($b, $c); vsriq_n_u32::<25>(vshlq_n_u32::<7>(t), t) }; $f = ($f ^ $g).rotate_left(7);)*
        };
    }
    for _ in 0..10 {
        quarters!((a0, b0, c0, d0 | e0, f0, g0, h0), (a1, b1, c1, d1 | e1, f1, g1, h1), (a2, b2, c2, d2 | e2, f2, g2, h2), (a3, b3, c3, d3 | e3, f3, g3, h3));
        quarters!((a0, b1, c2, d3 | e0, f1, g2, h3), (a1, b2, c3, d0 | e1, f2, g3, h0), (a2, b3, c0, d1 | e2, f3, g0, h1), (a3, b0, c1, d2 | e3, f0, g1, h2));
    }

    let turn = |row: usize, x: [uint32x4_t; 4]| {
        let x: [uint32x4_t; 4] = core::array::from_fn(|i| vaddq_u32(x[i], first(4 * row + i)));
        let pair = |a, b| (vreinterpretq_u64_u32(vtrn1q_u32(a, b)), vreinterpretq_u64_u32(vtrn2q_u32(a, b)));
        let ((p, q), (r, s)) = (pair(x[0], x[1]), pair(x[2], x[3]));
        [vtrn1q_u64(p, r), vtrn1q_u64(q, s), vtrn2q_u64(p, r), vtrn2q_u64(q, s)].map(|v| vreinterpretq_u8_u32(vreinterpretq_u32_u64(v)))
    };
    let rows = [turn(0, [a0, a1, a2, a3]), turn(1, [b0, b1, b2, b3]), turn(2, [c0, c1, c2, c3]), turn(3, [d0, d1, d2, d3])];
    let last = [e0, e1, e2, e3, f0, f1, f2, f3, g0, g1, g2, g3, h0, h1, h2, h3];
    (core::array::from_fn(|i| rows[i % 4][i / 4]), core::array::from_fn(|i| last[i].wrapping_add(own[i])))
}

/// A block from the integer side, as the vector side has its blocks.
#[inline]
#[target_feature(enable = "neon")]
fn as_vectors(block: &[u32; 16]) -> [uint8x16_t; BLOCK / 16] {
    let (rows, _) = block.as_chunks::<4>();
    core::array::from_fn(|i| vreinterpretq_u8_u32(words(&rows[i])))
}

#[target_feature(enable = "neon")]
fn xor(data: &mut [u8], stream: &[uint8x16_t]) {
    let (parts, last) = data.as_chunks_mut::<16>();
    for (d, s) in parts.iter_mut().zip(stream) {
        store(d, veorq_u8(load(d), *s));
    }
    if !last.is_empty() {
        let mut b = [0; 16];
        b[..last.len()].copy_from_slice(last);
        let s = veorq_u8(load(&b), stream[parts.len()]);
        store(&mut b, s);
        last.copy_from_slice(&b[..last.len()]);
    }
}

/// Five limbs of 26 bits.
type Limbs = [u32; 5];

const LIMB: u64 = (1 << 26) - 1;

fn limbs(h: [u64; 3]) -> Limbs {
    [h[0] & LIMB, h[0] >> 26 & LIMB, (h[0] >> 52 | h[1] << 12) & LIMB, h[1] >> 14 & LIMB, h[1] >> 40 | h[2] << 24].map(|l| l as u32)
}

/// Three words plus a whole block, whose bit 128 is set.
fn plus(h: [u64; 3], b: &[u8; 16]) -> [u64; 3] {
    let (low, carry) = (u128::from(h[0]) | u128::from(h[1]) << 64).overflowing_add(u128::from_le_bytes(*b));
    [low as u64, (low >> 64) as u64, h[2] + 1 + u64::from(carry)]
}

/// A power of r as the products take it. What passes 2^130 comes back five times, so limbs 1 to 4 are
/// there five times as well.
struct Factor {
    /// Limbs 0 to 3.
    f: uint32x4_t,
    /// Limbs 1 to 4, five times.
    g: uint32x4_t,
    /// Limb 4.
    l: uint32x4_t,
}

impl Factor {
    #[target_feature(enable = "neon")]
    fn new(h: [u64; 3]) -> Self {
        let l = limbs(h);
        Self { f: words(&[l[0], l[1], l[2], l[3]]), g: words(&[5 * l[1], 5 * l[2], 5 * l[3], 5 * l[4]]), l: vdupq_n_u32(l[4]) }
    }
}

/// `d + a·f[LANE]`, as [`vmlal_laneq_u32`] says it. Given that, LLVM 23 takes a third of the products
/// apart into 64-bit multiplications of single lanes, at four times the instructions: so it is not told.
#[inline]
#[target_feature(enable = "neon")]
fn add_product<const LANE: i32>(mut d: uint64x2_t, a: uint32x2_t, f: uint32x4_t) -> uint64x2_t {
    // SAFETY: arithmetic on these registers alone.
    unsafe {
        core::arch::asm!("umlal {d:v}.2d, {a:v}.2s, {f:v}.s[{lane}]", d = inout(vreg) d, a = in(vreg) a, f = in(vreg) f, lane = const LANE, options(pure, nomem, nostack, preserves_flags));
    }
    d
}

/// `a·f[LANE]`; see [`add_product`].
#[inline]
#[target_feature(enable = "neon")]
fn product<const LANE: i32>(a: uint32x2_t, f: uint32x4_t) -> uint64x2_t {
    let d;
    // SAFETY: arithmetic on these registers alone.
    unsafe {
        core::arch::asm!("umull {d:v}.2d, {a:v}.2s, {f:v}.s[{lane}]", d = lateout(vreg) d, a = in(vreg) a, f = in(vreg) f, lane = const LANE, options(pure, nomem, nostack, preserves_flags));
    }
    d
}

/// Below this many whole blocks the powers of r cost more than they save.
const ENOUGH: usize = 26;

/// Take whole blocks, four at a time, as far as that goes; how many bytes.
///
/// Odd blocks gather in one lane and even ones in the other. A step is `h = h·r^4 + [a, b]·r^2 + [c, d]`
/// in each lane, reduced once; the lanes meet at the end as `odd·r^2 + even·r`.
#[target_feature(enable = "neon")]
fn mac_blocks(mac: &mut Poly1305, data: &[u8]) -> usize {
    let (blocks, _) = data.as_chunks::<16>();
    if blocks.len() < ENOUGH {
        return 0;
    }
    let (start, rest) = blocks.split_at(2);
    let (steps, _) = rest.as_flattened().as_chunks::<64>();

    let r2 = mac.times_r([mac.r[0], mac.r[1], 0]);
    let r4 = mac.times_r(mac.times_r(r2));
    let (p, q) = (Factor::new(r4), Factor::new(r2));
    let (mask, mask32, top) = (vdupq_n_u64(LIMB), vdupq_n_u32(LIMB as u32), vdupq_n_u32(1 << 24));

    let (odd, even) = (limbs(plus(mac.h, &start[0])), limbs(plus([0; 3], &start[1])));
    let [mut h0, mut h1, mut h2, mut h3, mut h4]: [uint32x2_t; 5] = core::array::from_fn(|i| vset_lane_u32::<1>(even[i], vdup_n_u32(odd[i])));
    for step in steps {
        // SAFETY: `step` is sixty-four readable bytes, which is what this loads, and it asks for no more
        // than the bytes' own alignment.
        let uint32x4x4_t(w0, w1, w2, w3) = unsafe { vld4q_u32(step.as_ptr().cast()) };
        let m0 = vandq_u32(w0, mask32);
        let m1 = vandq_u32(vsriq_n_u32::<26>(vshlq_n_u32::<6>(w1), w0), mask32);
        let m2 = vandq_u32(vsriq_n_u32::<20>(vshlq_n_u32::<12>(w2), w1), mask32);
        let m3 = vandq_u32(vsriq_n_u32::<14>(vshlq_n_u32::<18>(w3), w2), mask32);
        let m4 = vorrq_u32(vshrq_n_u32::<8>(w3), top);
        let (a0, a1, a2, a3, a4) = (vget_low_u32(m0), vget_low_u32(m1), vget_low_u32(m2), vget_low_u32(m3), vget_low_u32(m4));

        // Limb i times limb k is of limb i + k, or five times of i + k - 5. Every factor is below 2^29
        // and every h and a below 2^27, so ten products stay below 2^60.
        macro_rules! sum {
            ($(($h:ident, $a:ident, $part:ident, $lane:literal)),*) => {{
                let mut d = None;
                $(d = Some(match d { None => product::<$lane>($h, p.$part), Some(d) => add_product::<$lane>(d, $h, p.$part) });)*
                $(d = d.map(|d| add_product::<$lane>(d, $a, q.$part));)*
                let Some(d) = d else { unreachable!() };
                d
            }};
        }
        let d0 = sum!((h0, a0, f, 0), (h1, a1, g, 3), (h2, a2, g, 2), (h3, a3, g, 1), (h4, a4, g, 0));
        let d1 = sum!((h0, a0, f, 1), (h1, a1, f, 0), (h2, a2, g, 3), (h3, a3, g, 2), (h4, a4, g, 1));
        let d2 = sum!((h0, a0, f, 2), (h1, a1, f, 1), (h2, a2, f, 0), (h3, a3, g, 3), (h4, a4, g, 2));
        let d3 = sum!((h0, a0, f, 3), (h1, a1, f, 2), (h2, a2, f, 1), (h3, a3, f, 0), (h4, a4, g, 3));
        let d4 = sum!((h1, a1, f, 3), (h2, a2, f, 2), (h3, a3, f, 1), (h4, a4, f, 0));
        let d4 = add_product::<0>(add_product::<0>(d4, h0, p.l), a0, q.l);
        let (d0, d1, d2, d3, d4) = (vaddw_high_u32(d0, m0), vaddw_high_u32(d1, m1), vaddw_high_u32(d2, m2), vaddw_high_u32(d3, m3), vaddw_high_u32(d4, m4));

        // two chains of carries at once: 0 1 2 3 4, and 3 4 0 1
        let (d1, d4) = (vsraq_n_u64::<26>(d1, d0), vsraq_n_u64::<26>(d4, d3));
        let (d0, d3) = (vandq_u64(d0, mask), vandq_u64(d3, mask));
        let over = vshrq_n_u64::<26>(d4);
        let d2 = vsraq_n_u64::<26>(d2, d1);
        let d0 = vaddq_u64(d0, vaddq_u64(over, vshlq_n_u64::<2>(over)));
        let (d1, d4) = (vandq_u64(d1, mask), vandq_u64(d4, mask));
        let d3 = vsraq_n_u64::<26>(d3, d2);
        let d1 = vsraq_n_u64::<26>(d1, d0);
        let (d2, d0) = (vandq_u64(d2, mask), vandq_u64(d0, mask));
        let d4 = vsraq_n_u64::<26>(d4, d3);
        let d3 = vandq_u64(d3, mask);
        (h0, h1, h2, h3, h4) = (vmovn_u64(d0), vmovn_u64(d1), vmovn_u64(d2), vmovn_u64(d3), vmovn_u64(d4));
    }

    let h = [h0, h1, h2, h3, h4];
    mac.set(h.map(|v| vget_lane_u32::<0>(v).into()));
    let z = mac.times_r(mac.h);
    mac.set(h.map(|v| vget_lane_u32::<1>(v).into()));
    let (low, carry) = (u128::from(z[0]) | u128::from(z[1]) << 64).overflowing_add(u128::from(mac.h[0]) | u128::from(mac.h[1]) << 64);
    mac.h = mac.times_r([low as u64, (low >> 64) as u64, z[2] + mac.h[2] + u64::from(carry)]);
    32 + 64 * steps.len()
}

/// [`crate::poly1305::tag`].
#[target_feature(enable = "neon")]
pub(crate) fn tag(key: &[u8; 32], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.padded(aad);
    let done = mac_blocks(&mut mac, data);
    mac.padded(&data[done..]);
    mac.lengths(aad.len(), data.len());
    mac.finish()
}

/// One message's keystream: its first batch is made, the rest is not.
struct Stream<'a> {
    state: &'a [u32; 16],
    first: [uint8x16_t; BATCH / 16],
}

impl<'a> Stream<'a> {
    /// From a state whose block counter is zero, and the MAC's key.
    #[target_feature(enable = "neon")]
    fn new(state: &'a [u32; 16]) -> (Self, [u8; 32]) {
        debug_assert_eq!(state[12], 0);
        let first = batch(state, 0);
        let mut key = [0; 32];
        for (k, s) in key.as_chunks_mut::<16>().0.iter_mut().zip(first) {
            store(k, s);
        }
        (Self { state, first }, key)
    }

    /// Encrypt or decrypt `data` with the blocks after the first.
    #[target_feature(enable = "neon")]
    fn apply(self, data: &mut [u8]) {
        let (head, mut rest) = data.split_at_mut(data.len().min(BATCH - BLOCK));
        xor(head, &self.first[BLOCK / 16..]);
        let mut counter = BLOCKS as u32;
        // five blocks at a time where all five are needed, and four where they do
        while rest.len() > BATCH {
            let (part, more) = rest.split_at_mut(rest.len().min(BATCH + BLOCK));
            let (four, one) = batch_and_one(self.state, counter);
            let (front, back) = part.split_at_mut(BATCH);
            xor(front, &four);
            xor(back, &as_vectors(&one));
            counter += BLOCKS as u32 + 1;
            rest = more;
        }
        if !rest.is_empty() {
            xor(rest, &batch(self.state, counter));
        }
    }
}

/// [`crate::Key::seal`], from its state.
#[target_feature(enable = "neon")]
pub(crate) fn seal(state: &[u32; 16], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    let (stream, mac_key) = Stream::new(state);
    stream.apply(data);
    tag(&mac_key, aad, data)
}

/// [`crate::Key::open`], from its state.
#[target_feature(enable = "neon")]
pub(crate) fn open(state: &[u32; 16], aad: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
    let (stream, mac_key) = Stream::new(state);
    let right = crate::same(&self::tag(&mac_key, aad, data), tag);
    if right {
        stream.apply(data);
    }
    right
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chacha;

    /// The same bytes as the portable twin, at every length.
    #[test]
    fn it_is_the_portable_stream() {
        for len in (0..2_200).chain([4_095, 4_096, 4_097, 65_519]) {
            let mut state: [u32; 16] = core::array::from_fn(|i| (i as u32 + 1).wrapping_mul(0x9e37_79b9) ^ len as u32);
            state[..4].copy_from_slice(&chacha::CONSTANTS);
            (state[12], state[13]) = (0, 0);
            let mut ours: std::vec::Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
            let mut portable = ours.clone();
            // SAFETY: NEON is part of the target.
            let key = unsafe {
                let (stream, key) = Stream::new(&state);
                stream.apply(&mut ours);
                key
            };
            assert_eq!(key, chacha::apply(state, &mut portable), "key at {len}");
            assert!(ours == portable, "bytes at {len}");
        }
    }
}
