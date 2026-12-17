//! ChaCha20 on 64-bit Arm, four blocks at a time, one word of all four to a register.
//!
//! A message's first batch gives the MAC's key and the keystream of its first 192 bytes, so that
//! nothing is made for the key alone. A full packet of 1,420 bytes is then exactly six batches.
//!
//! NEON is part of every 64-bit Arm target here, so there is nothing to detect. [`crate::chacha`] gives
//! the same bytes a block at a time, and is what this is tested against.

use core::arch::aarch64::{
    uint8x16_t, uint32x4_t, vaddq_u32, vdupq_n_u32, veorq_u8, veorq_u32, vld1q_u8, vld1q_u32, vqtbl1q_u8, vreinterpretq_u8_u32, vreinterpretq_u16_u32, vreinterpretq_u32_u8, vreinterpretq_u32_u16, vreinterpretq_u32_u64,
    vreinterpretq_u64_u32, vrev32q_u16, vshlq_n_u32, vsriq_n_u32, vst1q_u8, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
};

use crate::poly1305;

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
        let (head, rest) = data.split_at_mut(data.len().min(BATCH - BLOCK));
        xor(head, &self.first[BLOCK / 16..]);
        for (i, part) in rest.chunks_mut(BATCH).enumerate() {
            xor(part, &batch(self.state, ((i + 1) * BLOCKS) as u32));
        }
    }
}

/// [`crate::Key::seal`], from its state.
#[target_feature(enable = "neon")]
pub(crate) fn seal(state: &[u32; 16], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    let (stream, mac_key) = Stream::new(state);
    stream.apply(data);
    poly1305::tag(&mac_key, aad, data)
}

/// [`crate::Key::open`], from its state.
#[target_feature(enable = "neon")]
pub(crate) fn open(state: &[u32; 16], aad: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
    let (stream, mac_key) = Stream::new(state);
    let right = crate::same(&poly1305::tag(&mac_key, aad, data), tag);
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
