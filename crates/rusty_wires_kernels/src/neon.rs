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
use core::ops::Range;

use crate::a53;
use crate::chacha::columns;
use crate::poly1305::Poly1305;
use crate::{Key, Message};

const BLOCK: usize = 64;
const BLOCKS: usize = 4;
const BATCH: usize = BLOCKS * BLOCK;
/// Double rounds.
const ROUNDS: usize = 10;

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

/// The state's word `i` for four blocks from block `counter` on.
#[inline]
#[target_feature(enable = "neon")]
fn word(state: &[u32; 16], counter: u32, i: usize) -> uint32x4_t {
    if i == 12 { vaddq_u32(vdupq_n_u32(counter), words(&[0, 1, 2, 3])) } else { vdupq_n_u32(state[i]) }
}

/// Encrypt or decrypt four blocks with the keystream from block `counter` on.
#[target_feature(enable = "neon")]
fn batch(state: &[u32; 16], counter: u32, blocks: [&mut [u8; BLOCK]; BLOCKS]) {
    let x = rounds_beside::<0, 0>(state, None, counter, &mut Poly1305::new(&[0; 32]), &[]);
    onto(state, counter, x, blocks);
}

/// The cipher's rounds for four blocks, what [`onto`] wants, and beside them the MAC of `groups`, at most
/// [`ROUNDS`] of them: one with each double round.
///
/// A small Arm core takes one vector instruction a cycle and can take an integer one with it. The cipher is
/// all vector and the MAC all integer, so in one loop body they cost little more than the cipher alone.
/// One after the other, the MAC was a third of a full packet's time on a Cortex-A53.
///
/// Given what [`columns`] made of the state, the first double round does only what differs between blocks,
/// and has no group beside it.
///
/// `FOR` is another number for every caller, and says nothing else. A copy that is called from one place is
/// compiled into it, and what it returns stays in its registers: `#[inline]` alone left one copy for all,
/// with sixteen vectors going through memory each time.
#[inline]
#[target_feature(enable = "neon")]
fn rounds_beside<const N: usize, const FOR: u8>(state: &[u32; 16], begun: Option<&[u32; 16]>, counter: u32, mac: &mut Poly1305, groups: &[[[u8; 16]; N]]) -> [uint32x4_t; 16] {
    let rotate8 = load(&[3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14]);
    let [mut a0, mut a1, mut a2, mut a3, mut b0, mut b1, mut b2, mut b3, mut c0, mut c1, mut c2, mut c3, mut d0, mut d1, mut d2, mut d3]: [uint32x4_t; 16] = core::array::from_fn(|i| word(begun.unwrap_or(state), counter, i));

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
    let rounds = if let Some(begun) = begun {
        // of the first column its first sum is done, and of the others all; what `word` made of d0 is new
        d0 = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(veorq_u32(d0, a0))));
        c0 = vaddq_u32(c0, d0);
        b0 = { let t = veorq_u32(b0, c0); vsriq_n_u32::<20>(vshlq_n_u32::<12>(t), t) };
        a0 = vaddq_u32(a0, b0);
        d0 = vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(veorq_u32(d0, a0)), rotate8));
        c0 = vaddq_u32(c0, d0);
        b0 = { let t = veorq_u32(b0, c0); vsriq_n_u32::<25>(vshlq_n_u32::<7>(t), t) };
        debug_assert_eq!(begun[12], state[12]);
        quarters!((a0, b1, c2, d3), (a1, b2, c3, d0), (a2, b3, c0, d1), (a3, b0, c1, d2));
        ROUNDS - 1
    } else {
        ROUNDS
    };
    debug_assert!(groups.len() <= rounds);
    if !groups.is_empty() {
        let mut sum = mac.running();
        let mut x = [a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3];
        match N {
            2 => a53::beside_two(&mut x, rotate8, &mut sum, groups.as_flattened().as_chunks().0),
            3 => a53::beside_three(&mut x, rotate8, &mut sum, groups.as_flattened().as_chunks().0),
            _ => unreachable!("two or three"),
        }
        [a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3] = x;
        mac.resume(&sum);
    }
    for _ in groups.len()..rounds {
        quarters!((a0, b0, c0, d0), (a1, b1, c1, d1), (a2, b2, c2, d2), (a3, b3, c3, d3));
        quarters!((a0, b1, c2, d3), (a1, b2, c3, d0), (a2, b3, c0, d1), (a3, b0, c1, d2));
    }

    [a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3]
}

/// The end of four blocks whose rounds gave `x`: encrypt or decrypt `blocks`.
///
/// A word of each block becomes four words of one, which go straight onto the data: a row of the state is
/// done with before the next is begun, so that all of it fits the registers.
#[inline]
#[target_feature(enable = "neon")]
fn onto(state: &[u32; 16], counter: u32, x: [uint32x4_t; 16], blocks: [&mut [u8; BLOCK]; BLOCKS]) {
    let [p0, p1, p2, p3] = blocks.map(|b| b.as_chunks_mut::<16>().0);
    for row in 0..4 {
        let x: [uint32x4_t; 4] = core::array::from_fn(|i| vaddq_u32(x[4 * row + i], word(state, counter, 4 * row + i)));
        let pair = |a, b| (vreinterpretq_u64_u32(vtrn1q_u32(a, b)), vreinterpretq_u64_u32(vtrn2q_u32(a, b)));
        let ((p, q), (r, s)) = (pair(x[0], x[1]), pair(x[2], x[3]));
        let put = |d: &mut [u8; 16], v: uint64x2_t| store(d, veorq_u8(load(d), vreinterpretq_u8_u64(v)));
        put(&mut p0[row], vtrn1q_u64(p, r));
        put(&mut p1[row], vtrn1q_u64(q, s));
        put(&mut p2[row], vtrn2q_u64(p, r));
        put(&mut p3[row], vtrn2q_u64(q, s));
    }
}

/// [`onto`] for `data`, a batch or a message's shorter end.
#[inline]
#[target_feature(enable = "neon")]
fn onto_next(state: &[u32; 16], counter: u32, x: [uint32x4_t; 16], data: &mut [u8]) {
    let mut short;
    // one call of `onto` for both, so that it is done here and `x` stays in its registers
    let (blocks, left): (&mut [[u8; BLOCK]; BLOCKS], &mut [u8]) = if data.len() < BATCH {
        short = [[0; BLOCK]; BLOCKS];
        (&mut short, data)
    } else {
        let Some((blocks, left)) = data.as_chunks_mut().0.split_first_chunk_mut() else { unreachable!() };
        (blocks, left.as_flattened_mut())
    };
    onto(state, counter, x, blocks.each_mut());
    if !left.is_empty() {
        unlock(left, blocks.as_flattened());
    }
}

/// Encrypt or decrypt `data` with as much of `stream`.
#[inline]
#[target_feature(enable = "neon")]
fn unlock(data: &mut [u8], stream: &[u8]) {
    let (parts, last) = data.as_chunks_mut::<16>();
    let (streams, _) = stream.as_chunks::<16>();
    for (d, s) in parts.iter_mut().zip(streams) {
        store(d, veorq_u8(load(d), load(s)));
    }
    for (d, s) in last.iter_mut().zip(&stream[16 * parts.len()..]) {
        *d ^= s;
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
    mac.end(&data[done..], aad.len(), data.len())
}

/// What a message's first batch gives beside the MAC's key: three blocks.
const HEAD: usize = BATCH - BLOCK;

/// The MAC's key, from a state whose block counter is zero; `head` is encrypted or decrypted with the
/// three blocks after it.
#[target_feature(enable = "neon")]
fn start(state: &[u32; 16], head: &mut [[u8; BLOCK]; BLOCKS - 1]) -> [u8; 32] {
    debug_assert_eq!(state[12], 0);
    let mut key = [0; BLOCK];
    let [a, b, c] = head;
    batch(state, 0, [&mut key, a, b, c]);
    core::array::from_fn(|i| key[i])
}

/// Encrypt or decrypt the first [`HEAD`] bytes of `data`, or all of it if it is shorter; the MAC's key.
#[inline]
#[target_feature(enable = "neon")]
fn begin(state: &[u32; 16], data: &mut [u8]) -> [u8; 32] {
    if let Some(head) = data.as_chunks_mut().0.first_chunk_mut() {
        return start(state, head);
    }
    let mut head = [[0; BLOCK]; BLOCKS - 1];
    let key = start(state, &mut head);
    unlock(data, head.as_flattened());
    key
}

/// Encrypt or decrypt all of `data`; the MAC's key.
#[target_feature(enable = "neon")]
fn apply(state: &[u32; 16], data: &mut [u8]) -> [u8; 32] {
    let key = begin(state, data);
    if let Some((_, rest)) = data.split_at_mut_checked(HEAD) {
        for (part, i) in rest.chunks_mut(BATCH).zip(1..) {
            let counter = i * BLOCKS as u32;
            let x = rounds_beside::<0, 0>(state, None, counter, &mut Poly1305::new(&[0; 32]), &[]);
            onto_next(state, counter, x, part);
        }
    }
    key
}

/// [`crate::Key::seal`], from its state.
#[target_feature(enable = "neon")]
pub(crate) fn seal(state: &[u32; 16], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    // up to here there is no second batch to do the MAC beside
    if data.len() <= HEAD {
        let key = begin(state, data);
        return tag(&key, aad, data);
    }
    let mut mac = Poly1305::new(&begin(state, data));
    mac.padded(aad);
    // what is encrypted is authenticated beside the next batch: the MAC is always one behind
    let done = seal_rest(state, &mut mac, data);
    mac.end(&data[done..], aad.len(), data.len())
}

/// Encrypt or decrypt the batch `data[at]`, with as much of the MAC beside it as there is: from `done` on,
/// `N` blocks a double round, up to the batch if it is being encrypted and past it if decrypted (`OPEN`).
///
/// One function for all of a batch, so that its sixteen registers are never put into memory between the
/// rounds and the data.
#[inline(never)]
#[target_feature(enable = "neon")]
fn next<const N: usize, const OPEN: bool>(state: &[u32; 16], begun: &[u32; 16], counter: u32, mac: &mut Poly1305, data: &mut [u8], done: &mut usize, at: Range<usize>) {
    let there = if OPEN { data.len() } else { at.start };
    // three blocks a double round want all ten of them
    let (begun, most) = if N == 2 { (Some(begun), ROUNDS - 1) } else { (None, ROUNDS) };
    let (groups, _) = data[*done..there].as_chunks::<16>().0.as_chunks::<N>();
    let groups = &groups[..groups.len().min(most)];
    let x = if OPEN { rounds_beside::<N, 1>(state, begun, counter, mac, groups) } else { rounds_beside::<N, 2>(state, begun, counter, mac, groups) };
    *done += 16 * N * groups.len();
    if OPEN && *done < at.end {
        // the message's last blocks: only they are ever left over
        mac.padded(&data[*done..at.end]);
        *done = at.end;
    }
    onto_next(state, counter, x, &mut data[at]);
}

/// What of `data` comes after its first batch, with the MAC of what is encrypted beside it; how many bytes
/// the MAC has.
#[inline]
#[target_feature(enable = "neon")]
fn seal_rest(state: &[u32; 16], mac: &mut Poly1305, data: &mut [u8]) -> usize {
    let (mut sealed, mut done, mut counter) = (HEAD, 0, BLOCKS as u32);
    if sealed < data.len() {
        let begun = columns(state);
        while sealed < data.len() {
            let end = data.len().min(sealed + BATCH);
            next::<2, false>(state, &begun, counter, mac, data, &mut done, sealed..end);
            sealed = end;
            counter += BLOCKS as u32;
        }
    }
    done
}

/// [`crate::Key::open`], from its state.
#[target_feature(enable = "neon")]
pub(crate) fn open(state: &[u32; 16], aad: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
    // the first batch's keystream waits: nothing is decrypted before the MAC has read it
    let mut head = [[0; BLOCK]; BLOCKS - 1];
    let mut mac = Poly1305::new(&start(state, &mut head));
    mac.padded(aad);
    if data.len() <= HEAD {
        let ahead = mac_blocks(&mut mac, data);
        let right = crate::same(&mac.end(&data[ahead..], aad.len(), data.len()), tag);
        if right {
            unlock(data, head.as_flattened());
        }
        return right;
    }
    open_rest(state, mac, aad.len(), &head, data, tag)
}

/// [`open`] for more than one batch, from where the first one's keystream is made: `head`.
#[inline]
#[target_feature(enable = "neon")]
fn open_rest(state: &[u32; 16], mut mac: Poly1305, aad: usize, head: &[[u8; BLOCK]; BLOCKS - 1], data: &mut [u8], tag: &[u8; 16]) -> bool {
    // The MAC goes first. Beside its first batch it takes three blocks a double round, as that batch wants
    // 448 bytes; two a double round then keep it ahead, and take no time of their own.
    let begun = columns(state);
    let (mut opened, mut done, mut counter) = (HEAD, 0, BLOCKS as u32);
    while opened < data.len() {
        let end = data.len().min(opened + BATCH);
        if opened == HEAD {
            next::<3, true>(state, &begun, counter, &mut mac, data, &mut done, opened..end);
            unlock(&mut data[..HEAD], head.as_flattened());
        } else {
            next::<2, true>(state, &begun, counter, &mut mac, data, &mut done, opened..end);
        }
        opened = end;
        counter += BLOCKS as u32;
    }
    let right = crate::same(&mac.end(&[], aad, data.len()), tag);
    if !right {
        // nobody is to see what a forger had decrypted: the same again puts back what came
        apply(state, data);
    }
    right
}

/// A MAC whose key is known and whose blocks are not all in it: what is left of it can go beside the
/// next message's first batch.
struct Behind {
    mac: Poly1305,
    /// How many of its message's bytes are in.
    done: usize,
}

/// From how many blocks on a MAC goes beside the next message's cipher. Four are what the smallest packets
/// have, and a model of the Cortex-A53 has them 6% faster so than one after the other.
const WORTH: usize = 4;

impl Behind {
    /// The rest of the MAC, and beside as much of it as there is the next message's first batch, as
    /// [`start`]: the tag, and the next MAC's key.
    #[inline(never)]
    #[target_feature(enable = "neon")]
    fn finish_and_start(mut self, data: &[u8], state: &[u32; 16], head: &mut [[u8; BLOCK]; BLOCKS - 1]) -> ([u8; 16], [u8; 32]) {
        let (blocks, _) = data[self.done..].as_chunks::<16>();
        let x = if blocks.len() > 2 * ROUNDS + 1 {
            let (threes, _) = blocks[..blocks.len().min(3 * ROUNDS)].as_chunks::<3>();
            self.done += 48 * threes.len();
            rounds_beside::<3, 3>(state, None, 0, &mut self.mac, threes)
        } else {
            let (pairs, _) = blocks[..blocks.len().min(2 * ROUNDS)].as_chunks::<2>();
            self.done += 32 * pairs.len();
            rounds_beside::<2, 3>(state, None, 0, &mut self.mac, pairs)
        };
        let mut key = [0; BLOCK];
        let [a, b, c] = head;
        onto(state, 0, x, [&mut key, a, b, c]);
        (self.finish(data), core::array::from_fn(|i| key[i]))
    }

    /// Whether it is worth waiting for the next message.
    fn waits(&self, data: &[u8]) -> bool {
        data.len() - self.done >= 16 * WORTH
    }

    fn finish(self, data: &[u8]) -> [u8; 16] {
        self.mac.end(&data[self.done..], 0, data.len())
    }
}

#[inline(never)]
#[target_feature(enable = "neon")]
pub(crate) fn seal_many(key: &Key, messages: &mut [Message<'_>]) {
    let mut behind: Option<Behind> = None;
    for i in 0..messages.len() {
        let (before, [m, ..]) = messages.split_at_mut(i) else { unreachable!() };
        let state = &key.state(m.counter);
        let mac_key = if let (Some(b), Some(last)) = (behind.take(), before.last_mut()) {
            let mut short = [[0; BLOCK]; BLOCKS - 1];
            let key;
            if let Some(head) = m.data.as_chunks_mut().0.first_chunk_mut() {
                (last.tag, key) = b.finish_and_start(last.data, state, head);
            } else {
                (last.tag, key) = b.finish_and_start(last.data, state, &mut short);
                unlock(m.data, short.as_flattened());
            }
            key
        } else {
            begin(state, m.data)
        };
        let mut b = Behind { mac: Poly1305::new(&mac_key), done: 0 };
        b.done = seal_rest(state, &mut b.mac, m.data);
        if b.waits(m.data) && i + 1 < messages.len() {
            behind = Some(b);
        } else {
            // alone, a long one has the vector MAC
            let m = &mut messages[i];
            b.done += mac_blocks(&mut b.mac, &m.data[b.done..]);
            m.tag = b.finish(m.data);
        }
    }
}

#[inline(never)]
#[target_feature(enable = "neon")]
pub(crate) fn open_many(key: &Key, messages: &mut [Message<'_>]) {
    // a short one whose keystream is made and whose MAC is not leaves its keystream in one of these, and
    // the next has the other
    let (mut head, mut other) = (&mut [[0; BLOCK]; BLOCKS - 1], &mut [[0; BLOCK]; BLOCKS - 1]);
    let mut behind: Option<Behind> = None;
    let settle = |m: &mut Message<'_>, tag: [u8; 16], head: &[[u8; BLOCK]; BLOCKS - 1]| {
        m.right = crate::same(&tag, &m.tag);
        if m.right {
            unlock(m.data, head.as_flattened());
        }
    };
    for i in 0..messages.len() {
        let more = i + 1 < messages.len();
        let (before, [m, ..]) = messages.split_at_mut(i) else { unreachable!() };
        let state = &key.state(m.counter);
        core::mem::swap(&mut head, &mut other);
        // it is encrypted in place, so what is there must be zeros
        *head = [[0; BLOCK]; BLOCKS - 1];
        let mac_key = if let (Some(b), Some(last)) = (behind.take(), before.last_mut()) {
            let (tag, key) = b.finish_and_start(last.data, state, head);
            settle(last, tag, other);
            key
        } else {
            start(state, head)
        };
        let mac = Poly1305::new(&mac_key);
        if m.data.len() > HEAD {
            m.right = open_rest(state, mac, 0, head, m.data, &m.tag);
            continue;
        }
        let b = Behind { mac, done: 0 };
        if more && b.waits(m.data) {
            behind = Some(b);
        } else {
            let tag = b.finish(m.data);
            settle(m, tag, head);
        }
    }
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
            let key = unsafe { apply(&state, &mut ours) };
            assert_eq!(key, chacha::apply(state, &mut portable), "key at {len}");
            assert!(ours == portable, "bytes at {len}");
        }
    }
}
