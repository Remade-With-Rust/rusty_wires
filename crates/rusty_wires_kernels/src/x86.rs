//! AVX2. Two ChaCha20 kernels: eight blocks with a word of each in every register, for the body of
//! a packet, and pairs of blocks with a row of each in every register, for exactly as much as its end
//! needs. Poly1305 takes four blocks at once.

use core::arch::x86_64::*;

use crate::chacha::columns;
use crate::poly1305::{self, Poly1305};
use crate::{Key, Message, TAG, same};

cpufeatures::new!(avx2, "avx2", "bmi2");

pub(crate) fn there() -> bool {
    avx2::get()
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn load(b: &[u8; 32]) -> __m256i {
    // SAFETY: 32 readable bytes; the instruction asks for no alignment.
    unsafe { _mm256_loadu_si256(b.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn store(b: &mut [u8; 32], v: __m256i) {
    // SAFETY: 32 writable bytes; the instruction asks for no alignment.
    unsafe { _mm256_storeu_si256(b.as_mut_ptr().cast(), v) }
}

/// The byte shuffles that turn every word by 16 and by 8 bits. The compiler is not shown what they are:
/// it would make two instructions of one, for processors without AVX2.
#[derive(Clone, Copy)]
struct Turns {
    by16: __m256i,
    by8: __m256i,
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn turns() -> Turns {
    core::hint::black_box(Turns {
        by16: _mm256_broadcastsi128_si256(_mm_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2)),
        by8: _mm256_broadcastsi128_si256(_mm_set_epi8(14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3)),
    })
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn rot12(v: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_slli_epi32::<12>(v), _mm256_srli_epi32::<20>(v))
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn rot7(v: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_slli_epi32::<7>(v), _mm256_srli_epi32::<25>(v))
}

/// The keystream of `2 * N` blocks from `state`'s counter, in order, 32 bytes to a register.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn pairs<const N: usize>(state: &[u32; 16], counter: u32) -> [[__m256i; 4]; N] {
    let t = turns();
    let row = |i: usize| _mm256_broadcastsi128_si256(_mm_set_epi32(state[i + 3] as i32, state[i + 2] as i32, state[i + 1] as i32, state[i] as i32));
    let (a0, b0, c0, d0) = (row(0), row(4), row(8), row(12));
    let first: [__m256i; N] = core::array::from_fn(|i| {
        let n = counter.wrapping_add(2 * i as u32);
        _mm256_add_epi32(d0, _mm256_set_epi32(0, 0, 0, n.wrapping_add(1) as i32, 0, 0, 0, n as i32))
    });
    let (mut a, mut b, mut c, mut d) = ([a0; N], [b0; N], [c0; N], first);
    for _ in 0..10 {
        for turn in [true, false] {
            for i in 0..N {
                a[i] = _mm256_add_epi32(a[i], b[i]);
                d[i] = _mm256_shuffle_epi8(_mm256_xor_si256(d[i], a[i]), t.by16);
            }
            for i in 0..N {
                c[i] = _mm256_add_epi32(c[i], d[i]);
                b[i] = rot12(_mm256_xor_si256(b[i], c[i]));
            }
            for i in 0..N {
                a[i] = _mm256_add_epi32(a[i], b[i]);
                d[i] = _mm256_shuffle_epi8(_mm256_xor_si256(d[i], a[i]), t.by8);
            }
            for i in 0..N {
                c[i] = _mm256_add_epi32(c[i], d[i]);
                b[i] = rot7(_mm256_xor_si256(b[i], c[i]));
            }
            // columns to diagonals and back
            for i in 0..N {
                if turn {
                    b[i] = _mm256_shuffle_epi32::<0b00_11_10_01>(b[i]);
                    c[i] = _mm256_shuffle_epi32::<0b01_00_11_10>(c[i]);
                    d[i] = _mm256_shuffle_epi32::<0b10_01_00_11>(d[i]);
                } else {
                    b[i] = _mm256_shuffle_epi32::<0b10_01_00_11>(b[i]);
                    c[i] = _mm256_shuffle_epi32::<0b01_00_11_10>(c[i]);
                    d[i] = _mm256_shuffle_epi32::<0b00_11_10_01>(d[i]);
                }
            }
        }
    }
    core::array::from_fn(|i| {
        let (a, b) = (_mm256_add_epi32(a[i], a0), _mm256_add_epi32(b[i], b0));
        let (c, d) = (_mm256_add_epi32(c[i], c0), _mm256_add_epi32(d[i], first[i]));
        [_mm256_permute2x128_si256::<0x20>(a, b), _mm256_permute2x128_si256::<0x20>(c, d), _mm256_permute2x128_si256::<0x31>(a, b), _mm256_permute2x128_si256::<0x31>(c, d)]
    })
}

/// Eight registers of eight words, turned so that each holds one block's.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn turn(v: [__m256i; 8]) -> [__m256i; 8] {
    let t: [__m256i; 8] = [
        _mm256_unpacklo_epi32(v[0], v[1]),
        _mm256_unpackhi_epi32(v[0], v[1]),
        _mm256_unpacklo_epi32(v[2], v[3]),
        _mm256_unpackhi_epi32(v[2], v[3]),
        _mm256_unpacklo_epi32(v[4], v[5]),
        _mm256_unpackhi_epi32(v[4], v[5]),
        _mm256_unpacklo_epi32(v[6], v[7]),
        _mm256_unpackhi_epi32(v[6], v[7]),
    ];
    let u: [__m256i; 8] = [
        _mm256_unpacklo_epi64(t[0], t[2]),
        _mm256_unpackhi_epi64(t[0], t[2]),
        _mm256_unpacklo_epi64(t[1], t[3]),
        _mm256_unpackhi_epi64(t[1], t[3]),
        _mm256_unpacklo_epi64(t[4], t[6]),
        _mm256_unpackhi_epi64(t[4], t[6]),
        _mm256_unpacklo_epi64(t[5], t[7]),
        _mm256_unpackhi_epi64(t[5], t[7]),
    ];
    [
        _mm256_permute2x128_si256::<0x20>(u[0], u[4]),
        _mm256_permute2x128_si256::<0x20>(u[1], u[5]),
        _mm256_permute2x128_si256::<0x20>(u[2], u[6]),
        _mm256_permute2x128_si256::<0x20>(u[3], u[7]),
        _mm256_permute2x128_si256::<0x31>(u[0], u[4]),
        _mm256_permute2x128_si256::<0x31>(u[1], u[5]),
        _mm256_permute2x128_si256::<0x31>(u[2], u[6]),
        _mm256_permute2x128_si256::<0x31>(u[3], u[7]),
    ]
}

/// What the rounds read from memory: the two byte shuffles, and room for the two words that take turns
/// in one register.
#[repr(C, align(32))]
struct Beside {
    turns: Turns,
    c0: __m256i,
    c3: __m256i,
}

/// ChaCha20's rounds over eight blocks, a word of each in every register; all of them after the first
/// round of columns if `BEGUN`.
///
/// Sixteen words and something to turn them with are one more than the registers. A compiler moves 23
/// about in a double round. Here one word of `c` is away at a time, and the quarter rounds are in an order
/// that brings it back twice.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn rounds<const BEGUN: bool>(x: &mut [__m256i; 16]) {
    macro_rules! quarter {
        ($a:literal $b:literal $c:literal $d:literal) => {
            concat!(
                "vpaddd {", $a, "}, {", $a, "}, {", $b, "}\n",
                "vpxor {", $d, "}, {", $d, "}, {", $a, "}\n",
                "vpshufb {", $d, "}, {", $d, "}, ymmword ptr [{m}]\n",
                "vpaddd {", $c, "}, {", $c, "}, {", $d, "}\n",
                "vpxor {", $b, "}, {", $b, "}, {", $c, "}\n",
                "vpslld {t}, {", $b, "}, 12\n",
                "vpsrld {", $b, "}, {", $b, "}, 20\n",
                "vpor {", $b, "}, {", $b, "}, {t}\n",
                "vpaddd {", $a, "}, {", $a, "}, {", $b, "}\n",
                "vpxor {", $d, "}, {", $d, "}, {", $a, "}\n",
                "vpshufb {", $d, "}, {", $d, "}, ymmword ptr [{m} + 32]\n",
                "vpaddd {", $c, "}, {", $c, "}, {", $d, "}\n",
                "vpxor {", $b, "}, {", $b, "}, {", $c, "}\n",
                "vpslld {t}, {", $b, "}, 7\n",
                "vpsrld {", $b, "}, {", $b, "}, 25\n",
                "vpor {", $b, "}, {", $b, "}, {t}\n",
            )
        };
    }
    let mut m = Beside { turns: turns(), c0: x[8], c3: x[11] };
    // the register `c0` holds the last of the row where the loop is entered in its middle
    let mut c0 = if BEGUN { x[11] } else { x[8] };
    // SAFETY: it reads and writes only `m`, by its fields' places, and the registers named.
    unsafe {
        core::arch::asm!(
            "test {n:e}, 1",
            "jnz 3f",
            "2:",
            quarter!("a0" "b0" "c0" "d0"),
            quarter!("a1" "b1" "c1" "d1"),
            quarter!("a2" "b2" "c2" "d2"),
            "vmovdqa ymmword ptr [{m} + 64], {c0}",
            "vmovdqa {c0}, ymmword ptr [{m} + 96]",
            quarter!("a3" "b3" "c0" "d3"),
            "3:",
            quarter!("a0" "b1" "c2" "d3"),
            quarter!("a1" "b2" "c0" "d0"),
            quarter!("a3" "b0" "c1" "d2"),
            "vmovdqa ymmword ptr [{m} + 96], {c0}",
            "vmovdqa {c0}, ymmword ptr [{m} + 64]",
            quarter!("a2" "b3" "c0" "d1"),
            "sub {n:e}, 2",
            "ja 2b",
            m = in(reg) &raw mut m,
            // twice the double rounds, less one if the first is half done
            n = inout(reg) if BEGUN { 19 } else { 20 } => _,
            a0 = inout(ymm_reg) x[0], a1 = inout(ymm_reg) x[1], a2 = inout(ymm_reg) x[2], a3 = inout(ymm_reg) x[3],
            b0 = inout(ymm_reg) x[4], b1 = inout(ymm_reg) x[5], b2 = inout(ymm_reg) x[6], b3 = inout(ymm_reg) x[7],
            c0 = inout(ymm_reg) c0, c1 = inout(ymm_reg) x[9], c2 = inout(ymm_reg) x[10],
            d0 = inout(ymm_reg) x[12], d1 = inout(ymm_reg) x[13], d2 = inout(ymm_reg) x[14], d3 = inout(ymm_reg) x[15],
            t = out(ymm_reg) _,
            options(nostack),
        );
    }
    x[8] = c0;
    x[11] = m.c3;
}

/// The keystream of eight blocks from `counter` on, in order, 32 bytes to a register. `begun` is
/// [`columns`] of `state`, whose own counter is 0.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn eight(state: &[u32; 16], begun: &[u32; 16], counter: u32) -> [__m256i; 16] {
    let word = |i: usize| _mm256_set1_epi32(begun[i] as i32);
    let counters = _mm256_add_epi32(_mm256_set1_epi32(counter as i32), _mm256_set_epi32(7, 6, 5, 4, 3, 2, 1, 0));
    let mut s: [__m256i; 16] = core::array::from_fn(|i| if i == 12 { counters } else { word(i) });
    // the column with the counter; its first sum is done
    let by = turns();
    s[12] = _mm256_shuffle_epi8(_mm256_xor_si256(s[12], s[0]), by.by16);
    s[8] = _mm256_add_epi32(s[8], s[12]);
    s[4] = rot12(_mm256_xor_si256(s[4], s[8]));
    s[0] = _mm256_add_epi32(s[0], s[4]);
    s[12] = _mm256_shuffle_epi8(_mm256_xor_si256(s[12], s[0]), by.by8);
    s[8] = _mm256_add_epi32(s[8], s[12]);
    s[4] = rot7(_mm256_xor_si256(s[4], s[8]));
    rounds::<true>(&mut s);
    s[12] = _mm256_add_epi32(s[12], counters);
    blocks(state, s)
}

/// Eight blocks under one key that need not be of one message: `at` says which block of the message with
/// which counter. `state` is the key's, with no counters in it.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn eight_of(state: &[u32; 16], at: &[(u32, u64); 8]) -> [__m256i; 16] {
    let of = |f: fn(&(u32, u64)) -> u32| {
        let w: [i32; 8] = core::array::from_fn(|i| f(&at[i]) as i32);
        _mm256_set_epi32(w[7], w[6], w[5], w[4], w[3], w[2], w[1], w[0])
    };
    let (block, low, high) = (of(|a| a.0), of(|a| a.1 as u32), of(|a| (a.1 >> 32) as u32));
    let mut s: [__m256i; 16] = core::array::from_fn(|i| match i {
        12 => block,
        14 => low,
        15 => high,
        _ => _mm256_set1_epi32(state[i] as i32),
    });
    rounds::<false>(&mut s);
    s[12] = _mm256_add_epi32(s[12], block);
    s[14] = _mm256_add_epi32(s[14], low);
    s[15] = _mm256_add_epi32(s[15], high);
    blocks(state, s)
}

/// The rounds' words turned into blocks, and `state` added to each.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn blocks(state: &[u32; 16], s: [__m256i; 16]) -> [__m256i; 16] {
    let low = turn([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
    let high = turn([s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15]]);
    // turned, what is added is the same for every block
    let half = |i: usize| _mm256_set_epi32(state[i + 7] as i32, state[i + 6] as i32, state[i + 5] as i32, state[i + 4] as i32, state[i + 3] as i32, state[i + 2] as i32, state[i + 1] as i32, state[i] as i32);
    let (first, second) = (half(0), half(8));
    core::array::from_fn(|i| if i % 2 == 0 { _mm256_add_epi32(low[i / 2], first) } else { _mm256_add_epi32(high[i / 2], second) })
}

/// Encrypt or decrypt at most `4 * 2 * N` halves' worth with whole pairs of blocks.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn end<const N: usize>(state: &[u32; 16], counter: u32, data: &mut [u8]) {
    let stream = pairs::<N>(state, counter);
    xor(data, stream.as_flattened());
}

/// `data ^= stream`, for as much of it as there is.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn xor(data: &mut [u8], stream: &[__m256i]) {
    let (whole, last) = data.as_chunks_mut::<32>();
    let n = whole.len();
    for (d, s) in whole.iter_mut().zip(stream) {
        let v = _mm256_xor_si256(load(d), *s);
        store(d, v);
    }
    if !last.is_empty()
        && let Some(s) = stream.get(n)
    {
        let mut b = [0; 32];
        store(&mut b, *s);
        for (d, s) in last.iter_mut().zip(b) {
            *d ^= s;
        }
    }
}

/// Encrypt or decrypt `data` from `counter` on.
#[target_feature(enable = "avx2,bmi2")]
fn rest(state: &[u32; 16], begun: &[u32; 16], mut counter: u32, mut data: &mut [u8]) {
    while data.len() > 384 {
        let (now, more) = data.split_at_mut(data.len().min(512));
        let stream = eight(state, begun, counter);
        if let Some(now) = now.as_chunks_mut().0.first_chunk_mut::<16>() {
            // straight from the registers it was made in
            for i in 0..16 {
                let v = _mm256_xor_si256(stream[i], load(&now[i]));
                store(&mut now[i], v);
            }
        } else {
            xor(now, &stream);
        }
        counter = counter.wrapping_add(8);
        data = more;
    }
    match data.len() {
        0 => {}
        1..=128 => end::<1>(state, counter, data),
        129..=256 => end::<2>(state, counter, data),
        _ => end::<3>(state, counter, data),
    }
}

/// The first keystream of a message, as much as its length can use: the MAC's key is the first half
/// block, and the data starts at the second block.
macro_rules! with_first {
    ($state:expr, $len:expr, $stream:ident, $begun:ident => $then:expr) => {
        match $len {
            0..=64 => {
                let ($begun, s) = ($state, pairs::<1>($state, 0));
                let $stream = s.as_flattened();
                $then
            }
            65..=192 => {
                let ($begun, s) = ($state, pairs::<2>($state, 0));
                let $stream = s.as_flattened();
                $then
            }
            193..=320 => {
                let ($begun, s) = ($state, pairs::<3>($state, 0));
                let $stream = s.as_flattened();
                $then
            }
            _ => {
                let $begun = &columns($state);
                let s = eight($state, $begun, 0);
                let $stream = &s[..];
                $then
            }
        }
    };
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn mac_key(stream: &[__m256i]) -> [u8; 32] {
    let mut key = [0; 32];
    store(&mut key, stream[0]);
    key
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn apply(state: &[u32; 16], begun: &[u32; 16], stream: &[__m256i], data: &mut [u8]) {
    let (head, more) = data.split_at_mut(data.len().min((stream.len() - 2) * 32));
    xor(head, &stream[2..]);
    if !more.is_empty() {
        rest(state, begun, (stream.len() / 2) as u32, more);
    }
}

#[target_feature(enable = "avx2,bmi2")]
pub(crate) fn seal(state: &[u32; 16], aad: &[u8], data: &mut [u8]) -> [u8; TAG] {
    let key = with_first!(state, data.len(), stream, begun => {
        apply(state, begun, stream, data);
        mac_key(stream)
    });
    tag(&key, aad, data)
}

#[target_feature(enable = "avx2,bmi2")]
pub(crate) fn open(state: &[u32; 16], aad: &[u8], data: &mut [u8], expected: &[u8; TAG]) -> bool {
    with_first!(state, data.len(), stream, begun => {
        let right = same(&tag(&mac_key(stream), aad, data), expected);
        if right {
            apply(state, begun, stream, data);
        }
        right
    })
}

/// From how many bytes four blocks at once are worth their preparations.
const FOUR: usize = 320;

#[target_feature(enable = "avx2,bmi2")]
pub(crate) fn tag(key: &[u8; 32], aad: &[u8], data: &[u8]) -> [u8; TAG] {
    if data.len() < FOUR {
        return poly1305::tag(key, aad, data);
    }
    let mut mac = Poly1305::new(key);
    mac.padded(aad);
    let (fours, end) = data.as_chunks::<64>();
    absorb(&mut mac, fours);
    mac.end(end, aad.len(), data.len())
}

const LIMB: u64 = (1 << 26) - 1;

/// A number below 2^131 in five limbs of 26 bits.
fn limbs(h: [u64; 3]) -> [u64; 5] {
    [h[0] & LIMB, (h[0] >> 26) & LIMB, (h[0] >> 52 | h[1] << 12) & LIMB, (h[1] >> 14) & LIMB, h[1] >> 40 | h[2] << 24]
}

/// A multiplier for four numbers at once: its limbs, then the same times five.
#[repr(C)]
struct By([__m256i; 10]);

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn by(limbs: [__m256i; 5]) -> By {
    let five = |v: __m256i| _mm256_add_epi32(v, _mm256_slli_epi32::<2>(v));
    let [a, b, c, d, e] = limbs;
    By([a, b, c, d, e, five(a), five(b), five(c), five(d), five(e)])
}

/// [`by`] with the first lane's number in all four.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn by_first(b: &By) -> By {
    By(core::array::from_fn(|i| _mm256_broadcastq_epi64(_mm256_castsi256_si128(b.0[i]))))
}

/// [`limbs`] of four numbers at once.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn limbs_of(n: [[u64; 3]; 4]) -> [__m256i; 5] {
    let word = |i: usize| _mm256_set_epi64x(n[3][i] as i64, n[2][i] as i64, n[1][i] as i64, n[0][i] as i64);
    let [a, b, c, d, e] = cut(word(0), word(1));
    [a, b, c, d, _mm256_or_si256(e, _mm256_slli_epi64::<24>(word(2)))]
}

/// The low halves of `a`'s four lanes times those of the multiplier's limb at byte `AT`, which is
/// read by the multiplication itself. The compiler, left to itself, loads whatever is used twice into
/// a register; there are ten of these and sixteen registers, so it then moves everything about.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn mul<const AT: usize>(a: __m256i, by: &By) -> __m256i {
    const { assert!(AT % 32 == 0 && AT < size_of::<By>()) };
    let product;
    // SAFETY: reads the 32 bytes at `AT` in `by`, which holds them, and writes one register.
    unsafe {
        core::arch::asm!(
            "vpmuludq {product}, {a}, ymmword ptr [{by} + {at}]",
            product = lateout(ymm_reg) product,
            a = in(ymm_reg) a,
            by = in(reg) by,
            at = const AT,
            options(pure, readonly, nostack, preserves_flags),
        );
    }
    product
}

/// `sum + h * by`, not carried: the limbs may reach 60 bits, so two products fit before one is.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn add_product(mut d: [__m256i; 5], h: [__m256i; 5], by: &By) -> [__m256i; 5] {
    macro_rules! limb {
        ($l:literal: $($i:literal $by:literal),*) => {
            $(d[$i] = _mm256_add_epi64(d[$i], mul::<{ 32 * $by }>(h[$l], by));)*
        };
    }
    limb!(0: 0 0, 1 1, 2 2, 3 3, 4 4);
    limb!(1: 0 9, 1 0, 2 1, 3 2, 4 3);
    limb!(2: 0 8, 1 9, 2 0, 3 1, 4 2);
    limb!(3: 0 7, 1 8, 2 9, 3 0, 4 1);
    limb!(4: 0 6, 1 7, 2 8, 3 9, 4 0);
    d
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn product(h: [__m256i; 5], by: &By) -> [__m256i; 5] {
    add_product([_mm256_setzero_si256(); 5], h, by)
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn carry([d0, d1, d2, d3, d4]: [__m256i; 5]) -> [__m256i; 5] {
    let limb = _mm256_set1_epi64x(LIMB as i64);
    let over = |v: __m256i| _mm256_srli_epi64::<26>(v);
    let low = |v: __m256i| _mm256_and_si256(v, limb);
    // two chains side by side
    let (d1, d4) = (_mm256_add_epi64(d1, over(d0)), _mm256_add_epi64(d4, over(d3)));
    let (d0, d3) = (low(d0), low(d3));
    let c = over(d4);
    let (d2, d0) = (_mm256_add_epi64(d2, over(d1)), _mm256_add_epi64(d0, _mm256_add_epi64(c, _mm256_slli_epi64::<2>(c))));
    let (d1, d4) = (low(d1), low(d4));
    let (d3, d1) = (_mm256_add_epi64(d3, over(d2)), _mm256_add_epi64(d1, over(d0)));
    let (d2, d0) = (low(d2), low(d0));
    let d4 = _mm256_add_epi64(d4, over(d3));
    [d0, d1, d2, low(d3), d4]
}

/// Four numbers of 128 bits, given as their low and high words, in limbs.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn cut(lo: __m256i, hi: __m256i) -> [__m256i; 5] {
    let limb = _mm256_set1_epi64x(LIMB as i64);
    [
        _mm256_and_si256(lo, limb),
        _mm256_and_si256(_mm256_srli_epi64::<26>(lo), limb),
        _mm256_and_si256(_mm256_or_si256(_mm256_srli_epi64::<52>(lo), _mm256_slli_epi64::<12>(hi)), limb),
        _mm256_and_si256(_mm256_srli_epi64::<14>(hi), limb),
        _mm256_srli_epi64::<40>(hi),
    ]
}

/// Four blocks as limbs, with the bit past the end of each. Blocks stand in the order 0, 2, 1, 3.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn split(b: &[u8; 64]) -> [__m256i; 5] {
    let (halves, _) = b.as_chunks::<32>();
    let (x, y) = (load(&halves[0]), load(&halves[1]));
    let [a, b, c, d, e] = cut(_mm256_unpacklo_epi64(x, y), _mm256_unpackhi_epi64(x, y));
    [a, b, c, d, _mm256_or_si256(e, _mm256_set1_epi64x(1 << 24))]
}

/// `h = h * r^4 + block`, for each group of four.
///
/// Not inlined, so that the multiplier comes from memory: the compiler would follow how it was made,
/// lose sight of its upper halves being zero, and multiply everything twice.
#[inline(never)]
#[target_feature(enable = "avx2,bmi2")]
fn run(mut h: [__m256i; 5], r4: &By, r8: &By, fours: &[[u8; 64]]) -> [__m256i; 5] {
    let (twos, one) = fours.as_chunks::<2>();
    for [x, y] in twos {
        // (h * r^4 + x) * r^4 + y, with one carry for both products
        h = plus(carry(add_product(product(h, r8), split(x), r4)), split(y));
    }
    for four in one {
        h = plus(carry(product(h, r4)), split(four));
    }
    h
}

#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn plus(h: [__m256i; 5], m: [__m256i; 5]) -> [__m256i; 5] {
    core::array::from_fn(|i| _mm256_add_epi64(h[i], m[i]))
}

/// What [`Poly1305::padded`] does, for whole groups of four blocks.
#[target_feature(enable = "avx2,bmi2")]
fn absorb(mac: &mut Poly1305, fours: &[[u8; 64]]) {
    let Some((head, body)) = fours.split_first() else { return };
    let r1 = [mac.r[0], mac.r[1], 0];
    let r2 = mac.times_r(r1);
    let r3 = mac.times_r(r2);
    let r4 = mac.times_r(r3);
    // each block by the power it is still short of at the end
    let each = by(limbs_of([r4, r2, r3, r1]));
    let r4 = by_first(&each);
    let r8 = by(carry(product([r4.0[0], r4.0[1], r4.0[2], r4.0[3], r4.0[4]], &r4)));

    // what came before goes with the first block
    let before = limbs(mac.h);
    let h = plus(split(head), core::array::from_fn(|i| _mm256_set_epi64x(0, 0, 0, before[i] as i64)));
    let h = run(h, &r4, &r8, body);
    let h = carry(product(h, &each));
    let l: [u64; 5] = core::array::from_fn(|i| {
        let two = _mm_add_epi64(_mm256_castsi256_si128(h[i]), _mm256_extracti128_si256::<1>(h[i]));
        _mm_extract_epi64::<0>(two) as u64 + _mm_extract_epi64::<1>(two) as u64
    });
    mac.set(l);
}

#[target_feature(enable = "avx2,bmi2")]
pub(crate) fn x25519(key: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    crate::x25519::x25519(key, u)
}

#[target_feature(enable = "avx2,bmi2")]
pub(crate) fn x25519_two(a: (&[u8; 32], &[u8; 32]), b: (&[u8; 32], &[u8; 32])) -> [[u8; 32]; 2] {
    crate::x25519::x25519_two(a, b)
}

/// [`crate::blake2s::compress`], a row of the state to a register.
#[target_feature(enable = "avx2,bmi2")]
pub(crate) fn blake2s(h: &mut [u32; 8], block: &[u8; 64], count: u64, end: u32) {
    use crate::blake2s::{IV, ORDER};
    let row = |w: [u32; 4]| _mm_set_epi32(w[3] as i32, w[2] as i32, w[1] as i32, w[0] as i32);
    let (words, _) = block.as_chunks::<4>();
    // the words a round wants, each read where it is
    macro_rules! pick {
        ($r:literal: $($i:literal)*) => {
            row([$(u32::from_le_bytes(words[const { ORDER[$r][$i] }])),*])
        };
    }
    let (h0, h1) = (row([h[0], h[1], h[2], h[3]]), row([h[4], h[5], h[6], h[7]]));
    let (mut a, mut b, mut c) = (h0, h1, row([IV[0], IV[1], IV[2], IV[3]]));
    let mut d = _mm_xor_si128(row([IV[4], IV[5], IV[6], IV[7]]), row([count as u32, (count >> 32) as u32, end, 0]));
    let by16 = _mm_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    let by8 = _mm_set_epi8(12, 15, 14, 13, 8, 11, 10, 9, 4, 7, 6, 5, 0, 3, 2, 1);
    macro_rules! half {
        ($m:expr, $turn:expr, $right:literal, $left:literal) => {
            a = _mm_add_epi32(_mm_add_epi32(a, $m), b);
            d = _mm_shuffle_epi8(_mm_xor_si128(d, a), $turn);
            c = _mm_add_epi32(c, d);
            let t = _mm_xor_si128(b, c);
            b = _mm_or_si128(_mm_srli_epi32::<$right>(t), _mm_slli_epi32::<$left>(t));
        };
    }
    macro_rules! rounds {
        ($($r:literal)*) => {
            $(
                half!(pick!($r: 0 2 4 6), by16, 12, 20);
                half!(pick!($r: 1 3 5 7), by8, 7, 25);
                b = _mm_shuffle_epi32::<0b00_11_10_01>(b);
                c = _mm_shuffle_epi32::<0b01_00_11_10>(c);
                d = _mm_shuffle_epi32::<0b10_01_00_11>(d);
                half!(pick!($r: 8 10 12 14), by16, 12, 20);
                half!(pick!($r: 9 11 13 15), by8, 7, 25);
                b = _mm_shuffle_epi32::<0b10_01_00_11>(b);
                c = _mm_shuffle_epi32::<0b01_00_11_10>(c);
                d = _mm_shuffle_epi32::<0b00_11_10_01>(d);
            )*
        };
    }
    rounds!(0 1 2 3 4 5 6 7 8 9);
    let halves = [_mm_xor_si128(h0, _mm_xor_si128(a, c)), _mm_xor_si128(h1, _mm_xor_si128(b, d))];
    // SAFETY: two registers of 16 bytes into the 32 of `h`; the instruction asks for no alignment.
    unsafe {
        _mm_storeu_si128(h.as_mut_ptr().cast(), halves[0]);
        _mm_storeu_si128(h.as_mut_ptr().add(4).cast(), halves[1]);
    }
}

/// How many blocks a message takes, with the one its MAC's key is from.
fn blocks_of(m: &Message<'_>) -> usize {
    1 + m.data.len().div_ceil(64)
}

/// How many of the first messages fit one batch of eight blocks together: one if no two do.
fn fit(messages: &[Message<'_>]) -> usize {
    let (mut many, mut used) = (0, 0);
    for m in messages {
        used += blocks_of(m);
        if used > 8 {
            break;
        }
        many += 1;
    }
    many.max(1)
}

/// The keystream of messages that [`fit`] one batch, one after another, each from its MAC's key on.
#[inline]
#[target_feature(enable = "avx2,bmi2")]
fn together(state: &[u32; 16], messages: &[Message<'_>]) -> [__m256i; 16] {
    let (mut at, mut used) = ([(0, 0); 8], 0);
    for m in messages {
        let blocks = blocks_of(m);
        for (i, lane) in at[used..].iter_mut().take(blocks).enumerate() {
            *lane = (i as u32, m.counter);
        }
        used += blocks;
    }
    eight_of(state, &at)
}

#[target_feature(enable = "avx2,bmi2")]
pub(crate) fn seal_many(key: &Key, mut messages: &mut [Message<'_>]) {
    let state = key.state(0);
    while !messages.is_empty() {
        let (now, more) = messages.split_at_mut(fit(messages));
        if let [m] = now {
            m.tag = seal(&key.state(m.counter), &[], m.data);
        } else {
            let stream = together(&state, now);
            let mut stream = &stream[..];
            for m in now {
                let next = 2 * blocks_of(m);
                xor(m.data, &stream[2..]);
                m.tag = tag(&mac_key(stream), &[], m.data);
                stream = &stream[next..];
            }
        }
        messages = more;
    }
}

#[target_feature(enable = "avx2,bmi2")]
pub(crate) fn open_many(key: &Key, mut messages: &mut [Message<'_>]) {
    let state = key.state(0);
    while !messages.is_empty() {
        let (now, more) = messages.split_at_mut(fit(messages));
        if let [m] = now {
            m.right = open(&key.state(m.counter), &[], m.data, &m.tag);
        } else {
            let stream = together(&state, now);
            let mut stream = &stream[..];
            for m in now {
                let next = 2 * blocks_of(m);
                m.right = same(&tag(&mac_key(stream), &[], m.data), &m.tag);
                if m.right {
                    xor(m.data, &stream[2..]);
                }
                stream = &stream[next..];
            }
        }
        messages = more;
    }
}
