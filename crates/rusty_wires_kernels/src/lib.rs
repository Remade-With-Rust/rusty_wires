//! ChaCha20 and Poly1305 (RFC 8439), shaped for packets. A packet is short, so what a general
//! implementation loses at its ends (a batch of keystream for a 32-byte key, another for a few
//! trailing bytes) is most of what there is to win here.
//!
//! The vector code is for x86-64 with AVX2 and BMI2. On 64-bit Arm the ChaCha20 and the
//! Poly1305 are in NEON and the rest is portable. Each kernel has a portable twin, which is the one the vector code is tested
//! against and what runs where there is none.
//!
//! **Experimental.** Tested against RustCrypto, curve25519-dalek, the RFCs' vectors and WireGuard's
//! own Go implementation, and reviewed by nobody outside. No branch and no address depends on a key or on data.

#![no_std]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod blake2s;
#[cfg_attr(all(target_arch = "aarch64", not(test)), allow(dead_code))]
mod chacha;
#[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
compile_error!("64-bit Arm without NEON is not supported");
#[cfg(target_arch = "aarch64")]
mod a53;
#[cfg(target_arch = "aarch64")]
mod neon;
#[cfg_attr(all(target_arch = "aarch64", not(test)), allow(dead_code))]
mod poly1305;
mod x25519;
#[cfg(target_arch = "x86_64")]
mod x86;

pub use blake2s::Blake2s;

/// A tag's length.
pub const TAG: usize = 16;

/// One of several messages under one key, for [`Key::seal_many`] and [`Key::open_many`].
pub struct Message<'a> {
    /// Its counter: no two sealed under a key may share one.
    pub counter: u64,
    /// Encrypted or decrypted in place.
    pub data: &'a mut [u8],
    /// Written by sealing, read by opening.
    pub tag: [u8; TAG],
    /// Whether opening found the tag right. If not, `data` is as it came.
    pub right: bool,
}

/// A key, ready for messages. Wiped when it goes.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Key([u32; 8]);

impl Key {
    /// From its 32 bytes.
    pub fn new(key: &[u8; 32]) -> Self {
        let (words, _) = key.as_chunks::<4>();
        Self(core::array::from_fn(|i| u32::from_le_bytes(words[i])))
    }

    /// Encrypt `data` in place; the tag. The nonce is four zero bytes and `counter`, little-endian.
    pub fn seal(&self, counter: u64, aad: &[u8], data: &mut [u8]) -> [u8; TAG] {
        let state = self.state(counter);
        #[cfg(target_arch = "x86_64")]
        if x86::there() {
            // SAFETY: AVX2 and BMI2 are there, which is all this asks.
            return unsafe { x86::seal(&state, aad, data) };
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: NEON, which is all this asks, is part of every such target we build for.
            unsafe { neon::seal(&state, aad, data) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let mac_key = chacha::apply(state, data);
            poly1305::tag(&mac_key, aad, data)
        }
    }

    /// Decrypt `data` in place if `tag` is right; whether it was. If not, `data` is as it came.
    #[must_use]
    pub fn open(&self, counter: u64, aad: &[u8], data: &mut [u8], tag: &[u8; TAG]) -> bool {
        let state = self.state(counter);
        #[cfg(target_arch = "x86_64")]
        if x86::there() {
            // SAFETY: AVX2 and BMI2 are there, which is all this asks.
            return unsafe { x86::open(&state, aad, data, tag) };
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: as above.
            unsafe { neon::open(&state, aad, data, tag) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let mac_key = chacha::apply(state, &mut []);
            let right = same(&poly1305::tag(&mac_key, aad, data), tag);
            if right {
                chacha::apply(state, data);
            }
            right
        }
    }

    /// [`Self::seal`] each of them, with no additional data. Short ones share the vector code's batches,
    /// and on 64-bit Arm one's MAC is worked out beside the next one's cipher.
    pub fn seal_many(&self, messages: &mut [Message<'_>]) {
        #[cfg(target_arch = "x86_64")]
        if x86::there() {
            // SAFETY: AVX2 and BMI2 are there, which is all this asks.
            return unsafe { x86::seal_many(self, messages) };
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: NEON, which is all this asks, is part of every such target we build for.
            unsafe { neon::seal_many(self, messages) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        for m in messages {
            m.tag = self.seal(m.counter, &[], m.data);
        }
    }

    /// [`Self::open`] each of them, as [`Self::seal_many`] seals. One that is wrong harms no other.
    pub fn open_many(&self, messages: &mut [Message<'_>]) {
        #[cfg(target_arch = "x86_64")]
        if x86::there() {
            // SAFETY: AVX2 and BMI2 are there, which is all this asks.
            return unsafe { x86::open_many(self, messages) };
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: as above.
            unsafe { neon::open_many(self, messages) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        for m in messages {
            m.right = self.open(m.counter, &[], m.data, &m.tag);
        }
    }

    /// Whether both are the same key, in time that does not depend on where they differ.
    #[must_use]
    pub fn is(&self, other: &Self) -> bool {
        let two = |k: &[u32; 8], i: usize| u64::from(k[i]) | u64::from(k[i + 1]) << 32;
        core::hint::black_box([0, 2, 4, 6].iter().fold(0, |d, &i| d | (two(&self.0, i) ^ two(&other.0, i)))) == 0
    }

    fn state(&self, counter: u64) -> [u32; 16] {
        let k = &self.0;
        let c = &chacha::CONSTANTS;
        [c[0], c[1], c[2], c[3], k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7], 0, 0, counter as u32, (counter >> 32) as u32]
    }
}

/// X25519 (RFC 7748): `key` times the point `u`. All zeros for a point of small order, which the
/// caller must refuse.
#[must_use]
pub fn x25519(key: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if x86::there() {
        // SAFETY: AVX2 and BMI2 are there, which is all this asks.
        return unsafe { x86::x25519(key, u) };
    }
    x25519::x25519(key, u)
}

/// Two of [`x25519`], for less than twice one.
#[must_use]
pub fn x25519_two(a: (&[u8; 32], &[u8; 32]), b: (&[u8; 32], &[u8; 32])) -> [[u8; 32]; 2] {
    #[cfg(target_arch = "x86_64")]
    if x86::there() {
        // SAFETY: AVX2 and BMI2 are there, which is all this asks.
        return unsafe { x86::x25519_two(a, b) };
    }
    x25519::x25519_two(a, b)
}

/// Equal, in time that does not depend on where they differ.
pub(crate) fn same(a: &[u8; TAG], b: &[u8; TAG]) -> bool {
    let differ = u128::from_ne_bytes(*a) ^ u128::from_ne_bytes(*b);
    core::hint::black_box(differ as u64 | (differ >> 64) as u64) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn portable(key: &Key, counter: u64, aad: &[u8], data: &mut [u8]) -> [u8; TAG] {
        let k = chacha::apply(key.state(counter), data);
        poly1305::tag(&k, aad, data)
    }

    /// RFC 8439, section 2.8.2, but for its nonce, whose first four bytes are not zero: through the
    /// portable parts, which take any state.
    #[test]
    fn it_is_the_rfcs() {
        let key = Key::new(&core::array::from_fn(|i| 0x80 + i as u8));
        let mut state = key.state(u64::from_le_bytes([0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47]));
        state[13] = 7;
        let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let mut data = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mac_key = chacha::apply(state, &mut data);
        assert_eq!(data[..8], [0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb]);
        let tag = [0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91];
        assert_eq!(poly1305::tag(&mac_key, &aad, &data), tag);
    }

    /// What runs here against the portable twins, at every length.
    #[test]
    fn the_vector_code_is_the_portable_code() {
        for len in (0..2_200).chain([4_095, 4_096, 4_097, 9_000, 65_519]) {
            let key = Key::new(&core::array::from_fn(|i| (i * 11 + len * 3) as u8));
            let counter = (len as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let aad: Vec<u8> = (0..len % 50).map(|i| i as u8).collect();
            // all ones now and then: where the MAC's carries are longest
            let plain: Vec<u8> = (0..len).map(|i| if len % 5 == 0 { 0xff } else { (i * 29 + len) as u8 }).collect();
            let (mut a, mut b) = (plain.clone(), plain.clone());
            let tag = portable(&key, counter, &aad, &mut a);
            assert_eq!(key.seal(counter, &aad, &mut b), tag, "tag at {len}");
            assert!(a == b, "bytes at {len}");
            let mut wrong = tag;
            wrong[len % 16] ^= 0x80;
            assert!(!key.open(counter, &aad, &mut b, &wrong) && a == b, "left alone at {len}");
            assert!(key.open(counter, &aad, &mut b, &tag) && b == plain, "opened at {len}");
        }
    }

    /// Several at once are each of them alone, whatever their lengths, and a forged one among them is
    /// found and left as it came.
    #[test]
    fn many_are_each_alone() {
        let mut x = 1u64;
        let mut random = |below: usize| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (x >> 33) as usize % below
        };
        let lengths = [0, 1, 15, 16, 48, 63, 64, 65, 80, 128, 160, 191, 192, 193, 208, 256, 320, 321, 448, 512, 576, 1_280, 1_420];
        for round in 0..3_000 {
            let key = Key::new(&core::array::from_fn(|i| (i * 7 + round) as u8));
            let plain: Vec<Vec<u8>> = (0..random(12)).map(|_| {
                let len = match round % 3 { 0 => lengths[random(lengths.len())], 1 => random(200), _ => random(1_500) };
                (0..len).map(|_| random(256) as u8).collect()
            }).collect();
            let start = if round % 7 == 0 { u64::from(u32::MAX) - 3 } else { round as u64 };
            let alone: Vec<(Vec<u8>, [u8; TAG])> = plain.iter().enumerate().map(|(i, p)| {
                let mut p = p.clone();
                let tag = portable(&key, start + i as u64, &[], &mut p);
                (p, tag)
            }).collect();
            let mut bytes = plain.clone();
            let mut messages: Vec<Message> = bytes.iter_mut().enumerate().map(|(i, data)| Message { counter: start + i as u64, data, tag: [0; TAG], right: false }).collect();
            key.seal_many(&mut messages);
            for (i, (m, (data, tag))) in messages.iter().zip(&alone).enumerate() {
                assert!(*m.data == data[..] && m.tag == *tag, "{i} of round {round}, {} bytes", data.len());
            }
            let forged = random(24);
            if let Some(m) = messages.get_mut(forged) {
                if m.data.is_empty() || round % 2 == 0 { m.tag[random(TAG)] ^= 1 << random(8) } else { let at = random(m.data.len()); m.data[at] ^= 1 << random(8) }
            }
            let came: Option<Vec<u8>> = messages.get(forged).map(|m| m.data.to_vec());
            key.open_many(&mut messages);
            for (i, (m, p)) in messages.iter().zip(&plain).enumerate() {
                assert_eq!(m.right, i != forged, "{i} of round {round}");
                assert!(*m.data == *if i == forged { came.as_ref().unwrap() } else { p }, "{i} of round {round}");
            }
        }
    }

    fn hex(s: &str) -> [u8; 32] {
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    /// RFC 7748, section 5.2, with its thousand rounds.
    #[test]
    fn x25519_is_the_rfcs() {
        let (k, u) = (hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
        assert_eq!(x25519(&k, &u), hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
        let mut nine = [0; 32];
        nine[0] = 9;
        let (mut k, mut u) = (nine, nine);
        for i in 0..1_000 {
            (k, u) = (x25519(&k, &u), k);
            if i == 0 {
                assert_eq!(k, hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
            }
        }
        assert_eq!(k, hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
    }

    /// Against curve25519-dalek: random inputs, and the ones chosen to break such code, which are the
    /// numbers around 0, the prime, its double and 2^256, and the points of small order.
    #[test]
    fn x25519_is_daleks() {
        let mut points: Vec<[u8; 32]> = std::vec![
            hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        ];
        for near in [[0u8; 32], hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), hex("daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), [0xff; 32]] {
            for by in -24i32..=24 {
                // by, added with its carry
                let mut p = near;
                let mut carry = by;
                for b in &mut p {
                    let s = i32::from(*b) + carry;
                    *b = s as u8;
                    carry = s >> 8;
                }
                points.push(p);
            }
        }
        let mut x = 7u64;
        let mut random = || {
            core::array::from_fn::<u8, 32, _>(|_| {
                x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                (x >> 56) as u8
            })
        };
        for i in 0..4_000 {
            let mut p = random();
            // words of all ones and all zeros, where carries run furthest
            if i % 2 == 0 {
                for (n, w) in p.chunks_exact_mut(8).enumerate() {
                    if i >> (n + 1) & 1 == 1 {
                        w.fill(if i >> 5 & 1 == 1 { 0xff } else { 0 });
                    }
                }
            }
            points.push(p);
        }
        let dalek = |k: &[u8; 32], u: &[u8; 32]| curve25519_dalek::MontgomeryPoint(*u).mul_clamped(*k).0;
        let mut last = (random(), points[0]);
        for (i, u) in points.iter().enumerate() {
            let k = match i % 16 {
                0 => [0; 32],
                1 => [0xff; 32],
                _ => random(),
            };
            let expected = dalek(&k, u);
            assert_eq!(x25519(&k, u), expected, "{k:x?} {u:x?}");
            assert_eq!(x25519::x25519(&k, u), expected, "portable {k:x?} {u:x?}");
            assert_eq!(x25519_two((&last.0, &last.1), (&k, u)), [dalek(&last.0, &last.1), expected]);
            last = (k, *u);
        }
    }

    /// The MAC alone, over data an attacker would choose: any bytes, not only a cipher's output.
    #[test]
    fn the_vector_mac_is_the_portable_one_on_hard_data() {
        for seed in 0..3_000u32 {
            let mut x = u64::from(seed) | 1 << 40;
            let mut next = || {
                x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                (x >> 33) as u8
            };
            let hard = [0x00, 0xff, 0xfe, 0x01, 0x80, 0xfb];
            let mut byte = || if seed % 3 == 0 { next() } else { hard[usize::from(next()) % if seed % 3 == 1 { 2 } else { 6 }] };
            let key: [u8; 32] = core::array::from_fn(|_| byte());
            let data: Vec<u8> = (0..seed as usize % 700).map(|_| byte()).collect();
            let expected = poly1305::tag(&key, &[], &data);
            #[cfg(target_arch = "x86_64")]
            if x86::there() {
                // SAFETY: AVX2 and BMI2 are there.
                assert_eq!(unsafe { x86::tag(&key, &[], &data) }, expected, "{seed}");
            }
            #[cfg(target_arch = "aarch64")]
            // SAFETY: NEON is part of the target.
            assert_eq!(unsafe { neon::tag(&key, &[], &data) }, expected, "{seed}");
            assert_eq!(expected, poly1305::tag(&key, &[], &data));
        }
    }
}
