//! ChaCha20 and Poly1305 (RFC 8439), shaped for packets. A packet is short, so what a general
//! implementation loses at its ends (a batch of keystream for a 32-byte key, another for a few
//! trailing bytes) is most of what there is to win here.
//!
//! Each kernel has a portable twin, which is the one the vector code is tested against and what
//! runs where there is none. No branch and no address depends on a key or on data.

#![no_std]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod chacha;
mod poly1305;
#[cfg(target_arch = "x86_64")]
mod x86;

/// A tag's length.
pub const TAG: usize = 16;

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
        let mac_key = chacha::apply(state, data);
        poly1305::tag(&mac_key, aad, data)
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
        let mac_key = chacha::apply(state, &mut []);
        let right = same(&poly1305::tag(&mac_key, aad, data), tag);
        if right {
            chacha::apply(state, data);
        }
        right
    }

    fn state(&self, counter: u64) -> [u32; 16] {
        let k = &self.0;
        let c = &chacha::CONSTANTS;
        [c[0], c[1], c[2], c[3], k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7], 0, 0, counter as u32, (counter >> 32) as u32]
    }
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
            assert_eq!(expected, poly1305::tag(&key, &[], &data));
        }
    }
}
