//! ChaCha20 on 64-bit Arm, whose vector code is RustCrypto's and makes eight blocks at a time.
//!
//! It is asked only for whole batches, and a message's first gives both the MAC's key and the
//! start of its keystream. The obvious composition throws most of a batch away for the key, and
//! makes another for each block of a message's end.
//!
//! [`crate::chacha`] gives the same bytes a block at a time, for over twice a packet's instructions.

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};

const BLOCK: usize = 64;
const BATCH: usize = 8 * BLOCK;

fn xor(data: &mut [u8], stream: &[u8]) {
    for (d, s) in data.iter_mut().zip(stream) {
        *d ^= s;
    }
}

/// One message's keystream: its first batch is made, the rest is not.
pub(crate) struct Stream {
    rest: ChaCha20,
    first: [u8; BATCH],
}

impl Stream {
    /// From a state whose block counter is zero, and the MAC's key.
    pub fn new(state: &[u32; 16]) -> (Self, [u8; 32]) {
        debug_assert_eq!(state[12], 0);
        let (mut key, mut nonce) = ([0; 32], [0; 12]);
        for (to, word) in key.chunks_exact_mut(4).zip(&state[4..12]).chain(nonce.chunks_exact_mut(4).zip(&state[13..])) {
            to.copy_from_slice(&word.to_le_bytes());
        }
        let mut rest = ChaCha20::new((&key).into(), (&nonce).into());
        let mut first = [0; BATCH];
        rest.write_keystream(&mut first);
        key.copy_from_slice(&first[..32]);
        (Self { rest, first }, key)
    }

    /// Encrypt or decrypt `data` with the blocks after the first.
    pub fn apply(mut self, data: &mut [u8]) {
        let (head, rest) = data.split_at_mut(data.len().min(BATCH - BLOCK));
        xor(head, &self.first[BLOCK..]);
        let (batches, tail) = rest.split_at_mut(rest.len() - rest.len() % BATCH);
        if !batches.is_empty() {
            self.rest.apply_keystream(batches);
        }
        if !tail.is_empty() {
            self.rest.write_keystream(&mut self.first);
            xor(tail, &self.first);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chacha;

    /// The same bytes as the portable twin, at every length: run on every machine, Arm or not.
    #[test]
    fn it_is_the_portable_stream() {
        for len in (0..2_200).chain([4_095, 4_096, 4_097, 65_519]) {
            let mut state: [u32; 16] = core::array::from_fn(|i| (i as u32 + 1).wrapping_mul(0x9e37_79b9) ^ len as u32);
            state[..4].copy_from_slice(&chacha::CONSTANTS);
            (state[12], state[13]) = (0, 0);
            let mut ours: std::vec::Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
            let mut portable = ours.clone();
            let (stream, key) = Stream::new(&state);
            stream.apply(&mut ours);
            assert_eq!(key, chacha::apply(state, &mut portable), "key at {len}");
            assert!(ours == portable, "bytes at {len}");
        }
    }
}
