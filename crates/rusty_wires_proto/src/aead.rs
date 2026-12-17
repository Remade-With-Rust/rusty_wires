//! ChaCha20-Poly1305 (RFC 8439) for packets, which are short: the keystream is RustCrypto's, taken
//! only in the whole batches its vector code makes, and the MAC is [`crate::poly1305`].
//!
//! The obvious composition makes a batch of keystream for the 32-byte MAC key and throws the rest
//! away, then makes another for every block of the last partial batch. On a full packet that is
//! three times the keystream the packet needs where a batch is eight blocks.

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::{ChaCha20, Key};

use crate::Error;
use crate::crypto::{TAG, same};
use crate::poly1305::Poly1305;

const BLOCK: usize = 64;
/// How many bytes of keystream the vector code makes at once.
const BATCH: usize = BLOCK
    * if cfg!(target_arch = "aarch64") {
        8
    } else if cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
        4
    } else {
        1
    };

/// The 96-bit nonce of a counter: four zero bytes, then the counter, little-endian.
fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

fn xor(data: &mut [u8], stream: &[u8]) {
    for (d, s) in data.iter_mut().zip(stream) {
        *d ^= s;
    }
}

/// One message's cipher: its first batch of keystream is made, the rest is not.
struct Cipher {
    stream: ChaCha20,
    first: [u8; BATCH],
}

impl Cipher {
    /// The cipher, and the MAC keyed with the block of keystream the data does not use.
    fn new(key: &[u8; 32], counter: u64) -> (Self, Poly1305) {
        let mut stream = ChaCha20::new(<&Key>::from(key), &nonce(counter).into());
        let mut first = [0; BATCH];
        stream.write_keystream(&mut first);
        let mut mac_key = [0; 32];
        mac_key.copy_from_slice(&first[..32]);
        (Self { stream, first }, Poly1305::new(&mac_key))
    }

    /// Encrypt or decrypt.
    fn apply(mut self, data: &mut [u8]) {
        let (head, rest) = data.split_at_mut(data.len().min(BATCH - BLOCK));
        xor(head, &self.first[BLOCK..]);
        let (batches, tail) = rest.split_at_mut(rest.len() - rest.len() % BATCH);
        if !batches.is_empty() {
            self.stream.apply_keystream(batches);
        }
        if !tail.is_empty() {
            self.stream.write_keystream(&mut self.first);
            xor(tail, &self.first);
        }
    }
}

/// RFC 8439, section 2.8: each part padded to whole blocks, then both lengths.
fn tag(mut mac: Poly1305, aad: &[u8], sealed: &[u8]) -> [u8; TAG] {
    mac.padded(aad);
    mac.padded(sealed);
    let mut lengths = [0; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(sealed.len() as u64).to_le_bytes());
    mac.padded(&lengths);
    mac.finish()
}

/// Encrypt `data` in place; the tag.
pub(crate) fn seal(key: &[u8; 32], counter: u64, aad: &[u8], data: &mut [u8]) -> [u8; TAG] {
    let (cipher, mac) = Cipher::new(key, counter);
    cipher.apply(data);
    tag(mac, aad, data)
}

/// Decrypt `data` in place, if `expected` proves it. After an error `data` is as it came.
pub(crate) fn open(key: &[u8; 32], counter: u64, aad: &[u8], data: &mut [u8], expected: &[u8; TAG]) -> Result<(), Error> {
    let (cipher, mac) = Cipher::new(key, counter);
    if !same(&tag(mac, aad, data), expected) {
        return Err(Error::BadSeal);
    }
    cipher.apply(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    use std::vec::Vec;

    /// Against RustCrypto's own composition, at every length around every batch.
    #[test]
    fn it_is_the_standard_construction_at_every_length() {
        for len in (0..1_300).chain([1_420, 1_424, 1_500, 4_095, 4_096, 4_097, 65_503]) {
            let key: [u8; 32] = core::array::from_fn(|i| (i * 7 + len) as u8);
            let counter = 0x0123_4567_89ab_cdef ^ len as u64;
            let aad: Vec<u8> = (0..len % 40).map(|i| i as u8).collect();
            let plain: Vec<u8> = (0..len).map(|i| (i * 31 + len) as u8).collect();

            let mut theirs = plain.clone();
            let c = chacha20poly1305::ChaCha20Poly1305::new((&key).into());
            let expected: [u8; TAG] = c.encrypt_inout_detached(&nonce(counter).into(), &aad, theirs.as_mut_slice().into()).unwrap().into();

            let mut ours = plain.clone();
            assert_eq!(seal(&key, counter, &aad, &mut ours), expected, "tag at {len}");
            assert!(ours == theirs, "bytes at {len}");

            let mut wrong = expected;
            wrong[len % 16] ^= 1 << (len % 8);
            assert_eq!(open(&key, counter, &aad, &mut ours, &wrong), Err(Error::BadSeal));
            assert!(ours == theirs, "left as it came at {len}");
            open(&key, counter, &aad, &mut ours, &expected).unwrap();
            assert!(ours == plain, "opened at {len}");
        }
    }

    #[test]
    fn a_seal_opens_only_with_everything_the_same() {
        let key = [7; 32];
        let mut d = *b"across the street";
        let tag = seal(&key, 5, b"aad", &mut d);
        for (counter, aad) in [(6, &b"aad"[..]), (5, b"aae")] {
            assert_eq!(open(&key, counter, aad, &mut d.clone(), &tag), Err(Error::BadSeal));
        }
        open(&key, 5, b"aad", &mut d, &tag).unwrap();
        assert_eq!(&d, b"across the street");
    }
}
