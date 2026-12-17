//! ChaCha20-Poly1305 for a key used once, as each of a handshake's is. The work is
//! [`rusty_wires_kernels`]'.

use rusty_wires_kernels::Key;

use crate::Error;
use crate::crypto::TAG;

/// Encrypt `data` in place; the tag.
pub(crate) fn seal(key: &[u8; 32], counter: u64, aad: &[u8], data: &mut [u8]) -> [u8; TAG] {
    Key::new(key).seal(counter, aad, data)
}

/// Decrypt `data` in place, if `tag` proves it. After an error `data` is as it came.
pub(crate) fn open(key: &[u8; 32], counter: u64, aad: &[u8], data: &mut [u8], tag: &[u8; TAG]) -> Result<(), Error> {
    if Key::new(key).open(counter, aad, data, tag) { Ok(()) } else { Err(Error::BadSeal) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 96-bit nonce of a counter: four zero bytes, then the counter, little-endian.
    fn nonce(counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&counter.to_le_bytes());
        n
    }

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
