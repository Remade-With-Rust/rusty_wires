//! The four functions the protocol is built of, over RustCrypto and dalek: BLAKE2s (hash, MAC,
//! HMAC key derivation), X25519 and ChaCha20-Poly1305.

use blake2::digest::{Digest, KeyInit, Mac, consts::U16};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;

pub(crate) const TAG: usize = 16;

/// A peer's X25519 private key: its long-term one, or one handshake's.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

/// A peer's X25519 public key: its name in the protocol.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey(pub [u8; 32]);

impl SecretKey {
    /// From 32 bytes of a cryptographic random source, or a stored key.
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    /// Its bytes, to store it or show it to its owner.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// Its public half.
    pub fn public(&self) -> PublicKey {
        PublicKey(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(self.0)).to_bytes())
    }
    /// The shared secret with `other`; an all-zero one is refused.
    pub(crate) fn agree(&self, other: &PublicKey) -> Result<Zeroizing<[u8; 32]>, Error> {
        let s = x25519_dalek::StaticSecret::from(self.0).diffie_hellman(&x25519_dalek::PublicKey::from(other.0));
        if !s.was_contributory() {
            return Err(Error::WeakKey);
        }
        Ok(Zeroizing::new(s.to_bytes()))
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PublicKey(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("..)")
    }
}

/// BLAKE2s-256 over the parts, one after another.
pub(crate) fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Keyed BLAKE2s with a 16-byte output.
pub(crate) fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    // only ever called with 16- and 32-byte keys, which BLAKE2s takes
    let Ok(mut m) = <Blake2sMac<U16> as KeyInit>::new_from_slice(key) else { return [0; 16] };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Equal, in time that does not depend on where they differ.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// HMAC (RFC 2104) over BLAKE2s-256, whose block is 64 bytes.
fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut inner = Zeroizing::new([0x36u8; 64]);
    let mut outer = Zeroizing::new([0x5cu8; 64]);
    for (i, k) in key.iter().enumerate() {
        inner[i] ^= k;
        outer[i] ^= k;
    }
    let mut h = Blake2s256::new();
    h.update(&inner[..]);
    for p in parts {
        h.update(p);
    }
    let first = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
    Zeroizing::new(hash(&[&outer[..], &first[..]]))
}

/// The protocol's `KDF_n`: `N` keys from a chaining key and an input.
pub(crate) fn kdf<const N: usize>(chain: &[u8; 32], input: &[u8]) -> [Zeroizing<[u8; 32]>; N] {
    let root = hmac(chain, &[input]);
    let mut out = core::array::from_fn(|_| Zeroizing::new([0u8; 32]));
    for i in 0..N {
        let count = [i as u8 + 1];
        out[i] = if i == 0 { hmac(&root, &[&count]) } else { hmac(&root, &[&out[i - 1][..], &count]) };
    }
    out
}

/// The 96-bit nonce of a counter: four zero bytes, then the counter, little-endian.
fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

/// Encrypt `data` in place; the tag.
pub(crate) fn seal(key: &[u8; 32], counter: u64, aad: &[u8], data: &mut [u8]) -> Result<[u8; TAG], Error> {
    let c = ChaCha20Poly1305::new(&(*key).into());
    let tag = c.encrypt_inout_detached(&nonce(counter).into(), aad, data.into()).map_err(|_| Error::BadSeal)?;
    Ok(tag.into())
}

/// Decrypt `data` in place, if `tag` proves it. `data` is meaningless after an error.
pub(crate) fn open(key: &[u8; 32], counter: u64, aad: &[u8], data: &mut [u8], tag: &[u8; TAG]) -> Result<(), Error> {
    let c = ChaCha20Poly1305::new(&(*key).into());
    c.decrypt_inout_detached(&nonce(counter).into(), aad, data.into(), &(*tag).into()).map_err(|_| Error::BadSeal)
}

/// [`seal`] with a random 192-bit nonce (cookies only).
pub(crate) fn xseal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], data: &mut [u8]) -> Result<[u8; TAG], Error> {
    let c = XChaCha20Poly1305::new(&(*key).into());
    let tag = c.encrypt_inout_detached(&(*nonce).into(), aad, data.into()).map_err(|_| Error::BadSeal)?;
    Ok(tag.into())
}

/// [`open`] for [`xseal`].
pub(crate) fn xopen(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], data: &mut [u8], tag: &[u8; TAG]) -> Result<(), Error> {
    let c = XChaCha20Poly1305::new(&(*key).into());
    c.decrypt_inout_detached(&(*nonce).into(), aad, data.into(), &(*tag).into()).map_err(|_| Error::BadSeal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    /// RFC 7693, appendix B.
    #[test]
    fn blake2s_is_the_rfcs() {
        assert_eq!(hash(&[b"a", b"bc"]), hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"));
    }

    /// RFC 7748, section 6.1.
    #[test]
    fn x25519_is_the_rfcs() {
        let a = SecretKey::from_bytes(hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
        let b = SecretKey::from_bytes(hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
        assert_eq!(a.public().0, hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        assert_eq!(b.public().0, hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
        let shared: [u8; 32] = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(*a.agree(&b.public()).unwrap(), shared);
        assert_eq!(*b.agree(&a.public()).unwrap(), shared);
        assert_eq!(a.agree(&PublicKey([0; 32])).unwrap_err(), Error::WeakKey);
    }

    #[test]
    fn a_seal_opens_only_with_everything_the_same() {
        let key = [7; 32];
        let mut d = *b"across the street";
        let tag = seal(&key, 5, b"aad", &mut d).unwrap();
        for (counter, aad) in [(6, &b"aad"[..]), (5, b"aae")] {
            assert_eq!(open(&key, counter, aad, &mut d.clone(), &tag), Err(Error::BadSeal));
        }
        open(&key, 5, b"aad", &mut d, &tag).unwrap();
        assert_eq!(&d, b"across the street");
    }
}
