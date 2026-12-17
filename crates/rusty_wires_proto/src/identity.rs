//! What does not change from one handshake to the next: this side's keys, and for each peer what they
//! make together. Worked out once, so a handshake costs only what is new in it.

use zeroize::Zeroizing;

use crate::crypto::{PublicKey, SecretKey, hash};
use crate::{Error, handshake::CHAIN};

const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";

/// A public key, and what every handshake message to it starts from.
#[derive(Debug, Clone)]
pub(crate) struct Name {
    pub public: PublicKey,
    /// The transcript once it holds the protocol's name and this key.
    pub opening: [u8; 32],
    /// The key of the first MAC on messages to it.
    pub mac1: [u8; 32],
}

impl Name {
    fn new(public: PublicKey) -> Self {
        Self { opening: hash(&[&hash(&[&CHAIN, IDENTIFIER]), &public.0]), mac1: hash(&[LABEL_MAC1, &public.0]), public }
    }
}

/// This side: its private key, and what follows from it.
#[derive(Debug, Clone)]
pub struct Identity {
    pub(crate) secret: SecretKey,
    pub(crate) name: Name,
}

impl Identity {
    /// The identity `secret` is.
    pub fn new(secret: SecretKey) -> Self {
        Self { name: Name::new(secret.public()), secret }
    }
    /// Its private key.
    pub fn secret(&self) -> &SecretKey {
        &self.secret
    }
    /// Its public key.
    pub fn public(&self) -> PublicKey {
        self.name.public
    }
    /// Get ready to speak with `peer`.
    pub fn know(&self, peer: PublicKey) -> Known {
        Known { shared: self.secret.agree(&peer).ok(), name: Name::new(peer) }
    }
}

/// A peer, as one [`Identity`] knows it.
pub struct Known {
    pub(crate) name: Name,
    /// What both long-term keys make; none if its key is not a real one.
    shared: Option<Zeroizing<[u8; 32]>>,
}

impl Known {
    /// The peer's public key.
    pub fn public(&self) -> PublicKey {
        self.name.public
    }
    pub(crate) fn shared(&self) -> Result<&[u8], Error> {
        self.shared.as_ref().map(|s| &s[..]).ok_or(Error::WeakKey)
    }
}

impl core::fmt::Debug for Known {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Known").field(&self.name.public).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The transcript's fixed start, as other implementations carry it precomputed.
    #[test]
    fn the_transcript_starts_where_everyones_does() {
        assert_eq!(CHAIN, hash(&[b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"]));
        assert_eq!(
            hash(&[&CHAIN, IDENTIFIER]),
            [34, 17, 179, 97, 8, 26, 197, 102, 105, 18, 67, 219, 69, 138, 213, 50, 45, 156, 108, 102, 34, 147, 232, 183, 14, 225, 156, 101, 186, 7, 158, 243]
        );
    }
}
