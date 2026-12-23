//! The WireGuard protocol, written from its published description (Donenfeld, "WireGuard: Next
//! Generation Kernel Network Tunnel", and the protocol page): messages, handshake, session keys,
//! cookies and replay protection.
//!
//! No I/O, no clock and no random source in here: a caller passes the time, the ephemeral key and
//! the buffers, so every step is reproducible and the same code runs in a test or a daemon.
//! `no_std`, and no `unsafe`.
//!
//! **Post-quantum.** The handshake's own key exchange is X25519, which a quantum computer breaks.
//! WireGuard mixes one more secret in, the pre-shared key, and traffic recorded today stays closed
//! as long as that key is secret. [`Psk`] is therefore a required argument everywhere, never a
//! default: a caller without one has to say [`Psk::NONE`].

#![no_std]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod aead;
#[cfg(test)]
mod corpus;
mod crypto;
mod handshake;
mod identity;
mod message;
mod replay;
mod session;

pub use crypto::{PublicKey, SecretKey};
pub use handshake::{CookieJar, CookieSecret, Initiator, MacCheck, Received, Timestamp, cookie_reply, open_cookie_reply, receive_initiation, seal_macs};
pub use identity::{Identity, Known};
pub use message::{COOKIE_REPLY_LEN, INITIATION_LEN, Kind, RESPONSE_LEN, TRANSPORT_OVERHEAD, kind};
pub use replay::ReplayWindow;
pub use session::{HEADER, Keys, Opened, Opening, REJECT_AFTER_MESSAGES, REKEY_AFTER_MESSAGES, Sealing, Session, datagram_len, open_together, seal_together};

/// The pre-shared key of one pair of peers.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Psk([u8; 32]);

impl Psk {
    /// No pre-shared key. The tunnel is then only as strong as X25519: recorded traffic can be
    /// opened by a future quantum computer.
    pub const NONE: Psk = Psk([0; 32]);

    /// A key both peers hold.
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }
}

impl core::fmt::Debug for Psk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Psk(..)")
    }
}

/// Why a message was not accepted. Nothing is ever answered to a sender because of one: a peer
/// that cannot prove itself learns nothing, not even that something listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not a message of the expected kind and length.
    Malformed,
    /// Its first MAC does not name this peer's public key.
    BadMac,
    /// It does not decrypt or authenticate.
    BadSeal,
    /// A public key whose shared secret is all zero.
    WeakKey,
    /// For another handshake or session than this one.
    WrongIndex,
    /// A counter seen before, or too old to tell.
    Replayed,
    /// This session has sent or received all it may.
    Exhausted,
    /// The output buffer is too small.
    ShortBuffer,
    /// It proves a public key that is not one of ours.
    Stranger,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "not a message of that kind",
            Error::BadMac => "the MAC does not match",
            Error::BadSeal => "it does not authenticate",
            Error::WeakKey => "the public key gives no shared secret",
            Error::WrongIndex => "it is for another session",
            Error::Replayed => "its counter was seen before or is too old",
            Error::Exhausted => "the session is used up",
            Error::ShortBuffer => "the buffer is too small",
            Error::Stranger => "its sender is not a peer",
        })
    }
}

impl core::error::Error for Error {}
