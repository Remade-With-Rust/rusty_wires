//! A session: the two keys a handshake ends in, and the packets sealed under them.

use zeroize::Zeroizing;

use crate::crypto::{TAG, open, seal};
use crate::message::{index, put, take};
use crate::{Error, ReplayWindow, TRANSPORT_OVERHEAD};

/// After this many messages a new handshake is due.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// After this many messages the session carries no more.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

const HEADER: usize = 16;

/// What a finished handshake gives its peer: turned into a [`Session`] once it may be used.
pub struct Keys {
    pub(crate) send: Zeroizing<[u8; 32]>,
    pub(crate) recv: Zeroizing<[u8; 32]>,
    /// The index the other side chose: named in every message to it.
    pub(crate) theirs: u32,
    /// The index this side chose: what its messages name.
    pub(crate) ours: u32,
}

/// One session, both directions.
pub struct Session {
    keys: Keys,
    sent: u64,
    window: ReplayWindow,
}

impl Session {
    /// Start using a handshake's keys.
    pub fn new(keys: Keys) -> Self {
        Self { keys, sent: 0, window: ReplayWindow::default() }
    }

    /// The index the other side's messages name this session by.
    pub fn index(&self) -> u32 {
        self.keys.ours
    }

    /// How many messages were sealed.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// Seal `packet` into `out`; the message's length. The packet is padded with zeros to a
    /// multiple of 16, so its exact length is not seen. An empty one is a keepalive.
    pub fn seal(&mut self, packet: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if self.sent >= REJECT_AFTER_MESSAGES {
            return Err(Error::Exhausted);
        }
        let padded = packet.len().next_multiple_of(16);
        let len = padded + TRANSPORT_OVERHEAD;
        let out = out.get_mut(..len).ok_or(Error::ShortBuffer)?;
        let counter = self.sent;
        put(out, 0, &4u32.to_le_bytes());
        put(out, 4, &self.keys.theirs.to_le_bytes());
        put(out, 8, &counter.to_le_bytes());
        let (body, tag) = out[HEADER..].split_at_mut(padded);
        body[..packet.len()].copy_from_slice(packet);
        body[packet.len()..].fill(0);
        tag.copy_from_slice(&seal(&self.keys.send, counter, &[], body)?);
        self.sent += 1;
        Ok(len)
    }

    /// Open a transport message in place; the padded packet within it. Its counter is taken only
    /// once it has authenticated.
    pub fn open<'a>(&mut self, message: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        if crate::kind(message) != Some(crate::Kind::Transport) {
            return Err(Error::Malformed);
        }
        if index(message, 4) != self.keys.ours {
            return Err(Error::WrongIndex);
        }
        let counter = u64::from_le_bytes(take(message, 8));
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(Error::Exhausted);
        }
        if !self.window.is_new(counter) {
            return Err(Error::Replayed);
        }
        let end = message.len() - TAG;
        let tag = take(message, end);
        let body = &mut message[HEADER..end];
        open(&self.keys.recv, counter, &[], body, &tag)?;
        if !self.window.take(counter) {
            return Err(Error::Replayed);
        }
        Ok(body)
    }
}
