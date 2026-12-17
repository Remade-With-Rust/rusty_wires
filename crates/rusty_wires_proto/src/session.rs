//! A session: the two keys a handshake ends in, and the packets sealed under them.

use zeroize::Zeroizing;

use rusty_wires_kernels::Key;

use crate::crypto::TAG;
use crate::message::{index, put, take};
use crate::{Error, ReplayWindow, TRANSPORT_OVERHEAD};

/// After this many messages a new handshake is due.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// After this many messages the session carries no more.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// The header before a transport message's packet.
pub const HEADER: usize = 16;

/// How many zeros end a packet of `len` bytes. One longer than the MTU will be cut into pieces of
/// it, and it is the last piece that is padded.
fn padding(len: usize, mtu: usize) -> usize {
    let last = if mtu > 0 && len > mtu { len % mtu } else { len };
    let padded = last.next_multiple_of(16);
    (if mtu > 0 { padded.min(mtu) } else { padded }) - last
}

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
    send: Key,
    recv: Key,
    theirs: u32,
    ours: u32,
    sent: u64,
    window: ReplayWindow,
}

impl Session {
    /// Start using a handshake's keys.
    pub fn new(keys: Keys) -> Self {
        Self { send: Key::new(&keys.send), recv: Key::new(&keys.recv), theirs: keys.theirs, ours: keys.ours, sent: 0, window: ReplayWindow::default() }
    }

    /// The index the other side's messages name this session by.
    pub fn index(&self) -> u32 {
        self.ours
    }

    /// Pretend that many messages were sealed (to reach any counter in a test).
    #[cfg(test)]
    pub(crate) fn set_sent(&mut self, sent: u64) {
        self.sent = sent;
    }

    /// How many messages were sealed.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// Seal `packet` into `out`; the message's length. The packet is padded with zeros to a
    /// multiple of 16, so its exact length is not seen, but never past `mtu`, the tunnel's own (0
    /// for none): a full packet must still fit its path. An empty one is a keepalive.
    pub fn seal(&mut self, packet: &[u8], mtu: usize, out: &mut [u8]) -> Result<usize, Error> {
        out.get_mut(HEADER..HEADER + packet.len()).ok_or(Error::ShortBuffer)?.copy_from_slice(packet);
        self.seal_in_place(out, packet.len(), mtu)
    }

    /// [`Self::seal`] for a packet that is in `out` already: `packet` bytes of it, after room for the
    /// [`HEADER`]. Nothing is copied.
    pub fn seal_in_place(&mut self, out: &mut [u8], packet: usize, mtu: usize) -> Result<usize, Error> {
        if out.len() < datagram_len(packet, mtu) {
            return Err(Error::ShortBuffer);
        }
        let counter = self.next_counter()?;
        write(&self.send, self.theirs, counter, packet, mtu, out)
    }

    /// Set aside a counter for a packet of `packet` bytes, to be sealed elsewhere: on another core,
    /// while this session goes on.
    pub fn prepare_seal(&mut self, packet: usize, mtu: usize) -> Result<Sealing, Error> {
        let counter = self.next_counter()?;
        Ok(Sealing { key: self.send.clone(), theirs: self.theirs, counter, packet, mtu })
    }

    fn next_counter(&mut self) -> Result<u64, Error> {
        if self.sent >= REJECT_AFTER_MESSAGES {
            return Err(Error::Exhausted);
        }
        self.sent += 1;
        Ok(self.sent - 1)
    }

    /// Open a transport message in place; the padded packet within it. Its counter is taken only
    /// once it has authenticated.
    pub fn open<'a>(&mut self, message: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
        let counter = self.check(message)?;
        let body = read(&self.recv, counter, message)?;
        self.window.mark(counter);
        Ok(body)
    }

    /// Look at a transport message that is to be opened elsewhere. What comes of it goes to
    /// [`Self::accept`].
    pub fn prepare_open(&self, message: &[u8]) -> Result<Opening, Error> {
        Ok(Opening { counter: self.check(message)?, key: self.recv.clone(), ours: self.ours })
    }

    /// Take the counter of a message that was opened elsewhere. The packet may be used only if this
    /// says so: the same message may have been opened twice at once.
    pub fn accept(&mut self, opened: &Opened) -> Result<(), Error> {
        if opened.ours != self.ours {
            return Err(Error::WrongIndex);
        }
        if self.window.take(opened.counter) { Ok(()) } else { Err(Error::Replayed) }
    }

    /// Whether `message` may be one of this session's that was not seen; its counter.
    fn check(&self, message: &[u8]) -> Result<u64, Error> {
        if crate::kind(message) != Some(crate::Kind::Transport) {
            return Err(Error::Malformed);
        }
        if index(message, 4) != self.ours {
            return Err(Error::WrongIndex);
        }
        let counter = u64::from_le_bytes(take(message, 8));
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(Error::Exhausted);
        }
        if self.window.is_new(counter) { Ok(counter) } else { Err(Error::Replayed) }
    }
}

/// How long the message for a packet of `packet` bytes is, in a tunnel of `mtu`.
pub fn datagram_len(packet: usize, mtu: usize) -> usize {
    packet + padding(packet, mtu) + TRANSPORT_OVERHEAD
}

/// Seal the `packet` bytes of `out` after the header's room.
fn write(key: &Key, theirs: u32, counter: u64, packet: usize, mtu: usize, out: &mut [u8]) -> Result<usize, Error> {
    let len = datagram_len(packet, mtu);
    let out = out.get_mut(..len).ok_or(Error::ShortBuffer)?;
    put(out, 0, &4u32.to_le_bytes());
    put(out, 4, &theirs.to_le_bytes());
    put(out, 8, &counter.to_le_bytes());
    let (body, tag) = out[HEADER..].split_at_mut(len - TRANSPORT_OVERHEAD);
    body[packet..].fill(0);
    tag.copy_from_slice(&key.seal(counter, &[], body));
    Ok(len)
}

/// Open a message that was checked.
fn read<'a>(key: &Key, counter: u64, message: &'a mut [u8]) -> Result<&'a mut [u8], Error> {
    let end = message.len() - TAG;
    let tag = take(message, end);
    let body = &mut message[HEADER..end];
    if key.open(counter, &[], body, &tag) { Ok(body) } else { Err(Error::BadSeal) }
}

/// A packet's place in its session, with what it takes to seal it there. It can be used once.
pub struct Sealing {
    key: Key,
    theirs: u32,
    counter: u64,
    packet: usize,
    mtu: usize,
}

impl Sealing {
    /// As [`Session::seal_in_place`]: the packet is in `out` already, after room for the [`HEADER`].
    pub fn seal_in_place(self, out: &mut [u8]) -> Result<usize, Error> {
        write(&self.key, self.theirs, self.counter, self.packet, self.mtu, out)
    }
}

/// What it takes to open one message.
pub struct Opening {
    key: Key,
    ours: u32,
    counter: u64,
}

impl Opening {
    /// Open the message this was made for, in place. Its packet is the padded one after the
    /// [`HEADER`], and not to be used before [`Session::accept`].
    pub fn open(self, message: &mut [u8]) -> Result<Opened, Error> {
        if message.len() < TRANSPORT_OVERHEAD {
            return Err(Error::Malformed);
        }
        let packet = read(&self.key, self.counter, message)?.len();
        Ok(Opened { ours: self.ours, counter: self.counter, packet })
    }
}

/// Proof that a message was authentic. Only [`Opening::open`] makes one.
#[derive(Debug)]
pub struct Opened {
    ours: u32,
    counter: u64,
    packet: usize,
}

impl Opened {
    /// The index of the session the message named.
    pub fn index(&self) -> u32 {
        self.ours
    }
    /// The padded packet's length.
    pub fn packet(&self) -> usize {
        self.packet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_hides_the_length_but_never_outgrows_the_mtu() {
        for (len, mtu, pad) in [(0, 1420, 0), (1, 1420, 15), (16, 1420, 0), (1410, 1420, 10), (1420, 1420, 0), (1417, 0, 7), (1421, 1420, 15), (2839, 1420, 1)] {
            assert_eq!(padding(len, mtu), pad, "{len} at {mtu}");
        }
    }
}
