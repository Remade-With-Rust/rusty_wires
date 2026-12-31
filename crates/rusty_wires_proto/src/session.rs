//! A session: the two keys a handshake ends in, and the packets sealed under them.

use zeroize::Zeroizing;

use rusty_wires_kernels::{Key, Message};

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

    /// The peer's index for this session, which every message to it names.
    pub fn their_index(&self) -> u32 {
        self.theirs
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
    let (body, tag) = frame(theirs, counter, packet, mtu, out)?;
    *tag = key.seal(counter, &[], body);
    Ok(body.len() + TRANSPORT_OVERHEAD)
}

/// All of a message but its sealing: the padded packet in it, and the place for its tag.
fn frame(theirs: u32, counter: u64, packet: usize, mtu: usize, out: &mut [u8]) -> Result<(&mut [u8], &mut [u8; TAG]), Error> {
    let len = datagram_len(packet, mtu);
    let out = out.get_mut(..len).ok_or(Error::ShortBuffer)?;
    put(out, 0, &4u32.to_le_bytes());
    put(out, 4, &theirs.to_le_bytes());
    put(out, 8, &counter.to_le_bytes());
    let (body, tag) = out[HEADER..].split_last_chunk_mut().ok_or(Error::ShortBuffer)?;
    body[packet..].fill(0);
    Ok((body, tag))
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

/// How many go through the cipher together at most.
const TOGETHER: usize = 16;

fn nothing<'a>() -> [Message<'a>; TOGETHER] {
    core::array::from_fn(|_| Message { counter: 0, data: &mut [], tag: [0; TAG], right: false })
}

/// [`Sealing::seal_in_place`] for each, in order, and what came of it to `done`. For less than one after
/// another where neighbours are of one session.
pub fn seal_together<'a>(each: impl Iterator<Item = (Sealing, &'a mut [u8])>, mut done: impl FnMut(Result<usize, Error>)) {
    let (_, most) = each.size_hint();
    let mut each = each.peekable();
    while let Some((first, out)) = each.next() {
        if most == Some(1) {
            // alone, as at low rates most are: no group to set up
            done(first.seal_in_place(out));
            continue;
        }
        let Sealing { key, theirs, counter, packet, mtu } = first;
        let (mut messages, mut tags, mut n) = (nothing(), [const { None }; TOGETHER], 0);
        // one that has no room ends its group, and is told of after it
        let mut last = frame(theirs, counter, packet, mtu, out).map(|f| (counter, f)).map_err(Some);
        while let Ok((counter, (data, tag))) = last {
            (messages[n].counter, messages[n].data, tags[n]) = (counter, data, Some(tag));
            n += 1;
            if n == TOGETHER {
                last = Err(None);
                break;
            }
            last = match each.next_if(|(s, _)| s.key.is(&key)) {
                Some((s, out)) => frame(s.theirs, s.counter, s.packet, s.mtu, out).map(|f| (s.counter, f)).map_err(Some),
                None => Err(None),
            };
        }
        key.seal_many(&mut messages[..n]);
        for (tag, m) in tags.into_iter().flatten().zip(&messages) {
            *tag = m.tag;
            done(Ok(m.data.len() + TRANSPORT_OVERHEAD));
        }
        if let Err(Some(e)) = last {
            done(Err(e));
        }
    }
}

/// [`Opening::open`] for each, in order, and what came of it to `done`, as [`seal_together`].
pub fn open_together<'a>(each: impl Iterator<Item = (Opening, &'a mut [u8])>, mut done: impl FnMut(Result<Opened, Error>)) {
    fn parts(message: &mut [u8]) -> Option<(&mut [u8], [u8; TAG])> {
        let (body, tag) = message.get_mut(HEADER..)?.split_last_chunk_mut()?;
        Some((body, *tag))
    }
    let (_, most) = each.size_hint();
    let mut each = each.peekable();
    while let Some((first, message)) = each.next() {
        if most == Some(1) {
            done(first.open(message));
            continue;
        }
        let Opening { key, ours, counter } = first;
        let (mut messages, mut n) = (nothing(), 0);
        // one that is too short to be a message ends its group, and is told of after it
        let mut next = Some((counter, parts(message)));
        while let Some((counter, Some((data, tag)))) = next {
            (messages[n].counter, messages[n].data, messages[n].tag) = (counter, data, tag);
            n += 1;
            next = if n < TOGETHER { each.next_if(|(o, _)| o.ours == ours && o.key.is(&key)).map(|(o, message)| (o.counter, parts(message))) } else { None };
        }
        key.open_many(&mut messages[..n]);
        for m in &messages[..n] {
            done(if m.right { Ok(Opened { ours, counter: m.counter, packet: m.data.len() }) } else { Err(Error::BadSeal) });
        }
        if next.is_some() {
            done(Err(Error::Malformed));
        }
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
    use std::{vec, vec::Vec};

    use super::*;

    #[test]
    fn padding_hides_the_length_but_never_outgrows_the_mtu() {
        for (len, mtu, pad) in [(0, 1420, 0), (1, 1420, 15), (16, 1420, 0), (1410, 1420, 10), (1420, 1420, 0), (1417, 0, 7), (1421, 1420, 15), (2839, 1420, 1)] {
            assert_eq!(padding(len, mtu), pad, "{len} at {mtu}");
        }
    }

    /// Groups of every make-up: sessions that change, more than fit one group, forged messages, and ones
    /// with no room or too short to be messages at all, first, last and among others.
    #[test]
    fn together_is_one_after_another() {
        let session = |i: u32| {
            let (one, other) = (Zeroizing::new([i as u8; 32]), Zeroizing::new([!i as u8; 32]));
            let there = Session::new(Keys { send: one.clone(), recv: other.clone(), ours: i, theirs: 100 + i });
            (there, Session::new(Keys { send: other, recv: one, ours: 100 + i, theirs: i }))
        };
        let mut x = 1u64;
        let mut random = |below: usize| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (x >> 33) as usize % below
        };
        for round in 0..400 {
            let mut alone: Vec<_> = (1..4).map(session).collect();
            let mut group: Vec<_> = (1..4).map(session).collect();
            let (mut works, mut rooms, mut expected, mut of) = (vec![], vec![], vec![], vec![]);
            let mut who = 0;
            for _ in 0..random(40) {
                if random(8) == 0 {
                    who = random(3);
                }
                let packet = if round % 2 == 0 { random(200) } else { random(1_421) };
                let mut room = vec![7u8; datagram_len(packet, 1_420) + random(20)];
                if random(12) == 0 {
                    room.truncate(random(datagram_len(packet, 1_420)));
                }
                works.push(group[who].0.prepare_seal(packet, 1_420).unwrap());
                rooms.push(room.clone());
                let r = alone[who].0.prepare_seal(packet, 1_420).unwrap().seal_in_place(&mut room);
                expected.push((r, room));
                of.push(who);
            }
            let mut got = vec![];
            seal_together(works.into_iter().zip(rooms.iter_mut().map(|r| &mut r[..])), |r| got.push(r));
            assert_eq!(got.len(), expected.len());
            for (i, (r, room)) in expected.iter().enumerate() {
                assert_eq!((&got[i], &rooms[i]), (r, room), "sealed {i} of {round}");
            }

            // what arrived, some of it damaged
            let (mut works, mut messages, mut expected) = (vec![], vec![], vec![]);
            for ((r, mut m), who) in got.into_iter().zip(rooms).zip(of) {
                let Ok(len) = r else { continue };
                m.truncate(len);
                let work = |s: &(Session, Session), m: &[u8]| s.1.prepare_open(m).unwrap();
                works.push(work(&group[who], &m));
                let one = work(&alone[who], &m);
                match random(10) {
                    0 => { let at = HEADER + random(len - HEADER); m[at] ^= 1 << random(8) }
                    1 => m.truncate(random(TRANSPORT_OVERHEAD)),
                    _ => {}
                }
                messages.push(m.clone());
                let r = one.open(&mut m).map(|o| (o.ours, o.counter, o.packet));
                expected.push((r, m));
            }
            let mut got = vec![];
            open_together(works.into_iter().zip(messages.iter_mut().map(|m| &mut m[..])), |r| got.push(r.map(|o| (o.ours, o.counter, o.packet))));
            assert_eq!(got.len(), expected.len());
            for (i, (r, m)) in expected.iter().enumerate() {
                assert_eq!((&got[i], &messages[i]), (r, m), "opened {i} of {round}");
            }
        }
    }
}
