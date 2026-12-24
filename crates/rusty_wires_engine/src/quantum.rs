//! Agreeing on a post-quantum key with a peer, through the tunnel itself.
//!
//! WireGuard's handshake rests on X25519, which a quantum computer breaks: who records a tunnel today may
//! read it then. Its pre-shared key is mixed in last and closes that, if both sides have one that was
//! never sent under X25519 alone. So two rusty_wires make one:
//!
//! 1. They shake hands as ever. The session carries none of the hosts' packets yet: those wait.
//! 2. The side that began it sends an offer of [`rusty_wires_pq`] through it, and gets an answer.
//! 3. It shakes hands again, now with the key they agreed. That session carries packets.
//!
//! An hour later the next key is agreed through the tunnel that the last one protects.
//!
//! **With any other WireGuard** an offer is a packet of no IP version, which a tunnel drops. Nothing
//! answers, and after a second the packets go as they always did, unless the key is required.
//!
//! **What each side knows of the other** it reads in the time stamp of the handshake, whose last 24 bits
//! others leave zero, or leave as their clock has them: the name of the key this side wants to use, or
//! [`MARK`]. The stamp is encrypted and authenticated. So a side that restarted and forgot its
//! keys is understood at once.

use rusty_wires_pq::{Key, MESSAGE, Offer};

/// Whether to agree on post-quantum keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PostQuantum {
    /// With every peer that can. With one that cannot, or that does not answer in time, the tunnel is an
    /// ordinary one. Someone who can drop packets can bring that about: it is seen in [`crate::PeerStatus`].
    #[default]
    Prefer,
    /// Always. Nothing is sent to, or taken from, a peer without such a key.
    Require,
    /// Never: an ordinary WireGuard.
    Off,
}

/// In a handshake's time stamp: I have no key, and can agree on one.
pub(crate) const MARK: u32 = 0xa5_c301;
/// How long packets wait for an answer from a peer that may not know how.
const PATIENCE: u64 = 1_000;
/// And from one that does: after that something is in the way.
const PATIENCE_KNOWN: u64 = 30_000;
/// A key is used for this long before the next is agreed.
pub(crate) const RENEW: u64 = 3_600_000;
/// Between an initiation and the next, so that it is not taken for a flood, and has a later stamp.
pub(crate) const SPACING: u64 = 40;
/// A peer gets one answer to a new offer in this time.
pub(crate) const ANSWER_EVERY: u64 = 200;
/// Between handshakes made only to use a key just agreed, at least; doubled, up to [`UPGRADE_MOST`], while
/// they end without it.
const UPGRADE_EVERY: u64 = 5_000;
const UPGRADE_MOST: u64 = 60_000;
/// The wait before an offer is sent again, doubled each time up to five seconds.
const AGAIN: u64 = 300;

/// What a message's packet starts with. Its first byte is no IP version.
pub(crate) const MAGIC: [u8; 4] = [0, b'r', b'w', b'q'];
const HEADER: usize = 14;
/// Parts are no longer than this, so that they fit a small path.
const PART: usize = 1_200;
const MOST_PARTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Offer = 1,
    Answer = 2,
}

/// The packets that carry `message`, in a tunnel of `mtu`.
pub(crate) fn parts(step: Step, round: u32, message: &[u8; MESSAGE], mtu: usize) -> impl Iterator<Item = Vec<u8>> + '_ {
    // a tunnel too small for this has no room for IP either
    let size = mtu.saturating_sub(HEADER).clamp(MESSAGE.div_ceil(MOST_PARTS), PART);
    message.chunks(size).enumerate().map(move |(i, part)| {
        let mut p = Vec::with_capacity(HEADER + part.len());
        p.extend_from_slice(&MAGIC);
        p.push(step as u8);
        p.push(1);
        p.extend_from_slice(&((i * size) as u16).to_be_bytes());
        p.extend_from_slice(&round.to_be_bytes());
        p.extend_from_slice(&(part.len() as u16).to_be_bytes());
        p.extend_from_slice(part);
        p
    })
}

/// A message coming in parts.
pub(crate) struct Inbox {
    about: (Step, u32),
    message: [u8; MESSAGE],
    /// Which bytes are there: where each part starts and ends.
    have: Vec<(usize, usize)>,
}

/// A whole message.
pub(crate) type Whole = (Step, u32, Box<[u8; MESSAGE]>);

/// Take a packet that starts with [`MAGIC`]; the message, once it is whole.
pub(crate) fn take(inbox: &mut Option<Box<Inbox>>, p: &[u8]) -> Option<Whole> {
    let step = match p.get(4..6)? {
        [1, 1] => Step::Offer,
        [2, 1] => Step::Answer,
        _ => return None,
    };
    let two = |at: usize| Some(usize::from(u16::from_be_bytes(*p.get(at..)?.first_chunk()?)));
    let (start, round, len) = (two(6)?, u32::from_be_bytes(*p.get(8..)?.first_chunk()?), two(12)?);
    let part = p.get(HEADER..HEADER + len).filter(|_| len > 0)?;
    let end = start + len;
    if inbox.as_ref().is_none_or(|i| i.about != (step, round)) {
        *inbox = Some(Box::new(Inbox { about: (step, round), message: [0; MESSAGE], have: Vec::new() }));
    }
    let i = inbox.as_mut()?;
    if i.have.len() >= MOST_PARTS || i.have.iter().any(|(s, e)| start < *e && *s < end) {
        return None;
    }
    i.message.get_mut(start..end)?.copy_from_slice(part);
    i.have.push((start, end));
    if i.have.iter().map(|(s, e)| e - s).sum::<usize>() < MESSAGE {
        return None;
    }
    let i = inbox.take()?;
    Some((step, round, Box::new(i.message)))
}

/// Whether a peer can do this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Speaks {
    #[default]
    Unknown,
    Yes,
    /// Or not now.
    No,
}

/// An offer that waits for its answer.
pub(crate) struct Waiting {
    pub round: u32,
    pub offer: Offer,
    /// The key of the session it goes through, and that session.
    pub before: Option<Key>,
    pub session: u32,
    /// When to send it again, and how long to wait after that.
    again: Option<u64>,
    pause: u64,
}

impl Waiting {
    pub fn new(round: u32, offer: Offer, before: Option<Key>, session: u32, repeat: bool, now: u64) -> Self {
        Self { round, offer, before, session, again: repeat.then_some(now + AGAIN), pause: AGAIN }
    }
    /// Whether it is time to send it again.
    pub fn due(&mut self, now: u64) -> bool {
        let due = self.again.is_some_and(|at| at <= now);
        if due {
            self.pause = (self.pause * 2).min(5_000);
            self.again = Some(now + self.pause);
        }
        due
    }
}

/// What a peer and this side have agreed, and are agreeing.
#[derive(Default)]
pub(crate) struct Quantum {
    pub policy: PostQuantum,
    pub speaks: Speaks,
    pub offer: Option<Box<Waiting>>,
    /// The last offer answered: its round, the answer, and when.
    pub answered: Option<Box<(u32, [u8; MESSAGE])>>,
    /// When an answer was last worked out. A new session is no reason to do it sooner again.
    pub answered_at: Option<u64>,
    pub inbox: Option<Box<Inbox>>,
    /// The key that sessions are made with.
    pub current: Option<Key>,
    /// The next one: both sides have it as far as this one knows, and no session was made with it yet.
    pub next: Option<Key>,
    /// Whether the other side surely has `next`: it answered. One that we answered with may not have arrived.
    pub sure: bool,
    /// When `current` was first used.
    pub made: u64,
    /// This side is to make a session with `next` now.
    pub upgrade: bool,
    /// Not before this, and how long after one the next may be.
    pub upgrade_from: u64,
    pub upgrade_pause: u64,
    /// Until when packets wait rather than go through a session without such a key.
    pub hold_until: u64,
}

impl Quantum {
    /// The last bits of a handshake's stamp.
    pub fn hint(&self) -> u32 {
        // a key the other side may not have would cost the one it has
        let named = self.next.as_ref().filter(|_| self.sure || self.current.is_none()).or(self.current.as_ref());
        match (self.policy, named) {
            (PostQuantum::Off, _) => 0,
            (_, Some(k)) => k.name(),
            (_, None) => MARK,
        }
    }

    /// Read a peer's: which key to answer with.
    pub fn heard(&mut self, hint: u32) -> Option<Key> {
        if self.policy == PostQuantum::Off {
            return None;
        }
        let key = [&self.next, &self.current].into_iter().flatten().find(|k| k.name() == hint).cloned();
        // it names the next one, so our answer did arrive
        self.sure |= key.is_some() && key == self.next;
        self.speaks = match hint {
            _ if key.is_some() => Speaks::Yes,
            MARK => Speaks::Yes,
            0 => Speaks::No,
            // we agreed on keys before, so it knows how
            _ if self.next.is_some() || self.current.is_some() => Speaks::Yes,
            // it did not know how, and a clock says nothing new
            _ if self.speaks == Speaks::No => Speaks::No,
            // a key we lost, or just somebody's clock
            _ => Speaks::Unknown,
        };
        key
    }

    /// A session is in use, made with `key`.
    pub fn in_use(&mut self, key: Option<&Key>, now: u64) {
        match key {
            Some(k) if self.current.as_ref() != Some(k) => {
                self.current = Some(k.clone());
                self.made = now;
                self.next = None;
            }
            Some(_) => {}
            // the other side has none of ours
            None => (self.current, self.next) = (None, None),
        }
        if key.is_some() {
            self.upgrade_pause = 0;
        }
        // messages belong to the session they went through
        (self.offer, self.answered, self.inbox, self.upgrade) = (None, None, None, false);
        self.hold_until = match (key, self.policy, self.speaks) {
            (Some(_), _, _) | (None, PostQuantum::Off, _) => 0,
            (None, PostQuantum::Require, _) => u64::MAX,
            (None, _, Speaks::Unknown) => now + PATIENCE,
            (None, _, Speaks::Yes) => now + PATIENCE_KNOWN,
            (None, _, Speaks::No) => 0,
        };
    }

    /// The peer turned out to know how.
    pub fn answers(&mut self, protected: bool, now: u64) {
        self.speaks = Speaks::Yes;
        if !protected && self.policy == PostQuantum::Prefer {
            self.hold_until = now + PATIENCE_KNOWN;
        }
    }

    /// Stop waiting for it, unless that is not allowed.
    pub fn give_up(&mut self) {
        if self.policy == PostQuantum::Prefer {
            self.speaks = Speaks::No;
            self.hold_until = 0;
        }
    }

    /// When something is to be done next. `initiated` is when the last initiation was sent.
    pub fn due(&self, now: u64, initiated: Option<u64>) -> Option<u64> {
        let upgrade = self.upgrade.then(|| initiated.map_or(now, |at| at + SPACING).max(self.upgrade_from));
        let hold = Some(self.hold_until).filter(|at| *at != 0 && *at != u64::MAX);
        [upgrade, hold, self.offer.as_ref().and_then(|o| o.again)].into_iter().flatten().min()
    }

    /// Whether to make the session that uses `next` now. `initiated` is when the last initiation was sent.
    pub fn upgrade_now(&mut self, now: u64, initiated: Option<u64>) -> bool {
        let due = self.upgrade && now >= self.upgrade_from && initiated.is_none_or(|at| now >= at + SPACING);
        if due {
            self.upgrade = false;
            self.upgrade_pause = (self.upgrade_pause * 2).clamp(UPGRADE_EVERY, UPGRADE_MOST);
            self.upgrade_from = now + self.upgrade_pause;
        }
        due
    }

    /// Wipe every key. Who the peer is stays known, and what it may ask of us.
    pub fn forget(&mut self) {
        *self = Self {
            policy: self.policy,
            speaks: self.speaks,
            answered_at: self.answered_at,
            upgrade_from: self.upgrade_from,
            upgrade_pause: self.upgrade_pause,
            ..Self::default()
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_comes_together_from_its_parts_in_any_order() {
        let message: [u8; MESSAGE] = core::array::from_fn(|i| (i * 7 + i / 256) as u8);
        for mtu in [100, 576, 1_280, 1_420, 9_000] {
            let parts: Vec<_> = parts(Step::Answer, 77, &message, mtu).collect();
            assert!(parts.len() <= MOST_PARTS && parts.iter().all(|p| p.len() <= mtu.max(200) && p[0] >> 4 == 0));
            let mut inbox = None;
            for (i, p) in parts.iter().rev().enumerate() {
                // as it arrives: with zeros after it
                let mut padded = p.clone();
                padded.resize(p.len().next_multiple_of(16), 0);
                let got = take(&mut inbox, &padded);
                if i + 1 < parts.len() {
                    assert!(got.is_none() && take(&mut inbox, &padded).is_none(), "a part twice is one part");
                } else {
                    let (step, round, whole) = got.expect("whole");
                    assert!((step, round) == (Step::Answer, 77) && *whole == message);
                }
            }
        }
    }

    #[test]
    fn no_part_is_a_panic() {
        let message = [5; MESSAGE];
        let base: Vec<_> = parts(Step::Offer, 1, &message, 1_420).collect();
        let (mut x, mut inbox) = (1u64, None);
        for i in 0..20_000 {
            let mut p = base[i % base.len()].clone();
            for _ in 0..2 {
                x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                p[4 + (x >> 40) as usize % 10] = (x >> 56) as u8;
            }
            p.truncate(4 + (x >> 33) as usize % p.len());
            let _ = take(&mut inbox, &p);
        }
    }
}
