//! One peer: its sessions, its handshake and its five timers.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use rusty_wires_proto::{CookieJar, Initiator, Keys, Known, Psk, PublicKey, REJECT_AFTER_MESSAGES, REKEY_AFTER_MESSAGES, Session, Timestamp};

use rusty_wires_pq::Key;

use crate::Now;
use crate::quantum::Quantum;

// The protocol's times, in milliseconds.
pub(crate) const REKEY_AFTER: u64 = 120_000;
pub(crate) const REJECT_AFTER: u64 = 180_000;
pub(crate) const REKEY_TIMEOUT: u64 = 5_000;
pub(crate) const KEEPALIVE: u64 = 10_000;
pub(crate) const COOKIE_LIFE: u64 = 120_000;
/// A peer not heard from under new keys for this long has all its keys wiped.
pub(crate) const FORGET_AFTER: u64 = 3 * REJECT_AFTER;
/// The least time between two initiations answered from one peer.
pub(crate) const ANSWER_EVERY: u64 = 20;
/// Added to a retry at random, so two sides do not keep colliding.
pub(crate) const JITTER: u64 = 334;
/// Ninety seconds of trying, one every five.
pub(crate) const MAX_ATTEMPTS: u32 = 18;
/// Packets that wait for a handshake; past this the oldest is dropped.
const MAX_WAITING: usize = 128;

pub(crate) fn ms(now: Now) -> u64 {
    now.steady.as_millis() as u64
}

/// Take a timer that has come due.
pub(crate) fn fire(timer: &mut Option<u64>, now: u64) -> bool {
    timer.take_if(|due| *due <= now).is_some()
}

/// A session and when it was made.
pub(crate) struct Live {
    pub session: Session,
    made: u64,
    /// This side started it, so this side replaces it.
    initiator: bool,
    /// The post-quantum key it was made with.
    pub quantum: Option<Key>,
}

impl Live {
    pub fn new(keys: Keys, now: u64, initiator: bool, quantum: Option<Key>) -> Self {
        Self { session: Session::new(keys), made: now, initiator, quantum }
    }
    pub fn usable(&self, now: u64) -> bool {
        now < self.made + REJECT_AFTER
    }
    pub fn due_for_rekey(&self, now: u64) -> bool {
        self.session.sent() > REKEY_AFTER_MESSAGES || (self.initiator && now > self.made + REKEY_AFTER)
    }
    /// Near enough its end that a quiet side, which only receives, must see to the next one.
    pub fn about_to_end(&self, now: u64) -> bool {
        self.initiator && now > self.made + REJECT_AFTER - KEEPALIVE - REKEY_TIMEOUT
    }
}

/// An initiation sent.
pub(crate) struct Sent {
    pub state: Initiator,
}

/// When each thing is due, if it is.
///
/// Whoever sets one says so with [`Timers::set`] or takes `soonest` into account: it is never later than
/// the first of them. It may be earlier, once a timer was stopped or put off.
#[derive(Debug)]
pub(crate) struct Timers {
    pub soonest: u64,
    /// The handshake was not answered: send another.
    pub retransmit: Option<u64>,
    /// Something was received and nothing said since.
    pub keepalive: Option<u64>,
    /// Something was sent and nothing heard since.
    pub silence: Option<u64>,
    /// The configured keepalive.
    pub persistent: Option<u64>,
    /// No new keys for long: wipe the old ones.
    pub forget: Option<u64>,
    /// Something to do for a post-quantum key.
    pub quantum: Option<u64>,
}

impl Default for Timers {
    fn default() -> Self {
        Self { soonest: u64::MAX, retransmit: None, keepalive: None, silence: None, persistent: None, forget: None, quantum: None }
    }
}

impl Timers {
    /// A timer's new value, noted.
    pub fn at(&mut self, due: u64) -> Option<u64> {
        self.soonest = self.soonest.min(due);
        Some(due)
    }
    pub fn next(&self) -> Option<u64> {
        [self.retransmit, self.keepalive, self.silence, self.persistent, self.forget, self.quantum].into_iter().flatten().min()
    }
}

pub(crate) struct Peer {
    pub key: PublicKey,
    /// The same, made ready for handshakes; none while this side has no key of its own.
    pub known: Option<Known>,
    pub preshared_key: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: u16,

    pub handshake: Option<Sent>,
    /// The last handshake message to the peer, either kind: our index in it and its first MAC, which a
    /// cookie sent for it is bound to.
    pub said: Option<(u32, [u8; 16])>,
    pub initiated_at: Option<u64>,
    /// The latest stamp sent. A clock that is set back must not make the next one worth nothing.
    pub stamped: Duration,
    pub attempts: u32,
    pub last_stamp: Option<Timestamp>,
    pub answered_at: Option<u64>,
    pub cookie: CookieJar,
    pub cookie_at: u64,

    /// What is sent under.
    pub current: Option<Live>,
    /// The one before: packets still on their way.
    pub previous: Option<Live>,
    /// Answered, and not yet confirmed by a packet from the peer.
    pub next: Option<Live>,

    pub waiting: VecDeque<Vec<u8>>,
    pub timers: Timers,
    pub another_keepalive: bool,
    pub last_minute: bool,

    pub quantum: Quantum,

    pub last_handshake: Option<Duration>,
    pub received: u64,
    pub sent: u64,
}

impl Peer {
    pub fn new(key: PublicKey, known: Option<Known>) -> Self {
        Self {
            key,
            known,
            preshared_key: [0; 32],
            endpoint: None,
            persistent_keepalive: 0,
            handshake: None,
            said: None,
            initiated_at: None,
            stamped: Duration::ZERO,
            attempts: 0,
            last_stamp: None,
            answered_at: None,
            cookie: CookieJar::default(),
            cookie_at: 0,
            current: None,
            previous: None,
            next: None,
            waiting: VecDeque::new(),
            timers: Timers::default(),
            another_keepalive: false,
            last_minute: false,
            quantum: Quantum::default(),
            last_handshake: None,
            received: 0,
            sent: 0,
        }
    }

    /// The pre-shared key for a handshake, with the post-quantum key in it if there is one.
    pub fn psk(&self, quantum: Option<&Key>) -> Psk {
        Psk::new(quantum.map_or(self.preshared_key, |k| *k.preshared(&self.preshared_key)))
    }

    /// Whether the hosts' packets are to wait for a session with a post-quantum key.
    pub fn holds(&self, now: u64) -> bool {
        now < self.quantum.hold_until && self.current.as_ref().is_none_or(|l| l.quantum.is_none())
    }

    /// Set the timer for what is to be done next for a post-quantum key.
    pub fn arm(&mut self, now: u64) {
        self.timers.quantum = self.quantum.due(now, self.initiated_at).and_then(|at| self.timers.at(at));
    }

    /// The session this side calls `index`.
    pub fn session(&mut self, index: u32) -> Option<&mut Live> {
        [&mut self.current, &mut self.next, &mut self.previous].into_iter().flatten().find(|l| l.session.index() == index)
    }

    /// Whether there is a session to send under, and somewhere to send.
    pub fn can_send(&self, now: u64) -> bool {
        self.endpoint.is_some() && self.current.as_ref().is_some_and(|l| l.usable(now) && l.session.sent() < REJECT_AFTER_MESSAGES)
    }

    /// Keep a packet until there is a session.
    pub fn wait(&mut self, packet: &[u8]) {
        if self.waiting.len() >= MAX_WAITING {
            self.waiting.pop_front();
        }
        self.waiting.push_back(packet.to_vec());
    }

    /// Anything authentic was sent.
    pub fn sent_something(&mut self, now: u64) {
        self.timers.keepalive = None;
        self.passed(now);
    }

    /// Anything authentic was received: from there the peer is reached, wherever it has moved.
    pub fn heard(&mut self, now: u64, from: SocketAddr, len: usize) {
        // nothing can be sent to port 0
        if from.port() != 0 {
            self.endpoint = Some(from);
        }
        self.received += len as u64;
        self.timers.silence = None;
        self.passed(now);
    }

    fn passed(&mut self, now: u64) {
        if self.persistent_keepalive > 0 {
            self.timers.persistent = self.timers.at(now + u64::from(self.persistent_keepalive) * 1_000);
        }
    }

    pub fn handshake_done(&mut self, now: Now) {
        self.timers.retransmit = None;
        self.attempts = 0;
        self.last_minute = false;
        self.last_handshake = Some(now.unix);
    }

    pub fn expire_cookie(&mut self, now: u64) {
        if now >= self.cookie_at + COOKIE_LIFE {
            self.cookie.expire();
        }
    }

    /// Wipe every key and stop every timer but the configured one; the indices that are free now.
    pub fn forget(&mut self) -> Vec<u32> {
        let mut free: Vec<u32> = self.handshake.take().map(|h| h.state.index()).into_iter().collect();
        free.extend([self.current.take(), self.previous.take(), self.next.take()].into_iter().flatten().map(|l| l.session.index()));
        self.waiting.clear();
        self.quantum.forget();
        let persistent = self.timers.persistent;
        self.timers = Timers { persistent, soonest: persistent.unwrap_or(u64::MAX), ..Timers::default() };
        self.initiated_at = None;
        self.said = None;
        self.another_keepalive = false;
        self.last_minute = false;
        free
    }
}
