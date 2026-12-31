//! A WireGuard tunnel with everything but the wires: peers, handshakes and when to make them,
//! key changes, keepalives, roaming, addresses and load. It owns no socket, device, clock or thread:
//! a host feeds it packets and the time, and it hands back what to send and deliver. A day of a
//! tunnel's life can therefore be tested in a second.
//!
//! The timing follows the protocol's published rules; where they leave a choice, it does what the
//! WireGuard project's own Go implementation does, so the two behave alike.
//!
//! A host does five things:
//!
//! | When | It calls |
//! |---|---|
//! | the configuration changes | [`Device::apply`] |
//! | the interface has a packet | [`Device::from_tunnel`] |
//! | the socket has a datagram | [`Device::from_network`] |
//! | the time of [`Device::next_tick`] has come | [`Device::tick`] |
//! | someone asks how it stands | [`Device::status`] |
//!
//! and has a [`Sink`] that sends and delivers. [A whole one](https://github.com/Remade-With-Rust/rusty_wires/blob/main/crates/rusty_wires_engine/examples/two_tunnels.rs),
//! with two tunnels and no socket, takes a hundred lines.

#![deny(missing_docs)]

mod config;
mod load;
mod peer;
mod quantum;
mod routes;

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rusty_wires_proto::{
    COOKIE_REPLY_LEN, CookieSecret, HEADER, INITIATION_LEN, Identity, Initiator, Kind, MacCheck, Opened, Opening, PublicKey, RESPONSE_LEN, Sealing, SecretKey, TRANSPORT_OVERHEAD, Timestamp, cookie_reply, kind, open_cookie_reply,
    receive_initiation, seal_macs,
};

pub use config::{BadPrefix, PeerStatus, PeerUpdate, Prefix, Update};
pub use quantum::PostQuantum;
pub use rusty_wires_proto as proto;

use load::Load;
use peer::{Live, Peer, Sent, ms};
use quantum::{Speaks, Step};
use routes::{PeerId, Routes};
use rusty_wires_pq::{Between, Offer};

/// A cryptographic random source.
pub trait Random {
    /// Fill `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]);
}

/// Where the engine's work goes.
pub trait Sink {
    /// Send a datagram to a peer.
    fn network(&mut self, to: SocketAddr, datagram: &[u8]);
    /// Hand a decrypted packet to this host.
    fn tunnel(&mut self, packet: &[u8]);
}

/// The time, both ways a tunnel needs it.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    /// On a clock that only goes forward. Every timer runs on it.
    pub steady: Duration,
    /// Since 1970. It orders this side's handshakes, so it should not go back across a restart.
    pub unix: Duration,
}

/// Room to leave before a packet that is sealed in place.
pub const HEADROOM: usize = HEADER;
/// Room to leave after it: the most padding, and the tag.
pub const TAILROOM: usize = 15 + TRANSPORT_OVERHEAD - HEADER;

/// Small random delays. They keep two sides from colliding and hide nothing, so one draw from the
/// random source, which is a system call, serves many.
struct Jitter {
    drawn: [u8; 64],
    used: usize,
}

impl Jitter {
    fn next(&mut self, random: &mut impl Random) -> u64 {
        if self.used >= self.drawn.len() {
            random.fill(&mut self.drawn);
            self.used = 0;
        }
        let two = u16::from_le_bytes([self.drawn[self.used], self.drawn[self.used + 1]]);
        self.used += 2;
        u64::from(two) % peer::JITTER
    }
}

/// A hash for indices this side drew at random: nobody else can choose them to collide, so spreading
/// their bits is all there is to do.
#[derive(Default)]
struct IndexHasher(u64);

impl Hasher for IndexHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn write_u32(&mut self, i: u32) {
        self.0 = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

/// The least that tells two stamps apart: what is left of a stamp's precision.
const STAMP_STEP: Duration = Duration::from_nanos(1 << 24);

/// How long the marks of our own messages are used before they are noted again.
const NOTED: u64 = 100;

/// The largest packet a tunnel carries.
pub const MAX_PACKET: usize = 65_535 - TRANSPORT_OVERHEAD;

/// One tunnel interface.
pub struct Device<R> {
    random: R,
    identity: Option<Identity>,
    peers: Vec<Option<Peer>>,
    by_key: HashMap<PublicKey, PeerId>,
    /// Who chose an index for: a handshake, or a session.
    by_index: HashMap<u32, PeerId, BuildHasherDefault<IndexHasher>>,
    routes: Routes,
    mtu: usize,
    post_quantum: PostQuantum,
    cookies: (CookieSecret, u64),
    load: Load,
    /// What marks a message of ours to a peer: where it goes and the session's index there. Noted a while
    /// ago; when to do so again.
    ours: (HashSet<(IpAddr, u16, u32)>, u64),
    buffer: Vec<u8>,
    jitter: Jitter,
    /// No peer has anything due before this.
    soonest: u64,
}

impl<R: Random> Device<R> {
    /// A tunnel with no key and no peers. `mtu` is its interface's.
    pub fn new(mut random: R, mtu: usize) -> Self {
        let secret = CookieSecret::new(bytes(&mut random));
        Self {
            random,
            identity: None,
            peers: Vec::new(),
            by_key: HashMap::new(),
            by_index: HashMap::default(),
            routes: Routes::default(),
            mtu,
            post_quantum: PostQuantum::default(),
            cookies: (secret, 0),
            load: Load::default(),
            ours: (HashSet::new(), 0),
            buffer: vec![0; HEADROOM + MAX_PACKET + TAILROOM],
            jitter: Jitter { drawn: [0; 64], used: 64 },
            soonest: u64::MAX,
        }
    }

    /// The interface's MTU changed.
    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu;
    }

    /// Whether to agree on post-quantum keys with peers: [`PostQuantum::Prefer`] if nobody says. To be said
    /// before peers are added; sessions there are carry on as they were made.
    pub fn set_post_quantum(&mut self, policy: PostQuantum) {
        self.post_quantum = policy;
        for p in self.peers.iter_mut().flatten() {
            p.quantum.policy = policy;
        }
    }

    /// This side's public key, once it has one.
    pub fn public_key(&self) -> Option<PublicKey> {
        self.identity.as_ref().map(Identity::public)
    }

    /// This side's private key, for a tool that shows the whole configuration.
    pub fn private_key(&self) -> Option<SecretKey> {
        self.identity.as_ref().map(|i| i.secret().clone())
    }

    /// Change the configuration. Sessions that are not touched carry on.
    pub fn apply(&mut self, update: &Update, now: Now, sink: &mut impl Sink) {
        if let Some(key) = &update.private_key {
            self.set_identity(key.clone());
        }
        // a peer that is replaced by itself is still the one whose handshakes were taken
        let mut stamps = Vec::new();
        if update.replace_peers {
            stamps = self.peers.iter().flatten().map(|p| (p.key, p.last_stamp, p.stamped)).collect();
            for id in 0..self.peers.len() {
                self.remove(id);
            }
        }
        for u in &update.peers {
            self.apply_peer(u, now, sink);
            if let Some((_, last, stamped)) = stamps.iter().find(|s| s.0 == u.key)
                && let Some(p) = self.by_key.get(&u.key).and_then(|id| self.peers[*id].as_mut())
            {
                p.last_stamp = p.last_stamp.max(*last);
                p.stamped = p.stamped.max(*stamped);
            }
        }
    }

    fn set_identity(&mut self, secret: Option<SecretKey>) {
        let new = secret.map(Identity::new);
        if new.as_ref().map(Identity::public) == self.public_key() {
            return;
        }
        self.identity = new;
        // nobody can be its own peer, and no session outlives the key it was made with
        if let Some(me) = self.public_key().and_then(|k| self.by_key.get(&k).copied()) {
            self.remove(me);
        }
        for p in self.peers.iter_mut().flatten() {
            p.known = self.identity.as_ref().map(|me| me.know(p.key));
            for i in p.forget() {
                self.by_index.remove(&i);
            }
        }
    }

    fn apply_peer(&mut self, u: &PeerUpdate, now: Now, sink: &mut impl Sink) {
        if self.public_key() == Some(u.key) {
            return;
        }
        let known = self.by_key.get(&u.key).copied();
        if u.remove {
            if let Some(id) = known {
                self.remove(id);
            }
            return;
        }
        let id = match known {
            Some(id) => id,
            None if u.update_only => return,
            None => {
                let id = self.peers.iter().position(Option::is_none).unwrap_or_else(|| {
                    self.peers.push(None);
                    self.peers.len() - 1
                });
                self.peers[id] = Some(Peer::new(u.key, self.identity.as_ref().map(|me| me.know(u.key))));
                if let Some(p) = self.peers[id].as_mut() {
                    p.quantum.policy = self.post_quantum;
                }
                self.by_key.insert(u.key, id);
                id
            }
        };
        if u.replace_allowed_ips {
            self.routes.remove_peer(id);
        }
        for a in &u.allowed_ips {
            self.routes.insert(*a, id);
        }
        let Some(p) = self.peers[id].as_mut() else { return };
        if let Some(k) = u.preshared_key {
            p.preshared_key = k;
        }
        if let Some(e) = u.endpoint {
            p.endpoint = Some(e);
        }
        if let Some(secs) = u.persistent_keepalive {
            let turned_on = p.persistent_keepalive == 0 && secs != 0;
            p.persistent_keepalive = secs;
            if secs == 0 {
                p.timers.persistent = None;
            }
            if turned_on {
                self.keepalive(id, now, sink);
            }
        }
        // what was waiting for an address to go to can go now
        self.flush(id, now, sink);
    }

    fn remove(&mut self, id: PeerId) {
        if let Some(mut p) = self.peers.get_mut(id).and_then(Option::take) {
            for i in p.forget() {
                self.by_index.remove(&i);
            }
            self.by_key.remove(&p.key);
            self.routes.remove_peer(id);
        }
    }

    /// Every peer and how it stands.
    pub fn status(&self) -> impl Iterator<Item = PeerStatus> + '_ {
        self.peers.iter().enumerate().filter_map(|(id, p)| {
            let p = p.as_ref()?;
            Some(PeerStatus {
                key: p.key,
                preshared_key: p.preshared_key,
                endpoint: p.endpoint,
                allowed_ips: self.routes.of(id),
                last_handshake: p.last_handshake,
                received: p.received,
                sent: p.sent,
                persistent_keepalive: p.persistent_keepalive,
                post_quantum: p.current.as_ref().is_some_and(|l| l.quantum.is_some()),
            })
        })
    }

    /// A packet from this host, to go out through the tunnel.
    pub fn from_tunnel(&mut self, packet: &[u8], now: Now, sink: &mut impl Sink) {
        self.with_buffer(packet, |me, room, len| me.from_tunnel_in_place(room, len, now, sink));
    }

    /// [`Self::from_tunnel`] without a copy: the packet is `len` bytes of `room` from [`HEADROOM`], with
    /// [`TAILROOM`] after it. It is sealed where it is.
    pub fn from_tunnel_in_place(&mut self, room: &mut [u8], len: usize, now: Now, sink: &mut impl Sink) {
        let Some(packet) = room.get(HEADROOM..HEADROOM + len).filter(|_| len <= MAX_PACKET) else { return };
        let Some(to) = destination(packet) else { return };
        let Some(id) = self.routes.find(to).filter(|_| !self.is_ours(packet, to, now)) else { return };
        let Some(p) = self.peers[id].as_mut() else { return };
        if p.waiting.is_empty() && p.can_send(ms(now)) && !p.holds(ms(now)) {
            self.send(id, room, len, now, sink);
            self.keep_key_fresh(id, now, sink);
        } else {
            p.wait(packet);
            self.flush(id, now, sink);
        }
    }

    /// [`Self::from_tunnel`], but the sealing is left to the caller, who may do it on another core while
    /// this goes on: for `packet`, where its message goes and what seals it. None if it cannot go now;
    /// if it can later, it was kept.
    pub fn prepare_from_tunnel(&mut self, packet: &[u8], now: Now, sink: &mut impl Sink) -> Option<(SocketAddr, Sealing)> {
        let to = destination(packet).filter(|_| packet.len() <= MAX_PACKET)?;
        let id = self.routes.find(to).filter(|_| !self.is_ours(packet, to, now))?;
        let p = self.peers[id].as_mut()?;
        if !p.waiting.is_empty() || !p.can_send(ms(now)) || p.holds(ms(now)) {
            p.wait(packet);
            self.flush(id, now, sink);
            return None;
        }
        let (to, live) = (p.endpoint?, p.current.as_mut()?);
        let sealing = live.session.prepare_seal(packet.len(), self.mtu).ok()?;
        self.sent(id, true, proto::datagram_len(packet.len(), self.mtu), now);
        self.keep_key_fresh(id, now, sink);
        Some((to, sealing))
    }

    /// Whether a packet from this host, to `to`, is a message this tunnel sent itself: a peer is said to be
    /// at an address that only the tunnel leads to. Carried, it would come back, by way of one peer or
    /// several, and grow each time.
    fn is_ours(&mut self, packet: &[u8], to: IpAddr, now: Now) -> bool {
        let Some((port, index)) = message_inside(packet) else { return false };
        if ms(now) >= self.ours.1 {
            self.ours.0.clear();
            for p in self.peers.iter().flatten() {
                let Some(at) = p.endpoint else { continue };
                self.ours.0.extend([&p.current, &p.previous].into_iter().flatten().map(|l| (at.ip(), at.port(), l.session.their_index())));
            }
            self.ours.1 = ms(now) + NOTED;
        }
        self.ours.0.contains(&(to, port, index))
    }

    /// Run `f` on a copy of `packet` with room to seal it.
    fn with_buffer(&mut self, packet: &[u8], f: impl FnOnce(&mut Self, &mut [u8], usize)) {
        let mut buffer = core::mem::take(&mut self.buffer);
        if buffer.is_empty() {
            // lent out further up: this is what waited, going out before a packet just given
            buffer = vec![0; HEADROOM + MAX_PACKET + TAILROOM];
        }
        if let Some(to) = buffer.get_mut(HEADROOM..HEADROOM + packet.len()) {
            to.copy_from_slice(packet);
            f(self, &mut buffer, packet.len());
        }
        self.buffer = buffer;
    }

    /// A datagram from the network. It is decrypted where it is.
    pub fn from_network(&mut self, datagram: &mut [u8], from: SocketAddr, now: Now, sink: &mut impl Sink) {
        match kind(datagram) {
            Some(Kind::Transport) => self.transport(datagram, from, now, sink),
            Some(Kind::CookieReply) => self.cookie(datagram, now),
            // nobody asked: not even a sign of load
            Some(Kind::Response) if !self.awaits(datagram) => {}
            Some(k @ (Kind::Initiation | Kind::Response)) => {
                if self.admit(datagram, from, now, sink) {
                    if k == Kind::Initiation { self.initiation(datagram, from, now, sink) } else { self.response(datagram, from, now, sink) }
                }
            }
            None => {}
        }
    }

    /// [`Self::from_network`], but decrypting is left to the caller, who may do it on another core while
    /// this goes on. What opens the datagram, if it carries a packet; what comes of it goes to
    /// [`Self::accept`]. Any other datagram has been dealt with.
    pub fn prepare_from_network(&mut self, datagram: &mut [u8], from: SocketAddr, now: Now, sink: &mut impl Sink) -> Option<Opening> {
        if kind(datagram) != Some(Kind::Transport) {
            self.from_network(datagram, from, now, sink);
            return None;
        }
        let (id, index) = self.session_of(datagram)?;
        self.peers[id].as_mut()?.session(index).filter(|l| l.usable(ms(now)))?.session.prepare_open(datagram).ok()
    }

    /// Take a datagram that was opened. The length of the packet to hand to this host, which stands after
    /// the datagram's [`HEADROOM`]; none if there is none, or it may not be used.
    pub fn accept(&mut self, opened: &Opened, datagram: &[u8], from: SocketAddr, now: Now, sink: &mut impl Sink) -> Option<usize> {
        let index = opened.index();
        let id = *self.by_index.get(&index)?;
        // its keys may have run out, or been replaced, since it was prepared
        self.peers[id].as_mut()?.session(index).filter(|l| l.usable(ms(now)))?.session.accept(opened).ok()?;
        let packet = datagram.get(HEADROOM..HEADROOM + opened.packet())?;
        self.received(id, index, datagram.len(), packet, from, now, sink)
    }

    fn session_of(&self, datagram: &[u8]) -> Option<(PeerId, u32)> {
        let index = u32::from_le_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]);
        Some((*self.by_index.get(&index)?, index))
    }

    /// Whether a response names a handshake that waits for one.
    fn awaits(&self, response: &[u8]) -> bool {
        let index = u32::from_le_bytes([response[8], response[9], response[10], response[11]]);
        let peer = self.by_index.get(&index).and_then(|id| self.peers[*id].as_ref());
        peer.and_then(|p| p.handshake.as_ref()).is_some_and(|h| h.state.index() == index)
    }

    /// When [`Self::tick`] is next needed, on the steady clock. It may turn out to have nothing to do.
    pub fn next_tick(&self) -> Option<Duration> {
        (self.soonest != u64::MAX).then(|| Duration::from_millis(self.soonest))
    }

    /// After anything that may have set one of this peer's timers.
    fn note_timers(&mut self, id: PeerId) {
        if let Some(Some(p)) = self.peers.get(id) {
            self.soonest = self.soonest.min(p.timers.soonest);
        }
    }

    /// Do what has come due.
    pub fn tick(&mut self, now: Now, sink: &mut impl Sink) {
        let t = ms(now);
        if t < self.soonest {
            return;
        }
        for id in 0..self.peers.len() {
            let Some(p) = self.peers[id].as_mut() else { continue };
            if p.timers.next().is_none_or(|due| due > t) {
                continue;
            }
            if peer::fire(&mut p.timers.retransmit, t) {
                if p.attempts > peer::MAX_ATTEMPTS {
                    // nobody answers: stop trying until there is something new to send
                    p.timers.keepalive = None;
                    p.waiting.clear();
                    if p.timers.forget.is_none() {
                        p.timers.forget = p.timers.at(t + peer::FORGET_AFTER);
                    }
                } else {
                    p.attempts += 1;
                    self.initiate(id, now, sink);
                }
            }
            let Some(p) = self.peers[id].as_mut() else { continue };
            if peer::fire(&mut p.timers.keepalive, t) {
                if core::mem::take(&mut p.another_keepalive) {
                    p.timers.keepalive = p.timers.at(t + peer::KEEPALIVE);
                }
                let again = p.timers.keepalive;
                self.keepalive(id, now, sink);
                // sending clears the timer; the one owed for what came since stays
                if let Some(p) = self.peers[id].as_mut() {
                    p.timers.keepalive = again;
                }
            }
            let Some(p) = self.peers[id].as_mut() else { continue };
            if peer::fire(&mut p.timers.silence, t) {
                p.attempts = 0;
                self.initiate(id, now, sink);
            }
            let Some(p) = self.peers[id].as_mut() else { continue };
            if peer::fire(&mut p.timers.persistent, t) {
                p.timers.persistent = p.timers.at(t + u64::from(p.persistent_keepalive) * 1_000);
                self.keepalive(id, now, sink);
            }
            let Some(p) = self.peers[id].as_mut() else { continue };
            if peer::fire(&mut p.timers.quantum, t) {
                self.quantum_due(id, now, sink);
            }
            let Some(p) = self.peers[id].as_mut() else { continue };
            if peer::fire(&mut p.timers.forget, t) {
                for i in p.forget() {
                    self.by_index.remove(&i);
                }
            }
        }
        // exact again, now that all of them were looked at
        self.soonest = u64::MAX;
        for p in self.peers.iter_mut().flatten() {
            p.timers.soonest = p.timers.next().unwrap_or(u64::MAX);
            self.soonest = self.soonest.min(p.timers.soonest);
        }
    }

    /// An index nobody uses.
    fn new_index(&mut self, id: PeerId) -> u32 {
        loop {
            let i = u32::from_le_bytes(bytes(&mut self.random));
            if let std::collections::hash_map::Entry::Vacant(e) = self.by_index.entry(i) {
                e.insert(id);
                return i;
            }
        }
    }

    /// Start a handshake, unless one was started a moment ago.
    fn initiate(&mut self, id: PeerId, now: Now, sink: &mut impl Sink) {
        let t = ms(now);
        let Some(p) = self.peers[id].as_mut() else { return };
        let Some(to) = p.endpoint else { return };
        if self.identity.is_none() || p.initiated_at.is_some_and(|at| t < at + peer::REKEY_TIMEOUT) {
            return;
        }
        p.initiated_at = Some(t);
        if let Some(old) = p.handshake.take() {
            self.by_index.remove(&old.state.index());
        }
        p.expire_cookie(t);
        let index = self.new_index(id);
        let ephemeral = SecretKey::from_bytes(bytes(&mut self.random));
        let jitter = self.jitter.next(&mut self.random);
        let (Some(me), Some(p)) = (self.identity.as_ref(), self.peers[id].as_mut()) else { return };
        let Some(known) = p.known.as_ref() else { return };
        let mut m = [0; INITIATION_LEN];
        // like other implementations, the stamp does not give the clock away to the nanosecond
        // and what is left of it says which post-quantum key this side has, if it makes them
        let unix = now.unix.max(p.stamped + STAMP_STEP);
        p.stamped = Duration::new(unix.as_secs(), unix.subsec_nanos() & !0xff_ffff);
        let stamp = Timestamp::from_unix(p.stamped.as_secs(), p.stamped.subsec_nanos() | p.quantum.hint());
        let made = Initiator::start(me, known, &p.psk(None), ephemeral, index, stamp, &mut m).and_then(|state| Ok((state, seal_macs(&mut m, known, &p.cookie)?)));
        let Ok((state, mac1)) = made else {
            self.by_index.remove(&index);
            return;
        };
        p.handshake = Some(Sent { state });
        p.said = Some((index, mac1));
        p.sent_something(t);
        p.sent += m.len() as u64;
        p.timers.retransmit = p.timers.at(t + peer::REKEY_TIMEOUT + jitter);
        self.note_timers(id);
        sink.network(to, &m);
    }

    /// Seal one packet, in its place in `room`, to a peer whose session is good, and send it.
    fn send(&mut self, id: PeerId, room: &mut [u8], len: usize, now: Now, sink: &mut impl Sink) {
        let Some(p) = self.peers[id].as_mut() else { return };
        let (Some(to), Some(live)) = (p.endpoint, p.current.as_mut()) else { return };
        // our own messages to the peer are no reason to expect one back
        let data = len > 0 && room[HEADROOM] != quantum::MAGIC[0];
        let Ok(n) = live.session.seal_in_place(room, len, self.mtu) else { return };
        self.sent(id, data, n, now);
        sink.network(to, &room[..n]);
    }

    /// Note a message of `n` bytes sent, and whether the hosts' data was in it.
    fn sent(&mut self, id: PeerId, data: bool, n: usize, now: Now) {
        let t = ms(now);
        let Some(p) = self.peers[id].as_mut() else { return };
        p.sent += n as u64;
        p.sent_something(t);
        if data && p.timers.silence.is_none() {
            p.timers.silence = p.timers.at(t + peer::KEEPALIVE + peer::REKEY_TIMEOUT + self.jitter.next(&mut self.random));
        }
        self.soonest = self.soonest.min(p.timers.soonest);
    }

    /// Send what waits for a session, or start a handshake to have one.
    fn flush(&mut self, id: PeerId, now: Now, sink: &mut impl Sink) {
        loop {
            let Some(p) = self.peers[id].as_mut() else { return };
            if p.waiting.is_empty() {
                break;
            }
            if !p.can_send(ms(now)) {
                // a new reason to reach it: the attempts count from here
                if p.timers.retransmit.is_none() {
                    p.attempts = 0;
                }
                self.initiate(id, now, sink);
                return;
            }
            if p.holds(ms(now)) {
                return;
            }
            let Some(packet) = p.waiting.pop_front() else { return };
            self.with_buffer(&packet, |me, room, len| me.send(id, room, len, now, sink));
        }
        self.keep_key_fresh(id, now, sink);
    }

    /// Send an empty packet, or what waits instead.
    fn keepalive(&mut self, id: PeerId, now: Now, sink: &mut impl Sink) {
        let Some(p) = self.peers[id].as_mut() else { return };
        if p.can_send(ms(now)) && p.holds(ms(now)) {
            // what waits goes later; this need not
            self.with_buffer(&[], |me, room, len| me.send(id, room, len, now, sink));
            return self.keep_key_fresh(id, now, sink);
        }
        if p.waiting.is_empty() {
            p.wait(&[]);
        }
        self.flush(id, now, sink);
    }

    /// The side that made a session makes the next one before it runs out.
    fn keep_key_fresh(&mut self, id: PeerId, now: Now, sink: &mut impl Sink) {
        let Some(p) = self.peers[id].as_mut() else { return };
        if p.current.as_ref().is_some_and(|l| l.due_for_rekey(ms(now))) {
            p.attempts = 0;
            self.initiate(id, now, sink);
        }
    }

    /// Whether a handshake message deserves work: it names our key, and under load its sender has
    /// proven its address and not had too many.
    fn admit(&mut self, m: &[u8], from: SocketAddr, now: Now, sink: &mut impl Sink) -> bool {
        let Some(me) = self.identity.as_ref() else { return false };
        let t = ms(now);
        if t >= self.cookies.1 + peer::COOKIE_LIFE {
            self.cookies = (CookieSecret::new(bytes(&mut self.random)), t);
        }
        let (source, len) = source_bytes(from);
        let source = &source[..len];
        let Ok(proof) = self.cookies.0.check(me, m, source) else { return false };
        if !self.load.arrived(t) {
            return true;
        }
        if proof == MacCheck::AndItsAddress {
            return self.load.allow(from.ip(), t, || self.peers.iter().flatten().map(|p| p.endpoint.map(|e| e.ip())));
        }
        let mut reply = [0; COOKIE_REPLY_LEN];
        let nonce = bytes(&mut self.random);
        if cookie_reply(&self.cookies.0, &me.public(), m, source, &nonce, &mut reply).is_ok() {
            sink.network(from, &reply);
        }
        false
    }

    fn initiation(&mut self, m: &[u8], from: SocketAddr, now: Now, sink: &mut impl Sink) {
        let t = ms(now);
        let (Some(me), Ok(m)) = (self.identity.as_ref(), <&[u8; INITIATION_LEN]>::try_from(m)) else { return };
        let mut id = None;
        let find = |key: &PublicKey| {
            id = self.by_key.get(key).copied();
            self.peers[id?].as_ref()?.known.as_ref()
        };
        let Ok(got) = receive_initiation(me, m, find) else { return };
        let Some(id) = id else { return };
        let Some(p) = self.peers[id].as_mut() else { return };
        // only ever a later one than the last, and not a stream of them
        if p.last_stamp.is_some_and(|last| got.timestamp <= last) || p.answered_at.is_some_and(|at| t < at + peer::ANSWER_EVERY) {
            return;
        }
        p.last_stamp = Some(got.timestamp);
        p.answered_at = Some(t);
        // it may be a recording, sent from anywhere: the peer has moved once a packet comes from there
        let at = p.endpoint.unwrap_or(from);
        p.heard(t, at, m.len());
        // it wants a session too: ours, if one was on its way, is not needed
        let old = [p.handshake.take().map(|h| h.state.index()), p.next.take().map(|l| l.session.index()), p.previous.take().map(|l| l.session.index())];
        for i in old.into_iter().flatten() {
            self.by_index.remove(&i);
        }
        let index = self.new_index(id);
        let ephemeral = SecretKey::from_bytes(bytes(&mut self.random));
        let Some(p) = self.peers[id].as_mut() else { return };
        p.expire_cookie(t);
        let [.., a, b, c] = got.timestamp.0;
        let key = p.quantum.heard(u32::from_be_bytes([0, a, b, c]));
        let Some(known) = p.known.as_ref() else { return };
        let mut reply = [0; RESPONSE_LEN];
        let made = got.respond(&p.psk(key.as_ref()), ephemeral, index, &mut reply).and_then(|keys| Ok((keys, seal_macs(&mut reply, known, &p.cookie)?)));
        let Ok((keys, mac1)) = made else {
            self.by_index.remove(&index);
            return;
        };
        p.said = Some((index, mac1));
        p.next = Some(Live::new(keys, t, false, key));
        p.timers.forget = p.timers.at(t + peer::FORGET_AFTER);
        p.sent_something(t);
        p.sent += reply.len() as u64;
        self.note_timers(id);
        sink.network(from, &reply);
    }

    fn response(&mut self, m: &[u8], from: SocketAddr, now: Now, sink: &mut impl Sink) {
        let t = ms(now);
        let Ok(m) = <&[u8; RESPONSE_LEN]>::try_from(m) else { return };
        let index = u32::from_le_bytes([m[8], m[9], m[10], m[11]]);
        let Some(&id) = self.by_index.get(&index) else { return };
        let Some(p) = self.peers[id].as_mut() else { return };
        // the key we named, the one before it, or none: whichever the other side still has
        let mut had = vec![p.quantum.next.clone(), p.quantum.current.clone(), None];
        had.dedup();
        let psks: Vec<_> = had.iter().map(|k| p.psk(k.as_ref())).collect();
        let Some(Ok((keys, which))) = p.handshake.as_ref().filter(|h| h.state.index() == index).map(|h| h.state.finish_with(m, &psks)) else { return };
        let key = had.swap_remove(which);
        // the handshake's index is the session's from here on
        p.handshake = None;
        p.heard(t, from, m.len());
        let dropped = if p.next.is_some() {
            let old = [p.previous.take(), p.current.take()];
            p.previous = p.next.take();
            old
        } else {
            [core::mem::replace(&mut p.previous, p.current.take()), None]
        };
        p.quantum.in_use(key.as_ref(), t);
        p.current = Some(Live::new(keys, t, true, key));
        p.timers.forget = p.timers.at(t + peer::FORGET_AFTER);
        p.handshake_done(now);
        for l in dropped.into_iter().flatten() {
            self.by_index.remove(&l.session.index());
        }
        self.note_timers(id);
        // the other side may send only once it has heard us under the new keys
        self.keepalive(id, now, sink);
        self.offer(id, now, sink);
    }

    /// This side made a session: offer the peer a post-quantum key through it, if one is due.
    fn offer(&mut self, id: PeerId, now: Now, sink: &mut impl Sink) {
        let t = ms(now);
        let Some(p) = self.peers[id].as_mut() else { return };
        let Some(live) = p.current.as_ref() else { return };
        if p.quantum.policy == PostQuantum::Off || (live.quantum.is_some() && t < p.quantum.made + quantum::RENEW) {
            return;
        }
        let round = u32::from_le_bytes(bytes(&mut self.random));
        let offer = Offer::new(&mut |b: &mut [u8]| self.random.fill(b));
        // once each session will do for a peer that never answered: it may have learned
        let repeat = p.quantum.speaks != Speaks::No || p.quantum.policy == PostQuantum::Require;
        p.quantum.offer = Some(Box::new(quantum::Waiting::new(round, offer, live.quantum.clone(), live.session.index(), repeat, t)));
        self.send_offer(id, now, sink);
        self.arm(id, t);
    }

    fn send_offer(&mut self, id: PeerId, now: Now, sink: &mut impl Sink) {
        let Some(p) = self.peers[id].as_ref() else { return };
        if let Some(w) = p.quantum.offer.as_ref().filter(|w| p.current.as_ref().is_some_and(|l| l.session.index() == w.session)) {
            let (round, message) = (w.round, *w.offer.message());
            self.send_message(id, Step::Offer, round, &message, now, sink);
        }
    }

    fn send_message(&mut self, id: PeerId, step: Step, round: u32, message: &[u8; rusty_wires_pq::MESSAGE], now: Now, sink: &mut impl Sink) {
        if !self.peers[id].as_ref().is_some_and(|p| p.can_send(ms(now))) {
            return;
        }
        for part in quantum::parts(step, round, message, self.mtu) {
            self.with_buffer(&part, |me, room, len| me.send(id, room, len, now, sink));
        }
    }

    fn arm(&mut self, id: PeerId, t: u64) {
        if let Some(Some(p)) = self.peers.get_mut(id) {
            p.arm(t);
        }
        self.note_timers(id);
    }

    /// Part of an offer or an answer came through session `index`.
    fn agree(&mut self, id: PeerId, index: u32, packet: &[u8], now: Now, sink: &mut impl Sink) {
        let t = ms(now);
        let Some(me) = self.public_key() else { return };
        let Some(p) = self.peers[id].as_mut() else { return };
        let Some((step, round, message)) = quantum::take(&mut p.quantum.inbox, packet) else { return };
        let before = p.session(index).and_then(|l| l.quantum.clone());
        let protected = p.current.as_ref().is_some_and(|l| l.quantum.is_some());
        match step {
            // one that was held up on the way: what it was for is settled
            Step::Offer if p.current.as_ref().is_none_or(|l| l.session.index() != index) => return,
            Step::Offer => {
                let again = p.quantum.answered.as_ref().filter(|a| a.0 == round).map(|a| a.1);
                let reply = if let Some(reply) = again {
                    reply
                } else {
                    if p.quantum.answered_at.is_some_and(|at| t < at + quantum::ANSWER_EVERY) {
                        return;
                    }
                    p.quantum.answered_at = Some(t);
                    let between = Between { offers: &p.key.0, answers: &me.0, before: before.as_ref() };
                    let Ok((reply, key)) = rusty_wires_pq::answer(&message, between, &mut |b: &mut [u8]| self.random.fill(b)) else { return };
                    (p.quantum.next, p.quantum.sure) = (Some(key), false);
                    p.quantum.answered = Some(Box::new((round, reply)));
                    p.quantum.answers(protected, t);
                    reply
                };
                self.send_message(id, Step::Answer, round, &reply, now, sink);
            }
            Step::Answer => {
                let Some(w) = p.quantum.offer.take_if(|w| w.round == round) else { return };
                let between = Between { offers: &me.0, answers: &p.key.0, before: w.before.as_ref() };
                let Ok(key) = w.offer.finish(&message, between) else { return };
                (p.quantum.next, p.quantum.sure) = (Some(key), true);
                p.quantum.answers(protected, t);
                // a tunnel that is protected already takes the new key when its session is due
                p.quantum.upgrade = !protected;
            }
        }
        self.arm(id, t);
    }

    /// Time for something about a post-quantum key.
    fn quantum_due(&mut self, id: PeerId, now: Now, sink: &mut impl Sink) {
        let t = ms(now);
        let Some(p) = self.peers[id].as_mut() else { return };
        if p.quantum.upgrade_now(t, p.initiated_at) {
            p.initiated_at = None;
            p.attempts = 0;
            self.initiate(id, now, sink);
        }
        let Some(p) = self.peers[id].as_mut() else { return };
        if p.quantum.offer.as_mut().is_some_and(|w| w.due(t)) {
            self.send_offer(id, now, sink);
        }
        let Some(p) = self.peers[id].as_mut() else { return };
        if p.quantum.hold_until <= t && p.quantum.hold_until != 0 {
            p.quantum.give_up();
            self.flush(id, now, sink);
        }
        self.arm(id, t);
    }

    fn cookie(&mut self, m: &[u8], now: Now) {
        let Ok(m) = <&[u8; COOKIE_REPLY_LEN]>::try_from(m) else { return };
        let index = u32::from_le_bytes([m[4], m[5], m[6], m[7]]);
        let Some(p) = self.by_index.get(&index).and_then(|id| self.peers[*id].as_mut()) else { return };
        let Some((said, mac1)) = p.said else { return };
        if open_cookie_reply(m, &p.key, said, &mac1, &mut p.cookie).is_ok() {
            p.cookie_at = ms(now);
        }
    }

    fn transport(&mut self, m: &mut [u8], from: SocketAddr, now: Now, sink: &mut impl Sink) {
        let len = m.len();
        let Some((id, index)) = self.session_of(m) else { return };
        let Some(live) = self.peers[id].as_mut().and_then(|p| p.session(index)).filter(|l| l.usable(ms(now))) else { return };
        let Ok(packet) = live.session.open(m) else { return };
        if let Some(n) = self.received(id, index, len, packet, from, now, sink) {
            sink.tunnel(&packet[..n]);
        }
    }

    /// Note an authentic packet that came in a message of `len` bytes to session `index`. How much of it
    /// is for this host.
    #[expect(clippy::too_many_arguments)]
    fn received(&mut self, id: PeerId, index: u32, len: usize, packet: &[u8], from: SocketAddr, now: Now, sink: &mut impl Sink) -> Option<usize> {
        let t = ms(now);
        let p = self.peers[id].as_mut()?;
        let confirms = p.next.as_ref().is_some_and(|l| l.session.index() == index);
        p.heard(t, from, len);
        if confirms {
            // the first packet under the keys we answered with: they are in use now
            let old = core::mem::replace(&mut p.previous, p.current.take());
            p.current = p.next.take();
            p.handshake_done(now);
            // one of our own that crossed the peer's is not needed: its late answer would replace this session,
            // and with it a key agreed meanwhile
            if let Some(h) = p.handshake.take() {
                self.by_index.remove(&h.state.index());
            }
            let key = p.current.as_ref().and_then(|l| l.quantum.clone());
            p.quantum.in_use(key.as_ref(), t);
            p.arm(t);
            if let Some(l) = old {
                self.by_index.remove(&l.session.index());
            }
        }
        let agreeing = packet.starts_with(&quantum::MAGIC) && p.quantum.policy != PostQuantum::Off;
        let data = !packet.is_empty() && !agreeing;
        if data {
            if p.timers.keepalive.is_none() {
                p.timers.keepalive = p.timers.at(t + peer::KEEPALIVE);
            } else {
                p.another_keepalive = true;
            }
        }
        self.soonest = self.soonest.min(p.timers.soonest);
        let last_call = !p.last_minute && p.current.as_ref().is_some_and(|l| l.about_to_end(t));
        if last_call {
            p.last_minute = true;
            p.attempts = 0;
        }
        // a peer may only speak for its own addresses
        let mut ours = source(packet).filter(|(from, n)| *n <= packet.len() && self.routes.find(*from) == Some(id));
        let mut release = false;
        if ours.is_some() && p.session(index).is_some_and(|l| l.quantum.is_none()) {
            match p.quantum.policy {
                // the peer does not wait for a post-quantum key, so there is none coming
                PostQuantum::Prefer if p.holds(t) => {
                    p.quantum.give_up();
                    release = true;
                }
                PostQuantum::Require => ours = None,
                _ => {}
            }
        }
        if confirms || release {
            self.flush(id, now, sink);
        }
        if agreeing {
            self.agree(id, index, packet, now, sink);
        }
        if last_call {
            self.initiate(id, now, sink);
        }
        ours.map(|(_, n)| n)
    }
}

fn bytes<const N: usize>(r: &mut impl Random) -> [u8; N] {
    let mut b = [0; N];
    r.fill(&mut b);
    b
}

/// An address and port as bytes, for the cookie made from them.
fn source_bytes(a: SocketAddr) -> ([u8; 18], usize) {
    let mut b = [0; 18];
    let n = match a.ip() {
        IpAddr::V4(ip) => {
            b[..4].copy_from_slice(&ip.octets());
            4
        }
        IpAddr::V6(ip) => {
            b[..16].copy_from_slice(&ip.octets());
            16
        }
    };
    b[n..n + 2].copy_from_slice(&a.port().to_be_bytes());
    (b, n + 2)
}

fn v4(p: &[u8], at: usize) -> Option<IpAddr> {
    p.get(at..)?.first_chunk::<4>().map(|a| IpAddr::from(*a))
}

fn v6(p: &[u8], at: usize) -> Option<IpAddr> {
    p.get(at..)?.first_chunk::<16>().map(|a| IpAddr::from(*a))
}

/// The port that a packet with a WireGuard message inside goes to, and the index the message names.
fn message_inside(p: &[u8]) -> Option<(u16, u32)> {
    let udp = match p.first()? >> 4 {
        4 if *p.get(9)? == 17 && [p[6] & 0x1f, p[7]] == [0, 0] => usize::from(p[0] & 15) * 4,
        6 if *p.get(6)? == 17 => 40,
        // the first of several fragments
        6 if p[6] == 44 && *p.get(40)? == 17 && [*p.get(42)?, *p.get(43)? & 0xf8] == [0, 0] => 48,
        _ => return None,
    };
    let h = p.get(udp..)?.first_chunk::<16>()?;
    (h[8..12] == [4, 0, 0, 0]).then(|| (u16::from_be_bytes([h[2], h[3]]), u32::from_le_bytes([h[12], h[13], h[14], h[15]])))
}

/// Where an IP packet goes to.
fn destination(p: &[u8]) -> Option<IpAddr> {
    match p.first()? >> 4 {
        4 => v4(p, 16),
        6 => v6(p, 24),
        _ => None,
    }
}

/// Where an IP packet comes from, and how long it says it is.
fn source(p: &[u8]) -> Option<(IpAddr, usize)> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => {
            let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
            (len >= 20).then_some((v4(p, 12)?, len))
        }
        6 if p.len() >= 40 => Some((v6(p, 8)?, usize::from(u16::from_be_bytes([p[4], p[5]])) + 40)),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
