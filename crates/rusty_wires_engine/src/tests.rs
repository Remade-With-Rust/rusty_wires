//! Whole tunnels, in simulated time, over a network that can lose, delay and reorder.

use std::collections::BTreeMap;

use super::*;

/// Repeatable, and good for nothing else.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Random for Dice {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next() as u8;
        }
    }
}

#[derive(Default)]
struct Out {
    network: Vec<(SocketAddr, Vec<u8>)>,
    tunnel: Vec<Vec<u8>>,
}

impl Sink for Out {
    fn network(&mut self, to: SocketAddr, d: &[u8]) {
        self.network.push((to, d.to_vec()));
    }
    fn tunnel(&mut self, p: &[u8]) {
        self.tunnel.push(p.to_vec());
    }
}

struct Node {
    dev: Device<Dice>,
    at: SocketAddr,
    got: Vec<Vec<u8>>,
}

struct World {
    nodes: Vec<Node>,
    /// Arrival time and order → (to, from, datagram).
    air: BTreeMap<(u64, u64), (SocketAddr, SocketAddr, Vec<u8>)>,
    now: u64,
    order: u64,
    dice: Dice,
    lose_pct: u64,
    delay: (u64, u64),
    /// Every datagram sent: when, by whom, its kind.
    log: Vec<(u64, usize, Kind)>,
}

fn seal_apart(d: &mut Device<Dice>, p: &[u8], now: Now, out: &mut Out) {
    if let Some((to, s)) = d.prepare_from_tunnel(p, now, out) {
        let mut room = vec![0; HEADROOM + p.len() + TAILROOM];
        room[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
        let n = s.seal_in_place(&mut room).unwrap();
        out.network(to, &room[..n]);
    }
}

fn open_apart(d: &mut Device<Dice>, m: &mut [u8], from: SocketAddr, now: Now, out: &mut Out) {
    let Some(o) = d.prepare_from_network(m, from, now, out) else { return };
    let Ok(o) = o.open(m) else { return };
    if let Some(n) = d.accept(&o, m, from, now, out) {
        out.tunnel(&m[HEADROOM..HEADROOM + n]);
    }
}

fn key(i: u8) -> SecretKey {
    SecretKey::from_bytes([i + 1; 32])
}

impl World {
    /// Two tunnels that know each other; only the first knows where the other is.
    fn pair() -> Self {
        Self::with([PostQuantum::Off; 2])
    }

    fn with(policies: [PostQuantum; 2]) -> Self {
        let mut w = World { nodes: vec![], air: BTreeMap::new(), now: 1_000, order: 0, dice: Dice(7), lose_pct: 0, delay: (20, 20), log: vec![] };
        for i in 0..2u8 {
            let at: SocketAddr = format!("192.0.2.{}:51820", i + 1).parse().unwrap();
            let mut dev = Device::new(Dice(100 + u64::from(i)), 1420);
            dev.set_post_quantum(policies[usize::from(i)]);
            let other = PeerUpdate {
                preshared_key: Some([9; 32]),
                endpoint: (i == 0).then(|| "192.0.2.2:51820".parse().unwrap()),
                allowed_ips: vec![format!("10.0.0.{}/32", 2 - i).parse().unwrap()],
                ..PeerUpdate::new(key(1 - i).public())
            };
            dev.apply(&Update { private_key: Some(Some(key(i))), peers: vec![other], ..Default::default() }, w.clock(), &mut Out::default());
            w.nodes.push(Node { dev, at, got: vec![] });
        }
        w
    }

    /// Every other packet goes the way it does when cores share the work. Nothing may tell them apart.
    fn apart(&self) -> bool {
        self.order.is_multiple_of(2)
    }

    fn clock(&self) -> Now {
        let steady = Duration::from_millis(self.now);
        Now { steady, unix: Duration::from_secs(1_800_000_000) + steady }
    }

    /// Run something on a node, and put what it sends on the air.
    fn on(&mut self, i: usize, f: impl FnOnce(&mut Device<Dice>, Now, &mut Out)) {
        let (mut out, now) = (Out::default(), self.clock());
        f(&mut self.nodes[i].dev, now, &mut out);
        self.nodes[i].got.append(&mut out.tunnel);
        for (to, d) in out.network {
            self.log.push((self.now, i, kind(&d).expect("only ever a message")));
            if self.dice.next() % 100 < self.lose_pct {
                continue;
            }
            let wait = self.delay.0 + self.dice.next() % (self.delay.1 - self.delay.0 + 1);
            self.order += 1;
            self.air.insert((self.now + wait, self.order), (to, self.nodes[i].at, d));
        }
    }

    fn change(&mut self, i: usize, u: PeerUpdate) {
        self.on(i, |d, now, out| d.apply(&Update { peers: vec![u], ..Default::default() }, now, out));
    }

    /// Send a packet numbered `n` from node `i` to the other.
    fn send(&mut self, i: usize, n: u32) {
        let p = packet(i as u8 + 1, 2 - i as u8, n);
        let apart = self.apart();
        self.on(i, |d, now, out| if apart { seal_apart(d, &p, now, out) } else { d.from_tunnel(&p, now, out) });
    }

    /// Let time pass until `until`, delivering and ticking in order.
    fn run(&mut self, until: u64) {
        loop {
            let arrival = self.air.keys().next().map(|k| k.0);
            let timer = self.nodes.iter().filter_map(|n| n.dev.next_tick()).min().map(|d| d.as_millis() as u64);
            let Some(next) = arrival.into_iter().chain(timer).min().filter(|t| *t <= until) else { break };
            self.now = self.now.max(next);
            if arrival.is_some_and(|a| a <= self.now) {
                let (_, (to, from, mut d)) = self.air.pop_first().unwrap();
                if let Some(i) = self.nodes.iter().position(|n| n.at == to) {
                    let apart = self.apart();
                    self.on(i, |dev, now, out| if apart { open_apart(dev, &mut d, from, now, out) } else { dev.from_network(&mut d, from, now, out) });
                }
            } else {
                for i in 0..self.nodes.len() {
                    self.on(i, |d, now, out| d.tick(now, out));
                }
            }
        }
        self.now = until;
    }

    fn after(&mut self, secs: u64) {
        self.run(self.now + secs * 1_000);
    }

    fn numbers(&self, i: usize) -> Vec<u32> {
        self.nodes[i].got.iter().map(|p| u32::from_be_bytes(p[20..24].try_into().unwrap())).collect()
    }

    fn count(&self, by: usize, k: Kind, since: u64) -> usize {
        self.log.iter().filter(|(t, i, kind)| *t >= since && *i == by && *kind == k).count()
    }
}

/// An IPv4 packet from 10.0.0.`from` to 10.0.0.`to` that carries `n`.
fn packet(from: u8, to: u8, n: u32) -> Vec<u8> {
    let mut p = vec![0u8; 24 + n as usize % 1_300];
    p[0] = 0x45;
    let len = p.len() as u16;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[12..16].copy_from_slice(&[10, 0, 0, from]);
    p[16..20].copy_from_slice(&[10, 0, 0, to]);
    p[20..24].copy_from_slice(&n.to_be_bytes());
    p
}

#[test]
fn the_first_packets_wait_for_the_handshake_and_arrive_in_order() {
    let mut w = World::pair();
    for n in 0..5 {
        w.send(0, n);
    }
    assert_eq!(w.count(0, Kind::Initiation, 0), 1, "one handshake for all of them");
    w.after(1);
    assert_eq!(w.numbers(1), [0, 1, 2, 3, 4]);
    assert_eq!(w.nodes[1].got[3], packet(1, 2, 3), "without its padding");
    w.send(1, 7);
    w.after(1);
    assert_eq!(w.numbers(0), [7], "the other side learned where we are");
    assert_eq!(w.count(1, Kind::Initiation, 0), 0);
    let s: Vec<_> = w.nodes[0].dev.status().collect();
    assert_eq!(s.len(), 1);
    assert!(s[0].last_handshake.is_some() && s[0].sent > 148 && s[0].received > 92);
}

#[test]
fn a_busy_tunnel_changes_keys_every_two_minutes_and_drops_nothing() {
    let mut w = World::pair();
    for n in 0..6_000 {
        w.send(0, n);
        w.send(1, n);
        w.run(w.now + 100);
    }
    w.after(1);
    let all: Vec<u32> = (0..6_000).collect();
    assert_eq!((w.numbers(0), w.numbers(1)), (all.clone(), all));
    // ten minutes: at the start and then every 120 s, by the side that started
    assert_eq!((w.count(0, Kind::Initiation, 0), w.count(1, Kind::Initiation, 0)), (5, 0));
}

#[test]
fn a_quiet_tunnel_is_silent() {
    let mut w = World::pair();
    w.send(0, 1);
    w.after(60);
    let quiet = w.now;
    w.after(3_600);
    assert_eq!(w.log.iter().filter(|(t, _, _)| *t > quiet).count(), 0);
    assert!(w.nodes[0].dev.by_index.is_empty() && w.nodes[1].dev.by_index.is_empty(), "every key is gone");
    w.send(1, 2);
    w.after(1);
    assert_eq!(w.numbers(0), [2], "and either side can start again");
}

#[test]
fn what_is_received_is_acknowledged_once_after_ten_seconds() {
    let mut w = World::pair();
    w.send(0, 1);
    w.after(1);
    let t = w.now;
    w.send(0, 2);
    w.after(9);
    assert_eq!(w.count(1, Kind::Transport, t), 0);
    w.after(20);
    assert!((1..=2).contains(&w.count(1, Kind::Transport, t)), "{}", w.count(1, Kind::Transport, t));
    assert_eq!(w.count(0, Kind::Initiation, t), 0, "so the sender has no reason to worry");
}

#[test]
fn a_persistent_keepalive_is_kept() {
    let mut w = World::pair();
    w.change(0, PeerUpdate { persistent_keepalive: Some(25), ..PeerUpdate::new(key(1).public()) });
    w.after(1);
    assert!(w.nodes[0].dev.status().next().unwrap().last_handshake.is_some(), "turning it on connects");
    let t = w.now;
    w.after(3_600);
    let sent = w.count(0, Kind::Transport, t) + w.count(0, Kind::Initiation, t);
    assert!((140..=200).contains(&sent), "{sent} in an hour");
    w.change(0, PeerUpdate { persistent_keepalive: Some(0), ..PeerUpdate::new(key(1).public()) });
    w.after(600);
    let t = w.now;
    w.after(600);
    assert_eq!(w.count(0, Kind::Transport, t) + w.count(0, Kind::Initiation, t), 0);
}

#[test]
fn a_dead_peer_is_tried_for_ninety_seconds_then_left_alone() {
    let mut w = World::pair();
    w.lose_pct = 100;
    w.send(0, 1);
    w.after(600);
    let tries: Vec<u64> = w.log.iter().map(|(t, _, _)| *t).collect();
    assert!((19..=21).contains(&tries.len()), "{}", tries.len());
    assert!(tries.windows(2).all(|p| (5_000..5_400).contains(&(p[1] - p[0]))), "one every five seconds");
    w.lose_pct = 0;
    w.send(0, 2);
    w.after(1);
    assert_eq!(w.numbers(1), [2], "the old packet was dropped, and a new one starts again");
}

#[test]
fn a_peer_that_goes_silent_is_noticed_in_fifteen_seconds() {
    let mut w = World::pair();
    w.send(0, 1);
    w.after(1);
    // it restarts and knows nothing of us
    let fresh = World::pair().nodes.remove(1);
    w.nodes[1].dev = fresh.dev;
    let t = w.now;
    // counted from the first packet that nothing answered, sent as the handshake ended
    let unanswered = w.log.iter().rfind(|(_, i, k)| *i == 0 && *k == Kind::Transport).unwrap().0;
    for n in 0..200 {
        w.send(0, 100 + n);
        w.run(w.now + 100);
    }
    let first = w.log.iter().find(|(at, i, k)| *at >= t && *i == 0 && *k == Kind::Initiation).expect("a new handshake").0;
    assert!((15_000..15_400).contains(&(first - unanswered)), "{}", first - unanswered);
    assert_eq!(w.numbers(1).last(), Some(&299), "and the tunnel is back");
}

#[test]
fn a_peer_that_moves_is_followed() {
    let mut w = World::pair();
    w.send(0, 1);
    w.after(1);
    w.nodes[0].at = "198.51.100.77:4000".parse().unwrap();
    w.send(1, 1);
    w.after(1);
    assert!(w.numbers(0).is_empty(), "sent to where it was");
    w.send(0, 2);
    w.after(1);
    w.send(1, 2);
    w.after(1);
    assert_eq!(w.numbers(0), [2]);
    assert_eq!(w.nodes[1].dev.status().next().unwrap().endpoint, Some(w.nodes[0].at));
}

#[test]
fn a_peer_speaks_only_for_its_own_addresses() {
    let mut w = World::pair();
    w.send(0, 1);
    w.after(1);
    for bad in [packet(7, 2, 9), vec![0x45; 10], vec![0x15; 60], packet(1, 9, 9)] {
        w.on(0, |d, now, out| {
            // past our own routing, straight into the session
            let p = d.peers[0].as_mut().unwrap();
            p.wait(&bad);
            d.flush(0, now, out);
        });
    }
    w.after(1);
    assert_eq!(w.numbers(1), [1, 9], "the last is from its own address, wherever it is to");
    // and a packet to nobody's address goes nowhere
    let t = w.now;
    w.on(0, |d, now, out| d.from_tunnel(&packet(1, 200, 1), now, out));
    assert_eq!(w.count(0, Kind::Transport, t), 0);
}

#[test]
fn a_different_preshared_key_means_no_tunnel() {
    let mut w = World::pair();
    w.change(1, PeerUpdate { preshared_key: Some([8; 32]), ..PeerUpdate::new(key(0).public()) });
    w.send(0, 1);
    w.after(30);
    assert!(w.numbers(1).is_empty());
    assert!(w.nodes[0].dev.status().next().unwrap().last_handshake.is_none());
    w.change(1, PeerUpdate { preshared_key: Some([9; 32]), ..PeerUpdate::new(key(0).public()) });
    w.after(10);
    assert_eq!(w.numbers(1), [1]);
}

#[test]
fn removing_a_peer_or_changing_the_key_ends_everything_with_it() {
    let mut w = World::pair();
    w.send(0, 1);
    w.after(1);
    w.change(1, PeerUpdate { remove: true, ..PeerUpdate::new(key(0).public()) });
    assert_eq!(w.nodes[1].dev.status().count(), 0);
    w.send(0, 2);
    w.after(60);
    assert_eq!(w.numbers(1), [1]);
    assert_eq!(w.count(1, Kind::Response, 0), 1, "an unknown peer gets no answer");

    let mut w = World::pair();
    w.send(0, 1);
    w.after(1);
    w.on(0, |d, now, out| d.apply(&Update { private_key: Some(Some(key(5))), ..Default::default() }, now, out));
    assert_eq!(w.nodes[0].dev.public_key(), Some(key(5).public()));
    assert!(w.nodes[0].dev.by_index.is_empty());
    // only what is there already is updated
    w.change(0, PeerUpdate { update_only: true, ..PeerUpdate::new(key(8).public()) });
    assert_eq!(w.nodes[0].dev.status().count(), 1);
    // and nobody is its own peer
    w.change(0, PeerUpdate::new(key(5).public()));
    assert_eq!(w.nodes[0].dev.status().count(), 1);
}

#[test]
fn a_recorded_handshake_is_worth_nothing() {
    let mut w = World::pair();
    let mut first = Out::default();
    let p = packet(1, 2, 1);
    let now = w.clock();
    w.nodes[0].dev.from_tunnel(&p, now, &mut first);
    let (_, init) = first.network.remove(0);
    let from = w.nodes[0].at;
    for (wait, answers) in [(0, 1), (0, 1), (60_000, 1)] {
        w.now += wait;
        w.on(1, |d, now, out| d.from_network(&mut init.clone(), from, now, out));
        assert_eq!(w.count(1, Kind::Response, 0), answers);
    }
}

#[test]
fn under_a_flood_a_sender_must_prove_its_address_and_a_real_peer_still_gets_in() {
    let mut w = World::pair();
    let stranger = Identity::new(SecretKey::from_bytes([200; 32]));
    let to_us = stranger.know(key(1).public());
    // a thousand strangers who know our public key, from addresses that are not theirs
    let flood = |w: &mut World, round: u8| {
        for i in 0..1_000u32 {
            let mut m = [0; INITIATION_LEN];
            let mut eph = [round; 32];
            eph[..4].copy_from_slice(&i.to_le_bytes());
            Initiator::start(&stranger, &to_us, &proto::Psk::NONE, SecretKey::from_bytes(eph), i, Timestamp::default(), &mut m).unwrap();
            seal_macs(&mut m, &to_us, &proto::CookieJar::default()).unwrap();
            let from = SocketAddr::from(([203, 0, (i >> 8) as u8, i as u8], 1_000));
            w.on(1, |d, now, out| d.from_network(&mut m, from, now, out));
        }
    };
    flood(&mut w, 1);
    assert_eq!(w.count(1, Kind::Response, 0), 0);
    assert!(w.count(1, Kind::CookieReply, 0) > 800, "asked for proof instead");
    w.send(0, 1);
    // the flood goes on while our peer tries, is asked, and tries again with its cookie
    for round in 2..14 {
        flood(&mut w, round);
        w.run(w.now + 500);
    }
    assert_eq!(w.numbers(1), [1]);
}

#[test]
fn a_day_over_a_bad_network_loses_only_what_the_network_lost() {
    let mut w = World::pair();
    (w.lose_pct, w.delay) = (10, (5, 400));
    let mut dice = Dice(42);
    let mut sent = [0u32; 2];
    let day = w.now + 86_400_000;
    while w.now < day {
        let i = (dice.next() % 2) as usize;
        w.send(i, sent[i]);
        sent[i] += 1;
        // bursts, pauses, and now and then an hour of nothing
        let pause = match dice.next() % 1_000 {
            0 => 3_600_000,
            1..20 => 60_000,
            _ => dice.next() % 1_000,
        };
        w.run(w.now + pause);
    }
    w.after(30);
    for i in 0..2 {
        let mut got = w.numbers(1 - i);
        let n = got.len();
        got.sort_unstable();
        got.dedup();
        assert_eq!(got.len(), n, "nothing twice");
        let share = n as f64 / f64::from(sent[i]);
        assert!(sent[i] > 5_000 && (0.87..0.93).contains(&share), "{n} of {}", sent[i]);
    }
    for n in &w.nodes {
        assert!(n.dev.by_index.len() <= 4, "nothing piles up: {}", n.dev.by_index.len());
    }
}

/// Two cores may hold the same datagram at once, and the peer may go while they work.
#[test]
fn what_is_opened_apart_is_taken_once_and_only_from_a_peer_that_is_still_there() {
    let mut w = World::pair();
    w.send(0, 1);
    w.run(2_000);
    assert_eq!(w.nodes[1].got.len(), 1);
    let (from, now) = (w.nodes[0].at, w.clock());
    let mut sent = Out::default();
    for n in [2, 3] {
        seal_apart(&mut w.nodes[0].dev, &packet(1, 2, n), now, &mut sent);
    }
    let dev = &mut w.nodes[1].dev;
    let mut out = Out::default();
    let m = &sent.network[0].1;
    let copies: Vec<_> = (0..2)
        .map(|_| {
            let mut m = m.clone();
            let o = dev.prepare_from_network(&mut m, from, now, &mut out).expect("not seen yet");
            (o.open(&mut m).expect("authentic"), m)
        })
        .collect();
    let taken: Vec<_> = copies.iter().map(|(o, m)| dev.accept(o, m, from, now, &mut out)).collect();
    assert_eq!(taken, [Some(26), None]);

    let mut m = sent.network[1].1.clone();
    let o = dev.prepare_from_network(&mut m, from, now, &mut out).unwrap().open(&mut m).unwrap();
    dev.apply(&Update { replace_peers: true, ..Default::default() }, now, &mut out);
    assert_eq!(dev.accept(&o, &m, from, now, &mut out), None);

    let mut m = sent.network[1].1.clone();
    m[20] ^= 1;
    assert!(w.nodes[1].dev.prepare_from_network(&mut m, from, now, &mut out).is_none(), "its session is gone");
}

// Post-quantum keys. `World::pair` is an ordinary WireGuard on both sides; these are not.

const BOTH: [PostQuantum; 2] = [PostQuantum::Prefer; 2];

impl World {
    fn protected(&self) -> [bool; 2] {
        [0, 1].map(|i| self.nodes[i].dev.status().next().unwrap().post_quantum)
    }

    /// A node restarts: the same configuration, and nothing else of what it knew.
    fn restart(&mut self, i: usize, policy: PostQuantum) {
        let mut policies = [PostQuantum::Prefer; 2];
        policies[i] = policy;
        let mut fresh = World::with(policies);
        self.nodes[i].dev = fresh.nodes.remove(i).dev;
        self.nodes[i].dev.random = Dice(self.now);
        let to = PeerUpdate { endpoint: Some(self.nodes[1 - i].at), ..PeerUpdate::new(key(1 - i as u8).public()) };
        self.change(i, to);
    }
}

#[test]
fn no_packet_travels_before_the_tunnel_is_post_quantum() {
    for first in [0, 1] {
        let mut w = World::with(BOTH);
        if first == 1 {
            w.change(1, PeerUpdate { endpoint: Some(w.nodes[0].at), ..PeerUpdate::new(key(0).public()) });
        }
        for n in 0..5 {
            w.send(first, n);
        }
        let t = w.now;
        while w.nodes[1 - first].got.is_empty() {
            assert!(w.now < t + 400, "three round trips of 40 ms, and two waits");
            w.run(w.now + 1);
        }
        assert_eq!(w.protected(), [true; 2]);
        w.after(1);
        assert_eq!(w.numbers(1 - first), [0, 1, 2, 3, 4]);
        w.send(1 - first, 9);
        w.after(1);
        assert_eq!(w.numbers(first), [9]);
        assert_eq!((w.count(0, Kind::Initiation, 0) + w.count(1, Kind::Initiation, 0)), 2, "one handshake to agree in, one to use it");
    }
}

#[test]
fn an_ordinary_peer_waits_a_second_once_and_is_not_bothered_again() {
    for (policies, sender) in [([PostQuantum::Prefer, PostQuantum::Off], 0), ([PostQuantum::Off, PostQuantum::Prefer], 0)] {
        let mut w = World::with(policies);
        let t = w.now;
        w.send(sender, 1);
        while w.nodes[1].got.is_empty() {
            assert!(w.now <= t + 1_100);
            w.run(w.now + 1);
        }
        assert_eq!(w.protected(), [false; 2]);
        // a busy quarter of an hour: nothing waits any more
        for n in 2..9_000 {
            w.send(0, n);
            w.send(1, n);
            w.run(w.now + 100);
        }
        w.after(1);
        assert_eq!((w.numbers(0).len(), w.numbers(1).len()), (8_998, 8_999));
        // and then silence
        w.after(60);
        let quiet = w.now;
        w.after(3_600);
        assert_eq!(w.log.iter().filter(|(t, _, _)| *t > quiet).count(), 0);
    }
}

#[test]
fn a_peer_whose_stamps_are_just_its_clock_is_not_taken_for_one_of_us() {
    let mut q = quantum::Quantum::default();
    assert!(q.heard(0x12_3456).is_none() && q.speaks == Speaks::Unknown);
    q.in_use(None, 1_000);
    assert_eq!(q.hold_until, 2_000, "a second, not thirty");
    assert!(q.heard(0).is_none() && q.speaks == Speaks::No);
    assert!(q.heard(quantum::MARK).is_none() && q.speaks == Speaks::Yes);
}

#[test]
fn where_it_is_required_an_ordinary_peer_gets_and_gives_nothing() {
    for policies in [[PostQuantum::Require, PostQuantum::Off], [PostQuantum::Off, PostQuantum::Require]] {
        let mut w = World::with(policies);
        for n in 0..600 {
            w.send(0, n);
            w.send(1, n);
            w.after(1);
        }
        assert!(w.nodes[0].got.is_empty() && w.nodes[1].got.is_empty());
        assert!(w.nodes[0].dev.status().next().unwrap().last_handshake.is_some(), "they did shake hands");
    }
    let mut w = World::with([PostQuantum::Require, PostQuantum::Prefer]);
    w.send(0, 1);
    w.after(1);
    assert!(w.numbers(1) == [1] && w.protected() == [true; 2]);
}

#[test]
fn a_side_that_restarts_is_protected_again_at_once() {
    for who in [0, 1] {
        for speaks_first in [0, 1] {
            let mut w = World::with(BOTH);
            w.send(0, 1);
            w.after(1);
            w.restart(who, PostQuantum::Prefer);
            w.nodes[0].got.clear();
            w.nodes[1].got.clear();
            let t = w.now;
            let mut n = 0;
            while w.nodes[1 - speaks_first].got.is_empty() {
                assert!(w.now < t + 16_500, "{who} {speaks_first}");
                w.send(speaks_first, n);
                n += 1;
                w.run(w.now + 100);
            }
            if who == speaks_first {
                assert!(w.now < t + 500, "nobody has to notice anything first");
            }
            assert_eq!(w.protected(), [true; 2]);
        }
    }
}

#[test]
fn a_peer_that_goes_back_to_ordinary_wireguard_is_reached_again() {
    for speaks_first in [0, 1] {
        let mut w = World::with(BOTH);
        w.send(0, 1);
        w.after(1);
        w.restart(1, PostQuantum::Off);
        w.nodes[1].got.clear();
        w.nodes[0].got.clear();
        let t = w.now;
        let mut n = 0;
        while w.nodes[1 - speaks_first].got.is_empty() {
            assert!(w.now < t + 50_000, "{speaks_first}");
            w.send(speaks_first, n);
            n += 1;
            w.run(w.now + 100);
        }
        assert_eq!(w.protected(), [false; 2], "and it says so");
    }
}

#[test]
fn the_key_is_renewed_every_hour_and_no_packet_is_lost() {
    let mut w = World::with(BOTH);
    w.send(0, 0);
    w.after(1);
    let mut names = std::collections::BTreeSet::new();
    for n in 1..36_000 {
        w.send(0, n);
        w.send(1, n);
        w.run(w.now + 500);
        let of = |i: usize| w.nodes[i].dev.peers[0].as_ref().unwrap().quantum.current.as_ref().map(rusty_wires_pq::Key::name);
        names.insert(of(0).expect("always one"));
        assert_eq!(w.protected(), [true; 2]);
    }
    w.after(1);
    assert_eq!((w.numbers(0).len(), w.numbers(1).len()), (35_999, 36_000));
    assert!((4..=6).contains(&names.len()), "{} keys in five hours", names.len());
    // once at the start to agree, then every two minutes as ever
    assert!((150..=153).contains(&(w.count(0, Kind::Initiation, 0) + w.count(1, Kind::Initiation, 0))));
}

#[test]
fn what_was_lost_is_offered_again_and_a_late_answer_still_counts() {
    // nothing large gets through for a while: the sender cannot know that the other side can, and carries on
    let mut w = World::with(BOTH);
    let t = w.now;
    w.send(0, 1);
    while w.now < t + 5_000 {
        w.air.retain(|_, (_, _, d)| d.len() < 500);
        w.run(w.now + 1);
    }
    assert_eq!((w.numbers(1), w.protected()), (vec![1], [false; 2]));
    w.after(10);
    assert_eq!(w.protected(), [true; 2]);
    // where it is required, it waits
    let mut w = World::with([PostQuantum::Require; 2]);
    w.send(0, 1);
    let t = w.now;
    while w.now < t + 60_000 {
        w.air.retain(|_, (_, _, d)| d.len() < 500);
        w.run(w.now + 1);
    }
    assert!(w.numbers(1).is_empty());
    w.after(10);
    assert_eq!((w.numbers(1), w.protected()), (vec![1], [true; 2]));
}

#[test]
fn a_day_of_post_quantum_over_a_bad_network() {
    let mut w = World::with(BOTH);
    (w.lose_pct, w.delay) = (10, (5, 400));
    let mut dice = Dice(43);
    let (mut sent, mut open) = ([0u32; 2], 0u32);
    let day = w.now + 86_400_000;
    while w.now < day {
        let i = (dice.next() % 2) as usize;
        w.send(i, sent[i]);
        sent[i] += 1;
        let pause = match dice.next() % 1_000 {
            0 => 3_600_000,
            1..20 => 60_000,
            _ => dice.next() % 1_000,
        };
        w.run(w.now + pause);
        open += u32::from(w.protected() != [true; 2]);
    }
    w.after(60);
    for i in 0..2 {
        let mut got = w.numbers(1 - i);
        let n = got.len();
        got.sort_unstable();
        got.dedup();
        assert_eq!(got.len(), n, "nothing twice");
        let share = n as f64 / f64::from(sent[i]);
        assert!(sent[i] > 5_000 && (0.86..0.93).contains(&share), "{n} of {}", sent[i]);
    }
    assert!(open < (sent[0] + sent[1]) / 50, "{open} of {} moments without it", sent[0] + sent[1]);
    for n in &w.nodes {
        assert!(n.dev.by_index.len() <= 4, "nothing piles up: {}", n.dev.by_index.len());
    }
}

#[test]
fn a_configured_preshared_key_still_decides() {
    let mut w = World::with(BOTH);
    w.change(1, PeerUpdate { preshared_key: Some([8; 32]), ..PeerUpdate::new(key(0).public()) });
    w.send(0, 1);
    w.after(30);
    assert!(w.numbers(1).is_empty());
    w.change(1, PeerUpdate { preshared_key: Some([9; 32]), ..PeerUpdate::new(key(0).public()) });
    w.after(10);
    assert_eq!((w.numbers(1), w.protected()), (vec![1], [true; 2]));
}
