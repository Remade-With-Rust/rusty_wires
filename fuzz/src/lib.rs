//! Every place where rusty_wires reads what somebody else wrote, as a function of bytes. None may panic,
//! and each checks what must hold whatever came in. `cargo fuzz` drives them (`fuzz_targets/`), and so does
//! `storm`, which needs no nightly compiler.

use std::net::SocketAddr;
use std::time::Duration;

use rusty_wires_conf::control::{self, Request};
use rusty_wires_conf::file::File;
use rusty_wires_engine::proto::{self, HEADER, INITIATION_LEN, Identity, Initiator, Psk, RESPONSE_LEN, SecretKey, Session, Timestamp};
use rusty_wires_engine::{Device, Now, PeerUpdate, PostQuantum, Random, Sink, Update};
use rusty_wires_pq::{Between, MESSAGE, Offer};
use rusty_wires_tun::offload::{Cut, Joiner, split};

/// Repeatable, and good for nothing else.
pub struct Dice(pub u64);

impl Dice {
    /// The next number.
    pub fn roll(&mut self) -> usize {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        (self.0 >> 33) as usize
    }
}

impl Random for Dice {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.roll() as u8;
        }
    }
}

/// The configuration file, a request on the control socket, and the answer to one.
pub fn texts(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    match File::parse(text) {
        Ok(f) => {
            let once = f.write();
            assert_eq!(File::parse(&once).expect("its own text reads").write(), once);
        }
        Err(e) => says_no_key(text, &e.what),
    }
    if let Ok(Request::Set(u)) = control::read(text) {
        let once = control::write_set(&u);
        let Ok(Request::Set(again)) = control::read(&once) else { panic!("its own request reads") };
        assert_eq!(control::write_set(&again), once);
    }
    match control::read_get(text) {
        Ok(s) => {
            let once = control::write_status(&s);
            assert_eq!(control::write_status(&control::read_get(&once).expect("its own answer reads")), once);
        }
        Err(e) => says_no_key(text, &e),
    }
}

/// An error may be shown to anybody: nothing in it may be as long as a key and out of the text.
fn says_no_key(text: &str, error: &str) {
    const LONG: usize = 32;
    for word in error.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=".contains(c))) {
        assert!(word.len() < LONG || !text.contains(word), "an error repeats {word:?}");
    }
}

/// What the interface gives, and packets from peers on their way to it.
pub fn frames(data: &[u8]) {
    let mut out = Cut::default();
    if split(&mut data.to_vec(), 16, |_| 31, &mut out).is_ok() {
        let mut end = 0;
        for (at, len) in &out.packets {
            assert_eq!(*at, end, "they stand end to end");
            end += 16 + len + 31;
        }
        assert_eq!(out.bytes.len(), end);
    }
    // the same bytes as packets: two for the length of each, then the packet
    let (mut joiner, mut rest, mut packets) = (Joiner::new(data.len() % 2 == 0), data, Vec::new());
    while let Some((len, more)) = rest.split_first_chunk::<2>() {
        let (p, more) = more.split_at((usize::from(u16::from_be_bytes(*len)) % 2_000).min(more.len()));
        packets.push(p);
        rest = more;
    }
    for p in packets.iter().chain(&out.packets.iter().map(|(at, len)| &out.bytes[at + 16..at + 16 + len]).collect::<Vec<_>>()) {
        joiner.push(p);
    }
    let sent: usize = packets.len() + out.packets.len();
    joiner.finish();
    let mut came = 0;
    joiner.write(|f| {
        if f[1] == 0 {
            came += 1;
            return;
        }
        // whatever was joined comes apart again, each packet with its checksums right: they join once more
        let mut cut = Cut::default();
        split(&mut f.to_vec(), 0, |_| 0, &mut cut).expect("a frame of ours");
        came += cut.packets.len();
        let mut again = Joiner::new(true);
        for (at, len) in &cut.packets {
            again.push(&cut.bytes[*at..at + len]);
        }
        again.finish();
        let mut whole = 0;
        again.write(|g| {
            whole += 1;
            assert_eq!(g.len(), f.len());
        });
        assert_eq!(whole, 1);
    });
    assert_eq!(came, sent, "none is lost and none is made");
}

struct Out(Vec<Vec<u8>>, usize);

impl Sink for Out {
    fn network(&mut self, _: SocketAddr, d: &[u8]) {
        assert!(d.len() < 65_536);
        self.0.push(d.to_vec());
    }
    fn tunnel(&mut self, p: &[u8]) {
        // only what the one peer may say: an IPv4 packet from its address, as long as it claims
        assert!(p.len() >= 20 && p[0] >> 4 == 4 && p[12..16] == [10, 0, 0, 2]);
        assert_eq!(usize::from(u16::from_be_bytes([p[2], p[3]])), p.len());
        self.1 += 1;
    }
}

fn secret(b: u8) -> SecretKey {
    SecretKey::from_bytes([b; 32])
}

fn now(ms: u64) -> Now {
    let steady = Duration::from_millis(1_000 + ms);
    Now { steady, unix: Duration::from_secs(1_800_000_000) + steady }
}

fn there() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 2], 51_820))
}

/// A tunnel with one peer, and that peer's session with it, made by hand: it can say anything.
fn tunnel(policy: PostQuantum) -> (Device<Dice>, Session, Out) {
    let (me, it) = (Identity::new(secret(1)), Identity::new(secret(2)));
    let mut out = Out(Vec::new(), 0);
    let mut d = Device::new(Dice(7), 1_420);
    d.set_post_quantum(policy);
    let peer = PeerUpdate { endpoint: Some(there()), allowed_ips: vec!["10.0.0.2/32".parse().expect("a block")], ..PeerUpdate::new(it.public()) };
    d.apply(&Update { private_key: Some(Some(secret(1))), peers: vec![peer], ..Default::default() }, now(0), &mut out);
    let known = it.know(me.public());
    let mut m = [0; INITIATION_LEN];
    let hs = Initiator::start(&it, &known, &Psk::NONE, secret(3), 77, Timestamp::from_unix(1, 0), &mut m).expect("an initiation");
    proto::seal_macs(&mut m, &known, &Default::default()).expect("its MACs");
    d.from_network(&mut m, there(), now(0), &mut out);
    let reply: [u8; RESPONSE_LEN] = out.0.pop().expect("a response").try_into().expect("of its length");
    let s = Session::new(hs.finish(&reply).expect("keys"));
    out.0.clear();
    (d, s, out)
}

/// Datagrams from anybody: each two bytes of length, one of how, one of when, and the rest.
pub fn network(data: &[u8]) {
    let (mut d, mut session, mut out) = tunnel(PostQuantum::Prefer);
    let mut good = vec![0; 200];
    let n = session.seal(&[], 1_420, &mut good).expect("sealed");
    let (mut rest, mut t) = (data, 0);
    while let Some((head, more)) = rest.split_first_chunk::<4>() {
        let (m, more) = more.split_at((usize::from(u16::from_be_bytes([head[0], head[1]])) % 2_000).min(more.len()));
        rest = more;
        let mut m = m.to_vec();
        // a stranger may repeat and change what it saw
        if head[2] & 1 == 1 {
            let mut seen = good[..n].to_vec();
            seen.iter_mut().zip(&m).for_each(|(s, m)| *s ^= m);
            if seen == good[..n] {
                continue;
            }
            m = seen;
        }
        t += u64::from(head[3]);
        d.from_network(&mut m.clone(), there(), now(t), &mut out);
        if let Some(o) = d.prepare_from_network(&mut m, there(), now(t), &mut out) {
            assert!(o.open(&mut m).is_err(), "a forged packet opened");
        }
        d.tick(now(t), &mut out);
    }
    assert_eq!(out.1, 0, "nothing of a stranger's gets in");
    // and none of it was in the peer's way
    d.from_network(&mut good[..n].to_vec(), there(), now(t.min(10_000)), &mut out);
    assert!(t > 10_000 || d.status().all(|p| p.last_handshake.is_some()));
}

/// A peer whose keys are right and whose packets are anything.
pub fn peer(data: &[u8]) {
    let policies = [PostQuantum::Prefer, PostQuantum::Require, PostQuantum::Off];
    let Some((first, mut rest)) = data.split_first() else { return };
    let (mut d, mut session, mut out) = tunnel(policies[usize::from(*first) % 3]);
    let mut t = 0;
    while let Some((head, more)) = rest.split_first_chunk::<4>() {
        let (p, more) = more.split_at((usize::from(u16::from_be_bytes([head[0], head[1]])) % 2_000).min(more.len()));
        rest = more;
        let mut p = p.to_vec();
        // parts of a key agreement, which nobody would guess
        if head[2] & 1 == 1 && p.len() >= 6 {
            p[..6].copy_from_slice(&[0, b'r', b'w', b'q', 1 + (head[2] >> 1 & 1), 1]);
        }
        t += u64::from(head[3]) * 8;
        let mut room = vec![0; HEADER + p.len() + 48];
        let n = session.seal(&p, 0, &mut room).expect("sealed");
        d.from_network(&mut room[..n], there(), now(t), &mut out);
        d.from_tunnel(&[&[0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2][..], &p].concat(), now(t), &mut out);
        d.tick(now(t), &mut out);
        out.0.clear();
    }
    assert!(*first % 3 != 1 || out.1 == 0, "nothing without a post-quantum key where one is required");
}

/// The other side's half of a post-quantum key.
pub fn quantum(data: &[u8]) {
    let mut dice = Dice(9);
    let between = Between { offers: &[1; 32], answers: &[2; 32], before: None };
    let offer = Offer::new(&mut |b: &mut [u8]| dice.fill(b));
    let mut m = *offer.message();
    // changed here and there: one of random bytes would not get past its first check
    let changes = data.chunks_exact(3);
    for c in changes {
        m[usize::from(u16::from_be_bytes([c[0], c[1]])) % MESSAGE] ^= c[2];
    }
    let changed = m != *offer.message();
    if let Ok((mut reply, key)) = rusty_wires_pq::answer(&m, between, &mut |b: &mut [u8]| dice.fill(b)) {
        let back = offer.finish(&reply, between).expect("an answer of ours reads");
        assert_eq!(back == key, !changed, "a changed offer never gives both the same key");
        for c in data.chunks_exact(3) {
            reply[usize::from(u16::from_be_bytes([c[0], c[1]])) % MESSAGE] ^= c[2];
        }
        if let Ok(other) = offer.finish(&reply, between) {
            assert!(!changed || other != key);
        }
    }
}
