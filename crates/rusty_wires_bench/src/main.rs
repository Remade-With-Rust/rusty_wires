//! What a packet costs. Everything is repeatable to the bit, so the numbers are counts, not times:
//! run it under `valgrind --tool=callgrind` with `N` and `2N` rounds, and the difference is the cost
//! of `N` rounds with no start-up in it.
//!
//! ```text
//! rusty_wires_bench count  <traffic> <rounds>   run it (for callgrind), and say nothing of it
//! rusty_wires_bench census <traffic> <rounds>   allocations and random draws per round
//! rusty_wires_bench check  <traffic> <rounds>   a hash of every byte that came out
//! rusty_wires_bench clock  <traffic> <rounds>   nanoseconds per round, the best of many
//! rusty_wires_bench cut|join <rounds>           the interface's side, for callgrind too
//! rusty_wires_bench secrets                     whether a branch or an address depends on a key; under valgrind
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use rusty_wires_engine::proto::SecretKey;
use rusty_wires_engine::proto::datagram_len;
use rusty_wires_engine::{Device, HEADROOM, Now, PeerUpdate, PostQuantum, Random, Sink, Update};
use rusty_wires_tun::offload::{Cut, Joiner, NOTE, split};

mod secrets;

struct Counting;
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static ALLOCATED: AtomicU64 = AtomicU64::new(0);
static DRAWS: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call goes to the system's allocator unchanged.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        ALLOCATED.fetch_add(l.size() as u64, Relaxed);
        // SAFETY: the caller keeps `alloc`'s contract.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` came from `System` with this layout.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Repeatable. In a real tunnel each draw is a system call.
struct Dice(u64);

impl Random for Dice {
    fn fill(&mut self, out: &mut [u8]) {
        DRAWS.fetch_add(1, Relaxed);
        for b in out {
            self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            *b = (self.0 >> 56) as u8;
        }
    }
}

/// One side's output: the last datagram is kept for the other side, packets only counted.
#[derive(Default)]
struct Out {
    datagram: Vec<u8>,
    datagrams: u64,
    packets: u64,
    bytes: u64,
    hash: Option<u64>,
}

impl Out {
    fn see(&mut self, b: &[u8]) {
        self.bytes += b.len() as u64;
        if let Some(h) = &mut self.hash {
            for x in b {
                *h = (*h ^ u64::from(*x)).wrapping_mul(0x100_0000_01b3);
            }
        }
    }
}

impl Sink for Out {
    fn network(&mut self, _: SocketAddr, d: &[u8]) {
        self.datagrams += 1;
        self.datagram.clear();
        self.datagram.extend_from_slice(d);
        self.see(d);
    }
    fn tunnel(&mut self, p: &[u8]) {
        self.packets += 1;
        self.see(p);
    }
}

/// Two tunnels with a session between them.
struct Pair {
    devices: [Device<Dice>; 2],
    out: [Out; 2],
    packets: u64,
    buffer: Vec<u8>,
}

fn at(side: usize) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, side as u8 + 1], 51_820))
}

impl Pair {
    /// `others` more peers stand in each side's table, with blocks of many lengths.
    fn new(others: u32, hash: bool) -> Self {
        let key = |i: u32| SecretKey::from_bytes(core::array::from_fn(|n| (i.to_le_bytes()[n % 4]).wrapping_add(n as u8 + 1)));
        let devices = [0, 1].map(|side: u32| {
            let mut d = Device::new(Dice(u64::from(side) + 1), 1_420);
            d.set_post_quantum(PostQuantum::Off);
            let mut peers = vec![PeerUpdate {
                endpoint: Some(at(1 - side as usize)),
                allowed_ips: vec![format!("10.0.0.{}/32", 2 - side).parse().expect("a block")],
                ..PeerUpdate::new(key(1 - side).public())
            }];
            for i in 0..others {
                let len = 16 + i % 17;
                peers.push(PeerUpdate { allowed_ips: vec![format!("10.{}.{}.{}/{len}", i % 200, i / 200, i % 251).parse().expect("a block")], ..PeerUpdate::new(key(i + 2).public()) });
            }
            let now = Now { steady: Duration::from_secs(1), unix: Duration::from_secs(1_800_000_000) };
            d.apply(&Update { private_key: Some(Some(key(side))), peers, ..Default::default() }, now, &mut Out::default());
            d
        });
        let hash = hash.then_some(0xcbf2_9ce4_8422_2325);
        let mut p = Self { devices, out: [Out { hash, ..Out::default() }, Out { hash, ..Out::default() }], packets: 0, buffer: vec![0; 65_536] };
        // the handshake, the confirmation, and one packet each way
        p.send(0, &packet(0, 100, 0));
        for side in [1, 0, 1, 0] {
            p.deliver(side);
        }
        p.round(0, &packet(0, 100, 0));
        p.round(1, &packet(1, 100, 0));
        p
    }

    fn now(&self) -> Now {
        // ten thousand packets a second
        let steady = Duration::from_secs(1) + Duration::from_micros(self.packets * 100);
        Now { steady, unix: Duration::from_secs(1_800_000_000) + steady }
    }

    fn send(&mut self, side: usize, packet: &[u8]) {
        self.packets += 1;
        let now = self.now();
        // as if read from the interface
        self.buffer[HEADROOM..HEADROOM + packet.len()].copy_from_slice(packet);
        self.devices[side].from_tunnel_in_place(&mut self.buffer, packet.len(), now, &mut self.out[side]);
    }

    /// What the other side sent last arrives here.
    fn deliver(&mut self, side: usize) {
        let now = self.now();
        let mut d = std::mem::take(&mut self.out[1 - side].datagram);
        if !d.is_empty() {
            self.devices[side].from_network(&mut d, at(1 - side), now, &mut self.out[side]);
        }
        d.clear();
        // its room goes back to whoever filled it
        if self.out[1 - side].datagram.is_empty() {
            self.out[1 - side].datagram = d;
        }
    }

    fn round(&mut self, from: usize, packet: &[u8]) {
        self.send(from, packet);
        self.deliver(1 - from);
        // a host asks for the time left, and for what is due, once for a few dozen packets
        if self.packets % 32 == 0 {
            let now = self.now();
            for (d, out) in self.devices.iter_mut().zip(&mut self.out) {
                std::hint::black_box(d.next_tick());
                d.tick(now, out);
            }
        }
    }
}

impl Pair {
    /// New keys: the session is old, so a packet starts a handshake, which then runs to its end. That
    /// packet itself is lost (only the last datagram is kept).
    fn rekey(&mut self, packet: &[u8]) {
        self.packets += 1_300_000;
        self.send(0, packet);
        for side in [1, 0, 1] {
            self.deliver(side);
        }
    }
}

/// An IPv4 packet of `len` bytes from one side to the other.
fn packet(from: usize, len: usize, n: u32) -> Vec<u8> {
    let mut p: Vec<u8> = (0..len).map(|i| (i as u32 * 31 + n * 7) as u8).collect();
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[12..20].copy_from_slice(&[10, 0, 0, from as u8 + 1, 10, 0, 0, 2 - from as u8]);
    p
}

/// What goes through: a name, how many other peers there are, and one round's packets.
const TRAFFIC: [(&str, u32, &[(usize, usize)]); 6] = [
    // a handshake a round, both sides of it
    ("handshake", 0, &[(0, 100)]),
    // a download: two full packets, one acknowledgement
    ("download", 0, &[(0, 1_420), (0, 1_420), (1, 52)]),
    // a full packet one way
    ("full", 0, &[(0, 1_420)]),
    // calls and games
    ("small", 0, &[(0, 160), (1, 160)]),
    // the mix of an ordinary link
    ("mixed", 0, &[(0, 576), (1, 52), (0, 1_280), (1, 300), (0, 93)]),
    // one peer of many
    ("crowded", 500, &[(0, 160), (1, 160)]),
];

/// Some packets of `size` bytes sealed and opened as the tunnel does, a batch a round: `together`, or one
/// after another.
fn batch(together: bool, packets: usize, size: usize, rounds: u32) {
    use rusty_wires_engine::proto::{self, HEADER, INITIATION_LEN, Identity, Initiator, Opening, Psk, RESPONSE_LEN, Sealing, Session, Timestamp, receive_initiation};
    let secret = |b: u8| SecretKey::from_bytes([b; 32]);
    let (a, b) = (Identity::new(secret(1)), Identity::new(secret(2)));
    let (to_b, to_a) = (a.know(b.public()), b.know(a.public()));
    let (mut init, mut resp) = ([0; INITIATION_LEN], [0; RESPONSE_LEN]);
    let hs = Initiator::start(&a, &to_b, &Psk::NONE, secret(3), 1, Timestamp::from_unix(1, 0), &mut init).expect("an initiation");
    let keys = receive_initiation(&b, &init, |_| Some(&to_a)).and_then(|r| r.respond(&Psk::NONE, secret(4), 2, &mut resp)).expect("a response");
    let (mut x, mut y) = (Session::new(hs.finish(&resp).expect("keys")), Session::new(keys));
    let each = proto::datagram_len(size, 1_420);
    let mut bytes = vec![7u8; each * packets];
    let (mut sealing, mut opening, mut opened): (Vec<Sealing>, Vec<Opening>, Vec<proto::Opened>) = Default::default();
    let mut passed = 0u32;
    let start = Instant::now();
    for _ in 0..rounds {
        sealing.extend((0..packets).map(|_| x.prepare_seal(size, 1_420).expect("a counter")));
        let work = sealing.drain(..).zip(bytes.chunks_mut(each));
        if together {
            proto::seal_together(work, |r| assert_eq!(r, Ok(each)));
        } else {
            work.for_each(|(s, m)| assert_eq!(s.seal_in_place(m), Ok(each)));
        }
        opening.extend(bytes.chunks(each).map(|m| y.prepare_open(m).expect("one of ours")));
        let work = opening.drain(..).zip(bytes.chunks_mut(each));
        if together {
            proto::open_together(work, |r| opened.extend(r));
        } else {
            work.for_each(|(o, m)| opened.extend(o.open(m)));
        }
        passed += opened.drain(..).filter(|o| y.accept(o).is_ok()).count() as u32;
    }
    let spent = start.elapsed();
    assert_eq!(passed, rounds * packets as u32);
    assert!(bytes[HEADER..HEADER + size].iter().all(|b| *b == 7));
    println!("{size}: {:.1} ns per packet", spent.as_nanos() as f64 / f64::from(passed));
}

/// Sealing, opening and handshakes alone, for `oracle/wireguard-go/speed_test.go` to be set beside.
fn core() {
    use rusty_wires_engine::proto::{HEADER, INITIATION_LEN, Identity, Initiator, Psk, RESPONSE_LEN, Session, Timestamp, receive_initiation};
    use std::hint::black_box;
    const BATCH: usize = 64;
    let secret = |b: u8| SecretKey::from_bytes([b; 32]);
    let (a, b) = (Identity::new(secret(1)), Identity::new(secret(2)));
    let (to_b, to_a) = (a.know(b.public()), b.know(a.public()));
    let shake = || {
        let (mut init, mut resp) = ([0; INITIATION_LEN], [0; RESPONSE_LEN]);
        let hs = Initiator::start(&a, &to_b, &Psk::NONE, secret(3), 1, Timestamp::from_unix(1, 0), &mut init).expect("an initiation");
        let keys = receive_initiation(&b, &init, |_| Some(&to_a)).and_then(|r| r.respond(&Psk::NONE, secret(4), 2, &mut resp)).expect("a response");
        (Session::new(hs.finish(&resp).expect("keys")), Session::new(keys))
    };
    let best = |each: usize, mut f: Box<dyn FnMut() -> Duration + '_>| (0..60).map(|_| f()).min().unwrap_or_default().as_nanos() as f64 / each as f64;
    for size in [0, 52, 160, 576, 1_420] {
        let (mut x, mut y) = shake();
        let mut m = vec![vec![0u8; HEADER + size + 31]; BATCH];
        let mut len = 0;
        let seal = best(BATCH * 64, Box::new(|| {
            let t = Instant::now();
            for _ in 0..64 {
                for m in &mut m {
                    len = x.seal_in_place(black_box(m), size, 1_420).expect("sealed");
                }
            }
            t.elapsed()
        }));
        let mut room = vec![0u8; len];
        let open = best(BATCH * 64, Box::new(|| {
            let mut spent = Duration::ZERO;
            for _ in 0..64 {
                for m in &mut m {
                    x.seal_in_place(m, size, 1_420).expect("sealed");
                }
                let t = Instant::now();
                for m in &m {
                    room.copy_from_slice(&m[..len]);
                    black_box(y.open(&mut room).expect("opened"));
                }
                spent += t.elapsed();
            }
            spent
        }));
        println!("ours seal/{size} {seal:.1} ns  open/{size} {open:.1} ns");
    }
    let hs = best(50, Box::new(|| {
        let t = Instant::now();
        for _ in 0..50 {
            black_box(shake());
        }
        t.elapsed()
    }));
    println!("ours handshake {hs:.0} ns");
}

/// What the interface's side costs: `cut` takes one frame of 46 packets apart as the tunnel does before
/// sealing, `join` puts 4 flows' packets, taking turns, together again.
fn interface(what: &str, rounds: u32) {
    const DATA: usize = 1_368;
    const PACKETS: usize = 46;
    let frame = |flow: u8| {
        let mut f = vec![0u8; NOTE + 52 + DATA * PACKETS];
        (f[0], f[1]) = (1, 1);
        for (at, v) in [(2, 52u16), (4, DATA as u16), (6, 20), (8, 16)] {
            f[at..at + 2].copy_from_slice(&v.to_ne_bytes());
        }
        let p = &mut f[NOTE..];
        for (i, b) in p.iter_mut().enumerate().skip(52) {
            *b = (i * 31 + i / 256) as u8;
        }
        p[..24].copy_from_slice(&[0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0x1f, 0x90, 0xc0, flow]);
        (p[32], p[33], p[34]) = (8 << 4, 0x10, 2);
        p[40..52].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 8]);
        f
    };
    let mut cutter = Cutter::default();
    if what == "cut" {
        let f = frame(1);
        for _ in 0..rounds {
            cutter.cut(&f);
        }
        println!("{} packets", cutter.out.packets.len());
        return;
    }
    let flows: Vec<Vec<Vec<u8>>> = (0..4)
        .map(|i| {
            cutter.cut(&frame(i));
            cutter.out.packets.iter().map(|(at, len)| cutter.out.bytes[at + HEADROOM..at + HEADROOM + len].to_vec()).collect()
        })
        .collect();
    let mut joiner = Joiner::default();
    let mut frames = 0;
    for _ in 0..rounds {
        for i in 0..PACKETS / 4 {
            for f in &flows {
                joiner.push(&f[i]);
            }
        }
        joiner.finish();
        joiner.write(|f| frames += usize::from(std::hint::black_box(f).len() > 1_500));
    }
    println!("{} packets a round, {frames} joined frames", PACKETS / 4 * 4);
}

/// The way out, up to where a packet stands ready to be sealed.
#[derive(Default)]
struct Cutter {
    room: Vec<u8>,
    out: Cut,
}

impl Cutter {
    fn cut(&mut self, frame: &[u8]) {
        self.out.clear();
        // as if read from the interface
        self.room.clear();
        self.room.extend_from_slice(frame);
        split(&mut self.room, HEADROOM, |len| datagram_len(len, 1_420) - HEADROOM - len, &mut self.out).expect("a good frame");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [what @ ("cut" | "join"), rounds] = args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        return interface(what, rounds.parse().expect("how many rounds"));
    }
    if args == ["core"] {
        return core();
    }
    if args == ["secrets"] {
        return secrets::check();
    }
    let usage = || -> ! {
        eprintln!("usage: rusty_wires_bench count|census|check|clock <traffic>|many<size>|alone<size>|one<size> <rounds>");
        std::process::exit(2);
    };
    let [what, name, rounds] = args.as_slice() else { usage() };
    // sixteen as a group, sixteen one after another, and a group of one
    for (way, together, packets) in [("many", true, 16), ("alone", false, 16), ("one", true, 1)] {
        if let Some(Ok(size)) = name.strip_prefix(way).map(str::parse) {
            return batch(together, packets, size, rounds.parse().expect("how many rounds"));
        }
    }
    let Some((_, others, shape)) = TRAFFIC.iter().find(|t| t.0 == name) else { usage() };
    let Ok(rounds) = rounds.parse::<u32>() else { usage() };
    let packets: Vec<(usize, Vec<u8>)> = shape.iter().enumerate().map(|(i, (from, len))| (*from, packet(*from, *len, i as u32))).collect();
    let mut pair = Pair::new(*others, what == "check");
    let before = pair.out[0].packets + pair.out[1].packets;
    let run = |pair: &mut Pair| {
        for _ in 0..rounds {
            for (from, p) in &packets {
                if name == "handshake" { pair.rekey(p) } else { pair.round(*from, p) }
            }
        }
    };
    match what.as_str() {
        "count" => run(&mut pair),
        "census" => {
            let start = [ALLOCATIONS.load(Relaxed), ALLOCATED.load(Relaxed), DRAWS.load(Relaxed)];
            run(&mut pair);
            let per = |now: u64, then: u64| (now - then) as f64 / f64::from(rounds) / packets.len() as f64;
            println!(
                "{name}: per packet, {:.4} allocations, {:.1} bytes allocated, {:.4} random draws",
                per(ALLOCATIONS.load(Relaxed), start[0]),
                per(ALLOCATED.load(Relaxed), start[1]),
                per(DRAWS.load(Relaxed), start[2])
            );
        }
        "check" => run(&mut pair),
        "clock" => {
            // sessions end after three minutes of its own time: a new pair each go
            let mut best = Duration::MAX;
            for _ in 0..40 {
                pair = Pair::new(*others, false);
                let t = Instant::now();
                run(&mut pair);
                best = best.min(t.elapsed());
            }
            println!("{name}: {:.1} ns per packet", best.as_nanos() as f64 / f64::from(rounds) / packets.len() as f64);
        }
        _ => usage(),
    }
    let passed = pair.out[0].packets + pair.out[1].packets - before;
    let due = if name == "handshake" { 0 } else { u64::from(rounds) * packets.len() as u64 };
    if what != "clock" && passed != due {
        eprintln!("{passed} of {due} packets came through");
        std::process::exit(1);
    }
    if let (Some(a), Some(b)) = (pair.out[0].hash, pair.out[1].hash) {
        println!("{name}: {passed} packets, {} bytes, {a:016x} {b:016x}", pair.out[0].bytes + pair.out[1].bytes);
    }
}
