//! `storm <seconds> [what]`: random and half-right input for each check in turn, or for one of them. Every
//! round is made from its number alone, so a failure is had again with `storm again <what> <round>`.

use std::time::{Duration, Instant};

use rusty_wires_engine::Random;
use rusty_wires_fuzz::{Dice, frames, network, peer, quantum, texts};

type Check = (&'static str, fn(&[u8]), fn(&mut Dice) -> Vec<u8>);
const ALL: [Check; 5] = [("texts", texts, a_text), ("frames", frames, a_frame), ("network", network, datagrams), ("peer", peer, datagrams), ("quantum", quantum, bytes)];

fn bytes(d: &mut Dice) -> Vec<u8> {
    let mut b = vec![0; d.roll() % 60];
    d.fill(&mut b);
    b
}

/// Lines a file or a control socket may have, right and wrong.
fn a_text(d: &mut Dice) -> Vec<u8> {
    const LINES: [&str; 44] = [
        "[Interface]", "[Peer]", "[peer]", "PrivateKey = K", "PrivateKey K", "PrivateKey=K", "PublicKey = K", "PublicKey = K", "PresharedKey = K", "K", "ListenPort = N", "FwMark = 0xN", "FwMark = off", "MTU = N", "Address = 10.0.0.N/24, fd00::N/64",
        "AllowedIPs = 10.0.N.0/N, ::/0", "Endpoint = [fd00::1]:N", "Endpoint = host.example:N", "PersistentKeepalive = N", "PostUp = echo %i # N", "Table = auto", "SaveConfig = true", "set=1", "get=1", "private_key=H", "public_key=H",
        "public_key=H", "preshared_key=H", "listen_port=N", "fwmark=N", "replace_peers=true", "remove=true", "endpoint=192.0.2.N:N", "persistent_keepalive_interval=N", "allowed_ip=10.0.0.N/N", "allowed_ip=::/N", "last_handshake_time_sec=N",
        "last_handshake_time_nsec=N", "tx_bytes=N", "rx_bytes=N", "errno=0", "protocol_version=1", "post_quantum=true", "",
    ];
    const NUMBERS: [&str; 10] = ["0", "1", "24", "32", "128", "65535", "65536", "4294967296", "18446744073709551615", "-1"];
    let half = d.roll() % 2 * 22;
    let mut t = String::new();
    if half == 22 {
        t += "set=1\n";
    }
    for _ in 0..d.roll() % 14 {
        let at = if d.roll() % 10 == 0 { d.roll() % 44 } else { half + d.roll() % 22 };
        for c in LINES[at].chars() {
            match c {
                'K' if !LINES[at].contains("Key") && LINES[at] != "K" => t.push(c),
                'K' => {
                    let mut k = [0; 32];
                    d.fill(&mut k);
                    // the K of "Key" itself is not one to fill in
                    if t.ends_with("Private") || t.ends_with("Public") || t.ends_with("Preshared") || t.ends_with("Persistent") { t.push('K') } else { t += &rusty_wires_conf::key::to_base64(&k) }
                }
                'H' => {
                    let mut k = [0; 32];
                    d.fill(&mut k);
                    t += &rusty_wires_conf::key::to_hex(&k);
                }
                'N' => t += NUMBERS[d.roll() % NUMBERS.len()],
                c => t.push(c),
            }
        }
        t.push('\n');
    }
    if d.roll() % 2 == 0 {
        t += "errno=0\n\n";
    }
    let mut b = t.into_bytes();
    if d.roll() % 4 == 0 && !b.is_empty() {
        let at = d.roll() % b.len();
        b[at] = d.roll() as u8 & 127;
    }
    b
}

/// A frame as the kernel gives it, with a few bytes changed.
fn a_frame(d: &mut Dice) -> Vec<u8> {
    let (v6, udp) = (d.roll() % 2 == 0, d.roll() % 2 == 0);
    let (from, over) = (if v6 { 40 } else { 20 }, if udp { 8 } else { 32 });
    let mut f = vec![0; 10 + from + over + 1 + d.roll() % 6_000];
    d.fill(&mut f[10..]);
    f[0] = 1;
    f[1] = [0, if udp { 5 } else if v6 { 4 } else { 1 }][usize::from(d.roll() % 8 != 0)];
    for (at, v) in [(2, from + over), (4, 1 + d.roll() % 1_460), (6, from), (8, if udp { 6 } else { 16 })] {
        f[at..at + 2].copy_from_slice(&(v as u16).to_ne_bytes());
    }
    let p = &mut f[10..];
    p[0] = if v6 { 0x60 } else { 0x45 };
    let protocol = if udp { 17 } else { 6 };
    if v6 { p[6] = protocol } else { (p[6], p[7], p[9]) = (0x40, 0, protocol) }
    if !udp {
        (p[from + 12], p[from + 13]) = (0x80, 0x10 | (d.roll() as u8 & 8));
    }
    for _ in 0..d.roll() % 3 {
        let at = d.roll() % (10 + from + over);
        f[at] = d.roll() as u8;
    }
    let len = f.len();
    f.truncate(if d.roll() % 8 == 0 { d.roll() % (len + 1) } else { len });
    f
}

/// Messages that begin as one of the protocol's does, and packets that begin as IP does.
fn datagrams(d: &mut Dice) -> Vec<u8> {
    let mut all = vec![d.roll() as u8];
    for _ in 0..d.roll() % 12 {
        let len = [0, 32, 64, 92, 148, d.roll() % 300, d.roll() % 1_500][d.roll() % 7];
        let mut m = vec![0; len];
        d.fill(&mut m);
        match d.roll() % 3 {
            0 if len >= 4 => m[..4].copy_from_slice(&[1 + (d.roll() % 4) as u8, 0, 0, 0]),
            1 if len >= 20 => {
                m[0] = 0x45;
                m[2..4].copy_from_slice(&((d.roll() % (len + 2)) as u16).to_be_bytes());
                m[12..16].copy_from_slice(&[10, 0, 0, 2 + (d.roll() % 2) as u8]);
            }
            // where a part of a key goes, and how long it is
            _ if len >= 14 => {
                m[6..8].copy_from_slice(&((d.roll() % 1_700) as u16).to_be_bytes());
                m[8..12].copy_from_slice(&[0, 0, 0, (d.roll() % 2) as u8]);
                m[12..14].copy_from_slice(&((len - 14) as u16).to_be_bytes());
            }
            _ => {}
        }
        all.extend_from_slice(&(len as u16).to_be_bytes());
        all.push(d.roll() as u8);
        // a peer's have a time of their own
        all.push(d.roll() as u8 & 63);
        all.extend(m);
    }
    all
}

fn made(what: &Check, round: u64) -> Vec<u8> {
    (what.2)(&mut Dice(round.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5bd1))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let named = |n: &str| ALL.iter().find(|c| c.0 == n).unwrap_or_else(|| panic!("there is no {n}"));
    if let ["again", what, round] = args[..] {
        let c = named(what);
        return (c.1)(&made(c, round.parse().expect("a round")));
    }
    let seconds = args.first().map_or(10, |s| s.parse().expect("how many seconds"));
    let which: Vec<&Check> = args.get(1).map_or_else(|| ALL.iter().collect(), |n| vec![named(n)]);
    for c in &which {
        let (until, mut round) = (Instant::now() + Duration::from_secs(seconds) / which.len() as u32, 0);
        while Instant::now() < until {
            if std::panic::catch_unwind(|| (c.1)(&made(c, round))).is_err() {
                eprintln!("again with: storm again {} {round}", c.0);
                std::process::exit(1);
            }
            round += 1;
        }
        println!("{}: {round} rounds", c.0);
    }
}
