//! Two tunnels in one program, with no socket, no interface and no rights: `cargo run --example two_tunnels`.
//!
//! This is all a host of the engine has to do: give it packets and the time, and carry out what it asks for.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use rusty_wires_engine::proto::SecretKey;
use rusty_wires_engine::{Device, Now, PeerUpdate, Random, Sink, Update};

/// Random bytes from the system.
struct System;

impl Random for System {
    fn fill(&mut self, out: &mut [u8]) {
        getrandom::fill(out).expect("a random source");
    }
}

/// What the engine asks for. A real host would send the first on a UDP socket, and write the second to its
/// interface.
#[derive(Default)]
struct Asked {
    network: VecDeque<(SocketAddr, Vec<u8>)>,
    tunnel: Vec<Vec<u8>>,
}

impl Sink for Asked {
    fn network(&mut self, to: SocketAddr, datagram: &[u8]) {
        self.network.push_back((to, datagram.to_vec()));
    }
    fn tunnel(&mut self, packet: &[u8]) {
        self.tunnel.push(packet.to_vec());
    }
}

/// An IPv4 packet with nothing in it but `text`.
fn packet(from: [u8; 4], to: [u8; 4], text: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 20 + text.len() as u8, 0, 0, 0, 0, 64, 253, 0, 0];
    p.extend([from, to].concat());
    p.extend(text);
    p
}

fn main() {
    let at: [SocketAddr; 2] = ["192.0.2.1:51820", "192.0.2.2:51820"].map(|a| a.parse().expect("an address"));
    let secrets = [(); 2].map(|()| {
        let mut b = [0; 32];
        System.fill(&mut b);
        SecretKey::from_bytes(b)
    });
    // a steady clock, and the one on the wall. This program sets them itself, and never has to wait
    let clock = |ms| Now { steady: Duration::from_millis(ms), unix: Duration::from_secs(1_800_000_000) + Duration::from_millis(ms) };
    let mut now = clock(0);

    // each side has its own key, and knows the other's public key and the addresses behind it
    let mut asked = [Asked::default(), Asked::default()];
    let mut sides = [0, 1].map(|i| {
        let mut device = Device::new(System, 1_420);
        let other = PeerUpdate { endpoint: Some(at[1 - i]), allowed_ips: vec![format!("10.0.0.{}/32", 2 - i).parse().expect("a prefix")], ..PeerUpdate::new(secrets[1 - i].public()) };
        device.apply(&Update { private_key: Some(Some(secrets[i].clone())), peers: vec![other], ..Default::default() }, now, &mut asked[i]);
        device
    });

    // a packet for the other side. The first one makes the two shake hands, and waits until they have
    let sent = packet([10, 0, 0, 1], [10, 0, 0, 2], b"hello through the tunnel");
    sides[0].from_tunnel(&sent, now, &mut asked[0]);

    // the network: what one side sends, the other receives. With nothing under way, time goes on until one of
    // them has something to do: `next_tick` says when
    while asked[1].tunnel.is_empty() {
        let Some(from) = (0..2).find(|&i| !asked[i].network.is_empty()) else {
            let next = sides.iter().filter_map(Device::next_tick).min().expect("someone waits for something");
            now = clock(next.as_millis() as u64);
            sides.iter_mut().zip(&mut asked).for_each(|(s, a)| s.tick(now, a));
            continue;
        };
        let (_, mut datagram) = asked[from].network.pop_front().expect("there is one");
        println!("{from} -> {}: {} bytes, a message of kind {}", 1 - from, datagram.len(), datagram[0]);
        sides[1 - from].from_network(&mut datagram, at[from], now, &mut asked[1 - from]);
    }

    let came = &asked[1].tunnel;
    assert_eq!(came.as_slice(), std::slice::from_ref(&sent), "it came out as it went in");
    let peer = sides[0].status().next().expect("a peer");
    println!("arrived: {:?}, post-quantum: {}", String::from_utf8_lossy(&came[0][20..]), peer.post_quantum);
    assert!(peer.post_quantum);
}
