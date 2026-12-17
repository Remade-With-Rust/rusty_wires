//! Which peer an address belongs to: the longest block that holds it. WireGuard uses the one table
//! both ways, to choose where a packet goes and to check where one may come from.

use std::net::IpAddr;

use crate::config::Prefix;

/// The peer's place in the device.
pub(crate) type PeerId = usize;

/// A node's place in its tree; `NONE` for no node.
type Link = u32;
const NONE: Link = u32::MAX;

/// A block, and the two halves of it that hold longer ones.
#[derive(Debug, Clone, Copy)]
struct Node {
    /// The block's bits, from the top; zeros below them.
    bits: u128,
    len: u8,
    peer: Option<PeerId>,
    half: [Link; 2],
}

/// The blocks of one address family, each inside the shortest that holds it. A lookup goes down
/// only as far as blocks are nested, never once for every length in use.
#[derive(Debug)]
struct Tree {
    nodes: Vec<Node>,
    root: Link,
    /// Nodes whose block was taken away.
    empty: usize,
}

impl Default for Tree {
    fn default() -> Self {
        Self { nodes: Vec::new(), root: NONE, empty: 0 }
    }
}

/// How many bits from the top two addresses share.
fn shared(a: u128, b: u128) -> u32 {
    (a ^ b).leading_zeros()
}

/// Which half of a block of `len` bits `a` is in.
fn side(a: u128, len: u8) -> usize {
    usize::from(len < 128 && a << len >> 127 == 1)
}

impl Tree {
    fn find(&self, a: u128) -> Option<PeerId> {
        let mut best = None;
        let mut at = self.root;
        while let Some(n) = self.nodes.get(at as usize) {
            if shared(a, n.bits) < u32::from(n.len) {
                break;
            }
            best = n.peer.or(best);
            at = n.half[side(a, n.len)];
        }
        best
    }

    fn add(&mut self, bits: u128, len: u8, peer: Option<PeerId>, half: [Link; 2]) -> Link {
        self.nodes.push(Node { bits, len, peer, half });
        // a tree this full would be past any machine's memory
        (self.nodes.len() - 1) as Link
    }

    fn insert(&mut self, bits: u128, len: u8, peer: PeerId) {
        // where the link to the node being looked at is kept: a node and its half, or the root
        let mut from: Option<(usize, usize)> = None;
        let mut at = self.root;
        let new = loop {
            let Some(n) = self.nodes.get(at as usize).copied() else { break self.add(bits, len, Some(peer), [NONE; 2]) };
            let common = shared(bits, n.bits).min(u32::from(len)).min(u32::from(n.len)) as u8;
            if common == n.len {
                if len == n.len {
                    // the same block: it changes hands
                    if self.nodes[at as usize].peer.replace(peer).is_none() {
                        self.empty = self.empty.saturating_sub(1);
                    }
                    return;
                }
                let s = side(bits, n.len);
                from = Some((at as usize, s));
                at = n.half[s];
                continue;
            }
            let mut half = [NONE; 2];
            half[side(n.bits, common)] = at;
            if common == len {
                // the new block holds this one
                break self.add(bits, len, Some(peer), half);
            }
            // neither holds the other: a node for what they share holds both
            half[side(bits, common)] = self.add(bits, len, Some(peer), [NONE; 2]);
            self.empty += 1;
            let top = if common == 0 { 0 } else { bits >> (128 - u32::from(common)) << (128 - u32::from(common)) };
            break self.add(top, common, None, half);
        };
        match from {
            Some((parent, s)) => self.nodes[parent].half[s] = new,
            None => self.root = new,
        }
    }

    fn remove_peer(&mut self, peer: PeerId) {
        for n in &mut self.nodes {
            if n.peer == Some(peer) {
                n.peer = None;
                self.empty += 1;
            }
        }
        // a join is empty too, and there are fewer joins than blocks: past this, some is litter
        if self.empty > self.nodes.len() / 2 {
            let old = core::mem::take(self);
            for n in old.nodes {
                if let Some(p) = n.peer {
                    self.insert(n.bits, n.len, p);
                }
            }
        }
    }
}

/// Every block of a tunnel.
#[derive(Debug, Default)]
pub(crate) struct Routes {
    v4: Tree,
    v6: Tree,
}

/// An address as bits from the top, whichever family it is of.
pub(crate) fn from_top(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u128::from(u32::from(a)) << 96,
        IpAddr::V6(a) => u128::from(a),
    }
}

impl Routes {
    /// Give `prefix` to `peer`, whoever had it.
    pub fn insert(&mut self, prefix: Prefix, peer: PeerId) {
        let tree = if prefix.addr().is_ipv4() { &mut self.v4 } else { &mut self.v6 };
        tree.insert(from_top(prefix.addr()), prefix.bits(), peer);
    }

    /// Take every block away from `peer`.
    pub fn remove_peer(&mut self, peer: PeerId) {
        self.v4.remove_peer(peer);
        self.v6.remove_peer(peer);
    }

    /// Who has `addr`.
    pub fn find(&self, addr: IpAddr) -> Option<PeerId> {
        if addr.is_ipv4() { self.v4.find(from_top(addr)) } else { self.v6.find(from_top(addr)) }
    }

    /// The blocks of `peer`, in order.
    pub fn of(&self, peer: PeerId) -> Vec<Prefix> {
        let v4 = self.v4.nodes.iter().filter(|n| n.peer == Some(peer)).filter_map(|n| Prefix::new(IpAddr::V4(((n.bits >> 96) as u32).into()), n.len).ok());
        let v6 = self.v6.nodes.iter().filter(|n| n.peer == Some(peer)).filter_map(|n| Prefix::new(IpAddr::V6(n.bits.into()), n.len).ok());
        let mut all: Vec<Prefix> = v4.chain(v6).collect();
        all.sort();
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn the_longest_block_wins_and_a_block_has_one_owner() {
        let mut r = Routes::default();
        for (net, peer) in [("0.0.0.0/0", 1), ("10.0.0.0/8", 2), ("10.1.0.0/16", 3), ("10.1.2.3/32", 4), ("::/0", 5), ("fd00::/8", 6)] {
            r.insert(net.parse().unwrap(), peer);
        }
        let find = |r: &Routes, a: &str| r.find(a.parse().unwrap());
        for (addr, peer) in [("8.8.8.8", 1), ("10.9.9.9", 2), ("10.1.9.9", 3), ("10.1.2.3", 4), ("2001:db8::1", 5), ("fd12::1", 6)] {
            assert_eq!(find(&r, addr), Some(peer), "{addr}");
        }
        r.insert("10.1.0.0/16".parse().unwrap(), 2);
        assert_eq!(find(&r, "10.1.9.9"), Some(2), "moved");
        assert!(r.of(3).is_empty());
        assert_eq!(r.of(2).iter().map(|p| p.to_string()).collect::<Vec<_>>(), ["10.0.0.0/8", "10.1.0.0/16"]);
        r.remove_peer(1);
        assert_eq!(find(&r, "8.8.8.8"), None);
    }

    /// Against the obvious slow version: blocks crowded together so that they nest, come and go.
    #[test]
    fn it_agrees_with_trying_every_block() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for v6 in [false, true] {
            let address = |r: u64| {
                // a few bits at the top, the middle and the end differ
                let top = (r & 7) as u128;
                if v6 { IpAddr::V6((top << 125 | u128::from(r >> 3 & 15) << 62 | u128::from(r >> 7 & 7)).into()) } else { IpAddr::V4(((top as u32) << 29 | (r >> 3 & 15) as u32 * 0x1100 | (r >> 7 & 7) as u32).into()) }
            };
            let width = if v6 { 128 } else { 32 };
            let (mut routes, mut all) = (Routes::default(), BTreeMap::<Prefix, PeerId>::new());
            for _ in 0..20_000 {
                let peer = (random() % 20) as usize;
                if random() % 40 == 0 {
                    routes.remove_peer(peer);
                    all.retain(|_, p| *p != peer);
                } else {
                    let p = Prefix::new(address(random()), (random() % (width + 1)) as u8).unwrap();
                    routes.insert(p, peer);
                    all.insert(p, peer);
                }
                let a = address(random());
                let best = all.iter().filter(|(p, _)| shared(from_top(a), from_top(p.addr())) >= u32::from(p.bits())).max_by_key(|(p, _)| p.bits());
                assert_eq!(routes.find(a), best.map(|(_, p)| *p), "{a}");
            }
            for peer in 0..20 {
                assert_eq!(routes.of(peer), all.iter().filter(|(_, p)| **p == peer).map(|(a, _)| *a).collect::<Vec<_>>());
            }
        }
    }
}
