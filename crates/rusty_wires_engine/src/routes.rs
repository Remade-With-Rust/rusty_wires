//! Which peer an address belongs to: the longest block that holds it. WireGuard uses the one table
//! both ways, to choose where a packet goes and to check where one may come from.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use crate::config::{Prefix, mask};

/// The peer's place in the device.
pub(crate) type PeerId = usize;

/// Blocks by length, longest first. A lookup tries each length in use, of which there are few.
#[derive(Debug, Default)]
pub(crate) struct Routes {
    v4: BTreeMap<core::cmp::Reverse<u8>, HashMap<IpAddr, PeerId>>,
    v6: BTreeMap<core::cmp::Reverse<u8>, HashMap<IpAddr, PeerId>>,
}

impl Routes {
    /// Give `prefix` to `peer`, whoever had it.
    pub fn insert(&mut self, prefix: Prefix, peer: PeerId) {
        let table = if prefix.addr().is_ipv4() { &mut self.v4 } else { &mut self.v6 };
        table.entry(core::cmp::Reverse(prefix.bits())).or_default().insert(prefix.addr(), peer);
    }

    /// Take every block away from `peer`.
    pub fn remove_peer(&mut self, peer: PeerId) {
        for table in [&mut self.v4, &mut self.v6] {
            table.retain(|_, nets| {
                nets.retain(|_, p| *p != peer);
                !nets.is_empty()
            });
        }
    }

    /// Who has `addr`.
    pub fn find(&self, addr: IpAddr) -> Option<PeerId> {
        let table = if addr.is_ipv4() { &self.v4 } else { &self.v6 };
        table.iter().find_map(|(len, nets)| nets.get(&mask(addr, len.0)).copied())
    }

    /// The blocks of `peer`, in order.
    pub fn of(&self, peer: PeerId) -> Vec<Prefix> {
        let mut all: Vec<Prefix> = [&self.v4, &self.v6]
            .into_iter()
            .flatten()
            .flat_map(|(len, nets)| nets.iter().filter(|(_, p)| **p == peer).filter_map(|(a, _)| Prefix::new(*a, len.0).ok()))
            .collect();
        all.sort();
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
