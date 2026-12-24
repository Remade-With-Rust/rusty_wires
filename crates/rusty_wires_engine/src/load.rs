//! When handshakes arrive faster than they should, a sender has to prove its address before any key
//! is computed for it, and then gets only so many.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// More handshake messages than this in one second is a load.
const BUSY: u32 = 128;
/// Handshakes a second for one address, once under load, and how many at once.
const PER_SECOND: u64 = 20;
const BURST: u64 = 5;
/// And for all together that come from where no peer was last reached, at least and at most: to prove an
/// address is easy for someone who has many. In between, enough for all the peers that have yet to say where
/// they are to be taken in [`RETURN`] seconds, as after a restart.
const STRANGERS: (usize, usize) = (256, 1_024);
const RETURN: usize = 5;
/// Addresses remembered at once. A flood of them cannot grow the table further.
const MOST: usize = 8_192;

const TOKEN: u64 = 1_000 / PER_SECOND;

#[derive(Debug, Default)]
pub(crate) struct Load {
    second: u64,
    count: u32,
    busy_until: u64,
    /// Per network, and whether a peer is there: the time its next token would be free, in milliseconds.
    seen: HashMap<(IpAddr, bool), u64>,
    /// Where peers were last reached, looked up once a second at most, and in which second.
    known: HashSet<IpAddr>,
    looked: Option<u64>,
    /// How many strangers may have another in that second.
    strangers: usize,
}

impl Load {
    /// Count a handshake message; whether there are too many.
    pub fn arrived(&mut self, now: u64) -> bool {
        if now / 1_000 != self.second {
            (self.second, self.count) = (now / 1_000, 0);
        }
        self.count = self.count.saturating_add(1);
        if self.count > BUSY {
            self.busy_until = now + 1_000;
        }
        now < self.busy_until
    }

    /// Whether `from`, its address proven, may have another handshake. `peers`: where each was last reached.
    pub fn allow<I: Iterator<Item = Option<IpAddr>>>(&mut self, from: IpAddr, now: u64, peers: impl FnOnce() -> I) -> bool {
        if self.looked.replace(now / 1_000) != Some(now / 1_000) {
            self.known.clear();
            let nowhere = peers().filter(|at| at.map(|at| self.known.insert(at)).is_none()).count();
            self.strangers = (nowhere / RETURN).clamp(STRANGERS.0, STRANGERS.1);
        }
        let known = self.known.contains(&from);
        if !known && self.strangers == 0 {
            return false;
        }
        // an IPv6 host has a whole /64 to send from, and one line may have a /48
        let network = match from {
            IpAddr::V6(_) => crate::config::mask(from, if known { 64 } else { 48 }),
            v4 => v4,
        };
        let network = (network, known);
        if self.seen.len() >= MOST {
            self.seen.retain(|_, free| *free > now);
            if !known && self.seen.len() >= MOST && !self.seen.contains_key(&network) {
                return false;
            }
        }
        let free = self.seen.entry(network).or_insert(0);
        let next = (*free).max(now) + TOKEN;
        if next > now + TOKEN * BURST {
            return false;
        }
        *free = next;
        self.strangers -= usize::from(!known);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Ask with these peers.
    fn ask(l: &mut Load, from: IpAddr, now: u64, peers: &[Option<IpAddr>]) -> bool {
        l.allow(from, now, || peers.iter().copied())
    }

    #[test]
    fn an_address_gets_a_burst_and_then_its_share() {
        for peers in [vec![], vec![Some(ip("192.0.2.1"))]] {
            let (mut l, one) = (Load::default(), ip("192.0.2.1"));
            assert_eq!((0..10).filter(|_| ask(&mut l, one, 1_000, &peers)).count(), 5);
            assert!(ask(&mut l, ip("192.0.2.2"), 1_000, &peers), "another address has its own");
            assert!(ask(&mut l, one, 1_050, &peers) && !ask(&mut l, one, 1_050, &peers));
            assert_eq!((0..2_000).filter(|ms| ask(&mut l, one, 2_000 + ms, &peers)).count(), 44);
        }
    }

    #[test]
    fn one_line_has_one_share_and_does_not_take_a_peers() {
        let (mut l, peers) = (Load::default(), [Some(ip("2001:db8:1:7::1"))]);
        // a line with a /48, and one address in each of its networks
        let taken = (0..5_000).filter(|i| ask(&mut l, ip(&format!("2001:db8:1:{i:x}::9")), 1_000, &peers)).count();
        assert_eq!(taken, 5);
        assert!(ask(&mut l, ip("2001:db8:1:7::1"), 1_000, &peers), "the peer in the same /48");
        assert!(ask(&mut l, ip("2001:db8:2::1"), 1_000, &peers), "a stranger elsewhere");
    }

    #[test]
    fn many_addresses_together_get_only_so_much_and_a_peer_does_not_wait_behind_them() {
        let of = |i: u32| IpAddr::from([198, 18, (i >> 8) as u8, i as u8]);
        for (nowhere, room) in [(0, 256), (2_000, 400), (9_000, 1_024)] {
            let (mut l, mut peers) = (Load::default(), vec![None; nowhere]);
            peers.push(Some(ip("192.0.2.1")));
            assert_eq!((0..5_000).filter(|i| ask(&mut l, of(*i), 1_000, &peers)).count(), room);
            assert!(ask(&mut l, ip("192.0.2.1"), 1_000, &peers));
            assert!(ask(&mut l, of(9_999), 2_000, &peers), "a second later there is room again");
        }
    }

    #[test]
    fn peers_are_looked_up_once_a_second() {
        let (mut l, mut looked) = (Load::default(), 0);
        for now in 0..3_000 {
            l.allow(ip("192.0.2.1"), now, || {
                looked += 1;
                std::iter::empty()
            });
        }
        assert_eq!(looked, 3);
    }

    #[test]
    fn it_is_busy_only_while_they_keep_coming() {
        let mut l = Load::default();
        assert_eq!((0..200).filter(|_| l.arrived(5_000)).count(), 72);
        assert!(l.arrived(5_900));
        assert!(!l.arrived(7_000));
    }
}
