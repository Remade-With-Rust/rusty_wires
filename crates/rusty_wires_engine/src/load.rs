//! When handshakes arrive faster than they should, a sender has to prove its address before any key
//! is computed for it, and then gets only so many.

use std::collections::HashMap;
use std::net::IpAddr;

/// More handshake messages than this in one second is a load.
const BUSY: u32 = 128;
/// Handshakes a second for one address, once under load, and how many at once.
const PER_SECOND: u64 = 20;
const BURST: u64 = 5;
/// Addresses remembered at once. A flood of them cannot grow the table further.
const MOST: usize = 8_192;

const TOKEN: u64 = 1_000 / PER_SECOND;

#[derive(Debug, Default)]
pub(crate) struct Load {
    second: u64,
    count: u32,
    busy_until: u64,
    /// Per address, the time its next token would be free, in milliseconds.
    seen: HashMap<IpAddr, u64>,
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

    /// Whether `from`, its address proven, may have another handshake.
    pub fn allow(&mut self, from: IpAddr, now: u64) -> bool {
        // an IPv6 host has a whole /64 to send from
        let from = match from {
            IpAddr::V6(_) => crate::config::mask(from, 64),
            v4 => v4,
        };
        if self.seen.len() >= MOST {
            self.seen.retain(|_, free| *free > now);
            if self.seen.len() >= MOST && !self.seen.contains_key(&from) {
                return false;
            }
        }
        let free = self.seen.entry(from).or_insert(0);
        let next = (*free).max(now) + TOKEN;
        if next > now + TOKEN * BURST {
            return false;
        }
        *free = next;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_gets_a_burst_and_then_its_share() {
        let (mut l, ip) = (Load::default(), "192.0.2.1".parse().unwrap());
        assert_eq!((0..10).filter(|_| l.allow(ip, 1_000)).count(), 5);
        assert!(l.allow("192.0.2.2".parse().unwrap(), 1_000), "another address has its own");
        assert!(l.allow(ip, 1_050) && !l.allow(ip, 1_050));
        assert_eq!((0..2_000).filter(|ms| l.allow(ip, 2_000 + ms)).count(), 44);
        assert!(l.allow("2001:db8::1".parse().unwrap(), 0));
        for i in 2..6 {
            assert!(l.allow(format!("2001:db8::{i}").parse().unwrap(), 0));
        }
        assert!(!l.allow("2001:db8::9".parse().unwrap(), 0), "one /64, one share");
    }

    #[test]
    fn it_is_busy_only_while_they_keep_coming() {
        let mut l = Load::default();
        assert_eq!((0..200).filter(|_| l.arrived(5_000)).count(), 72);
        assert!(l.arrived(5_900));
        assert!(!l.arrived(7_000));
    }
}
