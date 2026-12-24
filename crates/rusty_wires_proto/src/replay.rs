//! Which counters were seen: a sliding bitmap (RFC 6479), so packets may arrive out of order and
//! none is taken twice.

const WORDS: usize = 128;
const BITS: u64 = 64;

/// A window over the last 8,128 counters (one word of the ring is always being cleared): four cores may each
/// hold a batch of small packets, and take them in any order.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    /// One past the highest counter taken; 0 for none yet.
    next: u64,
    seen: [u64; WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self { next: 0, seen: [0; WORDS] }
    }
}

impl ReplayWindow {
    /// How far behind the newest a counter may be.
    pub const SIZE: u64 = (WORDS as u64 - 1) * BITS;

    /// Whether `counter` is neither seen nor too old. Asked before decrypting, to spare the work.
    pub fn is_new(&self, counter: u64) -> bool {
        if counter >= self.next {
            return true;
        }
        // highest is next - 1
        if self.next - 1 - counter >= Self::SIZE {
            return false;
        }
        let (word, bit) = Self::place(counter);
        self.seen[word] & bit == 0
    }

    /// Take `counter`: `true` if it was new. Only ever called for a packet that authenticated, so
    /// a forged one cannot move the window.
    pub fn take(&mut self, counter: u64) -> bool {
        let new = counter != u64::MAX && self.is_new(counter);
        if new {
            self.mark(counter);
        }
        new
    }

    /// Take a counter that [`Self::is_new`] and is not the last there is.
    pub(crate) fn mark(&mut self, counter: u64) {
        if counter >= self.next {
            // clear the words the window moves onto
            let newest = if self.next == 0 { 0 } else { (self.next - 1) / BITS };
            let moved = (counter / BITS - newest).min(WORDS as u64);
            for i in 1..=moved {
                self.seen[((newest + i) % WORDS as u64) as usize] = 0;
            }
            self.next = counter + 1;
        }
        let (word, bit) = Self::place(counter);
        self.seen[word] |= bit;
    }

    fn place(counter: u64) -> (usize, u64) {
        ((counter / BITS % WORDS as u64) as usize, 1 << (counter % BITS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn each_counter_is_taken_once_in_any_order() {
        let mut w = ReplayWindow::default();
        for c in [0, 1, 5, 3, 2, 64, 63, 200] {
            assert!(w.take(c), "{c}");
            assert!(!w.take(c), "{c} again");
        }
        assert!(w.take(4));
        assert!(w.take(10_000), "far ahead");
        assert!(!w.take(200), "too old now");
        assert!(w.take(10_000 - ReplayWindow::SIZE + 1) && !w.take(10_000 - ReplayWindow::SIZE));
        assert!(!w.take(u64::MAX), "never a valid counter");
    }

    /// Against the obvious slow version, over a scrambled stream.
    #[test]
    fn it_agrees_with_a_set_of_every_counter_seen() {
        let (mut w, mut all, mut high) = (ReplayWindow::default(), BTreeSet::new(), None::<u64>);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..200_000u64 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let c = match x % 100 {
                0 => i + x / 100 % 5_000, // a jump
                _ => (i + x / 100 % 300).saturating_sub(x / 7 % 10_000),
            };
            let too_old = high.is_some_and(|h| h >= c && h - c >= ReplayWindow::SIZE);
            let expect = !too_old && !all.contains(&c);
            assert_eq!(w.is_new(c), expect, "{c} at {i}");
            assert_eq!(w.take(c), expect, "{c} at {i}");
            if expect {
                all.insert(c);
                high = Some(high.map_or(c, |h| h.max(c)));
            }
        }
    }
}
