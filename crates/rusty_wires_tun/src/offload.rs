//! Many packets in one system call. The kernel hands a tunnel up to 64 KiB of one TCP or UDP flow as
//! a single packet with a note of how to cut it, and takes the same back. Cutting and joining are
//! plain arithmetic on headers, kept apart from the calls so they can be tested anywhere.
//!
//! The note is the kernel's `virtio_net_hdr`, ten bytes in the machine's own order.

/// The note's length; it comes before every packet read from the interface or written to it.
pub const NOTE: usize = 10;
/// The most packets joined into one, and the longest they may be together.
const MOST: usize = 64;
const LONGEST: usize = 65_535;

const NEEDS_CHECKSUM: u8 = 1;
const WHOLE: u8 = 0;
const TCP4: u8 = 1;
const TCP6: u8 = 4;
const UDP: u8 = 5;
/// Set beside the kind when the flow marks congestion.
const ECN: u8 = 0x80;

const TCP_FLAGS: usize = 13;
const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const CWR: u8 = 0x80;

/// A frame that is not what the kernel promises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadFrame;

fn be16(p: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([p[at], p[at + 1]]))
}

fn set16(p: &mut [u8], at: usize, v: usize) {
    p[at..at + 2].copy_from_slice(&(v as u16).to_be_bytes());
}

fn note16(p: &[u8], at: usize) -> usize {
    usize::from(u16::from_ne_bytes([p[at], p[at + 1]]))
}

/// The Internet checksum's sum, continued over `data`. It is the same in either byte order, so words
/// are taken as the machine has them, and [`fold`]ed they are stored the same way.
fn sum(mut s: u64, data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<4>();
    for w in words {
        s += u64::from(u32::from_ne_bytes(*w));
    }
    let mut last = [0; 4];
    last[..rest.len()].copy_from_slice(rest);
    s + u64::from(u32::from_ne_bytes(last))
}

fn fold(mut s: u64) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

fn put_sum(p: &mut [u8], at: usize, s: u16) {
    p[at..at + 2].copy_from_slice(&s.to_ne_bytes());
}

/// The sum of the addresses, the protocol and the length, which TCP and UDP cover too.
fn pseudo(p: &[u8], protocol: u8, len: usize) -> u64 {
    let addresses = if p[0] >> 4 == 4 { &p[12..20] } else { &p[8..40] };
    let len = (len as u32).to_be_bytes();
    sum(sum(sum(0, addresses), &len), &[0, 0, 0, protocol])
}

/// Make an IP header say how long its packet is.
fn set_length(p: &mut [u8], header: usize, total: usize) {
    if p[0] >> 4 == 4 {
        set16(p, 2, total);
        put_sum(p, 10, 0);
        let s = !fold(sum(0, &p[..header]));
        put_sum(p, 10, s);
    } else {
        set16(p, 4, total - 40);
    }
}

/// Give every packet of `frame` to `each`: as a buffer, and the packet's length in it. The frame is
/// `len` bytes at `headroom - NOTE` in `room`, so its packet starts at `headroom`; so does each one
/// given, and `tailroom` bytes are free after it. `spare` is as large a buffer as `room`.
pub fn split(room: &mut [u8], len: usize, headroom: usize, tailroom: usize, spare: &mut [u8], mut each: impl FnMut(&mut [u8], usize)) -> Result<(), BadFrame> {
    let len = len.checked_sub(NOTE).filter(|n| *n >= 20).ok_or(BadFrame)?;
    let start = headroom.checked_sub(NOTE).ok_or(BadFrame)?;
    if room.len() < headroom + len + tailroom {
        return Err(BadFrame);
    }
    let note: [u8; NOTE] = core::array::from_fn(|i| room[start + i]);
    let (checksum, kind) = (note[0] & NEEDS_CHECKSUM != 0, note[1] & !ECN);
    let (size, from, field) = (note16(&note, 4), note16(&note, 6), note16(&note, 8));
    let p = &mut room[headroom..headroom + len];
    if kind == WHOLE {
        if checksum {
            // the sender left the sum of the pseudo-header there and the rest to us
            if from + field + 2 > len {
                return Err(BadFrame);
            }
            let s = !fold(sum(0, &p[from..]));
            // UDP says "no checksum" with a zero, so a sum that is zero is sent as its other form
            put_sum(p, from + field, if s == 0 && field == 6 { 0xffff } else { s });
        }
        each(room, len);
        return Ok(());
    }

    let (protocol, transport) = match kind {
        TCP4 | TCP6 if from + 20 <= len => (6, usize::from(p[from + 12] >> 4) * 4),
        UDP if from + 8 <= len => (17, 8),
        _ => return Err(BadFrame),
    };
    let headers = from + transport;
    let least = if p[0] >> 4 == 4 { 20 } else { 40 };
    if size == 0 || headers >= len || from < least || transport < 8 || (protocol == 6 && transport < 20) || spare.len() < headroom + headers + size + tailroom {
        return Err(BadFrame);
    }
    let (head, data) = p.split_at(headers);
    let (id, sequence) = (be16(head, 4), u32::from_be_bytes([head[from + 4], head[from + 5], head[from + 6], head[from + 7]]));
    let pieces = data.len().div_ceil(size);
    for (i, piece) in data.chunks(size).enumerate() {
        let total = headers + piece.len();
        let out = &mut spare[headroom..headroom + total];
        out[..headers].copy_from_slice(head);
        out[headers..].copy_from_slice(piece);
        if head[0] >> 4 == 4 {
            set16(out, 4, id.wrapping_add(i));
        }
        set_length(out, from, total);
        let at = if protocol == 6 {
            out[from + 4..from + 8].copy_from_slice(&sequence.wrapping_add((i * size) as u32).to_be_bytes());
            if i + 1 < pieces {
                out[from + TCP_FLAGS] &= !(FIN | PSH);
            }
            if i > 0 {
                out[from + TCP_FLAGS] &= !CWR;
            }
            from + 16
        } else {
            set16(out, from + 4, total - from);
            from + 6
        };
        put_sum(out, at, 0);
        let s = !fold(sum(pseudo(out, protocol, total - from), &out[from..]));
        put_sum(out, at, if s == 0 && protocol == 17 { 0xffff } else { s });
        each(spare, total);
    }
    Ok(())
}

/// What joining needs to know of a TCP segment.
#[derive(Clone, Copy)]
struct Segment {
    /// Where TCP starts, and where its data does.
    tcp: usize,
    data: usize,
    len: usize,
}

/// A TCP segment that may stand in a row with others: an ordinary one, whole, its checksum right.
fn segment(p: &[u8]) -> Option<Segment> {
    let tcp = match p.first()? {
        // no options, not a fragment
        0x45 if p.len() >= 40 && p[9] == 6 && be16(p, 6) & 0x3fff == 0 && be16(p, 2) == p.len() => 20,
        v if v >> 4 == 6 && p.len() >= 60 && p[6] == 6 && be16(p, 4) + 40 == p.len() => 40,
        _ => return None,
    };
    let data = tcp + usize::from(p[tcp + 12] >> 4) * 4;
    if data < tcp + 20 || data >= p.len() || p[tcp + TCP_FLAGS] & !PSH != ACK {
        return None;
    }
    // once joined nobody looks at the separate sums again
    let right = fold(sum(pseudo(p, 6, p.len() - tcp), &p[tcp..])) == 0xffff && (tcp == 40 || fold(sum(0, &p[..20])) == 0xffff);
    right.then_some(Segment { tcp, data, len: p.len() })
}

/// Packets on their way to the host, those of one flow in a row joined into one.
#[derive(Debug)]
pub struct Joiner {
    /// The note, and the packet so far.
    frame: Vec<u8>,
    tcp: usize,
    data: usize,
    /// How much data each piece but the last has.
    size: usize,
    pieces: usize,
    /// Nothing more may follow.
    ended: bool,
}

impl Default for Joiner {
    fn default() -> Self {
        Self { frame: Vec::with_capacity(NOTE + LONGEST), tcp: 0, data: 0, size: 0, pieces: 0, ended: false }
    }
}

impl Joiner {
    /// Take a packet. Frames that are ready go to `write`, in the order their packets came.
    pub fn push(&mut self, p: &[u8], write: &mut impl FnMut(&[u8])) {
        let s = segment(p);
        if let Some(s) = s
            && self.follows(p, s)
        {
            self.frame.extend_from_slice(&p[s.data..]);
            self.pieces += 1;
            let last = p[s.tcp + TCP_FLAGS] & PSH;
            self.frame[NOTE + s.tcp + TCP_FLAGS] |= last;
            self.ended = last != 0 || s.len - s.data < self.size;
            return;
        }
        self.flush(write);
        self.frame.extend_from_slice(&[0; NOTE]);
        self.frame.extend_from_slice(p);
        let Some(s) = s else {
            // nothing can join it: do not keep it
            self.ended = true;
            return self.flush(write);
        };
        (self.tcp, self.data, self.size, self.pieces) = (s.tcp, s.data, s.len - s.data, 1);
        self.ended = p[s.tcp + TCP_FLAGS] & PSH != 0;
    }

    /// Whether `p` is the very next piece of what is held.
    fn follows(&self, p: &[u8], s: Segment) -> bool {
        let Some(h) = self.frame.get(NOTE..).filter(|_| !self.ended && self.pieces > 0) else { return false };
        let new = s.len - s.data;
        if (s.tcp, s.data) != (self.tcp, self.data) || new > self.size || self.pieces >= MOST || h.len() + new > LONGEST {
            return false;
        }
        let t = s.tcp;
        let held = h.len() - self.data;
        let next = |at: usize| u32::from_be_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]);
        let ip = if t == 20 {
            // all but the length, the number and the checksum; and the numbers count up
            h[..2] == p[..2] && h[6..10] == p[6..10] && h[12..20] == p[12..20] && (be16(h, 4) + self.pieces) & 0xffff == be16(p, 4)
        } else {
            h[..4] == p[..4] && h[6..40] == p[6..40]
        };
        ip && h[t..t + 4] == p[t..t + 4]
            && next(t + 4).wrapping_add(held as u32).to_be_bytes() == p[t + 4..t + 8]
            // what it acknowledges, and its window; then urgent and options
            && h[t + 8..t + 13] == p[t + 8..t + 13]
            && h[t + 14..t + 16] == p[t + 14..t + 16]
            && h[t + 18..self.data] == p[t + 18..s.data]
    }

    /// Write what is held.
    pub fn flush(&mut self, write: &mut impl FnMut(&[u8])) {
        if self.frame.is_empty() {
            return;
        }
        if self.pieces > 1 {
            let (note, p) = self.frame.split_at_mut(NOTE);
            let total = p.len();
            set_length(p, self.tcp, total);
            let s = fold(pseudo(p, 6, total - self.tcp));
            put_sum(p, self.tcp + 16, s);
            note[0] = NEEDS_CHECKSUM;
            note[1] = if self.tcp == 20 { TCP4 } else { TCP6 };
            for (at, v) in [(2, self.data), (4, self.size), (6, self.tcp), (8, 16)] {
                note[at..at + 2].copy_from_slice(&(v as u16).to_ne_bytes());
            }
        }
        write(&self.frame);
        self.frame.clear();
        self.pieces = 0;
        self.ended = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: usize = 16;
    const TAIL: usize = 31;

    /// A right TCP segment.
    fn tcp(v6: bool, seq: u32, id: u16, flags: u8, data: &[u8]) -> Vec<u8> {
        let t = if v6 { 40 } else { 20 };
        let mut p = vec![0; t + 32];
        p.extend_from_slice(data);
        if v6 {
            p[0] = 0x60;
            p[6] = 6;
            p[7] = 64;
            p[8..40].copy_from_slice(&core::array::from_fn::<u8, 32, _>(|i| i as u8));
        } else {
            p[0] = 0x45;
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[6] = 0x40;
            p[8] = 64;
            p[9] = 6;
            p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        }
        p[t..t + 4].copy_from_slice(&[0x1f, 0x90, 0xc0, 0x01]);
        p[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
        p[t + 12] = 8 << 4;
        p[t + 13] = flags;
        p[t + 14] = 2;
        p[t + 20..t + 32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 8]);
        let total = p.len();
        set_length(&mut p, t, total);
        let s = !fold(sum(pseudo(&p, 6, total - t), &p[t..]));
        put_sum(&mut p, t + 16, s);
        p
    }

    fn join(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let (mut j, mut out) = (Joiner::default(), vec![]);
        let mut write = |f: &[u8]| out.push(f.to_vec());
        for p in packets {
            j.push(p, &mut write);
        }
        j.flush(&mut write);
        out
    }

    fn cut(frame: &[u8]) -> Result<Vec<Vec<u8>>, BadFrame> {
        let mut room = vec![0; 70_000];
        room[HEAD - NOTE..HEAD - NOTE + frame.len()].copy_from_slice(frame);
        let mut out = vec![];
        split(&mut room, frame.len(), HEAD, TAIL, &mut vec![0; 70_000], |room, len| out.push(room[HEAD..HEAD + len].to_vec()))?;
        Ok(out)
    }

    /// A stream of `n` full segments and a short one.
    fn stream(v6: bool, n: usize) -> Vec<Vec<u8>> {
        let data: Vec<u8> = (0..n * 1_000 + 77).map(|i| (i * 13 + i / 256) as u8).collect();
        let pieces = data.chunks(1_000);
        let last = pieces.len() - 1;
        pieces.enumerate().map(|(i, d)| tcp(v6, 0xffff_f000u32.wrapping_add(i as u32 * 1_000), 65_530u16.wrapping_add(i as u16), if i == last { ACK | PSH } else { ACK }, d)).collect()
    }

    #[test]
    fn joined_and_cut_again_a_stream_is_what_it_was() {
        for v6 in [false, true] {
            let packets = stream(v6, 60);
            let frames = join(&packets);
            assert_eq!(frames.len(), 1, "one write for 61 packets");
            assert_eq!(cut(&frames[0]).unwrap(), packets);
            let long = stream(v6, 200);
            let frames = join(&long);
            assert!(frames.len() <= 4, "{}", frames.len());
            assert_eq!(frames.iter().flat_map(|f| cut(f).unwrap()).collect::<Vec<_>>(), long);
        }
    }

    #[test]
    fn what_does_not_belong_together_stays_apart_and_in_order() {
        let a = stream(false, 3);
        let change = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = a.clone();
            f(&mut p[1]);
            p
        };
        let cases: [(&str, Vec<Vec<u8>>); 7] = [
            ("a gap", vec![a[0].clone(), a[2].clone(), a[3].clone()]),
            ("a wrong checksum", change(&|p| p[60] ^= 1)),
            ("another flow", change(&|p| *p = tcp(true, 5, 0, ACK, b"other"))),
            ("a FIN", change(&|p| *p = tcp(false, 0xffff_f3e8, 65_531, ACK | FIN, &[1; 1_000]))),
            ("a fragment", change(&|p| p[6] = 0x20)),
            ("not IP", change(&|p| *p = vec![0; 60])),
            ("an empty ACK", change(&|p| *p = tcp(false, 0xffff_f3e8, 65_531, ACK, &[]))),
        ];
        for (what, packets) in cases {
            let frames = join(&packets);
            assert!(frames.len() >= 2, "{what}");
            // a packet alone has an empty note and comes out as it went in, right or wrong
            let out: Vec<Vec<u8>> = frames.iter().flat_map(|f| if f[1] == WHOLE { vec![f[NOTE..].to_vec()] } else { cut(f).unwrap() }).collect();
            assert_eq!(out, packets, "{what}");
        }
    }

    #[test]
    fn a_checksum_left_to_us_is_finished() {
        let right = tcp(false, 1, 1, ACK, b"some data, of an odd length");
        let mut frame = vec![NEEDS_CHECKSUM, WHOLE, 0, 0, 0, 0];
        frame.extend_from_slice(&20u16.to_ne_bytes());
        frame.extend_from_slice(&16u16.to_ne_bytes());
        frame.extend_from_slice(&right);
        let s = fold(pseudo(&right, 6, right.len() - 20));
        put_sum(&mut frame, NOTE + 36, s);
        assert_eq!(cut(&frame).unwrap(), [right]);
    }

    #[test]
    fn udp_is_cut_into_whole_datagrams() {
        let mut p = vec![0x45, 0, 0, 0, 0, 7, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 53, 0, 54, 0, 0, 0, 0];
        p.extend((0..2_500u32).map(|i| i as u8));
        let mut frame = vec![NEEDS_CHECKSUM, UDP];
        for v in [28u16, 1_200, 20, 6] {
            frame.extend_from_slice(&v.to_ne_bytes());
        }
        frame.extend_from_slice(&p);
        let out = cut(&frame).unwrap();
        assert_eq!(out.iter().map(Vec::len).collect::<Vec<_>>(), [1_228, 1_228, 128]);
        for (i, d) in out.iter().enumerate() {
            assert_eq!((be16(d, 2), be16(d, 4), be16(d, 24)), (d.len(), 7 + i, d.len() - 20));
            assert_eq!(fold(sum(0, &d[..20])), 0xffff);
            assert_eq!(fold(sum(pseudo(d, 17, d.len() - 20), &d[20..])), 0xffff);
            assert_eq!(d[28..], p[28 + i * 1_200..28 + i * 1_200 + d.len() - 28]);
        }
    }

    /// The kernel is trusted, but not to the point of a panic.
    #[test]
    fn no_frame_is_a_panic() {
        let mut x = 1u64;
        let base = join(&stream(false, 5)).remove(0);
        for _ in 0..50_000 {
            let mut f = base.clone();
            for _ in 0..3 {
                x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                let at = (x >> 40) as usize % (NOTE + 54);
                f[at] = (x >> 56) as u8;
            }
            f.truncate((x >> 33) as usize % (f.len() + 1));
            let _ = cut(&f);
            join(&[f]);
        }
    }
}
