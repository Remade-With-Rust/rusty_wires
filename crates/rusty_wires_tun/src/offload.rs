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
/// In the first byte of an IPv4 packet's flags: it may not be cut on the way.
const DO_NOT_CUT: u8 = 0x40;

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
    // written out: a copy of so few bytes would be a call each time
    let last = match *rest {
        [a] => [a, 0, 0, 0],
        [a, b] => [a, b, 0, 0],
        [a, b, c] => [a, b, c, 0],
        _ => return s,
    };
    s + u64::from(u32::from_ne_bytes(last))
}

/// What [`sum`] makes of a number that stands in two bytes, the high one first.
fn word(v: u16) -> u64 {
    v.to_be().into()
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
    // no packet is longer than its length field can say
    sum(0, addresses) + word(len as u16) + word(protocol.into())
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

/// Packets standing in one buffer, each with room around it to be sealed in.
#[derive(Debug, Default)]
pub struct Cut {
    /// The packets and the room around them.
    pub bytes: Vec<u8>,
    /// Where each packet's room starts, and the packet's length.
    pub packets: Vec<(usize, usize)>,
}

impl Cut {
    /// No packets. The buffer is kept.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.packets.clear();
    }

    /// The next packet, from parts that follow each other, and `after` bytes of room.
    fn put(&mut self, headroom: usize, head: &[u8], data: &[u8], after: usize) -> &mut [u8] {
        let at = self.bytes.len();
        let len = head.len() + data.len();
        self.packets.push((at, len));
        self.bytes.reserve(headroom + len + after);
        self.bytes.resize(at + headroom, 0);
        self.bytes.extend_from_slice(head);
        self.bytes.extend_from_slice(data);
        self.bytes.resize(at + headroom + len + after, 0);
        &mut self.bytes[at + headroom..at + headroom + len]
    }
}

/// Put every packet of `frame`, as read from the interface, into `out`: each after `headroom` bytes and
/// before as many as `after` says for its length.
pub fn split(frame: &mut [u8], headroom: usize, after: impl Fn(usize) -> usize, out: &mut Cut) -> Result<(), BadFrame> {
    let (note, p) = frame.split_first_chunk_mut::<NOTE>().filter(|(_, p)| p.len() >= 20).ok_or(BadFrame)?;
    let len = p.len();
    let (checksum, kind) = (note[0] & NEEDS_CHECKSUM != 0, note[1] & !ECN);
    let (size, from, field) = (note16(note, 4), note16(note, 6), note16(note, 8));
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
        out.put(headroom, p, &[], after(len));
        return Ok(());
    }

    let (protocol, transport) = match kind {
        TCP4 | TCP6 if from + 20 <= len => (6, usize::from(p[from + 12] >> 4) * 4),
        UDP if from + 8 <= len => (17, 8),
        _ => return Err(BadFrame),
    };
    let headers = from + transport;
    let least = if p[0] >> 4 == 4 { 20 } else { 40 };
    if size == 0 || headers >= len || from < least || transport < 8 || (protocol == 6 && transport < 20) {
        return Err(BadFrame);
    }
    let (head, data) = p.split_at_mut(headers);
    let (id, sequence) = (be16(head, 4), u32::from_be_bytes([head[from + 4], head[from + 5], head[from + 6], head[from + 7]]));
    let is4 = head[0] >> 4 == 4;
    let at = from + if protocol == 6 { 16 } else { 6 };
    // the packets' headers differ in a few fields: with those zero, the rest is summed once for all of them
    if is4 {
        head[2..6].fill(0);
        head[10..12].fill(0);
    } else {
        head[4..6].fill(0);
    }
    let flags = head[from + TCP_FLAGS.min(transport - 1)];
    if protocol == 6 {
        head[from + 4..from + 8].fill(0);
        head[from + TCP_FLAGS] = 0;
    } else {
        head[from + 4..from + 6].fill(0);
    }
    head[at..at + 2].fill(0);
    let head = &*head;
    let ip = if is4 { sum(0, &head[..from]) } else { 0 };
    let rest = sum(pseudo(head, protocol, 0), &head[from..]);
    let pieces = data.len().div_ceil(size);
    for (i, piece) in data.chunks(size).enumerate() {
        let total = headers + piece.len();
        let out = out.put(headroom, head, piece, after(total));
        if is4 {
            let id = id.wrapping_add(i) as u16;
            set16(out, 2, total);
            set16(out, 4, id.into());
            put_sum(out, 10, !fold(ip + word(total as u16) + word(id)));
        } else {
            set16(out, 4, total - 40);
        }
        // the length is in the pseudo-header, and in UDP's own once more
        let length = word((total - from) as u16);
        let mut s = rest + length + sum(0, piece);
        if protocol == 6 {
            let sequence = sequence.wrapping_add((i * size) as u32).to_be_bytes();
            out[from + 4..from + 8].copy_from_slice(&sequence);
            let mut flags = flags;
            if i + 1 < pieces {
                flags &= !(FIN | PSH);
            }
            if i > 0 {
                flags &= !CWR;
            }
            out[from + TCP_FLAGS] = flags;
            s += u64::from(u32::from_ne_bytes(sequence)) + word(flags.into());
        } else {
            set16(out, from + 4, total - from);
            s += length;
        }
        let s = !fold(s);
        put_sum(out, at, if s == 0 && protocol == 17 { 0xffff } else { s });
    }
    Ok(())
}

/// What joining needs to know of a TCP segment or a UDP datagram.
#[derive(Clone, Copy)]
struct Segment {
    /// 6 for TCP, 17 for UDP.
    protocol: u8,
    /// Where TCP or UDP starts, and where its data does.
    from: usize,
    data: usize,
    len: usize,
}

/// A TCP segment or UDP datagram that may stand in a row with others: an ordinary one, whole, its checksum
/// right.
fn segment(p: &[u8]) -> Option<Segment> {
    let (from, protocol) = match p.first()? {
        // no options, not a fragment
        0x45 if p.len() >= 28 && be16(p, 6) & 0x3fff == 0 && be16(p, 2) == p.len() => (20, p[9]),
        v if v >> 4 == 6 && p.len() >= 48 && be16(p, 4) + 40 == p.len() => (40, p[6]),
        _ => return None,
    };
    let data = match protocol {
        6 if p.len() >= from + 20 => {
            let data = from + usize::from(p[from + 12] >> 4) * 4;
            if data < from + 20 || p[from + TCP_FLAGS] & !PSH != ACK {
                return None;
            }
            data
        }
        // one without a checksum would get one, and it may be wrong already
        17 if be16(p, from + 4) == p.len() - from && be16(p, from + 6) != 0 => from + 8,
        _ => return None,
    };
    if data >= p.len() {
        return None;
    }
    // once joined nobody looks at the separate sums again
    let right = fold(sum(pseudo(p, protocol, p.len() - from), &p[from..])) == 0xffff && (from == 40 || fold(sum(0, &p[..20])) == 0xffff);
    right.then_some(Segment { protocol, from, data, len: p.len() })
}

/// Packets on their way to the host: those of one flow that follow each other are joined into one, also
/// when other flows come between. A flow's packets stay in order; flows may pass each other.
#[derive(Debug, Default)]
pub struct Joiner {
    /// Frames nothing more can join, in the order to write them.
    done: Vec<Vec<u8>>,
    /// Frames that may still grow, the oldest first, each of another flow.
    open: Vec<Held>,
    /// Empty buffers to use again, and how many bytes they hold together.
    spare: Vec<Vec<u8>>,
    kept: usize,
    /// Whether whoever takes the frames knows joined UDP.
    udp: bool,
}

/// The most flows joined at once. Past it the oldest is let go.
const FLOWS: usize = 16;
/// How many bytes of empty buffers are kept: two batches' worth. Every one of them may have held 64 KiB
/// once, and a router has little memory.
const SPARE: usize = 256 << 10;

/// A frame that may grow.
#[derive(Debug)]
struct Held {
    /// The note, and the packet so far.
    frame: Vec<u8>,
    protocol: u8,
    from: usize,
    data: usize,
    /// How much data each piece but the last has.
    size: usize,
    pieces: usize,
}

/// Whose order a packet belongs to.
enum Flow {
    /// A TCP connection or two UDP ports: which protocol, and where its header starts.
    Of(u8, usize),
    /// Surely neither.
    Other,
    /// Cannot tell: it may be part of any.
    Any,
}

fn flow(p: &[u8]) -> Flow {
    match p.first().map(|v| v >> 4) {
        Some(4) if p.len() >= 20 && !matches!(p[9], 6 | 17) => Flow::Other,
        Some(4) if p.len() >= 28 && p[0] == 0x45 && be16(p, 6) & 0x3fff == 0 => Flow::Of(p[9], 20),
        Some(6) if p.len() >= 40 && p[6] == 58 => Flow::Other,
        Some(6) if p.len() >= 48 && matches!(p[6], 6 | 17) => Flow::Of(p[6], 40),
        _ => Flow::Any,
    }
}

impl Joiner {
    /// One that joins UDP too, as video and most of the web now comes: for an interface that takes it so
    /// (`Tun::joins_udp`). The default joins TCP alone.
    pub fn new(udp: bool) -> Self {
        Self { udp, ..Self::default() }
    }

    /// Take a packet.
    pub fn push(&mut self, p: &[u8]) {
        let flow = flow(p);
        // UDP that is not to be joined need not be summed either
        let s = if matches!(flow, Flow::Of(17, _)) && !self.udp { None } else { segment(p) };
        match flow {
            Flow::Of(protocol, from) => {
                if let Some(i) = self.open.iter().position(|h| h.is_flow(p, protocol, from)) {
                    if let Some(s) = s
                        && self.open[i].follows(p, s)
                    {
                        if self.open[i].add(p, s) {
                            let h = self.open.remove(i);
                            self.done.push(h.finish());
                        }
                        return;
                    }
                    // the flow goes on, but not from where this one ended
                    let h = self.open.remove(i);
                    self.done.push(h.finish());
                }
            }
            Flow::Other => {}
            Flow::Any => self.close(),
        }
        let mut frame = self.spare.pop().unwrap_or_default();
        self.kept -= frame.capacity();
        frame.extend_from_slice(&[0; NOTE]);
        frame.extend_from_slice(p);
        match s {
            Some(s) if s.protocol == 17 || p[s.from + TCP_FLAGS] & PSH == 0 => {
                if self.open.len() >= FLOWS {
                    let h = self.open.remove(0);
                    self.done.push(h.finish());
                }
                self.open.push(Held { frame, protocol: s.protocol, from: s.from, data: s.data, size: s.len - s.data, pieces: 1 });
            }
            _ => self.done.push(frame),
        }
    }

    fn close(&mut self) {
        self.done.extend(self.open.drain(..).map(Held::finish));
    }

    /// Nothing more comes for now: make every frame ready for [`Self::write`].
    pub fn finish(&mut self) {
        self.close();
    }

    /// Give every frame that is ready to `write`.
    pub fn write(&mut self, mut write: impl FnMut(&[u8])) {
        for mut f in self.done.drain(..) {
            write(&f);
            if self.kept + f.capacity() <= SPARE {
                f.clear();
                self.kept += f.capacity();
                self.spare.push(f);
            }
        }
    }
}

impl Held {
    fn is_flow(&self, p: &[u8], protocol: u8, t: usize) -> bool {
        let h = &self.frame[NOTE..];
        let addresses = if t == 20 { 12..20 } else { 8..40 };
        t == self.from && protocol == self.protocol && h[t..t + 4] == p[t..t + 4] && h[addresses.clone()] == p[addresses]
    }

    /// Whether `p`, of the same flow, is the very next piece of what is held.
    fn follows(&self, p: &[u8], s: Segment) -> bool {
        let h = &self.frame[NOTE..];
        let new = s.len - s.data;
        if s.data != self.data || new > self.size || h.len() + new > LONGEST {
            return false;
        }
        let t = s.from;
        let held = h.len() - self.data;
        let next = |at: usize| u32::from_be_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]);
        let ip = if t == 20 {
            // all but the length, the number and the checksum. The numbers count up, unless the packets may not
            // be cut on the way: then they mean nothing (RFC 6864), and Apple's and the BSDs' are all zero
            h[..2] == p[..2] && h[6..10] == p[6..10] && (p[6] & DO_NOT_CUT != 0 || (be16(h, 4) + self.pieces) & 0xffff == be16(p, 4))
        } else {
            h[..4] == p[..4] && h[6..8] == p[6..8]
        };
        if self.protocol == 17 {
            return ip;
        }
        ip && next(t + 4).wrapping_add(held as u32).to_be_bytes() == p[t + 4..t + 8]
            // what it acknowledges, and its window; then urgent and options
            && h[t + 8..t + 13] == p[t + 8..t + 13]
            && h[t + 14..t + 16] == p[t + 14..t + 16]
            && h[t + 18..self.data] == p[t + 18..s.data]
    }

    /// Put the next piece on; whether it has to be the last.
    fn add(&mut self, p: &[u8], s: Segment) -> bool {
        self.frame.extend_from_slice(&p[s.data..]);
        self.pieces += 1;
        let last = if s.protocol == 6 { p[s.from + TCP_FLAGS] & PSH } else { 0 };
        if last != 0 {
            self.frame[NOTE + s.from + TCP_FLAGS] |= last;
        }
        last != 0 || s.len - s.data < self.size || self.pieces >= MOST
    }

    /// The frame, with its note made out.
    fn finish(mut self) -> Vec<u8> {
        if self.pieces > 1 {
            let (note, p) = self.frame.split_at_mut(NOTE);
            let total = p.len();
            set_length(p, self.from, total);
            let (kind, field) = match (self.protocol, self.from) {
                (17, _) => (UDP, 6),
                (_, 20) => (TCP4, 16),
                _ => (TCP6, 16),
            };
            if kind == UDP {
                set16(p, self.from + 4, total - self.from);
            }
            let s = fold(pseudo(p, self.protocol, total - self.from));
            put_sum(p, self.from + field, s);
            note[0] = NEEDS_CHECKSUM;
            note[1] = kind;
            for (at, v) in [(2, self.data), (4, self.size), (6, self.from), (8, field)] {
                note[at..at + 2].copy_from_slice(&(v as u16).to_ne_bytes());
            }
        }
        self.frame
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
        join_with(Joiner::new(true), packets)
    }

    fn join_with(mut j: Joiner, packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut out = vec![];
        for p in packets {
            j.push(p);
        }
        j.finish();
        j.write(|f| out.push(f.to_vec()));
        out
    }

    fn cut(frame: &[u8]) -> Result<Vec<Vec<u8>>, BadFrame> {
        let mut out = Cut::default();
        split(&mut frame.to_vec(), HEAD, |_| TAIL, &mut out)?;
        let mut end = 0;
        for (at, len) in &out.packets {
            assert_eq!(*at, end, "they stand end to end");
            end += HEAD + len + TAIL;
        }
        assert_eq!(out.bytes.len(), end);
        Ok(out.packets.iter().map(|(at, len)| out.bytes[at + HEAD..at + HEAD + len].to_vec()).collect())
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
            let mut out: Vec<Vec<u8>> = frames.iter().flat_map(|f| if f[1] == WHOLE { vec![f[NOTE..].to_vec()] } else { cut(f).unwrap() }).collect();
            if what == "another flow" {
                // it may come out later than it went in; its neighbours stay in their order
                let other = out.iter().position(|p| p[0] == 0x60).expect("it comes out");
                let other = out.remove(other);
                out.insert(1, other);
            }
            assert!(out == packets, "{what}");
        }
    }

    /// A right UDP datagram.
    fn udp(v6: bool, port: u16, id: u16, data: &[u8]) -> Vec<u8> {
        let t = if v6 { 40 } else { 20 };
        let mut p = tcp(v6, 0, id, ACK, &[]);
        p.truncate(t);
        p[if v6 { 6 } else { 9 }] = 17;
        p.extend_from_slice(&[0x01, 0xbb]);
        p.extend_from_slice(&port.to_be_bytes());
        p.extend_from_slice(&((data.len() + 8) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(data);
        let total = p.len();
        set_length(&mut p, t, total);
        let s = !fold(sum(pseudo(&p, 17, total - t), &p[t..]));
        put_sum(&mut p, t + 6, if s == 0 { 0xffff } else { s });
        p
    }

    #[test]
    fn udp_is_joined_where_the_interface_takes_it_and_only_there() {
        for v6 in [false, true] {
            // a download over QUIC: 40 full datagrams and a short one
            let packets: Vec<_> = (0..41u16).map(|i| udp(v6, 4_433, 900 + i, &vec![i as u8; if i == 40 { 300 } else { 1_250 }])).collect();
            let frames = join(&packets);
            assert_eq!(frames.len(), 1, "one write for 41 datagrams");
            assert_eq!(cut(&frames[0]).unwrap(), packets);
            assert_eq!(join_with(Joiner::default(), &packets).len(), 41);
        }
    }

    #[test]
    fn udp_that_does_not_belong_together_stays_apart_and_in_order() {
        let d = |id: u16, len: usize| udp(false, 9, id, &vec![id as u8; len]);
        let mut plain = d(2, 500);
        put_sum(&mut plain, 26, 0);
        let mut wrong = d(2, 500);
        wrong[40] ^= 1;
        for (what, second) in [("a longer one", d(2, 501)), ("no checksum", plain), ("a wrong checksum", wrong), ("an empty one", d(2, 0))] {
            let packets = vec![d(1, 500), second, d(3, 500)];
            let frames = join(&packets);
            assert!(frames.len() >= 2, "{what}");
            let out: Vec<Vec<u8>> = frames.iter().flat_map(|f| if f[1] == WHOLE { vec![f[NOTE..].to_vec()] } else { cut(f).unwrap() }).collect();
            assert_eq!(out, packets, "{what}");
        }
        // a short one ends its row, and the same ports over TCP are another flow
        assert_eq!(join(&[d(1, 500), d(2, 20), d(3, 500), d(4, 500)]).len(), 2);
        let mut other = d(2, 500);
        (other[9], other[32]) = (6, 0x50);
        assert_eq!(join(&[d(1, 500), other, d(2, 500)]).len(), 2);
    }

    /// Apple's systems and the BSDs number no packet that may not be cut on the way.
    #[test]
    fn packets_that_are_not_numbered_are_joined_if_they_may_not_be_cut() {
        let packets: Vec<_> = (0..30u32).map(|i| tcp(false, i * 1_000, 0, ACK, &[i as u8; 1_000])).collect();
        let frames = join(&packets);
        assert_eq!(frames.len(), 1, "one write for 30 packets");
        let out = cut(&frames[0]).unwrap();
        assert!(out.len() == 30 && out.iter().zip(&packets).all(|(a, b)| a[20..] == b[20..] && a[12..20] == b[12..20]));
        // where they may be, a number tells the pieces of one from another's
        let loose: Vec<_> = packets.iter().cloned().map(|mut p| { p[6] = 0; put_sum(&mut p, 10, 0); let s = !fold(sum(0, &p[..20])); put_sum(&mut p, 10, s); p }).collect();
        assert_eq!(join(&loose).len(), 30);
    }

    /// Four connections whose packets take turns: the kernel's usual case, and once our slowest.
    #[test]
    fn flows_that_take_turns_are_each_joined_in_their_own_order() {
        let flows: Vec<Vec<Vec<u8>>> = (0..4u8)
            .map(|f| {
                stream(f % 2 == 1, 30)
                    .into_iter()
                    .map(|mut p| {
                        let t = if p[0] == 0x45 { 20 } else { 40 };
                        // another port, and the checksum made good
                        p[t + 1] = p[t + 1].wrapping_add(f);
                        let was = be16(&p, t + 16);
                        let sum = was as i64 - i64::from(f);
                        set16(&mut p, t + 16, if sum < 0 { (sum + 0xffff) as usize } else { sum as usize });
                        p
                    })
                    .collect()
            })
            .collect();
        let mut mixed = vec![];
        for i in 0..flows[0].len() {
            mixed.extend(flows.iter().map(|f| f[i].clone()));
            // an answer to nobody in particular: it must not break the rows
            mixed.push(vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 1, 0, 2, 0, 8, 0, 0]);
        }
        let frames = join(&mixed);
        let tcp: Vec<_> = frames.iter().filter(|f| f[1] != WHOLE).collect();
        assert_eq!((tcp.len(), frames.len()), (4, 4 + flows[0].len()));
        for (f, packets) in tcp.iter().zip(&flows) {
            assert_eq!(&cut(f).unwrap(), packets);
        }
    }

    #[test]
    fn more_flows_than_are_held_lose_nothing() {
        let packets: Vec<Vec<u8>> = (0..200u32).map(|i| tcp(false, i * 7, i as u16, ACK, &[i as u8; 40])).map(|mut p| { let port = p[39]; set16(&mut p, 22, usize::from(port) * 251 + 1); p }).collect();
        let mut out: Vec<Vec<u8>> = join(&packets).iter().map(|f| f[NOTE..].to_vec()).collect();
        let mut want = packets;
        out.sort();
        want.sort();
        assert!(out == want);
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

    /// [`split`] one packet at a time, every header summed whole: what it did before it summed the headers'
    /// common part once.
    fn plainly(frame: &[u8]) -> Vec<Vec<u8>> {
        let (note, p) = frame.split_at(NOTE);
        let (size, from, protocol) = (note16(note, 4), note16(note, 6), if note[1] & !ECN == UDP { 17 } else { 6 });
        let headers = from + if protocol == 6 { usize::from(p[from + 12] >> 4) * 4 } else { 8 };
        let (head, data) = p.split_at(headers);
        let pieces = data.len().div_ceil(size);
        data.chunks(size)
            .enumerate()
            .map(|(i, piece)| {
                let mut o = [head, piece].concat();
                let total = o.len();
                if o[0] >> 4 == 4 {
                    set16(&mut o, 4, be16(head, 4).wrapping_add(i));
                }
                set_length(&mut o, from, total);
                let at = if protocol == 6 {
                    let sequence = u32::from_be_bytes(head[from + 4..from + 8].try_into().unwrap()).wrapping_add((i * size) as u32);
                    o[from + 4..from + 8].copy_from_slice(&sequence.to_be_bytes());
                    o[from + TCP_FLAGS] &= !(if i + 1 < pieces { FIN | PSH } else { 0 } | if i > 0 { CWR } else { 0 });
                    from + 16
                } else {
                    set16(&mut o, from + 4, total - from);
                    from + 6
                };
                put_sum(&mut o, at, 0);
                let s = !fold(sum(pseudo(&o, protocol, total - from), &o[from..]));
                put_sum(&mut o, at, if s == 0 && protocol == 17 { 0xffff } else { s });
                o
            })
            .collect()
    }

    #[test]
    fn headers_summed_once_or_each_time_come_out_the_same() {
        let mut x = 7u64;
        let mut random = move || {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (x >> 40) as usize
        };
        for round in 0..4_000 {
            let (v6, is_udp) = (random() % 2 == 0, random() % 2 == 0);
            // options in the IPv4 header too, sometimes
            let from = if v6 { 40 } else { 20 + random() % 11 * 4 };
            let transport = if is_udp { 8 } else { 20 + random() % 11 * 4 };
            let mut f: Vec<u8> = (0..NOTE + from + transport + 1 + random() % 9_000).map(|_| random() as u8).collect();
            if round % 5 == 0 {
                // sums that come out as zero, or all ones
                f[NOTE..].fill(if round % 2 == 0 { 0 } else { 0xff });
            }
            f[0] = NEEDS_CHECKSUM;
            f[1] = (if is_udp { UDP } else if v6 { TCP6 } else { TCP4 }) | if random() % 2 == 0 { ECN } else { 0 };
            for (at, v) in [(2, from + transport), (4, 1 + random() % 1_500), (6, from), (8, if is_udp { 6 } else { 16 })] {
                f[at..at + 2].copy_from_slice(&(v as u16).to_ne_bytes());
            }
            f[NOTE] = if v6 { 0x60 } else { 0x40 | (from / 4) as u8 };
            if !is_udp {
                f[NOTE + from + 12] = ((transport / 4) << 4) as u8;
            }
            assert!(cut(&f).unwrap() == plainly(&f), "round {round}");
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
