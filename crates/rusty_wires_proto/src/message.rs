//! The four messages on the wire. Every field is little-endian and at a fixed place.

/// A handshake initiation's length.
pub const INITIATION_LEN: usize = 148;
/// A handshake response's length.
pub const RESPONSE_LEN: usize = 92;
/// A cookie reply's length.
pub const COOKIE_REPLY_LEN: usize = 64;
/// What a transport message adds to its packet: a 16-byte header and a 16-byte tag.
pub const TRANSPORT_OVERHEAD: usize = 32;

/// What a datagram claims to be, by its first four bytes and its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A handshake initiation.
    Initiation,
    /// A handshake response.
    Response,
    /// A cookie reply.
    CookieReply,
    /// An encrypted packet.
    Transport,
}

/// The kind of a datagram; `None` for anything that is not one of ours.
pub fn kind(datagram: &[u8]) -> Option<Kind> {
    let (head, _) = datagram.split_first_chunk::<4>()?;
    match (u32::from_le_bytes(*head), datagram.len()) {
        (1, INITIATION_LEN) => Some(Kind::Initiation),
        (2, RESPONSE_LEN) => Some(Kind::Response),
        (3, COOKIE_REPLY_LEN) => Some(Kind::CookieReply),
        (4, n) if n >= TRANSPORT_OVERHEAD => Some(Kind::Transport),
        _ => None,
    }
}

/// `N` bytes at `at`. Every caller's message has a fixed length that holds them.
pub(crate) fn take<const N: usize>(m: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&m[at..at + N]);
    out
}

pub(crate) fn put(m: &mut [u8], at: usize, bytes: &[u8]) {
    m[at..at + bytes.len()].copy_from_slice(bytes);
}

pub(crate) fn index(m: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(take(m, at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_is_told_by_its_type_and_length() {
        let of = |t: u32, n: usize| {
            let mut d = std::vec![0u8; n];
            d[..4].copy_from_slice(&t.to_le_bytes());
            kind(&d)
        };
        assert_eq!(of(1, 148), Some(Kind::Initiation));
        assert_eq!(of(2, 92), Some(Kind::Response));
        assert_eq!(of(3, 64), Some(Kind::CookieReply));
        assert_eq!(of(4, 32), Some(Kind::Transport), "a keepalive");
        for (t, n) in [(1, 147), (2, 93), (3, 63), (4, 31), (5, 148), (0x0100_0001, 148)] {
            assert_eq!(of(t, n), None, "{t:#x} {n}");
        }
        assert_eq!(kind(&[1, 0, 0]), None);
    }
}
