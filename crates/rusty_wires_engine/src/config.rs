//! What a tunnel is told, and what it reports: the same things WireGuard's own tools set and show.

use core::fmt;
use core::net::{IpAddr, SocketAddr};
use core::str::FromStr;
use core::time::Duration;

use rusty_wires_proto::{PublicKey, SecretKey};

/// A block of addresses, its host bits zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

/// Not an address block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadPrefix;

impl Prefix {
    /// The block of `len` bits that holds `addr`.
    pub fn new(addr: IpAddr, len: u8) -> Result<Self, BadPrefix> {
        let width = if addr.is_ipv4() { 32 } else { 128 };
        if len > width {
            return Err(BadPrefix);
        }
        Ok(Self { addr: mask(addr, len), len })
    }
    /// Its first address.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }
    /// How many bits name it.
    pub fn bits(&self) -> u8 {
        self.len
    }
}

/// `addr` with all but its first `len` bits zero.
pub(crate) fn mask(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => IpAddr::V4((u32::from(a) & u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0)).into()),
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0)).into()),
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl FromStr for Prefix {
    type Err = BadPrefix;
    /// `10.0.0.0/8`, or an address alone for just that one.
    fn from_str(s: &str) -> Result<Self, BadPrefix> {
        let (addr, len) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
        let addr: IpAddr = addr.parse().map_err(|_| BadPrefix)?;
        let len = match len {
            Some(l) if l.bytes().all(|b| b.is_ascii_digit()) => l.parse().map_err(|_| BadPrefix)?,
            Some(_) => return Err(BadPrefix),
            None if addr.is_ipv4() => 32,
            None => 128,
        };
        Prefix::new(addr, len)
    }
}

/// A change to one peer. What is `None` stays as it is.
#[derive(Debug, Clone)]
pub struct PeerUpdate {
    /// Which peer.
    pub key: PublicKey,
    /// Take it away.
    pub remove: bool,
    /// Change it only if it is there already.
    pub update_only: bool,
    /// Its pre-shared key; all zero for none.
    pub preshared_key: Option<[u8; 32]>,
    /// Where to reach it.
    pub endpoint: Option<SocketAddr>,
    /// Send something at least this often, seconds; 0 for never.
    pub persistent_keepalive: Option<u16>,
    /// Forget its addresses before adding these.
    pub replace_allowed_ips: bool,
    /// Addresses it may send from, and that are sent to it.
    pub allowed_ips: Vec<Prefix>,
}

impl PeerUpdate {
    /// A change to `key` that changes nothing yet (beyond adding it).
    pub fn new(key: PublicKey) -> Self {
        Self { key, remove: false, update_only: false, preshared_key: None, endpoint: None, persistent_keepalive: None, replace_allowed_ips: false, allowed_ips: Vec::new() }
    }
}

/// A change to the tunnel. What is `None` stays as it is.
#[derive(Debug, Clone, Default)]
pub struct Update {
    /// This side's private key; `Some(None)` takes it away.
    pub private_key: Option<Option<SecretKey>>,
    /// The UDP port to listen on; 0 for any. For the host: the engine has no socket.
    pub listen_port: Option<u16>,
    /// The mark on outgoing datagrams; 0 for none. For the host.
    pub fwmark: Option<u32>,
    /// Remove every peer first.
    pub replace_peers: bool,
    /// Changes to peers, in order.
    pub peers: Vec<PeerUpdate>,
}

/// How one peer stands.
#[derive(Debug, Clone)]
pub struct PeerStatus {
    /// Its public key.
    pub key: PublicKey,
    /// Its pre-shared key; all zero for none.
    pub preshared_key: [u8; 32],
    /// Where it was last heard, or is configured to be.
    pub endpoint: Option<SocketAddr>,
    /// Its addresses, in order.
    pub allowed_ips: Vec<Prefix>,
    /// When the last handshake ended, as Unix time.
    pub last_handshake: Option<Duration>,
    /// Bytes received from it, the protocol's own included.
    pub received: u64,
    /// Bytes sent to it.
    pub sent: u64,
    /// Its keepalive interval, seconds; 0 for none.
    pub persistent_keepalive: u16,
    /// Whether what is sent to it now is protected by a post-quantum key.
    pub post_quantum: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_read_masked_and_written() {
        for (text, shown) in [
            ("10.1.2.3/8", "10.0.0.0/8"),
            ("192.168.1.5", "192.168.1.5/32"),
            ("0.0.0.0/0", "0.0.0.0/0"),
            ("fd00:1:2::9/48", "fd00:1:2::/48"),
            ("::/0", "::/0"),
            ("::1", "::1/128"),
        ] {
            assert_eq!(text.parse::<Prefix>().unwrap().to_string(), shown);
        }
        for bad in ["", "10.0.0.0/33", "10.0.0/8", "::/129", "10.0.0.0/+8", "10.0.0.0/", "host/24"] {
            assert_eq!(bad.parse::<Prefix>(), Err(BadPrefix), "{bad}");
        }
    }
}
