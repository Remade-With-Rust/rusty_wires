//! The configuration file, as `wg(8)` and `wg-quick(8)` read it. Names are in any case, `#` starts a
//! comment, and a mistake is an error with its line, never a guess.

use std::fmt::{self, Write as _};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};

use rusty_wires_engine::proto::{PublicKey, SecretKey};
use rusty_wires_engine::{PeerUpdate, Prefix, Update};

use crate::key::{from_base64, to_base64};

/// What is wrong with a file, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mistake {
    /// The line, from 1.
    pub line: usize,
    /// What is wrong with it. A key's value is never in here.
    pub what: String,
}

impl fmt::Display for Mistake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.what)
    }
}

impl std::error::Error for Mistake {}

/// A peer's endpoint as written: a name is looked up only when it is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint(String);

impl Endpoint {
    /// `host:port` or `[address]:port`.
    pub fn parse(s: &str) -> Option<Self> {
        let (host, port) = match s.strip_prefix('[') {
            Some(rest) => rest.split_once("]:")?,
            None => s.rsplit_once(':').filter(|(h, _)| !h.contains(':'))?,
        };
        (!host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)).then(|| Self(s.to_owned()))
    }
    /// Its address now.
    pub fn resolve(&self) -> io::Result<SocketAddr> {
        self.0.to_socket_addrs()?.next().ok_or_else(|| io::Error::other(format!("{} has no address", self.0)))
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(a: SocketAddr) -> Self {
        Self(a.to_string())
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A `[Peer]`.
#[derive(Debug, Clone)]
pub struct PeerSection {
    /// `PublicKey`.
    pub public_key: PublicKey,
    /// `PresharedKey`.
    pub preshared_key: Option<[u8; 32]>,
    /// `Endpoint`.
    pub endpoint: Option<Endpoint>,
    /// `AllowedIPs`.
    pub allowed_ips: Vec<Prefix>,
    /// `PersistentKeepalive`, 0 for off.
    pub persistent_keepalive: Option<u16>,
}

/// What `wg-quick` adds to `[Interface]`: how to set the host up around the tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quick {
    /// `Address`, each as written.
    pub addresses: Vec<String>,
    /// `DNS`: servers, and search domains.
    pub dns: Vec<String>,
    /// `MTU`.
    pub mtu: Option<u16>,
    /// `Table`: a number, `auto` or `off`.
    pub table: Option<String>,
    /// `PreUp`, in order, `%i` as written.
    pub pre_up: Vec<String>,
    /// `PostUp`.
    pub post_up: Vec<String>,
    /// `PreDown`.
    pub pre_down: Vec<String>,
    /// `PostDown`.
    pub post_down: Vec<String>,
    /// `SaveConfig`.
    pub save_config: bool,
}

/// A whole file.
#[derive(Debug, Clone, Default)]
pub struct File {
    /// `PrivateKey`.
    pub private_key: Option<SecretKey>,
    /// `ListenPort`.
    pub listen_port: Option<u16>,
    /// `FwMark`.
    pub fwmark: Option<u32>,
    /// The host's side of it.
    pub quick: Quick,
    /// Every `[Peer]`, in order.
    pub peers: Vec<PeerSection>,
}

/// No name in a file is longer. A key in base64 is.
const LONGEST_NAME: usize = 24;

/// How one name of a section was taken.
enum Taken {
    Yes,
    /// The value does not read.
    Bad,
    /// The section has no such name.
    Unknown,
}

impl Taken {
    /// `read` is `None` when the value does not read.
    fn from(read: Option<()>) -> Self {
        if read.is_some() { Taken::Yes } else { Taken::Bad }
    }
}

impl File {
    /// Read a file.
    pub fn parse(text: &str) -> Result<Self, Mistake> {
        let mut f = File::default();
        let mut drafts: Vec<PeerDraft> = vec![];
        let mut section = None;
        for (n, raw) in text.lines().enumerate() {
            let line = n + 1;
            let wrong = |what: String| Mistake { line, what };
            let text = raw.split('#').next().unwrap_or("").trim();
            if text.is_empty() {
                continue;
            }
            if text.starts_with('[') {
                let name = text.to_ascii_lowercase();
                section = Some(match name.as_str() {
                    "[interface]" => "[Interface]",
                    "[peer]" => {
                        drafts.push(PeerDraft { line, ..Default::default() });
                        "[Peer]"
                    }
                    _ => return Err(wrong("there is no such section: only [Interface] and [Peer]".into())),
                });
                continue;
            }
            let Some((key, value)) = text.split_once('=') else {
                return Err(wrong("this is not a name, = and a value".into()));
            };
            let (key, value) = (key.trim(), value.trim());
            // `PrivateKey aGk...=`, its own = forgotten: the key's last character looks like it, and what is
            // before it like a name. Nothing but letters is ever repeated
            if !key.bytes().all(|b| b.is_ascii_alphabetic()) || key.len() > LONGEST_NAME {
                return Err(wrong("what is before the = is not a name".into()));
            }
            let Some(section) = section else {
                return Err(wrong(format!("{key} comes before any section")));
            };
            let taken = match drafts.last_mut() {
                Some(p) if section == "[Peer]" => p.set(key, value),
                _ => f.interface(key, value),
            };
            match taken {
                Taken::Yes => {}
                Taken::Bad => return Err(wrong(format!("the value of {key} does not read"))),
                Taken::Unknown => return Err(wrong(format!("{section} has no {key}"))),
            }
        }
        for p in drafts {
            let Some(public_key) = p.public_key else {
                return Err(Mistake { line: p.line, what: "this [Peer] has no PublicKey".into() });
            };
            let PeerDraft { preshared_key, endpoint, allowed_ips, persistent_keepalive, .. } = p;
            f.peers.push(PeerSection { public_key, preshared_key, endpoint, allowed_ips, persistent_keepalive });
        }
        Ok(f)
    }

    fn interface(&mut self, key: &str, value: &str) -> Taken {
        let q = &mut self.quick;
        let parts = || value.split(',').map(str::trim).filter(|s| !s.is_empty());
        Taken::from(match key.to_ascii_lowercase().as_str() {
            "privatekey" => from_base64(value).ok().map(|k| self.private_key = Some(SecretKey::from_bytes(k))),
            "listenport" => value.parse().ok().map(|p| self.listen_port = Some(p)),
            "fwmark" => mark(value).map(|m| self.fwmark = Some(m)),
            "address" => parts().all(|a| a.parse::<Prefix>().is_ok()).then(|| q.addresses.extend(parts().map(str::to_owned))),
            "dns" => Some(q.dns.extend(parts().map(str::to_owned))),
            "mtu" => value.parse().ok().map(|m| q.mtu = Some(m)),
            "table" => (matches!(value, "auto" | "off") || value.parse::<u32>().is_ok()).then(|| q.table = Some(value.to_owned())),
            "preup" => Some(q.pre_up.push(value.to_owned())),
            "postup" => Some(q.post_up.push(value.to_owned())),
            "predown" => Some(q.pre_down.push(value.to_owned())),
            "postdown" => Some(q.post_down.push(value.to_owned())),
            "saveconfig" => value.parse().ok().map(|s| q.save_config = s),
            _ => return Taken::Unknown,
        })
    }

    /// The change that makes a tunnel what this file says. With `replace`, that and nothing else
    /// (`wg setconf`); without, added to what is there (`wg addconf`). Looks endpoints up.
    pub fn update(&self, replace: bool) -> io::Result<Update> {
        let mut peers = vec![];
        for p in &self.peers {
            peers.push(PeerUpdate {
                preshared_key: p.preshared_key,
                endpoint: p.endpoint.as_ref().map(Endpoint::resolve).transpose()?,
                persistent_keepalive: p.persistent_keepalive,
                replace_allowed_ips: true,
                allowed_ips: p.allowed_ips.clone(),
                ..PeerUpdate::new(p.public_key)
            });
        }
        Ok(Update {
            private_key: if replace { Some(self.private_key.clone()) } else { self.private_key.clone().map(Some) },
            listen_port: if replace { Some(self.listen_port.unwrap_or(0)) } else { self.listen_port },
            fwmark: if replace { Some(self.fwmark.unwrap_or(0)) } else { self.fwmark },
            replace_peers: replace,
            peers,
        })
    }

    /// The file as `wg showconf` writes it: what `wg` itself reads, without `wg-quick`'s part.
    pub fn write(&self) -> String {
        // writing to a String cannot fail
        let mut o = String::from("[Interface]\n");
        if let Some(p) = self.listen_port.filter(|p| *p != 0) {
            let _ = writeln!(o, "ListenPort = {p}");
        }
        if let Some(m) = self.fwmark.filter(|m| *m != 0) {
            let _ = writeln!(o, "FwMark = 0x{m:x}");
        }
        if let Some(k) = &self.private_key {
            let _ = writeln!(o, "PrivateKey = {}", to_base64(k.as_bytes()));
        }
        for p in &self.peers {
            let _ = writeln!(o, "\n[Peer]\nPublicKey = {}", to_base64(&p.public_key.0));
            if let Some(k) = p.preshared_key.filter(|k| *k != [0; 32]) {
                let _ = writeln!(o, "PresharedKey = {}", to_base64(&k));
            }
            if !p.allowed_ips.is_empty() {
                let all: Vec<String> = p.allowed_ips.iter().map(Prefix::to_string).collect();
                let _ = writeln!(o, "AllowedIPs = {}", all.join(", "));
            }
            if let Some(e) = &p.endpoint {
                let _ = writeln!(o, "Endpoint = {e}");
            }
            if let Some(s) = p.persistent_keepalive.filter(|s| *s != 0) {
                let _ = writeln!(o, "PersistentKeepalive = {s}");
            }
        }
        o
    }
}

#[derive(Default)]
struct PeerDraft {
    line: usize,
    public_key: Option<PublicKey>,
    preshared_key: Option<[u8; 32]>,
    endpoint: Option<Endpoint>,
    allowed_ips: Vec<Prefix>,
    persistent_keepalive: Option<u16>,
}

impl PeerDraft {
    fn set(&mut self, key: &str, value: &str) -> Taken {
        Taken::from(match key.to_ascii_lowercase().as_str() {
            "publickey" => from_base64(value).ok().map(|k| self.public_key = Some(PublicKey(k))),
            "presharedkey" => from_base64(value).ok().map(|k| self.preshared_key = Some(k)),
            "endpoint" => Endpoint::parse(value).map(|e| self.endpoint = Some(e)),
            "allowedips" => {
                let all: Option<Vec<Prefix>> = value.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| s.parse().ok()).collect();
                all.map(|a| self.allowed_ips.extend(a))
            }
            "persistentkeepalive" => (if value == "off" { Some(0) } else { value.parse().ok() }).map(|s| self.persistent_keepalive = Some(s)),
            _ => return Taken::Unknown,
        })
    }
}

/// A mark: decimal, `0x` hex, or `off`.
fn mark(value: &str) -> Option<u32> {
    match value.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None if value == "off" => Some(0),
        None => value.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> String {
        to_base64(&[b; 32])
    }

    fn home() -> String {
        format!(
            "# my tunnel
[Interface]
Address = 10.200.100.8/24, fd00::8/64
DNS = 10.200.100.1, home.example
PrivateKey = {}   # keep this secret
listenport=51821
FwMark = 0xca6c
MTU = 1380
Table = off
PostUp = iptables -A FORWARD -i %i -j ACCEPT; echo up
PostDown = iptables -D FORWARD -i %i -j ACCEPT
SaveConfig = true

[Peer]
PublicKey = {}
PresharedKey = {}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25

[PEER]
PublicKey = {}
AllowedIPs = 10.192.122.3/32
AllowedIPs = 10.192.124.1/24
Endpoint = [2001:db8::c05f:543]:2468
PersistentKeepalive = off
",
            key(1),
            key(2),
            key(3),
            key(4)
        )
    }

    #[test]
    fn a_full_file_is_read() {
        let f = File::parse(&home()).unwrap();
        assert_eq!((f.listen_port, f.fwmark), (Some(51821), Some(0xca6c)));
        assert_eq!(f.private_key.as_ref().unwrap().as_bytes(), &[1; 32]);
        assert_eq!(f.quick.addresses, ["10.200.100.8/24", "fd00::8/64"]);
        assert_eq!(f.quick.dns, ["10.200.100.1", "home.example"]);
        assert_eq!((f.quick.mtu, f.quick.table.as_deref(), f.quick.save_config), (Some(1380), Some("off"), true));
        assert_eq!(f.quick.post_up, ["iptables -A FORWARD -i %i -j ACCEPT; echo up"]);
        assert_eq!(f.peers.len(), 2);
        assert_eq!(f.peers[0].endpoint.as_ref().unwrap().to_string(), "vpn.example.com:51820");
        assert_eq!((f.peers[0].persistent_keepalive, f.peers[1].persistent_keepalive), (Some(25), Some(0)));
        assert_eq!(f.peers[1].allowed_ips.iter().map(|p| p.to_string()).collect::<Vec<_>>(), ["10.192.122.3/32", "10.192.124.0/24"]);
    }

    #[test]
    fn a_mistake_is_named_with_its_line_and_never_shows_a_key() {
        for (text, line, what) in [
            ("[Interface]\nPrivateKey = sEcReT", 2, "PrivateKey does not read"),
            ("ListenPort = 1", 1, "before any section"),
            ("[Interface]\n\nPort = 1", 3, "[Interface] has no Port"),
            ("[Server]", 1, "no such section"),
            ("[Interface]\n[Peer]\nAllowedIPs = 10.0.0.0/8", 2, "no PublicKey"),
            ("[Interface]\nhello", 2, "not a name"),
            ("[Interface]\nMTU = big", 2, "MTU"),
            ("[Peer]\nAllowedIPs = 10.0.0.0/8, 10.0.0/8", 2, "AllowedIPs"),
            ("[Peer]\nEndpoint = fd00::1:51820", 2, "Endpoint"),
            ("[Peer]\nAddress = 10.0.0.1", 2, "[Peer] has no Address"),
        ] {
            let m = File::parse(text).unwrap_err();
            assert!(m.line == line && m.what.contains(what), "{text:?}: {m}");
            assert!(!m.what.contains("sEcReT"));
        }
        // a key ends in = itself, so a line that lacks its own still splits in two
        let secret = key(0xab);
        for line in [format!("PrivateKey {secret}"), format!("PrivateKey{secret}"), secret.clone(), format!("[{secret}"), format!("PrivateKey: {secret}")] {
            for before in ["", "[Interface]\n", "[Peer]\n"] {
                let m = File::parse(&format!("{before}{line}\n")).unwrap_err();
                assert!(!m.what.contains(&secret[..43]), "{line}: {m}");
            }
        }
    }

    #[test]
    fn what_is_written_is_read_back() {
        let text = File::parse(&home()).unwrap().write();
        assert!(text.contains(&format!("PrivateKey = {}\n", key(1))));
        assert!(!text.contains("PostUp"), "what wg itself would not read is left out");
        assert_eq!(File::parse(&text).unwrap().write(), text);
    }

    #[test]
    fn a_file_can_replace_a_tunnel_or_add_to_it() {
        let f = File::parse(&format!("[Peer]\nPublicKey = {}\nEndpoint = 192.0.2.1:9\n", key(4))).unwrap();
        let all = f.update(true).unwrap();
        assert!(all.replace_peers && matches!(all.private_key, Some(None)) && all.listen_port == Some(0));
        let add = f.update(false).unwrap();
        assert!(!add.replace_peers && add.private_key.is_none() && add.listen_port.is_none());
        assert_eq!(add.peers[0].endpoint, Some("192.0.2.1:9".parse().unwrap()));
    }
}
