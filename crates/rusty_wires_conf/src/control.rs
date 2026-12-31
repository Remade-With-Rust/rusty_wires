//! The control protocol (`wg(8)` speaks it to any implementation that listens on
//! `/var/run/wireguard/<interface>.sock`): a request is `get=1` or `set=1` and lines of `key=value`,
//! ended by an empty line; the answer ends in `errno=`.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use rusty_wires_engine::proto::{PublicKey, SecretKey};
use rusty_wires_engine::{PeerStatus, PeerUpdate, Prefix, Update};

use crate::key::{from_hex, to_hex};

/// What was asked.
#[derive(Debug)]
pub enum Request {
    /// Show everything.
    Get,
    /// Show everything, and what only rusty_wires knows: which peers are protected by a post-quantum key.
    /// Asked for apart, since other tools may not take a line they do not know.
    Status,
    /// Change something.
    Set(Update),
}

/// Why a request was refused, as the `errno` the tools expect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A value that does not read: `EINVAL`.
    Invalid,
    /// A key or an operation nobody knows: `EPROTO`.
    Protocol,
    /// The port is taken: `EADDRINUSE`.
    AddressInUse,
    /// Anything the system would not do: `EIO`.
    Io,
}

impl Refused {
    /// The number after `errno=`: Linux's, with a minus sign, as the tools read it.
    pub fn errno(self) -> i32 {
        match self {
            Refused::Invalid => -22,
            Refused::Protocol => -71,
            Refused::AddressInUse => -98,
            Refused::Io => -5,
        }
    }
}

/// The whole answer to a `set`, or the end of one to a `get`.
pub fn answer(result: Result<(), Refused>) -> String {
    format!("errno={}\n\n", result.err().map_or(0, Refused::errno))
}

/// Read a request: all its lines up to the empty one.
pub fn read(text: &str) -> Result<Request, Refused> {
    let mut lines = text.lines().take_while(|l| !l.is_empty());
    match lines.next() {
        Some("get=1") => Ok(Request::Get),
        Some("get=status") => Ok(Request::Status),
        Some("set=1") => read_set(lines).map(Request::Set),
        _ => Err(Refused::Protocol),
    }
}

fn read_set<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Update, Refused> {
    let mut u = Update::default();
    for line in lines {
        let (key, value) = line.split_once('=').ok_or(Refused::Protocol)?;
        if key == "public_key" {
            u.peers.push(PeerUpdate::new(PublicKey(from_hex(value).map_err(|_| Refused::Invalid)?)));
            continue;
        }
        match u.peers.last_mut() {
            None => interface_line(&mut u, key, value)?,
            Some(p) => peer_line(p, key, value)?,
        }
    }
    Ok(u)
}

fn number<T: std::str::FromStr>(value: &str) -> Result<T, Refused> {
    value.parse().map_err(|_| Refused::Invalid)
}

/// A flag is only ever given to turn it on.
fn flag(value: &str) -> Result<bool, Refused> {
    if value == "true" { Ok(true) } else { Err(Refused::Invalid) }
}

fn interface_line(u: &mut Update, key: &str, value: &str) -> Result<(), Refused> {
    match key {
        "private_key" => {
            let k = from_hex(value).map_err(|_| Refused::Invalid)?;
            u.private_key = Some((k != [0; 32]).then(|| SecretKey::from_bytes(k)));
        }
        "listen_port" => u.listen_port = Some(number(value)?),
        "fwmark" => u.fwmark = Some(if value.is_empty() { 0 } else { number(value)? }),
        "replace_peers" => u.replace_peers = flag(value)?,
        _ => return Err(Refused::Protocol),
    }
    Ok(())
}

fn peer_line(p: &mut PeerUpdate, key: &str, value: &str) -> Result<(), Refused> {
    match key {
        "remove" => p.remove = flag(value)?,
        "update_only" => p.update_only = flag(value)?,
        "preshared_key" => p.preshared_key = Some(from_hex(value).map_err(|_| Refused::Invalid)?),
        "endpoint" => p.endpoint = Some(number::<SocketAddr>(value)?),
        "persistent_keepalive_interval" => p.persistent_keepalive = Some(number(value)?),
        "replace_allowed_ips" => p.replace_allowed_ips = flag(value)?,
        "allowed_ip" => p.allowed_ips.push(value.parse::<Prefix>().map_err(|_| Refused::Invalid)?),
        "protocol_version" if value == "1" => {}
        "protocol_version" => return Err(Refused::Invalid),
        _ => return Err(Refused::Protocol),
    }
    Ok(())
}

/// Everything a `get` shows.
#[derive(Debug, Default)]
pub struct Shown {
    /// The private key, when there is one.
    pub private_key: Option<SecretKey>,
    /// The UDP port, 0 when there is none yet.
    pub listen_port: u16,
    /// The mark on outgoing datagrams, 0 for none.
    pub fwmark: u32,
    /// Every peer.
    pub peers: Vec<PeerStatus>,
}

/// The answer to a `get`, its `errno` included.
pub fn write_get(s: &Shown) -> String {
    write(s, false)
}

/// The answer to a [`Request::Status`].
pub fn write_status(s: &Shown) -> String {
    write(s, true)
}

fn write(s: &Shown, status: bool) -> String {
    let mut o = String::new();
    // writing to a String cannot fail
    if let Some(k) = &s.private_key {
        let _ = writeln!(o, "private_key={}", to_hex(k.as_bytes()));
    }
    if s.listen_port != 0 {
        let _ = writeln!(o, "listen_port={}", s.listen_port);
    }
    if s.fwmark != 0 {
        let _ = writeln!(o, "fwmark={}", s.fwmark);
    }
    for p in &s.peers {
        let _ = writeln!(o, "public_key={}", to_hex(&p.key.0));
        let _ = writeln!(o, "preshared_key={}", to_hex(&p.preshared_key));
        let _ = writeln!(o, "protocol_version=1");
        if let Some(e) = p.endpoint {
            let _ = writeln!(o, "endpoint={e}");
        }
        let at = p.last_handshake.unwrap_or_default();
        let _ = writeln!(o, "last_handshake_time_sec={}", at.as_secs());
        let _ = writeln!(o, "last_handshake_time_nsec={}", at.subsec_nanos());
        let _ = writeln!(o, "tx_bytes={}", p.sent);
        let _ = writeln!(o, "rx_bytes={}", p.received);
        let _ = writeln!(o, "persistent_keepalive_interval={}", p.persistent_keepalive);
        if status {
            let _ = writeln!(o, "post_quantum={}", p.post_quantum);
        }
        for a in &p.allowed_ips {
            let _ = writeln!(o, "allowed_ip={a}");
        }
    }
    o + &answer(Ok(()))
}

/// Read the answer to a `get`, from this or any other implementation.
pub fn read_get(text: &str) -> Result<Shown, String> {
    let mut s = Shown::default();
    let mut errno = None;
    for line in text.lines().take_while(|l| !l.is_empty()) {
        let (key, value) = line.split_once('=').ok_or("a line is not a name, = and a value")?;
        // the value may be a key: it is not repeated
        let bad = || format!("a bad {key}");
        fn int<T: std::str::FromStr>(value: &str, bad: impl Fn() -> String) -> Result<T, String> {
            value.parse().map_err(|_| bad())
        }
        match (key, s.peers.last_mut()) {
            ("errno", _) => errno = Some(int::<i64>(value, bad)?),
            ("public_key", _) => s.peers.push(PeerStatus {
                key: PublicKey(from_hex(value).map_err(|_| bad())?),
                preshared_key: [0; 32],
                endpoint: None,
                allowed_ips: vec![],
                last_handshake: None,
                received: 0,
                sent: 0,
                persistent_keepalive: 0,
                post_quantum: false,
            }),
            ("private_key", None) => s.private_key = Some(SecretKey::from_bytes(from_hex(value).map_err(|_| bad())?)),
            ("listen_port", None) => s.listen_port = int(value, bad)?,
            ("fwmark", None) => s.fwmark = int(value, bad)?,
            ("preshared_key", Some(p)) => p.preshared_key = from_hex(value).map_err(|_| bad())?,
            ("endpoint", Some(p)) => p.endpoint = Some(value.parse().map_err(|_| bad())?),
            ("post_quantum", Some(p)) => p.post_quantum = value == "true",
            ("last_handshake_time_sec", Some(p)) => p.last_handshake = Some(Duration::from_secs(int(value, bad)?)).filter(|d| !d.is_zero()),
            ("last_handshake_time_nsec", Some(p)) => {
                let nanos = Duration::from_nanos(int(value, bad)?);
                p.last_handshake = p.last_handshake.map(|d| d.saturating_add(nanos));
            }
            ("tx_bytes", Some(p)) => p.sent = int(value, bad)?,
            ("rx_bytes", Some(p)) => p.received = int(value, bad)?,
            ("persistent_keepalive_interval", Some(p)) => p.persistent_keepalive = int(value, bad)?,
            ("allowed_ip", Some(p)) => p.allowed_ips.push(value.parse().map_err(|_| bad())?),
            // a newer implementation may show more
            _ => {}
        }
    }
    match errno {
        Some(0) => Ok(s),
        Some(e) => Err(format!("refused: errno {e}")),
        None => Err("the answer was cut short".into()),
    }
}

/// The request for `u`.
pub fn write_set(u: &Update) -> String {
    let mut o = String::from("set=1\n");
    if let Some(k) = &u.private_key {
        let _ = writeln!(o, "private_key={}", to_hex(k.as_ref().map_or(&[0; 32], SecretKey::as_bytes)));
    }
    if let Some(p) = u.listen_port {
        let _ = writeln!(o, "listen_port={p}");
    }
    if let Some(m) = u.fwmark {
        let _ = writeln!(o, "fwmark={m}");
    }
    if u.replace_peers {
        o += "replace_peers=true\n";
    }
    for p in &u.peers {
        let _ = writeln!(o, "public_key={}", to_hex(&p.key.0));
        if p.remove {
            o += "remove=true\n";
            continue;
        }
        if p.update_only {
            o += "update_only=true\n";
        }
        if let Some(k) = &p.preshared_key {
            let _ = writeln!(o, "preshared_key={}", to_hex(k));
        }
        if let Some(e) = p.endpoint {
            let _ = writeln!(o, "endpoint={e}");
        }
        if let Some(s) = p.persistent_keepalive {
            let _ = writeln!(o, "persistent_keepalive_interval={s}");
        }
        if p.replace_allowed_ips {
            o += "replace_allowed_ips=true\n";
        }
        for a in &p.allowed_ips {
            let _ = writeln!(o, "allowed_ip={a}");
        }
    }
    o + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "set=1
private_key=e84b5a6d2717c1003a13b431570353dbaca9146cf150c5f8575680feba52027a
fwmark=0
listen_port=12912
replace_peers=true
public_key=b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33
preshared_key=188515093e952f5f22e865cef3012e72f8b5f0b598ac0309d5dacce3b70fcf52
replace_allowed_ips=true
allowed_ip=192.168.4.4/32
endpoint=[abcd:23::33%2]:51820
public_key=58402e695ba1772b1cc9309755f043251ea77fdcf10fbe63989ceb7e19321376
replace_allowed_ips=true
allowed_ip=192.168.4.6/32
persistent_keepalive_interval=111
endpoint=182.122.22.19:3233
public_key=662e14fd594556f522604703340351258903b64f35553763f19426ab2a515c58
endpoint=5.152.198.39:51820
replace_allowed_ips=true
allowed_ip=192.168.4.10/32
allowed_ip=192.168.4.11/32
public_key=e818b58db5274087fcc1be5dc728cf53d3b5726b4cef6b9bab8f8f8c2452c25c
remove=true

";

    fn set(text: &str) -> Result<Update, Refused> {
        read(text).map(|r| match r {
            Request::Set(u) => u,
            Request::Get | Request::Status => panic!("a set"),
        })
    }

    #[test]
    fn a_full_request_is_read() {
        let u = set(EXAMPLE).unwrap();
        assert_eq!((u.listen_port, u.fwmark, u.replace_peers, u.peers.len()), (Some(12912), Some(0), true, 4));
        assert!(u.private_key.as_ref().unwrap().is_some());
        assert_eq!(u.peers[0].endpoint, Some("[abcd:23::33%2]:51820".parse().unwrap()));
        assert_eq!(u.peers[1].persistent_keepalive, Some(111));
        assert_eq!(u.peers[2].allowed_ips.iter().map(|p| p.to_string()).collect::<Vec<_>>(), ["192.168.4.10/32", "192.168.4.11/32"]);
        assert!(u.peers[3].remove && u.peers[2].preshared_key.is_none());
        assert!(matches!(read("get=1\n\n"), Ok(Request::Get)));
    }

    #[test]
    fn what_is_written_is_read_back() {
        let u = set(EXAMPLE).unwrap();
        let text = write_set(&u);
        assert_eq!(write_set(&set(&text).unwrap()), text);
        assert!(text.contains("private_key=e84b5a6d2717c1003a13b431570353dbaca9146cf150c5f8575680feba52027a\n"));
        // and what it shows
        let shown = Shown {
            private_key: Some(SecretKey::from_bytes([1; 32])),
            listen_port: 51820,
            fwmark: 7,
            peers: vec![PeerStatus {
                key: u.peers[0].key,
                preshared_key: [3; 32],
                endpoint: u.peers[0].endpoint,
                allowed_ips: u.peers[2].allowed_ips.clone(),
                last_handshake: Some(Duration::new(1_800_000_000, 42)),
                received: 1,
                sent: 2,
                persistent_keepalive: 25,
                post_quantum: false,
            }],
        };
        let text = write_get(&shown);
        assert!(text.ends_with("errno=0\n\n"));
        assert_eq!(write_get(&read_get(&text).unwrap()), text);
        assert!(read_get("errno=-22\n\n").unwrap_err().contains("-22"));
        assert!(read_get("listen_port=1\n").is_err(), "cut short");
    }

    /// Whatever listens on the control socket may answer anything.
    #[test]
    fn an_absurd_answer_is_no_panic_and_no_guess() {
        let peer = format!("public_key={}\n", to_hex(&[1; 32]));
        let most = u64::MAX;
        let s = read_get(&format!("{peer}last_handshake_time_sec={most}\nlast_handshake_time_nsec={most}\nerrno=0\n\n")).unwrap();
        assert_eq!(s.peers[0].last_handshake, Some(Duration::MAX));
        for line in ["listen_port=65537".to_owned(), "fwmark=4294967296".into(), format!("{peer}persistent_keepalive_interval=65561")] {
            assert!(read_get(&format!("{line}\nerrno=0\n\n")).is_err(), "{line} was cut to fit");
        }
        let secret = to_hex(&[0xab; 32]);
        for text in [format!("private_key {secret}\nerrno=0\n\n"), format!("errno=private_key={secret}\n\n")] {
            assert!(!read_get(&text).unwrap_err().contains(&secret), "{text}");
        }
    }

    #[test]
    fn a_bad_line_refuses_the_whole_request() {
        let peer = format!("public_key={}\n", to_hex(&[1; 32]));
        for (line, why) in [
            ("private_key=12".to_owned(), Refused::Invalid),
            ("listen_port=65536".into(), Refused::Invalid),
            ("replace_peers=yes".into(), Refused::Invalid),
            ("allowed_ip=10.0.0.0/8".into(), Refused::Protocol), // before any peer
            ("nonsense".into(), Refused::Protocol),
            (format!("{peer}endpoint=example.org:1"), Refused::Invalid),
            (format!("{peer}allowed_ip=10.0.0.0/40"), Refused::Invalid),
            (format!("{peer}protocol_version=2"), Refused::Invalid),
            (format!("{peer}listen_port=1"), Refused::Protocol), // after one
        ] {
            assert_eq!(set(&format!("set=1\n{line}\n\n")).err(), Some(why), "{line}");
        }
        assert_eq!(read("hello=1\n\n").err(), Some(Refused::Protocol));
        assert_eq!(answer(Err(Refused::Invalid)), "errno=-22\n\n");
    }
}
