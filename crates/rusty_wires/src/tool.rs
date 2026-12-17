//! What `wg(8)` does, with the same words and the same output, for any tunnel that has a control
//! socket. (One made by the Linux kernel itself has none: the system's `wg` is the tool for that.)

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal};
use std::time::{SystemTime, UNIX_EPOCH};

use rusty_wires_conf::control::{self, Shown};
use rusty_wires_conf::file::{Endpoint, File, PeerSection};
use rusty_wires_conf::key::{from_base64, to_base64};
use rusty_wires_conf::{PeerStatus, PeerUpdate, Prefix, Update};
use rusty_wires_engine::proto::{PublicKey, SecretKey};

/// Where every implementation puts its control sockets.
pub const CONTROL_DIR: &str = "/var/run/wireguard";

const USAGE: &str = "usage: wg COMMAND
  show [INTERFACE | all | interfaces] [public-key | private-key | listen-port | fwmark | peers |
       preshared-keys | endpoints | allowed-ips | latest-handshakes | transfer |
       persistent-keepalive | dump]
  showconf INTERFACE
  set INTERFACE [listen-port PORT] [fwmark MARK] [private-key FILE] [peer KEY [remove]
      [preshared-key FILE] [endpoint HOST:PORT] [persistent-keepalive SECONDS]
      [allowed-ips IP/CIDR[,IP/CIDR]...]]...
  setconf INTERFACE FILE
  addconf INTERFACE FILE
  syncconf INTERFACE FILE
  genkey | genpsk | pubkey";

/// Do one command.
pub fn run(words: &[&str]) -> Result<(), String> {
    match words {
        [] | ["show"] | ["show", "all"] => {
            let all: Result<Vec<String>, String> = interfaces().iter().map(|i| Ok(show(i, &get(i)?))).collect();
            print!("{}", all?.join("\n"));
        }
        ["show", "interfaces"] => println!("{}", interfaces().join(" ")),
        ["show", "all", what] => {
            for i in interfaces() {
                let text = field(&get(&i)?, what)?;
                text.lines().for_each(|l| println!("{i}\t{l}"));
            }
        }
        ["show", i] => print!("{}", show(i, &get(i)?)),
        ["show", i, what] => print!("{}", field(&get(i)?, what)?),
        ["showconf", i] => print!("{}", as_file(&get(i)?).write()),
        ["set", i, rest @ ..] if !rest.is_empty() => change(i, &read_set(rest, &|f| read_file(f))?)?,
        ["setconf", i, file] => change(i, &update(file, true)?)?,
        ["addconf", i, file] => change(i, &update(file, false)?)?,
        ["syncconf", i, file] => change(i, &sync(&get(i)?, update(file, true)?))?,
        ["genkey"] => {
            let mut k = [0; 32];
            crate::random(&mut k);
            // as X25519 will use it
            k[0] &= 248;
            k[31] = k[31] & 127 | 64;
            secret(&k);
        }
        ["genpsk"] => {
            let mut k = [0; 32];
            crate::random(&mut k);
            secret(&k);
        }
        ["pubkey"] => {
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
            let k = from_base64(line.trim()).map_err(|_| "that is not a key")?;
            println!("{}", to_base64(&SecretKey::from_bytes(k).public().0));
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// Show which peers are protected by a post-quantum key, of one tunnel or of all.
pub fn status(interface: Option<&str>) -> Result<(), String> {
    let all = interface.map_or_else(interfaces, |i| vec![i.to_owned()]);
    for i in all {
        let Ok(s) = control::read_get(&ask(&i, "get=status\n\n")?) else {
            println!("{i}: not a rusty_wires tunnel, or an older one");
            continue;
        };
        for p in &s.peers {
            let how = if p.post_quantum {
                "post-quantum"
            } else if p.last_handshake.is_some() {
                "NOT post-quantum"
            } else {
                "not connected"
            };
            println!("{i}\t{}\t{how}", to_base64(&p.key.0));
        }
    }
    Ok(())
}

/// Print a new secret, and say so when it would land somewhere others can read.
fn secret(k: &[u8; 32]) {
    #[cfg(unix)]
    if !io::stdout().is_terminal() {
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata("/dev/stdout").is_ok_and(|m| m.is_file() && m.mode() & 0o077 != 0) {
            eprintln!("Warning: writing to a file others can read. Set the umask to 077 and try again.");
        }
    }
    let _ = io::stdout().is_terminal();
    println!("{}", to_base64(k));
}

fn read_file(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn update(path: &str, replace: bool) -> Result<Update, String> {
    File::parse(&read_file(path)?).map_err(|e| format!("{path}: {e}"))?.update(replace).map_err(|e| e.to_string())
}

/// Every tunnel with a control socket, by name.
fn interfaces() -> Vec<String> {
    let mut all: Vec<String> = std::fs::read_dir(CONTROL_DIR)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".sock")).map(str::to_owned))
        .collect();
    all.sort();
    all
}

#[cfg(unix)]
fn ask(interface: &str, request: &str) -> Result<String, String> {
    use std::io::{Read as _, Write as _};
    let path = std::path::Path::new(CONTROL_DIR).join(format!("{interface}.sock"));
    let mut s = std::os::unix::net::UnixStream::connect(&path).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => format!("{interface}: permission denied"),
        _ => format!("{interface}: no such tunnel here ({}: {e})", path.display()),
    })?;
    let mut answer = String::new();
    s.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    // another implementation may keep the line open for the next request
    let mut chunk = [0; 4_096];
    while !answer.ends_with("\n\n") {
        match s.read(&mut chunk).map_err(|e| e.to_string())? {
            0 => break,
            n => answer.push_str(&String::from_utf8_lossy(&chunk[..n])),
        }
    }
    Ok(answer)
}

#[cfg(not(unix))]
fn ask(_: &str, _: &str) -> Result<String, String> {
    Err("there are no tunnels to ask on this system yet".into())
}

fn get(interface: &str) -> Result<Shown, String> {
    control::read_get(&ask(interface, "get=1\n\n")?).map_err(|e| format!("{interface}: {e}"))
}

fn change(interface: &str, u: &Update) -> Result<(), String> {
    match ask(interface, &control::write_set(u))?.trim() {
        "errno=0" => Ok(()),
        other => Err(format!("{interface}: refused: {}", if other.is_empty() { "no answer" } else { other })),
    }
}

/// Read the words of `wg set`.
fn read_set(words: &[&str], file: &dyn Fn(&str) -> Result<String, String>) -> Result<Update, String> {
    let mut u = Update::default();
    let mut words = words.iter().copied();
    let key = |text: &str, what: &str| from_base64(text.trim()).map_err(|_| format!("{what} is not a key"));
    // an empty file, or /dev/null, takes a key away
    let key_file = |path: &str| match file(path)? {
        t if t.trim().is_empty() => Ok(None),
        t => key(&t, path).map(Some),
    };
    while let Some(word) = words.next() {
        if word == "remove" {
            u.peers.last_mut().ok_or("remove what? It follows a peer")?.remove = true;
            continue;
        }
        let value = words.next().ok_or_else(|| format!("{word} needs a value"))?;
        let bad = || format!("{word} {value} does not read");
        match (word, u.peers.last_mut()) {
            ("peer", _) => u.peers.push(PeerUpdate::new(PublicKey(key(value, "the peer")?))),
            ("listen-port", None) => u.listen_port = Some(value.parse().map_err(|_| bad())?),
            ("fwmark", None) => {
                let mark = value.strip_prefix("0x").map_or_else(|| value.parse().ok(), |h| u32::from_str_radix(h, 16).ok());
                u.fwmark = Some(if value == "off" { 0 } else { mark.ok_or_else(bad)? });
            }
            ("private-key", None) => u.private_key = Some(key_file(value)?.map(SecretKey::from_bytes)),
            ("preshared-key", Some(p)) => p.preshared_key = Some(key_file(value)?.unwrap_or([0; 32])),
            ("endpoint", Some(p)) => p.endpoint = Some(Endpoint::parse(value).ok_or_else(bad)?.resolve().map_err(|e| e.to_string())?),
            ("persistent-keepalive", Some(p)) => p.persistent_keepalive = Some(if value == "off" { 0 } else { value.parse().map_err(|_| bad())? }),
            ("allowed-ips", Some(p)) => {
                p.replace_allowed_ips = true;
                p.allowed_ips = value.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| s.parse::<Prefix>().map_err(|_| bad())).collect::<Result<_, _>>()?;
            }
            _ => return Err(format!("{word} is not known here\n{USAGE}")),
        }
    }
    Ok(u)
}

/// What turns a running tunnel into `want` while its sessions go on: only what differs is changed.
fn sync(have: &Shown, mut want: Update) -> Update {
    want.replace_peers = false;
    let keys: Vec<PublicKey> = want.peers.iter().map(|p| p.key).collect();
    let mut now: HashMap<PublicKey, &PeerStatus> = have.peers.iter().map(|p| (p.key, p)).collect();
    for p in &mut want.peers {
        // what the file leaves out is off, unless the peer is new anyway
        if now.contains_key(&p.key) {
            p.preshared_key.get_or_insert([0; 32]);
            p.persistent_keepalive.get_or_insert(0);
        }
    }
    now.retain(|k, _| !keys.contains(k));
    let mut gone: Vec<PublicKey> = now.into_keys().collect();
    gone.sort_by_key(|k| k.0);
    want.peers.extend(gone.into_iter().map(|k| PeerUpdate { remove: true, ..PeerUpdate::new(k) }));
    want
}

fn as_file(s: &Shown) -> File {
    File {
        private_key: s.private_key.clone(),
        listen_port: Some(s.listen_port),
        fwmark: Some(s.fwmark),
        peers: s
            .peers
            .iter()
            .map(|p| PeerSection {
                public_key: p.key,
                preshared_key: Some(p.preshared_key),
                endpoint: p.endpoint.map(Endpoint::from),
                allowed_ips: p.allowed_ips.clone(),
                persistent_keepalive: Some(p.persistent_keepalive),
            })
            .collect(),
        ..Default::default()
    }
}

fn key_or_none(k: Option<[u8; 32]>) -> String {
    k.filter(|k| *k != [0; 32]).map_or_else(|| "(none)".into(), |k| to_base64(&k))
}

fn addresses(p: &PeerStatus, between: &str) -> String {
    if p.allowed_ips.is_empty() { "(none)".into() } else { p.allowed_ips.iter().map(Prefix::to_string).collect::<Vec<_>>().join(between) }
}

fn mark(m: u32) -> String {
    if m == 0 { "off".into() } else { format!("0x{m:x}") }
}

/// One thing about a tunnel, for scripts.
fn field(s: &Shown, what: &str) -> Result<String, String> {
    let public = s.private_key.as_ref().map(|k| k.public().0);
    let private = s.private_key.as_ref().map(|k| *k.as_bytes());
    let keepalive = |p: &PeerStatus| if p.persistent_keepalive == 0 { "off".into() } else { p.persistent_keepalive.to_string() };
    let endpoint = |p: &PeerStatus| p.endpoint.map_or_else(|| "(none)".into(), |e| e.to_string());
    let handshake = |p: &PeerStatus| p.last_handshake.unwrap_or_default().as_secs();
    let each = |f: &dyn Fn(&PeerStatus) -> String| s.peers.iter().map(|p| format!("{}\t{}\n", to_base64(&p.key.0), f(p))).collect::<String>();
    Ok(match what {
        "public-key" => key_or_none(public) + "\n",
        "private-key" => key_or_none(private) + "\n",
        "listen-port" => format!("{}\n", s.listen_port),
        "fwmark" => mark(s.fwmark) + "\n",
        "peers" => s.peers.iter().map(|p| to_base64(&p.key.0) + "\n").collect(),
        "preshared-keys" => each(&|p| key_or_none(Some(p.preshared_key))),
        "endpoints" => each(&endpoint),
        "allowed-ips" => each(&|p| addresses(p, " ")),
        "latest-handshakes" => each(&|p| handshake(p).to_string()),
        "transfer" => each(&|p| format!("{}\t{}", p.received, p.sent)),
        "persistent-keepalive" => each(&keepalive),
        "dump" => {
            let mut o = format!("{}\t{}\t{}\t{}\n", key_or_none(private), key_or_none(public), s.listen_port, mark(s.fwmark));
            o += &each(&|p| format!("{}\t{}\t{}\t{}\t{}\t{}\t{}", key_or_none(Some(p.preshared_key)), endpoint(p), addresses(p, ","), handshake(p), p.received, p.sent, keepalive(p)));
            o
        }
        _ => return Err(USAGE.into()),
    })
}

/// A tunnel for a person to read.
fn show(name: &str, s: &Shown) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    show_at(name, s, now)
}

fn show_at(name: &str, s: &Shown, now: u64) -> String {
    // writing to a String cannot fail
    let mut o = format!("interface: {name}\n");
    if let Some(k) = &s.private_key {
        let _ = writeln!(o, "  public key: {}\n  private key: (hidden)", to_base64(&k.public().0));
    }
    if s.listen_port != 0 {
        let _ = writeln!(o, "  listening port: {}", s.listen_port);
    }
    if s.fwmark != 0 {
        let _ = writeln!(o, "  fwmark: {}", mark(s.fwmark));
    }
    let mut peers: Vec<&PeerStatus> = s.peers.iter().collect();
    // the most recently heard first
    peers.sort_by_key(|p| std::cmp::Reverse(p.last_handshake));
    for p in peers {
        let _ = writeln!(o, "\npeer: {}", to_base64(&p.key.0));
        if p.preshared_key != [0; 32] {
            o += "  preshared key: (hidden)\n";
        }
        if let Some(e) = p.endpoint {
            let _ = writeln!(o, "  endpoint: {e}");
        }
        let _ = writeln!(o, "  allowed ips: {}", addresses(p, ", "));
        if let Some(at) = p.last_handshake {
            let _ = writeln!(o, "  latest handshake: {}", ago(now, at.as_secs()));
        }
        if p.received + p.sent > 0 {
            let _ = writeln!(o, "  transfer: {} received, {} sent", size(p.received), size(p.sent));
        }
        if p.persistent_keepalive > 0 {
            let _ = writeln!(o, "  persistent keepalive: every {}", span(p.persistent_keepalive.into()));
        }
    }
    o
}

fn ago(now: u64, then: u64) -> String {
    match now.checked_sub(then) {
        Some(0) => "Now".into(),
        Some(secs) => format!("{} ago", span(secs)),
        None => "(System clock wound backward; connection problems may ensue.)".into(),
    }
}

fn span(secs: u64) -> String {
    let units = [(secs / 31_536_000, "year"), (secs / 86_400 % 365, "day"), (secs / 3_600 % 24, "hour"), (secs / 60 % 60, "minute"), (secs % 60, "second")];
    let parts: Vec<String> = units.iter().filter(|(n, _)| *n > 0).map(|(n, u)| format!("{n} {u}{}", if *n == 1 { "" } else { "s" })).collect();
    if parts.is_empty() { "0 seconds".into() } else { parts.join(", ") }
}

fn size(bytes: u64) -> String {
    let b = bytes as f64;
    match bytes {
        0..0x400 => format!("{bytes} B"),
        0x400..0x10_0000 => format!("{:.2} KiB", b / 1024.0),
        0x10_0000..0x4000_0000 => format!("{:.2} MiB", b / 1_048_576.0),
        0x4000_0000..0x100_0000_0000 => format!("{:.2} GiB", b / 1_073_741_824.0),
        _ => format!("{:.2} TiB", b / 1_099_511_627_776.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn peer(b: u8) -> PeerStatus {
        PeerStatus {
            key: PublicKey([b; 32]),
            preshared_key: [b; 32],
            endpoint: Some("192.0.2.1:51820".parse().unwrap()),
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap(), "fd00::/64".parse().unwrap()],
            last_handshake: Some(Duration::from_secs(1_000_000)),
            received: 1_536,
            sent: 5 << 20,
            persistent_keepalive: 25,
            post_quantum: false,
        }
    }

    fn shown() -> Shown {
        let silent = PeerStatus { preshared_key: [0; 32], endpoint: None, allowed_ips: vec![], last_handshake: None, received: 0, sent: 0, persistent_keepalive: 0, ..peer(2) };
        Shown { private_key: Some(SecretKey::from_bytes([1; 32])), listen_port: 51820, fwmark: 0xca6c, peers: vec![silent, peer(1)] }
    }

    #[test]
    fn it_is_shown_as_wg_shows_it() {
        let me = to_base64(&SecretKey::from_bytes([1; 32]).public().0);
        let (one, two) = (to_base64(&[1; 32]), to_base64(&[2; 32]));
        assert_eq!(
            show_at("wg0", &shown(), 1_003_725),
            format!(
                "interface: wg0
  public key: {me}
  private key: (hidden)
  listening port: 51820
  fwmark: 0xca6c

peer: {one}
  preshared key: (hidden)
  endpoint: 192.0.2.1:51820
  allowed ips: 10.0.0.2/32, fd00::/64
  latest handshake: 1 hour, 2 minutes, 5 seconds ago
  transfer: 1.50 KiB received, 5.00 MiB sent
  persistent keepalive: every 25 seconds

peer: {two}
  allowed ips: (none)
"
            )
        );
        assert_eq!(
            field(&shown(), "dump").unwrap(),
            format!(
                "{one}\t{me}\t51820\t0xca6c
{two}\t(none)\t(none)\t(none)\t0\t0\t0\toff
{one}\t{one}\t192.0.2.1:51820\t10.0.0.2/32,fd00::/64\t1000000\t1536\t5242880\t25
"
            )
        );
        assert_eq!(field(&shown(), "transfer").unwrap(), format!("{two}\t0\t0\n{one}\t1536\t5242880\n"));
        assert!(field(&shown(), "everything").is_err());
    }

    #[test]
    fn set_reads_what_wg_set_reads() {
        let k = to_base64(&[5; 32]);
        let files = |path: &str| match path {
            "key" => Ok(k.clone() + "\n"),
            "/dev/null" => Ok(String::new()),
            _ => Err(format!("{path}: not there")),
        };
        let read = |line: &str| read_set(&line.split(' ').collect::<Vec<_>>(), &files);
        let u = read(&format!("listen-port 7 fwmark 0x10 private-key key peer {k} preshared-key key endpoint [::1]:9 persistent-keepalive off allowed-ips 10.0.0.0/8,fd00::/8 peer {k} remove")).unwrap();
        assert_eq!((u.listen_port, u.fwmark, u.peers.len()), (Some(7), Some(16), 2));
        assert_eq!(u.private_key.unwrap().unwrap().as_bytes(), &[5; 32]);
        let p = &u.peers[0];
        assert!(p.replace_allowed_ips && p.allowed_ips.len() == 2 && p.preshared_key == Some([5; 32]) && p.persistent_keepalive == Some(0));
        assert!(u.peers[1].remove);
        let u = read(&format!("private-key /dev/null peer {k} preshared-key /dev/null allowed-ips 10.0.0.1")).unwrap();
        assert!(matches!(u.private_key, Some(None)) && u.peers[0].preshared_key == Some([0; 32]));
        for bad in ["listen-port", "listen-port x", "remove", "peer short", "endpoint 1.2.3.4:5", "private-key nowhere", &format!("peer {k} listen-port 7"), &format!("peer {k} allowed-ips 10.0.0.0/99")] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sync_touches_only_what_differs_and_removes_what_is_gone() {
        let want = Update { replace_peers: true, peers: vec![PeerUpdate::new(PublicKey([1; 32])), PeerUpdate::new(PublicKey([9; 32]))], ..Default::default() };
        let u = sync(&shown(), want);
        assert!(!u.replace_peers, "sessions go on");
        let all: Vec<(u8, bool, Option<u16>)> = u.peers.iter().map(|p| (p.key.0[0], p.remove, p.persistent_keepalive)).collect();
        assert_eq!(all, [(1, false, Some(0)), (9, false, None), (2, true, None)]);
    }
}
