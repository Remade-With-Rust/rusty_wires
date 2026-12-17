//! A running tunnel: the engine between an interface, two sockets and the control socket.

use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusty_wires_conf::Update;
use rusty_wires_conf::control::{self, Refused, Request, Shown};
use rusty_wires_engine::{Device, HEADROOM, MAX_PACKET, Now, Random, Sink, TAILROOM};
use rusty_wires_tun::offload::{Joiner, NOTE, split};
use rusty_wires_tun::{Batch, Sockets, Tun, interface_exists, wait};

use crate::tool::CONTROL_DIR;

/// What fits in an Ethernet frame once this protocol, UDP and IPv6 have had theirs.
const DEFAULT_MTU: u32 = 1_420;
/// Reads from one side, of up to 64 packets each, before the other gets a turn.
const TURN: usize = 16;
/// A control request longer than this is not one. A thousand peers fit many times over.
const MAX_REQUEST: u64 = 16 << 20;
/// How long one control client may keep the tunnel waiting.
const CLIENT_TIME: Duration = Duration::from_secs(1);

struct System;

impl Random for System {
    fn fill(&mut self, out: &mut [u8]) {
        crate::random(out);
    }
}

/// Start `name` in a process of its own, and return once it can be configured.
pub fn spawn(name: &str) -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| format!("cannot find myself: {e}"))?;
    let mut child = Command::new(me)
        .args(["--foreground", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .current_dir("/")
        .process_group(0)
        .spawn()
        .map_err(|e| format!("cannot start: {e}"))?;
    let socket = control_path(name);
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            let mut why = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut why);
            }
            return Err(why.trim().to_owned());
        }
        if UnixStream::connect(&socket).is_ok() {
            return Ok(());
        }
        if Instant::now() > until {
            let _ = child.kill();
            return Err(format!("{name} did not come up in ten seconds"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn control_path(name: &str) -> PathBuf {
    Path::new(CONTROL_DIR).join(format!("{name}.sock"))
}

/// The control socket, for this user only. It is the tunnel's keys to whoever can open it.
struct Control {
    listener: UnixListener,
    path: PathBuf,
}

impl Control {
    fn listen(name: &str) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(CONTROL_DIR)?;
        let path = control_path(name);
        // one left by a tunnel that was killed; a live one has the interface, which was checked
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        // made under another name until only its owner can open it
        let hidden = path.with_extension("new");
        let _ = fs::remove_file(&hidden);
        let listener = UnixListener::bind(&hidden)?;
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o600))?;
        fs::rename(&hidden, &path)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, path })
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Where the engine's output goes: gathered, so that one system call takes many. What the network
/// refuses is lost, as a datagram on the way is.
struct Wires<'a> {
    tun: &'a Tun,
    sockets: &'a Sockets,
    out: &'a mut Output,
}

/// What is gathered and not yet given to the kernel. Nothing stays here while the tunnel waits.
#[derive(Default)]
struct Output {
    datagrams: Batch,
    packets: Joiner,
}

impl Wires<'_> {
    fn flush(&mut self) {
        self.out.datagrams.send(self.sockets);
        self.out.packets.flush(&mut |f| drop(self.tun.write(f)));
    }
}

impl Sink for Wires<'_> {
    fn network(&mut self, to: SocketAddr, datagram: &[u8]) {
        self.out.datagrams.push(self.sockets, to, datagram);
    }
    fn tunnel(&mut self, packet: &[u8]) {
        self.out.packets.push(packet, &mut |f| drop(self.tun.write(f)));
    }
}

struct Tunnel {
    tun: Tun,
    sockets: Sockets,
    mark: u32,
    device: Device<System>,
    started: Instant,
    output: Output,
}

/// Run `name` until its interface is deleted.
pub fn run(name: &str) -> Result<(), String> {
    if interface_exists(name) {
        return Err(format!("there is already an interface {name}"));
    }
    let tun = Tun::create(name, DEFAULT_MTU).map_err(|e| format!("cannot make {name}: {e}"))?;
    let name = tun.name().to_owned();
    let sockets = Sockets::bind(0, 0).map_err(|e| format!("cannot open a UDP socket: {e}"))?;
    let control = Control::listen(&name).map_err(|e| format!("cannot listen in {CONTROL_DIR}: {e}"))?;
    let mut t = Tunnel { tun, sockets, mark: 0, device: Device::new(System, DEFAULT_MTU as usize), started: Instant::now(), output: Output::default() };
    t.serve(&control).map_err(|e| format!("{name}: {e}"))
}

impl Tunnel {
    fn now(&self) -> Now {
        Now { steady: self.started.elapsed(), unix: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default() }
    }

    fn serve(&mut self, control: &Control) -> io::Result<()> {
        // a frame of any size, and another for the packets it is cut into
        let mut buffer = vec![0u8; HEADROOM + 65_536 + TAILROOM];
        let mut spare = buffer.clone();
        let mut mtu_checked = Duration::ZERO;
        loop {
            let now = self.now();
            let due = self.device.next_tick().map(|at| at.saturating_sub(now.steady));
            let [v4, v6] = self.sockets.as_fds();
            let ready = wait([Some(self.tun.as_fd()), Some(control.listener.as_fd()), v4, v6], due)?;
            let now = self.now();
            if now.steady >= mtu_checked + Duration::from_secs(1) {
                mtu_checked = now.steady;
                // whoever set the interface up may have changed it
                match self.tun.mtu() {
                    Ok(mtu) => self.device.set_mtu(mtu as usize),
                    Err(_) if !interface_exists(self.tun.name()) => return Ok(()),
                    Err(_) => {}
                }
            }
            let mut wires = Wires { tun: &self.tun, sockets: &self.sockets, out: &mut self.output };
            if ready[0] {
                for _ in 0..TURN {
                    match self.tun.read(&mut buffer[HEADROOM - NOTE..HEADROOM + MAX_PACKET]) {
                        Ok(0) => break,
                        Ok(n) => {
                            // a frame the kernel got wrong is not one to send
                            let _ = split(&mut buffer, n, HEADROOM, TAILROOM, &mut spare, |room, len| self.device.from_tunnel_in_place(room, len, now, &mut wires));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        // the interface was deleted: that is how a tunnel is told to end
                        Err(_) if !interface_exists(self.tun.name()) => return Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            for which in 0..2 {
                for _ in 0..TURN {
                    if !ready[2 + which] {
                        break;
                    }
                    match self.sockets.receive(which, &mut buffer) {
                        Ok(got) => {
                            for datagram in buffer[..got.len].chunks_mut(got.each) {
                                self.device.from_network(datagram, got.from, now, &mut wires);
                            }
                        }
                        // an earlier send that bounced is told here too: it is not this socket's end
                        Err(_) => break,
                    }
                }
            }
            self.device.tick(now, &mut wires);
            wires.flush();
            if ready[1]
                && let Ok((client, _)) = control.listener.accept()
            {
                // a client that fails has only itself to tell
                let _ = self.answer(client);
            }
        }
    }

    /// Serve one control client: every request it makes.
    fn answer(&mut self, mut client: UnixStream) -> io::Result<()> {
        client.set_nonblocking(false)?;
        client.set_read_timeout(Some(CLIENT_TIME))?;
        client.set_write_timeout(Some(CLIENT_TIME))?;
        let mut text = Vec::new();
        let mut chunk = [0; 4_096];
        while !text.ends_with(b"\n\n") {
            let n = client.read(&mut chunk)?;
            if n == 0 || text.len() as u64 > MAX_REQUEST {
                return Ok(());
            }
            text.extend_from_slice(&chunk[..n]);
        }
        let reply = match std::str::from_utf8(&text).map_err(|_| Refused::Invalid).and_then(control::read) {
            Ok(Request::Get) => control::write_get(&self.shown()),
            Ok(Request::Set(u)) => control::answer(self.apply(&u)),
            Err(e) => control::answer(Err(e)),
        };
        client.write_all(reply.as_bytes())
    }

    fn shown(&self) -> Shown {
        Shown { private_key: self.device.private_key(), listen_port: self.sockets.port(), fwmark: self.mark, peers: self.device.status().collect() }
    }

    /// The port and the mark first: if the system refuses those, nothing else has changed.
    fn apply(&mut self, u: &Update) -> Result<(), Refused> {
        let refused = |e: io::Error| if e.kind() == io::ErrorKind::AddrInUse { Refused::AddressInUse } else { Refused::Io };
        let mark = u.fwmark.unwrap_or(self.mark);
        match u.listen_port {
            Some(port) if port == 0 || port != self.sockets.port() => self.sockets = Sockets::bind(port, mark).map_err(refused)?,
            _ => self.sockets.set_mark(mark).map_err(refused)?,
        }
        self.mark = mark;
        let now = self.now();
        let mut wires = Wires { tun: &self.tun, sockets: &self.sockets, out: &mut self.output };
        self.device.apply(u, now, &mut wires);
        wires.flush();
        Ok(())
    }
}
