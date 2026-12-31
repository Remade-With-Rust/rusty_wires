//! A running tunnel: the engine between an interface, two sockets and the control socket.
//!
//! Packets go two ways, and each way has a [`Lane`] with a thread for every core. A thread takes a
//! batch from its side, asks the engine where each packet belongs, seals or opens them, and puts them
//! out on the other side. Only one at a time takes a batch, and batches go out in the order they were
//! taken, so no connection sees its packets out of order. In between, where the cryptography is,
//! every core works at once; the engine is locked only for its bookkeeping.

use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusty_wires_conf::Update;
use rusty_wires_conf::control::{self, Refused, Request, Shown};
use rusty_wires_engine::proto::{Opened, Opening, Sealing, datagram_len, open_together, seal_together};
use rusty_wires_engine::{Device, HEADROOM, Now, PostQuantum, Random, Sink};
use rusty_wires_tun::offload::{Cut, Joiner, split};
use rusty_wires_tun::offload;
use rusty_wires_tun::{LONGEST, MOST, Received, Sockets, Tun, interface_exists, told_to_end, wait};

use crate::tool::CONTROL_DIR;

/// What fits in an Ethernet frame once this protocol, UDP and IPv6 have had theirs.
const DEFAULT_MTU: u32 = 1_420;
/// A thread stops taking packets once it has this many bytes, so that the next can start on more. The
/// last read may go past it by [`FRAME`].
const BATCH: usize = 65_536;
/// The most one read gives.
const FRAME: usize = 65_536 + offload::NOTE;
/// Threads each way, at most. Past a few the reads and writes, one at a time, are the limit.
const THREADS: usize = 4;
/// The most reads from one socket for a batch. By bytes alone a flood of tiny datagrams would keep real
/// packets waiting for tens of thousands of reads, and one of empty ones without end.
const READS: usize = 64;
/// While one socket is busy, the other is still looked at every so many batches.
const LOOK_EVERY: u64 = 16;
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
pub fn spawn(name: &str, policy: PostQuantum) -> Result<(), String> {
    let policy = crate::POLICIES.iter().find(|p| p.1 == policy).map_or("require", |p| p.0);
    let socket = control_path(name);
    if UnixStream::connect(&socket).is_ok() {
        return Err(format!("there is already a tunnel {name}"));
    }
    let me = std::env::current_exe().map_err(|e| format!("cannot find myself: {e}"))?;
    let mut child = Command::new(me)
        .args(["--foreground", "--post-quantum", policy, name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .current_dir("/")
        .process_group(0)
        .spawn()
        .map_err(|e| format!("cannot start: {e}"))?;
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
        // it may have been there, for other programs too. Who may look into it is not for us to say, but where
        // anybody may write, anybody could put a socket in place of ours
        let mode = fs::metadata(CONTROL_DIR)?.permissions().mode();
        if mode & 0o002 != 0 {
            fs::set_permissions(CONTROL_DIR, fs::Permissions::from_mode(mode & 0o7775))?;
        }
        let path = control_path(name);
        // the interface of a live tunnel may have been renamed or moved, so its name being free says little
        if UnixStream::connect(&path).is_ok() {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        // one left by a tunnel that was killed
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

/// What the engine sends of its own accord: handshakes, keepalives, and packets that had waited for one.
#[derive(Default)]
struct Aside(Vec<(SocketAddr, Vec<u8>)>);

impl Sink for Aside {
    fn network(&mut self, to: SocketAddr, datagram: &[u8]) {
        self.0.push((to, datagram.to_vec()));
    }
    /// Never asked: datagrams with packets in them are opened out here, not in the engine.
    fn tunnel(&mut self, _: &[u8]) {}
}

impl Aside {
    /// What the network refuses is lost, as a datagram on the way is.
    fn send(&mut self, sockets: &Sockets) {
        for (to, d) in self.0.drain(..) {
            let _ = sockets.send(to, &d, d.len());
        }
    }
}

/// Wakes a thread that waits on descriptors.
struct Bell {
    ring: UnixStream,
    hear: UnixStream,
}

impl Bell {
    fn new() -> io::Result<Self> {
        let (ring, hear) = UnixStream::pair()?;
        ring.set_nonblocking(true)?;
        hear.set_nonblocking(true)?;
        Ok(Self { ring, hear })
    }
    fn ring(&self) {
        // one that does not fit rings already
        let _ = (&self.ring).write(&[1]);
    }
    fn heard(&self) {
        let mut b = [0; 64];
        while matches!((&self.hear).read(&mut b), Ok(n) if n == b.len()) {}
    }
    fn fd(&self) -> BorrowedFd<'_> {
        self.hear.as_fd()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // a panic ends the program, so no lock is left by one
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The right to take the next batch.
type Turn<'a, S> = MutexGuard<'a, (u64, S)>;

/// One way through the tunnel: who may take the next batch, and whose batch goes out next.
struct Lane<S> {
    taking: Mutex<(u64, S)>,
    /// The batch that goes out next, and how many threads wait for theirs to be it.
    turn: Mutex<(u64, u32)>,
    passed: Condvar,
}

impl<S> Lane<S> {
    fn new(state: S) -> Self {
        Self { taking: Mutex::new((0, state)), turn: Mutex::new((0, 0)), passed: Condvar::new() }
    }

    /// Take a batch, alone. Its number goes to [`Self::put`], which must follow. `f` also says whether
    /// more was waiting. Only then is it another thread's turn; if not, this one keeps it in `turn` for
    /// its next batch, since waking another costs more than it would help.
    fn take<'a, T>(&'a self, turn: &mut Option<Turn<'a, S>>, f: impl FnOnce(&mut S) -> Option<(T, bool)>) -> Option<(u64, T)> {
        let mut t = turn.take().unwrap_or_else(|| lock(&self.taking));
        let (got, more) = f(&mut t.1)?;
        t.0 += 1;
        let n = t.0 - 1;
        if !more {
            *turn = Some(t);
        }
        Some((n, got))
    }

    /// Run `f` when all batches before number `n` are out.
    fn put(&self, n: u64, f: impl FnOnce()) {
        let mut turn = lock(&self.turn);
        while turn.0 != n {
            turn.1 += 1;
            turn = self.passed.wait(turn).unwrap_or_else(|e| e.into_inner());
            turn.1 -= 1;
        }
        drop(turn);
        f();
        let mut turn = lock(&self.turn);
        turn.0 += 1;
        if turn.1 > 0 {
            self.passed.notify_all();
        }
    }
}

/// Whether packets come one by one, each long after the last, as in a call or a game. Asking for a second
/// one then only tells that there is none, and that costs as much as the first. So it is left out, but for
/// every so many: if they come faster, that finds two, and from then on each batch takes all there are.
#[derive(Default)]
struct Pace {
    /// Batches in a row that were one small read.
    alone: u32,
}

impl Pace {
    /// This many alone make it slow.
    const SURE: u32 = 8;
    const LOOK_EVERY: u32 = 16;
    /// A read of more than this is no lone packet.
    const SMALL: usize = 2_048;

    fn slow(&self) -> bool {
        self.alone >= Self::SURE
    }
    /// Whether to ask for more after the first read.
    fn look(&self) -> bool {
        !self.slow() || self.alone.is_multiple_of(Self::LOOK_EVERY)
    }
    fn took(&mut self, reads: usize, bytes: usize) {
        self.alone = if reads == 1 && bytes <= Self::SMALL { self.alone.wrapping_add(1).max(1) } else { 0 };
    }
}

/// What the threads that read the interface share.
#[derive(Default)]
struct Reading {
    /// When the interface's MTU was last looked at.
    mtu_checked: Duration,
    pace: Pace,
}

/// What the threads that take datagrams share.
struct Listening {
    pace: Pace,
    sockets: Arc<Sockets>,
    ready: [bool; 2],
    batches: u64,
}

struct Tunnel {
    tun: Tun,
    sockets: RwLock<Arc<Sockets>>,
    device: Mutex<Engine>,
    /// The interface's, as the engine was last told.
    mtu: AtomicUsize,
    started: Instant,
    /// For the first thread: something is due earlier, or it is over.
    bell: Bell,
    /// For the threads on the sockets: there are new ones.
    moved: Bell,
    outward: Lane<Reading>,
    inward: Lane<Listening>,
    end: Mutex<Option<io::Result<()>>>,
}

struct Engine {
    device: Device<System>,
    /// When the first thread wakes by itself.
    alarm: Option<Duration>,
}

/// Run `name` until its interface is deleted, or a signal says so.
pub fn run(name: &str, policy: PostQuantum) -> Result<(), String> {
    // however this was built: a tunnel with one thread less would stand still and look alive
    let say = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |why| {
        say(why);
        std::process::abort();
    }));
    if interface_exists(name) {
        return Err(format!("there is already an interface {name}"));
    }
    let tun = Tun::create(name, DEFAULT_MTU).map_err(|e| format!("cannot make {name}: {e}"))?;
    let name = tun.name().to_owned();
    let sockets = Arc::new(Sockets::bind(0, 0).map_err(|e| format!("cannot open a UDP socket: {e}"))?);
    // before there is a socket to leave behind
    let ending = told_to_end().map_err(|e| format!("cannot start: {e}"))?;
    let control = Control::listen(&name).map_err(|e| format!("cannot listen in {CONTROL_DIR}: {e}"))?;
    let mut device = Device::new(System, DEFAULT_MTU as usize);
    device.set_post_quantum(policy);
    let bells = Bell::new().and_then(|a| Ok((a, Bell::new()?)));
    let (bell, moved) = bells.map_err(|e| format!("cannot start: {e}"))?;
    let t = Arc::new(Tunnel {
        tun,
        sockets: RwLock::new(sockets.clone()),
        device: Mutex::new(Engine { device, alarm: None }),
        mtu: AtomicUsize::new(DEFAULT_MTU as usize),
        started: Instant::now(),
        bell,
        moved,
        outward: Lane::new(Reading::default()),
        inward: Lane::new(Listening { pace: Pace::default(), sockets, ready: [false; 2], batches: 0 }),
        end: Mutex::new(None),
    });
    for _ in 0..thread::available_parallelism().map_or(1, |n| n.get()).min(THREADS) {
        for (way, work) in [("outward", Tunnel::outward as fn(&Tunnel)), ("inward", Tunnel::inward)] {
            let t = t.clone();
            thread::Builder::new().name(way.into()).spawn(move || work(&t)).map_err(|e| format!("cannot start a thread: {e}"))?;
        }
    }
    t.serve(&control, ending.as_fd()).map_err(|e| format!("{name}: {e}"))
}

/// The parts of `bytes` that begin at `starts`, which ascend; each ends where the next begins.
fn rooms(mut bytes: &mut [u8], starts: impl Iterator<Item = usize>) -> impl Iterator<Item = &mut [u8]> {
    let mut starts = starts.peekable();
    let mut gone = 0;
    std::iter::from_fn(move || {
        let start = starts.next()?;
        let left = std::mem::take(&mut bytes).split_at_mut(start - gone).1;
        let end = starts.peek().map_or(left.len(), |next| next - start);
        let (room, more) = left.split_at_mut(end);
        (bytes, gone) = (more, start + end);
        Some(room)
    })
}

/// Read from the sockets that are `ready`, `first` before the other, up to a batch: where each datagram
/// starts, its length and its sender. Whether more may be waiting. Unless told to `look` for more, one read
/// from each is all; there may be more then, and waiting on the sockets will tell.
fn gather(
    look: bool,
    ready: &mut [bool; 2],
    first: usize,
    into: &mut [u8],
    used: &mut usize,
    got: &mut Vec<(usize, usize, SocketAddr)>,
    mut receive: impl FnMut(usize, &mut [u8]) -> io::Result<Received>,
) -> bool {
    for which in [first, 1 - first] {
        let mut reads = 0;
        while ready[which] && *used < BATCH && reads < READS {
            reads += 1;
            match receive(which, &mut into[*used..*used + FRAME]) {
                Ok(r) => {
                    got.extend((0..r.len).step_by(r.each).map(|i| (*used + i, r.each.min(r.len - i), r.from)));
                    *used += r.len;
                    ready[which] = look;
                }
                // nothing more, or an earlier send that bounced and is told here
                Err(_) => ready[which] = false,
            }
        }
    }
    *ready != [false; 2]
}

/// The same datagram length to one address, standing end to end: one system call.
struct Run {
    to: SocketAddr,
    at: usize,
    end: usize,
    each: usize,
    count: usize,
}

impl Tunnel {
    fn now(&self) -> Now {
        Now { steady: self.started.elapsed(), unix: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default() }
    }

    fn sockets(&self) -> Arc<Sockets> {
        self.sockets.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Use the engine, alone. The first thread is woken if that left something due before it would wake.
    fn with<T>(&self, f: impl FnOnce(&mut Device<System>, Now) -> T) -> T {
        let mut e = lock(&self.device);
        // the time is read in here: for the engine it never goes back
        let done = f(&mut e.device, self.now());
        let due = e.device.next_tick();
        if due.is_some_and(|due| e.alarm.is_none_or(|at| due < at)) {
            e.alarm = due;
            self.bell.ring();
        }
        done
    }

    fn finish(&self, how: io::Result<()>) {
        lock(&self.end).get_or_insert(how);
        self.bell.ring();
    }

    /// The first thread: timers and the control socket.
    fn serve(&self, control: &Control, ending: BorrowedFd<'_>) -> io::Result<()> {
        let mut aside = Aside::default();
        loop {
            if let Some(how) = lock(&self.end).take() {
                return how;
            }
            let due = {
                let mut e = lock(&self.device);
                let now = self.now();
                e.device.tick(now, &mut aside);
                e.alarm = e.device.next_tick();
                e.alarm.map(|at| at.saturating_sub(now.steady))
            };
            aside.send(&self.sockets());
            let ready = wait([Some(self.bell.fd()), Some(control.listener.as_fd()), Some(ending)], due)?;
            if ready[2] {
                return Ok(());
            }
            if ready[0] {
                self.bell.heard();
            }
            if ready[1]
                && let Ok((client, _)) = control.listener.accept()
            {
                // a client that fails has only itself to tell
                let _ = self.answer(client);
            }
        }
    }

    /// From this host to the network.
    fn outward(&self) {
        let mut frames = vec![0u8; BATCH + FRAME];
        // their packets, and then the datagrams those become
        let mut out = Cut::default();
        let mut read: Vec<(usize, usize)> = Vec::new();
        let mut sealing: Vec<Sealing> = Vec::new();
        // where each of those goes: its place in `out`, and to whom
        let mut places: Vec<(usize, SocketAddr)> = Vec::new();
        let mut lengths = Vec::new();
        let mut runs: Vec<Run> = Vec::new();
        let mut aside = Aside::default();
        let mut turn = None;
        loop {
            let Some((n, ())) = self.outward.take(&mut turn, |r| self.take_frames(r, &mut frames, &mut read)) else { return };
            let mtu = self.mtu.load(Relaxed);
            for (at, len) in read.drain(..) {
                // a frame the kernel got wrong is not one to send
                let _ = split(&mut frames[at..at + len], HEADROOM, |len| datagram_len(len, mtu) - HEADROOM - len, &mut out);
            }
            self.with(|d, now| {
                for (at, len) in out.packets.drain(..) {
                    if let Some((to, s)) = d.prepare_from_tunnel(&out.bytes[at + HEADROOM..at + HEADROOM + len], now, &mut aside) {
                        sealing.push(s);
                        places.push((at, to));
                    }
                }
            });
            seal_together(sealing.drain(..).zip(rooms(&mut out.bytes, places.iter().map(|p| p.0))), |len| lengths.push(len));
            for ((at, to), len) in places.drain(..).zip(lengths.drain(..)) {
                // it has no room only if the MTU changed under it
                let Ok(len) = len else { continue };
                match runs.last_mut() {
                    // a shorter one ends its run
                    Some(r) if r.to == to && r.end == at && len <= r.each && (r.end - r.at) == r.each * r.count && r.count < MOST && at + len - r.at <= LONGEST => {
                        r.end = at + len;
                        r.count += 1;
                    }
                    _ => runs.push(Run { to, at, end: at + len, each: len, count: 1 }),
                }
            }
            let sockets = self.sockets();
            self.outward.put(n, || {
                aside.send(&sockets);
                for r in runs.drain(..) {
                    // what the network will not take is lost, like any other datagram
                    let _ = sockets.send(r.to, &out.bytes[r.at..r.end], r.each);
                }
            });
            out.clear();
        }
    }

    /// Read what this host sends, up to a batch; where each frame starts in `frames`, and its length.
    /// None when it is over; else whether more may be waiting.
    fn take_frames(&self, r: &mut Reading, frames: &mut [u8], read: &mut Vec<(usize, usize)>) -> Option<((), bool)> {
        let mut used = 0;
        let mut more = false;
        if r.pace.slow()
            && let Err(e) = wait([Some(self.tun.as_fd())], None)
        {
            self.finish(Err(e));
            return None;
        }
        loop {
            let error = match self.tun.read(&mut frames[used..used + FRAME]) {
                Ok(0) => io::ErrorKind::WouldBlock.into(),
                Ok(n) => {
                    read.push((used, n));
                    used += n;
                    if !r.pace.look() {
                        break;
                    }
                    if used < BATCH && read.len() < MOST {
                        continue;
                    }
                    more = true;
                    break;
                }
                Err(e) => e,
            };
            match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock if !read.is_empty() => break,
                io::ErrorKind::WouldBlock => {
                    if let Err(e) = wait([Some(self.tun.as_fd())], None) {
                        self.finish(Err(e));
                        return None;
                    }
                }
                _ => {
                    // the interface was deleted: that is how a tunnel is told to end
                    self.finish(if interface_exists(self.tun.name()) { Err(error) } else { Ok(()) });
                    return None;
                }
            }
        }
        r.pace.took(read.len(), used);
        let now = self.started.elapsed();
        if now >= r.mtu_checked + Duration::from_secs(1) {
            r.mtu_checked = now;
            // whoever set the interface up may have changed it
            if let Ok(mtu) = self.tun.mtu()
                && self.mtu.swap(mtu as usize, Relaxed) != mtu as usize
            {
                self.with(|d, _| d.set_mtu(mtu as usize));
            }
        }
        Some(((), more))
    }

    /// From the network to this host.
    fn inward(&self) {
        let mut datagrams = vec![0u8; BATCH + FRAME];
        let mut got: Vec<(usize, usize, SocketAddr)> = Vec::new();
        let mut opening: Vec<Opening> = Vec::new();
        let mut places: Vec<(usize, usize, SocketAddr)> = Vec::new();
        let mut opened: Vec<(usize, usize, SocketAddr, Opened)> = Vec::new();
        let mut packets: Vec<(usize, usize)> = Vec::new();
        let mut joiner = Joiner::new(self.tun.joins_udp());
        let mut aside = Aside::default();
        let mut turn = None;
        loop {
            let Some((n, sockets)) = self.inward.take(&mut turn, |l| self.take_datagrams(l, &mut datagrams, &mut got)) else { return };
            self.with(|d, now| {
                for (at, len, from) in got.drain(..) {
                    if let Some(o) = d.prepare_from_network(&mut datagrams[at..at + len], from, now, &mut aside) {
                        opening.push(o);
                        places.push((at, len, from));
                    }
                }
            });
            aside.send(&sockets);
            let mut of = places.iter();
            let messages = rooms(&mut datagrams, places.iter().map(|p| p.0)).zip(&places).map(|(room, p)| &mut room[..p.1]);
            open_together(opening.drain(..).zip(messages), |o| {
                // not authentic: as if it never came
                if let (Some(&(at, len, from)), Ok(o)) = (of.next(), o) {
                    opened.push((at, len, from, o));
                }
            });
            places.clear();
            if !opened.is_empty() {
                self.with(|d, now| {
                    for (at, len, from, o) in opened.drain(..) {
                        if let Some(n) = d.accept(&o, &datagrams[at..at + len], from, now, &mut aside) {
                            packets.push((at + HEADROOM, n));
                        }
                    }
                });
                aside.send(&sockets);
            }
            for (at, len) in packets.drain(..) {
                joiner.push(&datagrams[at..at + len]);
            }
            joiner.finish();
            self.inward.put(n, || joiner.write(|f| drop(self.tun.write(f))));
        }
    }

    /// Receive up to a batch: where each datagram starts, its length and its sender. None when it
    /// is over; else whether more may be waiting.
    fn take_datagrams(&self, l: &mut Listening, into: &mut [u8], got: &mut Vec<(usize, usize, SocketAddr)>) -> Option<(Arc<Sockets>, bool)> {
        l.batches += 1;
        let mut look = l.batches.is_multiple_of(LOOK_EVERY);
        let mut used = 0;
        loop {
            let idle = l.ready == [false; 2];
            if look || idle {
                let [v4, v6] = l.sockets.as_fds();
                match wait([v4, v6, Some(self.moved.fd())], (!idle).then_some(Duration::ZERO)) {
                    Ok([v4, v6, moved]) => {
                        l.ready = [v4, v6];
                        if moved {
                            self.moved.heard();
                            l.sockets = self.sockets();
                            // they are asked, not waited for
                            l.ready = [true; 2];
                        }
                    }
                    Err(e) => {
                        self.finish(Err(e));
                        return None;
                    }
                }
            }
            // they take turns to be first, or a flood on one would leave nothing for the other
            let more = gather(l.pace.look(), &mut l.ready, (l.batches % 2) as usize, into, &mut used, got, |which, into| l.sockets.receive(which, into));
            if !got.is_empty() {
                l.pace.took(got.len(), used);
                return Some((l.sockets.clone(), more));
            }
            // whatever came was empty: see what else there is
            look = true;
        }
    }

    /// Serve one control client: every request it makes.
    fn answer(&self, mut client: UnixStream) -> io::Result<()> {
        client.set_nonblocking(false)?;
        // for all of it, not each read: the timers wait meanwhile
        let left = |since: Instant| CLIENT_TIME.checked_sub(since.elapsed()).filter(|d| !d.is_zero()).ok_or(io::ErrorKind::TimedOut);
        let asked = Instant::now();
        let mut text = Vec::new();
        let mut chunk = [0; 4_096];
        while !text.ends_with(b"\n\n") {
            client.set_read_timeout(Some(left(asked)?))?;
            let n = client.read(&mut chunk)?;
            if n == 0 || text.len() as u64 > MAX_REQUEST {
                return Ok(());
            }
            text.extend_from_slice(&chunk[..n]);
        }
        let reply = match std::str::from_utf8(&text).map_err(|_| Refused::Invalid).and_then(control::read) {
            Ok(Request::Get) => control::write_get(&self.shown()),
            Ok(Request::Status) => control::write_status(&self.shown()),
            Ok(Request::Set(u)) => control::answer(self.apply(&u)),
            Err(e) => control::answer(Err(e)),
        };
        // what we took to do it is not the client's fault
        let (done, mut reply) = (Instant::now(), reply.as_bytes());
        while !reply.is_empty() {
            client.set_write_timeout(Some(left(done)?))?;
            let n = client.write(reply)?;
            reply = &reply[n..];
        }
        Ok(())
    }

    fn shown(&self) -> Shown {
        let sockets = self.sockets();
        self.with(|d, _| Shown { private_key: d.private_key(), listen_port: sockets.port(), fwmark: sockets.mark(), peers: d.status().collect() })
    }

    /// The port and the mark first: if the system refuses those, nothing else has changed.
    fn apply(&self, u: &Update) -> Result<(), Refused> {
        let refused = |e: io::Error| if e.kind() == io::ErrorKind::AddrInUse { Refused::AddressInUse } else { Refused::Io };
        let sockets = self.sockets();
        let mark = u.fwmark.unwrap_or(sockets.mark());
        match u.listen_port {
            Some(port) if port == 0 || port != sockets.port() => self.move_to(Sockets::bind(port, mark).map_err(refused)?, sockets),
            _ => sockets.set_mark(mark).map_err(refused)?,
        }
        let mut aside = Aside::default();
        self.with(|d, now| d.apply(u, now, &mut aside));
        aside.send(&self.sockets());
        Ok(())
    }

    /// Change sockets, and wait until nobody uses the old ones: whoever asked may want their port next.
    fn move_to(&self, new: Sockets, old: Arc<Sockets>) {
        let held = Arc::downgrade(&old);
        drop(old);
        *self.sockets.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(new);
        self.moved.ring();
        let until = Instant::now() + CLIENT_TIME;
        while held.strong_count() > 0 && Instant::now() < until {
            thread::sleep(Duration::from_millis(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Batches gathered while socket 0 is never dry and gives datagrams of `len` bytes, and socket 1 has
    /// `real` of 100 bytes: how many reads until all of those are in, and the most for one batch.
    fn flood(len: usize, mut real: usize) -> (usize, usize) {
        let (from, mut into) = (SocketAddr::from(([192, 0, 2, 1], 1)), vec![0; BATCH + FRAME]);
        let (mut reads, mut most, mut batch) = (0, 0, 0);
        while real > 0 {
            assert!(batch < 100, "starved");
            let (mut got, mut used, before) = (Vec::new(), 0, reads);
            let more = gather(true, &mut [true; 2], batch % 2, &mut into, &mut used, &mut got, |which, _| {
                reads += 1;
                match which {
                    0 => Ok(Received { len, each: len.max(1), from }),
                    _ if real == 0 => Err(io::ErrorKind::WouldBlock.into()),
                    _ => {
                        real -= 1;
                        Ok(Received { len: 100, each: 100, from })
                    }
                }
            });
            assert!(more && got.iter().all(|(at, n, _)| at + n <= used));
            most = most.max(reads - before);
            batch += 1;
        }
        (reads, most)
    }

    #[test]
    fn a_flood_on_one_socket_does_not_starve_the_other() {
        for len in [0, 1, 31, 148, 1_452, 65_507] {
            let (reads, most) = flood(len, 200);
            assert!(most <= 2 * READS && reads <= 16 * READS, "{len}: {reads} reads, {most} for one batch");
        }
    }

    /// How many batches and how many reads it takes, when `waiting` says how many packets there are each time.
    fn paced(waiting: impl Iterator<Item = usize>) -> (usize, usize) {
        let (mut pace, mut left, mut batches, mut reads) = (Pace::default(), 0, 0, 0);
        for more in waiting {
            left += more;
            while left > 0 {
                let mut took = 0;
                loop {
                    reads += 1;
                    if left == 0 {
                        break;
                    }
                    (left, took) = (left - 1, took + 1);
                    if !pace.look() {
                        break;
                    }
                }
                pace.took(took, took * 100);
                batches += 1;
            }
        }
        (batches, reads)
    }

    #[test]
    fn lone_packets_are_not_asked_for_twice_and_a_burst_is_still_taken_whole() {
        // a call: a thousand packets, each alone
        let (batches, reads) = paced((0..1_000).map(|_| 1));
        assert!(batches == 1_000 && reads < 1_080, "{reads}");
        // and then a download begins
        let (batches, _) = paced((0..1_000).map(|i| if i < 500 { 1 } else { 50 }));
        assert!(batches <= 1_000 + Pace::LOOK_EVERY as usize, "{batches}");
        assert_eq!(paced((0..100).map(|_| 50)).0, 100);
    }

    #[test]
    fn a_quiet_socket_is_read_until_it_is_dry() {
        let (from, mut into) = (SocketAddr::from(([192, 0, 2, 1], 1)), vec![0; BATCH + FRAME]);
        let (mut left, mut ready, mut got, mut used) = (3, [true, false], Vec::new(), 0);
        let more = gather(true, &mut ready, 1, &mut into, &mut used, &mut got, |which, _| {
            assert_eq!(which, 0, "the other had nothing");
            left -= 1;
            if left < 0 { Err(io::ErrorKind::WouldBlock.into()) } else { Ok(Received { len: 250, each: 100, from }) }
        });
        assert!(!more && ready == [false; 2] && used == 750);
        assert_eq!(got.iter().map(|g| (g.0, g.1)).take(4).collect::<Vec<_>>(), [(0, 100), (100, 100), (200, 50), (250, 100)]);
    }
}
