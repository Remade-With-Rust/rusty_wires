//! The interface and the sockets.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::sys;

/// A network interface whose other end is this program.
#[derive(Debug)]
pub struct Tun {
    file: File,
    name: String,
    udp: bool,
    asks: Mutex<Asks>,
}

/// Where to ask about the interface: a socket in its network namespace, and its number there.
#[derive(Debug)]
struct Asks {
    socket: OwnedFd,
    index: libc::c_int,
}

/// Frames that may wait to be read. One can be 64 KiB, so the kernel's own 500 is a long wait: on a
/// router sending 290 Mbit/s it held a ping for 90 ms, and 100 for 25 ms at the same speed.
const QUEUE: u16 = 100;

impl Tun {
    /// Make the interface `name`, which goes away with this value. Needs `CAP_NET_ADMIN` and the
    /// kernel's `tun` driver.
    pub fn create(name: &str, mtu: u32) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .map_err(|e| io::Error::new(e.kind(), format!("/dev/net/tun: {e} (is the tun driver there?)")))?;
        let (name, udp) = sys::attach_tun(&file, name)?;
        let socket = sys::any_socket()?;
        let index = sys::index(&socket, &name)?;
        let tun = Self { file, name, udp, asks: Mutex::new(Asks { socket, index }) };
        tun.set_mtu(mtu)?;
        // a kernel that will not only makes a busy tunnel slower to answer
        let _ = sys::set_queue(&tun.name, QUEUE);
        Ok(tun)
    }

    /// The name the interface was made with.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the kernel takes many UDP datagrams as one frame here (Linux 6.2 and later): for
    /// [`crate::offload::Joiner::new`].
    pub fn joins_udp(&self) -> bool {
        self.udp
    }

    /// Change the interface's MTU.
    pub fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        sys::set_mtu(&self.name, mtu)
    }

    /// The interface's MTU now: anybody may change it, and rename it, and move it to another network
    /// namespace. To follow it there needs `CAP_SYS_ADMIN` and Linux 6.3 or so; without, an error.
    pub fn mtu(&self) -> io::Result<u32> {
        let name = sys::tun_name(&self.file)?;
        let mut asks = self.asks.lock().unwrap_or_else(PoisonError::into_inner);
        // its number can be another's where it went, so the name has to fit too
        if !sys::name_of(&asks.socket, asks.index).is_ok_and(|n| n == name) {
            let socket = sys::socket_beside(&self.file)?;
            let index = sys::index(&socket, &name)?;
            *asks = Asks { socket, index };
        }
        sys::mtu(&asks.socket, &name)
    }

    /// The next frame this host sends into the tunnel, for [`crate::offload::split`]: one packet or
    /// many. `WouldBlock` when there is none.
    pub fn read(&self, frame: &mut [u8]) -> io::Result<usize> {
        (&self.file).read(frame)
    }

    /// Hand this host a frame from the tunnel, made by a [`crate::offload::Joiner`].
    pub fn write(&self, frame: &[u8]) -> io::Result<()> {
        (&self.file).write(frame).map(drop)
    }
}

impl AsFd for Tun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// A tunnel's two sockets, IPv4 and IPv6, on one port.
#[derive(Debug)]
pub struct Sockets {
    v4: UdpSocket,
    /// Missing where the host has no IPv6.
    v6: Option<UdpSocket>,
    port: u16,
    mark: AtomicU32,
    /// How many runs to cut ourselves before the kernel is asked again to. Found out by trying.
    uncut: AtomicU32,
}

/// What one call received.
#[derive(Debug, Clone, Copy)]
pub struct Received {
    /// How many bytes, of all its datagrams together.
    pub len: usize,
    /// Each datagram's length; the last may be shorter.
    pub each: usize,
    /// Who sent them.
    pub from: SocketAddr,
}

/// The most datagrams [`Sockets::send`] takes, and the most bytes they may be together.
pub const MOST: usize = 64;
/// See [`MOST`].
pub const LONGEST: usize = 65_507;

/// After the kernel refused a run, for which there can be many reasons, some of them only one peer's.
const TRY_AGAIN: u32 = 1_000;
/// It does not know how.
const NEVER: u32 = u32::MAX;

/// How much each socket may hold for us, when we are slow or the other side is fast.
const SOCKET_BUFFER: i32 = 4 << 20;

impl Sockets {
    /// Listen on `port`, or on any free one for 0. `mark` goes on every datagram sent, so the host can
    /// route them outside the tunnel; 0 for none.
    pub fn bind(port: u16, mark: u32) -> io::Result<Self> {
        // a free port for IPv4 may be taken for IPv6: try another
        let mut tries = if port == 0 { 16 } else { 1 };
        loop {
            tries -= 1;
            let v4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
            let port = v4.local_addr()?.port();
            let v6 = match sys::bind_v6_only(port) {
                Ok(s) => Some(s),
                Err(e) if matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)) => None,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries > 0 => continue,
                Err(e) => return Err(e),
            };
            let s = Self { v4, v6, port, mark: AtomicU32::new(0), uncut: AtomicU32::new(0) };
            for socket in s.each() {
                socket.set_nonblocking(true)?;
                sys::enlarge_buffers(socket, SOCKET_BUFFER);
                sys::join_received(socket);
            }
            sys::ignore_path_mtu(&s.v4);
            s.set_mark(mark)?;
            return Ok(s);
        }
    }

    fn each(&self) -> impl Iterator<Item = &UdpSocket> {
        std::iter::once(&self.v4).chain(&self.v6)
    }

    /// The port both listen on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Change the mark on what is sent. Asking for the mark the sockets already carry asks the system
    /// nothing: new sockets carry 0, so a tunnel with no mark starts where marks can't be set at all
    /// (a container without the right to, qemu-user).
    pub fn set_mark(&self, mark: u32) -> io::Result<()> {
        if mark == self.mark() {
            return Ok(());
        }
        self.each().try_for_each(|s| sys::set_mark(s, mark))?;
        self.mark.store(mark, Relaxed);
        Ok(())
    }

    /// The mark on what is sent.
    pub fn mark(&self) -> u32 {
        self.mark.load(Relaxed)
    }

    /// Send datagrams of `each` bytes that stand end to end; the last may be shorter. At most [`MOST`]
    /// of them, and [`LONGEST`] bytes.
    pub fn send(&self, to: SocketAddr, datagrams: &[u8], each: usize) -> io::Result<()> {
        let socket = match to {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => self.v6.as_ref().ok_or(io::ErrorKind::Unsupported)?,
        };
        if datagrams.len() > each {
            match self.uncut.load(Relaxed) {
                0 => match sys::send_run(socket, to, datagrams, each).map_err(|e| (e.raw_os_error(), e)) {
                    // these datagrams are too long for the way there: each may still go, in fragments
                    Err((Some(libc::EMSGSIZE), _)) => {}
                    // a network card that cannot, or something about this address
                    Err((Some(libc::EIO | libc::EINVAL), _)) => self.uncut.store(TRY_AGAIN, Relaxed),
                    // an old kernel
                    Err((Some(libc::ENOPROTOOPT), _)) => self.uncut.store(NEVER, Relaxed),
                    done => return done.map_err(|(_, e)| e),
                },
                NEVER => {}
                // two threads at once may count one for both
                n => self.uncut.store(n - 1, Relaxed),
            }
        }
        // one refused says nothing of the next
        datagrams.chunks(each.max(1)).map(|d| socket.send_to(d, to).map(drop)).fold(Ok(()), Result::and)
    }

    /// How many sockets there are: what `which` of [`Self::receive`] may be.
    pub fn count(&self) -> usize {
        1 + usize::from(self.v6.is_some())
    }

    /// The next datagrams on socket `which`; `WouldBlock` when there are none.
    pub fn receive(&self, which: usize, datagrams: &mut [u8]) -> io::Result<Received> {
        match which {
            0 => sys::receive_run(&self.v4, datagrams),
            _ => sys::receive_run(self.v6.as_ref().ok_or(io::ErrorKind::WouldBlock)?, datagrams),
        }
    }

    /// What to wait on, in [`Self::receive`]'s order.
    pub fn as_fds(&self) -> [Option<BorrowedFd<'_>>; 2] {
        [Some(self.v4.as_fd()), self.v6.as_ref().map(AsFd::as_fd)]
    }
}

/// Wait until one of `fds` has something to read, or `at_most` has passed. Which have.
pub fn wait<const N: usize>(fds: [Option<BorrowedFd<'_>>; N], at_most: Option<Duration>) -> io::Result<[bool; N]> {
    sys::poll(fds, at_most)
}

/// For a program that has to tidy up: from here on, SIGTERM, SIGINT and SIGHUP do not kill it but make this
/// readable, for [`wait`]. Call it before starting threads.
pub fn told_to_end() -> io::Result<OwnedFd> {
    sys::told_to_end()
}

/// Whether an interface of that name exists.
pub fn interface_exists(name: &str) -> bool {
    !name.contains('/') && std::path::Path::new("/sys/class/net").join(name).exists()
}
