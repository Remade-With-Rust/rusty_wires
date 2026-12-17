//! The interface and the sockets.

use std::fs::{File, OpenOptions};
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

use crate::sys;

/// A network interface whose other end is this program.
#[derive(Debug)]
pub struct Tun {
    file: File,
    name: String,
}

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
        let name = sys::attach_tun(&file, name)?;
        let tun = Self { file, name };
        tun.set_mtu(mtu)?;
        Ok(tun)
    }

    /// The interface's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Change the interface's MTU.
    pub fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        sys::set_mtu(&self.name, mtu)
    }

    /// The interface's MTU now: anybody may change it.
    pub fn mtu(&self) -> io::Result<u32> {
        sys::mtu(&self.name)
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
    /// Whether the kernel cuts a run of datagrams for us. Found out by trying.
    cuts: Cell<bool>,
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

/// Datagrams of one length to one address, sent in one call. The last may be shorter.
#[derive(Debug, Default)]
pub struct Batch {
    to: Option<SocketAddr>,
    each: usize,
    datagrams: Vec<u8>,
    count: usize,
}

/// The most datagrams the kernel cuts one send into, and the most bytes one send holds.
const MOST: usize = 64;
const LONGEST: usize = 65_507;

impl Batch {
    /// Add a datagram, sending what is there first if it does not belong with it.
    pub fn push(&mut self, sockets: &Sockets, to: SocketAddr, datagram: &[u8]) {
        let fits = self.to == Some(to) && self.count < MOST && datagram.len() <= self.each && self.datagrams.len() + datagram.len() <= LONGEST;
        if !fits {
            self.send(sockets);
            (self.to, self.each) = (Some(to), datagram.len());
        }
        self.datagrams.extend_from_slice(datagram);
        self.count += 1;
        if datagram.len() < self.each {
            // a short one ends the run
            self.send(sockets);
        }
    }

    /// Send what is there. What the network will not take is lost, like any other datagram.
    pub fn send(&mut self, sockets: &Sockets) {
        if let Some(to) = self.to.take() {
            let _ = sockets.send(to, &self.datagrams, self.each);
        }
        self.datagrams.clear();
        self.count = 0;
    }
}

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
            let s = Self { v4, v6, port, cuts: Cell::new(true) };
            for socket in s.each() {
                socket.set_nonblocking(true)?;
                sys::enlarge_buffers(socket, SOCKET_BUFFER);
                sys::join_received(socket);
            }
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

    /// Change the mark on what is sent.
    pub fn set_mark(&self, mark: u32) -> io::Result<()> {
        self.each().try_for_each(|s| sys::set_mark(s, mark))
    }

    /// Send datagrams of `each` bytes that stand end to end; the last may be shorter.
    fn send(&self, to: SocketAddr, datagrams: &[u8], each: usize) -> io::Result<()> {
        let socket = match to {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => self.v6.as_ref().ok_or(io::ErrorKind::Unsupported)?,
        };
        if datagrams.len() > each && self.cuts.get() {
            match sys::send_run(socket, to, datagrams, each) {
                // an old kernel, or a network card that cannot: one at a time then, from now on
                Err(e) if matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT)) => self.cuts.set(false),
                done => return done,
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

/// Whether an interface of that name exists.
pub fn interface_exists(name: &str) -> bool {
    !name.contains('/') && std::path::Path::new("/sys/class/net").join(name).exists()
}
