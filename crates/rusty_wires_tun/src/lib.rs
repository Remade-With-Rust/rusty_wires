//! The Linux side of a tunnel: its network interface, the marked UDP sockets its datagrams travel
//! on, and waiting for either. This is the one crate with `unsafe` in it, for the system calls the
//! standard library does not offer; each is behind a safe function that owns what it touches.

#![deny(missing_docs, unsafe_op_in_unsafe_fn)]
#![cfg(target_os = "linux")]

mod sys;

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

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

    /// The next packet this host sends into the tunnel; `WouldBlock` when there is none.
    pub fn read(&self, packet: &mut [u8]) -> io::Result<usize> {
        (&self.file).read(packet)
    }

    /// Hand this host a packet from the tunnel.
    pub fn write(&self, packet: &[u8]) -> io::Result<()> {
        (&self.file).write(packet).map(drop)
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
            let s = Self { v4, v6, port };
            for socket in s.each() {
                socket.set_nonblocking(true)?;
                sys::enlarge_buffers(socket, SOCKET_BUFFER);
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

    /// Send a datagram. One the network will not take is lost, like any other.
    pub fn send(&self, to: SocketAddr, datagram: &[u8]) -> io::Result<()> {
        let socket = match to {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => self.v6.as_ref().ok_or(io::ErrorKind::Unsupported)?,
        };
        socket.send_to(datagram, to).map(drop)
    }

    /// The next datagram on either socket; `WouldBlock` when there is none.
    pub fn receive(&self, datagram: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut last = io::ErrorKind::WouldBlock.into();
        for s in self.each() {
            match s.recv_from(datagram) {
                Ok(got) => return Ok(got),
                // an earlier send that bounced is told here: it says nothing about this socket
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// What to wait on.
    pub fn as_fds(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.each().map(AsFd::as_fd)
    }
}

/// Wait until one of `fds` has something to read, or `at_most` has passed. Which have.
pub fn wait(fds: &[BorrowedFd<'_>], at_most: Option<Duration>) -> io::Result<Vec<bool>> {
    sys::poll(fds, at_most)
}

/// Whether an interface of that name exists.
pub fn interface_exists(name: &str) -> bool {
    !name.contains('/') && std::path::Path::new("/sys/class/net").join(name).exists()
}
