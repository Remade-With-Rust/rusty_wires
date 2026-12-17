//! The system calls, each behind a safe function.

use std::fs::File;
use std::io;
use std::mem;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::Duration;

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

/// An interface request for `name`, which must fit with its final zero.
fn request(name: &str) -> io::Result<libc::ifreq> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.bytes().any(|b| b == 0 || b == b'/' || b.is_ascii_whitespace()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{name:?} cannot name an interface")));
    }
    // SAFETY: ifreq is plain C data (a name and a union of integers, addresses and pointers), for
    // which all zeros is a valid value.
    let mut r: libc::ifreq = unsafe { mem::zeroed() };
    for (to, from) in r.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    Ok(r)
}

/// Make `file`, an open `/dev/net/tun`, the other end of interface `name`: IP packets, no header.
pub(crate) fn attach_tun(file: &File, name: &str) -> io::Result<String> {
    let mut r = request(name)?;
    r.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: the descriptor is open for as long as `file` is borrowed, and TUNSETIFF reads and
    // writes one ifreq, which `r` is.
    check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut r) })?;
    let len = r.ifr_name.iter().position(|c| *c == 0).unwrap_or(libc::IFNAMSIZ);
    Ok(r.ifr_name[..len].iter().map(|c| *c as u8 as char).collect())
}

/// Any socket will do to ask about an interface.
fn any_socket() -> io::Result<UdpSocket> {
    UdpSocket::bind(("127.0.0.1", 0))
}

pub(crate) fn set_mtu(name: &str, mtu: u32) -> io::Result<()> {
    let mut r = request(name)?;
    r.ifr_ifru.ifru_mtu = libc::c_int::try_from(mtu).map_err(|_| io::ErrorKind::InvalidInput)?;
    let s = any_socket()?;
    // SAFETY: the socket is open here, and SIOCSIFMTU reads one ifreq.
    check(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCSIFMTU as _, &mut r) }).map(drop)
}

pub(crate) fn mtu(name: &str) -> io::Result<u32> {
    let mut r = request(name)?;
    let s = any_socket()?;
    // SAFETY: the socket is open here, and SIOCGIFMTU writes one ifreq.
    check(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCGIFMTU as _, &mut r) })?;
    // SAFETY: after a successful SIOCGIFMTU the kernel has written the union's `ifru_mtu`.
    Ok(unsafe { r.ifr_ifru.ifru_mtu } as u32)
}

/// Set an integer socket option.
fn set_option(fd: &impl AsRawFd, level: libc::c_int, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: the descriptor is open while borrowed; the kernel reads `size_of::<c_int>()` bytes
    // from a live c_int.
    check(unsafe { libc::setsockopt(fd.as_raw_fd(), level, option, (&raw const value).cast(), mem::size_of::<libc::c_int>() as libc::socklen_t) }).map(drop)
}

/// A UDP socket on every IPv6 address and no IPv4 one, so that both can have the same port.
pub(crate) fn bind_v6_only(port: u16) -> io::Result<UdpSocket> {
    // SAFETY: takes and returns integers only.
    let fd = check(unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: the kernel just gave us this descriptor and nothing else holds it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    set_option(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    // SAFETY: sockaddr_in6 is plain C data, for which all zeros is valid (the address `::`).
    let mut a: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    a.sin6_port = port.to_be();
    // SAFETY: the kernel reads `size_of::<sockaddr_in6>()` bytes from a live sockaddr_in6.
    check(unsafe { libc::bind(fd.as_raw_fd(), (&raw const a).cast(), mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t) })?;
    Ok(UdpSocket::from(fd))
}

pub(crate) fn set_mark(s: &UdpSocket, mark: u32) -> io::Result<()> {
    set_option(s, libc::SOL_SOCKET, libc::SO_MARK, mark as libc::c_int)
}

/// Ask for larger buffers: past the system's limit if we may, up to it if not. Best effort.
pub(crate) fn enlarge_buffers(s: &UdpSocket, bytes: i32) {
    for (force, ask) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
        if set_option(s, libc::SOL_SOCKET, force, bytes).is_err() {
            let _ = set_option(s, libc::SOL_SOCKET, ask, bytes);
        }
    }
}

pub(crate) fn poll(fds: &[BorrowedFd<'_>], at_most: Option<Duration>) -> io::Result<Vec<bool>> {
    let mut all: Vec<libc::pollfd> = fds.iter().map(|f| libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
    // rounded up, so a wait never ends just before the time it was for
    let ms = at_most.map_or(-1, |d| libc::c_int::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX));
    // SAFETY: `all` is a live array of `all.len()` pollfd, whose descriptors are borrowed and so open.
    match check(unsafe { libc::poll(all.as_mut_ptr(), all.len() as libc::nfds_t, ms) }) {
        Ok(_) => Ok(all.iter().map(|f| f.revents != 0).collect()),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(vec![false; fds.len()]),
        Err(e) => Err(e),
    }
}
