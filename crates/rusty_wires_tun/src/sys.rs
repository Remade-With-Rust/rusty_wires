//! The system calls, each behind a safe function.

use std::fs::File;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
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

// What a tunnel can take (linux/if_tun.h): packets whose checksum is still to do, and TCP and UDP
// not yet cut, with or without congestion marks.
const CHECKSUM: libc::c_ulong = 0x01;
const TCP: libc::c_ulong = 0x02 | 0x04 | 0x08;
const UDP: libc::c_ulong = 0x20 | 0x40;

/// Make `file`, an open `/dev/net/tun`, the other end of interface `name`: IP packets, each after the
/// note of [`crate::offload`]. Its name, and whether it takes UDP that is not yet cut.
pub(crate) fn attach_tun(file: &File, name: &str) -> io::Result<(String, bool)> {
    let mut r = request(name)?;
    r.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as libc::c_short;
    // SAFETY: the descriptor is open for as long as `file` is borrowed, and TUNSETIFF reads and
    // writes one ifreq, which `r` is.
    check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut r) })?;
    // the most first; a kernel that takes none of them gives whole packets, with an empty note
    let mut udp = false;
    for offer in [CHECKSUM | TCP | UDP, CHECKSUM | TCP] {
        // SAFETY: the descriptor is open, and TUNSETOFFLOAD takes its argument as a number.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETOFFLOAD as _, offer) } == 0 {
            udp = offer & UDP != 0;
            break;
        }
    }
    Ok((name_in(&r), udp))
}

/// Any socket will do to ask about an interface. It has no address: a network namespace whose loopback
/// is down has none to give.
pub(crate) fn any_socket() -> io::Result<OwnedFd> {
    // SAFETY: socket takes three numbers.
    let fd = check(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: the kernel has just made this descriptor, for this program alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn set_mtu(name: &str, mtu: u32) -> io::Result<()> {
    let mut r = request(name)?;
    r.ifr_ifru.ifru_mtu = libc::c_int::try_from(mtu).map_err(|_| io::ErrorKind::InvalidInput)?;
    let s = any_socket()?;
    // SAFETY: the socket is open here, and SIOCSIFMTU reads one ifreq.
    check(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCSIFMTU as _, &mut r) }).map(drop)
}

/// How many frames may wait on the interface for this program to read them.
pub(crate) fn set_queue(name: &str, frames: u16) -> io::Result<()> {
    let mut r = request(name)?;
    // the kernel calls it `ifr_qlen`: the same int of the union as the metric
    r.ifr_ifru.ifru_metric = frames.into();
    let s = any_socket()?;
    // SAFETY: the socket is open here, and SIOCSIFTXQLEN reads one ifreq.
    check(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCSIFTXQLEN as _, &mut r) }).map(drop)
}

fn name_in(r: &libc::ifreq) -> String {
    let len = r.ifr_name.iter().position(|c| *c == 0).unwrap_or(libc::IFNAMSIZ);
    r.ifr_name[..len].iter().map(|c| *c as u8 as char).collect()
}

/// What the interface at the other end of `file` is called now, in whatever network namespace it is.
pub(crate) fn tun_name(file: &File) -> io::Result<String> {
    // SAFETY: as in `request`.
    let mut r: libc::ifreq = unsafe { mem::zeroed() };
    // SAFETY: the descriptor is open for as long as `file` is borrowed, and TUNGETIFF writes one ifreq.
    check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETIFF as _, &mut r) })?;
    Ok(name_in(&r))
}

/// A socket in the network namespace the interface at the other end of `file` is in now. Needs
/// `CAP_SYS_ADMIN` if that is not this program's own, and Linux 6.3 or so.
pub(crate) fn socket_beside(file: &File) -> io::Result<OwnedFd> {
    // SAFETY: the descriptor is open for as long as `file` is borrowed, and TUNGETDEVNETNS takes nothing.
    let ns = check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETDEVNETNS as _) })?;
    // SAFETY: the kernel has just made this descriptor, for this program alone.
    let ns = unsafe { OwnedFd::from_raw_fd(ns) };
    // a thread that ends here: the rest of the program stays where it is
    let there = std::thread::Builder::new().name("beside".into()).spawn(move || {
        // SAFETY: the descriptor is open, and only this thread changes its namespace.
        check(unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) })?;
        any_socket()
    })?;
    there.join().unwrap_or_else(|_| Err(io::ErrorKind::Other.into()))
}

/// The number of the interface `name` where `s` is.
pub(crate) fn index(s: &OwnedFd, name: &str) -> io::Result<libc::c_int> {
    let mut r = request(name)?;
    // SAFETY: the socket is open while borrowed, and SIOCGIFINDEX writes one ifreq.
    check(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCGIFINDEX as _, &mut r) })?;
    // SAFETY: after a successful SIOCGIFINDEX the kernel has written the union's `ifru_ifindex`.
    Ok(unsafe { r.ifr_ifru.ifru_ifindex })
}

/// What interface `index` is called where `s` is. The one question that costs nothing if there is none:
/// asked for a name it does not have, the kernel starts `modprobe` to find a driver, and the caller waits.
pub(crate) fn name_of(s: &OwnedFd, index: libc::c_int) -> io::Result<String> {
    // SAFETY: as in `request`.
    let mut r: libc::ifreq = unsafe { mem::zeroed() };
    r.ifr_ifru.ifru_ifindex = index;
    // SAFETY: the socket is open while borrowed, and SIOCGIFNAME reads and writes one ifreq.
    check(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCGIFNAME as _, &mut r) })?;
    Ok(name_in(&r))
}

/// The MTU of interface `name` where `s` is.
pub(crate) fn mtu(s: &OwnedFd, name: &str) -> io::Result<u32> {
    let mut r = request(name)?;
    // SAFETY: the socket is open while borrowed, and SIOCGIFMTU writes one ifreq.
    check(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCGIFMTU as _, &mut r) })?;
    // SAFETY: after a successful SIOCGIFMTU the kernel has written the union's `ifru_mtu`.
    Ok(unsafe { r.ifr_ifru.ifru_mtu } as u32)
}

/// From here on, being told to end (SIGTERM, SIGINT, SIGHUP) makes this descriptor readable instead. For
/// this thread and those it starts later.
pub(crate) fn told_to_end() -> io::Result<OwnedFd> {
    // SAFETY: sigset_t is plain C data, and sigemptyset sets all of it.
    let mut set: libc::sigset_t = unsafe { mem::zeroed() };
    // SAFETY: the set is a live one, and the signals are real.
    unsafe {
        libc::sigemptyset(&mut set);
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
    }
    // SAFETY: the set is live, and the old one is not asked for. It returns the error itself.
    let e = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if e != 0 {
        return Err(io::Error::from_raw_os_error(e));
    }
    // SAFETY: the set is live, and -1 asks for a new descriptor.
    let fd = check(unsafe { libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) })?;
    // SAFETY: the kernel has just made this descriptor, for this program alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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

/// Ask for datagrams of one sender that came together to be given together. Best effort.
pub(crate) fn join_received(s: &UdpSocket) {
    let _ = set_option(s, libc::SOL_UDP, libc::UDP_GRO, 1);
}

/// Send as large as the interface allows and let routers on the way cut it. Otherwise an ICMP message, which
/// anybody can forge, decides how long our datagrams may be. IPv4 only: IPv6 routers do not cut. Best effort.
pub(crate) fn ignore_path_mtu(s: &UdpSocket) {
    let _ = set_option(s, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_OMIT);
}

/// Space for one control message of up to eight bytes, aligned for its header.
type Control = [u64; 4];

/// An address as the kernel takes it, and its length.
fn to_kernel(a: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is plain C data, for which all zeros is valid.
    let mut s: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let len = match a {
        SocketAddr::V4(a) => {
            let v4 = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_storage is as large and as aligned as every sockaddr.
            unsafe { (&raw mut s).cast::<libc::sockaddr_in>().write(v4) };
            mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            let v6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: a.flowinfo(),
                sin6_addr: libc::in6_addr { s6_addr: a.ip().octets() },
                sin6_scope_id: a.scope_id(),
            };
            // SAFETY: as above.
            unsafe { (&raw mut s).cast::<libc::sockaddr_in6>().write(v6) };
            mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (s, len as libc::socklen_t)
}

fn from_kernel(s: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
    match libc::c_int::from(s.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says which sockaddr this is, and the storage holds any of them.
            let a = unsafe { (&raw const *s).cast::<libc::sockaddr_in>().read() };
            Ok(SocketAddrV4::new(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()), u16::from_be(a.sin_port)).into())
        }
        libc::AF_INET6 => {
            // SAFETY: as above.
            let a = unsafe { (&raw const *s).cast::<libc::sockaddr_in6>().read() };
            Ok(SocketAddrV6::new(Ipv6Addr::from(a.sin6_addr.s6_addr), u16::from_be(a.sin6_port), a.sin6_flowinfo, a.sin6_scope_id).into())
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Send `data` as datagrams of `each` bytes, the last perhaps shorter, in one call.
pub(crate) fn send_run(s: &UdpSocket, to: SocketAddr, data: &[u8], each: usize) -> io::Result<()> {
    let each = u16::try_from(each).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let (mut name, name_len) = to_kernel(to);
    let mut control: Control = [0; 4];
    let mut part = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
    // SAFETY: msghdr is plain C data, for which all zeros is valid.
    let mut m: libc::msghdr = unsafe { mem::zeroed() };
    m.msg_name = (&raw mut name).cast();
    m.msg_namelen = name_len;
    m.msg_iov = &raw mut part;
    m.msg_iovlen = 1;
    m.msg_control = control.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE and CMSG_LEN only compute. CMSG_FIRSTHDR gives the start of `control`, which
    // is aligned for a header and has room for one with the two bytes written after it.
    unsafe {
        m.msg_controllen = libc::CMSG_SPACE(2) as _;
        let c = libc::CMSG_FIRSTHDR(&raw const m);
        (*c).cmsg_level = libc::SOL_UDP;
        (*c).cmsg_type = libc::UDP_SEGMENT;
        (*c).cmsg_len = libc::CMSG_LEN(2) as _;
        libc::CMSG_DATA(c).cast::<u16>().write_unaligned(each);
    }
    // SAFETY: every pointer in `m` is to a live local or to `data`, which sendmsg only reads.
    if unsafe { libc::sendmsg(s.as_raw_fd(), &raw const m, 0) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Receive one datagram, or several of one sender and length end to end.
pub(crate) fn receive_run(s: &UdpSocket, into: &mut [u8]) -> io::Result<crate::Received> {
    // SAFETY: sockaddr_storage and msghdr are plain C data, for which all zeros is valid.
    let (mut name, mut m): (libc::sockaddr_storage, libc::msghdr) = unsafe { (mem::zeroed(), mem::zeroed()) };
    let mut control: Control = [0; 4];
    let mut part = libc::iovec { iov_base: into.as_mut_ptr().cast(), iov_len: into.len() };
    m.msg_name = (&raw mut name).cast();
    m.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    m.msg_iov = &raw mut part;
    m.msg_iovlen = 1;
    m.msg_control = control.as_mut_ptr().cast();
    m.msg_controllen = mem::size_of::<Control>() as _;
    // SAFETY: every pointer in `m` is to a live local or to `into`, each with its true length.
    let n = unsafe { libc::recvmsg(s.as_raw_fd(), &raw mut m, 0) };
    let len = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    let mut each = len;
    // SAFETY: after a successful recvmsg `m` describes the control messages the kernel wrote into
    // `control`, and these macros walk them within its length. UDP_GRO's data is a c_int.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&raw const m);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_UDP && (*c).cmsg_type == libc::UDP_GRO {
                each = usize::try_from(libc::CMSG_DATA(c).cast::<libc::c_int>().read_unaligned()).unwrap_or(len);
            }
            c = libc::CMSG_NXTHDR(&raw const m, c);
        }
    }
    Ok(crate::Received { len, each: each.max(1), from: from_kernel(&name)? })
}

pub(crate) fn poll<const N: usize>(fds: [Option<BorrowedFd<'_>>; N], at_most: Option<Duration>) -> io::Result<[bool; N]> {
    // a negative descriptor is one poll passes over
    let mut all = fds.map(|f| libc::pollfd { fd: f.map_or(-1, |f| f.as_raw_fd()), events: libc::POLLIN, revents: 0 });
    // rounded up, so a wait never ends just before the time it was for
    let ms = at_most.map_or(-1, |d| libc::c_int::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX));
    // SAFETY: `all` is a live array of N pollfd, whose descriptors are borrowed and so open.
    match check(unsafe { libc::poll(all.as_mut_ptr(), N as libc::nfds_t, ms) }) {
        Ok(_) => Ok(all.map(|f| f.revents != 0)),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok([false; N]),
        Err(e) => Err(e),
    }
}
