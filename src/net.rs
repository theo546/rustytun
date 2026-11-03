//! Sockets and interfaces: raw sockets to send segments, TCP sockets that keep their
//! ports for the tunnels, and the interfaces the programs run on.

use std::ffi::CString;
use std::io;
use std::mem::zeroed;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

fn check(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn socket(domain: libc::c_int, kind: libc::c_int, protocol: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: no pointers; the descriptor is ours.
    let fd = check(unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, protocol) })?;
    // SAFETY: a descriptor the kernel just made.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn setsockopt<T>(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` is the option's type, valid for the call.
    check(unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            ptr::from_ref(value).cast(),
            size_of::<T>() as _,
        )
    })
    .map(drop)
}

/// The C form of an address.
pub fn sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: all zeros is a valid sockaddr_storage.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: sockaddr_storage is large and aligned enough for any address.
            let sin = unsafe { &mut *ptr::from_mut(&mut storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v6) => {
            // SAFETY: as above.
            let sin6 = unsafe { &mut *ptr::from_mut(&mut storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

fn from_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says what the storage holds.
            let sin = unsafe { &*ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
            let ip = IpAddr::from(sin.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::new(ip, u16::from_be(sin.sin_port)))
        }
        libc::AF_INET6 => {
            // SAFETY: as above.
            let sin6 = unsafe { &*ptr::from_ref(storage).cast::<libc::sockaddr_in6>() };
            let ip = IpAddr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::new(ip, u16::from_be(sin6.sin6_port)))
        }
        _ => None,
    }
}

fn local_addr(fd: RawFd) -> io::Result<SocketAddr> {
    // SAFETY: all zeros is a valid sockaddr_storage.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `storage` and `len` are valid out-pointers of the right size.
    check(unsafe { libc::getsockname(fd, ptr::from_mut(&mut storage).cast(), &raw mut len) })?;
    from_sockaddr(&storage).ok_or_else(|| io::Error::other("unexpected address family"))
}

fn domain(ip: IpAddr) -> libc::c_int {
    if ip.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    }
}

/// Raw sockets that send IP packets as given, and receive nothing.
pub struct Raw {
    v4: OwnedFd,
    v6: Option<OwnedFd>,
}

impl Raw {
    /// Their packets carry `mark`, for hosts that route by it.
    pub fn new(mark: u32) -> io::Result<Self> {
        let open = |domain| {
            let fd = socket(domain, libc::SOCK_RAW, libc::IPPROTO_RAW)?;
            if mark != 0 {
                setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, &mark)?;
            }
            Ok::<_, io::Error>(fd)
        };
        Ok(Self {
            v4: open(libc::AF_INET)?,
            // Hosts without IPv6 still tunnel over IPv4.
            v6: open(libc::AF_INET6).ok(),
        })
    }

    pub fn send(&self, packet: &[u8], to: IpAddr) -> io::Result<()> {
        let fd = match to {
            IpAddr::V4(_) => &self.v4,
            IpAddr::V6(_) => self.v6.as_ref().ok_or(io::ErrorKind::Unsupported)?,
        };
        // Raw sockets take no port.
        let (addr, len) = sockaddr(SocketAddr::new(to, 0));
        // SAFETY: `packet` and `addr` are valid for the call.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_DONTWAIT,
                ptr::from_ref(&addr).cast(),
                len,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// A TCP socket bound to `addr`, never listening, never connected: its port is the
/// tunnel's, and no other socket of the host gets it meanwhile. Port 0 takes any
/// free one, which `local_addr` tells.
pub fn reserve(addr: SocketAddr) -> io::Result<(OwnedFd, u16)> {
    let fd = socket(domain(addr.ip()), libc::SOCK_STREAM, 0)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        // Both families, where the host allows it.
        setsockopt(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &0)?;
    }
    let (storage, len) = sockaddr(addr);
    // SAFETY: `storage` holds an address of `len` bytes.
    check(unsafe { libc::bind(fd.as_raw_fd(), ptr::from_ref(&storage).cast(), len) })?;
    let port = local_addr(fd.as_raw_fd())?.port();
    Ok((fd, port))
}

/// The address this host sends from to reach `to`, as the routing tables say for
/// packets with `mark`.
pub fn source_for(to: SocketAddr, mark: u32) -> io::Result<IpAddr> {
    let fd = socket(domain(to.ip()), libc::SOCK_DGRAM, 0)?;
    if mark != 0 {
        setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, &mark)?;
    }
    let (storage, len) = sockaddr(to);
    // SAFETY: `storage` holds an address of `len` bytes.
    check(unsafe { libc::connect(fd.as_raw_fd(), ptr::from_ref(&storage).cast(), len) })?;
    Ok(local_addr(fd.as_raw_fd())?.ip())
}

/// The index of interface `name`, which must be Ethernet: the programs expect its
/// header.
pub fn interface(name: &str) -> io::Result<u32> {
    let kind = std::fs::read_to_string(format!("/sys/class/net/{name}/type"))
        .map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))?;
    // ARPHRD_ETHER
    if kind.trim() != "1" {
        return Err(io::Error::other(format!(
            "{name} is not an Ethernet interface"
        )));
    }
    let cname = CString::new(name).map_err(|_| io::Error::other("interface name"))?;
    // SAFETY: a valid C string.
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(index)
}

pub fn mtu(name: &str) -> io::Result<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/mtu"))?
        .trim()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "MTU"))
}

/// The interfaces of the default routes, IPv4 and IPv6.
pub fn default_interfaces() -> Vec<String> {
    let mut found = Vec::new();
    // The interface, its destination second and its mask eighth: both zero.
    if let Ok(table) = std::fs::read_to_string("/proc/net/route") {
        for line in table.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() > 7 && fields[1] == "00000000" && fields[7] == "00000000" {
                found.push(fields[0].to_owned());
            }
        }
    }
    // Destination and its prefix length first, the interface last.
    if let Ok(table) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for line in table.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() == 10 && fields[0].bytes().all(|b| b == b'0') && fields[1] == "00" {
                found.push(fields[9].to_owned());
            }
        }
    }
    found.retain(|name| name != "lo");
    found.sort();
    found.dedup();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_convert_both_ways() {
        for addr in ["192.0.2.1:51820", "[2001:db8::7]:443"] {
            let addr: SocketAddr = addr.parse().unwrap();
            assert_eq!(from_sockaddr(&sockaddr(addr).0), Some(addr));
        }
    }

    #[cfg_attr(miri, ignore = "system calls")]
    #[test]
    fn a_reserved_port_stays_taken() {
        let (_fd, port) = reserve("127.0.0.1:0".parse().unwrap()).unwrap();
        assert_ne!(port, 0);
        let again = reserve(SocketAddr::new([127, 0, 0, 1].into(), port));
        assert_eq!(again.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    #[cfg_attr(miri, ignore = "system calls")]
    #[test]
    fn loopback_is_reached_from_loopback() {
        let to = "127.0.0.1:9".parse().unwrap();
        assert_eq!(source_for(to, 0).unwrap(), IpAddr::from([127, 0, 0, 1]));
    }
}
