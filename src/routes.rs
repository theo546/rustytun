//! The interfaces of the main table's default routes, read from rtnetlink: those the
//! host reaches the internet through. Default routes of other tables, which policy
//! routing gives to other traffic such as a VPN's, are left out; `/proc/net/ipv6_route`
//! shows those of all tables without telling which, hence netlink.

use std::collections::HashMap;
use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

// From linux/rtnetlink.h and linux/nexthop.h, which libc does not all cover.
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_GETNEXTHOP: u16 = 106;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300;
const RTA_OIF: u16 = 4;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_NH_ID: u16 = 30;
const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_OIF: u16 = 5;
const RT_TABLE_MAIN: u32 = 254;
const RTN_UNICAST: u8 = 1;
/// Of `struct nlmsghdr`, `struct rtmsg` and `struct nhmsg`.
const NLMSG_HDRLEN: usize = 16;
const RTMSG_LEN: usize = 12;
const NHMSG_LEN: usize = 8;
/// Attribute types carry two flags in their high bits.
const NLA_TYPE_MASK: u16 = 0x3fff;

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The messages of a netlink datagram, as their type and payload.
fn messages(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = u32_at(bytes, 0)? as usize;
        let kind = u16_at(bytes, 4)?;
        let payload = bytes.get(NLMSG_HDRLEN..len)?;
        bytes = bytes.get(align4(len)..).unwrap_or_default();
        Some((kind, payload))
    })
}

/// The attributes of a message, after its fixed part, as their type and data.
fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16_at(bytes, 0)?);
        let kind = u16_at(bytes, 2)? & NLA_TYPE_MASK;
        let data = bytes.get(4..len)?;
        bytes = bytes.get(align4(len)..).unwrap_or_default();
        Some((kind, data))
    })
}

/// What a route message says of a default unicast route of the main table: its
/// output interfaces, and the nexthop object it uses, if any.
#[derive(Debug, Default, PartialEq)]
struct Route {
    interfaces: Vec<u32>,
    nexthop: Option<u32>,
}

fn default_route(payload: &[u8]) -> Option<Route> {
    let fixed = payload.get(..RTMSG_LEN)?;
    let (dst_len, table, kind) = (fixed[1], fixed[4], fixed[7]);
    if dst_len != 0 || kind != RTN_UNICAST {
        return None;
    }
    // A table above 255 is only in its attribute.
    let mut table = u32::from(table);
    let mut route = Route::default();
    for (kind, data) in attributes(&payload[RTMSG_LEN..]) {
        match kind {
            RTA_TABLE => table = u32_at(data, 0)?,
            RTA_OIF => route.interfaces.push(u32_at(data, 0)?),
            RTA_NH_ID => route.nexthop = Some(u32_at(data, 0)?),
            RTA_MULTIPATH => {
                // struct rtnexthop: its length first, its interface 4 bytes in.
                let mut hops = data;
                while let (Some(len), Some(index)) = (u16_at(hops, 0), u32_at(hops, 4)) {
                    route.interfaces.push(index);
                    hops = hops
                        .get(align4(usize::from(len).max(8))..)
                        .unwrap_or_default();
                }
            }
            _ => {}
        }
    }
    (table == RT_TABLE_MAIN).then_some(route)
}

/// A nexthop object: through an interface, or a group of others.
#[derive(Debug, PartialEq)]
enum Nexthop {
    Interface(u32),
    Group(Vec<u32>),
}

fn nexthop(payload: &[u8]) -> Option<(u32, Nexthop)> {
    let (mut id, mut found) = (None, None);
    for (kind, data) in attributes(payload.get(NHMSG_LEN..)?) {
        match kind {
            NHA_ID => id = u32_at(data, 0),
            NHA_OIF => found = Some(Nexthop::Interface(u32_at(data, 0)?)),
            // struct nexthop_grp: an id, then 4 bytes of weight.
            NHA_GROUP => {
                let (members, _) = data.as_chunks::<8>();
                let ids = members.iter().filter_map(|member| u32_at(member, 0));
                found = Some(Nexthop::Group(ids.collect()));
            }
            _ => {}
        }
    }
    Some((id?, found?))
}

/// The interfaces of nexthop `id`. Groups only hold plain nexthops, which bounds the
/// depth.
fn resolve(id: u32, nexthops: &HashMap<u32, Nexthop>, depth: u32) -> Vec<u32> {
    match nexthops.get(&id) {
        Some(Nexthop::Interface(index)) => vec![*index],
        Some(Nexthop::Group(members)) if depth < 2 => members
            .iter()
            .flat_map(|member| resolve(*member, nexthops, depth + 1))
            .collect(),
        _ => Vec::new(),
    }
}

/// A netlink socket of the routing family.
struct Netlink(OwnedFd);

impl Netlink {
    fn open() -> io::Result<Self> {
        // SAFETY: no pointers; the descriptor is ours.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor the kernel just made.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// The payloads of the messages of type `reply` that a dump of `request`, whose
    /// fixed part is `header`, answers with.
    fn dump(&self, request: u16, header: &[u8], reply: u16) -> io::Result<Vec<Vec<u8>>> {
        let mut message = Vec::with_capacity(NLMSG_HDRLEN + header.len());
        message.extend(((NLMSG_HDRLEN + header.len()) as u32).to_ne_bytes());
        message.extend(request.to_ne_bytes());
        message.extend((NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        // Sequence number and port: the kernel answers whatever this socket sends.
        message.extend([0; 8]);
        message.extend(header);
        // SAFETY: `message` is valid for its length; netlink sends to the kernel.
        let sent = unsafe {
            libc::send(
                self.0.as_raw_fd(),
                message.as_ptr().cast(),
                message.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut found = Vec::new();
        // Dumps come in datagrams of at most 32 KiB.
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: `buf` is valid for its length.
            let len =
                unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if len < 0 {
                return Err(io::Error::last_os_error());
            }
            for (kind, payload) in messages(&buf[..len as usize]) {
                match kind {
                    NLMSG_DONE => return Ok(found),
                    NLMSG_ERROR => {
                        let code = u32_at(payload, 0).unwrap_or(0) as i32;
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                    }
                    _ if kind == reply => found.push(payload.to_vec()),
                    _ => {}
                }
            }
        }
    }
}

/// The name of interface `index`, which musl asks through an AF_UNIX socket.
fn name(index: u32) -> io::Result<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` holds IF_NAMESIZE bytes, as the call needs.
    let name = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if name.is_null() {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("interface {index}: {e}")));
    }
    // SAFETY: if_indextoname wrote a C string into `buf`.
    let name = unsafe { CStr::from_ptr(buf.as_ptr()) };
    Ok(name.to_string_lossy().into_owned())
}

/// The interfaces of the main table's default routes, IPv4 and IPv6, but `lo`.
pub fn default_interfaces() -> io::Result<Vec<String>> {
    let netlink = Netlink::open()?;
    // Both families: rtm_family AF_UNSPEC, the rest of struct rtmsg zero.
    let routes = netlink.dump(RTM_GETROUTE, &[0; RTMSG_LEN], RTM_NEWROUTE)?;
    let (mut indexes, mut ids) = (Vec::new(), Vec::new());
    for route in routes.iter().filter_map(|payload| default_route(payload)) {
        // Routes using a nexthop object only name it when nexthop_compat_mode is 0.
        match (route.interfaces.is_empty(), route.nexthop) {
            (true, Some(id)) => ids.push(id),
            _ => indexes.extend(route.interfaces),
        }
    }
    if !ids.is_empty() {
        let objects = netlink.dump(RTM_GETNEXTHOP, &[0; NHMSG_LEN], RTM_NEWNEXTHOP)?;
        let nexthops: HashMap<_, _> = objects
            .iter()
            .filter_map(|payload| nexthop(payload))
            .collect();
        for id in ids {
            indexes.extend(resolve(id, &nexthops, 0));
        }
    }
    let mut names = indexes
        .into_iter()
        .map(name)
        .collect::<io::Result<Vec<_>>>()?;
    names.retain(|name| name != "lo");
    names.sort();
    names.dedup();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend((4 + data.len() as u16).to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(data);
        bytes.resize(align4(bytes.len()), 0);
        bytes
    }

    /// The payload of a route message to prefix length `dst_len`, of `kind`, in
    /// `table`, with `attributes`.
    fn route(dst_len: u8, table: u8, kind: u8, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![10, dst_len, 0, 0, table, 3, 0, kind, 0, 0, 0, 0];
        bytes.extend(attributes.concat());
        bytes
    }

    fn oif(index: u32) -> Vec<u8> {
        attribute(RTA_OIF, &index.to_ne_bytes())
    }

    #[test]
    fn only_the_main_tables_default_unicast_routes_count() {
        let main = route(0, 254, RTN_UNICAST, &[oif(2)]);
        assert_eq!(
            default_route(&main),
            Some(Route {
                interfaces: vec![2],
                nexthop: None
            })
        );
        // A VPN's, by policy, in table 242.
        assert_eq!(default_route(&route(0, 242, RTN_UNICAST, &[oif(9)])), None);
        // Not a default route.
        assert_eq!(default_route(&route(24, 254, RTN_UNICAST, &[oif(2)])), None);
        // RTN_UNREACHABLE.
        assert_eq!(default_route(&route(0, 254, 7, &[])), None);
        // The attribute tells the table, such as one above 255 (RT_TABLE_COMPAT).
        let table = |id: u32| attribute(RTA_TABLE, &id.to_ne_bytes());
        assert_eq!(
            default_route(&route(0, 252, RTN_UNICAST, &[table(1000), oif(9)])),
            None
        );
        let main = route(0, 252, RTN_UNICAST, &[table(254), oif(3)]);
        assert_eq!(default_route(&main).unwrap().interfaces, [3]);
    }

    #[test]
    fn multipath_routes_give_each_interface() {
        let mut hops = Vec::new();
        for index in [4u32, 5] {
            // struct rtnexthop, then an RTA_GATEWAY of its own.
            hops.extend(16u16.to_ne_bytes());
            hops.extend([0, 0]);
            hops.extend(index.to_ne_bytes());
            hops.extend(attribute(5, &[192, 0, 2, 1]));
        }
        let payload = route(0, 254, RTN_UNICAST, &[attribute(RTA_MULTIPATH, &hops)]);
        assert_eq!(default_route(&payload).unwrap().interfaces, [4, 5]);
    }

    #[test]
    fn nexthop_objects_resolve_to_their_interfaces() {
        let payload = route(
            0,
            254,
            RTN_UNICAST,
            &[attribute(RTA_NH_ID, &7u32.to_ne_bytes())],
        );
        assert_eq!(
            default_route(&payload),
            Some(Route {
                interfaces: vec![],
                nexthop: Some(7)
            })
        );

        let object = |attributes: &[Vec<u8>]| [vec![0; NHMSG_LEN], attributes.concat()].concat();
        let id = |id: u32| attribute(NHA_ID, &id.to_ne_bytes());
        let single = object(&[id(1), attribute(NHA_OIF, &2u32.to_ne_bytes())]);
        assert_eq!(nexthop(&single), Some((1, Nexthop::Interface(2))));
        let members: Vec<u8> = [1u32, 3]
            .iter()
            .flat_map(|id| [id.to_ne_bytes(), [1, 0, 0, 0]].concat())
            .collect();
        let group = object(&[id(7), attribute(NHA_GROUP, &members)]);
        assert_eq!(nexthop(&group), Some((7, Nexthop::Group(vec![1, 3]))));
        // A blackhole has no interface.
        assert_eq!(nexthop(&object(&[id(9), attribute(4, &[])])), None);

        let nexthops = HashMap::from([
            (1, Nexthop::Interface(2)),
            (3, Nexthop::Interface(6)),
            (7, Nexthop::Group(vec![1, 3])),
            (8, Nexthop::Group(vec![8])),
        ]);
        assert_eq!(resolve(7, &nexthops, 0), [2, 6]);
        assert_eq!(resolve(8, &nexthops, 0), Vec::<u32>::new(), "loops end");
    }

    #[test]
    fn datagrams_split_into_messages() {
        let mut datagram = Vec::new();
        for (kind, payload) in [(RTM_NEWROUTE, &b"abcde"[..]), (NLMSG_DONE, &[0; 4][..])] {
            datagram.extend((16 + payload.len() as u32).to_ne_bytes());
            datagram.extend(kind.to_ne_bytes());
            datagram.extend([0; 10]);
            datagram.extend(payload);
            datagram.resize(align4(datagram.len()), 0);
        }
        let found: Vec<_> = messages(&datagram).collect();
        assert_eq!(
            found,
            [(RTM_NEWROUTE, &b"abcde"[..]), (NLMSG_DONE, &[0; 4][..])]
        );
        // Truncated: what is whole only.
        assert_eq!(messages(&datagram[..30]).count(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "system calls")]
    fn this_kernel_answers_the_dump() {
        default_interfaces().unwrap();
    }
}
