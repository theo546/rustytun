//! The `bpf(2)` calls rustytun makes: maps, programs, and their links to interfaces.
//! The programs are written out in `prog`, rather than built with a compiler
//! toolchain and loaded by a library.

pub mod asm;
pub mod prog;
pub mod ringbuf;

use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use asm::Insn;

// From linux/bpf.h, which libc does not cover.
const MAP_CREATE: u32 = 0;
const MAP_LOOKUP_ELEM: u32 = 1;
const MAP_UPDATE_ELEM: u32 = 2;
const MAP_DELETE_ELEM: u32 = 3;
const PROG_LOAD: u32 = 5;
#[cfg(test)]
const PROG_TEST_RUN: u32 = 10;
const LINK_CREATE: u32 = 28;
const MAP_TYPE_HASH: u32 = 1;
const MAP_TYPE_ARRAY: u32 = 2;
const MAP_TYPE_PERCPU_ARRAY: u32 = 6;
const MAP_TYPE_LRU_HASH: u32 = 9;
const MAP_TYPE_RINGBUF: u32 = 27;
const PROG_TYPE_SCHED_CLS: u32 = 3;
pub const TCX_INGRESS: u32 = 46;
pub const TCX_EGRESS: u32 = 47;

fn bpf<T>(cmd: u32, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is the attribute struct of `cmd`, valid for the call.
    let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd, ptr::from_mut(attr), size_of::<T>()) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ret)
}

/// For the commands that create something, which they return a descriptor of.
fn create<T>(cmd: u32, attr: &mut T) -> io::Result<OwnedFd> {
    // SAFETY: a descriptor the kernel just made for us.
    bpf(cmd, attr).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

#[repr(C)]
struct MapCreate {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

#[repr(C)]
struct MapElem {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// A map from `K` to `V`, both plain bytes as the kernel copies them: integers, and
/// arrays and `repr(C)` structs of them.
pub struct Map<K, V>(OwnedFd, PhantomData<(K, V)>);

/// Names of maps and programs, which the kernel cuts at 15 bytes.
fn name(name: &str) -> [u8; 16] {
    let mut bytes = [0; 16];
    let len = name.len().min(15);
    bytes[..len].copy_from_slice(&name.as_bytes()[..len]);
    bytes
}

impl<K, V> Map<K, V> {
    pub fn hash(name: &str, max_entries: u32) -> io::Result<Self> {
        Self::new(MAP_TYPE_HASH, name, max_entries)
    }

    /// A hash whose least recently used entries make room for new ones.
    pub fn lru(name: &str, max_entries: u32) -> io::Result<Self> {
        Self::new(MAP_TYPE_LRU_HASH, name, max_entries)
    }

    fn new(map_type: u32, name: &str, max_entries: u32) -> io::Result<Self> {
        let mut attr = MapCreate {
            map_type,
            key_size: size_of::<K>() as u32,
            value_size: size_of::<V>() as u32,
            max_entries,
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name: self::name(name),
        };
        create(MAP_CREATE, &mut attr).map(|fd| Self(fd, PhantomData))
    }

    pub fn fd(&self) -> i32 {
        self.0.as_raw_fd()
    }

    pub fn insert(&self, key: &K, value: &V) -> io::Result<()> {
        self.elem(
            MAP_UPDATE_ELEM,
            key,
            ptr::from_ref(value).expose_provenance(),
        )
    }

    pub fn remove(&self, key: &K) -> io::Result<()> {
        self.elem(MAP_DELETE_ELEM, key, 0)
    }

    pub fn get(&self, key: &K) -> io::Result<Option<V>>
    where
        V: Default,
    {
        let mut value = V::default();
        match self.elem(
            MAP_LOOKUP_ELEM,
            key,
            ptr::from_mut(&mut value).expose_provenance(),
        ) {
            Ok(()) => Ok(Some(value)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn elem(&self, cmd: u32, key: &K, value: usize) -> io::Result<()> {
        let mut attr = MapElem {
            map_fd: self.0.as_raw_fd() as u32,
            pad: 0,
            key: ptr::from_ref(key).expose_provenance() as u64,
            value: value as u64,
            flags: 0,
        };
        bpf(cmd, &mut attr).map(drop)
    }
}

impl<V> Map<u32, V> {
    pub fn array(name: &str, max_entries: u32) -> io::Result<Self> {
        Self::new(MAP_TYPE_ARRAY, name, max_entries)
    }
}

impl Map<(), ()> {
    /// `size` bytes, a power of two and a multiple of the page size.
    pub fn ringbuf(name: &str, size: u32) -> io::Result<Self> {
        Self::new(MAP_TYPE_RINGBUF, name, size)
    }
}

/// Counters of 64 bits, one set per CPU, and how many CPUs that is.
pub struct Counters(Map<u32, u64>, usize);

impl Counters {
    pub fn new(name: &str, max_entries: u32) -> io::Result<Self> {
        let map = Map::new(MAP_TYPE_PERCPU_ARRAY, name, max_entries)?;
        Ok(Self(map, possible_cpus()?))
    }

    pub fn fd(&self) -> i32 {
        self.0.fd()
    }

    /// The sum over CPUs of the counter at `index`.
    pub fn counter(&self, index: u32) -> io::Result<u64> {
        let mut values = vec![0u64; self.1];
        self.0.elem(
            MAP_LOOKUP_ELEM,
            &index,
            values.as_mut_ptr().expose_provenance(),
        )?;
        Ok(values.iter().sum())
    }
}

/// The CPUs per-CPU maps hold values for: all those the system could ever have.
fn possible_cpus() -> io::Result<usize> {
    let list = std::fs::read_to_string("/sys/devices/system/cpu/possible")?;
    let highest = list.trim().rsplit([',', '-']).next().unwrap_or("0");
    highest
        .parse::<usize>()
        .map(|highest| highest + 1)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "possible CPUs"))
}

#[repr(C)]
struct ProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[repr(C)]
struct LinkCreate {
    prog_fd: u32,
    target_ifindex: u32,
    attach_type: u32,
    flags: u32,
    relative_fd: u32,
    pad: u32,
    expected_revision: u64,
}

/// A traffic control program, which runs on an interface until its link is closed.
pub struct Program(OwnedFd);

impl Program {
    pub fn load(name: &str, insns: &[Insn]) -> io::Result<Self> {
        let license = c"AGPL-3.0-only";
        let mut attr = ProgLoad {
            prog_type: PROG_TYPE_SCHED_CLS,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr().expose_provenance() as u64,
            license: license.as_ptr().expose_provenance() as u64,
            log_level: 0,
            log_size: 0,
            log_buf: 0,
            kern_version: 0,
            prog_flags: 0,
            prog_name: self::name(name),
            prog_ifindex: 0,
            expected_attach_type: 0,
        };
        create(PROG_LOAD, &mut attr).map(Self).map_err(|e| {
            // Loaded again for the verifier to say why: its last lines.
            let mut log = vec![0u8; 1 << 20];
            (attr.log_level, attr.log_size) = (1, log.len() as u32);
            attr.log_buf = log.as_mut_ptr().expose_provenance() as u64;
            drop(create(PROG_LOAD, &mut attr));
            let text = String::from_utf8_lossy(&log);
            let lines: Vec<_> = text.trim_end_matches('\0').lines().collect();
            let last = lines[lines.len().saturating_sub(4)..].join(" / ");
            io::Error::new(e.kind(), format!("{e}: {last}"))
        })
    }

    /// Runs the program on interface `ifindex`, at `TCX_INGRESS` or `TCX_EGRESS`,
    /// after those already there, until the link is closed.
    pub fn attach(&self, ifindex: u32, attach_type: u32) -> io::Result<OwnedFd> {
        let mut attr = LinkCreate {
            prog_fd: self.0.as_raw_fd() as u32,
            target_ifindex: ifindex,
            attach_type,
            flags: 0,
            relative_fd: 0,
            pad: 0,
            expected_revision: 0,
        };
        create(LINK_CREATE, &mut attr)
    }

    /// Runs the program once on `packet`, an Ethernet frame, which it may change;
    /// returns its verdict.
    #[cfg(test)]
    pub fn run(&self, packet: &mut Vec<u8>) -> io::Result<i32> {
        #[repr(C)]
        struct TestRun {
            prog_fd: u32,
            retval: u32,
            data_size_in: u32,
            data_size_out: u32,
            data_in: u64,
            data_out: u64,
            repeat: u32,
            duration: u32,
        }
        let mut out = vec![0u8; packet.len() + 256];
        let mut attr = TestRun {
            prog_fd: self.0.as_raw_fd() as u32,
            retval: 0,
            data_size_in: packet.len() as u32,
            data_size_out: out.len() as u32,
            data_in: packet.as_ptr().expose_provenance() as u64,
            data_out: out.as_mut_ptr().expose_provenance() as u64,
            repeat: 1,
            duration: 0,
        };
        bpf(PROG_TEST_RUN, &mut attr)?;
        out.truncate(attr.data_size_out as usize);
        *packet = out;
        Ok(attr.retval as i32)
    }
}
