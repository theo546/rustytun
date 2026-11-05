//! Reading a `BPF_MAP_TYPE_RINGBUF`: the programs write records into it, userspace
//! reads them where the kernel maps them, and polls its descriptor for more.

use std::io;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::Map;

/// A record still being written, and one its writer gave up.
const BUSY: u32 = 1 << 31;
const DISCARD: u32 = 1 << 30;
const HEADER: u64 = 8;

struct Mapping {
    ptr: *mut u8,
    len: usize,
}

impl Mapping {
    fn new(fd: i32, len: usize, offset: usize, prot: libc::c_int) -> io::Result<Self> {
        // SAFETY: a fresh mapping, which nothing else uses.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                fd,
                offset as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly what `new` mapped, which nothing uses any more.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

pub struct RingBuf {
    map: Map<(), ()>,
    /// The position read up to, which only userspace writes.
    consumer: Mapping,
    /// The position written up to, then the data, mapped twice in a row so that a
    /// record running past the end reads in one piece.
    producer: Mapping,
    mask: u64,
    page: usize,
}

impl RingBuf {
    /// `size` bytes, a power of two and a multiple of the page size.
    pub fn new(name: &str, size: u32) -> io::Result<Self> {
        let map = Map::ringbuf(name, size)?;
        // SAFETY: no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let consumer = Mapping::new(map.fd(), page, 0, libc::PROT_READ | libc::PROT_WRITE)?;
        let producer = Mapping::new(map.fd(), page + 2 * size as usize, page, libc::PROT_READ)?;
        Ok(Self {
            map,
            consumer,
            producer,
            mask: u64::from(size) - 1,
            page,
        })
    }

    /// For the programs, and to poll: readable when records wait.
    pub fn fd(&self) -> i32 {
        self.map.fd()
    }

    fn position(mapping: &Mapping) -> &AtomicU64 {
        // SAFETY: the kernel keeps the position at the start of the page, aligned.
        unsafe { AtomicU64::from_ptr(mapping.ptr.cast()) }
    }

    /// Hands each record waiting to `f`, in order.
    pub fn drain(&self, mut f: impl FnMut(&[u8])) {
        let consumer = Self::position(&self.consumer);
        let mut at = consumer.load(Ordering::Relaxed);
        loop {
            let end = Self::position(&self.producer).load(Ordering::Acquire);
            if at >= end {
                break;
            }
            // SAFETY: the data follows the producer's page; `at & mask` is within the
            // first copy, and a record header is 8-byte aligned.
            let record = unsafe { self.producer.ptr.add(self.page + (at & self.mask) as usize) };
            // SAFETY: as above.
            let header = unsafe { AtomicU32::from_ptr(record.cast()) }.load(Ordering::Acquire);
            if header & BUSY != 0 {
                break;
            }
            let len = header & !(BUSY | DISCARD);
            if header & DISCARD == 0 {
                // SAFETY: the record's bytes, which the kernel no longer writes, and
                // which the second copy of the data keeps contiguous.
                let bytes = unsafe {
                    std::slice::from_raw_parts(record.add(HEADER as usize), len as usize)
                };
                f(bytes);
            }
            at += (u64::from(len) + HEADER + 7) & !7;
            consumer.store(at, Ordering::Release);
        }
    }
}
