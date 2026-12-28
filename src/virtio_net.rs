//! Polling-mode VirtIO-Net Legacy PCI (0x1AF4:0x1000) driver for QEMU / KVM / Proxmox.

use alloc::vec::Vec;
use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::io::{inb, outb};
use crate::memory;
use crate::pci::{self, PciDevice};

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_NET_DEVICE_IDS: &[u16] = &[0x1000];

const REG_DEV_FEATURES: u16 = 0x00;
const REG_GUEST_FEATURES: u16 = 0x04;
const REG_QUEUE_PFN: u16 = 0x08;
const REG_QUEUE_SIZE: u16 = 0x0C;
const REG_QUEUE_SEL: u16 = 0x0E;
const REG_QUEUE_NOTIFY: u16 = 0x10;
const REG_DEV_STATUS: u16 = 0x12;
const REG_CONFIG_MAC: u16 = 0x14;

const STATUS_ACK: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;

const VRING_DESC_F_WRITE: u16 = 2;
const VIRTIO_NET_HDR_LEN: usize = 10;
const MAX_QUEUE_LEN: usize = 256;
const BUF_SIZE: usize = 2048;
const USED_RING_SIZE: usize = 16;

#[inline]
unsafe fn outw(port: u16, val: u16) {
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inw(port: u16) -> u16 {
    let ret: u16;
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") ret, options(nomem, nostack, preserves_flags));
    }
    ret
}

#[inline]
unsafe fn outl(port: u16, val: u32) {
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let ret: u32;
    unsafe {
        asm!("in eax, dx", in("dx") port, out("eax") ret, options(nomem, nostack, preserves_flags));
    }
    ret
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VringDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VringUsedElem {
    id: u32,
    len: u32,
}

struct VirtQueue {
    qsize: usize,
    desc: *mut VringDesc,
    avail_flags: *mut u16,
    avail_idx: *mut u16,
    avail_ring: *mut u16,
    used_idx: *mut u16,
    used_ring: *mut VringUsedElem,
    last_used_idx: u16,
    bufs_virt: [*mut u8; USED_RING_SIZE],
    bufs_phys: [u64; USED_RING_SIZE],
    _keepalive: Option<Vec<u8>>,
}

impl VirtQueue {
    const fn empty() -> Self {
        Self {
            qsize: 0,
            desc: ptr::null_mut(),
            avail_flags: ptr::null_mut(),
            avail_idx: ptr::null_mut(),
            avail_ring: ptr::null_mut(),
            used_idx: ptr::null_mut(),
            used_ring: ptr::null_mut(),
            last_used_idx: 0,
            bufs_virt: [ptr::null_mut(); USED_RING_SIZE],
            bufs_phys: [0; USED_RING_SIZE],
            _keepalive: None,
        }
    }

    fn init(&mut self, io_base: u16, queue_idx: u16, hhdm_offset: u64, is_rx: bool) -> bool {
        unsafe { outw(io_base + REG_QUEUE_SEL, queue_idx) };
        let qsize = unsafe { inw(io_base + REG_QUEUE_SIZE) } as usize;
        if qsize == 0 || qsize > MAX_QUEUE_LEN {
            return false;
        }
        self.qsize = qsize;

        let desc_bytes = qsize * 16;
        let avail_bytes = 6 + qsize * 2;
        let used_offset = (desc_bytes + avail_bytes).next_multiple_of(4096);
        let used_bytes = 6 + qsize * 8;
        let total = (used_offset + used_bytes).next_multiple_of(4096);

        // Allocate 4 KiB-aligned contiguous memory on heap
        let mut raw = alloc::vec![0u8; total + 4096];
        let base_unaligned = raw.as_mut_ptr() as usize;
        let base_virt = base_unaligned.next_multiple_of(4096);
        let base_phys = (base_virt as u64).wrapping_sub(hhdm_offset);

        unsafe {
            ptr::write_bytes(base_virt as *mut u8, 0, total);
        }

        self.desc = base_virt as *mut VringDesc;
        self.avail_flags = (base_virt + desc_bytes) as *mut u16;
        self.avail_idx = (base_virt + desc_bytes + 2) as *mut u16;
        self.avail_ring = (base_virt + desc_bytes + 4) as *mut u16;
        self.used_idx = (base_virt + used_offset + 2) as *mut u16;
        self.used_ring = (base_virt + used_offset + 4) as *mut VringUsedElem;
        self.last_used_idx = 0;

        // Allocate USED_RING_SIZE (16) 2048-byte DMA buffers
        let count = USED_RING_SIZE.min(qsize);
        for i in 0..(count / 2) {
            let page_phys = match memory::alloc_frame() {
                Some(p) => p,
                None => return false,
            };
            let page_virt = (hhdm_offset + page_phys) as *mut u8;
            unsafe { ptr::write_bytes(page_virt, 0, memory::PAGE_SIZE) };
            for sub in 0..2 {
                let idx = i * 2 + sub;
                self.bufs_phys[idx] = page_phys + (sub * BUF_SIZE) as u64;
                self.bufs_virt[idx] = unsafe { page_virt.add(sub * BUF_SIZE) };
            }
        }

        // Disable interrupts on avail ring
        unsafe { ptr::write_volatile(self.avail_flags, 1) };

        if is_rx {
            for i in 0..count {
                unsafe {
                    (*self.desc.add(i)) = VringDesc {
                        addr: self.bufs_phys[i],
                        len: BUF_SIZE as u32,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    };
                    *self.avail_ring.add(i % qsize) = i as u16;
                }
            }
            unsafe {
                core::sync::atomic::fence(Ordering::SeqCst);
                ptr::write_volatile(self.avail_idx, count as u16);
            }
        }

        unsafe {
            outl(io_base + REG_QUEUE_PFN, (base_phys >> 12) as u32);
            if is_rx {
                outw(io_base + REG_QUEUE_NOTIFY, queue_idx);
            }
        }
        self._keepalive = Some(raw);
        true
    }
}

struct VirtioState {
    initialized: bool,
    io_base: u16,
    pci_bus: u8,
    pci_slot: u8,
    device_id: u16,
    mac: [u8; 6],
    rx: VirtQueue,
    tx: VirtQueue,
    tx_cur: usize,
    tx_packets: u64,
    rx_packets: u64,
}

unsafe impl Send for VirtioState {}

impl VirtioState {
    const fn empty() -> Self {
        Self {
            initialized: false,
            io_base: 0,
            pci_bus: 0,
            pci_slot: 0,
            device_id: 0,
            mac: [0; 6],
            rx: VirtQueue::empty(),
            tx: VirtQueue::empty(),
            tx_cur: 0,
            tx_packets: 0,
            rx_packets: 0,
        }
    }

    fn init_with(&mut self, dev: PciDevice, hhdm_offset: u64) -> bool {
        let io_base = match pci::find_io_bar(dev) {
            Some(p) => p,
            None => return false,
        };
        pci::enable_bus_master(dev);

        self.io_base = io_base;
        self.pci_bus = dev.bus;
        self.pci_slot = dev.slot;
        self.device_id = dev.device_id;

        unsafe {
            // Reset
            outb(io_base + REG_DEV_STATUS, 0);
            outb(io_base + REG_DEV_STATUS, STATUS_ACK);
            outb(io_base + REG_DEV_STATUS, STATUS_ACK | STATUS_DRIVER);
            // Negotiate MAC feature (bit 5) only
            let host_feat = inl(io_base + REG_DEV_FEATURES);
            outl(io_base + REG_GUEST_FEATURES, host_feat & (1 << 5));
        }

        for i in 0..6 {
            self.mac[i] = unsafe { inb(io_base + REG_CONFIG_MAC + i as u16) };
        }

        if !self.rx.init(io_base, 0, hhdm_offset, true) {
            return false;
        }
        if !self.tx.init(io_base, 1, hhdm_offset, false) {
            return false;
        }

        unsafe {
            outb(
                io_base + REG_DEV_STATUS,
                STATUS_ACK | STATUS_DRIVER | STATUS_DRIVER_OK,
            );
        }
        self.initialized = true;
        true
    }

    fn send(&mut self, data: &[u8]) -> bool {
        if !self.initialized || data.is_empty() || data.len() + VIRTIO_NET_HDR_LEN > BUF_SIZE {
            return false;
        }
        let count = USED_RING_SIZE.min(self.tx.qsize);
        // Wait until a TX slot is free: fewer than `count` packets in flight.
        let mut free_slot = false;
        for _ in 0..200_000 {
            let used = unsafe { ptr::read_volatile(self.tx.used_idx) };
            if (used.wrapping_sub(self.tx.last_used_idx) as usize) < count {
                free_slot = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !free_slot {
            return false;
        }
        // Reclaim all completed TX entries.
        let used = unsafe { ptr::read_volatile(self.tx.used_idx) };
        self.tx.last_used_idx = used;

        let idx = self.tx_cur % count;
        self.tx_cur = self.tx_cur.wrapping_add(1);

        let buf = self.tx.bufs_virt[idx];
        let total_len = VIRTIO_NET_HDR_LEN + data.len();
        unsafe {
            ptr::write_bytes(buf, 0, VIRTIO_NET_HDR_LEN); // zero virtio_net_hdr
            ptr::copy_nonoverlapping(data.as_ptr(), buf.add(VIRTIO_NET_HDR_LEN), data.len());
            (*self.tx.desc.add(idx)) = VringDesc {
                addr: self.tx.bufs_phys[idx],
                len: total_len as u32,
                flags: 0,
                next: 0,
            };
            let aidx = ptr::read_volatile(self.tx.avail_idx);
            *self.tx.avail_ring.add((aidx as usize) % self.tx.qsize) = idx as u16;
            core::sync::atomic::fence(Ordering::SeqCst);
            ptr::write_volatile(self.tx.avail_idx, aidx.wrapping_add(1));
            outw(self.io_base + REG_QUEUE_NOTIFY, 1);
        }
        self.tx_packets += 1;
        true
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        if !self.initialized {
            return None;
        }
        let used_idx = unsafe { ptr::read_volatile(self.rx.used_idx) };
        if used_idx == self.rx.last_used_idx {
            return None;
        }
        let slot = (self.rx.last_used_idx as usize) % self.rx.qsize;
        let elem = unsafe { ptr::read_volatile(self.rx.used_ring.add(slot)) };
        self.rx.last_used_idx = self.rx.last_used_idx.wrapping_add(1);

        let desc_id = elem.id as usize;
        let total_len = elem.len as usize;
        let pkt = if desc_id < USED_RING_SIZE && total_len > VIRTIO_NET_HDR_LEN {
            let flen = (total_len - VIRTIO_NET_HDR_LEN).min(BUF_SIZE - VIRTIO_NET_HDR_LEN);
            let slice = unsafe {
                core::slice::from_raw_parts(self.rx.bufs_virt[desc_id].add(VIRTIO_NET_HDR_LEN), flen)
            };
            Some(Vec::from(slice))
        } else {
            None
        };

        // Re-post buffer to RX avail ring
        if desc_id < USED_RING_SIZE {
            unsafe {
                let aidx = ptr::read_volatile(self.rx.avail_idx);
                *self.rx.avail_ring.add((aidx as usize) % self.rx.qsize) = desc_id as u16;
                core::sync::atomic::fence(Ordering::SeqCst);
                ptr::write_volatile(self.rx.avail_idx, aidx.wrapping_add(1));
                outw(self.io_base + REG_QUEUE_NOTIFY, 0);
            }
        }
        if pkt.is_some() {
            self.rx_packets += 1;
        }
        pkt
    }
}

struct VirtioLock {
    locked: AtomicBool,
    data: UnsafeCell<VirtioState>,
}

unsafe impl Sync for VirtioLock {}

impl VirtioLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(VirtioState::empty()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut VirtioState) -> R) -> R {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let r = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);
        r
    }
}

static VIRTIO: VirtioLock = VirtioLock::new();

pub fn init_device(dev: PciDevice, hhdm_offset: u64) -> Option<crate::nic::NicInfo> {
    let ok = VIRTIO.with(|n| n.init_with(dev, hhdm_offset));
    if ok { Some(info()) } else { None }
}

pub fn info() -> crate::nic::NicInfo {
    VIRTIO.with(|n| crate::nic::NicInfo {
        present: n.initialized,
        link_up: n.initialized,
        pci_bus: n.pci_bus,
        pci_slot: n.pci_slot,
        device_id: n.device_id,
        mac: n.mac,
        tx_packets: n.tx_packets,
        rx_packets: n.rx_packets,
    })
}

pub fn send_frame(frame: &[u8]) -> bool {
    VIRTIO.with(|n| n.send(frame))
}

pub fn recv_frame() -> Option<Vec<u8>> {
    VIRTIO.with(|n| n.recv())
}
