//! Polling-mode Realtek RTL8139 (0x10EC:0x8139) Fast Ethernet driver.
//! Supported by QEMU, Bochs, VMware, and classic Realtek hardware.

use alloc::vec::Vec;
use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::io::{inb, outb};
use crate::memory;
use crate::pci::{self, PciDevice};

pub const REALTEK_VENDOR_ID: u16 = 0x10EC;
pub const RTL8139_DEVICE_IDS: &[u16] = &[0x8139];

const REG_MAC0: u16 = 0x00;
const REG_TSD0: u16 = 0x10;
const REG_TSAD0: u16 = 0x20;
const REG_RBSTART: u16 = 0x30;
const REG_CMD: u16 = 0x37;
const REG_CAPR: u16 = 0x38;
const REG_IMR: u16 = 0x3C;
const REG_ISR: u16 = 0x3E;
const REG_RCR: u16 = 0x44;
const REG_CONFIG1: u16 = 0x52;

const RX_RING_SIZE: usize = 8192;
const RX_BUF_ALLOC: usize = RX_RING_SIZE + 16 + 1500;
const TX_BUF_SIZE: usize = 2048;

const ISR_ROK: u16 = 1 << 0;
const ISR_RXOVW: u16 = 1 << 4;
const TSD_OWN: u32 = 1 << 13;
const TSD_TOK: u32 = 1 << 15;

#[inline]
unsafe fn outw(port: u16, val: u16) {
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
    }
}

#[allow(dead_code)]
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

struct RtlState {
    initialized: bool,
    io_base: u16,
    pci_bus: u8,
    pci_slot: u8,
    device_id: u16,
    mac: [u8; 6],
    rx_buf_virt: *mut u8,
    rx_buf_phys: u32,
    rx_offset: usize,
    tx_bufs_virt: [*mut u8; 4],
    tx_bufs_phys: [u32; 4],
    tx_used: [bool; 4],
    tx_cur: usize,
    tx_packets: u64,
    rx_packets: u64,
    // Keeps heap-backed RX buffer alive for DMA
    _rx_keepalive: Option<Vec<u8>>,
}

unsafe impl Send for RtlState {}

impl RtlState {
    const fn empty() -> Self {
        Self {
            initialized: false,
            io_base: 0,
            pci_bus: 0,
            pci_slot: 0,
            device_id: 0,
            mac: [0; 6],
            rx_buf_virt: ptr::null_mut(),
            rx_buf_phys: 0,
            rx_offset: 0,
            tx_bufs_virt: [ptr::null_mut(); 4],
            tx_bufs_phys: [0; 4],
            tx_used: [false; 4],
            tx_cur: 0,
            tx_packets: 0,
            rx_packets: 0,
            _rx_keepalive: None,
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

        // Power on & software reset
        unsafe {
            outb(io_base + REG_CONFIG1, 0x00);
            outb(io_base + REG_CMD, 0x10);
        }
        for _ in 0..100_000 {
            if (unsafe { inb(io_base + REG_CMD) } & 0x10) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        for i in 0..6 {
            self.mac[i] = unsafe { inb(io_base + REG_MAC0 + i as u16) };
        }

        // Contiguous RX buffer allocated from our HHDM-backed kernel heap
        let mut rx_vec = alloc::vec![0u8; RX_BUF_ALLOC];
        let rx_virt = rx_vec.as_mut_ptr();
        let rx_phys = (rx_virt as u64).wrapping_sub(hhdm_offset);
        if rx_phys >= (1u64 << 32) {
            return false;
        }
        self.rx_buf_virt = rx_virt;
        self.rx_buf_phys = rx_phys as u32;
        self._rx_keepalive = Some(rx_vec);

        // Allocate 4 TX buffers from two 4 KiB PMM frames
        for i in 0..2 {
            let page_phys = match memory::alloc_frame() {
                Some(p) if p < (1u64 << 32) => p,
                _ => return false,
            };
            let page_virt = (hhdm_offset + page_phys) as *mut u8;
            unsafe {
                ptr::write_bytes(page_virt, 0, memory::PAGE_SIZE);
            }
            for sub in 0..2 {
                let idx = i * 2 + sub;
                self.tx_bufs_virt[idx] = unsafe { page_virt.add(sub * TX_BUF_SIZE) };
                self.tx_bufs_phys[idx] = (page_phys + (sub * TX_BUF_SIZE) as u64) as u32;
            }
        }

        unsafe {
            outl(io_base + REG_RBSTART, rx_phys as u32);
            // Disable interrupts (polling mode)
            outw(io_base + REG_IMR, 0x0000);
            // RCR: accept AB/AM/APM/AAP + WRAP (bit 7), 8K buffer (RBLEN = 00)
            outl(io_base + REG_RCR, 0x0F | (1 << 7));
            // Enable RX and TX
            outb(io_base + REG_CMD, 0x0C);
        }

        self.rx_offset = 0;
        self.tx_used = [false; 4];
        self.tx_cur = 0;
        self.initialized = true;
        true
    }

    fn send(&mut self, data: &[u8]) -> bool {
        if !self.initialized || data.is_empty() || data.len() > TX_BUF_SIZE {
            return false;
        }
        let idx = self.tx_cur;
        let tsd_port = self.io_base + REG_TSD0 + (idx as u16) * 4;
        if self.tx_used[idx] {
            // Wait for RTL8139 OWN/TOK bits indicating DMA completion before reusing the buffer.
            let mut ready = false;
            for _ in 0..100_000 {
                if (unsafe { inl(tsd_port) } & (TSD_OWN | TSD_TOK)) != 0 {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return false;
            }
        }
        let len = data.len().max(60);
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), self.tx_bufs_virt[idx], data.len());
            if data.len() < 60 {
                ptr::write_bytes(self.tx_bufs_virt[idx].add(data.len()), 0, 60 - data.len());
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            outl(self.io_base + REG_TSAD0 + (idx as u16) * 4, self.tx_bufs_phys[idx]);
            outl(tsd_port, len as u32);
        }
        self.tx_used[idx] = true;
        self.tx_cur = (idx + 1) % 4;
        self.tx_packets += 1;
        true
    }

    /// Advances the RX read pointer past one packet and updates CAPR.
    fn advance_rx(&mut self, total_len: usize) {
        let off = self.rx_offset;
        self.rx_offset = (off + total_len + 4 + 3) & !3;
        if self.rx_offset >= RX_RING_SIZE {
            self.rx_offset %= RX_RING_SIZE;
        }
        unsafe {
            outw(self.io_base + REG_CAPR, self.rx_offset.wrapping_sub(16) as u16);
        }
    }

    /// Software-resets the controller and re-enables RX/TX when the RX stream is corrupt.
    fn soft_reset(&mut self) {
        unsafe {
            outb(self.io_base + REG_CMD, 0x10);
        }
        for _ in 0..100_000 {
            if (unsafe { inb(self.io_base + REG_CMD) } & 0x10) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        unsafe {
            outw(self.io_base + REG_IMR, 0x0000);
            outw(self.io_base + REG_ISR, 0xFFFF);
            outl(self.io_base + REG_RBSTART, self.rx_buf_phys);
            outl(self.io_base + REG_RCR, 0x0F | (1 << 7));
            outb(self.io_base + REG_CMD, 0x0C);
        }
        self.rx_offset = 0;
        self.tx_cur = 0;
        self.tx_used = [false; 4];
    }

    fn recv(&mut self) -> Option<Vec<u8>> {
        if !self.initialized {
            return None;
        }
        // Acknowledge RX overflow so the receiver keeps running; queued packets stay valid.
        let isr = unsafe { inw(self.io_base + REG_ISR) };
        if (isr & ISR_RXOVW) != 0 {
            unsafe { outw(self.io_base + REG_ISR, ISR_RXOVW) };
        }
        // Check RX Buffer Empty (BUFE = bit 0 in CMD)
        if (unsafe { inb(self.io_base + REG_CMD) } & 0x01) != 0 {
            return None;
        }

        let off = self.rx_offset;
        let hdr_ptr = unsafe { self.rx_buf_virt.add(off) };
        let status = unsafe { ptr::read_volatile(hdr_ptr as *const u16) };
        let total_len = unsafe { ptr::read_volatile(hdr_ptr.add(2) as *const u16) } as usize;

        // Header is implausible (corruption / desync): reset the receiver and resync.
        if total_len < 18 || total_len > 1522 {
            self.soft_reset();
            return None;
        }

        let ok = (status & 0x01) != 0;
        let pkt = if ok {
            let frame_len = total_len - 4; // strip 4-byte CRC
            let data_ptr = unsafe { hdr_ptr.add(4) };
            Some(unsafe { Vec::from(core::slice::from_raw_parts(data_ptr, frame_len)) })
        } else {
            // Corrupt frame: drop it, but still advance past it so RX cannot stall.
            None
        };

        self.advance_rx(total_len);
        unsafe { outw(self.io_base + REG_ISR, ISR_ROK) };
        if pkt.is_some() {
            self.rx_packets += 1;
        }
        pkt
    }
}

struct RtlLock {
    locked: AtomicBool,
    data: UnsafeCell<RtlState>,
}

unsafe impl Sync for RtlLock {}

impl RtlLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(RtlState::empty()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut RtlState) -> R) -> R {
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

static RTL: RtlLock = RtlLock::new();

pub fn init_device(dev: PciDevice, hhdm_offset: u64) -> Option<crate::nic::NicInfo> {
    let ok = RTL.with(|n| n.init_with(dev, hhdm_offset));
    if ok { Some(info()) } else { None }
}

pub fn info() -> crate::nic::NicInfo {
    RTL.with(|n| crate::nic::NicInfo {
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
    RTL.with(|n| n.send(frame))
}

pub fn recv_frame() -> Option<Vec<u8>> {
    RTL.with(|n| n.recv())
}
